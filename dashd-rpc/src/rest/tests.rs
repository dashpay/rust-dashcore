use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use super::*;
use crate::testutil::{FakeControl, test_args};

/// Core's `rest_tests/test_query_string`, case for case.
// Core: v24.0.3 src/test/rest_tests.cpp:14-45
#[test]
fn core_parse_data_format_cases() {
    let p = parse_data_format;
    assert_eq!(
        p("/rest/endpoint/someresource.json"),
        (RetFormat::Json, "/rest/endpoint/someresource")
    );
    assert_eq!(
        p("/rest/endpoint/someresource.bin?p1=v1"),
        (RetFormat::Binary, "/rest/endpoint/someresource")
    );
    assert_eq!(
        p("/rest/endpoint/someresource.hex?p1=v1&p2=v2"),
        (RetFormat::Hex, "/rest/endpoint/someresource")
    );
    assert_eq!(
        p("/rest/endpoint/someresource.json&p1=v1"),
        (RetFormat::Undef, "/rest/endpoint/someresource.json&p1=v1")
    );
    assert_eq!(
        p("/rest/endpoint/someresource?p1=v1"),
        (RetFormat::Undef, "/rest/endpoint/someresource")
    );
    assert_eq!(
        p("/rest/endpoint/someresource?p1=v1.json"),
        (RetFormat::Undef, "/rest/endpoint/someresource")
    );
}

/// The other suffix cases: no suffix, an unknown one, a dot in the path, the last `?`, and an
/// empty suffix, which matches `rf_names`' empty entry and is cut off.
#[test]
fn parse_data_format_suffix_cases() {
    let p = parse_data_format;
    assert_eq!(p("abc"), (RetFormat::Undef, "abc"));
    assert_eq!(p(""), (RetFormat::Undef, ""));
    assert_eq!(p("abc.txt"), (RetFormat::Undef, "abc.txt"));
    assert_eq!(p("abc.JSON"), (RetFormat::Undef, "abc.JSON"));
    assert_eq!(p("a.b/c"), (RetFormat::Undef, "a.b/c"));
    assert_eq!(p("a.b/c.hex"), (RetFormat::Hex, "a.b/c"));
    assert_eq!(p("x.bin.json"), (RetFormat::Json, "x.bin"));
    assert_eq!(p("x.json?a=1?b=2.bin"), (RetFormat::Undef, "x.json?a=1"));
    assert_eq!(p("abc."), (RetFormat::Undef, "abc"));
    assert_eq!(p(".json"), (RetFormat::Json, ""));
    assert_eq!(available_data_formats_string(), ".bin, .hex, .json");
    assert_eq!(
        RestError::format_not_found(&available_data_formats_string()),
        RestError::new(HTTP_NOT_FOUND, "output format not found (available: .bin, .hex, .json)")
    );
    assert_eq!(MAX_GETUTXOS_OUTPOINTS, 15);
    assert_eq!(MAX_REST_HEADERS_RESULTS, 2000);
}

#[test]
fn warmup_is_a_503_with_the_status() {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    assert_eq!(
        check_warmup(&server),
        Err(RestError::new(503, "Service temporarily unavailable: RPC server started"))
    );
    server.set_warmup_status("Loading block index…");
    assert_eq!(
        check_warmup(&server).unwrap_err().message,
        "Service temporarily unavailable: Loading block index…".as_bytes()
    );
    server.set_warmup_finished();
    assert_eq!(check_warmup(&server), Ok(()));
}

#[test]
fn replies_carry_core_content_types() {
    assert_eq!(
        RestReply::hex(&[0xab, 0x01]),
        RestReply {
            content_type: "text/plain",
            body: b"ab01\n".to_vec()
        }
    );
    assert_eq!(RestReply::binary(vec![0, 1]).content_type, "application/octet-stream");
    assert_eq!(RestReply::json(&UniValue::from("a")).body, b"\"a\"\n");
    assert_eq!(
        RestError::from(UriParseError),
        RestError::new(400, "URI parsing failed, it likely contained RFC 3986 invalid characters")
    );
    let req = RestRequest::new("/rest/x.json?count=7&count=8", "x.json?count=7&count=8", vec![]);
    assert_eq!(req.query_parameter("count"), Ok(Some(b"7".to_vec())));
}

fn echo(_: &RestContext, req: &RestRequest) -> RestResult {
    let (rf, param) = parse_data_format(&req.part);
    let x = req.query_parameter("x")?.unwrap_or_default();
    if rf != RetFormat::Json {
        return Err(RestError::format_not_found(&available_data_formats_string()));
    }
    Ok(RestReply::json(&format!("{param} {}", String::from_utf8_lossy(&x)).into()))
}

fn body(_: &RestContext, req: &RestRequest) -> RestResult {
    Ok(RestReply::binary(req.body.clone()))
}

const TEST_PREFIXES: &[(&str, Endpoint)] = &[("/rest/t/body/", body), ("/rest/t/", echo)];

pub(super) fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap();
    let ctype = head.lines().find_map(|l| l.strip_prefix("Content-Type: ")).unwrap_or("");
    format!("{status} [{ctype}] {body}")
}

pub(super) fn get(addr: SocketAddr, path: &str) -> String {
    exchange(addr, &format!("GET {path} HTTP/1.1\r\nConnection: close\r\n\r\n"))
}

/// Start registers the table's prefixes in order, without authentication; a request waits out
/// warmup, reaches its endpoint and gets Core's replies; after stop the prefixes are gone.
#[test]
fn the_table_serves_through_the_http_server_until_stop() {
    let t = test_args(&["-rpcport=0"]);
    let mut http =
        HttpServer::init(&t.args, &crate::net::resolve_numeric, Arc::new(|| false)).unwrap();
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    let txs = Arc::new(super::blocks::tests::Txs::default());
    let (_, _, unloaded) = crate::blockchain::tests::rest_server(0, false, txs);
    let rest = Rest::start_with(
        RestContext {
            server: Arc::clone(&server),
            ..unloaded
        },
        &http,
        TEST_PREFIXES,
    );
    http.start();
    let a = *http.local_addrs().iter().find(|a| a.is_ipv4()).unwrap();

    assert_eq!(
        get(a, "/rest/t/abc.json"),
        "HTTP/1.1 503 Service Unavailable [text/plain] Service temporarily unavailable: RPC server started\r\n"
    );
    server.set_warmup_finished();
    assert_eq!(
        get(a, "/rest/t/abc.json?x=a%20b+c"),
        "HTTP/1.1 200 OK [application/json] \"abc a b c\"\n"
    );
    assert_eq!(
        get(a, "/rest/t/abc"),
        "HTTP/1.1 404 Not Found [text/plain] output format not found (available: .bin, .hex, .json)\r\n"
    );
    assert_eq!(
        get(a, "/rest/t/abc.json%"),
        "HTTP/1.1 400 Bad Request [text/plain] URI parsing failed, it likely contained RFC 3986 invalid characters\r\n"
    );
    assert_eq!(
        exchange(
            a,
            "POST /rest/t/body/x HTTP/1.1\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi"
        ),
        "HTTP/1.1 200 OK [application/octet-stream] hi"
    );

    rest.interrupt();
    rest.stop(&http);
    assert_eq!(
        get(a, "/rest/t/abc.json"),
        "HTTP/1.1 404 Not Found [text/html; charset=ISO-8859-1] "
    );
    assert_eq!(get(a, "/rest/t/body/x"), "HTTP/1.1 404 Not Found [text/html; charset=ISO-8859-1] ");
    http.interrupt();
    http.stop();
}
