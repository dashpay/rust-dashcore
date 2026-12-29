use super::*;

fn get(uri: &str, key: &str) -> Result<Option<String>, UriParseError> {
    query_parameter_from_uri(uri, key).map(|v| v.map(|v| String::from_utf8(v).unwrap()))
}

fn v(s: &str) -> Result<Option<String>, UriParseError> {
    Ok(Some(s.to_owned()))
}

/// Core's `httpserver_tests/test_query_parameters`, case for case.
// Core: v24.0.3 src/test/httpserver_tests.cpp:12-41
#[test]
fn core_query_parameter_cases() {
    assert_eq!(get("localhost:8080/rest/headers/someresource.json", "p1"), Ok(None));

    let uri = "localhost:8080/rest/endpoint/someresource.json?p1=v1";
    assert_eq!(get(uri, "p1"), v("v1"));
    assert_eq!(get(uri, "p2"), Ok(None));

    let uri = "/rest/endpoint/someresource.json?p1=v1&p2=v2";
    assert_eq!(get(uri, "p1"), v("v1"));
    assert_eq!(get(uri, "p2"), v("v2"));

    assert_eq!(get("/rest/endpoint/someresource.json?p1=v1&p1=v2", "p1"), v("v1"));

    assert_eq!(get("/rest/endpoint/someresource.json&p1=v1&p2=v2", "p1"), Ok(None));

    let uri = "/rest/endpoint/someresource.json&p1=v1&p2=v2%";
    assert_eq!(get(uri, "p1"), Err(UriParseError));
    assert_eq!(
        UriParseError.to_string(),
        "URI parsing failed, it likely contained RFC 3986 invalid characters"
    );
}

/// `evhttp_decode_uri_internal` with `always_decode_plus`: `+` is a space, a `%` needs two hex
/// digits, and the value is read back as a C string. Keys are not decoded.
#[test]
fn values_decode_as_libevent_decodes() {
    assert_eq!(get("/r?a=%41%2b%2B+b", "a"), v("A++ b"));
    assert_eq!(get("/r?a=x%4", "a"), Err(UriParseError));
    assert_eq!(get("/r?a=1=2?3", "a"), v("1=2?3"));
    assert_eq!(get("/r?a=ab%00cd", "a"), v("ab"));
    assert_eq!(get("/r?a=", "a"), v(""));
    assert_eq!(get("/r?%61=1", "a"), Ok(None));
    assert_eq!(get("/r?%61=1", "%61"), v("1"));
    assert_eq!(get("/r?A=1", "a"), Ok(None));
    assert_eq!(query_parameter_from_uri("/r?a=%ff", "a"), Ok(Some(vec![0xff])));
}

/// `evhttp_parse_query_impl`: one argument without `=` or with an empty key clears them all; a
/// single trailing `&` ends the list.
#[test]
fn a_malformed_argument_clears_the_query() {
    assert_eq!(get("/r?a=1&", "a"), v("1"));
    assert_eq!(get("/r?a=1&b", "a"), Ok(None));
    assert_eq!(get("/r?b&a=1", "a"), Ok(None));
    assert_eq!(get("/r?a=1&=2", "a"), Ok(None));
    assert_eq!(get("/r?a=1&&b=2", "a"), Ok(None));
    assert_eq!(get("/r?&a=1", "a"), Ok(None));
    assert_eq!(get("/r?", "a"), Ok(None));
    assert_eq!(get("/r", "a"), Ok(None));
}

/// `evhttp_uri_parse` without flags: RFC 3986 characters only, a fragment after the query, and
/// the authority's userinfo, host and port rules.
#[test]
fn uris_parse_as_libevent_parses() {
    let ok = |uri: &str| assert!(get(uri, "a").is_ok(), "{uri} should parse");
    let bad = |uri: &str| assert_eq!(get(uri, "a"), Err(UriParseError), "{uri}");
    assert_eq!(get("/r?a=1#frag?x", "a"), v("1"));
    assert_eq!(get("http://u:p%41@host:80/r?a=1", "a"), v("1"));
    assert_eq!(get("http://[::1]:8332/r?a=1", "a"), v("1"));
    ok("");
    ok("/");
    ok("http://");
    ok("http://host:/x");
    ok("http://[v1.a:b]/x");
    ok("/a:b");
    ok("a/b:c");
    ok("/r?a=/?:@!$'()*,;");
    bad("/r a");
    bad("/r?a=1#x#y");
    bad("/r\u{e9}");
    bad("/r?a=\"");
    bad("/[x]");
    bad("1a:b");
    bad("http://host:65536/");
    bad("http://ho^st/");
    bad("http://u%4@h/");
    bad("http://[::g]/");
    bad("http://[]/");
    bad("http://[v.x]/");
    bad("http://host?a=1#%");
    ok("http://host:65535");
}

/// The URI is a C string: bytes after a NUL are not read.
#[test]
fn a_nul_ends_the_uri() {
    assert_eq!(get("/r?a=1\0 bad", "a"), v("1"));
}
