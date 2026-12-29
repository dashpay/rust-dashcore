use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::net::TcpListener;

use super::*;
use crate::mapport::{MapPort, STOP_TIMEOUT};

const WAN_IP: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const WAN_PPP: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

fn service(kind: &str, control: &str) -> String {
    format!(
        "<service>\n<serviceType>{kind}</serviceType><SCPDURL>/x</SCPDURL><controlURL>{control}</controlURL></service>"
    )
}

fn description(services: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><!-- <service> --><device><serviceList>{}{services}</serviceList></device></root>",
        service("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/common")
    )
}

fn answer(fields: &[(&str, &str)]) -> String {
    let fields: String = fields.iter().map(|(k, v)| format!("<{k}>{v}</{k}>")).collect();
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"x\"><s:Body><u:R xmlns:u=\"y\">{fields}</u:R></s:Body></s:Envelope>"
    )
}

/// Before an answer: the connection ends ahead of its `Content-Length`.
const CUT_SHORT: &str = "cut short:";
/// An answer that arrives one byte at a time and never ends.
const ENDLESS: &str = "endless";

/// A gateway on loopback: its device description, and the answers to each `<control> <action>`.
struct Router {
    description: String,
    answers: HashMap<&'static str, String>,
}

/// The commands a router got, and their bodies.
type Requests = Arc<Mutex<(Vec<String>, Vec<String>)>>;

/// Starts `router`; returns where it is searched for, and what it gets.
async fn start(router: Router) -> (SocketAddr, Requests) {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (web, search) = (http.local_addr().unwrap(), ssdp.local_addr().unwrap());
    let requests = Requests::default();
    let seen = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut buf = [0; 1024];
        loop {
            let (_, from) = ssdp.recv_from(&mut buf).await.unwrap();
            let reply =
                format!("HTTP/1.1 200 OK\r\nSt: igd\r\nLOCATION: http://{web}/desc.xml\r\n\r\n");
            ssdp.send_to(reply.as_bytes(), from).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = http.accept().await.unwrap();
            let mut request = Vec::new();
            while Framing::default().whole(&request) != Some(true)
                && !(request.starts_with(b"GET") && split_headers(&request).is_some())
            {
                stream.read_buf(&mut request).await.unwrap();
            }
            let (headers, body) = split_headers(&request).unwrap();
            let body = String::from_utf8_lossy(body).into_owned();
            let reply = if headers.starts_with("GET /desc.xml ") {
                router.description.clone()
            } else {
                let path = headers.split(' ').nth(1).unwrap();
                let action = header(&headers, "soapaction").unwrap().trim_matches('"');
                let command = format!("{path} {}", action.split_once('#').unwrap().1);
                let reply = router.answers.get(command.as_str()).cloned().unwrap_or_default();
                let mut seen = seen.lock();
                seen.0.push(command);
                seen.1.push(body);
                reply
            };
            if reply == ENDLESS {
                while stream.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(READ_TIMEOUT / 2).await;
                }
                continue;
            }
            let reply = match reply.strip_prefix(CUT_SHORT) {
                Some(reply) => format!("HTTP/1.1 500 x\r\nContent-Length: 999\r\n\r\n{reply}"),
                None => format!("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{reply}"),
            };
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    (search, requests)
}

/// Runs `process_on` against `router` until it ends or `interrupt_after` has passed; returns the
/// commands the router got, their bodies and the addresses learned.
async fn drive(
    router: Router,
    interrupt_after: Duration,
) -> (Vec<String>, Vec<String>, Vec<Service>) {
    let (search, requests) = start(router).await;
    let learned = Mutex::new(Vec::new());
    let learn = |s| learned.lock().push(s);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(interrupt_after).await;
        let _ = tx.send(true);
        std::future::pending::<()>().await;
    });
    process_on(search, 9999, "test v1", Some(&learn), &mut rx).await;
    let (commands, bodies) = std::mem::take(&mut *requests.lock());
    (commands, bodies, learned.into_inner())
}

const FOREVER: Duration = Duration::from_secs(1 << 30);

fn connected(ip: &str) -> [String; 2] {
    [
        answer(&[("NewConnectionStatus", "Connected"), ("NewUptime", "5")]),
        answer(&[("NewExternalIPAddress", ip)]),
    ]
}

#[tokio::test(start_paused = true)]
async fn maps_on_the_second_service_renews_and_removes() {
    let [status, ip] = connected("1.2.3.4");
    let router = Router {
        description: description(&(service(WAN_PPP, "/ppp") + &service(WAN_IP, "ip"))),
        answers: HashMap::from([
            ("/ppp GetStatusInfo", answer(&[("NewConnectionStatus", "Disconnected")])),
            ("/ip GetStatusInfo", status),
            ("/ip GetExternalIPAddress", ip),
            ("/ip AddPortMapping", answer(&[])),
            ("/ip DeletePortMapping", answer(&[])),
        ]),
    };
    let (commands, bodies, learned) = drive(router, REANNOUNCE_PERIOD * 3 / 2).await;
    let want = [
        "/ppp GetStatusInfo",
        "/ip GetStatusInfo",
        "/ip GetExternalIPAddress",
        "/ip GetExternalIPAddress",
        "/ip AddPortMapping",
        "/ip AddPortMapping",
        "/ip DeletePortMapping",
    ];
    assert_eq!(commands, want);
    let args = "<NewRemoteHost></NewRemoteHost><NewExternalPort>9999</NewExternalPort><NewProtocol>TCP</NewProtocol>";
    assert!(bodies[4].contains(args), "{}", bodies[4]);
    assert!(bodies[4].contains("<NewInternalClient>127.0.0.1</NewInternalClient>"));
    assert!(bodies[4].contains("<NewPortMappingDescription>test v1</NewPortMappingDescription>"));
    assert!(bodies[6].contains(&format!("\">{args}</u:DeletePortMapping>")), "{}", bodies[6]);
    let ip = NetAddr::from_ip("1.2.3.4".parse().unwrap());
    assert_eq!(learned, [Service::new(ip, 9999)]);
}

#[tokio::test(start_paused = true)]
async fn a_private_external_address_or_no_igd_maps_nothing() {
    let [status, ip] = connected("192.168.7.1");
    let private = Router {
        description: description(&service(WAN_IP, "/ip")),
        answers: HashMap::from([("/ip GetStatusInfo", status), ("/ip GetExternalIPAddress", ip)]),
    };
    let (commands, _, learned) = drive(private, FOREVER).await;
    assert_eq!(commands, ["/ip GetStatusInfo", "/ip GetExternalIPAddress"]);
    assert!(learned.is_empty());
    let printer = Router {
        description: service("urn:schemas-upnp-org:service:Printer:1", "/print"),
        answers: HashMap::new(),
    };
    assert!(drive(printer, FOREVER).await.0.is_empty());
}

/// A refusal that is cut off ahead of its `errorCode` is one too.
#[tokio::test(start_paused = true)]
async fn a_refused_mapping_is_still_deleted() {
    let refusal = answer(&[("errorCode", "718"), ("errorDescription", "")]);
    let cut = format!("{CUT_SHORT}{}", refusal.split_once("<errorCode>").unwrap().0);
    for refusal in [refusal, cut] {
        let [status, ip] = connected("1.2.3.4");
        let router = Router {
            description: description(&service(WAN_IP, "/ip")),
            answers: HashMap::from([
                ("/ip GetStatusInfo", status),
                ("/ip GetExternalIPAddress", ip),
                ("/ip AddPortMapping", refusal),
            ]),
        };
        let (commands, ..) = drive(router, FOREVER).await;
        assert_eq!(commands[3..], ["/ip AddPortMapping", "/ip DeletePortMapping"]);
    }
}

#[tokio::test(start_paused = true)]
async fn each_search_waits_two_seconds_for_an_answer() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let start = Instant::now();
    assert!(discover(silent.local_addr().unwrap()).await.is_empty());
    assert_eq!(start.elapsed(), DISCOVER_DELAY * 4);
    let mut buf = [0; 1024];
    for target in SEARCHES {
        let n = silent.recv(&mut buf).await.unwrap();
        let want = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: {target}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n"
        );
        assert_eq!(buf[..n], *want.as_bytes());
    }
}

/// Of many answers, the first [`MAX_DEVICES`] that name their own sender are kept.
#[tokio::test(start_paused = true)]
async fn a_search_takes_few_answers_and_each_only_from_its_own_device() {
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let search = ssdp.local_addr().unwrap();
    tokio::spawn(async move {
        let (_, from) = ssdp.recv_from(&mut [0; 1024]).await.unwrap();
        let others = ["http://127.0.0.2/x", "http://localhost/x", "http://1.2.3.4/x", "/x"];
        let own = (0..MAX_DEVICES * 3).map(|i| format!("http://127.0.0.1:{}/x", i + 1));
        for location in others.map(str::to_owned).into_iter().chain(own) {
            let reply = format!("HTTP/1.1 200 OK\r\nST: igd\r\nLOCATION: {location}\r\n\r\n");
            ssdp.send_to(reply.as_bytes(), from).await.unwrap();
        }
    });
    let want: Vec<String> =
        (1..=MAX_DEVICES).rev().map(|port| format!("http://127.0.0.1:{port}/x")).collect();
    assert_eq!(discover(search).await, want);

    let on_sender = |ip: &str| is_on_sender(&format!("http://{ip}/x"), ip.parse().unwrap());
    assert!(on_sender("192.168.1.1") && on_sender("10.0.0.138") && on_sender("169.254.1.1"));
    assert!(!on_sender("1.2.3.4"), "not on a local network");
}

/// Text of the description that would end a line of the request is never sent.
#[tokio::test(start_paused = true)]
async fn a_description_cannot_write_into_the_requests() {
    let services = [
        service(WAN_IP, "/ip HTTP/1.1\r\nX: y"),
        service(&format!("{WAN_IP}\r\nX: y"), "/ip"),
        service(WAN_IP, "<![CDATA[/ip\n]]>"),
    ];
    for services in services {
        let [status, ip] = connected("1.2.3.4");
        let router = Router {
            description: description(&services),
            answers: HashMap::from([
                ("/ip GetStatusInfo", status),
                ("/ip GetExternalIPAddress", ip),
            ]),
        };
        let (commands, ..) = drive(router, FOREVER).await;
        assert!(commands.is_empty(), "{services:?}: {commands:?}");
    }
}

#[test]
fn a_description_cannot_name_another_host() {
    let lan = IpAddr::from([192, 168, 1, 2]);
    let control = |base: &str, control: &str| {
        let service = WanService {
            kind: WAN_IP.to_owned(),
            control: control.to_owned(),
        };
        Igd::new("http://192.168.1.1:5/desc.xml", base, service, lan).map(|igd| igd.control)
    };
    assert_eq!(control("", "/ip").as_deref(), Some("http://192.168.1.1:5/ip"));
    let other_port = "http://192.168.1.1:6/ip";
    assert_eq!(control("", other_port).as_deref(), Some(other_port));
    assert_eq!(control("http://192.168.1.1:6", "/ip").as_deref(), Some(other_port));
    for other in ["192.168.1.3", "router", "192.168.1.1@router", "192.168.1.1.router", ""] {
        let other = format!("http://{other}");
        assert_eq!(control(&other, "/ip"), None, "{other}");
        assert_eq!(control("", &format!("{other}/ip")), None, "{other}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_gateway_that_never_ends_its_answer_does_not_hold_up_the_stop() {
    let [status, ip] = connected("1.2.3.4");
    let (search, requests) = start(Router {
        description: description(&service(WAN_IP, "/ip")),
        answers: HashMap::from([
            ("/ip GetStatusInfo", status),
            ("/ip GetExternalIPAddress", ip),
            ("/ip AddPortMapping", ENDLESS.to_owned()),
        ]),
    })
    .await;
    let (interrupt, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move { process_on(search, 9999, "x", None, &mut rx).await });
    while requests.lock().0.last().is_none_or(|command| command != "/ip AddPortMapping") {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stopping = Instant::now();
    let map_port = MapPort {
        interrupt,
        task,
    };
    map_port.stop().await;
    assert_eq!(stopping.elapsed(), STOP_TIMEOUT);
}

#[test]
fn response_bodies_are_read_as_miniupnpc_reads_them() {
    let check = |response: &str, want: &str, whole| {
        assert_eq!(String::from_utf8(body(response.as_bytes())).unwrap(), want, "{response}");
        assert_eq!(Framing::default().whole(response.as_bytes()), whole, "{response}");
        // Read byte by byte, it is whole at the same length as when read at once.
        let mut framing = Framing::default();
        for end in 1..=response.len() {
            let part = &response.as_bytes()[..end];
            let at_once = Framing::default().whole(part);
            assert_eq!(framing.whole(part), at_once, "{end} of {response}");
            if at_once == Some(true) {
                break;
            }
        }
    };
    check("HTTP/1.1 200 OK\r\nA: b\r\n", "", None);
    check("HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody", "body", None);
    check("HTTP/1.1 500 no\nA: b\n\nbody", "body", None);
    check("HTTP/1.1 200 OK\r\ncontent-LENGTH:  3\r\n\r\nbody", "bod", Some(true));
    check("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nbody", "body", Some(false));
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    check(&format!("{chunked}3;x=y\r\nabc\r\n1\r\nd\r\n0\r\n\r\n"), "abcd", Some(true));
    check(&format!("{chunked}3\r\nab"), "ab", Some(false));
    check(&format!("{chunked}ffffffffffffffff\r\nab"), "ab", Some(false));
    check(&format!("{chunked}3\r\nabc2\nde\n0\n"), "abcde", Some(true));
    check(&format!("{chunked}3\r\nabcx\n"), "abc", Some(true));
}

/// A description made to cost the most: text as long as a response may be, taken over by every
/// service, and a response that arrives in single bytes and never ends its headers.
#[test]
fn a_crafted_answer_costs_no_more_than_its_length() {
    let long = "é".repeat(MAX_RESPONSE / 4);
    let service = format!(
        "<URLBase>http://{long}</URLBase><service><controlURL>/{long}</controlURL><serviceType>{WAN_IP}{}</serviceType>",
        "</service>".repeat(MAX_RESPONSE / 20)
    );
    let description = Description::parse(service.as_bytes());
    let cut = |text: String| String::from_utf8_lossy(&text.as_bytes()[..MAX_FIELD]).into_owned();
    assert_eq!(description.base, cut(format!("http://{long}")));
    assert_eq!(description.wan.len(), 2);
    for service in &description.wan {
        assert_eq!(service.control, cut(format!("/{long}")));
        assert_eq!(service.kind, WAN_IP);
    }

    let endless = vec![b'a'; MAX_RESPONSE];
    let chunked = [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &endless[..]].concat();
    for (response, want) in [(&endless, None), (&chunked, Some(false))] {
        let mut framing = Framing::default();
        for end in (1024..=response.len()).chain([response.len()]) {
            assert_eq!(framing.whole(&response[..end]), want);
        }
    }
}

#[test]
fn urls_are_split_and_joined_as_miniupnpc_does() {
    let ip = Ipv4Addr::new(1, 2, 3, 4);
    assert_eq!(split_url("http://1.2.3.4/c"), Some((ip, 80, "/c")));
    assert_eq!(split_url("http://1.2.3.4:5/"), Some((ip, 5, "/")));
    let bad_ports = ["http://1.2.3.4:x/", "http://1.2.3.4:70000/"];
    let refused = ["http://a.b/c", "http://[::1]/", "http://1.2.3.4/a b", "http://1.2.3.4/a\x7f"];
    for bad in ["http://1.2.3.4", "ftp://1.2.3.4/", ""].into_iter().chain(bad_ports).chain(refused)
    {
        assert_eq!(split_url(bad), None, "{bad}");
    }
    let at = "http://1.2.3.4:5/desc/x.xml";
    assert_eq!(absolute_url("", at, "/ctl"), "http://1.2.3.4:5/ctl");
    assert_eq!(absolute_url("", at, "ctl"), "http://1.2.3.4:5/ctl");
    assert_eq!(absolute_url("http://5.6.7.8", at, "/ctl"), "http://5.6.7.8/ctl");
    assert_eq!(absolute_url("", at, "http://9.9.9.9/ctl"), "http://9.9.9.9/ctl");
    assert_eq!(absolute_url("é", at, "ctl"), "é/ctl");
}

#[test]
fn the_xml_reader_is_as_lenient_as_minixml() {
    let get = |xml: &str| value(xml.as_bytes(), "v");
    assert_eq!(get("<v>1</v>").as_deref(), Some("1"));
    assert_eq!(get("<a:v b='>' c=\"/\">1</a:v>").as_deref(), Some("1"));
    assert_eq!(get("<v> 1\n</v>").as_deref(), Some(" 1\n"));
    assert_eq!(get("<v><![CDATA[<x>]]></v>").as_deref(), Some("<x>"));
    assert_eq!(get("<v>1</v><v>2</v>").as_deref(), Some("2"), "the last one counts");
    assert_eq!(get("<v></v>").as_deref(), Some(""));
    assert_eq!(get("<v>1<w>2</w></v>"), None, "only the innermost element counts");
    // Input cut off anywhere ends the reading.
    let whole = "<?xml?><!-- c --><a:v b='c'>1</a:v><v><![CDATA[x]]></v>";
    for end in 0..=whole.len() {
        let _ = get(&whole[..end]);
    }
}

#[test]
fn reserved_addresses_are_not_public() {
    for ip in ["1.2.3.4", "172.32.0.1", "100.128.0.1", "223.255.255.255"] {
        assert!(is_public(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["0.1.2.3", "10.0.0.1", "100.127.0.1", "172.31.0.1", "255.1.1.1"] {
        assert!(!is_public(ip.parse().unwrap()), "{ip}");
    }
}
