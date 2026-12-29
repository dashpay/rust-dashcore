//! DIFF for port mapping (P8e): dashd v24.0.7 and rdashd run against the same mock gateway, and
//! every request each sends must be equal, with equal log lines and the same local addresses in
//! `getnetworkinfo`.
//!
//! Both protocols find the gateway through the host's network, so the test runs itself again in
//! a network namespace of its own, where the default gateway is an address of the same host.
//! Nothing leaves the host. Like `tor_diff`, this test cannot be skipped.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use common::*;

const GATEWAY: &str = "10.77.0.1";
const LISTEN_PORT: u16 = 20999;
/// The external port the mock gives instead of the one asked for.
const MAPPED_PORT: u16 = 40123;
const NAMESPACE: &str = "RDASHD_MAPPORT_NAMESPACE";
/// The gateway's address is added after the route through it: the kernel takes no local address
/// as a new route's gateway.
const SETUP: &str = "set -e; ip link set lo up; ip link add d0 type dummy; \
    ip addr add 10.77.0.2/24 dev d0; ip link set d0 up; ip route add default via 10.77.0.1; \
    ip addr add 10.77.0.1/32 dev lo; exec \"$@\"";

/// Runs the calling test `name` again inside a new namespace; true when already in it.
fn in_namespace(name: &str) -> bool {
    if std::env::var_os(NAMESPACE).is_some() {
        return true;
    }
    let unprivileged = ["unshare", "--user", "--map-root-user", "--net"].as_slice();
    // Where users may not create namespaces, as on GitHub's hosts.
    let root = ["sudo", "-n", "--preserve-env", "unshare", "--net"].as_slice();
    let works = |prefix: &&[&str]| {
        let probe = ["ip", "link", "add", "d0", "type", "dummy"];
        let out = Command::new(prefix[0]).args(&prefix[1..]).args(probe).output();
        out.is_ok_and(|o| o.status.success())
    };
    let prefix = [unprivileged, root].into_iter().find(works);
    let prefix = prefix.expect("a network namespace, by `unshare` or `sudo -n unshare`");
    let out = Command::new(prefix[0])
        .args(&prefix[1..])
        .args(["sh", "-c", SETUP, "sh"])
        .arg(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(NAMESPACE, "1")
        .output()
        .unwrap();
    let (stdout, stderr) = (stdout(&out), stderr(&out));
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}\n{stderr}");
    false
}

/// The result codes of a mock NAT-PMP gateway for the address and the mapping.
#[derive(Clone, Copy)]
struct Natpmp {
    address_result: u8,
    mapping_result: u8,
}

/// A mock UPnP gateway's external address and its `AddPortMapping` error, if any.
#[derive(Clone, Copy)]
struct Upnp {
    external: &'static str,
    add_error: Option<&'static str>,
}

/// What listens on the gateway's address.
#[derive(Clone, Copy, Default)]
struct Mock {
    natpmp: Option<Natpmp>,
    upnp: Option<Upnp>,
    /// SSDP searches are recorded and not answered.
    silent_ssdp: bool,
}

fn natpmp_answer(request: &[u8], mock: Natpmp) -> Vec<u8> {
    let result = [mock.address_result, mock.mapping_result][usize::from(request[1] != 0)];
    let mut out = vec![0, 128 + request[1], 0, result, 0, 0, 0, 9];
    if request[1] == 0 {
        out.extend([1, 2, 3, 4]);
    } else {
        out.extend(&request[4..6]);
        out.extend(MAPPED_PORT.to_be_bytes());
        out.extend(&request[8..]);
    }
    out
}

const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>/common</controlURL></service></serviceList><deviceList><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/control</controlURL></service></serviceList></device></deviceList></device></root>"#;

fn upnp_answer(request: &str, mock: Upnp) -> String {
    let body = if request.starts_with("GET /desc.xml ") {
        DESCRIPTION.to_owned()
    } else if request.contains("#GetStatusInfo") {
        "<NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>5</NewUptime>".to_owned()
    } else if request.contains("#GetExternalIPAddress") {
        format!("<NewExternalIPAddress>{}</NewExternalIPAddress>", mock.external)
    } else if let (true, Some(code)) = (request.contains("#AddPortMapping"), mock.add_error) {
        format!("<errorCode>{code}</errorCode>")
    } else {
        "<ok></ok>".to_owned()
    };
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

/// The mock's threads, and each request in the order it came, a daemon's own name and the body
/// length it changes taken out.
struct Gateway {
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Gateway {
    fn start(mock: Mock) -> Self {
        let mut out = Gateway {
            requests: Arc::default(),
            stop: Arc::default(),
            threads: Vec::new(),
        };
        if let Some(natpmp) = mock.natpmp {
            let socket = UdpSocket::bind((GATEWAY, 5351)).unwrap();
            let from = socket.try_clone().unwrap();
            let text = |r: &[u8]| format!("{r:02x?}");
            out.serve_udp(socket, from, text, move |r| Some(natpmp_answer(r, natpmp)));
        }
        if mock.upnp.is_some() || mock.silent_ssdp {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 1900)).unwrap();
            let on = Ipv4Addr::new(10, 77, 0, 2);
            socket.join_multicast_v4(&Ipv4Addr::new(239, 255, 255, 250), &on).unwrap();
            // The search comes to a multicast address; the answer must come from the gateway's own.
            let from = UdpSocket::bind((GATEWAY, 0)).unwrap();
            let found = format!(
                "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1\r\nLOCATION: http://{GATEWAY}:5000/desc.xml\r\n\r\n"
            );
            let text = |r: &[u8]| String::from_utf8(r.to_vec()).unwrap();
            let answers = mock.upnp.is_some();
            out.serve_udp(socket, from, text, move |_| answers.then(|| found.clone().into_bytes()));
        }
        if let Some(upnp) = mock.upnp {
            let listener = TcpListener::bind((GATEWAY, 5000)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let (requests, stop) = (Arc::clone(&out.requests), Arc::clone(&out.stop));
            out.threads.push(std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    let mut request = Vec::new();
                    let mut buf = [0; 4096];
                    while !(request.starts_with(b"GET") && request.ends_with(b"\r\n\r\n")
                        || request.ends_with(b"</s:Envelope>\r\n"))
                    {
                        let n = stream.read(&mut buf).unwrap();
                        assert!(n > 0, "a request cut off: {request:?}");
                        request.extend_from_slice(&buf[..n]);
                    }
                    let request = String::from_utf8(request).unwrap();
                    stream.write_all(upnp_answer(&request, upnp).as_bytes()).unwrap();
                    requests.lock().unwrap().push(without_name(&request));
                }
            }));
        }
        out
    }

    fn serve_udp(
        &mut self,
        socket: UdpSocket,
        answer_from: UdpSocket,
        text: fn(&[u8]) -> String,
        answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) {
        socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let (requests, stop) = (Arc::clone(&self.requests), Arc::clone(&self.stop));
        self.threads.push(std::thread::spawn(move || {
            let mut buf = [0; 2048];
            loop {
                // A node's last request is in the queue when the node has exited.
                let last = stop.load(Ordering::SeqCst);
                if let Ok((n, from)) = socket.recv_from(&mut buf) {
                    requests.lock().unwrap().push(text(&buf[..n]));
                    if let Some(answer) = answer(&buf[..n]) {
                        let _ = answer_from.send_to(&answer, from);
                    }
                } else if last {
                    return;
                }
            }
        }));
    }

    fn finish(self) -> Vec<String> {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads {
            thread.join().unwrap();
        }
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

fn without_name(request: &str) -> String {
    let (start, end) = ("<NewPortMappingDescription>", "</NewPortMappingDescription>");
    let Some((before, after)) = request.split_once(start) else {
        return request.to_owned();
    };
    let (name, rest) = after.split_once(end).unwrap();
    assert!(name.starts_with("Dash Core v") || name.starts_with("rdashd v"), "{name}");
    let headers = before.lines().filter(|l| !l.starts_with("Content-Length: "));
    headers.chain([rest]).collect::<Vec<_>>().join("\n")
}

struct Run {
    requests: Vec<String>,
    log: Vec<String>,
    local: String,
}

/// Runs `binary` until its log shows the attempt's outcome, `until`, and stops it.
fn run(binary: &Path, home: &Path, datadir: &Path, mock: Mock, args: &[&str], until: &str) -> Run {
    std::fs::create_dir_all(datadir).unwrap();
    let gateway = Gateway::start(mock);
    let bind = format!("-bind=10.77.0.2:{LISTEN_PORT}");
    let mut extra = vec!["-dnsseed=0", "-connect=0", "-listenonion=0", &bind];
    extra.extend(args);
    if binary != Path::new(RDASHD) {
        extra.push("-disablewallet");
    }
    let node = RpcNode::start_on(binary, home, datadir, &extra);
    let log = debug_log(datadir);
    wait_until(until, || read(&log).contains(until));
    let info = node.call("getnetworkinfo", "[]").result().to_owned();
    let at = info.find(r#""localaddresses":"#).unwrap();
    let local = info[at..=at + info[at..].find(']').unwrap()].to_owned();
    node.node.stop_ok(libc::SIGTERM);
    let kept = [
        "natpmp: ",
        "UPnP: ",
        "UPnP Port ",
        "UPNP_",
        "No valid UPnP",
        "AddPortMapping(",
        "mapport thread ",
        "AddLocal(1.2.3.4",
    ];
    let log = read(&log);
    let log =
        log.lines().filter_map(|l| kept.iter().find_map(|k| Some(l[l.find(k)?..].to_owned())));
    Run {
        requests: gateway.finish(),
        log: log.collect(),
        local,
    }
}

/// A case: its name, the gateway, the options, the log line that ends it, how many requests the
/// gateway gets, and whether the external address becomes one of ours.
type Case<'a> = (&'a str, Mock, &'a [&'a str], &'a str, usize, bool);

fn compare(cases: &[Case<'_>]) {
    let dashd = require_dashd();
    let (home, _) = home_and_datadir();
    for &(name, mock, args, until, requests, learned) in cases {
        if name == "no-gateway" {
            let out = Command::new("ip").args(["route", "del", "default"]).output().unwrap();
            assert!(out.status.success(), "{}", stderr(&out));
        }
        let [core, ours] =
            [(dashd.as_path(), "dashd"), (Path::new(RDASHD), "rdashd")].map(|(binary, who)| {
                let datadir = home.path().join(format!("{name}-{who}"));
                run(binary, home.path(), &datadir, mock, args, until)
            });
        assert_eq!(ours.requests, core.requests, "{name}: requests");
        assert_eq!(ours.log, core.log, "{name}: log");
        assert_eq!(ours.local, core.local, "{name}: local addresses");
        assert_eq!(core.requests.len(), requests, "{name}: {:#?}", core.requests);
        assert_eq!(core.local.contains("1.2.3.4"), learned, "{name}: {}", core.local);
    }
}

const NATPMP_OK: Natpmp = Natpmp {
    address_result: 0,
    mapping_result: 0,
};

#[test]
fn natpmp_matches_dashd_v24() {
    if !in_namespace("natpmp_matches_dashd_v24") {
        return;
    }
    let natpmp = |address_result, mapping_result| Mock {
        natpmp: Some(Natpmp {
            address_result,
            mapping_result,
        }),
        ..Mock::default()
    };
    let none = Mock::default();
    let on = ["-natpmp", "-discover"].as_slice();
    let mapped = "natpmp: Port mapping successful";
    compare(&[
        ("mapped", natpmp(0, 0), on, mapped, 3, true),
        ("undiscovered", natpmp(0, 0), &["-natpmp", "-discover=0"], mapped, 3, false),
        ("no-address", natpmp(3, 0), on, "for public address failed", 1, false),
        ("no-mapping", natpmp(0, 2), on, "natpmp: Port mapping removed", 3, false),
        ("closed", none, on, "does not support NAT-PMP", 0, false),
        ("no-gateway", none, on, "initnatpmp() failed", 0, false),
    ]);
}

#[test]
fn upnp_matches_dashd_v24() {
    if !in_namespace("upnp_matches_dashd_v24") {
        return;
    }
    let upnp = |external, add_error| Mock {
        upnp: Some(Upnp {
            external,
            add_error,
        }),
        ..Mock::default()
    };
    let silent = Mock {
        natpmp: Some(NATPMP_OK),
        silent_ssdp: true,
        ..Mock::default()
    };
    let on = ["-upnp", "-discover"].as_slice();
    let mapped = "UPnP Port Mapping successful";
    let none = "No valid UPnP IGDs found";
    compare(&[
        // A search, the description, the state, the address twice, the mapping and its removal.
        ("mapped", upnp("1.2.3.4", None), on, mapped, 7, true),
        ("undiscovered", upnp("1.2.3.4", None), &["-upnp", "-discover=0"], mapped, 6, false),
        ("conflict", upnp("1.2.3.4", Some("718")), on, "UPNP_DeletePortMapping()", 7, true),
        ("private", upnp("10.1.1.1", None), on, none, 4, false),
        // UPnP goes first; NAT-PMP maps when it finds nothing.
        (
            "fallback",
            silent,
            &["-upnp", "-natpmp", "-discover"],
            "natpmp: Port mapping successful",
            7,
            true,
        ),
    ]);
}
