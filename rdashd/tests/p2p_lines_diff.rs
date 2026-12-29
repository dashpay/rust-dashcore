//! The peer-to-peer debug-log lines Core's functional tests look for (`asserted_log_lines.txt`,
//! US-NODE-12): one scripted peer plays each step to a dashd v24 and to an rdashd, and both must
//! log the same lines.
#![cfg(unix)]

mod common;

use std::io::Write as _;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::RetainedHome;
use common::net::{
    Binary, Node, Record, TIME_GENESIS_BLOCK, as_i64, connect, field, run_on_both, scaled, wait_for,
};
use common::peer::version_payload;
use common::wire::Wire;
use dash_p2p_transport::{CommandString, Magic, OutMsg, Transport};
use dash_params::{ChainParamsBuilder, Network, Release};

/// A node of `binary` that relays transactions and listens, with `extra`.
fn node(binary: &Binary, home: &RetainedHome, index: usize, extra: &[&str]) -> Node {
    let mut node = Node::new(binary, home, index, extra);
    node.blocksonly = false;
    node.start_with(Some(TIME_GENESIS_BLOCK), &[]);
    node
}

/// The framework's `version` at protocol `version`, with `fRelay`.
fn version(node: &Node, version: i32, relay: bool) -> Vec<u8> {
    let mut out = version_payload(node.p2p_port);
    out[..4].copy_from_slice(&version.to_le_bytes());
    let at = out.len() - 34;
    out[at] = u8::from(relay);
    out
}

fn magic() -> Magic {
    let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
    Magic::from_bytes(regtest.message_start)
}

/// A V1 connection to `node`, nothing sent.
fn dial(node: &Node) -> Wire {
    let sock = TcpStream::connect(("127.0.0.1", node.p2p_port)).expect("the node listens");
    sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    sock.set_nodelay(true).expect("nodelay");
    Wire::v1(sock, magic())
}

/// A V2 connection to `node` with its key exchange done, no message sent.
fn dial_v2(node: &Node) -> Wire {
    let mut wire = dial(node);
    wire.t = Transport::v2(magic(), true).expect("rng");
    let deadline = Instant::now() + scaled(60);
    while wire.t.info().session_id.is_none() || !wire.t.bytes_to_send(false).data.is_empty() {
        wire.pump().expect("the connection");
        assert!(Instant::now() < deadline, "no key exchange with the node");
    }
    wire
}

fn send(wire: &mut Wire, command: &'static str, payload: Vec<u8>) {
    wire.send(command, payload, scaled(60)).expect("the connection");
}

/// Waits for `command` and takes it out of the inbox; its payload.
fn take(wire: &mut Wire, command: &str) -> Vec<u8> {
    let deadline = Instant::now() + scaled(60);
    loop {
        if let Some(at) = wire.inbox.iter().position(|m| m.command.as_str() == command) {
            return wire.inbox.remove(at).expect("in the inbox").payload;
        }
        wire.pump().expect("the connection");
        assert!(Instant::now() < deadline, "no {command} from the node");
    }
}

/// Sends a `ping` and waits for its `pong`: the node has read all that came before.
fn sync(wire: &mut Wire) {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed).to_le_bytes().to_vec();
    send(wire, "ping", nonce.clone());
    while take(wire, "pong") != nonce {}
}

/// The handshake, then a `ping` answered; `before_verack` is sent before `verack`.
fn shake(node: &Node, wire: &mut Wire, before_verack: &[&'static str]) {
    const V24: i32 = 70242;
    send(wire, "version", version(node, V24, true));
    take(wire, "verack");
    for command in before_verack {
        send(wire, command, Vec::new());
    }
    send(wire, "verack", Vec::new());
    sync(wire);
}

/// Waits until the node has closed the connection.
fn wait_closed(wire: &mut Wire) {
    let deadline = Instant::now() + scaled(60);
    while wire.pump().is_ok() {
        assert!(Instant::now() < deadline, "the node keeps the connection");
    }
}

/// Takes messages until `command`; the commands taken, it included.
fn take_until(wire: &mut Wire, command: &str) -> Vec<String> {
    let deadline = Instant::now() + scaled(60);
    let mut seen = Vec::new();
    loop {
        while let Some(m) = wire.inbox.pop_front() {
            seen.push(m.command.as_str().to_owned());
            if m.command.as_str() == command {
                return seen;
            }
        }
        wire.pump().expect("the connection");
        assert!(Instant::now() < deadline, "no {command} from the node: {seen:?}");
    }
}

/// `log`'s lines with one of `marks`, without their time.
fn marked(log: &str, marks: &[&str]) -> String {
    let lines = log.lines().filter(|l| marks.iter().any(|m| l.contains(m)));
    lines.map(|l| l.split_once(' ').expect("a timed line").1).collect::<Vec<_>>().join("\n")
}

/// p2p_sendtxrcncl.py's receiving half, and what each peer gets before `verack`: what the node
/// makes of `sendtxrcncl` with `-txreconciliation`, with `-blocksonly` beside it, and without it.
// Core: test/functional/p2p_sendtxrcncl.py:155-216
#[test]
fn sendtxrcncl_is_answered_and_logged_as_dashd_does() {
    const V24: i32 = 70242;
    let offer = |version: u32| {
        let payload = [&version.to_le_bytes()[..], &2u64.to_le_bytes()].concat();
        ("sendtxrcncl", payload)
    };
    let verack = || ("verack", Vec::new());
    let registered = "(sendtxrcncl received from already registered peer); disconnecting";
    let ignored = "ignored, as our node does not have txreconciliation enabled";
    // Each peer: the node it dials, its protocol version and `fRelay`, what it sends after the
    // node's `verack`, the line that ends its step, and whether the node drops it.
    let steps = [
        (0, V24, true, vec![offer(1), offer(1)], registered, true),
        (0, V24, true, vec![offer(2), verack()], "Register peer=1", false),
        (0, V24, true, vec![offer(0)], "txreconciliation protocol violation", true),
        (0, 70234, true, vec![offer(1)], "Ignore unexpected txreconciliation signal", false),
        (0, V24, true, vec![verack(), offer(1)], "sendtxrcncl received after verack", true),
        (0, V24, false, vec![offer(1)], "indicated no tx relay to us; disconnecting", true),
        (0, V24, true, vec![verack()], "Forget txreconciliation state of peer=6", false),
        (1, V24, true, vec![offer(1)], "we indicated no tx relay; disconnecting", true),
        (2, V24, true, vec![offer(1)], ignored, false),
    ];
    run_on_both("sendtxrcncl", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut nodes = [
            node(binary, &home, 0, &["-txreconciliation"]),
            node(binary, &home, 1, &["-txreconciliation", "-blocksonly"]),
            node(binary, &home, 2, &[]),
        ];
        let mut record = Record::default();
        let mut ids = [0; 3];
        for (on, protocol, relay, sends, line, drops) in &steps {
            let node = &nodes[*on];
            let id = ids[*on];
            ids[*on] += 1;
            let from = node.log_len();
            let mut wire = dial(node);
            let send = |wire: &mut Wire, command, payload| {
                wire.send(command, payload, scaled(60)).expect("the connection");
            };
            send(&mut wire, "version", version(node, *protocol, *relay));
            record
                .push(&format!("{line}: before verack"), take_until(&mut wire, "verack").join(" "));
            for (command, payload) in sends {
                send(&mut wire, command, payload.clone());
            }
            wait_for(line, 60, || node.log_since(from).contains(line));
            let gone = format!("Cleared nodestate for peer={id}");
            if *drops {
                wait_for(&gone, 60, || node.log_since(from).contains(&gone));
            }
            drop(wire);
            wait_for(&gone, 60, || node.log_since(from).contains(&gone));
            let log = node.log_since(from);
            assert!(log.contains("received: sendtxrcncl") || !sends.contains(&offer(1)), "{log}");
            record.push(
                line,
                marked(&log, &["txrcncl", "txreconc", "Pre-register", "Register peer"]),
            );
        }
        for node in &mut nodes {
            node.stop();
        }
        record
    });
}

/// p2p_ping.py's `pong` lines and its timeout.
// Core: test/functional/p2p_ping.py:50-117
#[test]
fn a_pong_is_judged_and_logged_as_dashd_does() {
    run_on_both("ping", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut node = node(binary, &home, 0, &["-peertimeout=1"]);
        let mut now = TIME_GENESIS_BLOCK;
        let mut forward = |node: &Node, secs: u64| {
            now += secs;
            node.call("setmocktime", &format!("[{now}]"));
        };
        let mut record = Record::default();
        let mut wire = dial(&node);
        shake(&node, &mut wire, &[]);
        let first = take(&mut wire, "ping");
        // The node's nonce is random: it reads as `N`, and the one before it as `N-1`.
        let mut judged = |node: &Node, wire: &mut Wire, sent: &[u8], pong: Vec<u8>, line: &str| {
            let from = node.log_len();
            send(wire, "pong", pong);
            sync(wire);
            wait_for(line, 60, || node.log_since(from).contains(line));
            let nonce = u64::from_le_bytes(sent.try_into().expect("8 bytes"));
            let log = marked(&node.log_since(from), &["pong peer="])
                .replace(&format!("{nonce:x}"), "N")
                .replace(&format!("{:x}", nonce.wrapping_sub(1)), "N-1");
            record.push(line, log);
        };
        let zero = || vec![0; 8];
        judged(&node, &mut wire, &first, Vec::new(), "pong peer=0: Short payload");
        let unasked = "pong peer=0: Unsolicited pong without ping, 0 expected, 0 received, 8 bytes";
        judged(&node, &mut wire, &first, zero(), unasked);
        forward(&node, 121);
        let second = take(&mut wire, "ping");
        forward(&node, 9);
        let nonce = u64::from_le_bytes(second[..].try_into().expect("8 bytes"));
        let wrong = nonce.wrapping_sub(1).to_le_bytes().to_vec();
        judged(&node, &mut wire, &second, wrong, "pong peer=0: Nonce mismatch");
        judged(&node, &mut wire, &second, zero(), "pong peer=0: Nonce zero");

        let from = node.log_len();
        node.call("ping", "[]");
        take(&mut wire, "ping");
        forward(&node, 600);
        sync(&mut wire);
        forward(&node, 601);
        wait_closed(&mut wire);
        let line = "ping timeout: 1201.000000s";
        wait_for(line, 60, || node.log_since(from).contains(line));
        record.push(line, marked(&node.log_since(from), &["ping timeout"]));
        node.stop();
        record
    });
}

/// p2p_timeouts.py over both transports: a peer that sends no `verack`, one that sends a `ping`
/// and no `version`, and one that sends nothing; and p2p_leak.py's obsolete version.
// Core: test/functional/p2p_timeouts.py:44-105; test/functional/p2p_leak.py:158-164
#[test]
fn an_unfinished_handshake_is_logged_as_dashd_does() {
    run_on_both("handshakes", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut record = Record::default();
        for (index, v2) in [false, true].into_iter().enumerate() {
            let transport = format!("-v2transport={index}");
            let mut node = node(binary, &home, index, &["-peertimeout=3", &transport]);
            let mut now = TIME_GENESIS_BLOCK;
            let mut forward = |node: &Node, secs: u64| {
                now += secs;
                node.call("setmocktime", &format!("[{now}]"));
            };
            let mut wires: Vec<Wire> = (0..3)
                .map(|id| {
                    let wire = if v2 {
                        dial_v2(&node)
                    } else {
                        dial(&node)
                    };
                    let line = format!("Added connection peer={id}");
                    wait_for(&line, 60, || node.log_since(0).contains(&line));
                    wire
                })
                .collect();
            send(&mut wires[0], "version", version(&node, 70242, true));
            take(&mut wires[0], "verack");
            forward(&node, 1);
            for (peer, line) in [
                (0, r#"Unsupported message "ping" prior to verack from peer=0"#),
                (1, r#"non-version message before version handshake. Message "ping" from peer=1"#),
            ] {
                send(&mut wires[peer], "ping", vec![1; 8]);
                wait_for(line, 60, || node.log_since(0).contains(line));
            }
            forward(&node, 1);
            forward(&node, 5);
            for wire in &mut wires {
                wait_closed(wire);
            }
            let late = match v2 {
                true => [
                    "version handshake timeout peer=0",
                    "version handshake timeout peer=1",
                    "version handshake timeout peer=2",
                ],
                false => [
                    "version handshake timeout peer=0",
                    "socket no message in first 3 seconds, 1 0 peer=1",
                    "socket no message in first 3 seconds, 0 0 peer=2",
                ],
            };
            for line in late {
                wait_for(line, 60, || node.log_since(0).contains(line));
            }
            let mut old = dial(&node);
            send(&mut old, "version", version(&node, 31799, true));
            wait_closed(&mut old);
            let line = "using obsolete version 31799; disconnecting";
            wait_for(line, 60, || node.log_since(0).contains(line));
            let marks = [
                "Message \"ping\"",
                "message \"ping\"",
                "timeout peer",
                "no message in",
                "obsolete",
            ];
            let log = marked(&node.log_since(0), &marks);
            // The order in which the node finds the three late peers is its own.
            let mut lines: Vec<&str> = log.lines().collect();
            lines.sort_unstable();
            record.push(&format!("V2 {v2}"), lines.join("\n"));
            node.stop();
        }
        record
    });
}

/// An `addr` message with `n` addresses, or an `addrv2` one.
fn addresses(n: u16, v2: bool) -> Vec<u8> {
    let mut out = match n {
        0..=0xfc => vec![n as u8],
        _ => [&[0xfd][..], &n.to_le_bytes()].concat(),
    };
    for i in 0..n {
        out.extend(u32::try_from(TIME_GENESIS_BLOCK).unwrap().to_le_bytes());
        let ip = [123, 123, (i / 256) as u8, (i % 256) as u8];
        if v2 {
            // NODE_NETWORK and NODE_HEADERS_COMPRESSED, then IPv4 in four bytes.
            out.extend([0xfd, 0x01, 0x08, 1, 4]);
        } else {
            out.extend(2049u64.to_le_bytes());
            out.extend([0; 10]);
            out.extend([0xff; 2]);
        }
        out.extend(ip);
        out.extend((8333 + i % 10).to_be_bytes());
    }
    out
}

/// p2p_addr_relay.py's and p2p_addrv2_relay.py's lines: what comes in, what is passed on, and
/// what is too much.
// Core: test/functional/p2p_addr_relay.py:134-170; test/functional/p2p_addrv2_relay.py:80-110
#[test]
fn addresses_are_taken_and_passed_on_as_dashd_does() {
    run_on_both("addresses", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut node = node(binary, &home, 0, &["-whitelist=addr,noban@127.0.0.1"]);
        let mut record = Record::default();
        let mut wires = [&["sendaddrv2"][..]; 3].map(|before| {
            let mut wire = dial(&node);
            shake(&node, &mut wire, before);
            wire
        });
        let from = node.log_len();
        // The first `addr` or `getaddr` of an inbound peer sets up its address relay.
        send(&mut wires[2], "getaddr", Vec::new());
        sync(&mut wires[2]);
        for (peer, command, payload, line) in [
            (0, "addr", addresses(1, false), "received: addr (31 bytes) peer=0"),
            (1, "addr", addresses(10, false), "received: addr (301 bytes) peer=1"),
            (1, "addr", addresses(1010, false), "addr message size = 1010"),
            (1, "addrv2", addresses(1010, true), "addrv2 message size = 1010"),
        ] {
            send(&mut wires[peer], command, payload);
            sync(&mut wires[peer]);
            wait_for(line, 60, || node.log_since(from).contains(line));
        }
        // Past the timers that hold back an address, so that nothing is left of the first ones, and
        // under the ten minutes after which an address is too old to be passed on.
        let later = |node: &Node, secs: u64| {
            node.call("setmocktime", &format!("[{}]", TIME_GENESIS_BLOCK + secs));
        };
        later(&node, 590);
        take(&mut wires[2], "addrv2");
        for wire in &mut wires {
            sync(wire);
        }
        let mark = node.log_len();
        let msg = [&[10][..], &addresses(1000, true)[3 + 15 * 500..][..15 * 10]].concat();
        let msg_size = msg.len();
        send(&mut wires[1], "addrv2", msg);
        sync(&mut wires[1]);
        let line = format!("received: addrv2 ({msg_size} bytes) peer=1");
        wait_for(&line, 60, || node.log_since(mark).contains(&line));
        later(&node, 2400);
        take(&mut wires[2], "addrv2");
        let line = format!("sending addrv2 ({msg_size} bytes) peer=2");
        wait_for(&line, 60, || node.log_since(mark).contains(&line));
        record.push("in", marked(&node.log_since(from), &["received: addr", "message size"]));
        record.push("out", marked(&node.log_since(mark), &["sending addrv2 (151 bytes) peer=2"]));
        drop(wires);
        node.stop();
        record
    });
}

/// rpc_net.py's `sendmsgtopeer`: the other node receives what the RPC sent.
// Core: test/functional/rpc_net.py:380-392
#[test]
fn a_message_sent_over_rpc_is_received_as_in_dashd() {
    run_on_both("sendmsgtopeer", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut nodes = [0, 1].map(|index| node(binary, &home, index, &[]));
        connect(&nodes[0], &nodes[1]);
        let mut record = Record::default();
        let peer = as_i64(field(&nodes[0].peers()[0], "id"));
        let from = nodes[1].log_len();
        nodes[0].call("sendmsgtopeer", &format!(r#"[{peer}, "addr", "FFFFFF"]"#));
        let line = "received: addr (3 bytes) peer=0";
        wait_for(line, 60, || nodes[1].log_since(from).contains(line));
        record.push("addr", marked(&nodes[1].log_since(from), &["received: addr"]));
        for node in &mut nodes {
            node.stop();
        }
        record
    });
}

/// p2p_invalid_messages.py's frames that the transport refuses: another network's magic and an
/// oversized message over V1, an oversized packet and an unknown message type over V2.
// Core: test/functional/p2p_invalid_messages.py:97-170
#[test]
fn a_bad_frame_is_logged_as_dashd_does() {
    /// `VALID_DATA_LIMIT`: 3 MiB less the five bytes of the string's length.
    const LIMIT: usize = 3 * 1024 * 1024 - 5;
    let string = |len: usize| -> Vec<u8> {
        [&[0xfe][..], &u32::try_from(len).unwrap().to_le_bytes(), &vec![b'd'; len]].concat()
    };
    run_on_both("frames", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut node = node(binary, &home, 0, &["-v2transport=1"]);
        let marks = ["Header error", "V2 transport error"];
        let mut record = Record::default();
        for (v2, line, frame) in [
            (false, "Header error: Wrong MessageStart ffffffff received", 0),
            (false, "Header error: Size too large (badmsg, 3145729 bytes)", 1),
            (true, "V2 transport error: packet too large (3145742 bytes)", 2),
            (true, "V2 transport error: invalid message type", 3),
        ] {
            let mut wire = if v2 {
                dial_v2(&node)
            } else {
                dial(&node)
            };
            shake(&node, &mut wire, &[]);
            let from = node.log_len();
            match frame {
                0 => wire
                    .sock
                    .write_all(&[[0xff; 4], [1; 4], [0; 4], [0; 4], [0; 4], [0; 4]].concat())
                    .unwrap(),
                1 => {
                    let size = u32::try_from(string(LIMIT + 1).len()).unwrap();
                    let command = b"badmsg\x01\0\0\0\0\0";
                    let magic = magic();
                    let header = [magic.as_bytes(), &command[..], &size.to_le_bytes(), &[0; 4]];
                    wire.sock.write_all(&header.concat()).unwrap();
                }
                2 => {
                    let msg = OutMsg::new(CommandString::from_static("badmsg"), string(LIMIT + 1));
                    assert!(wire.t.set_message_to_send(msg).is_ok());
                    // The node hangs up on the packet's length.
                    let _ = wire.flush();
                }
                _ => {
                    let bad = CommandString::from_bytes(*b"\x01\0\0\0\0\0\0\0\0\0\0\0");
                    assert!(
                        wire.t.set_message_to_send(OutMsg::new(bad, b"\x01d".to_vec())).is_ok()
                    );
                    sync(&mut wire);
                }
            }
            wait_for(line, 60, || node.log_since(from).contains(line));
            if frame < 3 {
                wait_closed(&mut wire);
            }
            record.push(line, marked(&node.log_since(from), &marks));
        }
        node.stop();
        record
    });
}

/// p2p_invalid_messages.py's `addrv2` messages that can't be read, an IPv4 address of five bytes,
/// alone and as the first of ten or 1,001 that aren't there, and counts and lengths that are no
/// CompactSize: the line with the reason.
// Core (v24.1.0-rc.3): test/functional/p2p_invalid_messages.py:200-230
#[test]
fn an_addrv2_that_cannot_be_read_is_logged_as_dashd_does() {
    // One entry: time, services, network 1 (IPv4), the address with its length, the port.
    let entry = |len: &[u8], bytes: usize| {
        let head = [&[1][..], &0x4966_bc61u32.to_le_bytes(), &[0, 1]].concat();
        [&head[..], len, &vec![0xab; bytes], &[0x20, 0x8d]].concat()
    };
    run_on_both("addrv2-errors", |binary| {
        let home = RetainedHome::new("p2p-lines-");
        let mut node = node(binary, &home, 0, &[]);
        let mut wire = dial(&node);
        shake(&node, &mut wire, &["sendaddrv2"]);
        let mut record = Record::default();
        let mut ten = entry(&[5], 5);
        ten[0] = 10;
        let past_the_limit = [&[0xfd, 0xe9, 3][..], &entry(&[5], 5)[1..]].concat();
        for (payload, reason) in [
            (Vec::new(), "end of data"),
            (entry(&[0xfd, 1, 2], 513), "Address too long: 513 > 512"),
            (entry(&[5], 5), "BIP155 IPv4 address with length 5 (should be 4)"),
            (ten, "BIP155 IPv4 address with length 5 (should be 4)"),
            (past_the_limit, "BIP155 IPv4 address with length 5 (should be 4)"),
            (vec![0xfe, 1, 0, 0, 2], "ReadCompactSize(): size too large"),
            (vec![0xfd, 1, 0], "non-canonical ReadCompactSize()"),
            (entry(&[0xfd, 4, 0], 4), "non-canonical ReadCompactSize()"),
        ] {
            let from = node.log_len();
            send(&mut wire, "addrv2", payload);
            sync(&mut wire);
            let lines = marked(&node.log_since(from), &["ProcessMessages(addrv2, "]);
            assert!(lines.contains(reason), "{lines}");
            record.push(reason, lines);
        }
        node.stop();
        record
    });
}
