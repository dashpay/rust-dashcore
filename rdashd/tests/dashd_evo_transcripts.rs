//! P6b's v24 transcripts of `getmnlistd` and `getqrinfo` on a DIP0024 rotation chain:
//! `dashd-p2p/tests/fixtures/dashd-v24/serve-{mnlistdiff,qrinfo}-rotation.txt`, which dashd
//! v24.0.2 answered on the datadir fixture `data/p6b2-rotation` (provenance in that directory's
//! `PROVENANCE.md`). rdashd imports the same fixture with `-importcoredatadir` and listens. Each
//! transcript peer dials it and sends its `version` and `verack` as recorded, then its requests;
//! each request is followed by a `ping`, and before the `pong` rdashd must have sent exactly the
//! transcript's reply, byte for byte, and nothing else but `ping`s. The handshake's own messages
//! are not compared: they carry each node's identity, not served data.
#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeMap;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use common::datadir_import::{import, rotation, source_copy, stop};
use common::mine::parse_hex;
use common::wire::Wire;
use common::{RetainedHome, free_port, private_dir};
use dash_p2p_transport::{Magic, NetMessage, ProtocolVersion};
use dash_params::{ChainParamsBuilder, Network, Release};

const PATIENCE: Duration = Duration::from_secs(300);
const BARRIER: u64 = 0x5ca1_ab1e_0000_0001;

/// One record of a transcript: an input and the node messages recorded after it.
struct Segment {
    line: usize,
    input: Input,
    replies: Vec<(u32, String, Vec<u8>)>,
}

enum Input {
    Accept(u32),
    Send(u32, String, Vec<u8>),
}

fn segments(text: &str) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let fields: Vec<&str> = line.split(' ').collect();
        let peer = || fields[1].parse::<u32>().unwrap_or_else(|e| panic!("line {}: {e}", i + 1));
        let payload = || fields.get(3).map_or_else(Vec::new, |h| parse_hex(h));
        match fields[0] {
            "accept" => out.push(Segment {
                line: i + 1,
                input: Input::Accept(peer()),
                replies: Vec::new(),
            }),
            ">" => out.push(Segment {
                line: i + 1,
                input: Input::Send(peer(), fields[2].to_owned(), payload()),
                replies: Vec::new(),
            }),
            "<" => out
                .last_mut()
                .unwrap_or_else(|| panic!("line {}: a node message before any input", i + 1))
                .replies
                .push((peer(), fields[2].to_owned(), payload())),
            _ if line.starts_with('#')
                || line.starts_with("mocktime ")
                || line.starts_with("ibd ") => {}
            _ => panic!("line {}: unknown record {line:?}", i + 1),
        }
    }
    out
}

struct Peer {
    wire: Wire,
}

impl Peer {
    fn dial(port: u16) -> Peer {
        let sock = TcpStream::connect(("127.0.0.1", port)).expect("the node listens");
        sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
        sock.set_nodelay(true).expect("nodelay");
        let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        Peer {
            wire: Wire::v1(sock, Magic::from_bytes(regtest.message_start)),
        }
    }

    fn send(&mut self, command: &str, payload: Vec<u8>) {
        self.wire.send(command, payload, PATIENCE).expect("the node keeps the connection");
    }

    fn next(&mut self) -> NetMessage {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(m) = self.wire.inbox.pop_front() {
                return m;
            }
            self.wire.pump().expect("the node keeps the connection");
            assert!(Instant::now() < deadline, "no message from the node");
        }
    }

    /// Takes the node's `version` and `verack`, then sends `verack`, as the recorded peer did.
    fn finish_handshake(&mut self, ours: i32) {
        let theirs = loop {
            let m = self.next();
            if m.command.as_str() == "version" {
                break m;
            }
        };
        let version = i32::from_le_bytes(theirs.payload[..4].try_into().expect("4 bytes"));
        self.wire.t.set_peer_version(ProtocolVersion::new(version.min(ours)));
        while self.next().command.as_str() != "verack" {}
        self.send("verack", Vec::new());
        self.barrier();
    }

    /// A `ping`, then every message until its `pong`; the node's own `ping`s are answered and
    /// left out.
    fn barrier(&mut self) -> Vec<NetMessage> {
        self.send("ping", BARRIER.to_le_bytes().to_vec());
        let mut got = Vec::new();
        loop {
            let m = self.next();
            match m.command.as_str() {
                "pong" if m.payload == BARRIER.to_le_bytes() => return got,
                "ping" => self.send("pong", m.payload),
                _ => got.push(m),
            }
        }
    }
}

fn replay(name: &str) {
    let path =
        format!("{}/../dashd-p2p/tests/fixtures/dashd-v24/{name}.txt", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let fx = rotation();
    let home = RetainedHome::new(&format!("p6b2-{name}-"));
    let dest = home.path().join("dest");
    private_dir(&dest);
    let src = source_copy(fx, home.path());
    let port = free_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let node = import(home.path(), &dest, &src, fx, &[bind.as_str(), "-debug=net"], &[]);

    let mut peers: BTreeMap<u32, (Peer, i32)> = BTreeMap::new();
    let mut compared = 0;
    for seg in segments(&text) {
        let at = format!("{name}.txt:{}", seg.line);
        let (n, command, payload) = match seg.input {
            Input::Accept(n) => {
                peers.insert(n, (Peer::dial(port), 0));
                continue;
            }
            Input::Send(n, command, payload) => (n, command, payload),
        };
        let (peer, version) = peers.get_mut(&n).unwrap_or_else(|| panic!("{at}: no peer {n}"));
        let reply = match command.as_str() {
            "version" => {
                *version = i32::from_le_bytes(payload[..4].try_into().expect("4 bytes"));
                peer.send("version", payload);
                continue;
            }
            "verack" => {
                peer.finish_handshake(*version);
                continue;
            }
            "getmnlistd" => "mnlistdiff",
            "getqrinfo" => "qrinfo",
            other => panic!("{at}: unexpected input {other}"),
        };
        let [(rn, rcmd, want)] = &seg.replies[..] else {
            panic!("{at}: dashd's record is not one reply: {:?}", seg.replies.len());
        };
        assert_eq!((*rn, rcmd.as_str()), (n, reply), "{at}: dashd's record");
        peer.send(&command, payload);
        let got = peer.barrier();
        let commands: Vec<&str> = got.iter().map(|m| m.command.as_str()).collect();
        assert_eq!(commands, [reply], "{at}: rdashd's messages before the pong");
        let got = &got[0].payload;
        if got != want {
            let offset =
                got.iter().zip(want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
            panic!(
                "{at}: rdashd's {reply} differs from dashd's at byte {offset} (rdashd {} bytes, dashd {} bytes)",
                got.len(),
                want.len()
            );
        }
        compared += 1;
    }
    let requests = text
        .lines()
        .filter(|l| {
            l.starts_with("> ") && (l.contains(" getmnlistd ") || l.contains(" getqrinfo "))
        })
        .count();
    assert!(
        requests > 0 && compared == requests,
        "{name}: {compared} of {requests} replies compared"
    );
    drop(peers);
    stop(node);
}

/// `getmnlistd` from genesis and from H-C to the tip at 70221, 70225, 70227, 70228, 70229, 70230
/// and 70242: each `mnlistdiff` band, the masternode-list entries and quorum commitments in each
/// peer's encoding, and `quorumsCLSigs` from 70230.
#[test]
fn mnlistdiff_replies_match_dashd_on_a_rotation_chain() {
    replay("serve-mnlistdiff-rotation");
}

/// `getqrinfo` for the tip: the legacy construction at 70221, 70225, 70227, 70228, 70229 and 70235
/// and the newer one at 70236 and 70242, each with extraShare 0 and 1; several bases (unsorted,
/// with a duplicate) at 70235 and 70242, and no base at 70242.
#[test]
fn qrinfo_replies_match_dashd_on_a_rotation_chain() {
    replay("serve-qrinfo-rotation");
}
