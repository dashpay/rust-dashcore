//! O2b-5e0: the X-check test peer's `version`/`verack` with a stock dashd, and the bounded
//! wait's harness fault when the remote never answers.
//!
//! Datadirs are 0700 and removed when the test returns. Point `O2B_PEER_ROOT` at the scratch
//! directory for a run; otherwise they sit in the temporary directory.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use dashcore::Network;
use dashcore::consensus::encode;
use dashcore::network::message::{CommandString, NetworkMessage, RawNetworkMessage};
use node_l1::chain::xcheck::peer::{self, LISTEN_ARGS};
use node_l1::l3::dashd::Process;
use serde_json::json;

/// The stock v24.0.0 binary. `O2B_XCHECK_STOCK` overrides the default cache path.
fn stock_dashd() -> PathBuf {
    std::env::var_os("O2B_XCHECK_STOCK").map_or_else(
        || {
            let home = std::env::var_os("HOME").expect("HOME");
            PathBuf::from(home).join(".rust-dashcore-test/dashcore-24.0.0/bin/dashd")
        },
        PathBuf::from,
    )
}

fn work_dir() -> tempfile::TempDir {
    let root = std::env::var_os("O2B_PEER_ROOT").map_or_else(std::env::temp_dir, PathBuf::from);
    fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("xcheck-peer-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&root)
        .unwrap()
}

fn p2p_port(argv: &[String]) -> u16 {
    argv.iter()
        .find_map(|a| a.strip_prefix("-port=")?.parse().ok())
        .expect("the process picked -port")
}

/// dashd started with [`LISTEN_ARGS`], on a fresh 0700 datadir.
fn start_listening(dir: &Path) -> Process {
    fs::create_dir_all(dir).unwrap();
    let args: Vec<String> = LISTEN_ARGS.iter().map(|s| (*s).to_owned()).collect();
    Process::start(&stock_dashd(), dir, &args, 1_700_000_000).expect("dashd starts")
}

/// The peer completes `version`/`verack`, and dashd's `getpeerinfo` lists one inbound peer
/// that has received our `verack`. dashd sends `sendheaders` only from its `verack` handler
/// (`net_processing.cpp` at v24.0.0), so that bounded wait is how the test sees the handshake
/// finish. Skipping our `verack` makes the wait time out.
#[test]
fn the_peer_completes_version_verack_and_dashd_lists_one_inbound() {
    let dir = work_dir();
    let process = start_listening(dir.path());
    let port = p2p_port(process.argv());
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let bound = Duration::from_secs(10);
    let mut peer = peer::Peer::connect(addr, bound).expect("connect");
    peer.handshake(bound).expect("version/verack");
    peer.wait_command("sendheaders", bound).expect("handshake: dashd accepted verack");

    let info = process.rpc().ok("getpeerinfo", json!([])).expect("getpeerinfo");
    let peers = info.as_array().expect("getpeerinfo array");
    assert_eq!(peers.len(), 1, "one inbound peer: {info}");
    assert_eq!(peers[0]["inbound"], json!(true));
    assert!(peers[0]["version"].as_i64().unwrap_or(0) > 0, "{info}");
    let received = peers[0]["bytesrecv_per_msg"].get("verack");
    assert!(received.is_some(), "dashd received verack: {info}");

    process.stop().expect("stop");
}

/// A remote that accepts and never sends is a harness fault, returned within the peer's
/// bound. The test's own wait is longer: if the peer's read timeout is gone, this hits that
/// outer limit instead of observing the fault.
#[test]
fn a_remote_that_never_answers_is_a_harness_fault() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((sock, _)) = listener.accept() {
            hold_open(sock);
        }
    });

    let peer_bound = Duration::from_millis(300);
    let outer = Duration::from_secs(3);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| {
            let mut peer = peer::Peer::connect(addr, peer_bound)?;
            peer.handshake(peer_bound)
        })();
        let _ = tx.send(result);
    });

    let error = match rx.recv_timeout(outer) {
        Ok(Err(error)) => error,
        Ok(Ok(())) => panic!("a silent remote completed the handshake"),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("outer limit: the wait did not return")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the peer thread stopped"),
    };
    assert!(error.is_timeout(), "{error}");
    let line = error.evidence_line();
    assert!(line.starts_with("harness fault:"), "{line}");
    assert!(!line.contains("divergence"), "{line}");
    let evidence = work_dir();
    let path = evidence.path().join("harness-fault.txt");
    fs::write(&path, &line).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), line);
}

/// `wait_command` matches the wire command, so it waits for a command dashcore does not model
/// (decoded as `Unknown`). On the way it skips a whole `version` frame whose payload does not
/// decode, without a fault. The remote is scripted on loopback.
#[test]
fn the_peer_waits_for_a_command_dashcore_does_not_model() {
    let frame = |command: &str, payload: Vec<u8>| {
        encode::serialize(&RawNetworkMessage {
            magic: Network::Regtest.magic(),
            payload: NetworkMessage::Unknown {
                command: CommandString::try_from(command.to_owned()).unwrap(),
                payload,
            },
        })
    };
    let mut script = frame("version", vec![0xff]);
    script.extend(frame("xcheckprobe", vec![1, 2, 3]));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            sock.write_all(&script).unwrap();
            hold_open(sock);
        }
    });

    let bound = Duration::from_secs(5);
    let mut peer = peer::Peer::connect(addr, bound).unwrap();
    let got = peer.wait_command("xcheckprobe", bound).unwrap_or_else(|e| panic!("{e}"));
    let NetworkMessage::Unknown {
        command,
        payload,
    } = got
    else {
        panic!("decoded as {got:?}");
    };
    assert_eq!(command.to_string(), "xcheckprobe");
    assert_eq!(payload, [1, 2, 3]);
}

/// Keep `sock` open so the peer sees silence, not a close, until the test is gone.
fn hold_open(sock: TcpStream) {
    thread::sleep(Duration::from_secs(30));
    drop(sock);
}
