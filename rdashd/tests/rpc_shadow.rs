//! `conformance/scripts/rpc_shadow.py` beside a dashd v24 and an rdashd that it starts itself: clean
//! over a chain with a reorg, and stopped by one planted difference (US-DEV-10).
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use common::*;
use serde_json::{Value, json};

/// How long the tool may take for what a test waits for, on a loaded box.
const LIMIT: Duration = Duration::from_secs(300);

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/scripts").join(name)
}

/// The tool, stopped with SIGTERM when the test is done with it or fails; it then stops its nodes.
struct Shadow {
    child: Child,
    lines: Receiver<String>,
    said: String,
}

impl Shadow {
    /// `patience` is how many seconds a difference must last. A run without one gives a loaded box
    /// time to pass a reorg on.
    fn spawn(patience: &str, args: &[&str]) -> Shadow {
        let mut child = Command::new("python3")
            .arg(script("rpc_shadow.py"))
            .args(["--patience", patience, "--poll", "0.2"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            out.lines().map_while(Result::ok).try_for_each(|line| sender.send(line))
        });
        Shadow {
            child,
            lines,
            said: String::new(),
        }
    }

    /// The next line, or none once the tool has ended.
    fn next(&mut self, limit: Duration) -> Option<String> {
        match self.lines.recv_timeout(limit) {
            Ok(line) => {
                self.said.push_str(&line);
                self.said.push('\n');
                Some(line)
            }
            Err(RecvTimeoutError::Disconnected) => None,
            Err(RecvTimeoutError::Timeout) => panic!("nothing for {limit:?} after:\n{}", self.said),
        }
    }

    /// The next line that starts with `prefix`, without it.
    fn line(&mut self, prefix: &str) -> String {
        while let Some(line) = self.next(LIMIT) {
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.to_owned();
            }
        }
        panic!("the tool ended without {prefix:?}:\n{}", self.said);
    }

    /// Its exit status and its summary, the last line, once it has ended; it must have said `text`.
    fn end_saying(mut self, text: &str) -> (ExitStatus, Value) {
        while self.next(LIMIT).is_some() {}
        let status = self.child.wait().unwrap();
        assert!(self.said.contains(text), "no {text:?}:\n{}", self.said);
        let summary = serde_json::from_str(self.said.lines().last().unwrap());
        (status, summary.unwrap_or_else(|_| panic!("no summary:\n{}", self.said)))
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            signal(self.child.id(), libc::SIGTERM);
            // The tool gives its nodes 120 s.
            let deadline = Instant::now() + LIMIT;
            while self.child.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// A node that the tool started.
struct Started {
    port: u16,
    cookie: String,
}

impl Started {
    fn new(shadow: &mut Shadow, name: &str) -> Started {
        let line = shadow.line(&format!("{name}: RPC port "));
        let (port, cookie) = line.split_once(", cookie file ").unwrap();
        Started {
            port: port.parse().unwrap(),
            cookie: cookie.to_owned(),
        }
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let reply = rpc(self.port, &read(Path::new(&self.cookie)), method, &params.to_string());
        let mut reply: Value = serde_json::from_str(&reply.body).unwrap();
        assert!(reply["error"].is_null(), "{method}: {reply}");
        reply["result"].take()
    }

    fn mine(&self, count: u32, address: &str) {
        self.call("generatetoaddress", json!([count, address]));
    }
}

/// The tool with the nodes it starts, once it compares them.
fn start(home: &RetainedHome, patience: &str) -> (Shadow, Started, Started) {
    let dashd = require_dashd();
    let dir = home.path().join("nodes");
    let args = ["--start", dashd.to_str().unwrap(), RDASHD, dir.to_str().unwrap()];
    let mut shadow = Shadow::spawn(patience, &args);
    let dashd = Started::new(&mut shadow, "dashd");
    let rdashd = Started::new(&mut shadow, "rdashd");
    shadow.line("comparing on regtest: ");
    (shadow, dashd, rdashd)
}

/// One HTTP message, or none once the other side has closed.
fn message(from: &mut BufReader<TcpStream>) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    let mut length = 0;
    loop {
        let start = message.len();
        if from.read_until(b'\n', &mut message).ok()? == 0 {
            return None;
        }
        let line = String::from_utf8_lossy(&message[start..]).to_ascii_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        if line == "\r\n" {
            break;
        }
    }
    let headers = message.len();
    message.resize(headers + length, 0);
    from.read_exact(&mut message[headers..]).ok()?;
    Some(message)
}

/// The port of a server that passes calls on to `port`, and changes `from` to `to`, of the same
/// length, in every reply that has `mark`.
fn planted(port: u16, mark: &'static str, from: &'static str, to: &'static str) -> u16 {
    assert_eq!(from.len(), to.len());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let own = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client = BufReader::new(client.unwrap());
            let mut node = BufReader::new(TcpStream::connect(("127.0.0.1", port)).unwrap());
            std::thread::spawn(move || {
                while let Some(request) = message(&mut client) {
                    node.get_mut().write_all(&request).unwrap();
                    let mut reply = message(&mut node).unwrap();
                    if let Ok(text) = std::str::from_utf8(&reply)
                        && text.contains(mark)
                    {
                        reply = text.replacen(from, to, 1).into_bytes();
                    }
                    client.get_mut().write_all(&reply).unwrap();
                }
            });
        }
    });
    own
}

/// US-DEV-10's RPC half: no difference over 36 blocks, of which four replaced others while the
/// tool ran; and a second run beside the same nodes, which finds the one field that a server in
/// front of rdashd changes at height 30, and names it.
#[test]
fn rpc_shadow_is_clean_over_a_reorg_and_finds_a_planted_difference() {
    let home = RetainedHome::new("rpc-shadow-");
    let (mut shadow, dashd, rdashd) = start(&home, "200");
    dashd.mine(30, net::NODE_ADDRESSES[0]);
    shadow.line("the same at the tip, height 30");
    let old = dashd.call("getblockhash", json!([27]));
    dashd.call("invalidateblock", json!([old]));
    dashd.mine(10, net::NODE_ADDRESSES[1]);
    dashd.call("reconsiderblock", json!([old]));
    shadow.line("a reorg: going on from height 27");
    shadow.line("the same at the tip, height 36");

    let port = planted(rdashd.port, r#""height":30,"#, r#""nTx":1,"#, r#""nTx":2,"#);
    let ports = [dashd.port.to_string(), port.to_string()];
    let (status, summary) = Shadow::spawn(
        "5",
        &[
            "--dashd",
            &ports[0],
            &dashd.cookie,
            "--rdashd",
            &ports[1],
            &rdashd.cookie,
            "--from",
            "29",
            "--until",
            "36",
        ],
    )
    .end_saying("DIFFERENCE at height 30: getblockheader BLOCK: nTx\n  dashd: 1\n  rdashd: 2\n");
    assert_eq!(status.code(), Some(1));
    assert_eq!(summary["last height"], 29);

    signal(shadow.child.id(), libc::SIGTERM);
    let (status, summary) = shadow.end_saying("");
    assert_eq!(status.code(), Some(0), "{summary}");
    assert_eq!(summary["heights compared"], 37, "{summary}");
    assert_eq!(summary["reorgs"], 1, "{summary}");
    for none in ["same error from both", "tip's fields not compared"] {
        assert_eq!(summary[none], json!({}));
    }
}

/// The tool's own tests, on made-up nodes.
#[test]
fn rpc_shadow_passes_its_own_tests() {
    let child = Command::new("python3")
        .args(["-B".as_ref(), script("test_rpc_shadow.py").as_os_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = finish(child);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// A node that is behind because it calls the other's block invalid is a difference, unlike one
/// that is only late.
#[test]
fn rpc_shadow_tells_a_refused_block_from_a_late_node() {
    let home = RetainedHome::new("rpc-shadow-refused-");
    let (mut shadow, dashd, rdashd) = start(&home, "5");
    dashd.mine(5, net::NODE_ADDRESSES[0]);
    shadow.line("the same at the tip, height 5");
    rdashd.call("setnetworkactive", json!([false]));
    wait_until("rdashd to leave dashd", || dashd.call("getconnectioncount", json!([])) == 0);
    dashd.mine(1, net::NODE_ADDRESSES[0]);
    shadow.line("rdashd has stayed at height 5, the other is at 6");
    rdashd.call("setnetworkactive", json!([true]));
    shadow.line("the same at the tip, height 6");
    rdashd.call("invalidateblock", json!([dashd.call("getbestblockhash", json!([]))]));
    let (status, _) = shadow.end_saying(
        "DIFFERENCE at height 6: getchaintips: status\n  dashd: \"active\"\n  rdashd: \"invalid\"\n",
    );
    assert_eq!(status.code(), Some(1));
}
