//! DIFF-RPC for the timestamp index (IX2-2): `getblockhashes` and `getindexinfo` against dashd
//! v24.0.7 on fresh regtest nodes with `-timestampindex`, the same blocks submitted to both at
//! the same mock time, two of them with one time. A restart without the option answers Core's
//! not-enabled error; a restart with it again catches up over the block mined meanwhile.
// Core: v24.0.2 src/rpc/blockchain.cpp:536-576; src/rpc/node.cpp:1205-1227;
// src/index/timestampindex.cpp:25-42; src/init.cpp:2294-2299
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::mine::{coinbase, mine};
use common::pair::{call, empty_warnings, exchange, field, node, reply_on};
use common::{PATIENCE, RDASHD, Running, free_port, regtest_on, require_dashd};

const INDEX: &str = "-timestampindex";

/// dashd and rdashd without wallets on fresh regtest datadirs, each reply compared byte
/// for byte with warnings emptied.
struct Nodes {
    home: tempfile::TempDir,
    dashd: PathBuf,
    nodes: Vec<Running>,
    ports: [u16; 2],
    failures: Vec<String>,
}

impl Nodes {
    fn start(extra: &[&str]) -> Nodes {
        let home = tempfile::tempdir().unwrap();
        let dashd = require_dashd();
        let (nodes, ports) = Nodes::spawn(home.path(), &dashd, extra);
        Nodes {
            home,
            dashd,
            nodes,
            ports,
            failures: Vec::new(),
        }
    }

    fn spawn(home: &Path, dashd: &Path, extra: &[&str]) -> (Vec<Running>, [u16; 2]) {
        let mut nodes = Vec::new();
        let ports = [(dashd, "core"), (Path::new(RDASHD), "ours")].map(|(binary, name)| {
            let datadir = home.join(name);
            std::fs::create_dir_all(&datadir).unwrap();
            let port = free_port();
            let rpcport = format!("-rpcport={port}");
            let base = [
                "-disablewallet",
                "-printtoconsole=0",
                "-listen=0",
                &rpcport,
                "-rpcuser=u",
                "-rpcpassword=p",
            ];
            let args = [&base[..], extra].concat();
            nodes.push(node(regtest_on(binary, home, &datadir, &args), &datadir));
            port
        });
        (nodes, ports)
    }

    fn both(&mut self, name: &str, method: &str, params: &str) {
        let request = call(method, params);
        let [theirs, mine] = self.ports.map(|port| empty_warnings(&exchange(port, &request)));
        if theirs != mine {
            self.failures.push(format!(
                "{name}:\n  dashd  {}\n  rdashd {}",
                theirs.escape_ascii(),
                mine.escape_ascii()
            ));
        }
    }

    fn mock_at(&mut self, secs: u32) {
        self.both("setmocktime", "setmocktime", &format!("[{secs}]"));
    }

    /// Each node's tip, which must be the same.
    fn tip(&self) -> [u8; 32] {
        let [core, ours] = self.ports.map(|port| {
            let hash = field(&reply_on(port, "getbestblockhash", "[]"), "result");
            hash.get_str().unwrap().to_owned()
        });
        assert_eq!(core, ours, "the nodes' tips");
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().rev().enumerate() {
            *b = u8::from_str_radix(&core[2 * i..2 * i + 2], 16).unwrap();
        }
        bytes
    }

    /// The same coinbase-only block at `height` with `time` on both nodes' tip.
    fn submit(&mut self, height: u8, time: u32) {
        let block = mine(&self.tip(), time, &[coinbase(height, 0)], None, true);
        self.both(
            &format!("submitblock {height}"),
            "submitblock",
            &format!(r#"["{}"]"#, block.hex),
        );
    }

    /// Both nodes' timestamp index synced at `height`.
    fn wait_synced(&self, height: u32) {
        let want =
            format!(r#"{{"timestampindex":{{"synced":true,"best_block_height":{height}}}}}"#);
        let end = Instant::now() + PATIENCE;
        for port in self.ports {
            loop {
                let info =
                    field(&reply_on(port, "getindexinfo", r#"["timestampindex"]"#), "result");
                if info.write() == want {
                    break;
                }
                assert!(Instant::now() < end, "port {port}: {}", info.write());
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    fn restart(&mut self, extra: &[&str]) {
        for node in self.nodes.drain(..) {
            node.stop_ok(libc::SIGTERM);
        }
        (self.nodes, self.ports) = Nodes::spawn(self.home.path(), &self.dashd, extra);
    }

    fn finish(mut self) {
        for node in self.nodes.drain(..) {
            node.stop_ok(libc::SIGTERM);
        }
        assert!(self.failures.is_empty(), "{}", self.failures.join("\n"));
    }
}

/// `getblockhashes` over ranges of the blocks' times `t`: both ends, one time with two blocks,
/// `low > high`, a range with no block, wrapped negative timestamps and refused parameters.
fn ranges(nodes: &mut Nodes, step: &str, t: u32) {
    let cases = [
        ("both ends", format!("[{}, {}]", t + 4, t + 1)),
        ("inner", format!("[{}, {}]", t + 3, t + 2)),
        ("one time, two blocks", format!("[{}, {}]", t + 2, t + 2)),
        ("one time, one block", format!("[{}, {}]", t + 1, t + 1)),
        ("low above high", format!("[{}, {}]", t + 1, t + 4)),
        ("no block", format!("[{}, {}]", t + 1000, t + 100)),
        ("before every block", format!("[{}, 0]", t)),
        ("every time", "[-1, 0]".to_owned()),
        ("high -1, low -1", "[-1, -1]".to_owned()),
        ("high 0, low -1", "[0, -1]".to_owned()),
        ("int min", "[-2147483648, 0]".to_owned()),
        ("int max", "[2147483647, 0]".to_owned()),
        ("high above int", "[2147483648, 0]".to_owned()),
        ("low below int", "[1, -2147483649]".to_owned()),
        ("fraction", "[1.5, 0]".to_owned()),
        ("string", r#"["1", 0]"#.to_owned()),
        ("one parameter", "[1]".to_owned()),
    ];
    for (name, params) in cases {
        nodes.both(&format!("{step}: {name}"), "getblockhashes", &params);
    }
    nodes.both(&format!("{step}: getindexinfo"), "getindexinfo", "[]");
    nodes.both(
        &format!("{step}: getindexinfo timestampindex"),
        "getindexinfo",
        r#"["timestampindex"]"#,
    );
}

#[test]
fn timestamp_index_rpcs_match_dashd_v24() {
    let mut nodes = Nodes::start(&[INDEX]);
    nodes.both("help getblockhashes", "help", r#"["getblockhashes"]"#);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let t = u32::try_from(now).unwrap();
    nodes.mock_at(t + 4);
    for (height, time) in [(1, t + 1), (2, t + 2), (3, t + 2), (4, t + 3), (5, t + 4)] {
        nodes.submit(height, time);
    }
    nodes.wait_synced(5);
    ranges(&mut nodes, "fresh", t);

    nodes.restart(&["-timestampindex=0"]);
    nodes.both("not enabled", "getblockhashes", "[-1, 0]");
    nodes.both("not enabled, fraction", "getblockhashes", "[1.5, 0]");
    nodes.both("off: getindexinfo", "getindexinfo", "[]");
    nodes.both("off: getindexinfo timestampindex", "getindexinfo", r#"["timestampindex"]"#);
    nodes.mock_at(t + 5);
    nodes.submit(6, t + 5);

    nodes.restart(&[INDEX]);
    nodes.wait_synced(6);
    ranges(&mut nodes, "caught up", t);
    nodes.both("caught up: the new block", "getblockhashes", &format!("[{}, {}]", t + 5, t + 5));
    nodes.finish();
}
