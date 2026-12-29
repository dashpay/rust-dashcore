//! DIFF-RPC for the ban commands (BL-691): `setban`, `listbanned`, `clearbanned` and the hidden
//! `cleardiscouraged` against dashd v24.0.7 on fresh regtest nodes at the same mock time, with
//! `banlist.json` byte-equal after a restart. The addresses are IPv4, IPv6 in 2001:db8::/32 and
//! `p2p_disconnect_ban.py`'s IPv4 vectors.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use common::pair::{call, empty_warnings, exchange, node};
use common::{RDASHD, Running, free_port, regtest_on, require_dashd};

/// dashd and rdashd without wallets on fresh regtest datadirs, as `Pair` starts them,
/// with each reply compared byte for byte, warnings emptied, and `banlist.json` readable.
struct Nodes {
    home: tempfile::TempDir,
    dashd: PathBuf,
    nodes: Vec<Running>,
    ports: [u16; 2],
    failures: Vec<String>,
}

impl Nodes {
    fn start() -> Nodes {
        let home = tempfile::tempdir().unwrap();
        let dashd = require_dashd();
        let (nodes, ports) = Nodes::spawn(home.path(), &dashd);
        Nodes {
            home,
            dashd,
            nodes,
            ports,
            failures: Vec::new(),
        }
    }

    fn spawn(home: &Path, dashd: &Path) -> (Vec<Running>, [u16; 2]) {
        let mut nodes = Vec::new();
        let ports = [(dashd, "core"), (Path::new(RDASHD), "ours")].map(|(binary, name)| {
            let datadir = home.join(name);
            std::fs::create_dir_all(&datadir).unwrap();
            let port = free_port();
            let rpcport = format!("-rpcport={port}");
            let args = [
                "-disablewallet",
                "-printtoconsole=0",
                "-listen=0",
                &rpcport,
                "-rpcuser=u",
                "-rpcpassword=p",
            ];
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

    fn mock_at(&mut self, secs: u64) {
        self.both("setmocktime", "setmocktime", &format!("[{secs}]"));
    }

    /// Each node's `banlist.json`, which must be byte-equal.
    fn same_banlist(&mut self, step: &str) {
        let [core, ours] = ["core", "ours"].map(|name| {
            std::fs::read(self.home.path().join(name).join("regtest/banlist.json")).unwrap()
        });
        if core != ours {
            self.failures.push(format!(
                "{step}: banlist.json\n  dashd  {}\n  rdashd {}",
                core.escape_ascii(),
                ours.escape_ascii()
            ));
        }
    }

    fn stop(&mut self) {
        for node in self.nodes.drain(..) {
            node.stop_ok(libc::SIGTERM);
        }
    }

    fn restart(&mut self) {
        self.stop();
        (self.nodes, self.ports) = Nodes::spawn(self.home.path(), &self.dashd);
    }

    fn finish(mut self) {
        self.stop();
        assert!(self.failures.is_empty(), "{}", self.failures.join("\n"));
    }
}

// Core: v24.0.2 src/rpc/net.cpp:743-915, :1257-1262; src/banman.cpp:71-191;
// src/net_types.cpp:21-49
#[test]
fn ban_commands_match_dashd_v24() {
    let mut nodes = Nodes::start();
    for method in ["setban", "listbanned", "clearbanned", "cleardiscouraged"] {
        nodes.both(&format!("help {method}"), "help", &format!(r#"["{method}"]"#));
    }
    nodes.both("setban no args", "setban", "[]");
    nodes.both("setban one arg", "setban", r#"["1.2.3.4"]"#);
    nodes.both("setban five args", "setban", r#"["1.2.3.4", "add", 0, false, 1]"#);
    nodes.both("setban bad command", "setban", r#"["1.2.3.4", "Add"]"#);
    nodes.both("setban bad command first", "setban", r#"["1.2.3.4/42", "ban"]"#);
    nodes.both("setban subnet type", "setban", r#"[1, "add"]"#);
    nodes.both("setban bantime type", "setban", r#"["1.2.3.4", "add", "1"]"#);
    nodes.both("setban absolute type", "setban", r#"["1.2.3.4", "add", 1, 1]"#);
    nodes.both("listbanned arg", "listbanned", "[1]");
    nodes.both("clearbanned arg", "clearbanned", "[1]");
    nodes.both("cleardiscouraged arg", "cleardiscouraged", "[1]");

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    nodes.mock_at(now);
    nodes.both("listbanned empty", "listbanned", "[]");
    nodes.both("invalid subnet", "setban", r#"["127.0.0.1/42", "add"]"#);
    nodes.both("invalid address", "setban", r#"["1.2.3.4.5", "add"]"#);
    nodes.both("invalid empty", "setban", r#"["", "add"]"#);
    nodes.both("invalid v6 subnet", "setban", r#"["2001:db8::/129", "add"]"#);
    nodes.both("past absolute", "setban", r#"["127.27.0.1", "add", 123, true]"#);
    nodes.both("unban failed", "setban", r#"["127.0.0.1", "remove"]"#);
    nodes.both("fraction bantime", "setban", r#"["1.2.3.4", "add", 1.5]"#);
    nodes.both("exponent bantime", "setban", r#"["1.2.3.4", "add", 1e3]"#);
    nodes.both("invalid then fraction", "setban", r#"["127.0.0.1/42", "add", 1.5]"#);
    nodes.both("remove ignores bantime", "setban", r#"["1.2.3.4", "remove", 1.5]"#);

    nodes.both("add subnet", "setban", r#"["127.0.0.0/24", "add"]"#);
    nodes.both("already banned", "setban", r#"["127.0.0.1", "add"]"#);
    nodes.both("already banned subnet", "setban", r#"["127.0.0.0/24", "add", 10]"#);
    nodes.both("already banned then fraction", "setban", r#"["127.0.0.1", "add", 1.5]"#);
    nodes.both("unban inside a subnet", "setban", r#"["127.0.0.1", "remove"]"#);
    nodes.both("remove subnet", "setban", r#"["127.0.0.0/24", "remove"]"#);
    nodes.both("listbanned after remove", "listbanned", "[]");

    nodes.both("add /32", "setban", r#"["127.0.0.0/32", "add"]"#);
    nodes.both("add /24", "setban", r#"["127.0.0.0/24", "add"]"#);
    nodes.both("add one second", "setban", r#"["192.168.0.1", "add", 1]"#);
    nodes.both("add netmask", "setban", r#"["10.0.0.0/255.255.0.0", "add", 500]"#);
    nodes.both("add v6", "setban", r#"["2001:db8::1", "add", 1000]"#);
    nodes.both("add v6 subnet", "setban", r#"["2001:db8:1::/48", "add", 2000]"#);
    let until = now + 120;
    nodes.both("add absolute", "setban", &format!(r#"["192.168.0.2", "add", {until}, true]"#));
    nodes.both("add absolute zero", "setban", r#"["192.168.0.3", "add", 0, true]"#);
    nodes.both("listbanned", "listbanned", "[]");
    nodes.mock_at(now + 3);
    nodes.both("listbanned at +3", "listbanned", "[]");
    nodes.both("remove v6", "setban", r#"["2001:db8::1", "remove"]"#);
    nodes.both("cleardiscouraged", "cleardiscouraged", "[]");
    nodes.same_banlist("before the restart");

    nodes.restart();
    nodes.same_banlist("after the restart");
    nodes.mock_at(now + 3);
    nodes.both("listbanned after the restart", "listbanned", "[]");
    nodes.mock_at(now + 200);
    nodes.both("listbanned at +200", "listbanned", "[]");
    nodes.both("clearbanned", "clearbanned", "[]");
    nodes.both("listbanned cleared", "listbanned", "[]");
    nodes.same_banlist("after clearbanned");
    nodes.finish();
}
