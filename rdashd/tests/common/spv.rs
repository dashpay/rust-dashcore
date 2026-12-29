//! `-spv` against the pinned dashd: the dashd that serves an SPV client, and rdashd's command and
//! log lines for one.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use super::net::{Binary, NODE_ADDRESSES, Node};
use super::{
    RetainedHome, Running, datadir_arg, free_port, private_dir, rdashd, read, regtest, rpc,
    spawn_until_loaded, wait_until,
};

/// The testnet account-level key of key-wallet-manager's `TEST_MNEMONIC`, `m/44'/1'/0'`.
pub const TPUB: &str = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";

/// A regtest dashd with `blocks` blocks that serves compact filters.
pub fn filter_server(home: &RetainedHome, blocks: u32) -> Node {
    let filters = ["-blockfilterindex=1", "-peerblockfilters=1", "-peerbloomfilters=1"];
    let mut node = Node::new(&Binary::dashd(), home, 0, &filters);
    node.blocksonly = false;
    node.start_with(None, &[]);
    if blocks > 0 {
        node.generate(blocks);
    }
    node
}

/// Replaces `server`'s blocks from `height` on with five others, mined to another address.
pub fn reorg(server: &Node, height: i64) {
    server.invalidate(&server.block_hash(height));
    server.generate_to(5, NODE_ADDRESSES[1]);
}

/// `rdashd -spv` in `datadir`, its log with the client's events.
pub fn spv(home: &Path, datadir: &Path, extra: &[&str]) -> Command {
    regtest(home, datadir, &[&["-spv", "-debug=net", "-printtoconsole=0"], extra].concat())
}

/// `rdashd -testnet -spv` in `datadir`, with no peers.
pub fn idle_testnet(home: &Path, datadir: &Path, extra: &[&str]) -> Command {
    let (port, datadir) = (format!("-rpcport={}", free_port()), datadir_arg(datadir));
    let flags = [
        "-testnet",
        &datadir,
        "-spv",
        "-disablewallet=0",
        "-connect=0",
        "-printtoconsole=0",
        &port,
    ];
    rdashd(home, &[&flags, extra].concat())
}

/// `-connect` to `server`.
pub fn connect(server: &Node) -> String {
    format!("-connect=127.0.0.1:{}", server.p2p_port)
}

/// Waits until `log`, from byte `from` on, says that the client has all headers and filters up to
/// `height`.
pub fn wait_synced(log: &Path, from: usize, height: i64) {
    let done = format!("FiltersSyncComplete(tip={height})");
    wait_until(&done, || read(log).get(from..).is_some_and(|new| new.contains(&done)));
}

/// How long `log` is: the start of the next run's part.
pub fn end(log: &Path) -> usize {
    read(log).len()
}

/// A node on testnet, with its RPC.
pub struct Testnet {
    node: Running,
    port: u16,
    dir: PathBuf,
}

impl Testnet {
    /// Runs what `command` makes of the arguments.
    pub fn start(
        command: impl Fn(&Path, &Path, &[&str]) -> Command,
        home: &Path,
        datadir: &Path,
        extra: &[&str],
    ) -> Testnet {
        let (dir, port) = (datadir.join("testnet3"), free_port());
        let port_arg = format!("-rpcport={port}");
        let flags = [&[&*port_arg], extra].concat();
        let node = spawn_until_loaded(command(home, datadir, &flags), dir.join("debug.log"));
        Testnet {
            node,
            port,
            dir,
        }
    }

    fn call(&self, method: &str, params: &str) -> Value {
        let reply = rpc(self.port, &read(&self.dir.join(".cookie")), method, params);
        serde_json::from_str(&reply.body).unwrap_or_else(|e| panic!("{e}: {}", reply.body))
    }

    pub fn ok(&self, method: &str, params: &str) -> Value {
        let answer = self.call(method, params);
        assert!(answer["error"].is_null(), "{method} {params}: {answer}");
        answer["result"].clone()
    }

    pub fn err(&self, method: &str, params: &str) -> (i64, String) {
        let error = self.call(method, params)["error"].clone();
        let message = error["message"].as_str().unwrap_or_else(|| panic!("{method} {params}"));
        (error["code"].as_i64().unwrap(), message.to_owned())
    }

    pub fn stop(self) {
        self.ok("stop", "[]");
        assert_eq!(self.node.wait().status.code(), Some(0));
    }
}

/// An `importdescriptors` request for the addresses of [`TPUB`], used since `time`.
pub fn watched(node: &Testnet, time: &str) -> String {
    let text = format!("pkh({TPUB}/0/*)");
    let info = node.ok("getdescriptorinfo", &format!(r#"["{text}"]"#));
    let desc = &info["descriptor"];
    format!(r#"{{"desc": {desc}, "range": [0, 999], "timestamp": {time}}}"#)
}

/// A full node on testnet in `datadir`, with no peers.
pub fn full_testnet(home: &Path, datadir: &Path, extra: &[&str]) -> Command {
    let datadir = datadir_arg(datadir);
    let flags =
        ["-testnet", &datadir, "-disablewallet=0", "-connect=0", "-listen=0", "-printtoconsole=0"];
    rdashd(home, &[&flags, extra].concat())
}

/// Puts a testnet wallet "old", which may be as old as the chain, where `datadir` has its wallets.
/// A full node makes it. Returns its file.
pub fn old_wallet(home: &Path, datadir: &Path) -> PathBuf {
    let full = home.join("full");
    private_dir(&full);
    let node = Testnet::start(full_testnet, home, &full, &[]);
    node.ok("createwallet", r#"["old", true, true, "", false, true, false]"#);
    let made = node.ok("importdescriptors", &format!("[[{}]]", watched(&node, "0")));
    assert_eq!(made[0]["success"], serde_json::json!(true), "{made}");
    node.stop();
    let to = datadir.join("testnet3/wallets/old");
    std::fs::create_dir_all(&to).unwrap();
    std::fs::copy(full.join("testnet3/wallets/old/wallet.dat"), to.join("wallet.dat")).unwrap();
    to.join("wallet.dat")
}
