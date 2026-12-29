//! DIFF-RPC for the address index (IX2-8): `getaddressutxos`, `getaddressdeltas`,
//! `getaddressbalance`, `getaddresstxids` and `getindexinfo` against dashd v24.0.7 on fresh
//! regtest nodes with `-addressindex`. dashd mines each block and rdashd is handed the same block
//! by `submitblock`: coinbases to a P2PKH address and to a P2SH address whose redeem script is
//! `OP_TRUE`, one of them exactly at coinbase maturity and one below it, then a block spending
//! both, one of its transactions spending an output created earlier in the block to the same
//! address. The spending block is invalidated and reconsidered on both; a restart without the
//! option answers Core's not-enabled error, and a restart with it again catches up over the block
//! mined meanwhile. After another restart the spending block is invalidated and reconsidered once
//! more, with only `syncwithvalidationinterfacequeue` before the queries. On Linux, a final block
//! pays 20 outputs to the P2SH address in one transaction. The three final `getaddressutxos`
//! queries compare libstdc++'s ordering for equal heights.
// Core: v24.0.2 src/rpc/node.cpp:328-383, :468-800, :1205-1227; src/index/addressindex.cpp:49-115;
// src/init.cpp:2287-2292
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::mine::{hex, parse_hex, txid};
use common::pair::{call, empty_warnings, exchange, field, node};
use common::{PATIENCE, RDASHD, Running, free_port, regtest_on, require_dashd, rpc};
use dash_args::univalue::SettingsValue as UniValue;

const INDEX: &str = "-addressindex";

/// rpc_generate.py's regtest address of the generator point's key, and that key as WIF.
const GENERATOR: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";
const GENERATOR_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

const COMMANDS: [&str; 4] =
    ["getaddressutxos", "getaddressdeltas", "getaddressbalance", "getaddresstxids"];

/// dashd and rdashd without wallets on fresh regtest datadirs, each reply compared byte
/// for byte with warnings emptied, the two exchanges (each with its close watch) at once.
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

    fn core(&self) -> u16 {
        self.ports[0]
    }

    fn both(&mut self, name: &str, method: &str, params: &str) {
        let request = call(method, params);
        let request = &request;
        let [theirs, mine] = std::thread::scope(|scope| {
            let replies = self
                .ports
                .map(|port| scope.spawn(move || empty_warnings(&exchange(port, request))));
            replies.map(|reply| reply.join().unwrap())
        });
        if theirs != mine {
            self.failures.push(format!(
                "{name}:\n  dashd  {}\n  rdashd {}",
                theirs.escape_ascii(),
                mine.escape_ascii()
            ));
        }
    }

    /// `method(params)`'s `result` on the node at `port`; an error fails the test. Setup calls
    /// skip [`exchange`]'s close watch.
    fn result(port: u16, method: &str, params: &str) -> UniValue {
        let reply = rpc(port, "u:p", method, params);
        UniValue::read(reply.result().as_bytes()).unwrap_or_else(|| panic!("{}", reply.body))
    }

    fn on_core(&self, method: &str, params: &str) -> UniValue {
        Nodes::result(self.core(), method, params)
    }

    fn height(port: u16) -> u32 {
        Nodes::result(port, "getblockcount", "[]").write().parse().unwrap()
    }

    /// Every block dashd has above rdashd's tip, submitted to rdashd.
    fn sync(&self) {
        let ours = self.ports[1];
        for height in Nodes::height(ours) + 1..=Nodes::height(self.core()) {
            let hash = self.on_core("getblockhash", &format!("[{height}]")).write();
            let block = self.on_core("getblock", &format!("[{hash}, 0]")).write();
            let reply = Nodes::result(ours, "submitblock", &format!("[{block}]"));
            assert_eq!(reply.write(), "null", "submitblock {height}");
        }
        let tips = self.ports.map(|port| Nodes::result(port, "getbestblockhash", "[]").write());
        assert_eq!(tips[0], tips[1], "the nodes' tips");
    }

    /// `n` blocks mined by dashd to `address`, and the same blocks on rdashd.
    fn mine_to(&self, n: u32, address: &str) {
        self.on_core("generatetoaddress", &format!(r#"[{n}, "{address}"]"#));
        self.sync();
    }

    /// Both nodes' address index synced at `height`.
    fn wait_synced(&self, height: u32) {
        let want = format!(r#"{{"addressindex":{{"synced":true,"best_block_height":{height}}}}}"#);
        let end = Instant::now() + PATIENCE;
        for port in self.ports {
            loop {
                let info = Nodes::result(port, "getindexinfo", r#"["addressindex"]"#);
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

/// The addresses the chain pays: the generator's P2PKH, the `OP_TRUE` P2SH and its script, and a
/// P2PKH address with no history.
struct Addresses {
    pkh: String,
    sh: String,
    sh_script: String,
    unused: String,
}

impl Addresses {
    fn of(nodes: &Nodes) -> Addresses {
        let decoded = |script: &str, key: &str| {
            let decoded = nodes.on_core("decodescript", &format!(r#"["{script}"]"#));
            field(&decoded, key).get_str().unwrap().to_owned()
        };
        let sh = decoded("51", "p2sh");
        let unused = decoded(&format!("76a914{}88ac", "11".repeat(20)), "address");
        let info = nodes.on_core("validateaddress", &format!(r#"["{sh}"]"#));
        let sh_script = field(&info, "scriptPubKey").get_str().unwrap().to_owned();
        Addresses {
            pkh: GENERATOR.to_owned(),
            sh,
            sh_script,
            unused,
        }
    }
}

/// Each command over every parameter shape, and `getindexinfo`.
fn queries(nodes: &mut Nodes, step: &str, a: &Addresses) {
    let (pkh, sh, unused) = (&a.pkh, &a.sh, &a.unused);
    let two = format!(r#""addresses":["{pkh}","{sh}"]"#);
    let cases = [
        ("string", format!(r#"["{pkh}"]"#)),
        ("string p2sh", format!(r#"["{sh}"]"#)),
        ("one", format!(r#"[{{"addresses":["{pkh}"]}}]"#)),
        ("one p2sh", format!(r#"[{{"addresses":["{sh}"]}}]"#)),
        ("two", format!("[{{{two}}}]")),
        ("two reversed", format!(r#"[{{"addresses":["{sh}","{pkh}"]}}]"#)),
        ("start and end", format!(r#"[{{{two},"start":2,"end":103}}]"#)),
        ("one height", format!(r#"[{{{two},"start":3,"end":3}}]"#)),
        ("last height", format!(r#"[{{{two},"start":103,"end":103}}]"#)),
        ("start alone", format!(r#"[{{{two},"start":3}}]"#)),
        ("end alone", format!(r#"[{{{two},"end":3}}]"#)),
        ("start zero", format!(r#"[{{{two},"start":0,"end":3}}]"#)),
        ("negative", format!(r#"[{{{two},"start":-5,"end":-1}}]"#)),
        ("end below start", format!(r#"[{{{two},"start":5,"end":4}}]"#)),
        ("fraction", format!(r#"[{{{two},"start":1.5,"end":3}}]"#)),
        ("start string", format!(r#"[{{{two},"start":"1","end":3}}]"#)),
        ("invalid string", r#"["x"]"#.to_owned()),
        ("invalid in object", format!(r#"[{{"addresses":["{pkh}","x"]}}]"#)),
        ("no history", format!(r#"[{{"addresses":["{unused}"]}}]"#)),
        ("no history string", format!(r#"["{unused}"]"#)),
        ("addresses not an array", format!(r#"[{{"addresses":"{pkh}"}}]"#)),
        ("no addresses", "[{}]".to_owned()),
        ("empty addresses", r#"[{"addresses":[]}]"#.to_owned()),
        ("number element", r#"[{"addresses":[1]}]"#.to_owned()),
        ("number", "[1]".to_owned()),
        ("no parameter", "[]".to_owned()),
    ];
    for method in COMMANDS {
        for (name, params) in &cases {
            nodes.both(&format!("{step}: {method} {name}"), method, params);
        }
    }
    nodes.both(&format!("{step}: getindexinfo"), "getindexinfo", "[]");
    nodes.both(
        &format!("{step}: getindexinfo addressindex"),
        "getindexinfo",
        r#"["addressindex"]"#,
    );
}

/// The unspent outputs and balances of both addresses, after a reorganization.
fn balances(nodes: &mut Nodes, step: &str, a: &Addresses) {
    for params in [
        format!(r#"[{{"addresses":["{}","{}"]}}]"#, a.pkh, a.sh),
        format!(r#"["{}"]"#, a.pkh),
        format!(r#"["{}"]"#, a.sh),
    ] {
        for method in ["getaddressutxos", "getaddressbalance", "getaddresstxids"] {
            nodes.both(&format!("{step}: {method} {params}"), method, &params);
        }
    }
}

/// A version-1 transaction spending each `(txid as RPC shows it, vout, scriptSig hex)`, paying
/// each `(value, scriptPubKey hex)`.
fn tx(inputs: &[(&str, u32, &str)], outputs: &[(i64, &str)]) -> String {
    let mut tx = 1u32.to_le_bytes().to_vec();
    tx.push(u8::try_from(inputs.len()).unwrap());
    for (txid, vout, script_sig) in inputs {
        let mut prev = parse_hex(txid);
        prev.reverse();
        tx.extend(prev);
        tx.extend(vout.to_le_bytes());
        let script = parse_hex(script_sig);
        tx.push(u8::try_from(script.len()).unwrap());
        tx.extend(script);
        tx.extend(u32::MAX.to_le_bytes());
    }
    tx.push(u8::try_from(outputs.len()).unwrap());
    for (value, script) in outputs {
        tx.extend(value.to_le_bytes());
        let script = parse_hex(script);
        tx.push(u8::try_from(script.len()).unwrap());
        tx.extend(script);
    }
    tx.extend(0u32.to_le_bytes());
    hex(&tx)
}

/// `tx`'s txid as RPC shows it.
fn rpc_txid(tx: &str) -> String {
    let mut id = txid(&parse_hex(tx));
    id.reverse();
    hex(&id)
}

/// `unsigned` signed by dashd with the generator's key, `prevtxs` naming coins it can't look up.
fn signed(nodes: &Nodes, unsigned: &str, prevtxs: &str) -> String {
    let params = format!(r#"["{unsigned}", ["{GENERATOR_WIF}"], {prevtxs}]"#);
    let reply = nodes.on_core("signrawtransactionwithkey", &params);
    assert_eq!(field(&reply, "complete").write(), "true", "{}", reply.write());
    field(&reply, "hex").get_str().unwrap().to_owned()
}

/// The coinbase txid of the block at `height`.
fn coinbase_at(nodes: &Nodes, height: u32) -> String {
    let hash = nodes.on_core("getblockhash", &format!("[{height}]")).write();
    let block = nodes.on_core("getblock", &format!("[{hash}, 1]"));
    field(&block, "tx").get_values().unwrap()[0].get_str().unwrap().to_owned()
}

#[test]
fn address_index_rpcs_match_dashd_v24() {
    let mut nodes = Nodes::start(&[INDEX]);
    for method in COMMANDS {
        nodes.both(&format!("help {method}"), "help", &format!(r#"["{method}"]"#));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    nodes.both("setmocktime", "setmocktime", &format!("[{now}]"));
    let a = Addresses::of(&nodes);
    let p2pkh = nodes.on_core("validateaddress", &format!(r#"["{GENERATOR}"]"#));
    let p2pkh = field(&p2pkh, "scriptPubKey").get_str().unwrap().to_owned();

    // Heights 1 and 3 pay the P2PKH address and 2 the P2SH one; at tip 102 height 2 is exactly at
    // coinbase maturity and 3 is below it.
    nodes.mine_to(1, &a.pkh);
    nodes.mine_to(1, &a.sh);
    nodes.mine_to(1, &a.pkh);
    nodes.on_core("generatetodescriptor", r#"[99, "raw(51)"]"#);
    nodes.sync();
    nodes.wait_synced(102);
    queries(&mut nodes, "coinbases", &a);

    // Height 103 spends the P2PKH coinbase of height 1 (signed by dashd) and the P2SH coinbase of
    // height 2 (its redeem script pushed), and spends the first spend's P2PKH output again.
    let coin = 30_000_000_000;
    let (pkh_coinbase, sh_coinbase) = (coinbase_at(&nodes, 1), coinbase_at(&nodes, 2));
    let unsigned = tx(&[(&pkh_coinbase, 0, "")], &[(100_000_000, &p2pkh), (coin, &a.sh_script)]);
    let tx1 = signed(&nodes, &unsigned, "[]");
    let tx2 = tx(&[(&sh_coinbase, 0, "0151")], &[(200_000_000, &p2pkh), (coin, &a.sh_script)]);
    let prevtx = format!(
        r#"[{{"txid":"{}","vout":0,"scriptPubKey":"{p2pkh}","amount":1}}]"#,
        rpc_txid(&tx1)
    );
    let tx3 = signed(&nodes, &tx(&[(&rpc_txid(&tx1), 0, "")], &[(90_000_000, &p2pkh)]), &prevtx);
    let block =
        nodes.on_core("generateblock", &format!(r#"["{}", ["{tx1}", "{tx2}", "{tx3}"]]"#, a.pkh));
    let spends = field(&block, "hash").write();
    nodes.sync();
    nodes.wait_synced(103);
    queries(&mut nodes, "spends", &a);

    nodes.both("invalidateblock", "invalidateblock", &format!("[{spends}]"));
    nodes.wait_synced(102);
    balances(&mut nodes, "invalidated", &a);
    nodes.both("reconsiderblock", "reconsiderblock", &format!("[{spends}]"));
    nodes.wait_synced(103);
    balances(&mut nodes, "reconsidered", &a);

    nodes.restart(&["-addressindex=0"]);
    for method in COMMANDS {
        nodes.both(&format!("not enabled: {method}"), method, &format!(r#"["{}"]"#, a.pkh));
        nodes.both(&format!("not enabled, invalid: {method}"), method, r#"["x"]"#);
    }
    nodes.both("off: getindexinfo", "getindexinfo", "[]");
    nodes.both("off: getindexinfo addressindex", "getindexinfo", r#"["addressindex"]"#);
    nodes.mine_to(1, &a.sh);

    nodes.restart(&[INDEX]);
    nodes.wait_synced(104);
    queries(&mut nodes, "caught up", &a);

    // After a clean stop the index's database holds the spends, and no block follows them off.
    nodes.restart(&[INDEX]);
    nodes.wait_synced(104);
    nodes.both("restarted: invalidateblock", "invalidateblock", &format!("[{spends}]"));
    let sync = "syncwithvalidationinterfacequeue";
    nodes.both("restarted: sync", sync, "[]");
    balances(&mut nodes, "restarted, invalidated", &a);
    nodes.both("restarted: getindexinfo", "getindexinfo", r#"["addressindex"]"#);
    nodes.both("restarted: reconsiderblock", "reconsiderblock", &format!("[{spends}]"));
    nodes.both("restarted: sync again", sync, "[]");
    balances(&mut nodes, "restarted, reconsidered", &a);

    #[cfg(target_os = "linux")]
    {
        let many = [(1_000_000, a.sh_script.as_str()); 20];
        let fan = tx(&[(&coinbase_at(&nodes, 4), 0, "")], &many);
        nodes.on_core("generateblock", &format!(r#"["{}", ["{fan}"]]"#, a.pkh));
        nodes.sync();
        nodes.wait_synced(105);
        for (name, params) in [
            ("p2sh", format!(r#"["{}"]"#, a.sh)),
            ("p2sh and p2pkh", format!(r#"[{{"addresses":["{}","{}"]}}]"#, a.sh, a.pkh)),
            ("p2pkh and p2sh", format!(r#"[{{"addresses":["{}","{}"]}}]"#, a.pkh, a.sh)),
        ] {
            nodes.both(&format!("one height: getaddressutxos {name}"), "getaddressutxos", &params);
        }
    }
    nodes.finish();
}
