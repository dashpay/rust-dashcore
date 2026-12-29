//! DIFF-RPC for the mempool address index (IX2-9): `getaddressmempool` against dashd v24.0.7 on
//! fresh regtest nodes with `-addressindex`. dashd mines each block and rdashd is handed the same
//! block by `submitblock`: coinbases to a P2PKH address, to a P2SH address whose redeem script is
//! `OP_TRUE` and to the P2PKH address again. Both mempools then take the same four transactions
//! under the same mock times: a spend of the P2SH coinbase, a spend of the first P2PKH coinbase
//! paying both addresses, a spend of the second paying 20 outputs to a third address, and a spend
//! of a pool transaction's output. A block confirms them and empties the answer; its
//! `invalidateblock` returns them to both pools, which stamp the re-added entries with the same
//! mock time. On Linux, the pool's and the re-added entries' replies are compared byte for byte:
//! they hold entries with equal times, whose order is libstdc++'s `std::sort`. A restart without
//! the option answers Core's not-enabled error before any parameter error.
// Core: v24.0.2 src/rpc/node.cpp:328-467, :1248; src/txmempool.cpp:484-552, :744-746;
// src/validation.cpp:1272-1277
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::mine::{hex, parse_hex, txid};
use common::pair::{call, empty_warnings, exchange, field, node};
use common::{PATIENCE, RDASHD, Running, free_port, regtest_on, require_dashd, rpc};
use dash_args::univalue::SettingsValue as UniValue;

const INDEX: &str = "-addressindex";
const METHOD: &str = "getaddressmempool";

/// rpc_generate.py's regtest address of the generator point's key, and that key as WIF.
const GENERATOR: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";
const GENERATOR_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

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

    /// Both replies to `method(params)`, each through `keep`.
    fn compare(&mut self, name: &str, method: &str, params: &str, keep: fn(&[u8]) -> Vec<u8>) {
        let request = call(method, params);
        let request = &request;
        let [theirs, mine] = std::thread::scope(|scope| {
            let replies = self
                .ports
                .map(|port| scope.spawn(move || keep(&empty_warnings(&exchange(port, request)))));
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

    fn both(&mut self, name: &str, method: &str, params: &str) {
        self.compare(name, method, params, <[u8]>::to_vec);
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

    /// Both nodes' pools hold `n` transactions.
    fn pool_size(&self, n: usize) {
        for port in self.ports {
            let pool = Nodes::result(port, "getrawmempool", "[]");
            assert_eq!(pool.get_values().unwrap().len(), n, "port {port}: {}", pool.write());
        }
    }

    fn mock(&mut self, secs: u64) {
        self.both(&format!("setmocktime {secs}"), "setmocktime", &format!("[{secs}]"));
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

/// The addresses: the generator's P2PKH, the `OP_TRUE` P2SH and its script, the fan-out's P2PKH
/// and its script, and a P2PKH address with no history.
struct Addresses {
    pkh: String,
    pkh_script: String,
    sh: String,
    sh_script: String,
    fan: String,
    fan_script: String,
    unused: String,
}

impl Addresses {
    fn of(nodes: &Nodes) -> Addresses {
        let decoded = |script: &str, key: &str| {
            let decoded = nodes.on_core("decodescript", &format!(r#"["{script}"]"#));
            field(&decoded, key).get_str().unwrap().to_owned()
        };
        let script = |address: &str| {
            let info = nodes.on_core("validateaddress", &format!(r#"["{address}"]"#));
            field(&info, "scriptPubKey").get_str().unwrap().to_owned()
        };
        let sh = decoded("51", "p2sh");
        let fan_script = format!("76a914{}88ac", "22".repeat(20));
        Addresses {
            pkh: GENERATOR.to_owned(),
            pkh_script: script(GENERATOR),
            sh_script: script(&sh),
            sh,
            fan: decoded(&fan_script, "address"),
            fan_script,
            unused: decoded(&format!("76a914{}88ac", "11".repeat(20)), "address"),
        }
    }
}

fn addresses(list: &[&str]) -> String {
    let list: Vec<_> = list.iter().map(|a| format!(r#""{a}""#)).collect();
    format!(r#"[{{"addresses":[{}]}}]"#, list.join(","))
}

/// The address queries, each reply through `keep`.
fn queries(nodes: &mut Nodes, step: &str, a: &Addresses, keep: fn(&[u8]) -> Vec<u8>) {
    let (pkh, sh, fan, unused) = (&*a.pkh, &*a.sh, &*a.fan, &*a.unused);
    let cases = [
        ("spend and receive", addresses(&[pkh])),
        ("string", format!(r#"["{pkh}"]"#)),
        ("p2sh", addresses(&[sh])),
        ("two", addresses(&[pkh, sh])),
        ("two reversed", addresses(&[sh, pkh])),
        ("repeated", addresses(&[pkh, sh, pkh])),
        ("fan-out", addresses(&[fan])),
        ("all", addresses(&[fan, pkh, sh])),
        ("nothing in the pool", addresses(&[unused])),
        ("nothing and one", addresses(&[unused, sh])),
    ];
    for (name, params) in &cases {
        nodes.compare(&format!("{step}: {METHOD} {name}"), METHOD, params, keep);
    }
}

/// Every parameter error, and the shapes that answer without one.
fn parameter_errors(nodes: &mut Nodes, step: &str, a: &Addresses) {
    let pkh = &a.pkh;
    let cases = [
        ("no parameter", "[]".to_owned()),
        ("null", "[null]".to_owned()),
        ("number", "[1]".to_owned()),
        ("array", "[[]]".to_owned()),
        ("invalid string", r#"["x"]"#.to_owned()),
        ("no addresses", "[{}]".to_owned()),
        ("addresses not an array", format!(r#"[{{"addresses":"{pkh}"}}]"#)),
        ("number element", r#"[{"addresses":[1]}]"#.to_owned()),
        ("null element", r#"[{"addresses":[null]}]"#.to_owned()),
        ("invalid in object", format!(r#"[{{"addresses":["{pkh}","x"]}}]"#)),
        ("empty addresses", r#"[{"addresses":[]}]"#.to_owned()),
        ("two parameters", format!(r#"["{pkh}", 1]"#)),
    ];
    for (name, params) in &cases {
        nodes.both(&format!("{step}: {METHOD} {name}"), METHOD, params);
    }
}

#[test]
fn address_mempool_rpc_matches_dashd_v24() {
    let mut nodes = Nodes::start(&[INDEX]);
    nodes.both("help", "help", &format!(r#"["{METHOD}"]"#));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    nodes.mock(now);
    let a = Addresses::of(&nodes);

    // Heights 1 and 3 pay the P2PKH address and 2 the P2SH one; the tip is past their maturity.
    nodes.mine_to(1, &a.pkh);
    nodes.mine_to(1, &a.sh);
    nodes.mine_to(1, &a.pkh);
    nodes.on_core("generatetodescriptor", r#"[100, "raw(51)"]"#);
    nodes.sync();
    nodes.wait_synced(103);
    queries(&mut nodes, "empty pool", &a, <[u8]>::to_vec);
    parameter_errors(&mut nodes, "empty pool", &a);

    // The P2SH coinbase's spend enters first; the P2PKH spend and the fan-out a second later.
    let coin = 30_000_000_000;
    let (cb1, cb2, cb3) = (coinbase_at(&nodes, 1), coinbase_at(&nodes, 2), coinbase_at(&nodes, 3));
    let sh_spend = tx(&[(&cb2, 0, "0151")], &[(200_000_000, &a.pkh_script), (coin, &a.sh_script)]);
    let unsigned = tx(&[(&cb1, 0, "")], &[(100_000_000, &a.pkh_script), (coin, &a.sh_script)]);
    let pkh_spend = signed(&nodes, &unsigned, "[]");
    let fan = signed(&nodes, &tx(&[(&cb3, 0, "")], &[(1_000_000, &*a.fan_script); 20]), "[]");
    let parent = rpc_txid(&pkh_spend);
    let prevtx =
        format!(r#"[{{"txid":"{parent}","vout":0,"scriptPubKey":"{}","amount":1}}]"#, a.pkh_script);
    let unsigned = tx(&[(&parent, 0, "")], &[(90_000_000, &a.sh_script)]);
    let child = signed(&nodes, &unsigned, &prevtx);
    let submit = |nodes: &mut Nodes, name: &str, raw: &str| {
        let params = format!(r#"["{raw}", 0]"#);
        nodes.both(&format!("sendrawtransaction {name}"), "sendrawtransaction", &params);
    };
    submit(&mut nodes, "p2sh spend", &sh_spend);
    nodes.mock(now + 1);
    submit(&mut nodes, "p2pkh spend", &pkh_spend);
    submit(&mut nodes, "fan-out", &fan);
    submit(&mut nodes, "child of a pool transaction", &child);
    nodes.pool_size(4);
    let core_rows = nodes.on_core(METHOD, &addresses(&[&a.fan])).get_values().unwrap().len();
    assert_eq!(core_rows, 20, "the fan-out's rows");
    let spend = nodes.on_core(METHOD, &addresses(&[&a.pkh])).write();
    assert!(spend.contains(&format!(r#""prevtxid":"{cb1}","prevout":0"#)), "{spend}");
    assert!(spend.contains(&format!(r#""prevtxid":"{parent}","prevout":0"#)), "{spend}");
    #[cfg(target_os = "linux")]
    {
        queries(&mut nodes, "pool", &a, <[u8]>::to_vec);
    }
    parameter_errors(&mut nodes, "pool", &a);
    let ids = [&sh_spend, &pkh_spend, &fan, &child].map(|t| rpc_txid(t));

    // A block confirms them; its invalidation returns them to the pools.
    nodes.mine_to(1, &a.unused);
    nodes.wait_synced(104);
    nodes.pool_size(0);
    queries(&mut nodes, "confirmed", &a, <[u8]>::to_vec);
    let tip = nodes.on_core("getbestblockhash", "[]").write();
    nodes.mock(now + 2);
    nodes.both("invalidateblock", "invalidateblock", &format!("[{tip}]"));
    nodes.wait_synced(103);
    nodes.pool_size(4);
    let back = nodes.on_core(METHOD, &addresses(&[&a.pkh, &a.sh])).write();
    assert!(ids.iter().all(|id| back.contains(id.as_str())), "{back}");
    #[cfg(target_os = "linux")]
    {
        queries(&mut nodes, "re-added", &a, <[u8]>::to_vec);
    }

    nodes.restart(&[&format!("{INDEX}=0")]);
    nodes.both("off", METHOD, &addresses(&[&a.pkh]));
    parameter_errors(&mut nodes, "off", &a);
    nodes.finish();
}
