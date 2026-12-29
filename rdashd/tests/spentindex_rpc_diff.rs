//! DIFF-RPC for the spent index (IX2-5): `getspentinfo`, the spent fields of `getrawtransaction`,
//! `getrawtransactionmulti` and `getspecialtxes`, and `getindexinfo`, against dashd v24.0.7 on
//! fresh regtest nodes with `-spentindex` (and the default `-txindex`). dashd mines each block and
//! rdashd is handed the same block by `submitblock`: coinbases to a P2PKH address and to a P2SH
//! address whose redeem script is `OP_TRUE`, the first special coinbase at DIP3's height 432 to
//! the P2PKH address, then a block spending all three, one of its transactions spending an
//! output created earlier in the block. A last spend, of a P2SH output of that block, is
//! submitted to both mempools. The spending block is invalidated and reconsidered on both; a
//! restart without the option answers Core's not-enabled error and prints no spent fields, and a
//! restart with it again catches up over the block mined meanwhile. The spending block is then
//! invalidated once more and replaced by a block spending the P2PKH coinbase again, whose
//! conflict drops the first spend and its descendants from both pools, so each index's own
//! rewind answers for the outputs the invalidated block created and spent.
// Core: v24.0.2 src/rpc/node.cpp:805-891, :1205-1227; src/rpc/rawtransaction.cpp:75-167;
// src/core_write.cpp:180-362; src/index/spentindex.cpp:61-163; src/init.cpp:2301-2306;
// v24.0.3 src/rpc/blockchain.cpp:2482-2557
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::mine::{hex, parse_hex, txid};
use common::pair::{call, empty_warnings, exchange, field, node};
use common::{PATIENCE, RDASHD, Running, free_port, regtest_on, require_dashd, rpc};
use dash_args::univalue::SettingsValue as UniValue;

const INDEX: &str = "-spentindex";

/// rpc_generate.py's regtest address of the generator point's key, and that key as WIF.
const GENERATOR: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";
const GENERATOR_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

/// Regtest's DIP3 height: its coinbases from here on are special transactions.
const DIP3: u32 = 432;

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

    /// Both nodes' spent index synced at `height`.
    fn wait_synced(&self, height: u32) {
        let want = format!(r#"{{"spentindex":{{"synced":true,"best_block_height":{height}}}}}"#);
        let end = Instant::now() + PATIENCE;
        for port in self.ports {
            loop {
                let info = Nodes::result(port, "getindexinfo", r#"["spentindex"]"#);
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

fn block_hash(nodes: &Nodes, height: u32) -> String {
    nodes.on_core("getblockhash", &format!("[{height}]")).get_str().unwrap().to_owned()
}

/// The coinbase txid of the block at `height`.
fn coinbase_at(nodes: &Nodes, height: u32) -> String {
    let block = nodes.on_core("getblock", &format!(r#"["{}", 1]"#, block_hash(nodes, height)));
    field(&block, "tx").get_values().unwrap()[0].get_str().unwrap().to_owned()
}

/// The chain's transactions the queries name.
struct Txs {
    /// The coinbases of heights 1 (P2PKH), 2 (P2SH) and DIP3's (P2PKH, special).
    coinbases: [String; 3],
    /// The spending block's transactions: the P2PKH coinbase's spend, the P2SH coinbase's, the
    /// spend of the first one's output 0, and the special coinbase's spend.
    spends: [String; 4],
    /// The spending block's own coinbase.
    last_coinbase: String,
    /// The mempool's spend of the first spend's output 1.
    pooled: String,
    /// The spending block's hash and the special coinbase's block hash.
    block: String,
    special_block: String,
}

fn info(txid: &str, index: i64) -> String {
    format!(r#"[{{"txid":"{txid}","index":{index}}}]"#)
}

/// `getspentinfo` for each output of interest.
fn spent_infos(nodes: &mut Nodes, step: &str, t: &Txs) {
    let [cb1, cb2, cb3] = &t.coinbases;
    let [s1, s2, s3, s4] = &t.spends;
    let cases = [
        ("p2pkh coinbase", info(cb1, 0)),
        ("p2sh coinbase", info(cb2, 0)),
        ("special coinbase", info(cb3, 0)),
        ("spent in its block", info(s1, 0)),
        ("spent in the mempool", info(s1, 1)),
        ("unspent", info(s3, 0)),
        ("unspent p2sh", info(s2, 1)),
        ("unspent special spend", info(s4, 0)),
        ("unspent coinbase", info(&t.last_coinbase, 0)),
        ("no such output", info(cb1, 9)),
        ("mempool output", info(&t.pooled, 0)),
    ];
    for (name, params) in &cases {
        nodes.both(&format!("{step}: getspentinfo {name}"), "getspentinfo", params);
    }
}

/// The verbose transaction RPCs over the spending block, the mempool spend and the coinbases.
fn transactions(nodes: &mut Nodes, step: &str, t: &Txs) {
    let [cb1, _, cb3] = &t.coinbases;
    let [s1, s2, s3, s4] = &t.spends;
    let block = &t.block;
    for (name, params) in [
        ("first spend", format!(r#"["{s1}", 1]"#)),
        ("first spend, verbosity 2", format!(r#"["{s1}", 2]"#)),
        ("first spend in its block", format!(r#"["{s1}", true, "{block}"]"#)),
        ("p2sh spend", format!(r#"["{s2}", 1]"#)),
        ("second-level spend", format!(r#"["{s3}", 2]"#)),
        ("special spend", format!(r#"["{s4}", 1]"#)),
        ("mempool spend", format!(r#"["{}", 1]"#, t.pooled)),
        ("mempool spend, verbosity 2", format!(r#"["{}", 2]"#, t.pooled)),
        ("p2pkh coinbase", format!(r#"["{cb1}", 1]"#)),
        ("special coinbase", format!(r#"["{cb3}", 2]"#)),
        ("last coinbase", format!(r#"["{}", 1]"#, t.last_coinbase)),
        ("hex", format!(r#"["{s1}", 0]"#)),
    ] {
        nodes.both(&format!("{step}: getrawtransaction {name}"), "getrawtransaction", &params);
    }
    let zero = "0".repeat(64);
    let multi =
        format!(r#"[{{"{zero}":["{s1}","{}","{cb3}"],"{block}":["{s2}","{s4}"]}}, 1]"#, t.pooled);
    nodes.both(&format!("{step}: getrawtransactionmulti"), "getrawtransactionmulti", &multi);
    for (name, hash) in [("dip3", &t.special_block), ("spending", block)] {
        for params in [format!(r#"["{hash}", -1, 10, 0, 2]"#), format!(r#"["{hash}", 5, 1, 0, 2]"#)]
        {
            nodes.both(
                &format!("{step}: getspecialtxes {name} {params}"),
                "getspecialtxes",
                &params,
            );
        }
    }
}

fn index_info(nodes: &mut Nodes, step: &str) {
    nodes.both(&format!("{step}: getindexinfo"), "getindexinfo", "[]");
    nodes.both(&format!("{step}: getindexinfo spentindex"), "getindexinfo", r#"["spentindex"]"#);
}

/// Every parameter error, in Core's order, and the not-enabled check after them.
fn parameter_errors(nodes: &mut Nodes, step: &str, t: &Txs) {
    let cb = &t.coinbases[0];
    let cases = [
        ("no parameter", "[]".to_owned()),
        ("null", "[null]".to_owned()),
        ("string", format!(r#"["{cb}"]"#)),
        ("number", "[1]".to_owned()),
        ("array", "[[]]".to_owned()),
        ("empty object", "[{}]".to_owned()),
        ("no index", format!(r#"[{{"txid":"{cb}"}}]"#)),
        ("no txid", r#"[{"index":0}]"#.to_owned()),
        ("number txid", r#"[{"txid":1,"index":0}]"#.to_owned()),
        ("string index", format!(r#"[{{"txid":"{cb}","index":"0"}}]"#)),
        ("bool index", format!(r#"[{{"txid":"{cb}","index":true}}]"#)),
        ("short txid", r#"[{"txid":"00","index":0}]"#.to_owned()),
        ("non-hex txid", format!(r#"[{{"txid":"{}","index":0}}]"#, "z".repeat(64))),
        ("fraction", format!(r#"[{{"txid":"{cb}","index":1.5}}]"#)),
        ("exponent", format!(r#"[{{"txid":"{cb}","index":1e1}}]"#)),
        ("too large", format!(r#"[{{"txid":"{cb}","index":4294967296}}]"#)),
        ("int max", format!(r#"[{{"txid":"{cb}","index":2147483647}}]"#)),
        ("negative", format!(r#"[{{"txid":"{cb}","index":-1}}]"#)),
        ("bad txid and negative", r#"[{"txid":"00","index":-1}]"#.to_owned()),
        ("extra member", format!(r#"[{{"txid":"{cb}","index":0,"x":1}}]"#)),
        ("two parameters", format!(r#"[{{"txid":"{cb}","index":0}}, 1]"#)),
    ];
    for (name, params) in &cases {
        nodes.both(&format!("{step}: getspentinfo {name}"), "getspentinfo", params);
    }
}

#[test]
fn spent_index_rpcs_match_dashd_v24() {
    let mut nodes = Nodes::start(&[INDEX]);
    nodes.both("help getspentinfo", "help", r#"["getspentinfo"]"#);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    nodes.both("setmocktime", "setmocktime", &format!("[{now}]"));
    let decoded = nodes.on_core("decodescript", r#"["51"]"#);
    let sh = field(&decoded, "p2sh").get_str().unwrap().to_owned();
    let script = |address: &str| {
        let valid = nodes.on_core("validateaddress", &format!(r#"["{address}"]"#));
        field(&valid, "scriptPubKey").get_str().unwrap().to_owned()
    };
    let (sh_script, p2pkh) = (script(&sh), script(GENERATOR));

    // Heights 1 and DIP3's pay the P2PKH address and 2 the P2SH one; the tip is past DIP3's
    // coinbase maturity.
    nodes.mine_to(1, GENERATOR);
    nodes.mine_to(1, &sh);
    nodes.on_core("generatetodescriptor", &format!(r#"[{}, "raw(51)"]"#, DIP3 - 3));
    nodes.mine_to(1, GENERATOR);
    nodes.on_core("generatetodescriptor", r#"[100, "raw(51)"]"#);
    nodes.sync();
    let tip = DIP3 + 100;
    nodes.wait_synced(tip);
    let coinbases = [coinbase_at(&nodes, 1), coinbase_at(&nodes, 2), coinbase_at(&nodes, DIP3)];
    let special_block = block_hash(&nodes, DIP3);
    let [cb1, cb2, cb3] = &coinbases;
    nodes.both("unspent: getspentinfo", "getspentinfo", &info(cb1, 0));

    // The next block spends the P2PKH coinbase (signed by dashd), the P2SH coinbase (its redeem
    // script pushed), the first spend's output 0 and the special coinbase.
    let coin = 30_000_000_000;
    let unsigned = tx(&[(cb1, 0, "")], &[(100_000_000, &p2pkh), (coin, &sh_script)]);
    let s1 = signed(&nodes, &unsigned, "[]");
    let s2 = tx(&[(cb2, 0, "0151")], &[(200_000_000, &p2pkh), (coin, &sh_script)]);
    let prevtx =
        format!(r#"[{{"txid":"{}","vout":0,"scriptPubKey":"{p2pkh}","amount":1}}]"#, rpc_txid(&s1));
    let s3 = signed(&nodes, &tx(&[(&rpc_txid(&s1), 0, "")], &[(90_000_000, &p2pkh)]), &prevtx);
    let s4 = signed(&nodes, &tx(&[(cb3, 0, "")], &[(50_000_000, &sh_script)]), "[]");
    let raw = [&s1, &s2, &s3, &s4].map(|t| format!(r#""{t}""#)).join(",");
    let mined = nodes.on_core("generateblock", &format!(r#"["{GENERATOR}", [{raw}]]"#));
    let block = field(&mined, "hash").get_str().unwrap().to_owned();
    nodes.sync();
    nodes.wait_synced(tip + 1);

    // The mempool spends the first spend's P2SH output.
    let pooled = tx(&[(&rpc_txid(&s1), 1, "0151")], &[(coin - 100_000, &p2pkh)]);
    nodes.both("sendrawtransaction", "sendrawtransaction", &format!(r#"["{pooled}"]"#));
    let t = Txs {
        coinbases: coinbases.clone(),
        spends: [&s1, &s2, &s3, &s4].map(|t| rpc_txid(t)),
        last_coinbase: coinbase_at(&nodes, tip + 1),
        pooled: rpc_txid(&pooled),
        block: block.clone(),
        special_block,
    };
    let core_reply = |method: &str, params: String| nodes.on_core(method, &params).write();
    let s1 = &t.spends[0];
    let pooled_spend = format!(r#"{{"txid":"{}","index":0,"height":-1}}"#, t.pooled);
    assert_eq!(core_reply("getspentinfo", info(s1, 1)), pooled_spend);
    assert!(core_reply("getrawtransaction", format!(r#"["{s1}", 1]"#)).contains("spentTxId"));
    let pooled_json = core_reply("getrawtransaction", format!(r#"["{}", 1]"#, t.pooled));
    assert!(pooled_json.contains(r#""valueSat":30000000000,"address""#), "{pooled_json}");
    let special = format!(r#"["{}", 5, 1, 0, 2]"#, t.special_block);
    assert!(core_reply("getspecialtxes", special).contains("spentHeight"));
    parameter_errors(&mut nodes, "spent", &t);
    spent_infos(&mut nodes, "spent", &t);
    transactions(&mut nodes, "spent", &t);
    index_info(&mut nodes, "spent");

    // The block's spends return to the mempool, which answers with height -1.
    nodes.both("invalidateblock", "invalidateblock", &format!(r#"["{block}"]"#));
    nodes.wait_synced(tip);
    let height = |reply: UniValue| field(&reply, "height").write();
    assert_eq!(height(nodes.on_core("getspentinfo", &info(&t.coinbases[0], 0))), "-1");
    spent_infos(&mut nodes, "invalidated", &t);
    for txid in &t.spends {
        nodes.both(
            "invalidated: getrawtransaction",
            "getrawtransaction",
            &format!(r#"["{txid}", 1]"#),
        );
    }
    nodes.both("reconsiderblock", "reconsiderblock", &format!(r#"["{block}"]"#));
    nodes.wait_synced(tip + 1);
    spent_infos(&mut nodes, "reconsidered", &t);

    nodes.restart(&[&format!("{INDEX}=0")]);
    parameter_errors(&mut nodes, "off", &t);
    nodes.both("off: getspentinfo", "getspentinfo", &info(cb1, 0));
    transactions(&mut nodes, "off", &t);
    index_info(&mut nodes, "off");
    nodes.mine_to(1, &sh);

    nodes.restart(&[INDEX]);
    nodes.wait_synced(tip + 2);
    spent_infos(&mut nodes, "caught up", &t);
    transactions(&mut nodes, "caught up", &t);
    index_info(&mut nodes, "caught up");

    // Invalidated again and replaced by a block whose own spend of the P2PKH coinbase conflicts
    // with the first spend, so the pools drop it and its descendants: for the outputs the
    // invalidated block created and spent, each index's rewind answers alone.
    nodes.both("rewound: invalidateblock", "invalidateblock", &format!(r#"["{block}"]"#));
    nodes.wait_synced(tip);
    let conflict = signed(&nodes, &tx(&[(cb1, 0, "")], &[(100_000_000, &p2pkh)]), "[]");
    nodes.on_core("generateblock", &format!(r#"["{GENERATOR}", ["{conflict}"]]"#));
    nodes.sync();
    nodes.wait_synced(tip + 1);
    let [s1, _, s3, _] = &t.spends;
    let pool = nodes.on_core("getrawmempool", "[]").write();
    assert!(!pool.contains(s1.as_str()) && !pool.contains(s3.as_str()), "{pool}");
    let rewound = rpc(nodes.core(), "u:p", "getspentinfo", &info(s1, 0));
    assert!(rewound.body.contains("Unable to get spent info"), "{}", rewound.body);
    for (name, params) in [
        ("spent in the invalidated block", info(s1, 0)),
        ("spent by a dropped pool spend", info(s1, 1)),
        ("spent by the conflict", info(cb1, 0)),
    ] {
        nodes.both(&format!("rewound: getspentinfo {name}"), "getspentinfo", &params);
    }
    spent_infos(&mut nodes, "rewound", &t);
    for txid in [s1, cb1] {
        let params = format!(r#"["{txid}", 1]"#);
        nodes.both("rewound: getrawtransaction", "getrawtransaction", &params);
    }
    nodes.finish();
}
