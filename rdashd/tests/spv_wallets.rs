//! The wallets of `rdashd -spv` against those of the pinned regtest `dashd`: the same keys in both,
//! and the same answers.
#![cfg(unix)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr as _;

use common::net::{Binary, NODE_ADDRESSES, Node, json_str};
use common::spv::*;
use common::*;
use key_wallet::bip32::{DerivationPath, ExtendedPrivKey};
use key_wallet::{Mnemonic, Network};
use serde_json::{Value, json};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon about";
const NO_WALLET_MSG: &str = "No wallet is loaded. Load a wallet using loadwallet or create a new \
    one with createwallet. (Note: A default wallet is no longer automatically created)";
/// The wallet with the keys, and the one that only watches them.
const WALLETS: [&str; 2] = ["keys", "watch"];

const KEYPOOL: &str = "-keypool=20";
/// As in Core's own tests: a busy disk can take longer over a sync than a call may wait.
const NO_SYNC: &str = "-unsafesqlitesync";

type Answer = Result<Value, (i64, String)>;

/// A node of either kind.
#[derive(Clone, Copy)]
struct Side<'a> {
    port: u16,
    datadir: &'a Path,
}

fn ours(node: &RpcNode) -> Side<'_> {
    Side {
        port: node.port,
        datadir: &node.datadir,
    }
}

fn theirs(server: &Node) -> Side<'_> {
    Side {
        port: server.rpc_port,
        datadir: &server.datadir,
    }
}

impl Side<'_> {
    fn at(&self, path: &str, method: &str, params: &str) -> Answer {
        let body = format!(r#"{{"method":"{method}","params":{params},"id":1}}"#);
        let reply = post(self.port, path, Some(&cookie(self.datadir)), &body);
        let answer: Value = serde_json::from_str(&reply.body)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {} {}", reply.status, reply.body));
        let error = &answer["error"];
        match error.is_null() {
            true => Ok(answer["result"].clone()),
            false => Err((
                error["code"].as_i64().unwrap(),
                error["message"].as_str().unwrap().to_owned(),
            )),
        }
    }

    fn ask(&self, method: &str, params: &str) -> Answer {
        self.at("/", method, params)
    }

    fn ok(&self, method: &str, params: &str) -> Value {
        self.ask(method, params).unwrap_or_else(|e| panic!("{method} {params}: {e:?}"))
    }

    fn err(&self, method: &str, params: &str) -> (i64, String) {
        self.ask(method, params).expect_err(&format!("{method} {params}"))
    }

    fn ask_wallet(&self, wallet: &str, method: &str, params: &str) -> Answer {
        self.at(&format!("/wallet/{wallet}"), method, params)
    }

    fn wallet(&self, wallet: &str, method: &str, params: &str) -> Value {
        self.ask_wallet(wallet, method, params)
            .unwrap_or_else(|e| panic!("{wallet}: {method} {params}: {e:?}"))
    }

    /// Makes [`WALLETS`], whose keys may be as old as the chain.
    fn add_wallets(&self) {
        let account = account_key();
        for (name, is_watching, key) in
            [(WALLETS[0], false, account.as_str()), (WALLETS[1], true, TPUB)]
        {
            self.add_blank_wallet(name, is_watching);
            self.import_account(name, key);
        }
    }

    fn add_blank_wallet(&self, name: &str, is_watching: bool) {
        self.ok("createwallet", &format!(r#"["{name}",{is_watching},true,"",false,true,true]"#));
    }

    fn import_account(&self, name: &str, key: &str) {
        let requests: Vec<Value> = [0, 1]
            .iter()
            .map(|change| {
                let text = format!("pkh({key}/{change}/*)");
                let info = self.ok("getdescriptorinfo", &format!("[{}]", json_str(&text)));
                let sum = info["checksum"].as_str().unwrap();
                json!({
                    "desc": format!("{text}#{sum}"), "active": true, "internal": *change == 1,
                    "range": [0, 50], "timestamp": 0,
                })
            })
            .collect();
        let params = Value::from(vec![Value::from(requests)]).to_string();
        for item in self.wallet(name, "importdescriptors", &params).as_array().unwrap() {
            assert_eq!(item["success"], json!(true), "{name}: {item}");
        }
    }
}

fn master() -> ExtendedPrivKey {
    let seed = Mnemonic::from_phrase(MNEMONIC).unwrap().to_seed("");
    ExtendedPrivKey::new_master(Network::Regtest, &*seed).unwrap()
}

/// The secret key of [`TPUB`].
fn account_key() -> String {
    master().derive_priv(&DerivationPath::from_str("m/44'/1'/0'").unwrap()).unwrap().to_string()
}

fn derive_wif(change: u32, index: u32) -> String {
    let path = DerivationPath::from_str(&format!("m/44'/1'/0'/{change}/{index}")).unwrap();
    master().derive_priv(&path).unwrap().to_priv().to_wif()
}

fn derive_address(node: Side<'_>, change: u32, index: u32) -> String {
    let info = node.ok("getdescriptorinfo", &format!(r#"["pkh({TPUB}/{change}/*)"]"#));
    let params = format!("[{}, [{index},{index}]]", info["descriptor"]);
    node.ok("deriveaddresses", &params)[0].as_str().unwrap().to_owned()
}

fn mutate_p2pkh_sig(tx_hex: &str) -> String {
    use dash_consensus::CoreSerialize as _;
    use dash_consensus::primitives::{Transaction, TxIn, decode_tx_exact};

    let raw: Vec<u8> = (0..tx_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&tx_hex[i..i + 2], 16).unwrap())
        .collect();
    let tx = decode_tx_exact(&raw).unwrap().into_value();
    let mut inputs = tx.inputs().to_vec();
    let mut sig = inputs[0].script_sig().as_bytes().to_vec();
    assert_eq!(sig[1], 0x30, "DER sequence");
    assert_eq!(sig[3], 0x02, "DER integer R");
    let r_len = usize::from(sig[4]);
    sig[5 + r_len - 1] ^= 0x01;
    inputs[0] = TxIn::new(inputs[0].prevout(), sig.into(), inputs[0].sequence());
    let mutated = Transaction::new(
        tx.version(),
        tx.tx_type(),
        inputs,
        tx.outputs().to_vec(),
        tx.lock_time(),
        tx.extra_payload().to_vec(),
    );
    mutated.core_serialize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Waits until the node has the chain up to `height`, and every wallet has looked at all of it.
fn wait_spv_synced(node: Side<'_>, height: i64) {
    wait_until(&format!("spv synced to {height}"), || {
        let info = node.ok("getspvinfo", "[]");
        info["synced"] == json!(true)
            && info["headers"] == json!(height)
            && info["filters_committed"] == json!(height)
            && info["wallet_synced_height"] == json!(height)
    });
}

fn wallet_server(home: &RetainedHome, blocks: u32) -> Node {
    let flags = [
        "-blockfilterindex=1",
        "-peerblockfilters=1",
        "-peerbloomfilters=1",
        "-disablewallet=0",
        KEYPOOL,
    ];
    let mut server = Node::new(&Binary::dashd(), home, 0, &flags);
    server.blocksonly = false;
    server.start_with(None, &[]);
    server.generate(blocks);
    server
}

fn txids(list: &Value) -> BTreeSet<String> {
    list.as_array().unwrap().iter().map(|e| e["txid"].as_str().unwrap().to_owned()).collect()
}

/// `value` without the times at which this node heard of a transaction and without its ancestors in
/// the mempool, which only a full node has, and with a list of coins or transactions in one order:
/// the light client may bring a later block first.
fn comparable(value: Value) -> Value {
    match value {
        Value::Array(list) => {
            let mut list: Vec<Value> = list.into_iter().map(comparable).collect();
            if list.first().is_some_and(|one| one.get("txid").is_some()) {
                list.sort_by_key(Value::to_string);
            }
            list.into()
        }
        Value::Object(map) => {
            const LEFT_OUT: [&str; 5] =
                ["time", "timereceived", "ancestorcount", "ancestorsize", "ancestorfees"];
            let kept = map.into_iter().filter(|(k, _)| !LEFT_OUT.contains(&&**k));
            Value::Object(kept.map(|(k, v)| (k, comparable(v))).collect())
        }
        other => other,
    }
}

/// Both nodes answer the same for both wallets.
#[track_caller]
fn assert_same(node: Side<'_>, server: Side<'_>) {
    for wallet in WALLETS {
        let same = |method: &str, params: &str| {
            let ours = comparable(node.wallet(wallet, method, params));
            assert_eq!(
                ours,
                comparable(server.wallet(wallet, method, params)),
                "{wallet}: {method} {params}"
            );
            ours
        };
        same("getwalletinfo", "[]");
        same("getbalances", "[]");
        same("getbalance", r#"["*", 2, true, true]"#);
        same("listunspent", r#"[0, 9999999, [], true, {"include_immature_coinbase": true}]"#);
        same("listaddressgroupings", "[]");
        same("listreceivedbyaddress", "[0, false, true, true]");
        for txid in txids(&same("listtransactions", r#"["*", 1000, 0, true]"#)) {
            same("gettransaction", &format!(r#"["{txid}", true, true]"#));
        }
    }
}

/// The wallets of both nodes from an import into a synced node over the payments, the wallet's own
/// spending and a restart, with what `sendrawtransaction` refuses on the way.
#[test]
fn the_wallets_of_a_light_client_are_those_of_a_node() {
    let home = RetainedHome::new("spv-wallets-");
    let mut server = wallet_server(&home, 5);
    let conn = connect(&server);
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let start = || {
        let args = ["-spv", "-debug=net", "-fallbackfee=0.0001", KEYPOOL, NO_SYNC, &conn];
        RpcNode::start(home.path(), &datadir, &args)
    };
    let node = start();
    wait_until("spv synced to 5", || ours(&node).ok("getblockcount", "[]") == json!(5));

    // The coinbase of block 6 is there before the wallets are.
    let recv0 = derive_address(ours(&node), 0, 0);
    let change0 = derive_address(ours(&node), 1, 0);
    server.generate_to(1, &recv0);
    server.generate_to(5, NODE_ADDRESSES[0]);
    wait_until("spv synced to 11", || ours(&node).ok("getblockcount", "[]") == json!(11));
    ours(&node).add_wallets();
    theirs(&server).add_wallets();
    assert_eq!(ours(&node).ok("listwallets", "[]"), json!(WALLETS));
    wait_spv_synced(ours(&node), 11);
    assert_same(ours(&node), theirs(&server));
    let rescan = ours(&node).wallet("keys", "rescanblockchain", "[3]");
    assert_eq!(rescan, json!({"start_height": 3, "stop_height": null}));
    assert_eq!(ours(&node).wallet("keys", "abortrescan", "[]"), json!(false));
    wait_until("the rescan has ended", || {
        ours(&node).wallet("keys", "getwalletinfo", "[]")["scanning"] == json!(false)
    });
    assert_same(ours(&node), theirs(&server));

    server.generate_to(95, NODE_ADDRESSES[0]);
    wait_spv_synced(ours(&node), 106);
    assert_same(ours(&node), theirs(&server));

    // Spend the coinbase with change: 0.001 of it is the fee.
    let coin = ours(&node).wallet("keys", "listunspent", "[]")[0].clone();
    let (txid, value) = (coin["txid"].as_str().unwrap(), coin["amount"].as_f64().unwrap());
    let change = ((value - 30.001) * 1e8).round() / 1e8;
    let input = format!(r#"{{"txid":"{txid}","vout":0}}"#);
    let make = |inputs: &str, outputs: &str| {
        let raw =
            theirs(&server).ok("createrawtransaction", &format!("[[{inputs}],{{{outputs}}}]"));
        raw.as_str().unwrap().to_owned()
    };
    let sign = |raw: &str| {
        let params = format!(r#"["{raw}",["{}"]]"#, derive_wif(0, 0));
        let signed = theirs(&server).ok("signrawtransactionwithkey", &params);
        signed["hex"].as_str().unwrap().to_owned()
    };
    let to = NODE_ADDRESSES[0];
    let outputs = format!(r#""{to}":30,"{change0}":{change}"#);
    let unsigned = make(&input, &outputs);
    let signed = sign(&unsigned);
    let over = sign(&make(&input, &format!(r#""{to}":{}"#, ((value + 1.0) * 1e8).round() / 1e8)));
    let same_error = |label: &str, params: &str| {
        let theirs = theirs(&server).err("sendrawtransaction", params);
        assert_eq!(ours(&node).err("sendrawtransaction", params), theirs, "{label}");
    };
    let before = ours(&node).wallet("keys", "getbalances", "[]");
    same_error("unsigned", &format!(r#"["{unsigned}"]"#));
    same_error("unsigned, any fee", &format!(r#"["{unsigned}",0]"#));
    same_error("unsigned, tiny fee", &format!(r#"["{unsigned}",0.00000001]"#));
    same_error("changed signature", &format!(r#"["{}"]"#, mutate_p2pkh_sig(&signed)));
    let twice = make(&format!("{input},{input}"), &outputs);
    same_error("repeated input", &format!(r#"["{twice}"]"#));
    same_error("outputs exceed inputs", &format!(r#"["{over}"]"#));
    assert_eq!(ours(&node).wallet("keys", "getbalances", "[]"), before);

    let sent = ours(&node).ok("sendrawtransaction", &format!(r#"["{signed}"]"#));
    let has = |side: Side<'_>, sent: &Value| {
        side.ask_wallet("keys", "gettransaction", &format!("[{sent}]")).is_ok()
    };
    let is_in_both = |sent: &Value| has(ours(&node), sent) && has(theirs(&server), sent);
    wait_until("both wallets have the spend", || is_in_both(&sent));
    assert_same(ours(&node), theirs(&server));
    same_error("unsigned, spent in the mempool", &format!(r#"["{unsigned}"]"#));
    let again = format!(r#"["{signed}"]"#);
    assert_eq!(ours(&node).ok("sendrawtransaction", &again), sent, "sent again");

    server.generate_to(1, to);
    wait_spv_synced(ours(&node), 107);
    assert_same(ours(&node), theirs(&server));
    same_error("unsigned, spent in a block", &format!(r#"["{unsigned}"]"#));
    same_error("sent again after its block", &again);

    // The wallet makes and sends a payment itself; the other one hears of it.
    let sent = ours(&node).wallet("keys", "sendtoaddress", &format!(r#"["{to}", 12.5]"#));
    wait_until("both wallets have the payment", || is_in_both(&sent));
    let details = |side: Side<'_>| {
        let mut tx = comparable(side.wallet("keys", "gettransaction", &format!("[{sent}]")));
        tx.as_object_mut().unwrap().remove("trusted");
        tx
    };
    assert_eq!(details(ours(&node)), details(theirs(&server)));
    server.generate_to(1, to);
    wait_spv_synced(ours(&node), 108);
    assert_same(ours(&node), theirs(&server));

    // The answers that need no chain, and the refusals.
    for (method, params) in [
        ("listtransactions", r#"["unknown-label"]"#),
        ("listtransactions", r#"[""]"#),
        ("listtransactions", r#"["*", -1]"#),
        ("listtransactions", r#"["*", 10, -1]"#),
        ("getbalance", r#"["other"]"#),
        ("gettransaction", r#"["not-hex"]"#),
        (
            "gettransaction",
            r#"["1111111111111111111111111111111111111111111111111111111111111111"]"#,
        ),
        ("sendtoaddress", &format!(r#"["{to}", 100000]"#)),
    ] {
        let answers =
            [ours(&node), theirs(&server)].map(|side| side.ask_wallet("keys", method, params));
        assert_eq!(answers[0], answers[1], "{method} {params}");
    }

    // What came while the node was down is found from where the wallets had stopped.
    // Both load the wallets anew, which counts the keys that are left.
    node.stop();
    let first = derive_address(theirs(&server), 0, 1);
    for wallet in WALLETS {
        theirs(&server).ok("unloadwallet", &format!(r#"["{wallet}"]"#));
        theirs(&server).ok("loadwallet", &format!(r#"["{wallet}"]"#));
    }
    server.generate_to(2, &first);
    server.generate_to(3, to);
    let node = start();
    wait_spv_synced(ours(&node), 113);
    assert_same(ours(&node), theirs(&server));

    node.stop();
    server.stop();
}

/// Two reorgs of dashd: the first takes a coinbase of the wallet, the second moves a transaction
/// of it to another block. While the node follows, `getblockchaininfo` names no block that the
/// wallets have not looked at.
#[test]
fn the_wallets_follow_a_reorg() {
    let home = RetainedHome::new("spv-wallets-reorg-");
    let mut server = wallet_server(&home, 5);
    let conn = connect(&server);
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let node =
        RpcNode::start(home.path(), &datadir, &["-spv", "-debug=net", KEYPOOL, NO_SYNC, &conn]);
    ours(&node).add_wallets();
    theirs(&server).add_wallets();
    wait_spv_synced(ours(&node), 5);
    let [recv0, recv1, recv2] = [0, 1, 2].map(|index| derive_address(ours(&node), 0, index));
    let follow = |branch: &[String], from: i64| {
        let tip = from + branch.len() as i64 - 1;
        let heights: BTreeMap<&str, i64> = branch.iter().map(String::as_str).zip(from..).collect();
        wait_until(&format!("the wallets are at {tip} of the new branch"), || {
            let info = ours(&node).ok("getblockchaininfo", "[]");
            let (best, count) =
                (info["bestblockhash"].as_str().unwrap(), info["blocks"].as_i64().unwrap());
            let looked = ours(&node).ok("getspvinfo", "[]")["wallet_synced_height"].as_i64();
            if let Some(height) = heights.get(best) {
                assert_eq!(count, *height);
                assert!(
                    looked.unwrap() >= *height,
                    "{best} at {count}, but looked up to {looked:?}"
                );
            }
            count == tip && best == branch.last().unwrap() && looked == Some(tip)
        });
    };

    server.generate_to(1, &recv0);
    server.generate_to(100, NODE_ADDRESSES[0]);
    let gone = server.generate_to(1, &recv1)[0].clone();
    server.generate_to(2, NODE_ADDRESSES[0]);
    wait_spv_synced(ours(&node), 109);
    assert_same(ours(&node), theirs(&server));
    server.invalidate(&gone);
    follow(&server.generate_to(5, NODE_ADDRESSES[1]), 107);
    assert_same(ours(&node), theirs(&server));

    let sent = ours(&node).wallet("keys", "sendall", &format!(r#"[["{recv2}"]]"#));
    let txid = sent["txid"].as_str().unwrap().to_owned();
    wait_until("dashd has the spend", || {
        theirs(&server).ask_wallet("keys", "gettransaction", &format!(r#"["{txid}"]"#)).is_ok()
    });
    let block = |to: &str, txs: &str| {
        let made = theirs(&server).ok("generateblock", &format!(r#"["{to}",[{txs}]]"#));
        made["hash"].as_str().unwrap().to_owned()
    };
    let spend = json_str(&txid);
    let first = block(NODE_ADDRESSES[0], &spend);
    block(NODE_ADDRESSES[0], "");
    wait_spv_synced(ours(&node), 113);
    assert_same(ours(&node), theirs(&server));
    server.invalidate(&first);
    let branch = ["", &spend, "", ""].map(|txs| block(NODE_ADDRESSES[1], txs));
    follow(&branch, 112);
    let moved = ours(&node).wallet("keys", "gettransaction", &format!("[{spend}]"));
    assert_eq!(moved["blockhash"], json!(branch[1]));
    assert_same(ours(&node), theirs(&server));

    node.stop();
    server.stop();
}

/// A node starts without a wallet and with all filters stored, and gets an empty wallet before it
/// has a peer. It is synced once it has one, and a later import finds the old coinbase, both
/// without a new block.
#[test]
fn an_empty_wallet_made_before_the_first_peer_syncs() {
    let home = RetainedHome::new("spv-wallets-empty-");
    let mut server = wallet_server(&home, 5);
    let conn = connect(&server);
    let datadir = home.path().join("spv");
    private_dir(&datadir);
    let start =
        || RpcNode::start(home.path(), &datadir, &["-spv", "-debug=net", KEYPOOL, NO_SYNC, &conn]);
    let node = start();
    ours(&node).add_blank_wallet("first", false);
    server.generate_to(1, &derive_address(ours(&node), 0, 0));
    wait_spv_synced(ours(&node), 6);
    ours(&node).ok("unloadwallet", r#"["first",false]"#);
    node.stop();
    server.stop();

    let node = start();
    assert_eq!(ours(&node).ok("listwallets", "[]"), json!([]));
    ours(&node).add_blank_wallet("keys", false);
    server.start_with(None, &[]);
    wait_spv_synced(ours(&node), 6);
    ours(&node).import_account("keys", &account_key());
    wait_until("synced again", || ours(&node).ok("getspvinfo", "[]")["synced"] == json!(true));
    assert_eq!(ours(&node).wallet("keys", "getwalletinfo", "[]")["txcount"], json!(1));

    // An empty wallet that has missed a block catches up as well.
    server.generate(1);
    wait_spv_synced(ours(&node), 7);
    ours(&node).ok("unloadwallet", r#"["keys"]"#);
    ours(&node).ok("loadwallet", r#"["first"]"#);
    wait_spv_synced(ours(&node), 7);
    assert_eq!(ours(&node).wallet("first", "getwalletinfo", "[]")["scanning"], json!(false));

    node.stop();
    server.stop();
}

/// Without a wallet the commands say so, and with `-disablewallet` there are none.
#[test]
fn the_commands_without_a_wallet() {
    let (home, datadir) = home_and_datadir();
    let node = RpcNode::start(home.path(), &datadir, &["-spv", "-connect=0"]);
    for (method, params) in [("getwalletinfo", "[]"), ("getbalance", "[]"), ("listunspent", "[]")] {
        assert_eq!(ours(&node).err(method, params), (-18, NO_WALLET_MSG.to_owned()), "{method}");
    }
    assert_eq!(ours(&node).ok("listwallets", "[]"), json!([]));
    node.stop();

    let (home, datadir) = home_and_datadir();
    let args = ["-spv", "-disablewallet=1", "-connect=0"];
    let node = RpcNode::start(home.path(), &datadir, &args);
    for method in ["getwalletinfo", "listwallets", "createwallet"] {
        assert_eq!(ours(&node).err(method, "[]").0, -32601, "{method}");
    }
    node.stop();
}
