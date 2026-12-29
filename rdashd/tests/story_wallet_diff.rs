//! Wallet stories of the PRD (§2), each a comparison of rdashd with dashd v24: phrases and the
//! addresses they give (US-WAL-02, US-WAL-03), balances and history through every state a
//! transaction can have (US-WAL-04), payments (US-WAL-05), encryption (US-WAL-06) and masternode
//! collaterals (US-MN-01, US-MN-18). `common::both` keeps the two nodes alike.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::both::{Both, Coin, Kind, LATER, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use common::mine::parse_hex;
use common::net::{
    ADDRESS_BCRT1_P2SH_OP_TRUE, Json, NODE_ADDRESSES, RpcError, as_array, as_i64, as_str, field,
    scaled, try_field,
};
use dash_testkit::keys::derive_basic_bls_key;
use serde_json::{Value, json};

/// The phrases of Core's vectors, those that Core takes and BIP 39 does not, and passphrases that
/// Core uses as they are typed.
fn phrases() -> Vec<(String, String)> {
    let read = |path: &str| -> Value {
        let path = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let vectors = read("test-vectors/core/0364ed626ec2/src/test/data/bip39_vectors.json");
    let vectors = vectors.as_array().unwrap().iter().map(|v| (text(&v[1]), "TREZOR".into()));
    let quirks = read("key-wallet/tests/data/core_bip39_quirks.json");
    let weak =
        quirks["check"].as_array().unwrap().iter().filter(|case| {
            case["core_check"] == json!(true) && case["strict_check"] == json!(false)
        });
    // Every one has the same words but the last.
    let weak = weak.step_by(40).map(|case| (text(&case["mnemonic"]), String::new()));
    let seeds = quirks["seed"].as_array().unwrap().iter();
    let seeds = seeds.map(|case| (text(&case["mnemonic"]), text(&case["passphrase"])));
    vectors.chain(weak).chain(seeds).collect()
}

/// US-WAL-02: a phrase that one node takes, the other takes too, and it gives the same keys and the
/// same first 1,000 addresses for receiving, for change and for mixing. The phrases are Core's
/// vectors, its quirks, and ones that dashd makes. A legacy wallet has the same keys.
#[test]
fn phrases_give_dashds_addresses() {
    let both =
        Both::start(&["-allow-deprecated-long-mnemonics", "-keypool=1", "-mnemonicbits=256"]);
    let mut phrases = phrases();
    let vectors = phrases.len();
    for (wallet, passphrase) in [("made1", ""), ("made2", "one of mine"), ("made3", "pässwörd")] {
        let dashd = &both.nodes[0];
        dashd.call("createwallet", &json!([wallet]).to_string());
        let list = Both::ask(dashd, wallet, "listdescriptors", &json!([true])).unwrap();
        let phrase = as_str(field(&as_array(field(&list, "descriptors"))[0], "mnemonic"));
        assert_eq!(phrase.split(' ').count(), 24);
        phrases.push((phrase.to_owned(), passphrase.to_owned()));
    }
    let mut refused = Vec::new();
    for (n, (phrase, passphrase)) in phrases.iter().enumerate() {
        let wallet = &format!("w{n}");
        let old = &format!("old{n}");
        for (wallet, kind) in [(old, Kind::Legacy), (wallet, Kind::Descriptors)] {
            both.ok(
                "",
                "createwallet",
                json!([wallet, false, true, "", false, kind == Kind::Descriptors, false]),
            );
        }
        let old_reply = both.call(old, "upgradetohd", json!([phrase, passphrase]));
        if both.call(wallet, "upgradetohd", json!([phrase, passphrase])).is_err() {
            refused.push(n);
            assert!(old_reply.is_err());
            continue;
        }
        assert!(old_reply.is_ok());
        both.ok(old, "dumphdinfo", json!([]));
        both.ok(wallet, "listdescriptors", json!([true]));
        let list = both.ok(wallet, "listdescriptors", json!([]));
        let derived: Vec<BTreeSet<String>> = as_array(field(&list, "descriptors"))
            .iter()
            .map(|entry| {
                let params = json!([as_str(field(entry, "desc")), [0, 999]]);
                let addresses = both.ok("", "deriveaddresses", params);
                as_array(&addresses).iter().map(|address| as_str(address).to_owned()).collect()
            })
            .collect();
        assert_eq!(derived.iter().map(BTreeSet::len).collect::<Vec<_>>(), [1000; 3]);
        for method in ["getnewaddress", "getrawchangeaddress"] {
            let address = both.text(wallet, method, json!([]));
            assert!(derived.iter().any(|addresses| addresses.contains(&address)), "{method}");
            assert_eq!(both.text(old, method, json!([])), address);
        }
        for wallet in [wallet, old] {
            both.ok("", "unloadwallet", json!([wallet]));
        }
    }
    // Some of the quirks are phrases that Core refuses.
    assert_eq!((phrases.len(), refused.len()), (43, 6), "{refused:?}");
    assert!(refused.iter().all(|&n| n < vectors), "dashd's own phrase refused: {refused:?}");
    both.stop();
}

/// US-WAL-03: a wallet hands out dashd's addresses, more than its keypool of 1,000 has and across
/// a restart, counts the keypool down and up alike, and tells the same of each address.
fn addresses_and_labels(kind: Kind) {
    let mut both = Both::start(&[]);
    both.restore("w", kind, PHRASE);
    both.ok("w", "getwalletinfo", json!([]));
    let labels = ["", "rent", "ünï", "rent"];
    let mut given = Vec::new();
    for n in 0..1005 {
        given.push(both.address("w", labels[n % labels.len()]));
        if n % 250 == 0 || n > 995 {
            given.push(both.text("w", "getrawchangeaddress", json!([])));
            both.ok("w", "getwalletinfo", json!([]));
        }
    }
    assert_eq!(given.iter().collect::<BTreeSet<_>>().len(), given.len());
    both.ok("w", "setlabel", json!([given[0], "moved"]));
    both.ok("w", "setlabel", json!([NOBODY, "theirs"]));
    both.ok("w", "keypoolrefill", json!([1500]));
    both.ok("w", "getwalletinfo", json!([]));
    assert_eq!(both.call("w", "newkeypool", json!([])).is_ok(), kind == Kind::Legacy);
    both.ok("w", "getwalletinfo", json!([]));
    both.restart(&[]);
    both.ok("w", "getwalletinfo", json!([]));
    given.push(both.address("w", "after"));
    given.push(both.text("w", "getrawchangeaddress", json!([])));

    if kind == Kind::Descriptors {
        let list = both.ok("w", "listdescriptors", json!([]));
        for entry in as_array(field(&list, "descriptors")) {
            let params = json!([as_str(field(entry, "desc")), [1490, 1510]]);
            let addresses = both.ok("w", "deriveaddresses", params);
            given.extend(as_array(&addresses).iter().map(|address| as_str(address).to_owned()));
        }
    } else {
        both.dump("w", "addresses");
    }
    given.push(NOBODY.to_owned());
    given.push(ADDRESS_BCRT1_P2SH_OP_TRUE.to_owned());
    for address in &given {
        both.ok("w", "getaddressinfo", json!([address]));
    }
    for purpose in [json!([]), json!(["send"]), json!(["receive"])] {
        both.ok("w", "listlabels", purpose);
    }
    for label in ["", "rent", "ünï", "moved", "theirs", "after"] {
        both.ok("w", "getaddressesbylabel", json!([label]));
    }
    both.refused("w", "getaddressesbylabel", json!(["none"]), "No addresses with label none");
    both.stop();
}

#[test]
fn addresses_and_labels_are_dashds() {
    addresses_and_labels(Kind::Descriptors);
}

#[test]
fn addresses_and_labels_of_a_legacy_wallet_are_dashds() {
    addresses_and_labels(Kind::Legacy);
}

/// US-WAL-04: balances and history through a script that gives the wallet a transaction in every
/// state there is without the masternodes' locks (`story_locks_diff` has those): a reward that is
/// immature, mature and orphaned; payments out, in and to itself, unconfirmed and confirmed; one
/// that left the mempool, then abandoned; some that a block conflicts with, then not any more after
/// a reorganization; and mixing up to the last round.
fn balances_and_history(kind: Kind) {
    let mut both = Both::start(&["-keypool=20", "-coinjoinrounds=2"]);
    both.restore("w", kind, PHRASE);
    both.restore("other", kind, OTHER_PHRASE);
    let mut seen = BTreeSet::new();
    let mut compare = |both: &Both| {
        let history = both.compare_money("w");
        both.compare_money("other");
        for entry in &history {
            seen.insert(as_str(field(entry, "category")).to_owned());
            if as_i64(field(entry, "confirmations")) < 0 {
                seen.insert("conflicted".to_owned());
            }
            if try_field(entry, "abandoned").is_some_and(Json::is_true) {
                seen.insert("abandoned".to_owned());
            }
        }
    };
    compare(&both);
    let [mined, more, own] = ["mined", "more", "own"].map(|label| both.address("w", label));
    let theirs = both.address("other", "");
    both.mine(1, &mined);
    compare(&both);
    both.mine(4, &more);
    both.mine(1, &theirs);
    both.mine(100, NOBODY);
    compare(&both);

    let change = |wallet| both.text(wallet, "getrawchangeaddress", json!([]));
    let (change_w, change_other) = (change("w"), change("other"));
    let first = both.coins("w", &mined);
    let tx = both.signed("w", &first, json!([{NOBODY: 10}, {&own: 5}, {&change_w: 484.9999}]));
    both.send_raw(&tx);
    compare(&both);
    let incoming = both.coins("other", &theirs);
    let tx = both.signed("other", &incoming, json!([{&own: 3}, {&change_other: 496.9999}]));
    both.send_raw(&tx);
    compare(&both);
    both.later(LATER);
    let chained: Vec<_> = both.coins("w", &own);
    assert_eq!(chained.len(), 2, "one from itself, one from the other wallet");
    let tx = both.signed("w", &chained, json!([{&theirs: 7.9999}]));
    both.send_raw(&tx);
    compare(&both);
    both.mine(1, NOBODY);
    compare(&both);
    both.mine(5, NOBODY);
    compare(&both);

    // Out of the mempool, and abandoned.
    let coins = both.coins("w", &more);
    assert_eq!(coins.len(), 4);
    let gone = both.signed("w", &coins[..1], json!([{NOBODY: 499.9999}]));
    let gone_id = both.send_raw(&gone);
    both.refused("w", "abandontransaction", json!([gone_id]), "not eligible for abandonment");
    both.restart(&["-persistmempool=0", "-minrelaytxfee=0.1"]);
    assert_eq!(both.ok("", "getrawmempool", json!([])).write(), "[]");
    compare(&both);
    both.ok("w", "abandontransaction", json!([gone_id]));
    compare(&both);
    both.restart(&["-persistmempool=0"]);
    compare(&both);

    // A block has other spends of the same coins than the wallet knows.
    let parent = both.signed("w", &coins[1..2], json!([{NOBODY: 1}, {&own: 498.9999}]));
    both.send_raw(&parent);
    let child = both.signed("w", &both.coins("w", &own), json!([{NOBODY: 498.9998}]));
    both.send_raw(&child);
    compare(&both);
    let other_spends = [
        both.signed("w", &coins[..1], json!([{&own: 499.998}])),
        both.signed("w", &coins[1..2], json!([{&theirs: 499.998}])),
    ];
    let conflict = both.mine_only(&[&other_spends[0], &other_spends[1]]);
    compare(&both);
    both.mine(2, &mined);
    compare(&both);
    both.reorganize(&conflict, 4);
    compare(&both);
    both.mine(1, NOBODY);
    compare(&both);

    // Mixing: three coins of one denomination in, three out, until even the random rounds are done.
    let mixing: Vec<_> = (0..18).map(|_| both.address("w", "")).collect();
    let denominated = |addresses: &[String]| -> Vec<Value> {
        addresses.iter().map(|address| json!({address: 0.100001})).collect()
    };
    let mut inputs = coins[2..3].to_vec();
    let mut outputs = denominated(&mixing[..3]);
    outputs.push(json!({&change_w: 499.6}));
    for round in 0..7 {
        let tx = both.signed("w", &inputs, json!(outputs));
        both.mine_only(&[&tx]);
        // From the second round to the fifth it depends on the wallet's random salt which coins
        // are done.
        if !(2..5).contains(&round) {
            compare(&both);
        } else {
            both.ok("w", "listtransactions", json!(["*", 10_000, 0, true]));
            both.ok("w", "listsinceblock", json!([]));
        }
        let addresses = &mixing[3 * (round % 6)..][..3];
        inputs = addresses.iter().flat_map(|address| both.coins("w", address)).collect();
        assert_eq!(inputs.len(), 3, "round {round}");
        outputs = denominated(&mixing[3 * ((round + 1) % 6)..][..3]);
    }
    let balances = both.ok("w", "getbalances", json!([]));
    assert_eq!(field(field(&balances, "mine"), "coinjoin").write(), "0.30000300");
    let expected = ["abandoned", "conflicted", "generate", "immature", "orphan", "receive", "send"];
    assert!(expected.iter().all(|state| seen.contains(*state)), "{seen:?}");
    println!("{seen:?}");
    both.stop();
}

#[test]
fn balances_and_history_are_dashds() {
    balances_and_history(Kind::Descriptors);
}

#[test]
fn balances_and_history_of_a_legacy_wallet_are_dashds() {
    balances_and_history(Kind::Legacy);
}

/// US-WAL-05: the same payment from the same coins is the same transaction, whichever command makes
/// it, and dashd's mempool takes it. What one node refuses, the other refuses in the same words.
fn payments(kind: Kind) {
    let both = Both::start(&["-keypool=20"]);
    both.restore("w", kind, PHRASE);
    let [address, second] = ["", "second"].map(|label| both.address("w", label));
    both.mine(1, &address);
    both.refused("w", "sendtoaddress", json!([NOBODY, 1]), "Insufficient funds");
    both.mine(100, NOBODY);
    let [a, b, c] = [NODE_ADDRESSES[0], NODE_ADDRESSES[1], NODE_ADDRESSES[2]];

    let sent = |method: &str, params: Value| {
        let reply = both.ok("w", method, params);
        let txid = try_field(&reply, "txid").unwrap_or(&reply);
        let tx = both.relay("w", as_str(txid));
        both.ok("", "decoderawtransaction", json!([tx]));
        both.mine(1, NOBODY);
    };
    let to_address = [
        json!([a, 1]),
        json!([a, "0.5", "a comment", "a name"]),
        json!([a, 1, "", "", true]),
        json!([a, 0.00001, "", "", false, false, false, 6, "conservative"]),
        json!([a, 2, "", "", false, false, false, null, "unset", null, 25]),
        json!([a, 2, "", "", true, false, false, null, "unset", null, "3.21", true]),
        json!([ADDRESS_BCRT1_P2SH_OP_TRUE, 3]),
        json!([address, 4]),
    ];
    to_address.into_iter().for_each(|params| sent("sendtoaddress", params));
    // The change of the payment to itself makes two coins; they are one again after this.
    sent("sendall", json!([[&address]]));
    let to_many = [
        json!(["", {a: 1, b: 2, c: 3}]),
        json!(["", {a: 1, b: 1, c: 1}, 1, false, "a comment"]),
        json!(["", {c: 1, b: 2, a: 3}, 1, false, "", [a, c]]),
        json!(["", {a: 1, b: 2}, 1, false, "", [], false, false, null, "unset", 7, true]),
    ];
    to_many.into_iter().for_each(|params| sent("sendmany", params));
    sent("send", json!([{a: 1}]));
    sent("send", json!([[{a: 1}, {b: 2}, {"data": "00ff"}], null, "unset", 9]));
    sent("send", json!([{a: 1, b: 2}, null, "unset", null, {"subtract_fee_from_outputs": [0, 1]}]));
    sent(
        "send",
        json!([{a: 1}, null, "unset", null, {"change_address": second, "change_position": 0,
                       "locktime": 5}]),
    );
    for tx_fee in ["0.00005", "0"] {
        both.ok("w", "settxfee", json!([tx_fee]));
        sent("sendtoaddress", json!([a, 1]));
    }
    // What would be left is dust and goes to the fee.
    let left = both.ok("w", "getbalance", json!([])).write().parse::<f64>().unwrap();
    let all_but_dust = format!("{:.8}", left - 0.00000600);
    sent("send", json!([{&address: all_but_dust}]));

    // Several coins, all of them needed or named.
    let left = both.ok("w", "getbalance", json!([])).write().parse::<f64>().unwrap();
    let coins = both.coins("w", &address);
    let outputs: Vec<_> = (0..5)
        .map(|n| {
            (
                both.address("w", ""),
                if n < 4 {
                    "10".into()
                } else {
                    format!("{:.8}", left - 40.0001)
                },
            )
        })
        .map(|(address, amount)| json!({address: amount}))
        .collect();
    let split = both.signed("w", &coins, json!(outputs));
    both.send_raw(&split);
    both.mine(1, NOBODY);
    let coins = both.ok("w", "listunspent", json!([]));
    let mut coins: Vec<_> = as_array(&coins).iter().map(Coin::read).collect();
    coins.sort_by_key(|coin| coin.vout);
    assert_eq!(coins.len(), 5);
    let raw =
        both.text("w", "createrawtransaction", json!([outpoints(&coins[..3]), [{a: 1}, {b: 0.5}]]));
    for options in [
        json!({"add_inputs": false, "changePosition": 1}),
        json!({"add_inputs": false, "changePosition": 2, "feeRate": 0.0002}),
        json!({"add_inputs": false, "changePosition": 0, "fee_rate": 12, "changeAddress": second}),
        json!({"add_inputs": false, "changePosition": 2, "subtractFeeFromOutputs": [1]}),
        json!({"add_inputs": false, "changePosition": 0, "lockUnspents": true}),
    ] {
        let funded = both.ok("w", "fundrawtransaction", json!([raw, options]));
        let signed =
            both.ok("w", "signrawtransactionwithwallet", json!([as_str(field(&funded, "hex"))]));
        assert!(field(&signed, "complete").is_true());
        both.accepted(as_str(field(&signed, "hex")));
        both.ok("w", "listlockunspent", json!([]));
    }
    // Three of the five are locked now.
    both.refused("w", "sendtoaddress", json!([a, left - 1.0]), "Insufficient funds");
    both.ok("w", "lockunspent", json!([true]));
    let named = json!({"inputs": outpoints(&coins[1..3]), "add_inputs": false});
    sent("send", json!([{a: 15}, null, "unset", null, named]));

    let refusals = [
        ("sendtoaddress", json!([a, 100_000]), "Insufficient funds"),
        ("sendtoaddress", json!([a, 0.000001]), "too small"),
        (
            "sendtoaddress",
            json!([a, 1, "", "", false, false, false, null, "unset", null, 0.5]),
            "Fee rate",
        ),
        (
            "sendtoaddress",
            json!([a, 1, "", "", false, false, false, null, "unset", null, 90_000]),
            "maximum",
        ),
        (
            "sendtoaddress",
            json!([a, 0.00001, "", "", true, false, false, null, "unset", null, 900]),
            "too small to pay the fee",
        ),
        ("sendmany", json!(["", {a: 1, b: 0.000001}]), "too small"),
        ("sendmany", json!(["", {a: 100_000, b: 1}]), "Insufficient funds"),
        ("send", json!([{a: 100_000}]), "Insufficient funds"),
        (
            "send",
            json!([{a: 100}, null, "unset", null, {"inputs": outpoints(&coins[..1]), "add_inputs": false}]),
            "preselected coins",
        ),
        ("sendall", json!([[{a: 100_000}, b]]), "Assigned more value"),
        (
            "sendall",
            json!([[{a: 1}]]),
            "Must provide at least one address without a specified amount",
        ),
        (
            "sendall",
            json!([[a], null, "unset", null, {"inputs": outpoints(&coins[1..2])}]),
            "was already spent",
        ),
        ("fundrawtransaction", json!([raw, {"changePosition": 9}]), "changePosition"),
    ];
    for (method, params, reason) in refusals {
        both.refused("w", method, params, reason);
    }
    let some = json!({"inputs": outpoints(&coins[3..])});
    sent("sendall", json!([[{a: 2}, &address], null, "unset", null, some]));
    let rest = json!({"inputs": outpoints(&both.all_coins("w"))});
    sent("sendall", json!([[a, {b: 1}], null, "unset", 3, rest]));
    assert_eq!(both.ok("w", "listunspent", json!([])).write(), "[]");

    // Just after a block the lock time is the height, or now and then up to 100 below it.
    // Core: wallet/spend.cpp DiscourageFeeSniping
    both.mine(1, &address);
    both.mine(99, NOBODY);
    let tip = both.miner.generate_to(1, NOBODY);
    let [theirs, ours] = both.nodes.each_ref().map(|node| {
        assert!(node.submit(&both.miner.raw_block(&tip[0])).is_null());
        node.call("syncwithvalidationinterfacequeue", "[]");
        let reply = Both::ask(node, "w", "sendtoaddress", &json!([a, 1])).unwrap();
        let entry = Both::ask(node, "w", "gettransaction", &json!([as_str(&reply)])).unwrap();
        let (inputs, [version, kind, locktime, outputs]) =
            both.accepted(as_str(field(&entry, "hex")));
        let (locktime, height) = (locktime.parse::<i64>().unwrap(), node.block_count());
        assert!((height - 99..=height).contains(&locktime), "{locktime} at {height}");
        (inputs, version, kind, outputs)
    });
    assert_eq!(ours, theirs, "a payment just after a block, but for its lock time");
    both.stop();
}

#[test]
fn payments_are_dashds() {
    payments(Kind::Descriptors);
}

#[test]
fn payments_of_a_legacy_wallet_are_dashds() {
    payments(Kind::Legacy);
}

fn base58<const N: usize>(text: &str) -> Vec<u8> {
    const DIGITS: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0; N];
    for digit in text.chars() {
        let mut carry = DIGITS.find(digit).expect("a base58 digit");
        for byte in bytes.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        assert_eq!(carry, 0, "over {N} bytes");
    }
    bytes.to_vec()
}

/// The secrets of a wallet, as text and as bytes, and the passphrases it has had.
struct Secrets(Vec<Vec<u8>>);

impl Secrets {
    /// The keys in `text`, a reply: as they are written there, and their bytes. A key is regtest's
    /// form of a compressed key or of an extended one.
    fn add_keys(&mut self, text: &str) {
        let keys = text.split(|c: char| !c.is_ascii_alphanumeric());
        let keys: Vec<_> = keys
            .filter(|key| key.starts_with("tprv") || (key.len() == 52 && key.starts_with('c')))
            .collect();
        assert!(!keys.is_empty(), "no key to look for");
        for key in keys {
            // The key's 32 bytes come last, but for a compressed key's mark and the checksum.
            let bytes = if key.starts_with("tprv") {
                base58::<82>(key)
            } else {
                base58::<38>(key)
            };
            let end = bytes.len()
                - if bytes.len() == 82 {
                    4
                } else {
                    5
                };
            self.0.push(key.as_bytes().to_vec());
            self.0.push(bytes[end - 32..end].to_vec());
        }
    }

    /// The files under `dir` that have one of the secrets, but for the blocks, which are the
    /// miner's and large.
    fn found_in(&self, dir: &Path) -> Vec<PathBuf> {
        let mut by_start: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
        for secret in &self.0 {
            by_start.entry(&secret[..4]).or_default().push(secret);
        }
        // A file can go between any two calls.
        let there =
            |error: std::io::Error| assert_eq!(error.kind(), ErrorKind::NotFound, "{error}");
        let (mut dirs, mut found) = (vec![dir.to_owned()], Vec::new());
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(dir).map_err(there) else {
                continue;
            };
            for entry in entries {
                let entry = entry.unwrap();
                let Ok(kind) = entry.file_type().map_err(there) else {
                    continue;
                };
                if kind.is_dir() && entry.file_name() != "blocks" {
                    dirs.push(entry.path());
                }
                if !kind.is_file() {
                    continue;
                }
                let Ok(bytes) = std::fs::read(entry.path()).map_err(there) else {
                    continue;
                };
                let has = |(at, start): (usize, &[u8])| {
                    by_start
                        .get(start)
                        .is_some_and(|secrets| secrets.iter().any(|s| bytes[at..].starts_with(s)))
                };
                if bytes.windows(4).enumerate().any(has) {
                    found.push(entry.path());
                }
            }
        }
        found
    }
}

/// Two nodes with a wallet's secrets: after every call no file of rdashd has one in clear.
struct Guarded {
    both: Both,
    secrets: Secrets,
}

impl Guarded {
    #[track_caller]
    fn clean(&self) {
        assert_eq!(self.secrets.found_in(&self.both.nodes[1].datadir), Vec::<PathBuf>::new());
    }

    #[track_caller]
    fn call(&self, wallet: &str, method: &str, params: Value) -> Result<Json, RpcError> {
        let reply = self.both.call(wallet, method, params);
        self.clean();
        reply
    }

    #[track_caller]
    fn ok(&self, wallet: &str, method: &str, params: Value) -> Json {
        self.call(wallet, method, params).unwrap_or_else(|e| panic!("[{wallet}] {method}: {e:?}"))
    }

    #[track_caller]
    fn refused(&self, wallet: &str, method: &str, params: Value, reason: &str) {
        self.both.refused(wallet, method, params, reason);
        self.clean();
    }
}

/// US-WAL-06: an encrypted wallet goes through dashd's states with dashd's errors, unlocked for
/// all, for mixing only, or for a time, and across a restart. From its encryption on no file of
/// rdashd has a secret of it in clear, whatever it is asked.
fn encryption(kind: Kind) {
    let both = Both::start(&["-keypool=5"]);
    let vectors = "../test-vectors/core/0364ed626ec2/src/test/data/bip39_vectors.json";
    let vectors = std::fs::read_to_string(format!("{}/{vectors}", env!("CARGO_MANIFEST_DIR")));
    let vectors: Value = serde_json::from_str(&vectors.unwrap()).unwrap();
    let [entropy, phrase, seed] = [0, 1, 2].map(|part| vectors[1][part].as_str().unwrap());
    let (one, two) = ("the first passphrase", "the second passphrase");
    let mut secrets = Secrets([phrase, "TREZOR", one, two, seed].map(|s| s.into()).to_vec());
    secrets.0.extend([entropy, seed].map(parse_hex));
    let datadir = both.nodes[1].datadir.clone();

    both.create("w", kind);
    both.refused("w", "walletpassphrase", json!([one, 10]), "running with an unencrypted wallet");
    both.refused("w", "walletlock", json!([]), "running with an unencrypted wallet");
    both.refused("w", "walletpassphrasechange", json!([one, two]), "with an unencrypted wallet");
    assert_eq!(secrets.found_in(&datadir), Vec::<PathBuf>::new());
    both.ok("w", "upgradetohd", json!([phrase, "TREZOR"]));
    let address = both.address("w", "");
    let (export, exported) = match kind {
        Kind::Descriptors => ("listdescriptors", json!([true])),
        Kind::Legacy => ("dumpprivkey", json!([address])),
    };
    secrets.add_keys(&both.ok("w", export, exported.clone()).write());
    assert!(!secrets.found_in(&datadir).is_empty(), "the search finds what is in clear");
    both.refused("w", "encryptwallet", json!([""]), "passphrase cannot be empty");
    let mut both = Guarded {
        both,
        secrets,
    };
    both.ok("w", "encryptwallet", json!([one]));

    // Everything that asks for a key.
    let locked = |both: &Guarded| {
        both.ok("w", "getwalletinfo", json!([]));
        for (method, params) in [
            ("signmessage", json!([address, "text"])),
            ("keypoolrefill", json!([10])),
            ("sendtoaddress", json!([address, 1])),
        ] {
            both.refused("w", method, params, "Please enter the wallet passphrase");
        }
        assert_eq!(both.call("w", export, exported.clone()).unwrap_err().code, -13);
        both.ok("w", "getaddressinfo", json!([address]));
    };
    let unlocked = |both: &Guarded| {
        both.ok("w", "getwalletinfo", json!([]));
        both.ok("w", "signmessage", json!([address, "text"]));
        both.ok("w", export, exported.clone());
    };
    locked(&both);
    both.refused("w", "encryptwallet", json!([two]), "running with an encrypted wallet");
    both.refused("w", "walletpassphrase", json!([two, 10]), "passphrase entered was incorrect");
    both.refused("w", "walletpassphrase", json!(["", 10]), "passphrase cannot be empty");
    both.refused("w", "walletpassphrase", json!([one, -1]), "Timeout cannot be negative");
    both.ok("w", "walletpassphrase", json!([one, 1000, true]));
    locked(&both);
    both.ok("w", "walletpassphrase", json!([one, 2000, true]));
    both.ok("w", "walletpassphrase", json!([one, 3000]));
    unlocked(&both);
    both.refused("w", "walletpassphrase", json!([one, 10, true]), "already fully unlocked");
    both.refused("w", "walletpassphrase", json!([two, 10]), "passphrase entered was incorrect");
    both.ok("w", "keypoolrefill", json!([10]));
    if kind == Kind::Legacy {
        let fresh = both.both.address("w", "");
        let key = both.ok("w", "dumpprivkey", json!([fresh]));
        both.secrets.add_keys(&key.write());
        both.ok("w", "dumphdinfo", json!([]));
    }
    unlocked(&both);
    both.refused("w", "walletpassphrasechange", json!([two, one]), "was incorrect");
    both.refused("w", "walletpassphrasechange", json!([one, ""]), "passphrase cannot be empty");
    // A refused change has locked it.
    locked(&both);
    both.ok("w", "walletpassphrase", json!([one, 1000]));
    both.ok("w", "walletpassphrasechange", json!([one, two]));
    unlocked(&both);
    both.ok("w", "walletlock", json!([]));
    locked(&both);
    both.both.restart(&[]);
    both.clean();
    locked(&both);
    both.refused("w", "walletpassphrase", json!([one, 10]), "passphrase entered was incorrect");

    // The time is real time, whatever the mock time is, and the last unlock's counts.
    let started = Instant::now();
    // The first time must still run when the second comes, however slow the machine is.
    let begun = loop {
        let begun = Instant::now();
        both.both.ok("w", "walletpassphrase", json!([two, 10]));
        both.both.ok("w", "walletpassphrase", json!([two, 1000]));
        if begun.elapsed() < Duration::from_secs(9) {
            break begun;
        }
        assert!(started.elapsed() < scaled(600), "two unlocks take over 9 s each time");
    };
    std::thread::sleep(Duration::from_secs(12).saturating_sub(begun.elapsed()));
    unlocked(&both);
    for node in &both.both.nodes {
        let sign = || Both::ask(node, "w", "signmessage", &json!([address, "text"]));
        let begun = Instant::now();
        Both::ask(node, "w", "walletpassphrase", &json!([two, 5])).unwrap();
        let mut signed = 0;
        let error = loop {
            match sign() {
                Ok(_) => signed += 1,
                Err(error) => break error,
            }
            assert!(begun.elapsed() < Duration::from_secs(5) + scaled(10), "still unlocked");
            std::thread::sleep(Duration::from_millis(50));
        };
        let after = begun.elapsed();
        assert_eq!(error.code, -13);
        assert!(signed > 0 && after >= Duration::from_secs(5), "{signed} in {after:?}");
    }
    locked(&both);

    // A wallet that is encrypted before it has a seed.
    let descriptors = kind == Kind::Descriptors;
    both.ok("", "createwallet", json!(["v", false, true, one, false, descriptors, true]));
    both.refused("v", "upgradetohd", json!([phrase, "TREZOR"]), "passphrase not supplied");
    // It locks the wallet, and leaves the time of the unlock before it.
    both.ok("v", "walletpassphrase", json!([one, 1000]));
    both.refused("v", "upgradetohd", json!([phrase, "TREZOR", two]), "was incorrect");
    both.ok("v", "getwalletinfo", json!([]));
    both.ok("v", "walletpassphrase", json!([one, 2000]));
    both.ok("v", "upgradetohd", json!([phrase, "TREZOR", one]));
    both.ok("v", "getwalletinfo", json!([]));
    both.refused(
        "v",
        "signmessage",
        json!([address, "text"]),
        "Please enter the wallet passphrase",
    );
    for node in &both.both.nodes {
        let to = node.datadir.join("copy");
        Both::ask(node, "w", "backupwallet", &json!([to])).unwrap();
        both.clean();
        Both::ask(node, "", "restorewallet", &json!(["again", to])).unwrap();
        both.clean();
    }
    both.refused("again", "signmessage", json!([address, "text"]), "enter the wallet passphrase");
    both.ok("again", "walletpassphrase", json!([two, 1000]));
    both.ok("again", "signmessage", json!([address, "text"]));
    both.both.nodes[1].stop();
    both.clean();
    both.both.nodes[0].stop();
    both.both.miner.stop();
}

#[test]
fn encryption_is_dashds() {
    encryption(Kind::Descriptors);
}

#[test]
fn encryption_of_a_legacy_wallet_is_dashds() {
    encryption(Kind::Legacy);
}

/// US-MN-01 and US-MN-18: `masternode outputs` lists the coins that can be a collateral, whether
/// the wallet has locked them or not as dashd does. The collateral of a masternode is locked once
/// it is registered and after a restart, by its owner's wallet and by one that only has the coin,
/// and no payment takes it until it is unlocked.
#[test]
fn collaterals_are_locked_as_on_dashd() {
    let mut both = Both::start(&[
        "-keypool=20",
        "-dip3params=2:2",
        "-testactivationheight=v20@100",
        "-testactivationheight=mn_rr@100",
    ]);
    both.restore("w", Kind::Descriptors, PHRASE);
    both.restore("bank", Kind::Legacy, OTHER_PHRASE);
    let bank = both.address("bank", "");
    both.mine(14, &bank);
    both.mine(120, NOBODY);
    let names = ["regular", "evo", "spare", "fee", "owner", "voter", "payee"];
    let [regular, evo, spare, fee, owner, voter, payee] = names.map(|name| both.address("w", name));
    let coins = both.coins("bank", &bank);
    let outputs =
        json!([{&regular: 1000}, {&evo: 4000}, {&spare: 1000}, {&fee: 10}, {&bank: 989.99}]);
    both.send_raw(&both.signed("bank", &coins, outputs));
    both.mine(1, NOBODY);
    let compare = |both: &Both| {
        for wallet in ["w", "bank"] {
            both.ok(wallet, "masternode", json!(["outputs"]));
            both.ok(wallet, "listlockunspent", json!([]));
            both.ok(wallet, "listunspent", json!([]));
            both.ok(wallet, "getbalances", json!([]));
        }
        as_array(&both.ok("w", "listlockunspent", json!([]))).len()
    };
    let coin = |address: &str| both.coins("w", address)[0].clone();
    let [regular, evo, spare] = [&regular, &evo, &spare].map(|address| coin(address));
    let outpoint = |coin: &Coin| json!([{"txid": coin.txid, "vout": coin.vout}]);
    let mut candidates =
        [&regular, &evo, &spare].map(|coin| format!("{}-{}", coin.txid, coin.vout));
    candidates.sort();
    let listed = |both: &Both| {
        let outputs = both.ok("w", "masternode", json!(["outputs"]));
        as_array(&outputs).iter().map(|output| as_str(output).to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(compare(&both), 0);
    assert_eq!(listed(&both), candidates);
    both.ok("w", "lockunspent", json!([false, outpoint(&regular)]));
    both.ok("w", "lockunspent", json!([false, outpoint(&evo)]));
    assert_eq!(compare(&both), 2);
    assert_eq!(listed(&both), candidates, "locked or not");
    both.ok("w", "lockunspent", json!([true]));
    assert_eq!(compare(&both), 0);

    let operator = |n| derive_basic_bls_key(&[0x57; 32], n).pk.to_string();
    let registration = |command: &str, coin: &Coin, n: u32| {
        json!([
            command,
            coin.txid,
            coin.vout,
            format!("127.0.0.1:{}", 19_000 + n),
            owner,
            operator(n),
            voter,
            "0",
            payee
        ])
    };
    let mut params = registration("register", &regular, 1);
    params.as_array_mut().unwrap().push(json!(fee));
    let txid = both.text("w", "protx", params);
    both.relay("w", &txid);
    compare(&both);
    both.mine(1, NOBODY);
    compare(&both);

    // The bank registers a masternode for a coin that the wallet has.
    let [owner, payee] = ["", ""].map(|label| both.address("bank", label));
    let params = json!([
        "register_prepare_evo",
        evo.txid,
        evo.vout,
        "127.0.0.1:19002",
        owner,
        operator(2),
        owner,
        "0",
        payee,
        "11".repeat(20),
        "22001",
        "22002",
        bank
    ]);
    // Core's prepared transaction has signatures that its payload has made void; rdashd's has none
    // (AD-WL5-3). So each node goes on with its own, and both end at the same transaction.
    let submitted = both.nodes.each_ref().map(|node| {
        let prepared = Both::ask(node, "bank", "protx", &params).unwrap();
        let [tx, address, message] = ["tx", "collateralAddress", "signMessage"]
            .map(|key| as_str(field(&prepared, key)).to_owned());
        let sign = json!([address, message]);
        let signature = Both::ask(node, "w", "signmessage", &sign).unwrap();
        let submit = json!(["register_submit", tx, as_str(&signature)]);
        as_str(&Both::ask(node, "bank", "protx", &submit).unwrap()).to_owned()
    });
    assert_eq!(submitted[1], submitted[0]);
    both.relay("bank", &submitted[0]);
    both.mine(1, NOBODY);
    compare(&both);
    both.restart(&[]);
    assert_eq!(compare(&both), 2, "both collaterals after a restart");

    // The spare coin of 1,000 is there to spend, and the change of the registration.
    both.refused("w", "sendtoaddress", json!([NOBODY, 1_500]), "Insufficient funds");
    let spent = both.all_coins("w");
    assert!(spent.contains(&spare) && !spent.contains(&regular) && !spent.contains(&evo));
    let named = json!({"inputs": outpoints(&spent)});
    let all = both.ok("w", "sendall", json!([[NOBODY], null, "unset", null, named]));
    both.relay("w", as_str(field(&all, "txid")));
    both.mine(1, NOBODY);
    compare(&both);
    both.refused("w", "sendtoaddress", json!([NOBODY, 1]), "Insufficient funds");
    both.ok("w", "lockunspent", json!([true, outpoint(&regular)]));
    assert_eq!(compare(&both), 1);
    let txid = both.text("w", "sendtoaddress", json!([NOBODY, 1]));
    both.relay("w", &txid);
    both.mine(1, NOBODY);
    compare(&both);
    both.ok("", "protx", json!(["list", "registered", true]));
    both.stop();
}
