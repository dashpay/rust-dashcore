//! The options of the wallet's commands that no story needs, each in a call that succeeds on dashd
//! v24 and gives the same reply on rdashd: how a payment is funded, what a list leaves out, what an
//! import says of its keys. Where dashd picks coins at random, the call leaves it one choice.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::path::Path;

use common::both::{Both, Coin, Kind, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use common::net::{Json, NODE_ADDRESSES, as_array, as_str, field, try_field};
use serde_json::{Value, json};

/// `base` with the fields of `more`.
fn with(base: &Value, more: &Value) -> Value {
    let mut all = base.as_object().expect("an object").clone();
    all.extend(more.as_object().expect("an object").clone());
    Value::Object(all)
}

/// The wallet's locks after a call that locks what it spends; there are none before and after.
fn unlock(both: &Both, wallet: &str, coins: usize) {
    let locks = both.ok(wallet, "listlockunspent", json!([]));
    assert_eq!(as_array(&locks).len(), coins);
    both.ok(wallet, "lockunspent", json!([true]));
}

fn public_key(both: &Both, wallet: &str, address: &str) -> String {
    let info = both.ok(wallet, "getaddressinfo", json!([address]));
    as_str(field(&info, "pubkey")).to_owned()
}

/// The coin that `tx` pays to `address`.
fn paid_to(both: &Both, tx: &str, address: &str) -> Coin {
    let tx = both.ok("", "decoderawtransaction", json!([tx]));
    let outputs = as_array(field(&tx, "vout"));
    let is_it = |output: &&Json| {
        try_field(field(output, "scriptPubKey"), "address").is_some_and(|a| as_str(a) == address)
    };
    let vout = field(outputs.iter().find(is_it).expect("a coin there"), "n").write();
    Coin {
        txid: as_str(field(&tx, "txid")).to_owned(),
        vout: vout.parse().expect("a number"),
    }
}

/// The options that choose the coins and the fee of a payment. The wallet has one coin with many
/// confirmations, one with a few and one from someone else that no block has.
fn funding(kind: Kind) {
    let both = Both::start(&["-keypool=20"]);
    both.restore("w", kind, PHRASE);
    both.restore("other", kind, OTHER_PHRASE);
    let [address, change] = ["", "change"].map(|label| both.address("w", label));
    let theirs = both.address("other", "");
    let key = public_key(&both, "other", &theirs);
    both.mine(1, &theirs);
    both.mine(100, NOBODY);
    let script = both.ok("", "createmultisig", json!([1, [key]]));
    let (redeem, shared) =
        (as_str(field(&script, "redeemScript")), as_str(field(&script, "address")));
    let pay = |outputs: Value| {
        let txid = both.text("other", "sendmany", json!(["", outputs]));
        both.relay("other", &txid)
    };
    let external = pay(json!({&address: 20, shared: 4, &theirs: 5}));
    let [external, plain] = [shared, &theirs].map(|to| paid_to(&both, &external, to));
    let foreign = |coin: &Coin| outpoints(std::slice::from_ref(coin));
    both.ok("other", "lockunspent", json!([false, foreign(&plain)]));
    both.mine(30, NOBODY);
    pay(json!({&address: 7}));
    both.mine(2, NOBODY);
    pay(json!({&address: 3}));

    // What each command calls the same thing.
    let send = json!({"add_to_wallet": false, "change_address": change, "change_position": 0});
    let fund = json!({"changeAddress": change, "changePosition": 0});
    let sweep = json!({"add_to_wallet": false});
    let raw = both.text("w", "createrawtransaction", json!([[], [{NOBODY: 2}]]));
    let paid = |options: &Value| {
        let shown = both.ok("w", "send", json!([{NOBODY: 2}, null, null, null, options]));
        assert!(field(&shown, "complete").is_true(), "{}", shown.write());
    };
    let deep = json!({"minconf": 30});
    let chosen = [
        deep.clone(),
        json!({"maxconf": 10, "minconf": 1}),
        json!({"include_unsafe": true, "maxconf": 0}),
        json!({"minconf": 30, "maxconf": 32}),
    ];
    let modes = [
        json!({"conf_target": 6, "estimate_mode": "conservative"}),
        json!({"conf_target": 2, "estimate_mode": "economical"}),
        json!({"conf_target": 1008, "estimate_mode": "CONSERVATIVE"}),
        json!({"fee_rate": 7}),
        json!({"fee_rate": "3.21", "estimate_mode": "unset"}),
        json!({"include_watching": true}),
        json!({"include_watching": false}),
    ];
    for more in chosen.iter().chain(&modes.each_ref().map(|more| with(&deep, more))) {
        paid(&with(&send, more));
    }
    for more in [json!({"psbt": true}), json!({"psbt": false})] {
        both.ok(
            "w",
            "send",
            json!([{NOBODY: 2}, null, null, null, with(&with(&send, &deep), &more)]),
        );
    }
    both.ok("w", "send", json!([{NOBODY: 2}, 6, "economical", null, with(&send, &deep)]));
    paid(&with(&with(&send, &deep), &json!({"lock_unspents": true})));
    unlock(&both, "w", 1);

    for more in &chosen {
        // `sendall` never takes a coin that is not safe.
        if more["include_unsafe"].is_null() {
            both.ok("w", "sendall", json!([[NOBODY], null, null, null, with(&sweep, more)]));
        }
    }
    for more in modes.iter().chain(&[
        json!({"psbt": true}),
        json!({"locktime": 9}),
        json!({"send_max": true}),
    ]) {
        let options = with(&with(&sweep, &deep), more);
        both.ok("w", "sendall", json!([[NOBODY], null, null, null, options]));
    }
    both.ok("w", "sendall", json!([[NOBODY], 6, "economical", null, with(&sweep, &deep)]));
    let sweeping = |more: &Value| {
        let options = with(&sweep, more);
        let shown = both.ok("w", "sendall", json!([[NOBODY], null, null, null, options]));
        both.ok("", "decoderawtransaction", json!([as_str(field(&shown, "hex"))])).write()
    };
    let coin = Coin::read(&as_array(&both.ok("w", "listunspent", json!([30])))[0]);
    let input = json!({"txid": coin.txid, "vout": coin.vout});
    let given = |input: &Value| sweeping(&json!({"inputs": [input]}));
    assert_ne!(given(&input), given(&with(&input, &json!({"sequence": 12}))));
    // dashd takes this option and does nothing with it.
    let solving = with(&deep, &json!({"solving_data": {"pubkeys": [key]}}));
    assert_eq!(sweeping(&solving), sweeping(&deep));
    both.ok(
        "w",
        "sendall",
        json!([
            [NOBODY],
            null,
            null,
            null,
            with(&with(&sweep, &deep), &json!({"lock_unspents": true}))
        ]),
    );
    unlock(&both, "w", 1);

    let funded = |options: &Value| {
        let shown = both.ok("w", "fundrawtransaction", json!([raw, options]));
        both.ok("", "decoderawtransaction", json!([as_str(field(&shown, "hex"))]));
        let psbt = both.ok("w", "walletcreatefundedpsbt", json!([[], {NOBODY: 2}, 0, options]));
        both.ok("", "decodepsbt", json!([as_str(field(&psbt, "psbt"))]));
    };
    for more in chosen.iter().chain(
        &[
            json!({"conf_target": 6}),
            json!({"conf_target": 2, "estimate_mode": "economical"}),
            json!({"fee_rate": 7}),
            json!({"feeRate": 0.0001}),
            json!({"includeWatching": true}),
            json!({"includeWatching": false}),
            json!({"use_cj": false}),
        ]
        .map(|more| with(&deep, &more)),
    ) {
        funded(&with(&fund, more));
    }
    let locks = with(&with(&fund, &deep), &json!({"lockUnspents": true}));
    both.ok("w", "walletcreatefundedpsbt", json!([[], {NOBODY: 2}, 0, locks]));
    unlock(&both, "w", 1);
    let options = with(&fund, &deep);
    for params in [
        json!([[], {NOBODY: 2}, 9, options, true]),
        json!([[], {NOBODY: 2}, 9, options, false]),
        json!([[], [{NOBODY: 2}, {"data": "00ff"}], 0, options]),
    ] {
        both.ok("w", "walletcreatefundedpsbt", params);
    }

    // Without fee estimates a target means the fallback fee, and no target the wallet's own.
    both.ok("w", "settxfee", json!([0.0002]));
    let paying = json!([{NOBODY: 2}]);
    for target in [
        json!({"conf_target": 6, "estimate_mode": "conservative"}),
        json!({"conf_target": 2, "estimate_mode": "economical"}),
    ] {
        for (method, first, options) in [
            ("send", json!([paying, null, null, null]), &send),
            ("sendall", json!([[NOBODY], null, null, null]), &sweep),
            ("fundrawtransaction", json!([raw]), &fund),
            ("walletcreatefundedpsbt", json!([[], paying, 0]), &fund),
        ] {
            let reply = |options: Value| {
                let mut params = first.as_array().expect("a list").clone();
                params.push(options);
                both.ok("w", method, json!(params)).write()
            };
            let own = with(options, &deep);
            assert_ne!(reply(own.clone()), reply(with(&own, &target)), "{method} {target}");
        }
    }
    both.ok("w", "settxfee", json!([0]));

    // Coins that are not the wallet's: it must be told what they need.
    let described = |text: String| {
        let info = both.ok("", "getdescriptorinfo", json!([text]));
        json!({"solving_data": {"descriptors": [as_str(field(&info, "descriptor"))]}})
    };
    let told = [
        (&external, json!({"solving_data": {"pubkeys": [key], "scripts": [redeem]}})),
        (&external, described(format!("sh(multi(1,{key}))"))),
        (&plain, json!({"solving_data": {"pubkeys": [key]}})),
        (&plain, described(format!("pkh({key})"))),
    ];
    for (coin, more) in &told {
        let inputs = json!({"inputs": foreign(coin), "add_inputs": false});
        let options = with(&with(&send, &inputs), more);
        let shown = both.ok("w", "send", json!([{NOBODY: 2}, null, null, null, options]));
        assert!(!field(&shown, "complete").is_true());
        let raw = both.text("w", "createrawtransaction", json!([foreign(coin), [{NOBODY: 2}]]));
        let options = with(&with(&fund, &json!({"add_inputs": false})), more);
        both.ok("w", "fundrawtransaction", json!([raw, options]));
        both.ok("w", "walletcreatefundedpsbt", json!([foreign(coin), {NOBODY: 2}, 0, options]));
        both.refused(
            "w",
            "fundrawtransaction",
            json!([raw, with(&fund, &json!({"add_inputs": false}))]),
            "",
        );
    }
    let raw = both.text("w", "createrawtransaction", json!([foreign(&external), [{NOBODY: 2}]]));
    let coin = json!({"txid": external.txid, "vout": external.vout});
    let bare = with(&fund, &json!({"add_inputs": false}));
    for size in [148, 400] {
        let sized = with(&coin, &json!({"size": size}));
        let options = with(&bare, &json!({"input_sizes": [sized]}));
        both.ok("w", "fundrawtransaction", json!([raw, options]));
        both.ok("w", "walletcreatefundedpsbt", json!([[sized], {NOBODY: 2}, 0, bare]));
        let sequence = with(&sized, &json!({"sequence": 12}));
        both.ok("w", "walletcreatefundedpsbt", json!([[sequence], {NOBODY: 2}, 0, bare]));
    }

    both.ok(
        "w",
        "sendmany",
        json!(["", {NOBODY: 2, &theirs: 19.5}, 1, false, "", [], false, false, 6, "economical"]),
    );
    both.compare_money("w");
    if kind == Kind::Legacy {
        watched_coins(&both, &key, &plain, &change);
    }
    both.stop();
}

/// A wallet that can spend nothing and watches `key`, which `coin` pays: whether it may use the coin.
fn watched_coins(both: &Both, key: &str, coin: &Coin, change: &str) {
    both.create("watching", Kind::Legacy);
    both.ok("watching", "importpubkey", json!([key]));
    let coins = both.ok("watching", "listunspent", json!([30]));
    assert_eq!(
        as_array(&coins).iter().map(Coin::read).collect::<Vec<_>>(),
        std::slice::from_ref(coin)
    );
    let raw = both.text("", "createrawtransaction", json!([[], [{NOBODY: 2}]]));
    let deep = json!({"minconf": 30});
    for watching in [true, false] {
        let send = json!({"add_to_wallet": false, "include_watching": watching});
        let paid = json!({"change_address": change, "change_position": 0});
        let fund = with(
            &deep,
            &json!({"changeAddress": change, "changePosition": 0,
                                       "includeWatching": watching}),
        );
        let named = with(
            &deep,
            &json!({"change_address": change, "change_position": 0,
                                        "include_watching": watching}),
        );
        for (method, params) in [
            ("send", json!([{NOBODY: 2}, null, null, null, with(&with(&send, &paid), &deep)])),
            ("sendall", json!([[NOBODY], null, null, null, with(&send, &deep)])),
            ("fundrawtransaction", json!([raw, fund])),
            ("fundrawtransaction", json!([raw, named])),
            ("walletcreatefundedpsbt", json!([[], {NOBODY: 2}, 0, fund])),
            ("walletcreatefundedpsbt", json!([[], {NOBODY: 2}, 0, named])),
        ] {
            let reply = both.call("watching", method, params);
            assert_eq!(reply.is_ok(), watching, "{method} {:?}", reply.err());
        }
    }
}

#[test]
fn funding_options_are_dashds() {
    funding(Kind::Descriptors);
}

#[test]
fn funding_options_of_a_legacy_wallet_are_dashds() {
    funding(Kind::Legacy);
}

/// What a list leaves out. All coins of the wallet are outputs of one transaction, so dashd goes
/// through them in their order: three plain ones, one worth less than its fee, a denomination, a
/// CoinJoin collateral and a masternode's collateral.
fn filters(kind: Kind) {
    let both = Both::start(&["-keypool=20"]);
    both.restore("w", kind, PHRASE);
    both.restore("other", kind, OTHER_PHRASE);
    let theirs = both.address("other", "");
    both.mine(3, &theirs);
    both.mine(100, NOBODY);
    let own: Vec<_> = (0..7).map(|n| both.address("w", ["one", "two"][n % 2])).collect();
    let outputs = json!([{&own[0]: 1}, {&own[1]: 2}, {&own[2]: 3}, {&own[3]: "0.00000600"},
                         {&own[4]: "1.00001"}, {&own[5]: "0.0002"}, {&own[6]: 1000}, {NOBODY: 400}]);
    let coins = both.coins("other", &theirs);
    let raw = both.text("", "createrawtransaction", json!([outpoints(&coins), outputs]));
    let raw = both.ok(
        "other",
        "fundrawtransaction",
        json!([raw, {"add_inputs": false, "changePosition": 8}]),
    );
    let signed =
        both.ok("other", "signrawtransactionwithwallet", json!([as_str(field(&raw, "hex"))]));
    both.send_raw(as_str(field(&signed, "hex")));
    let before = both.miner.best_hash();
    both.mine(3, NOBODY);

    let coins = |options: Value| {
        let params = json!([1, 9_999_999, [], true, options]);
        as_array(&both.ok("w", "listunspent", params)).len()
    };
    let all = [
        (json!({"minimumAmount": 2}), 3),
        (json!({"minimumAmount": "1.00000001"}), 4),
        (json!({"maximumAmount": 2}), 5),
        (json!({"maximumAmount": 2, "minimumAmount": 1}), 3),
        (json!({"maximumCount": 2}), 2),
        (json!({"maximumCount": 0}), 7),
        (json!({"minimumSumAmount": 3}), 2),
        (json!({"minimumSumAmount": 2000}), 7),
        (json!({"minimumSumAmount": 6, "maximumCount": 1}), 1),
        (json!({"coinType": 0}), 7),
        (json!({"coinType": 1}), 0),
        (json!({"coinType": 2}), 1),
        (json!({"coinType": 3}), 5),
        (json!({"coinType": 4}), 1),
        (json!({"coinType": 5}), 1),
    ];
    for (options, count) in all {
        assert_eq!(coins(options.clone()), count, "{options}");
    }
    both.refused("w", "listunspent", json!([1, 9, [], true, {"coinType": 9}]), "Invalid coinType");

    for least in [json!(1), json!("2.5"), json!(0), json!(100)] {
        both.ok("w", "listaddressbalances", json!([least]));
    }
    for (address, immature) in [(&own[0], json!(null)), (&own[1], json!(true))] {
        let params = json!([1, true, true, true, address, immature]);
        both.ok("w", "listreceivedbyaddress", params);
    }
    both.ok("w", "listreceivedbyaddress", json!([1, true, false, false, NOBODY]));
    both.refused("w", "listreceivedbyaddress", json!([1, true, false, false, "none"]), "invalid");

    for (label, change) in [(json!(null), true), (json!("one"), false), (json!("none"), true)] {
        both.ok("w", "listsinceblock", json!([before, 1, false, true, change, label]));
        both.ok("other", "listsinceblock", json!([before, 1, false, true, change, label]));
    }

    for more in [json!({"send_max": true}), json!({"send_max": false}), json!({})] {
        let options = with(&json!({"add_to_wallet": false, "fee_rate": 10}), &more);
        both.ok("w", "sendall", json!([[NOBODY], null, null, null, options]));
    }

    // A reward that nobody can spend yet.
    both.mine(1, &own[0]);
    for immature in [true, false] {
        both.ok("w", "getreceivedbylabel", json!(["one", 1, false, immature]));
        both.ok("w", "getreceivedbyaddress", json!([own[0], 1, false, immature]));
        both.ok("w", "listreceivedbylabel", json!([1, false, false, false, immature]));
        both.ok("w", "listreceivedbyaddress", json!([1, false, false, false, null, immature]));
        let options = json!({"include_immature_coinbase": immature});
        both.ok("w", "listunspent", json!([1, 9_999_999, [], true, options]));
    }
    both.stop();
}

#[test]
fn list_filters_are_dashds() {
    filters(Kind::Descriptors);
}

#[test]
fn list_filters_of_a_legacy_wallet_are_dashds() {
    filters(Kind::Legacy);
}

/// Imports that say more of their keys: where a range goes on, and which keys are for change or for
/// the keypool.
#[test]
fn imports_with_every_option_are_dashds() {
    let both = Both::start(&["-keypool=5"]);
    both.restore("source", Kind::Descriptors, PHRASE);
    let list = both.ok("source", "listdescriptors", json!([]));
    let ranged = as_array(field(&list, "descriptors"))
        .iter()
        .map(|entry| as_str(field(entry, "desc")).to_owned())
        .collect::<Vec<_>>();
    assert!(ranged.len() >= 2);

    // Public keys alone, so into a wallet without secrets.
    both.ok("", "createwallet", json!(["ranged", true, true, "", false, true, true]));
    for (next, internal) in [(json!(3), false), (json!(0), true)] {
        let request = json!([{"desc": ranged[usize::from(internal)], "timestamp": "now",
            "active": true, "internal": internal, "range": [0, 9], "next_index": next}]);
        let reply =
            both.ok("ranged", "importdescriptors", request.as_array().map(|r| json!([r])).unwrap());
        assert!(reply.write().contains(r#""success":true"#), "{}", reply.write());
        both.ok("ranged", "listdescriptors", json!([]));
        let method = ["getnewaddress", "getrawchangeaddress"][usize::from(internal)];
        for _ in 0..2 {
            both.ok("ranged", method, json!([]));
        }
        both.ok("ranged", "getwalletinfo", json!([]));
    }
    let request =
        json!([[{"desc": ranged[0], "timestamp": "now", "range": [0, 9], "next_index": 99}]]);
    both.ok("ranged", "importdescriptors", request);

    both.ok("", "createwallet", json!(["keys", true, true, "", false, false, true]));
    let keys: Vec<_> = (0..4)
        .map(|_| {
            let address = both.address("source", "");
            (public_key(&both, "source", &address), address)
        })
        .collect();
    let requests = [
        json!({"scriptPubKey": {"address": keys[0].1}, "timestamp": "now", "pubkeys": [keys[0].0],
               "keypool": true}),
        json!({"scriptPubKey": {"address": keys[1].1}, "timestamp": "now", "pubkeys": [keys[1].0],
               "internal": true, "keypool": true}),
        json!({"scriptPubKey": {"address": keys[2].1}, "timestamp": "now", "internal": true}),
        json!({"scriptPubKey": {"address": keys[3].1}, "timestamp": "now", "pubkeys": [keys[2].0]}),
        json!({"desc": ranged[0], "timestamp": "now", "range": [2, 5], "keypool": true}),
        json!({"desc": ranged[1], "timestamp": "now", "range": 3, "keypool": true, "internal": true}),
        json!({"desc": ranged[0], "timestamp": "now"}),
        json!({"desc": ranged[0], "timestamp": "now", "range": [5, 2]}),
    ];
    for (i, request) in requests.into_iter().enumerate() {
        let reply = both.ok("keys", "importmulti", json!([[request], {"rescan": false}])).write();
        assert_eq!(reply.contains(r#""success":true"#), i < 6, "{reply}");
        both.ok("keys", "getwalletinfo", json!([]));
    }
    for (_, address) in &keys {
        both.ok("keys", "getaddressinfo", json!([address]));
    }
    for method in ["getnewaddress", "getrawchangeaddress"] {
        for _ in 0..5 {
            both.ok("keys", method, json!([]));
        }
        both.refused("keys", method, json!([]), "This wallet has no available keys");
    }
    both.stop();
}

/// Whether a wallet comes back at the next start, a restored phrase looks for its payments, and a
/// wallet of the latest version stays as it is.
#[test]
fn restored_and_upgraded_wallets_are_dashds() {
    let mut both = Both::start(&["-keypool=20"]);
    both.restore("w", Kind::Descriptors, PHRASE);
    let address = both.address("w", "");
    both.mine(2, &address);
    for (i, node) in both.nodes.iter().enumerate() {
        let path = node.datadir.join("saved");
        let reply = Both::ask(node, "w", "backupwallet", &json!([path]));
        assert!(reply.is_ok(), "{i} {reply:?}");
    }
    let starts = |both: &Both, name: &str, load: Value| {
        let [theirs, ours] = both.nodes.each_ref().map(|node| {
            let params = json!([name, node.datadir.join("saved"), load]);
            Both::ask(node, "", "restorewallet", &params).unwrap().write()
        });
        assert_eq!(ours, theirs, "restorewallet {name} {load}");
        assert_eq!(theirs, format!(r#"{{"name":"{name}"}}"#));
    };
    for (name, load) in [("yes", json!(true)), ("no", json!(false)), ("null", json!(null))] {
        starts(&both, name, load);
        both.ok(name, "getwalletinfo", json!([]));
    }
    both.restart(&[]);
    let loaded = both.ok("", "listwallets", json!([])).write();
    assert_eq!(["yes", "no", "null"].map(|name| loaded.contains(name)), [true, false, false]);

    for (name, kind) in [("new", Kind::Descriptors), ("old", Kind::Legacy)] {
        for rescan in [true, false] {
            let wallet = format!("{name}-{rescan}");
            both.create(&wallet, kind);
            both.ok(&wallet, "upgradetohd", json!([PHRASE, "", "", rescan]));
            let balance = field(&both.ok(&wallet, "getbalances", json!([])), "mine").write();
            assert_eq!(balance.contains(r#""immature":1000.0"#), rescan, "{balance}");
            both.ok(&wallet, "getwalletinfo", json!([]));
        }
        for (version, key, says) in [
            (json!([]), "result", "Already at latest version."),
            (json!([120_200]), "result", "Already at latest version."),
            (json!([1]), "error", "Cannot downgrade wallet from version 120200 to version 1."),
        ] {
            let reply = both.ok(&format!("{name}-true"), "upgradewallet", version);
            assert!(as_str(field(&reply, key)).starts_with(says), "{}", reply.write());
        }
    }

    // A wallet of dashd's old kind becomes one of descriptors.
    let old = both.address("old-true", "kept");
    both.ok("old-true", "importaddress", json!([NODE_ADDRESSES[0], "watched", false]));
    let [theirs, ours] = both.nodes.each_ref().map(|node| {
        let reply = Both::ask(node, "", "migratewallet", &json!(["old-true"])).unwrap();
        let Json::Obj(fields) = &reply else {
            panic!("not an object: {}", reply.write())
        };
        let fields: Vec<_> = fields
            .iter()
            .map(|(key, value)| match key.as_str() {
                "backup_path" => {
                    let path = Path::new(as_str(value));
                    assert!(path.is_file(), "{}", path.display());
                    let inside = path.strip_prefix(&node.datadir).expect("in the data directory");
                    (key.clone(), inside.display().to_string())
                }
                _ => (key.clone(), value.write()),
            })
            .collect();
        assert_eq!(as_str(field(&reply, "watchonly_name")), "old-true_watchonly");
        fields
    });
    assert_eq!(ours, theirs, "what migratewallet answers");
    for wallet in ["old-true", "old-true_watchonly"] {
        both.compare_money(wallet);
        both.ok(wallet, "getaddressinfo", json!([NODE_ADDRESSES[0]]));
        for address in [&old, &address] {
            // Two descriptors have the key, and Core tells of the one that is first in memory.
            // Core: wallet/rpc/addresses.cpp:521-524
            let [theirs, ours] = both.nodes.each_ref().map(|node| {
                let reply = Both::ask(node, wallet, "getaddressinfo", &json!([address]));
                let Ok(Json::Obj(mut fields)) = reply else {
                    panic!("{address}: {reply:?}")
                };
                fields.retain(|(key, _)| key != "parent_desc" && key != "timestamp");
                Json::Obj(fields).write()
            });
            assert_eq!(ours, theirs, "[{wallet}] {address}");
        }
        both.ok(wallet, "listlabels", json!([]));
        both.ok(wallet, "listdescriptors", json!([]));
    }
    both.stop();
}
