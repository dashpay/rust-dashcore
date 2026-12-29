//! Wallet stories of the PRD (§2), each a comparison of rdashd with dashd v24: keys, addresses and
//! dumps that come from outside (US-WAL-07), scans and wiped transactions (US-WAL-08), multisig and
//! PSBTs (US-WAL-09), signed messages (US-WAL-10), a transaction's effect before it is sent
//! (US-WAL-13), `avoid_reuse` (US-WAL-14) and a paper wallet's key (US-WAL-15); and wallets made from
//! another one's dump (US-IMP-05, US-IMP-09), an Electrum export (US-IMP-10), a seed or an extended
//! public key (US-IMP-13). `common::both` keeps the two nodes alike.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use common::both::{Both, Coin, Kind, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use std::time::{Duration, Instant};

use common::net::{Json, Node, as_array, as_i64, as_str, field};
use serde_json::{Value, json};

/// The secret keys 1, 2 and 3, which everyone knows, in regtest's form, and their public keys.
const KEYS: [(&str, &str); 3] = [
    (
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    (
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v",
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    ),
    (
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87KcLPVfXz",
        "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    ),
];

/// `descriptor` with its checksum.
fn checked(both: &Both, descriptor: &str) -> String {
    let info = both.ok("", "getdescriptorinfo", json!([descriptor]));
    let checksum = as_str(field(&info, "checksum"));
    format!("{descriptor}#{checksum}")
}

fn address_of(both: &Both, descriptor: &str) -> String {
    let addresses = both.ok("", "deriveaddresses", json!([checked(both, descriptor)]));
    as_str(&as_array(&addresses)[0]).to_owned()
}

/// A chain whose blocks are ten hours apart: `bank` has mined the first, and then has paid each
/// address 3 DASH, and 4 DASH fifty blocks later, each in a transaction of its own. Returns the
/// time of the later payments.
fn paid_twice(both: &Both, addresses: &[&str]) -> u64 {
    both.restore("bank", Kind::Descriptors, OTHER_PHRASE);
    let bank = both.address("bank", "");
    both.mine(2, &bank);
    both.mine(100, NOBODY);
    let mut time = 0;
    for (coin, amount) in both.coins("bank", &bank).into_iter().zip([3, 4]) {
        let (mut coin, mut left) = (coin, 499.9);
        for &address in addresses {
            left -= f64::from(amount) + 0.001;
            let outputs = json!([{address: amount}, {&bank: format!("{left:.8}")}]);
            let txid = both.send_raw(&both.signed("bank", &[coin], outputs));
            coin = Coin {
                txid,
                vout: 1,
            };
        }
        time = both.now();
        both.mine(1, NOBODY);
        both.mine(50, NOBODY);
    }
    time
}

/// US-WAL-07, US-WAL-15 for a legacy wallet: each import, with its scan from the time that it
/// names, gives dashd's coins and history. US-IMP-05, US-IMP-09: the dump of one node, with a seed
/// and loose keys, goes into the other and gives the same balances there.
#[test]
fn imports_into_a_legacy_wallet_are_dashds() {
    let both = Both::start(&["-keypool=5"]);
    let [first, second, third] =
        KEYS.map(|(_, public)| address_of(&both, &format!("pkh({public})")));
    let multisig = both.ok("", "createmultisig", json!([1, [KEYS[0].1, KEYS[1].1]]));
    let [shared, script] =
        ["address", "redeemScript"].map(|key| as_str(field(&multisig, key)).to_owned());
    let late = paid_twice(&both, &[&first, &second, &third, &shared]);
    let scan = both.ok("", "scantxoutset", json!(["start", [format!("combo({})", KEYS[0].1)]]));
    assert_eq!(field(&scan, "total_amount").write(), "7.00000000");

    both.restore("w", Kind::Legacy, PHRASE);
    let compare = |balance: &str, watched: &str| {
        both.compare_money("w");
        for address in [&first, &second, &third, &shared] {
            both.ok("w", "getaddressinfo", json!([address]));
        }
        let balances = both.ok("w", "getbalances", json!([]));
        assert_eq!(field(field(&balances, "mine"), "trusted").write(), balance);
        let watchonly = common::net::try_field(&balances, "watchonly");
        let watchonly = watchonly.map_or(String::new(), |w| field(w, "trusted").write());
        assert_eq!(watchonly, watched);
    };
    compare("0.00000000", "");
    both.ok("w", "importprivkey", json!([KEYS[0].0, "paper", false]));
    compare("0.00000000", "");
    both.ok("w", "rescanblockchain", json!([]));
    compare("7.00000000", "");
    both.ok("w", "importaddress", json!([second, "seen", true]));
    compare("7.00000000", "7.00000000");
    both.ok("w", "importpubkey", json!([KEYS[2].1, "known", true]));
    compare("7.00000000", "14.00000000");
    both.ok("w", "importaddress", json!([first, "", false]));
    both.ok("w", "importaddress", json!([script, "shared", true, true]));
    compare("7.00000000", "21.00000000");
    both.ok("w", "importprivkey", json!([KEYS[1].0, "both"]));
    compare("21.00000000", "7.00000000");

    // Only what came after the time of the import.
    both.create("multi", Kind::Legacy);
    let requests = json!([
        {"scriptPubKey": {"address": first}, "timestamp": late, "label": "one", "watchonly": true},
        {"scriptPubKey": {"address": second}, "timestamp": late, "keys": [KEYS[1].0]},
        {"scriptPubKey": {"address": shared}, "timestamp": late, "redeemscript": script,
         "keys": [KEYS[0].0, KEYS[1].0]},
        {"desc": checked(&both, &format!("pkh({})", KEYS[2].1)), "timestamp": "now"},
        {"scriptPubKey": {"address": third}, "timestamp": "now", "keys": [KEYS[0].0]},
    ]);
    both.ok("multi", "importmulti", json!([requests]));
    both.compare_money("multi");
    let balance = both.ok("multi", "getbalance", json!([]));
    assert_eq!(balance.write(), "12.00000000", "what was paid late to three of them");
    both.ok("multi", "rescanblockchain", json!([]));
    both.compare_money("multi");

    // Each node takes the other's dump.
    let dump = both.dump("w", "dump");
    assert!(dump.contains(KEYS[0].0) && dump.contains(&PHRASE[..20]));
    // Then each takes what the other makes of that, so one that rdashd began ends there again.
    let mut from = "dump".to_owned();
    for copy in ["copy", "copy of the copy"] {
        both.create(copy, Kind::Legacy);
        for (node, other) in [(0, 1), (1, 0)] {
            let path = both.nodes[other].datadir.join(&from);
            Both::ask(&both.nodes[node], copy, "importwallet", &json!([path])).unwrap();
        }
        let balances = both.ok(copy, "getbalances", json!([]));
        assert_eq!(field(field(&balances, "mine"), "trusted").write(), "21.00000000");
        both.compare_money(copy);
        from = format!("dump of the {copy}");
        assert!(both.dump(copy, &from).contains(KEYS[0].0));
    }
    for (method, params) in [("importdescriptors", json!([[]])), ("listdescriptors", json!([]))] {
        assert_eq!(both.call("w", method, params).unwrap_err().code, -4, "{method}");
    }
    both.stop();
}

/// US-WAL-07 for a descriptor wallet: `importdescriptors` with and without keys, for one address
/// and for a range, from the start and from a time.
#[test]
fn imports_into_a_descriptor_wallet_are_dashds() {
    let both = Both::start(&["-keypool=5"]);
    let phrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    both.restore("source", Kind::Descriptors, phrase);
    let ranged = both.address("source", "");
    let [first, second, _] = KEYS.map(|(_, public)| address_of(&both, &format!("pkh({public})")));
    let shared = format!("sh(multi(1,{},{}))", KEYS[1].1, KEYS[2].1);
    let late = paid_twice(&both, &[&first, &second, &address_of(&both, &shared), &ranged]);

    let import = |wallet: &str, requests: Value| {
        both.ok(wallet, "importdescriptors", json!([requests]));
        both.ok(wallet, "listdescriptors", json!([]));
        both.compare_money(wallet);
        both.ok(wallet, "getbalance", json!([])).write()
    };
    let with_key = checked(&both, &format!("pkh({})", KEYS[0].0));
    both.restore("w", Kind::Descriptors, PHRASE);
    let early = json!([{"desc": with_key, "timestamp": 0, "label": "paper"}]);
    assert_eq!(import("w", early), "7.00000000");
    let with_public =
        json!([{"desc": checked(&both, &format!("pkh({})", KEYS[1].1)), "timestamp": 0}]);
    let reply = both.ok("w", "importdescriptors", json!([with_public]));
    assert!(reply.write().contains("Cannot import descriptor without"));

    let list = both.ok("source", "listdescriptors", json!([true]));
    let entries = as_array(field(&list, "descriptors"));
    let active = entries.iter().map(|entry| {
        let internal = common::net::try_field(entry, "internal").is_some_and(Json::is_true);
        json!({"desc": as_str(field(entry, "desc")), "timestamp": late, "range": [0, 10],
               "internal": internal, "active": false})
    });
    assert_eq!(import("w", active.collect()), "11.00000000", "the late payment to the range");
    let whole = as_str(field(&entries[0], "desc"));
    let again = json!([{"desc": whole, "timestamp": 0, "range": [0, 20], "active": true}]);
    import("w", again);
    let own = both.address("w", "from the new descriptor");

    // A transaction that the wallet has already pays the descriptor too. Core's balance
    // has that coin after the next load (AD-WL2-5).
    let third = format!("pkh({})", KEYS[2].0);
    let coin = &both.coins("w", &first)[..1];
    let outputs = json!([{address_of(&both, &third): 1}, {&own: 1.999}]);
    both.send_raw(&both.signed("w", coin, outputs));
    both.mine(1, NOBODY);
    both.mine(20, NOBODY);
    let balance = both.ok("w", "getbalance", json!([])).write();
    let coins = as_array(&both.ok("w", "listunspent", json!([]))).len();
    let request = json!([[{"desc": checked(&both, &third), "timestamp": "now"}]]);
    both.ok("w", "importdescriptors", request);
    assert_eq!(as_array(&both.ok("w", "listunspent", json!([]))).len(), coins + 1);
    let [theirs, ours] = both
        .nodes
        .each_ref()
        .map(|node| Both::ask(node, "w", "getbalance", &json!([])).unwrap().write());
    assert_eq!(theirs, balance);
    assert_ne!(ours, balance);
    both.ok("", "unloadwallet", json!(["w"]));
    both.ok("", "loadwallet", json!(["w"]));
    both.compare_money("w");
    assert_eq!(both.ok("w", "getbalance", json!([])).write(), ours);

    both.ok("", "createwallet", json!(["watch", true, true, "", false, true, true]));
    let watched = json!([
        {"desc": checked(&both, &format!("addr({second})")), "timestamp": late, "label": "seen"},
        {"desc": checked(&both, &shared), "timestamp": 0},
        {"desc": checked(&both, &format!("combo({})", KEYS[0].1)), "timestamp": "now"},
        {"desc": "pkh(nonsense)", "timestamp": 0},
    ]);
    // One scan from the lowest time serves them all.
    assert_eq!(import("watch", watched), "18.00000000");
    both.ok("watch", "rescanblockchain", json!([]));
    both.compare_money("watch");

    let path = both.miner.datadir.join("no file");
    for (method, params) in [
        ("importprivkey", json!([KEYS[1].0])),
        ("importaddress", json!([second])),
        ("importpubkey", json!([KEYS[1].1])),
        ("importmulti", json!([[]])),
        ("importwallet", json!([path])),
        ("dumpwallet", json!([path])),
        ("dumpprivkey", json!([second])),
    ] {
        assert_eq!(both.call("w", method, params).unwrap_err().code, -4, "{method}");
    }
    both.stop();
}

/// US-IMP-10: what an Electrum export gives a wallet, in both formats and in the forms that the
/// lines and the entries can have, from the start of the chain and from a later block.
#[test]
fn electrum_exports_are_imported_as_on_dashd() {
    /// The secret key 4 in the form for an uncompressed public key, and that public key.
    const UNCOMPRESSED: (&str, &str) = (
        "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgx9rcrL7",
        "04e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13\
         51ed993ea0d455b75642e2098ea51448d967ae33bfbdfe40cfe97bdc47739922",
    );
    let mut both = Both::start(&["-keypool=5"]);
    let addresses = [KEYS[0].1, KEYS[1].1, KEYS[2].1, UNCOMPRESSED.1]
        .map(|public| address_of(&both, &format!("pkh({public})")));
    let [first, second, third, fourth] = &addresses;
    paid_twice(&both, &[first, second, third, fourth]);
    let secrets = [KEYS[0].0, KEYS[1].0, KEYS[2].0, UNCOMPRESSED.0];
    let [one, two, three, four] = secrets;

    let file = |name: &str, text: &str| {
        let path = both.miner.datadir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let compare = |wallet: &str, balance: &str| {
        both.compare_money(wallet);
        for address in &addresses {
            both.ok(wallet, "getaddressinfo", json!([address]));
            let _ = both.call(wallet, "dumpprivkey", json!([address]));
        }
        assert_eq!(both.ok(wallet, "getbalance", json!([])).write(), balance);
    };

    // The next load forgets the first key's time.
    let import = |wallet: &str, params: Value| {
        both.ok(wallet, "importelectrumwallet", params);
        both.ok(wallet, "getwalletinfo", json!([]));
        // dashd warns of a second load within a minute, for its automatic backup.
        both.later(60);
        both.ok("", "unloadwallet", json!([wallet]));
        both.ok("", "loadwallet", json!([wallet]));
    };

    // With the prefix, without it, with a line end of Windows, twice, and lines that give no key.
    let csv = file(
        "export.csv",
        &format!(
            "address,private_key\n{first},p2pkh:{one}\n{second},{two}\n\n{third},{three}\r\n\
             {first},{one}\n{fourth}\n{fourth},\n{fourth},p2pkh:x:{four}\n{fourth},p2pkh:{four}x\n\
             {fourth}, {four},more\n,,{four}"
        ),
    );
    both.create("csv", Kind::Legacy);
    import("csv", json!([csv]));
    compare("csv", "28.00000000");
    import("csv", json!([csv, 10_000]));
    compare("csv", "28.00000000");

    // No name comes twice: Core then reads the first entry twice, and rdashd reads both (BL-1373).
    let json_file = file(
        "export.json",
        &format!(
            r#"{{"{first}": "p2pkh:{one}", "{second}": 5, "": null, "{third}": "a:b:{three}",
                "{fourth}": "{four}", "list": ["{three}"]}}"#
        ),
    );
    both.create("json", Kind::Legacy);
    import("json", json!([json_file, 110]));
    compare("json", "8.00000000");
    both.ok("json", "rescanblockchain", json!([]));
    compare("json", "14.00000000");

    // Into a wallet that has a seed and one of the keys.
    both.restore("w", Kind::Legacy, PHRASE);
    both.ok("w", "importprivkey", json!([two, "had", false]));
    both.ok("w", "importelectrumwallet", json!([csv, 0]));
    compare("w", "28.00000000");
    assert!(both.dump("w", "with keys of Electrum").contains(one));
    both.ok("w", "encryptwallet", json!(["pass"]));
    both.refused("w", "importelectrumwallet", json!([csv]), "walletpassphrase");
    both.ok("w", "walletpassphrase", json!(["pass", 60]));
    both.ok("w", "importelectrumwallet", json!([json_file]));
    compare("w", "28.00000000");

    // Into a wallet that watches one of the keys, and the address of another one.
    both.create("watch", Kind::Legacy);
    both.ok("watch", "importpubkey", json!([KEYS[0].1, "", false]));
    both.ok("watch", "importaddress", json!([second, "", false]));
    both.ok("watch", "importelectrumwallet", json!([csv]));
    compare("watch", "28.00000000");
    both.dump("watch", "with keys that it watched");

    // Without a new key too, the first key's time goes down to the block's.
    both.create("had", Kind::Legacy);
    let known = json!([[{"scriptPubKey": {"address": first}, "timestamp": "now", "keys": [one]}],
        {"rescan": false}]);
    both.ok("had", "importmulti", known);
    let only_known = file("known.csv", &format!("address,private_key\n{first},{one}"));
    for (path, height) in [(only_known, 100), (file("none.csv", ""), 50)] {
        both.ok("had", "importelectrumwallet", json!([path, height]));
        both.ok("had", "getwalletinfo", json!([]));
        both.ok("had", "getaddressinfo", json!([first]));
    }

    let missing = both.miner.datadir.join("missing.csv");
    for (params, reason) in [
        (json!([csv, -1]), "non-negative"),
        (json!([missing]), "Cannot open"),
        (json!([file("export", "")]), ""),
        (json!([file("export.txt", "")]), "wrong extension"),
        (json!([file("empty.json", "")]), "Cannot parse"),
        (json!([file("half.json", &format!(r#"{{"{first}": "{one}""#))]), "Cannot parse"),
        (json!([file("list.json", &format!(r#"["{one}"]"#))]), ""),
        (json!([file("number.json", "5")]), ""),
    ] {
        both.refused("json", "importelectrumwallet", params, reason);
    }
    for (name, text) in
        [("no.csv", ""), ("no lines.csv", "address,private_key\n"), ("no.json", "{}")]
    {
        import("json", json!([file(name, text)]));
    }
    compare("json", "14.00000000");
    both.create("new", Kind::Descriptors);
    both.refused("new", "importelectrumwallet", json!([csv]), "");

    both.restart(&[]);
    for wallet in ["csv", "json"] {
        both.compare_money(wallet);
    }
    both.stop();
}

/// US-IMP-10, US-WAL-07: the times that keys have which the wallet watches first, in memory and after
/// a load, before and after their secret keys come. The wallets are encrypted, as dashd's others
/// refuse the secret key of a key with an origin (AD-WL2-9).
#[test]
fn times_of_watched_keys_are_dashds() {
    /// The public key of the secret key 4.
    const FOURTH: &str = "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";
    let both = Both::start(&["-keypool=5"]);
    let [first, second, third] = KEYS.map(|(_, public)| public);
    let multisig = format!("sh(multi(1,[d34db33f/7]{FOURTH},{first}))");
    let addresses = [first, second, third, FOURTH]
        .map(|public| format!("pkh({public})"))
        .iter()
        .chain([&multisig])
        .map(|desc| address_of(&both, desc))
        .collect::<Vec<_>>();
    let load = |wallet: &str| {
        both.later(60);
        both.ok("", "unloadwallet", json!([wallet]));
        both.ok("", "loadwallet", json!([wallet]));
    };
    let compare = |wallet: &str| {
        for address in &addresses {
            both.ok(wallet, "getaddressinfo", json!([address]));
        }
        both.ok(wallet, "getwalletinfo", json!([]));
    };
    let lines = KEYS.map(|(secret, _)| format!("address,{secret}\n")).concat();
    let csv = both.miner.datadir.join("export.csv");
    std::fs::write(&csv, format!("address,private_key\n{lines}")).unwrap();
    let late = both.now() - 5;
    let described = |desc: &str| json!({"desc": checked(&both, desc), "timestamp": late});
    // A descriptor gives each key an origin, and this does not.
    let bare = |public: &str| {
        let address = address_of(&both, &format!("pkh({public})"));
        json!({"scriptPubKey": {"address": address}, "pubkeys": [public], "timestamp": late,
            "watchonly": true})
    };
    let import = |wallet: &str, requests: &[Value]| {
        both.ok(wallet, "importmulti", json!([requests, {"rescan": false}]));
        compare(wallet);
    };

    for (wallet, loads) in [("kept", false), ("loaded", true)] {
        both.restore(wallet, Kind::Legacy, PHRASE);
        both.ok(wallet, "encryptwallet", json!(["pass"]));
        let unlock = || both.ok(wallet, "walletpassphrase", json!(["pass", 600]));
        let perhaps_load = || {
            if loads {
                load(wallet);
                unlock();
                compare(wallet);
            }
        };
        unlock();
        let origin = described(&format!("pkh([d34db33f/44'/1'/0']{first})"));
        import(wallet, &[origin, bare(second), described(&format!("pk({third})"))]);
        perhaps_load();
        import(wallet, &[described(&multisig)]);
        perhaps_load();
        both.dump(wallet, &format!("{wallet} watches"));
        import(wallet, &[described(&format!("pkh([d34db33f/1]{second})"))]);
        perhaps_load();
        both.ok(wallet, "importelectrumwallet", json!([csv]));
        compare(wallet);
        both.dump(wallet, wallet);
        load(wallet);
        unlock();
        compare(wallet);
        both.dump(wallet, &format!("{wallet} again"));
    }

    // The next load gives the keys of a pool the time that they came into it.
    both.ok("", "createwallet", json!(["watch", true, true, "", false, false, true]));
    let in_pool = |mut request: Value| {
        request["keypool"] = true.into();
        request
    };
    import(
        "watch",
        &[in_pool(described(&format!("pkh([d34db33f/1]{first})"))), in_pool(bare(second))],
    );
    load("watch");
    compare("watch");

    // The scan finds a block from before the import, and its time stays.
    both.create("paid", Kind::Legacy);
    both.mine(1, &addresses[1]);
    let mut request = bare(second);
    request["timestamp"] = "now".into();
    both.ok("paid", "importmulti", json!([[request]]));
    compare("paid");
    load("paid");
    compare("paid");
    both.stop();
}

/// US-IMP-13: a wallet made from another one's seed hands out its addresses and has its coins, and
/// one made from its extended public keys watches them. `import_wallets` has the extended secret
/// keys.
#[test]
fn seeds_and_extended_public_keys_are_imported_as_on_dashd() {
    let both = Both::start(&["-keypool=5"]);
    // The seed of a legacy wallet is a secret key in the form for wallets.
    both.create("seeded", Kind::Legacy);
    both.refused("seeded", "sethdseed", json!([true, "nonsense"]), "Invalid");
    both.ok("seeded", "sethdseed", json!([true, KEYS[0].0]));
    both.refused("seeded", "sethdseed", json!([true, KEYS[1].0]), "already has a seed");
    both.create("later", Kind::Legacy);
    both.ok("later", "importprivkey", json!([KEYS[0].0, "", false]));
    both.refused("later", "sethdseed", json!([true, KEYS[0].0]), "Already have this key");
    both.ok("later", "sethdseed", json!([false, KEYS[1].0]));
    both.restore("source", Kind::Descriptors, PHRASE);

    let hand_out = |wallet: &str| {
        let receive: Vec<_> = (0..8).map(|_| both.address(wallet, "")).collect();
        let change = both.text(wallet, "getrawchangeaddress", json!([]));
        for address in receive.iter().chain([&change]) {
            both.ok(wallet, "getaddressinfo", json!([address]));
        }
        (receive, change)
    };
    let (seeded, seeded_change) = hand_out("seeded");
    hand_out("later");
    let (source, source_change) = hand_out("source");
    paid_twice(&both, &[&seeded[0], &seeded[7], &seeded_change, &source[7], &source_change]);
    for (wallet, balance) in [("seeded", "21.00000000"), ("source", "14.00000000")] {
        both.compare_money(wallet);
        assert_eq!(both.ok(wallet, "getbalance", json!([])).write(), balance);
    }
    for wallet in ["seeded", "later"] {
        both.ok(wallet, "dumphdinfo", json!([]));
        both.dump(wallet, &format!("dump of {wallet}"));
    }
    // The same seed again finds the coins again.
    both.create("again", Kind::Legacy);
    both.ok("again", "sethdseed", json!([true, KEYS[0].0]));
    assert_eq!(hand_out("again"), (seeded, seeded_change));
    both.ok("again", "rescanblockchain", json!([]));
    both.compare_money("again");

    // The source's list with public keys only, whole.
    let list = both.ok("source", "listdescriptors", json!([]));
    let entries = as_array(field(&list, "descriptors"));
    let import = |wallet: &str, requests: &[Value]| {
        both.ok("", "createwallet", json!([wallet, true, true, "", false, true, true]));
        let reply = both.ok(wallet, "importdescriptors", json!([requests]));
        for result in as_array(&reply) {
            assert!(field(result, "success").is_true(), "{}", reply.write());
        }
        both.ok(wallet, "listdescriptors", json!([]));
        both.compare_money(wallet);
    };
    let requests: Vec<_> = entries
        .iter()
        .map(|entry| {
            let is = |key| common::net::try_field(entry, key).is_some_and(Json::is_true);
            json!({"desc": as_str(field(entry, "desc")), "timestamp": 0, "range": [0, 20],
                   "active": is("active"), "internal": is("internal")})
        })
        .collect();
    import("public", &requests);
    assert_eq!(both.ok("public", "getbalance", json!([])).write(), "14.00000000");
    for address in source.iter().chain([&source_change]) {
        let info = both.ok("public", "getaddressinfo", json!([address]));
        assert!(field(&info, "ismine").is_true(), "{address}");
    }
    hand_out("public");
    both.refused("public", "listdescriptors", json!([true]), "");

    // New descriptors made of an extended public key from there.
    let descriptor = as_str(field(&entries[0], "desc"));
    let start = descriptor.find("tpub").expect("an extended public key");
    let key: String = descriptor[start..].chars().take_while(char::is_ascii_alphanumeric).collect();
    let requests = [("7", false), ("8", true)].map(|(branch, internal)| {
        json!({"desc": checked(&both, &format!("pkh({key}/{branch}/*)")), "timestamp": "now",
               "range": [0, 20], "active": true, "internal": internal})
    });
    import("watching", &requests);
    let (receive, _) = hand_out("watching");
    both.mine(1, &receive[0]);
    both.mine(100, NOBODY);
    both.compare_money("watching");
    assert_ne!(both.ok("watching", "getbalance", json!([])).write(), "0.00000000");
    let bare = json!([[{"desc": format!("pkh({key})"), "timestamp": "now"}]]);
    both.ok("watching", "importdescriptors", bare);
    both.stop();
}

/// US-WAL-08: parts of the chain scanned again, `wipewallettxes` and what a scan brings back.
fn scans(kind: Kind) {
    let both = Both::start(&["-keypool=5"]);
    both.restore("w", kind, PHRASE);
    let address = both.address("w", "");
    paid_twice(&both, &[&address]);
    let spent = &both.coins("w", &address)[..1];
    both.send_raw(&both.signed("w", spent, json!([{NOBODY: 1}, {&address: 1.9999}])));
    both.compare_money("w");
    both.ok("w", "abortrescan", json!([]));

    // A transaction goes and comes back with a proof of its block. One of another wallet is not
    // taken.
    let paid = both.ok("w", "gettransaction", json!([spent[0].txid]));
    let [tx, block] = ["hex", "blockhash"].map(|key| as_str(field(&paid, key)).to_owned());
    let proof = both.text("", "gettxoutproof", json!([[spent[0].txid], block]));
    both.ok("w", "removeprunedfunds", json!([spent[0].txid]));
    both.compare_money("w");
    both.refused("w", "gettransaction", json!([spent[0].txid]), "non-wallet transaction");
    both.refused("w", "removeprunedfunds", json!([spent[0].txid]), "does not exist in wallet");
    both.ok("w", "importprunedfunds", json!([tx, proof]));
    both.compare_money("w");
    both.create("empty", kind);
    both.refused("empty", "importprunedfunds", json!([tx, proof]), "No addresses in wallet");
    both.refused("w", "importprunedfunds", json!([tx, "00"]), "");
    for keep_confirmed in [true, false] {
        both.ok("w", "wipewallettxes", json!([keep_confirmed]));
        both.compare_money("w");
    }
    assert_eq!(both.ok("w", "listtransactions", json!([])).write(), "[]");
    for range in [json!([0, 50]), json!([103, 103]), json!([120, 130]), json!([100]), json!([])] {
        both.ok("w", "rescanblockchain", range);
        both.compare_money("w");
    }
    both.refused("w", "rescanblockchain", json!([10, 5]), "stop_height must be greater");
    both.refused("w", "rescanblockchain", json!([1000]), "Invalid start_height");
    both.stop();
}

#[test]
fn scans_are_dashds() {
    scans(Kind::Descriptors);
}

#[test]
fn scans_of_a_legacy_wallet_are_dashds() {
    scans(Kind::Legacy);
}

/// US-WAL-09: two wallets that share coins spend them with PSBTs. Each step gives the same bytes on
/// both nodes, so that a PSBT can go from any one to the other at any step.
#[test]
fn psbts_are_dashds() {
    let both = Both::start(&["-keypool=5"]);
    let public = KEYS.map(|(_, public)| public);
    let shared = format!("sh(sortedmulti(2,{},{},{}))", public[0], public[1], public[2]);
    let address = address_of(&both, &shared);
    paid_twice(&both, &[&address]);

    // One key each, and one that only watches. The legacy wallet signs with keys of its own form.
    for (wallet, mine) in [("one", 0), ("two", 1)] {
        both.restore(wallet, Kind::Descriptors, PHRASE);
        let keys: Vec<_> = KEYS
            .iter()
            .enumerate()
            .map(|(n, (secret, public))| {
                if n == mine {
                    *secret
                } else {
                    *public
                }
            })
            .collect();
        let descriptor = checked(&both, &format!("sh(sortedmulti(2,{}))", keys.join(",")));
        let request = json!([[{"desc": descriptor, "timestamp": 0}]]);
        let reply = both.ok(wallet, "importdescriptors", request);
        assert!(reply.write().contains(r#""success":true"#), "{}", reply.write());
    }
    both.create("old", Kind::Legacy);
    both.ok("old", "importprivkey", json!([KEYS[2].0, "", false]));
    for (needed, sorted) in [(1, false), (2, true), (3, false)] {
        both.ok("old", "addmultisigaddress", json!([needed, public, format!("{needed} {sorted}")]));
        both.ok("", "createmultisig", json!([needed, public]));
    }

    let coins = both.coins("one", &address);
    assert_eq!(coins.len(), 2);
    let step = |wallet: &str, method: &str, params: Value| {
        let reply = both.ok(wallet, method, params);
        let psbt = match &reply {
            Json::Obj(_) => as_str(field(&reply, "psbt")).to_owned(),
            text => as_str(text).to_owned(),
        };
        both.ok("", "decodepsbt", json!([psbt]));
        both.ok("", "analyzepsbt", json!([psbt]));
        psbt
    };
    for (coin, signers) in coins.iter().zip([["one", "two"], ["two", "old"]]) {
        let inputs = outpoints(std::slice::from_ref(coin));
        let pay = json!([{NOBODY: 1}]);
        let bare = step("", "createpsbt", json!([inputs, pay]));
        step("", "utxoupdatepsbt", json!([bare, [checked(&both, &shared)]]));
        let options = json!({"changeAddress": address, "changePosition": 1, "add_inputs": false});
        let funded = step("one", "walletcreatefundedpsbt", json!([inputs, pay, 0, options]));
        let updated = step("two", "walletprocesspsbt", json!([funded, false]));
        let signed = signers.map(|wallet| step(wallet, "walletprocesspsbt", json!([updated])));
        assert_ne!(signed[0], signed[1]);
        let combined = step("", "combinepsbt", json!([signed]));
        both.ok("", "finalizepsbt", json!([combined, false]));
        let last = both.ok("", "finalizepsbt", json!([combined]));
        assert!(field(&last, "complete").is_true());
        both.send_raw(as_str(field(&last, "hex")));
        both.mine(1, NOBODY);
        both.compare_money("one");
    }
    both.stop();
}

/// US-WAL-10: a signature that one node makes is the other's, and both accept it.
#[test]
fn messages_are_signed_as_on_dashd() {
    let both = Both::start(&["-keypool=5"]);
    both.restore("new", Kind::Descriptors, PHRASE);
    both.restore("old", Kind::Legacy, OTHER_PHRASE);
    both.ok("old", "importprivkey", json!([KEYS[0].0, "", false]));
    let imported = address_of(&both, &format!("pkh({})", KEYS[0].1));
    let own = ["new", "old"].map(|wallet| (wallet, both.address(wallet, "")));
    let texts = ["", "a message", "ünïcödé 🙂", "two\nlines", &"long ".repeat(100)];
    for (wallet, address) in own.iter().map(|(w, a)| (*w, a)).chain([("old", &imported)]) {
        for text in texts {
            let signature = both.text(wallet, "signmessage", json!([address, text]));
            let verified = |address: &str, signature: &str, text: &str| {
                both.ok("", "verifymessage", json!([address, signature, text])).is_true()
            };
            assert!(verified(address, &signature, text));
            assert!(!verified(address, &signature, "another one"));
            assert!(!verified(NOBODY, &signature, text));
            if *address == imported {
                let same = both.text("", "signmessagewithprivkey", json!([KEYS[0].0, text]));
                assert_eq!(same, signature);
            }
        }
    }
    both.refused("new", "signmessage", json!([NOBODY, "text"]), "key not available");
    both.refused("", "verifymessage", json!([own[0].1, "no signature", "text"]), "base64");
    both.stop();
}

/// US-WAL-13: what a transaction, or several that build on each other, would do to the balance.
fn simulated(kind: Kind) {
    let both = Both::start(&["-keypool=5"]);
    both.restore("w", kind, PHRASE);
    let address = both.address("w", "");
    paid_twice(&both, &[&address]);
    let coins = both.coins("w", &address);
    let pays = both.signed("w", &coins[..1], json!([{NOBODY: 1}, {&address: 1.9999}]));
    let decoded = both.ok("", "decoderawtransaction", json!([pays]));
    let change = Coin {
        txid: as_str(field(&decoded, "txid")).to_owned(),
        vout: 1,
    };
    let child =
        both.text("", "createrawtransaction", json!([outpoints(&[change]), [{NOBODY: 1.9}]]));
    let double = both.signed("w", &coins[..1], json!([{NOBODY: 2.9}]));
    let effect = |txs: &[&str]| {
        for options in [json!({}), json!({"include_watchonly": true})] {
            both.ok("w", "simulaterawtransaction", json!([txs, options]));
        }
        both.ok("w", "simulaterawtransaction", json!([txs]));
    };
    effect(&[&pays]);
    effect(&[&pays, &child]);
    both.refused("w", "simulaterawtransaction", json!([[child]]), "missing or have been spent");
    both.refused("w", "simulaterawtransaction", json!([[pays, double]]), "more than once");
    both.send_raw(&pays);
    effect(&[&child]);
    effect(&[&double]);
    both.stop();
}

#[test]
fn simulated_transactions_are_dashds() {
    simulated(Kind::Descriptors);
}

#[test]
fn simulated_transactions_of_a_legacy_wallet_are_dashds() {
    simulated(Kind::Legacy);
}

/// US-WAL-14: with `avoid_reuse`, coins at an address that was spent from count apart and are
/// spent only when they are asked for.
fn avoid_reuse(kind: Kind) {
    let mut both = Both::start(&["-keypool=5"]);
    both.restore("w", kind, PHRASE);
    both.refused("w", "setwalletflag", json!(["avoid_reuse", false]), "already set to false");
    both.ok("w", "setwalletflag", json!(["avoid_reuse"]));
    let [used, fresh] = ["", ""].map(|label| both.address("w", label));
    paid_twice(&both, &[&used, &fresh]);
    let coins = both.coins("w", &used);
    both.send_raw(&both.signed("w", &coins[..1], json!([{NOBODY: 2.9999}])));
    both.mine(1, NOBODY);
    let compare = |both: &Both| {
        both.compare_money("w");
        both.ok("w", "getbalance", json!(["*", 0, false, false, false]));
        both.call("w", "getbalance", json!(["*", 0, false, false, true])).is_ok()
    };
    assert!(compare(&both));
    let balances = both.ok("w", "getbalances", json!([]));
    let mine = field(&balances, "mine");
    assert_eq!(field(mine, "used").write(), "4.00000000");
    assert_eq!(field(mine, "trusted").write(), "7.00000000");
    both.restart(&[]);
    assert!(compare(&both));
    both.refused("w", "sendtoaddress", json!([NOBODY, 8]), "Insufficient funds");
    let reuse = json!([NOBODY, 10.9, "", "", false, false, false, null, "unset", false]);
    let txid = both.text("w", "sendtoaddress", reuse);
    both.relay("w", &txid);
    both.mine(1, NOBODY);
    assert!(compare(&both));
    both.ok("w", "setwalletflag", json!(["avoid_reuse", false]));
    assert!(!compare(&both), "only a wallet with the flag tells the two apart");
    both.stop();
}

#[test]
fn avoid_reuse_is_dashds() {
    avoid_reuse(Kind::Descriptors);
}

#[test]
fn avoid_reuse_of_a_legacy_wallet_is_dashds() {
    avoid_reuse(Kind::Legacy);
}

/// US-WAL-08: a scan that finds 100,000 transactions takes no longer than dashd's, by the rules of
/// NFR-PERF-02 for runs in a warm page cache; and `abortrescan` ends one that is under way.
/// `cargo test --release -p rdashd --test story_wallet_keys_diff -- --ignored --nocapture`
#[test]
#[ignore = "a benchmark, for a release build on an idle machine"]
fn a_scan_of_a_large_wallet_is_no_slower_than_dashds() {
    const BLOCKS: usize = 10;
    // A transaction has 100,000 bytes at most.
    const SPLITS: usize = 4;
    const PER_SPLIT: usize = 2_500;
    // Anyone can spend what is paid to the script OP_TRUE.
    const ANYONE: &str = "8zJctvfrzGZ5s1zQ3kagwyW1DsPYSQ4V2P";
    let both = Both::start(&["-keypool=200"]);
    both.restore("w", Kind::Descriptors, PHRASE);
    let script = |address: &str| {
        let info = both.ok("", "validateaddress", json!([address]));
        as_str(field(&info, "scriptPubKey")).to_owned()
    };
    let own: Vec<_> = (0..100).map(|_| script(&both.address("w", ""))).collect();
    let anyone = script(ANYONE);
    both.ok("", "unloadwallet", json!(["w"]));
    let output = |sats: u64, script: &str| {
        let value: String = sats.to_le_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{value}{:02x}{script}", script.len() / 2)
    };
    let spend = |txid: &str, vout: usize, count: usize, outputs: &str| {
        let txid: String = (0..32).rev().map(|byte| &txid[2 * byte..2 * byte + 2]).collect();
        let vout: String =
            (vout as u32).to_le_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        let [low, high] = (count as u16).to_le_bytes();
        let count = if count < 253 {
            format!("{count:02x}")
        } else {
            format!("fd{low:02x}{high:02x}")
        };
        format!("0200000001{txid}{vout}020151ffffffff{count}{outputs}00000000")
    };
    let txid_of = |tx: &str| {
        let tx = both.miner.call("decoderawtransaction", &json!([tx]).to_string());
        as_str(field(&tx, "txid")).to_owned()
    };
    let block = |txs: &[String]| {
        both.mine_only(&txs.iter().map(String::as_str).collect::<Vec<_>>());
    };

    let mined = both.mine((BLOCKS * SPLITS) as u32, ANYONE);
    both.mine(100, NOBODY);
    let splits: Vec<_> = mined
        .iter()
        .map(|hash| {
            let block = both.miner.call("getblock", &json!([hash]).to_string());
            let coinbase = as_str(&as_array(field(&block, "tx"))[0]);
            let outputs = output(4_000_000, &anyone).repeat(PER_SPLIT);
            spend(coinbase, 0, PER_SPLIT, &outputs)
        })
        .collect();
    for splits in splits.chunks(SPLITS) {
        block(splits);
        let mut pays = Vec::new();
        for txid in splits.iter().map(|split| txid_of(split)) {
            pays.extend(
                (0..PER_SPLIT).map(|n| spend(&txid, n, 1, &output(3_990_000, &own[n % own.len()]))),
            );
        }
        block(&pays);
    }

    println!("{}; data on {}", machine(), std::env::temp_dir().display());
    let all = (BLOCKS * SPLITS * PER_SPLIT).to_string();
    let height = both.miner.block_count();
    let count = |node: &Node, wallet: &str| {
        let info = Both::ask(node, wallet, "getwalletinfo", &json!([])).unwrap();
        field(&info, "txcount").write()
    };
    for kind in [Kind::Descriptors, Kind::Legacy] {
        let mut taken = [[Vec::new(), Vec::new()], [Vec::new(), Vec::new()]];
        for round in 0..SAMPLES {
            let wallet = &format!("{kind:?}{round}");
            both.create(wallet, kind);
            // By turns the one and the other goes first.
            for node in [round % 2, 1 - round % 2] {
                let taken = &mut taken[node];
                let node = &both.nodes[node];
                let ask =
                    |method: &str, params: Value| Both::ask(node, wallet, method, &params).unwrap();
                ask("upgradetohd", json!([PHRASE, "", null, false]));
                assert_eq!(count(node, wallet), "0");
                for taken in taken {
                    let begun = Instant::now();
                    let scan = ask("rescanblockchain", json!([]));
                    taken.push(begun.elapsed());
                    assert_eq!(as_i64(field(&scan, "start_height")), 0);
                    assert_eq!(as_i64(field(&scan, "stop_height")), height);
                    assert_eq!(count(node, wallet), all);
                }
            }
            both.ok(wallet, "getbalances", json!([]));
            both.ok("", "unloadwallet", json!([wallet]));
        }
        let [theirs, ours] = &taken;
        for ((theirs, ours), scan) in theirs.iter().zip(ours).zip(["first", "second"]) {
            println!("{kind:?}, {scan} scan:\ndashd  {}\nrdashd {}", shown(theirs), shown(ours));
            assert!(!slower(ours, theirs), "{kind:?}: rdashd's {scan} scan is slower");
        }

        // One that is aborted leaves a wallet that the next scan makes whole.
        let aborted = &format!("{kind:?}aborted");
        both.create(aborted, kind);
        for node in &both.nodes {
            let ask = |method: &str, params: Value| Both::ask(node, aborted, method, &params);
            ask("upgradetohd", json!([PHRASE, "", null, false])).unwrap();
            let scan = std::thread::scope(|scope| {
                let scan = scope.spawn(|| ask("rescanblockchain", json!([])));
                while !ask("abortrescan", json!([])).unwrap().is_true() {
                    assert!(!scan.is_finished(), "over before it was aborted");
                }
                scan.join().unwrap()
            });
            let error = scan.unwrap_err();
            assert_eq!((error.code, error.message.as_str()), (-1, "Rescan aborted."));
            assert_ne!(count(node, aborted), all);
            ask("rescanblockchain", json!([])).unwrap();
            assert_eq!(count(node, aborted), all);
        }
        both.ok(aborted, "getbalances", json!([]));
        both.ok("", "unloadwallet", json!([aborted]));
    }
    both.stop();
}

const SAMPLES: usize = 7;

fn median(samples: &[Duration]) -> Duration {
    let mut samples = samples.to_vec();
    samples.sort();
    samples[samples.len() / 2]
}

/// The median and the 95th percentile, which for seven samples is the greatest. The least and the
/// greatest bound the median with 98.4 % confidence.
fn shown(samples: &[Duration]) -> String {
    let (least, most) = (samples.iter().min().unwrap(), samples.iter().max().unwrap());
    format!(
        "median {:?} (98.4 % interval {least:?} to {most:?}), p95 {most:?}, samples {samples:?}",
        median(samples)
    )
}

/// The machine, for the report.
fn machine() -> String {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let line = |text: String, key: &str| {
        text.lines().find(|line| line.starts_with(key)).unwrap_or("?").to_owned()
    };
    format!(
        "{}, {} CPUs, {}, kernel {}",
        line(read("/proc/cpuinfo"), "model name"),
        std::thread::available_parallelism().map_or(0, usize::from),
        line(read("/proc/meminfo"), "MemTotal"),
        read("/proc/sys/kernel/osrelease").trim(),
    )
}

/// Whether the median is more than 1 % above the other's, and by a Mann-Whitney test with p < 0.05.
fn slower(ours: &[Duration], theirs: &[Duration]) -> bool {
    // The one-sided critical value for seven samples of each.
    const CRITICAL: usize = 11;
    assert_eq!([ours.len(), theirs.len()], [SAMPLES; 2]);
    let faster = ours.iter().map(|ours| theirs.iter().filter(|&theirs| ours < theirs).count());
    median(ours) > median(theirs).mul_f64(1.01) && faster.sum::<usize>() <= CRITICAL
}

#[test]
fn a_slower_sample_is_told_from_noise() {
    let ms = |samples: [u64; SAMPLES]| samples.map(Duration::from_millis);
    let theirs = ms([100, 101, 102, 103, 104, 105, 106]);
    assert!(slower(&ms([110, 111, 112, 113, 114, 115, 116]), &theirs));
    assert!(!slower(&theirs, &theirs));
    assert!(!slower(&ms([90, 91, 92, 105, 120, 130, 140]), &theirs));
    assert!(!slower(&theirs, &ms([110, 111, 112, 113, 114, 115, 116])));
}
