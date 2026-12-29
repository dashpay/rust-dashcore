//! Mixing stories of the PRD (§2), each a comparison of rdashd with dashd v24: the options and
//! their limits (US-CJ-02), fully mixed coins and the salt that decides which are (US-CJ-03,
//! US-CJ-04), the keys that are left and the unlock for mixing only (US-CJ-05), and an end of
//! mixing with the coins merged and swept (US-CJ-09). `common::both` keeps the two nodes alike.
//! No masternode is there: a round is a payment of the wallet to itself, which counts as one.
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;

use common::both::{Both, Coin, Kind, NOBODY, OTHER_PHRASE, PHRASE, outpoints};
use common::net::{Binary, Json, Node, as_array, as_i64, as_str, field, wait_for};
use common::{RetainedHome, output, private_dir, regtest_on, stderr};
use serde_json::{Value, json};

const DENOMINATION: f64 = 0.100001;
const PASSPHRASE: &str = "a wallet's passphrase";

/// The mixing clients of both nodes wait for the end of the masternode sync.
fn synced(both: &Both) {
    both.nodes.iter().for_each(Node::finish_mnsync);
}

fn info(node: &Node, wallet: &str) -> Json {
    Both::ask(node, wallet, "getcoinjoininfo", &json!([])).unwrap()
}

/// Waits until `getcoinjoininfo` of each node has `wanted`, then compares the two.
fn settled(both: &Both, wallet: &str, what: &str, wanted: impl Fn(&Json) -> bool) -> Json {
    for node in &both.nodes {
        wait_for(what, 30, || wanted(&info(node, wallet)));
    }
    both.ok(wallet, "getcoinjoininfo", json!([]))
}

fn running(info: &Json) -> bool {
    field(info, "running").is_true()
}

fn keys_left(info: &Json) -> i64 {
    as_i64(field(info, "keys_left"))
}

/// US-CJ-02: every option below, at and above its limits, and what is no number, gives the settings
/// it gives on dashd, and `setcoinjoinrounds` and `setcoinjoinamount` take what dashd's take. A cap
/// below the goal ends the start with dashd's error.
// Core: coinjoin/options.cpp Init; wallet/init.cpp:179, 212-224; wallet/rpc/wallet.cpp:60-120
#[test]
fn mixing_options_and_their_limits_are_dashds() {
    let mut both = Both::start(&[]);
    both.create("w", Kind::Descriptors);
    let mut seen = BTreeSet::new();
    let options: [&[&str]; 9] = [
        &[],
        &[
            "-coinjoinamount=1",
            "-coinjoinrounds=1",
            "-coinjoinsessions=0",
            "-coinjoindenomsgoal=9",
            "-coinjoindenomshardcap=9",
        ],
        &[
            "-coinjoinamount=21000001",
            "-coinjoinrounds=17",
            "-coinjoinsessions=11",
            "-coinjoindenomsgoal=100001",
            "-coinjoindenomshardcap=100002",
            "-coinjoinmultisession",
        ],
        &[
            "-coinjoinamount=-5",
            "-coinjoinrounds=-5",
            "-coinjoinsessions=-5",
            "-coinjoindenomsgoal=-5",
            "-coinjoindenomshardcap=-5",
            "-coinjoinmultisession=0",
        ],
        // Core makes an int of each: 2^32 + 7.
        &[
            "-coinjoinamount=4294967303",
            "-coinjoinrounds=4294967303",
            "-coinjoinsessions=4294967303",
            "-coinjoindenomsgoal=4294967400",
            "-coinjoindenomshardcap=4294967500",
        ],
        &["-coinjoinamount=many", "-coinjoinrounds=", "-coinjoinsessions=3x"],
        &["-coinjoinautostart", "-coinjoindenomsgoal=300"],
        &["-enablecoinjoin=0"],
        &["-enablecoinjoin=0", "-coinjoinautostart"],
    ];
    for options in options {
        let from = both.nodes.each_ref().map(Node::log_len);
        both.restart(options);
        let [theirs, ours] = [0, 1].map(|i| {
            let log = both.nodes[i].log_since(from[i]);
            let line =
                log.lines().find_map(|line| Some(line.split_once("CoinJoin: autostart=")?.1));
            line.map(str::to_owned)
        });
        assert_eq!(ours, theirs, "{options:?}: rdashd's line, then dashd's");
        seen.insert(both.ok("w", "getcoinjoininfo", json!([])).write());
        for command in ["status", "stop", "start", "start", "status", "stop", "reset", "none"] {
            let _ = both.call("w", "coinjoin", json!([command]));
        }
        both.ok("w", "getcoinjoininfo", json!([]));
    }
    assert!(seen.len() >= 7, "{seen:#?}");

    both.restart(&[]);
    for (method, values) in [
        ("setcoinjoinrounds", json!([1, 2, 16, 17, 0, -1, 4_294_967_300_u64, 2.5, "3", true])),
        (
            "setcoinjoinamount",
            json!([1, 2, 21_000_000, 21_000_001, 0, -1, 4_294_967_300_u64, 2.5, "3", null]),
        ),
    ] {
        for value in values.as_array().unwrap() {
            let _ = both.call("w", method, json!([value]));
            both.ok("w", "getcoinjoininfo", json!([]));
        }
        let _ = both.call("w", method, json!([]));
        let _ = both.call("w", method, json!([4, 4]));
    }
    both.stop();

    let home = RetainedHome::new("story-mixing-");
    for options in [
        ["-coinjoindenomsgoal=301", "-coinjoindenomshardcap=300"],
        ["-coinjoindenomsgoal=9", "-coinjoindenomshardcap=8"],
        ["-coinjoindenomshardcap=49", "-disablewallet=0"],
    ] {
        let [theirs, ours] = [Binary::dashd(), Binary::rdashd()].map(|binary| {
            let datadir = home.path().join(format!("{:?}", binary.kind));
            private_dir(&datadir);
            let args = [&["-connect=0", "-listen=0", "-server=0"][..], &options].concat();
            let out = output(regtest_on(&binary.path, home.path(), &datadir, &args));
            (out.status.code(), stderr(&out))
        });
        assert_eq!(ours, theirs, "{options:?}: rdashd's end, then dashd's");
        assert!(theirs.1.contains("can't be lower than"), "{theirs:?}");
    }
}

/// `count` coins of one denomination that `wallet` pays itself `rounds` times.
struct Mixed {
    coins: Vec<Coin>,
}

impl Mixed {
    fn new(both: &Both, wallet: &str, count: usize) -> Mixed {
        let mined = both.address(wallet, "mined");
        both.mine(2, &mined);
        both.mine(100, NOBODY);
        let mut mixed = Mixed {
            coins: both.coins(wallet, &mined)[..1].to_vec(),
        };
        let change = both.text(wallet, "getrawchangeaddress", json!([]));
        mixed.pay(both, wallet, count, vec![json!({change: 499.0 - DENOMINATION * count as f64})]);
        mixed
    }

    fn pay(&mut self, both: &Both, wallet: &str, count: usize, more: Vec<Value>) {
        let to: Vec<_> = (0..count).map(|_| both.address(wallet, "")).collect();
        let outputs = to.iter().map(|address| json!({address: DENOMINATION})).chain(more);
        let tx = both.signed(wallet, &self.coins, json!(outputs.collect::<Vec<_>>()));
        both.mine_only(&[&tx]);
        self.coins = to.iter().flat_map(|address| both.coins(wallet, address)).collect();
        assert_eq!(self.coins.len(), count);
    }

    fn round(&mut self, both: &Both, wallet: &str) {
        self.pay(both, wallet, self.coins.len(), Vec::new());
    }
}

/// US-CJ-03 and US-CJ-04: with the same salt both nodes call the same coins fully mixed after each
/// round, and refuse the others alike. The salt's guards are dashd's: one that is there, a balance
/// of denominated coins, a client that mixes, and a wallet without keys.
// Core: rpc/coinjoin.cpp:246-411; wallet/coinjoin.cpp:350-380
fn salt(kind: Kind) {
    let mut both = Both::start(&["-keypool=20", "-coinjoinrounds=2"]);
    both.restore("w", kind, PHRASE);
    let own: BTreeSet<_> = both
        .nodes
        .iter()
        .map(|node| Both::ask(node, "w", "coinjoinsalt", &json!(["get"])).unwrap().write())
        .collect();
    assert_eq!(own.len(), 2, "each wallet has made its own");
    both.refused("w", "coinjoinsalt", json!(["generate"]), "already has set CoinJoin salt");
    both.refused("w", "coinjoinsalt", json!(["generate", false]), "already has set");
    both.ok("w", "coinjoinsalt", json!(["generate", true]));
    let salts: Vec<_> = (1..=6).map(|n| format!("{n:x}").repeat(64)).collect();
    both.ok("w", "coinjoinsalt", json!(["set", salts[0]]));
    assert_eq!(both.text("w", "coinjoinsalt", json!(["get"])), salts[0]);
    for bad in [json!("0".repeat(64)), json!("1".repeat(63)), json!("z".repeat(64)), json!(1)] {
        assert!(both.call("w", "coinjoinsalt", json!(["set", bad, true])).is_err());
    }
    for params in [json!(["set"]), json!([]), json!(["none"]), json!(["generate", "maybe"])] {
        assert!(both.call("w", "coinjoinsalt", params).is_err());
    }
    both.ok("", "createwallet", json!(["watching", true, true, "", false, true, true]));
    for params in [json!(["generate"]), json!(["get"]), json!(["set", salts[1]])] {
        both.refused("watching", "coinjoinsalt", params, "has private keys disabled");
    }

    let mut mixed = Mixed::new(&both, "w", 8);
    both.refused("w", "coinjoinsalt", json!(["set", salts[1]]), "has CoinJoin balance");
    both.refused("w", "coinjoinsalt", json!(["generate"]), "already has set CoinJoin salt");
    both.ok("w", "coinjoin", json!(["start"]));
    for params in [json!(["generate", true]), json!(["set", salts[1], true])] {
        both.refused("w", "coinjoinsalt", params, "is currently mixing, cannot change salt");
    }
    both.ok("w", "coinjoin", json!(["stop"]));

    for round in 1..=6 {
        mixed.round(&both, "w");
        let mut balances = BTreeSet::new();
        for salt in &salts {
            both.ok("w", "coinjoinsalt", json!(["set", salt, true]));
            let mine = both.ok("w", "getbalances", json!([]));
            balances.insert(field(field(&mine, "mine"), "coinjoin").write());
            both.ok("w", "getwalletinfo", json!([]));
            both.ok("w", "listunspent", json!([]));
        }
        println!("{kind:?} round {round}: mixed {balances:?}");
        // The salt decides after the second round, until the fifth.
        assert_eq!(balances.len() > 1, (2..5).contains(&round), "{balances:?}");
        for coin in &mixed.coins {
            let coin = &outpoints(std::slice::from_ref(coin))[0];
            let raw = both.text("w", "createrawtransaction", json!([[coin], {NOBODY: 0.05}]));
            // It has no change, so both have the same transaction.
            let _ = both.call("w", "fundrawtransaction", json!([raw, {"use_cj": true}]));
        }
    }
    both.restart(&["-coinjoinrounds=5"]);
    assert_eq!(both.text("w", "coinjoinsalt", json!(["get"])), salts[5]);
    both.compare_money("w");
    both.stop();
}

#[test]
fn the_salt_and_the_mixed_balance_are_dashds() {
    salt(Kind::Descriptors);
}

#[test]
fn the_salt_and_the_mixed_balance_of_a_legacy_wallet_are_dashds() {
    salt(Kind::Legacy);
}

/// US-CJ-05: a locked wallet does not mix, one that is unlocked for mixing only does and pays
/// nobody, and an unlock for all or a lock while it mixes leaves the client as dashd's.
// Core: rpc/coinjoin.cpp:129-137; wallet/rpc/encrypt.cpp:74-88
fn unlocked_for_mixing(kind: Kind) {
    let mut both = Both::start(&["-keypool=200"]);
    both.restore("w", kind, PHRASE);
    let mined = both.address("w", "");
    both.mine(1, &mined);
    both.mine(100, NOBODY);
    both.ok("w", "encryptwallet", json!([PASSPHRASE]));
    both.ok("w", "getcoinjoininfo", json!([]));
    // A legacy wallet counts no keys after its encryption until it is loaded again, and each node's
    // client stops for that at its next look, some seconds after the start.
    both.restart(&[]);
    synced(&both);
    let unlock = "Please unlock wallet for mixing with walletpassphrase first";
    let locked = "Please enter the wallet passphrase";
    let pay = json!([NOBODY, 1]);
    both.refused("w", "coinjoin", json!(["start"]), unlock);
    both.ok("w", "walletpassphrase", json!([PASSPHRASE, 10_000, true]));
    both.ok("w", "coinjoin", json!(["start"]));
    both.refused("w", "sendtoaddress", pay.clone(), locked);
    both.refused("w", "coinjoin", json!(["start"]), "started already");
    assert!(running(&settled(&both, "w", "a client that mixes", running)));
    both.ok("w", "walletpassphrase", json!([PASSPHRASE, 10_000]));
    both.refused("w", "walletpassphrase", json!([PASSPHRASE, 10, true]), "already fully unlocked");
    both.ok("w", "walletlock", json!([]));
    both.ok("w", "getcoinjoininfo", json!([]));
    both.refused("w", "sendtoaddress", pay, locked);
    both.ok("w", "coinjoin", json!(["stop"]));
    both.refused("w", "coinjoin", json!(["start"]), unlock);
    both.ok("w", "getcoinjoininfo", json!([]));
    both.ok("w", "getwalletinfo", json!([]));
    both.stop();
}

#[test]
fn a_wallet_unlocked_for_mixing_only_is_as_dashds() {
    unlocked_for_mixing(Kind::Descriptors);
}

#[test]
fn a_legacy_wallet_unlocked_for_mixing_only_is_as_dashds() {
    unlocked_for_mixing(Kind::Legacy);
}

/// The backups of `wallet` that a node has made.
fn backups(node: &Node) -> BTreeSet<String> {
    let entries = std::fs::read_dir(node.datadir.join("regtest/backups")).unwrap();
    entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect()
}

/// A start that both nodes take, after which the client stops by itself, on dashd for `reason`.
fn stops(both: &Both, reason: &str) -> Json {
    let from = both.nodes[0].log_len();
    assert_eq!(both.text("w", "coinjoin", json!(["start"])), "Mixing requested");
    let stopped = settled(both, "w", "a client that stops", |info| !running(info));
    assert!(both.nodes[0].log_since(from).contains(reason), "{reason}");
    stopped
}

/// US-CJ-05: a legacy wallet counts its keys down as dashd's does and warns below 100. A client
/// that mixes then makes a backup, after which the count starts again; below 50 keys it stops, as
/// it does without automatic backups.
// Core: coinjoin/client.cpp:914-971; coinjoin/options.h:47-49; rpc/coinjoin.cpp:499-506
#[test]
fn keys_left_for_mixing_are_dashds() {
    let mut both = Both::start(&["-keypool=130"]);
    both.restore("w", Kind::Legacy, PHRASE);
    both.mine(2, NOBODY);
    both.restart(&[]);
    synced(&both);
    let count_down = |both: &Both, to: i64| loop {
        let info = both.ok("w", "getcoinjoininfo", json!([]));
        both.ok("w", "getwalletinfo", json!([]));
        let left = keys_left(&info);
        let warns = as_str(field(&info, "warnings")).contains("almost depleted");
        assert_eq!(warns, left < 100, "{left} keys");
        if left <= to {
            break;
        }
        both.address("w", "");
    };
    count_down(&both, 80);
    let before = both.nodes.each_ref().map(backups);
    // The backup's name has the minute.
    both.later(120);
    both.ok("w", "coinjoin", json!(["start"]));
    let after = settled(&both, "w", "a backup", |info| keys_left(info) >= 100);
    assert!(running(&after), "{}", after.write());
    let new = [0, 1]
        .map(|i| backups(&both.nodes[i]).difference(&before[i]).cloned().collect::<BTreeSet<_>>());
    assert_eq!(new[1], new[0], "rdashd's new backups, then dashd's");
    assert_eq!(new[0].len(), 1, "{new:?}");
    both.ok("w", "coinjoin", json!(["stop"]));

    count_down(&both, 49);
    stops(&both, "Very low number of keys left: 49, no mixing available.");
    both.refused("w", "coinjoin", json!(["stop"]), "No mix session to stop");
    both.ok("w", "newkeypool", json!([]));
    both.ok("w", "getcoinjoininfo", json!([]));

    both.restart(&["-createwalletbackups=0"]);
    synced(&both);
    both.ok("w", "getcoinjoininfo", json!([]));
    let stopped = stops(&both, "Automatic backups disabled, no mixing available.");
    assert_eq!(keys_left(&stopped), 0);
    both.stop();
}

/// The transaction that `method` makes on each node and sends nowhere: they are the same but for
/// the order of the coins. dashd's, and what it spends.
fn made(both: &Both, wallet: &str, method: &str, params: &Value) -> (String, Vec<Coin>) {
    let [theirs, ours] = both.nodes.each_ref().map(|node| {
        let reply = Both::ask(node, wallet, method, params).unwrap();
        assert!(field(&reply, "complete").is_true(), "{}", reply.write());
        let tx = as_str(field(&reply, "hex")).to_owned();
        let accepted = both.accepted(&tx);
        (tx, accepted)
    });
    assert_eq!(ours.1, theirs.1, "what rdashd's {method} does, then dashd's: {params}");
    let coins = theirs.1.0.into_iter().map(|(coin, _)| coin).collect();
    (theirs.0, coins)
}

/// US-CJ-09: after the end of mixing, a payment and a sweep with mixed coins only take them alone
/// and make no change; more than there is mixed is refused. Merged into one coin they are mixed no
/// more, and an ordinary sweep takes all.
// Core: wallet/rpc/spend.cpp sendall, send; wallet/spend.cpp CreateTransactionInternal
fn merged_and_swept(kind: Kind) {
    let both = Both::start(&["-keypool=200", "-coinjoinrounds=2"]);
    both.restore("w", kind, PHRASE);
    both.restore("other", kind, OTHER_PHRASE);
    let mut mixed = Mixed::new(&both, "w", 6);
    let only = json!({"use_cj": true, "add_to_wallet": false});
    let nothing = "Unable to locate enough mixed funds";
    both.refused("w", "send", json!([{NOBODY: 0.1}, null, "unset", null, only]), nothing);
    both.ok("w", "coinjoin", json!(["start"]));
    // Core locks what a session mixes, and no session is there.
    both.ok("w", "listlockunspent", json!([]));
    both.ok("w", "coinjoin", json!(["stop"]));
    both.ok("w", "coinjoin", json!(["reset"]));
    // Until here no client looks at how many keys the wallet has left, which could stop it.
    synced(&both);
    for _ in 0..5 {
        mixed.round(&both, "w");
    }
    mixed.coins.sort();
    both.compare_money("w");

    let send = |amount: f64| json!([{NOBODY: amount}, null, "unset", null, only]);
    both.refused("w", "send", send(0.6001), nothing);
    let refused = json!([NOBODY, 0.6001, "", "", false, false, true]);
    both.refused("w", "sendtoaddress", refused, nothing);
    // It needs all six, and what is left over is the fee.
    let (_, coins) = made(&both, "w", "send", &send(0.5995));
    assert_eq!(coins, mixed.coins);
    let sweep = |to: &str| json!([[to], null, "unset", null, only]);
    let (_, coins) = made(&both, "w", "sendall", &sweep(NOBODY));
    assert_eq!(coins, mixed.coins);

    let merged = both.address("w", "merged");
    let (tx, _) = made(&both, "w", "sendall", &sweep(&merged));
    both.send_raw(&tx);
    both.compare_money("w");
    both.mine(1, NOBODY);
    both.compare_money("w");
    let [coin] = &both.coins("w", &merged)[..] else {
        panic!("one coin");
    };
    let balances = both.ok("w", "getbalances", json!([]));
    assert_eq!(field(field(&balances, "mine"), "coinjoin").write(), "0.00000000");
    assert!(both.call("w", "sendall", sweep(NOBODY)).is_err());

    let theirs = both.address("other", "");
    let all = json!([[theirs], null, "unset", null, {"add_to_wallet": false}]);
    let (tx, coins) = made(&both, "w", "sendall", &all);
    assert!(coins.contains(coin) && coins.len() > 1, "{coins:?}");
    both.send_raw(&tx);
    both.mine(1, NOBODY);
    for wallet in ["w", "other"] {
        both.compare_money(wallet);
    }
    assert_eq!(as_array(&both.ok("w", "listunspent", json!([0]))).len(), 0);
    both.stop();
}

#[test]
fn mixed_coins_are_merged_and_swept_as_dashds() {
    merged_and_swept(Kind::Descriptors);
}

#[test]
fn mixed_coins_of_a_legacy_wallet_are_merged_and_swept_as_dashds() {
    merged_and_swept(Kind::Legacy);
}
