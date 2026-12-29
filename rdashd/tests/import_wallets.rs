//! Wallets of dashd v24 in rdashd (US-NODE-18, US-IMP-03, 04, 05 and 13): `rdash-wallet
//! import-core` of all of them, and `importwallet`, `importdescriptors` and `sethdseed` of what dashd tells of them. On
//! the same chain both nodes have the same addresses, coins, balances, prepared proposals and next
//! addresses. The phrases of the mobile wallets and Dash Evo Tool (US-IMP-06) are here too.
#![cfg(target_os = "linux")]

mod common;

use std::collections::BTreeSet;
use std::time::SystemTime;

use common::datadir_import::{best, call, height, launch, pinned, raw_block, stop, submit};
use common::wallets::*;
use common::*;
use serde_json::{Value, json};

/// Each with whether it has descriptors, whether it is encrypted and whether it is made without
/// keys.
const WALLETS: [(&str, bool, bool, bool); 6] = [
    ("described", true, false, false),
    ("legacy", false, false, false),
    ("described-sealed", true, true, false),
    ("legacy-sealed", false, true, false),
    ("one-key", true, false, true),
    ("watching", false, false, true),
];
/// The generator point's key: [`WATCHED`] is its address.
const ONE_KEY: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

/// Phrases with addresses that the wallets they are of have for them on the test networks. Three are
/// of the mobile wallets' own tests: DashSync's (iOS) `DSProviderTransactionsTests`, then dashj's
/// (Android) `DeterministicKeyChainTest` (its entropy as words) and `CoinJoinWalletTest` (its two
/// public keys as addresses). The last was made for this test, and its addresses are those that
/// Dash Evo Tool v1.0.0-weekly.20261201 stored when it imported the phrase, but for the collateral's:
/// that wallet has none, and an implementation of BIP32 apart from this workspace's made it.
const PHRASES: [(&str, &str, &[&str]); 4] = [
    (
        "ios",
        "enemy check owner stumble unaware debris suffer peanut good fabric bleak outside",
        &[
            "yRdHYt6nG1ooGaXK7GEbwVMteLY3m4FbVT", // m/0'/0/1
            "ygQ8tG3tboQ7oZEhtDBBYtquTmVyiDe6d5", // m/44'/1'/0'/0/1
            "yeNVS6tFeQNXJVkjv6nm6gb7PtTERV5dGh", // m/44'/1'/0'/0/7
            "yWJqVcT5ot5GEcB8oYkHnnYcFG5pLiVVtd", // m/44'/1'/0'/1/1
        ],
    ),
    (
        "android",
        "aerobic toe save section draw warm cute upon raccoon mother priority pilot taste sweet \
         next traffic fatal sword dentist original crisp team caution rebel",
        &[
            "ygPtvwtJj99Ava2fnU3WAW9T9VwmPuyTV1", // m/0'/0/0
            "yT5yAz7rX677oKD6ETsf3pUxYVzDoRXWeQ", // m/0'/0/1
            "yWiFqq8aRcSKEwuPhMRxAnvJ5QQw4F7cuz", // m/0'/1/0
        ],
    ),
    (
        "android-mixed",
        "behind zoo develop elder book canyon host opera gun nominee lady novel",
        &[
            "yjKyuMeBsVdiZk1Ykpffdhyc8N5xTkWmTh", // m/9'/1'/4'/0'/0/660
            "ySV7ufBNuhYU4pdnWSSaFr4TxECUGs7diJ", // m/9'/1'/4'/0'/0/661
        ],
    ),
    (
        "evo-tool",
        "wild quote cross used rough rich copy weather trim runway fiscal tell thought sign area \
         genius stem oak olympic undo fat crater violin demand",
        &[
            "yRA5E21X6RnuJNyHvSGaL2EproG6j8VpVp", // m/44'/1'/0'/0/2
            "yUhXpaCXYuoAsuiCSRjTyfEftajrTc5WoV", // m/44'/1'/0'/1/2
            "yTDQhKoewUqWcubMqoBeiN3PH4VPYwrdj9", // m/0'/0/2
            "ygRct5h4XWdPtzz4YGQxc2uz8LuzbrKtZS", // m/0'/1/2
            "yTL1DV4t9PgPjRrcqRKJ9Skhzg9t9SRNn4", // m/9'/1'/4'/0'/0/2
            "ygrMJnzCVNNVXwruiUCAqvRuQjGiYMB73X", // m/9'/1'/4'/0'/1/2
            "yRn42bCodPhdvwbzdg33KmH1qHm5bQPHcF", // m/9'/1'/3'/0'/2, a masternode's collateral
            "yStsqC817NYTS85kvA7kYqWjdnxUwRnXXp", // m/9'/1'/3'/1'/2, its voting key
            "yPnQoYqHMRdVsHQJXFupGj6WyT7SqF3Lbw", // m/9'/1'/3'/2'/2, its owner key
        ],
    ),
];

#[test]
fn the_tool() {
    be_the_tool();
}

fn create(node: &RpcNode, wallet: &str, no_keys: bool, blank: bool, seal: &str, desc: bool) {
    let params = json!([wallet, no_keys, blank, seal, false, desc, false]);
    call(node, "createwallet", &params.to_string());
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
}

/// The data of a proposal as `gobject prepare` takes it.
fn proposal(name: &str, now: u64) -> String {
    let data = json!({
        "type": 1,
        "name": name,
        "start_epoch": now,
        "end_epoch": now + 1_000_000,
        "payment_amount": 3.5,
        "payment_address": WATCHED,
        "url": "https://dash.org",
    });
    data.to_string().bytes().map(|byte| format!("{byte:02x}")).collect()
}

/// Both nodes say the same of `wallet`, except of its pool: the tool fills one of Core's default
/// size (AD-WL3-2).
fn same(nodes: [&RpcNode; 2], wallet: &str, addresses: &[String]) -> Value {
    let [cores, ours] = nodes.map(|node| {
        let mut said = state(node, wallet, addresses);
        said["pool"].take();
        said
    });
    assert_eq!(cores, ours, "{wallet}");
    ours
}

fn same_next_addresses(nodes: [&RpcNode; 2], wallet: &str) {
    for _ in 0..3 {
        let [cores, ours] = nodes.map(|node| new_address(node, wallet, ""));
        assert_eq!(cores, ours, "{wallet}");
    }
}

#[test]
fn wallets_of_dashd_have_equal_addresses_and_balances() {
    let home = RetainedHome::new("wl3-wallets-");
    let home = home.path();
    let [ours, cores] = ["ours", "cores"].map(|name| home.join(name));
    private_dir(&ours);
    private_dir(&cores);
    // dashd warns when it loads a legacy wallet twice in a minute: their backups have one name.
    let flags = [&FLAGS[..], &["-createwalletbackups=0"]].concat();
    let flags: Vec<_> = flags.into_iter().map(str::to_owned).collect();

    let core = launch(&pinned(), home, &cores, &flags, &[]);
    let mine = |blocks: u32, address: &str| {
        call(&core, "generatetoaddress", &json!([blocks, address]).to_string());
    };
    let now = unix_time();
    let mut addresses = Vec::new();
    for (wallet, descriptors, sealed, bare) in WALLETS {
        let seal = if sealed {
            PASSPHRASE
        } else {
            ""
        };
        create(&core, wallet, wallet == "watching", bare, seal, descriptors);
        if sealed {
            unlock(&core, wallet);
        }
        if !bare {
            addresses.push(new_address(&core, wallet, "mined"));
            mine(2, addresses.last().unwrap());
        }
    }
    let descriptor = format!("pkh({ONE_KEY})");
    let info = call(&core, "getdescriptorinfo", &json!([descriptor]).to_string());
    let checksum = info["checksum"].as_str().unwrap();
    let one = json!([[{"desc": format!("{descriptor}#{checksum}"), "timestamp": 0}]]);
    let done = of_wallet(&core, "one-key", "importdescriptors", &one);
    assert_eq!(done[0]["success"], true, "{done}");
    of_wallet(&core, "watching", "importaddress", &json!([WATCHED, "seen", false]));
    of_wallet(&core, "watching", "importaddress", &json!([addresses[0], "other", false]));
    // Some of the first one's are not mature at the end.
    mine(100, &addresses[0]);
    let paying = WALLETS.iter().filter(|(.., bare)| !bare).map(|(wallet, ..)| *wallet);
    let paying: Vec<_> = paying.collect();
    for (at, wallet) in paying.iter().enumerate() {
        let paid = new_address(&core, paying[(at + 1) % paying.len()], "paid");
        of_wallet(&core, wallet, "sendtoaddress", &json!([paid, 12.5]));
        of_wallet(&core, wallet, "sendtoaddress", &json!([WATCHED, 1]));
        addresses.push(paid);
        let prepared = json!(["prepare", "0", 1, now, proposal(wallet, now)]);
        of_wallet(&core, wallet, "gobject", &prepared);
    }
    mine(1, &addresses[0]);
    addresses.push(WATCHED.to_owned());
    for (wallet, ..) in WALLETS {
        of_wallet(&core, wallet, "syncwithvalidationinterfacequeue", &json!([]));
        let coins = of_wallet(&core, wallet, "listunspent", &json!([]));
        let coin = json!([{"txid": coins[0]["txid"], "vout": coins[0]["vout"]}]);
        of_wallet(&core, wallet, "lockunspent", &json!([false, coin, true]));
    }
    let tip = best(&core);
    let dump = home.join("dump");
    of_wallet(&core, "legacy", "dumpwallet", &json!([dump]));
    let listed = of_wallet(&core, "described", "listdescriptors", &json!([true]));
    stop(core);

    let sealed = WALLETS.iter().filter(|(_, _, sealed, _)| *sealed).count();
    let typed = format!("{PASSPHRASE}\n").repeat(sealed);
    tool(&ours, &["import-core", cores.to_str().unwrap()], &typed);

    let blocks = format!("-loadblock={}", cores.join("regtest/blocks/blk00000.dat").display());
    let node = RpcNode::start(home, &ours, &[&FLAGS[..], &[&blocks]].concat());
    wait_until("rdashd has the chain", || best(&node) == tip);
    let core = launch(&pinned(), home, &cores, &flags, &[]);
    let nodes = [&core, &node];
    for (wallet, _, sealed, bare) in WALLETS {
        for node in nodes {
            let loaded = call(node, "loadwallet", &json!([wallet]).to_string());
            assert_eq!(loaded, json!({"name": wallet}));
        }
        let state = same(nodes, wallet, &addresses);
        assert!(!state["coins"].as_array().unwrap().is_empty(), "{wallet}");
        assert_eq!(state["locked"].as_array().unwrap().len(), 1, "{wallet}");
        if sealed {
            for node in nodes {
                unlock(node, wallet);
            }
        }
        if !bare {
            let list = json!(["list-prepared"]);
            let [cores, ours] = nodes.map(|node| of_wallet(node, wallet, "gobject", &list));
            assert_eq!(cores, ours, "{wallet}");
            assert_eq!(ours.as_array().unwrap().len(), 1, "{wallet}");
            same_next_addresses(nodes, wallet);
        }
    }

    // What dashd wrote and told of its wallets goes into new ones of both, at one time: they keep
    // when they came to know each transaction.
    let now = unix_time();
    for node in nodes {
        call(node, "setmocktime", &json!([now]).to_string());
        create(node, "dumped", false, true, "", false);
        of_wallet(node, "dumped", "importwallet", &json!([dump]));

        create(node, "listed", false, true, "", true);
        let wanted = listed["descriptors"].as_array().unwrap().iter().map(|of_core| {
            let mut wanted = json!({"timestamp": 0});
            for field in ["desc", "active", "internal", "range", "next_index"] {
                if let Some(value) = of_core.get(field) {
                    wanted[field] = value.clone();
                }
            }
            wanted
        });
        let wanted = json!([wanted.collect::<Vec<_>>()]);
        let done = of_wallet(node, "listed", "importdescriptors", &wanted);
        assert!(done.as_array().unwrap().iter().all(|one| one["success"] == true), "{done}");

        create(node, "seeded", false, true, "", false);
        of_wallet(node, "seeded", "sethdseed", &json!([true, ONE_KEY]));
    }
    for (wallet, coins) in [("dumped", true), ("listed", true), ("seeded", false)] {
        let state = same(nodes, wallet, &addresses);
        assert_eq!(!state["coins"].as_array().unwrap().is_empty(), coins, "{wallet}");
        // The new wallet of a dump has no keys but those of the dump.
        if wallet != "dumped" {
            same_next_addresses(nodes, wallet);
        }
    }

    // The tool makes 1000 keys: a load with more fills the pool of its wallet as well.
    let pool = |node: &RpcNode, wallet: &str| {
        let info = of_wallet(node, wallet, "getwalletinfo", &json!([]));
        info["keypoolsize"].as_u64().unwrap()
    };
    let filled = ["described", "legacy"];
    for wallet in filled {
        assert!(pool(&node, wallet) < 1010, "{wallet}");
    }
    stop(core);
    stop(node);
    let larger = "-keypool=1010";
    let core = launch(&pinned(), home, &cores, &[&flags[..], &[larger.to_owned()]].concat(), &[]);
    let node = RpcNode::start(home, &ours, &[&FLAGS[..], &[larger]].concat());
    for wallet in filled {
        for node in [&core, &node] {
            call(node, "loadwallet", &json!([wallet]).to_string());
            assert_eq!(pool(node, wallet), 1010, "{wallet}");
        }
    }
    stop(core);
    stop(node);
}

/// `import-mnemonic` of a phrase of another wallet finds what that was paid (US-IMP-06).
#[test]
fn the_phrases_of_other_wallets_find_their_coins() {
    let home = RetainedHome::new("wl3-phrases-");
    let home = home.path();
    let datadir = home.join("ours");
    private_dir(&datadir);
    let node = RpcNode::start(home, &datadir, &FLAGS);
    let mine = |blocks: u32, address: &str| {
        call(&node, "generatetoaddress", &json!([blocks, address]).to_string());
    };
    for address in PHRASES.iter().flat_map(|(.., addresses)| *addresses) {
        mine(1, address);
    }
    mine(100, WATCHED);
    stop(node);

    for (wallet, phrase, _) in PHRASES {
        let name = format!("-wallet={wallet}");
        tool(&datadir, &[&name, "import-mnemonic"], &format!("{phrase}\n\n"));
    }
    let node = RpcNode::start(home, &datadir, &FLAGS);
    for (wallet, _, addresses) in PHRASES {
        call(&node, "loadwallet", &json!([wallet]).to_string());
        let coins = of_wallet(&node, wallet, "listunspent", &json!([]));
        let paid = coins.as_array().unwrap().iter().map(|coin| {
            assert_eq!(coin["spendable"], true, "{coin}");
            coin["address"].as_str().unwrap()
        });
        assert_eq!(BTreeSet::from_iter(paid), addresses.iter().copied().collect(), "{wallet}");
        of_wallet(&node, wallet, "sendtoaddress", &json!([WATCHED, 1]));
    }
    stop(node);
}

/// The denominated outputs of the transactions in
/// [`the_phrase_of_a_mobile_wallet_shows_its_mixed_balance`], and the rounds the last one has.
const DENOMINATION: f64 = 0.010_000_1;
const MOST_ROUNDS: usize = 5;

/// `import-mnemonic` of a phrase whose coins were mixed on `m/9'/1'/4'` shows the rounds, and in
/// `getbalances` the mixed balance, that dashd shows for the same keys and salt (US-CJ-06).
#[test]
fn the_phrase_of_a_mobile_wallet_shows_its_mixed_balance() {
    let home = RetainedHome::new("wl3-mixed-phrase-");
    let home = home.path();
    let [ours, cores] = ["ours", "cores"].map(|name| home.join(name));
    private_dir(&ours);
    private_dir(&cores);
    let flags = [&FLAGS[..], &["-coinjoinrounds=2"]].concat();
    let of_core: Vec<_> = flags.iter().map(|flag| (*flag).to_owned()).collect();
    let (_, phrase, _) = PHRASES[2];
    let import = |wallet: &str| {
        let name = format!("-wallet={wallet}");
        tool(&ours, &[&name, "import-mnemonic"], &format!("{phrase}\n\n"));
    };
    import("keys");
    let node = RpcNode::start(home, &ours, &flags);
    call(&node, "loadwallet", &json!(["keys"]).to_string());
    let listed = of_wallet(&node, "keys", "listdescriptors", &json!([true]));
    let wanted: Vec<_> = listed["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| json!({"desc": one["desc"], "timestamp": 0, "range": one["range"]}))
        .collect();
    let mixing = wanted.iter().find(|one| {
        let desc = one["desc"].as_str().unwrap().replace('h', "'");
        desc.contains("/9'/1'/4'/0'/0/*")
    });
    let mixing = &mixing.unwrap_or_else(|| panic!("no mixing chain in {listed}"))["desc"];

    // The phone's coins: the last of them went through MOST_ROUNDS mixing transactions, the one
    // before through one less, the first through none. Another wallet takes part in each.
    let core = launch(&pinned(), home, &cores, &of_core, &[]);
    create(&core, "phone", false, true, "", true);
    let done = of_wallet(&core, "phone", "importdescriptors", &json!([wanted]));
    assert!(done.as_array().unwrap().iter().all(|one| one["success"] == true), "{done}");
    create(&core, "others", false, false, "", true);
    let derived = call(&core, "deriveaddresses", &json!([mixing, [0, 99]]).to_string());
    let mut phones = derived.as_array().unwrap().iter().map(|one| one.as_str().unwrap().to_owned());
    let mut mine = |_: &str| phones.next().unwrap();
    let mut other = |label: &str| new_address(&core, "others", label);
    let signed = |inputs: Vec<Value>, outputs: Vec<Value>| {
        let raw = call(&core, "createrawtransaction", &json!([inputs, outputs]).to_string());
        ["phone", "others"].iter().fold(raw, |raw, wallet| {
            of_wallet(&core, wallet, "signrawtransactionwithwallet", &json!([raw]))["hex"].clone()
        })
    };
    let in_block = |raw: &Value| {
        call(&core, "generateblock", &json!([WATCHED, [raw]]).to_string());
        call(&core, "decoderawtransaction", &json!([raw]).to_string())["txid"].clone()
    };
    // The coins that a transaction with these outputs made, with what each is paid to.
    let coin = |txid: &Value, vout: usize| json!({"txid": txid, "vout": vout});
    let denominate = |address: &mut dyn FnMut(&str) -> String, wallet: &str| {
        let paid = address("");
        call(&core, "generatetoaddress", &json!([1, paid]).to_string());
        call(&core, "generatetoaddress", &json!([100, WATCHED]).to_string());
        let coins = of_wallet(&core, wallet, "listunspent", &json!([1, 9_999_999, [paid]]));
        let to: Vec<_> = (0..=MOST_ROUNDS).map(|_| address("")).collect();
        let outputs = to.iter().map(|to| json!({to.as_str(): DENOMINATION}));
        let outputs = outputs.chain([json!({WATCHED: 499.0})]).collect();
        let txid = in_block(&signed(
            vec![json!({"txid": coins[0]["txid"], "vout": coins[0]["vout"]})],
            outputs,
        ));
        (0..=MOST_ROUNDS).map(|vout| (to[vout].clone(), coin(&txid, vout))).collect::<Vec<_>>()
    };
    let mut phones_coins = denominate(&mut mine, "phone");
    let mut others_coins = denominate(&mut other, "others");
    for round in 1..=MOST_ROUNDS {
        let mixed = [&phones_coins[round..], &others_coins[round..]].concat();
        let inputs = mixed.into_iter().map(|(_, coin)| coin).collect();
        let to: Vec<_> = (round..=MOST_ROUNDS)
            .map(|_| mine(""))
            .chain((round..=MOST_ROUNDS).map(|_| other("")))
            .collect();
        let outputs = to.iter().map(|to| json!({to.as_str(): DENOMINATION})).collect();
        let txid = in_block(&signed(inputs, outputs));
        let mut made = (0..to.len()).map(|vout| (to[vout].clone(), coin(&txid, vout)));
        for coins in [&mut phones_coins, &mut others_coins] {
            for at in &mut coins[round..] {
                *at = made.next().unwrap();
            }
        }
    }
    for height in 1..=height(&core) {
        let hash = call(&core, "getblockhash", &json!([height]).to_string());
        submit(&node, &raw_block(&core, hash.as_str().unwrap()));
    }
    assert_eq!(best(&node), best(&core));
    stop(node);

    // The phrase goes into a wallet that never saw any of it, and its descriptors into one of dashd.
    import("moved");
    let node = RpcNode::start(home, &ours, &flags);
    let now = unix_time();
    for node in [&core, &node] {
        call(node, "setmocktime", &json!([now]).to_string());
    }
    call(&node, "loadwallet", &json!(["moved"]).to_string());
    create(&core, "moved", false, true, "", true);
    of_wallet(&core, "moved", "importdescriptors", &json!([wanted]));
    for salt in 1..=6 {
        let [cores, ours] = [&core, &node].map(|node| {
            let salt = json!(["set", format!("{salt:x}").repeat(64), true]);
            of_wallet(node, "moved", "coinjoinsalt", &salt);
            let mut coins = of_wallet(node, "moved", "listunspent", &json!([0]));
            let coins = coins.as_array_mut().unwrap();
            let rounds: BTreeSet<_> = coins
                .iter()
                .map(|coin| {
                    let address = coin["address"].as_str().unwrap().to_owned();
                    (address, coin["coinjoin_rounds"].as_i64().unwrap())
                })
                .collect();
            (rounds, of_wallet(node, "moved", "getbalances", &json!([]))["mine"].clone())
        });
        assert_eq!(ours, cores, "salt {salt}: rdashd, then dashd");
        let wanted = phones_coins.iter().zip(0..).map(|((address, _), n)| (address.clone(), n));
        assert_eq!(ours.0, wanted.collect());
        // Two to four rounds are enough or not by the salt, five always are.
        let mixed = ours.1["coinjoin"].as_f64().unwrap() / DENOMINATION;
        assert!((0.9..4.1).contains(&mixed), "salt {salt}: {mixed} coins");
    }
    stop(core);

    // The mixed coins alone pay, and all of what is mixed can be paid.
    let mixed = of_wallet(&node, "moved", "getbalances", &json!([]))["mine"]["coinjoin"].clone();
    let pay = json!([WATCHED, mixed, "", "", true, false, true]);
    let txid = of_wallet(&node, "moved", "sendtoaddress", &pay);
    let tx = of_wallet(&node, "moved", "gettransaction", &json!([txid, true, true]));
    let spent = tx["decoded"]["vin"].as_array().unwrap();
    assert!(!spent.is_empty());
    for input in spent {
        let at = phones_coins
            .iter()
            .position(|(_, coin)| coin["txid"] == input["txid"] && coin["vout"] == input["vout"]);
        assert!(at.is_some_and(|rounds| rounds >= 2), "{input}");
    }
    stop(node);
}
