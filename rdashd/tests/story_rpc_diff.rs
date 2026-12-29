//! Node stories of the PRD (§2) whose acceptance text no other test covered, each a comparison of
//! rdashd with dashd v24.0.7: the order and time of the sync assets (US-NODE-02), the sporks while
//! they change on a mixed network and mainnet's fixed values (US-NODE-13), the deployments and
//! the block version at every height of a chain that signals (US-NODE-14, US-MINE-04), operator
//! keys (US-MN-02), the reasons for refusing transactions (US-INT-10), dashmate's RPC whitelists
//! (US-PLAT-08), the alert hook (US-NODE-11), `getrpcinfo` (US-DEV-06) and how many calls run and
//! wait (US-NODE-09).
//!
//! Cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use common::mine::{compact_size, hex, parse_hex};
use common::net::{
    Binary, Json, NODE_ADDRESSES, Node, TIME_GENESIS_BLOCK, as_array, as_i64, as_str, connect,
    field, try_field, wait_for,
};
use common::pair::{Pair, diff_chunks_closing, replay};
use common::recorded::{RecordedRun, chain_txt_run, recorded_run};
use common::{RetainedHome, datadir_arg, debug_log, free_port, rpc, spawn_until_loaded};
use dash_testkit::keys::derive_basic_bls_key;
use serde_json::json;

/// Core's functional-test spork signer, whose address regtest trusts by default.
const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";

/// A node of `binary` that takes part in transaction relay, started at `mocktime`.
fn node(home: &RetainedHome, index: usize, binary: &Binary, mocktime: u64, extra: &[&str]) -> Node {
    let mut node = Node::new(binary, home, index, extra);
    node.blocksonly = false;
    node.start_with(Some(mocktime), &[]);
    node
}

/// What a node says of its sync at one time.
fn sync_state(node: &Node) -> String {
    let status = node.call("mnsync", r#"["status"]"#);
    let info = node.call("getblockchaininfo", "[]");
    let of = |object: &Json, keys: &[&str]| {
        let values = keys.iter().map(|key| format!("{key}={}", field(object, key).write()));
        values.collect::<Vec<_>>().join(" ")
    };
    format!(
        "{} {}",
        of(&status, &["AssetID", "AssetName", "Attempt", "IsBlockchainSynced", "IsSynced"]),
        of(&info, &["blocks", "headers", "initialblockdownload", "verificationprogress"]),
    )
}

/// US-NODE-02: a dashd and an rdashd that connect to one dashd with an old chain go through the
/// same states of `mnsync status` and `getblockchaininfo`, from the first block to FINISHED, and
/// reach each within one tick (6 s) of each other. The clock and the scheduler move a second at a
/// time. A block arrives while the nodes wait at the first asset, which starts the wait again.
// Core: v24.0.7 src/node/sync_manager.cpp ProcessTick; src/masternode/sync.cpp
#[test]
fn sync_assets_follow_each_other_as_on_dashd() {
    const TICK: u64 = 6;
    let home = RetainedHome::new("story-mnsync-");
    let start = TIME_GENESIS_BLOCK + 10 * 24 * 3600;
    let hub = node(&home, 0, &Binary::dashd(), TIME_GENESIS_BLOCK + 600, &[]);
    hub.generate_to(5, NODE_ADDRESSES[0]);
    let nodes = [(1, Binary::dashd()), (2, Binary::rdashd())]
        .map(|(index, binary)| node(&home, index, &binary, start, &[]));
    assert!(hub.call("setmocktime", &format!("[{start}]")).is_null());
    for node in &nodes {
        connect(node, &hub);
    }
    wait_for("the old chain on both", 60, || nodes.iter().all(|node| node.block_count() == 5));

    let mut seen: [Vec<(u64, String)>; 2] =
        nodes.each_ref().map(|node| vec![(0, sync_state(node))]);
    let mut blocks = 5;
    for second in 1..=400 {
        if second == 20 {
            assert!(hub.call("setmocktime", &format!("[{}]", start + second)).is_null());
            hub.generate_to(1, NODE_ADDRESSES[0]);
            blocks += 1;
            wait_for("the new block on both", 60, || {
                nodes.iter().all(|node| node.block_count() == blocks)
            });
        }
        for node in &nodes {
            assert!(node.call("setmocktime", &format!("[{}]", start + second)).is_null());
            assert!(node.call("mockscheduler", "[1]").is_null());
        }
        std::thread::sleep(Duration::from_millis(150));
        for (node, seen) in nodes.iter().zip(&mut seen) {
            let state = sync_state(node);
            if seen.last().is_none_or(|(_, last)| *last != state) {
                seen.push((second, state));
            }
        }
        if seen.iter().all(|seen| seen.last().unwrap().1.contains("IsSynced=true")) {
            break;
        }
    }
    // US-NODE-12: the log names each asset's start and end with dashd's words.
    let steps = nodes.each_ref().map(|node| {
        let log = node.log_since(0);
        let steps = log
            .lines()
            .filter_map(|l| l.find("CMasternodeSync::SwitchToNextAsset").map(|at| &l[at..]));
        // The seconds an asset took may differ by the tick.
        steps
            .map(|l| l.trim_end_matches(|c: char| c.is_ascii_digit() || c == 's').to_owned())
            .collect::<Vec<_>>()
    });
    assert_eq!(steps[1], steps[0], "rdashd's lines, then dashd's");
    assert!(steps[0].iter().any(|l| l.ends_with("Sync has finished")), "{:?}", steps[0]);

    let [theirs, ours] = &seen;
    let states = |seen: &[(u64, String)]| seen.iter().map(|(_, s)| s.clone()).collect::<Vec<_>>();
    assert_eq!(states(ours), states(theirs), "rdashd's states, then dashd's");
    for name in ["MASTERNODE_SYNC_BLOCKCHAIN", "MASTERNODE_SYNC_GOVERNANCE"] {
        assert!(theirs.iter().any(|(_, s)| s.contains(name)), "no {name}: {theirs:?}");
    }
    assert!(theirs[0].1.contains("initialblockdownload=true"), "{theirs:?}");
    assert!(theirs.last().unwrap().1.contains("IsSynced=true"), "{theirs:?}");
    for ((theirs, state), (ours, _)) in theirs.iter().zip(ours) {
        assert!(theirs.abs_diff(*ours) <= TICK, "dashd at {theirs} s, rdashd at {ours} s: {state}");
    }
    for mut node in nodes.into_iter().chain([hub]) {
        node.stop();
    }
}

/// `spork show` and `spork active` of a node.
fn sporks(node: &Node) -> [String; 2] {
    ["show", "active"].map(|what| node.call("spork", &format!("[\"{what}\"]")).write())
}

/// US-NODE-13: a dashd that signs, a dashd and an rdashd in a row show the same sporks after each
/// change, on and off, in both directions of relay, for a node that joins later and after a
/// restart.
#[test]
fn sporks_agree_while_they_change_on_a_mixed_network() {
    let home = RetainedHome::new("story-sporks-");
    let mut now = TIME_GENESIS_BLOCK + 600;
    let signer = node(&home, 0, &Binary::dashd(), now, &[SPORK_KEY]);
    let mut ours = node(&home, 1, &Binary::rdashd(), now, &[SPORK_KEY]);
    let last = node(&home, 2, &Binary::dashd(), now, &[]);
    connect(&ours, &signer);
    connect(&last, &ours);
    let agree = |nodes: &[&Node], what: &str| {
        // Relay timers run on the mock clock.
        wait_for(what, 60, || {
            for node in nodes {
                assert!(node.call("mockscheduler", "[1]").is_null());
            }
            nodes.windows(2).all(|pair| sporks(pair[0]) == sporks(pair[1]))
        });
    };
    agree(&[&signer, &ours, &last], "the defaults to agree");
    let shown = signer.call("spork", r#"["show"]"#);
    let Json::Obj(shown) = shown else {
        panic!("{}", shown.write())
    };
    let names: Vec<String> = shown.into_iter().map(|(name, _)| name).collect();
    assert!(names.len() >= 5, "{names:?}");
    for (i, name) in names.iter().enumerate() {
        for (value, by) in [(0, &signer), (4_070_908_800_i64, &ours), (i as i64 % 2, &signer)] {
            now += 60;
            for node in [&signer, &ours, &last] {
                assert!(node.call("setmocktime", &format!("[{now}]")).is_null());
            }
            let done = by.call("sporkupdate", &format!(r#"["{name}",{value}]"#));
            assert_eq!(as_str(&done), "success", "{name} {value}");
            wait_for(&format!("{name} {value} everywhere"), 60, || {
                for node in [&signer, &ours, &last] {
                    assert!(node.call("mockscheduler", "[1]").is_null());
                }
                [&signer, &ours, &last]
                    .iter()
                    .all(|node| as_i64(field(&node.call("spork", r#"["show"]"#), name)) == value)
            });
            agree(&[&signer, &ours, &last], &format!("the sporks after {name} {value}"));
        }
    }
    let joined = node(&home, 3, &Binary::rdashd(), now, &[]);
    connect(&joined, &last);
    agree(&[&last, &joined], "the node that joined later");
    let before = sporks(&ours);
    ours.stop();
    ours.start_with(Some(now), &[]);
    assert_eq!(sporks(&ours), before, "after a restart");
    for mut node in [ours, joined, last, signer] {
        node.stop();
    }
}

/// US-NODE-13: mainnet's sporks have fixed values, the same on both nodes.
// Core: v24.0.7 src/spork.cpp GetSporkValue
#[test]
fn mainnet_sporks_are_dashds() {
    let home = RetainedHome::new("story-mainnet-");
    let replies = [Binary::dashd(), Binary::rdashd()].map(|binary| {
        let datadir = home.path().join(binary.path.file_name().unwrap());
        common::private_dir(&datadir);
        let port = free_port();
        let args = [
            datadir_arg(&datadir),
            format!("-rpcport={port}"),
            "-printtoconsole=0".into(),
            "-listen=0".into(),
            "-connect=0".into(),
            "-dnsseed=0".into(),
            "-fixedseeds=0".into(),
            "-disablewallet".into(),
        ];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let running = spawn_until_loaded(
            common::command(&binary.path, home.path(), &args),
            datadir.join("debug.log"),
        );
        let secret = common::read(&datadir.join(".cookie"));
        let replies = ["show", "active"]
            .map(|what| rpc(port, &secret, "spork", &format!("[\"{what}\"]")).result().to_owned());
        running.stop_ok(libc::SIGTERM);
        replies
    });
    let [theirs, ours] = replies;
    assert_eq!(ours, theirs);
    assert!(theirs[0].contains(r#""SPORK_2_INSTANTSEND_ENABLED":0"#), "{theirs:?}");
}

/// Gives both nodes, started with `args`, the blocks after genesis, and compares the answers to
/// `getdeploymentinfo` and `getblocktemplate` after each. dashd's deployment infos.
fn deployments(args: &[&str], blocks: &[String]) -> Vec<Json> {
    let mut pair = Pair::start(args);
    let mut calls = Vec::new();
    for (height, block) in (1..).zip(blocks) {
        let raw = parse_hex(block);
        let time = u32::from_le_bytes(raw[68..72].try_into().unwrap()) + 1;
        for (method, params) in [
            ("setmocktime", format!("[{time}]")),
            ("submitblock", format!("[\"{block}\"]")),
            ("getdeploymentinfo", "[]".into()),
            ("getblocktemplate", "[]".into()),
        ] {
            calls.push((format!("{method}_{height}"), method, params));
        }
    }
    let infos = diff_chunks_closing(&mut pair, &calls).into_iter().skip(2).step_by(4).collect();
    pair.finish();
    infos
}

/// US-NODE-14 and US-MINE-04: on chains dashd recorded, whose masternodes signal `testdummy` and
/// `evo_shares` by an MNHF transaction and whose miners signal V24, `getdeploymentinfo` and the
/// template's version bits are dashd's at every height, through each state. Each chain is replayed
/// once under each set of deployment parameters its recorder used.
#[test]
fn deployments_and_block_versions_are_dashds_through_every_state() {
    let runs = [
        ("feature_mnehf", "-vbparams=testdummy:", "testdummy"),
        ("feature_evo_shares_activation", "-vbparams=evo_shares:", "v24"),
    ];
    for (name, own, watched) in runs {
        let run = recorded_run(name);
        let late = run.args();
        // The recorder's first start: `testdummy` never starts, `evo_shares` has its defaults.
        let mut early: Vec<&str> = late.iter().copied().filter(|a| !a.starts_with(own)).collect();
        if name == "feature_mnehf" {
            early.push("-vbparams=testdummy:-2:999999999999:0:4:4:4:5:1");
        }
        let mut states = BTreeSet::new();
        for args in [early, late] {
            for info in deployments(&args, &run.blocks) {
                // dashd leaves out a deployment whose start time says "never".
                let watched = try_field(field(&info, "deployments"), watched);
                if let Some(bip9) = watched.and_then(|watched| try_field(watched, "bip9")) {
                    states.insert(as_str(field(bip9, "status")).to_owned());
                }
            }
        }
        for state in ["defined", "started", "locked_in", "active"] {
            assert!(states.contains(state), "{name}: {watched} was never {state}: {states:?}");
        }
    }
}

/// US-MINE-04: while too few blocks signal V24, the threshold it needs falls period by period to
/// its minimum, and the blocks that then signal lock it in, on both nodes alike.
// Core: v24.0.7 src/versionbits.cpp Threshold
#[test]
fn v24s_threshold_falls_as_on_dashd() {
    const PERIOD: usize = 10;
    // Start, end, first height, period, thresholds at the start and at least, falloff, no MNHF.
    let args = ["-vbparams=v24:0:999999999999:0:10:8:6:5:0"];
    let home = RetainedHome::new("story-threshold-");
    let mut miner = node(&home, 0, &Binary::dashd(), TIME_GENESIS_BLOCK + 600, &args);
    let mut hashes = Vec::new();
    // Only the version's top bits, which signals nothing; then dashd's own version.
    for (blocks, extra) in [(120, vec!["-blockversion=536870912".to_owned()]), (40, vec![])] {
        miner.stop();
        miner.start_with(Some(TIME_GENESIS_BLOCK + 600), &extra);
        hashes.extend(miner.generate_to(blocks, NODE_ADDRESSES[0]));
    }
    let blocks: Vec<_> = hashes.iter().map(|hash| miner.raw_block(hash)).collect();
    miner.stop();
    let seen: Vec<_> = deployments(&args, &blocks)
        .iter()
        .skip(PERIOD - 1)
        .step_by(PERIOD)
        .map(|info| {
            let bip9 = field(field(field(info, "deployments"), "v24"), "bip9");
            let threshold = try_field(bip9, "statistics").and_then(|s| try_field(s, "threshold"));
            (as_str(field(bip9, "status")).to_owned(), threshold.map(as_i64))
        })
        .collect();
    let thresholds: Vec<_> = seen.iter().filter_map(|(_, threshold)| *threshold).collect();
    assert!(thresholds.is_sorted_by(|a, b| a >= b), "{seen:?}");
    assert_eq!((thresholds.first(), thresholds.last()), (Some(&8), Some(&6)), "{seen:?}");
    assert_eq!(seen.last().unwrap().0, "active", "{seen:?}");
}

/// US-MINE-04, US-NODE-14: deployments that no block signals fail once their time is over, on both
/// nodes at the same height and with the same version in the template.
#[test]
fn deployments_fail_as_on_dashd() {
    const NAMES: [&str; 3] = ["testdummy", "v24", "evo_shares"];
    // Started and ended by the median time of a period's last block.
    let (start, end) = (TIME_GENESIS_BLOCK + 1500, TIME_GENESIS_BLOCK + 4200);
    let args = NAMES.map(|name| format!("-vbparams={name}:{start}:{end}:0:10:8:6:5:0"));
    let args = args.each_ref().map(String::as_str);
    let home = RetainedHome::new("story-failed-");
    let mut miner = node(&home, 0, &Binary::dashd(), TIME_GENESIS_BLOCK + 600, &args);
    miner.stop();
    // Only the version's top bits, which signals nothing.
    let silent = ["-blockversion=536870912".to_owned()];
    miner.start_with(Some(TIME_GENESIS_BLOCK + 600), &silent);
    let blocks: Vec<_> = (1..=110)
        .map(|height| {
            miner.call("setmocktime", &format!("[{}]", TIME_GENESIS_BLOCK + 600 + 60 * height));
            miner.raw_block(&miner.generate_to(1, NODE_ADDRESSES[0])[0])
        })
        .collect();
    miner.stop();
    let infos = deployments(&args, &blocks);
    for name in NAMES {
        let mut states: Vec<_> = infos
            .iter()
            .map(|info| {
                let bip9 = field(field(field(info, "deployments"), name), "bip9");
                as_str(field(bip9, "status"))
            })
            .collect();
        states.dedup();
        assert_eq!(states, ["defined", "started", "failed"], "{name}");
    }
}

/// US-MN-02: `bls fromsecret` gives dashd's public key for 1,000 secrets of a seeded stream.
#[test]
fn bls_fromsecret_is_dashds_for_a_thousand_secrets() {
    let mut pair = Pair::start(&[]);
    let calls: Vec<_> = (0..1000)
        .map(|i| {
            let secret = hex(derive_basic_bls_key(&[0x2a; 32], i).sk.as_bytes());
            (format!("fromsecret_{i}"), "bls", format!(r#"["fromsecret","{secret}"]"#))
        })
        .collect();
    let publics: BTreeSet<_> = diff_chunks_closing(&mut pair, &calls)
        .iter()
        .map(|key| as_str(field(key, "public")).to_owned())
        .collect();
    assert_eq!(publics.len(), 1000);
    pair.finish();
}

/// US-MN-02: dashd registers a masternode with a key from rdashd's `bls generate`, changes it to
/// another one, and with that one's secret updates the masternode's service, which brings it back
/// from the ban of the key change.
#[test]
fn dashd_takes_operator_keys_that_rdashd_generated() {
    let home = RetainedHome::new("story-bls-");
    let start = TIME_GENESIS_BLOCK + 600;
    let mut ours = node(&home, 0, &Binary::rdashd(), start, &[]);
    let keys = [(); 2].map(|()| {
        let key = ours.call("bls", r#"["generate"]"#);
        ["secret", "public"].map(|part| as_str(field(&key, part)).to_owned())
    });
    ours.stop();

    let options = ["-disablewallet=0", "-fallbackfee=0.00001", "-keypool=10", "-dip3params=2:2"];
    let mut core = node(&home, 1, &Binary::dashd(), start, &options);
    core.call("createwallet", r#"["w"]"#);
    let address = || as_str(&core.call("getnewaddress", "[]")).to_owned();
    let funds = address();
    core.generate_to(10, &funds);
    core.generate_to(100, NODE_ADDRESSES[3]);
    let protx = |args: serde_json::Value| as_str(&core.call("protx", &args.to_string())).to_owned();
    let state = |hash: &str| {
        core.generate_to(1, NODE_ADDRESSES[3]);
        let info = core.call("protx", &json!(["info", hash]).to_string());
        field(&info, "state").clone()
    };
    let [[_, first], [secret, second]] = &keys;
    let hash = protx(json!([
        "register_fund",
        address(),
        ["127.0.0.1:20001"],
        address(),
        first,
        address(),
        0,
        funds,
    ]));
    assert_eq!(as_str(field(&state(&hash), "pubKeyOperator")), first);
    protx(json!(["update_registrar", hash, second, "", ""]));
    let banned = state(&hash);
    assert_eq!(as_str(field(&banned, "pubKeyOperator")), second);
    assert!(as_i64(field(&banned, "PoSeBanHeight")) > 0);
    protx(json!(["update_service", hash, ["127.0.0.1:20002"], secret, "", funds]));
    let revived = state(&hash);
    assert_eq!(as_i64(field(&revived, "PoSeBanHeight")), -1);
    assert_eq!(as_str(field(&revived, "pubKeyOperator")), second);
    core.stop();
}

/// Where the outpoints of the raw transaction `tx` start.
fn outpoints(tx: &[u8]) -> Vec<usize> {
    let mut at = 4;
    let size = |at: &mut usize| {
        let (len, skip) = match tx[*at] {
            0xfd => (usize::from(u16::from_le_bytes([tx[*at + 1], tx[*at + 2]])), 3),
            0xfe.. => panic!("a compact size over 16 bits"),
            len => (usize::from(len), 1),
        };
        *at += skip;
        len
    };
    (0..size(&mut at))
        .map(|_| {
            let outpoint = at;
            at += 36;
            at += size(&mut at) + 4;
            outpoint
        })
        .collect()
}

/// A transaction that spends output 0 of `coin` (to `OP_TRUE`) and pays `value` to each script.
fn pay_scripts(coin: &[u8; 32], value: i64, scripts: &[Vec<u8>]) -> Vec<u8> {
    let mut tx = 1i32.to_le_bytes().to_vec();
    tx.push(1);
    tx.extend(coin);
    tx.extend([0; 5]);
    tx.extend(u32::MAX.to_le_bytes());
    compact_size(&mut tx, scripts.len());
    for script in scripts {
        tx.extend(value.to_le_bytes());
        compact_size(&mut tx, script.len());
        tx.extend(script);
    }
    tx.extend([0; 4]);
    tx
}

/// The calls that test and send `tx`. The clock stands still, so a transaction both nodes take is
/// in both pools for the rest of the test.
fn offer(calls: &mut Vec<(String, &'static str, String)>, name: &str, tx: &[u8]) {
    let tx = hex(tx);
    calls.push((format!("test_{name}"), "testmempoolaccept", format!("[[\"{tx}\"]]")));
    calls.push((format!("send_{name}"), "sendrawtransaction", format!("[\"{tx}\"]")));
}

/// Makes the calls of [`offer`] on both nodes, and returns the distinct reasons dashd gave.
fn reasons(pair: &mut Pair, calls: &[(String, &'static str, String)]) -> BTreeSet<String> {
    let tested = diff_chunks_closing(pair, calls).into_iter().step_by(2);
    tested
        .filter_map(|result| match &result {
            Json::Arr(tested) => try_field(&tested[0], "reject-reason").map(|r| as_str(r).into()),
            _ => None,
        })
        .collect()
}

/// US-INT-10: every transaction of Core's `tx_invalid.json` gets dashd's answer, as it stands
/// (its coins are unknown) and with its inputs moved to coins that hold the scripts the vector
/// names.
#[test]
fn invalid_transactions_are_refused_for_dashds_reasons() {
    let vectors = dash_core_vectors::read_core_text("src/test/data/tx_invalid.json");
    let cases = dash_core_vectors::cases::load_tx_invalid(&vectors).unwrap();
    let mut pair = Pair::start(&["-acceptnonstdtxn=1"]);
    pair.mock_now();
    pair.both("mine", "generatetodescriptor", r#"[101, "raw(51)"]"#);
    pair.both("block_1", "getblock", &format!("[{}]", as_array(&pair.result("mine"))[0].write()));
    let coinbase = as_str(&as_array(field(&pair.result("block_1"), "tx"))[0]).to_owned();
    let mut coin: [u8; 32] = parse_hex(&coinbase).try_into().unwrap();
    coin.reverse();

    // The coin each case's outpoint moves to: an output of one transaction.
    let mut moved = BTreeMap::new();
    let mut scripts = Vec::new();
    for case in &cases {
        for prevout in case.prevouts.iter().filter(|p| p.txid != [0; 32]) {
            let script = case.prevout_script(&prevout.txid, prevout.vout).unwrap();
            moved.entry((case.index, prevout.txid, prevout.vout)).or_insert_with(|| {
                scripts.push(script.to_vec());
                u32::try_from(scripts.len() - 1).unwrap()
            });
        }
    }
    let funding = pay_scripts(&coin, 100_000, &scripts);
    pair.both(
        "fund",
        "generateblock",
        &format!(r#"["{}", ["{}"]]"#, NODE_ADDRESSES[0], hex(&funding)),
    );
    assert!(!pair.result("fund").is_null(), "{}", pair.body("fund"));
    let funded = common::mine::txid(&funding);

    let mut spent = 0;
    let mut calls = Vec::new();
    for case in &cases {
        offer(&mut calls, &format!("{}", case.index), &case.tx);
        let mut tx = case.tx.clone();
        for at in outpoints(&case.tx) {
            let txid: [u8; 32] = tx[at..at + 32].try_into().unwrap();
            let vout = u32::from_le_bytes(tx[at + 32..at + 36].try_into().unwrap());
            if let Some(output) = moved.get(&(case.index, txid, vout)) {
                tx[at..at + 32].copy_from_slice(&funded);
                tx[at + 32..at + 36].copy_from_slice(&output.to_le_bytes());
                spent += 1;
            }
        }
        offer(&mut calls, &format!("{}_moved", case.index), &tx);
    }
    assert!(cases.len() > 50 && spent > 50, "{} cases, {spent} inputs", cases.len());
    let reasons = reasons(&mut pair, &calls);
    assert!(reasons.iter().any(|r| r.contains("script-verify-flag")), "{reasons:?}");
    assert!(reasons.len() > 8, "{reasons:?}");
    pair.finish();
}

/// The first transaction of each special type in `run`, as (type, block height, bytes).
fn first_of_each_type(run: &RecordedRun) -> Vec<(u16, usize, Vec<u8>)> {
    let mut found = BTreeMap::new();
    for (height, block) in (1..).zip(&run.blocks) {
        let bytes = parse_hex(block);
        let block = dash_consensus::primitives::decode_block(&mut bytes.as_slice()).unwrap();
        for tx in block.into_value().txs() {
            if tx.payload().is_some() {
                let raw = dash_consensus::CoreSerialize::core_serialize(tx.raw());
                let kind = u16::from_le_bytes([raw[2], raw[3]]);
                found.entry(kind).or_insert((height, raw));
            }
        }
    }
    found.into_iter().map(|(kind, (height, raw))| (kind, height, raw)).collect()
}

/// US-INT-10: for each special transaction type, a transaction dashd recorded, offered on the
/// block before its own, gets dashd's answer as it is and after each of many changes: a bit in
/// each part of its payload and outputs, a shorter and a longer payload, another version, and
/// every other type.
#[test]
fn altered_special_transactions_are_refused_for_dashds_reasons() {
    let mut kinds = BTreeSet::new();
    let runs = ["feature_dip3_deterministicmns", "feature_asset_locks"]
        .map(|name| (name, recorded_run(name)))
        .into_iter()
        // The recordings above have no revocation.
        .chain([("v19-window-r1", chain_txt_run("v19-window-r1", "v19-window/r1/chain.txt"))]);
    for (name, run) in runs {
        let mut special = first_of_each_type(&run);
        special.retain(|(kind, ..)| kinds.insert(*kind));
        special.sort_by_key(|&(kind, height, _)| (height, kind));
        let mut pair = Pair::start(&run.args());
        let mut last = 0;
        let mut seen = BTreeSet::new();
        for (kind, height, tx) in special {
            if height - 1 > last {
                replay(&mut pair, &run, last + 1..=height - 1);
                last = height - 1;
            }
            let raw = parse_hex(&run.blocks[height - 1]);
            pair.mock_at(u64::from(u32::from_le_bytes(raw[68..72].try_into().unwrap())));
            let mut calls = Vec::new();
            let step = (tx.len() / 80).max(1);
            for at in (4..tx.len()).step_by(step) {
                let mut altered = tx.clone();
                altered[at] ^= 1;
                offer(&mut calls, &format!("{kind}_{height}_bit_{at}"), &altered);
            }
            for other in 0..=10_u16 {
                let mut altered = tx.clone();
                altered[2..4].copy_from_slice(&other.to_le_bytes());
                offer(&mut calls, &format!("{kind}_{height}_type_{other}"), &altered);
            }
            for version in [1_u16, 2, 4] {
                let mut altered = tx.clone();
                altered[..2].copy_from_slice(&version.to_le_bytes());
                offer(&mut calls, &format!("{kind}_{height}_version_{version}"), &altered);
            }
            offer(&mut calls, &format!("{kind}_{height}_short"), &tx[..tx.len() - 1]);
            offer(&mut calls, &format!("{kind}_{height}_long"), &[&tx[..], &[0]].concat());
            offer(&mut calls, &format!("{kind}_{height}"), &tx);
            seen.extend(reasons(&mut pair, &calls));
        }
        assert!(seen.len() > 5, "{name}: {seen:?}");
        pair.finish();
    }
    assert_eq!(kinds, (1..=9).collect(), "a transaction of each type");
}

/// The configuration dashmate 5.1.2 writes for a testnet evonode.
const DASHMATE: &str =
    include_str!("../../dashd-node/tests/fixtures/dashmate/testnet-evonode.conf");

/// Core's test value for the password `password123` (`rpc_external_queue.py`).
const RPCAUTH: &str = "dd88fd676186f48553775d6fb5a2d344$bc1f7898698ead19c6ec7ff47055622dd7101478f1ff6444103d3dc03cd77c13";

/// The commands that take a subcommand: dashmate names them as one word, `quorumsign`.
const FAMILIES: [&str; 5] = ["quorum", "protx", "masternode", "mnsync", "gobject"];

/// US-PLAT-08: with the users, whitelists and queue of dashmate's configuration, both nodes let
/// each user make the same calls. Every command dashd lists, and every subcommand dashmate names,
/// is called with too many arguments, so that none does its work; a refused call is a bare 403.
#[test]
fn dashmates_whitelists_allow_what_dashd_allows() {
    let options: Vec<String> = DASHMATE
        .lines()
        .map(|line| line.split(" #").next().unwrap().trim())
        .filter(|line| {
            ["rpcwhitelist", "rpcexternaluser", "rpcauth", "rpcworkqueue", "rpcthreads"]
                .iter()
                .any(|option| line.starts_with(option))
        })
        .map(|line| format!("-{}", line.replace("@RPCAUTH@", RPCAUTH)))
        .collect();
    let lists: Vec<(&str, Vec<&str>)> = options
        .iter()
        .filter_map(|option| option.strip_prefix("-rpcwhitelist=")?.split_once(':'))
        .map(|(user, commands)| (user, commands.split(',').collect()))
        .collect();
    assert_eq!(lists.len(), 5, "{options:?}");
    let users: Vec<&str> = options
        .iter()
        .filter_map(|o| Some(o.strip_prefix("-rpcauth=")?.split_once(':')?.0))
        .collect();
    assert_eq!(users.len(), 6, "{options:?}");

    let home = RetainedHome::new("story-whitelist-");
    let extra: Vec<&str> = options.iter().map(String::as_str).collect();
    let mut nodes = [(0, Binary::dashd()), (1, Binary::rdashd())]
        .map(|(index, binary)| node(&home, index, &binary, TIME_GENESIS_BLOCK + 600, &extra));
    let help = nodes[0].call("help", "[]");
    let mut calls: BTreeSet<(String, Option<String>)> = as_str(&help)
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("=="))
        .map(|line| (line.split(' ').next().unwrap().to_owned(), None))
        .collect();
    let named = lists.iter().flat_map(|(_, commands)| commands).copied();
    let more = ["quorumsign", "quorumlist", "protxregister", "masternodewinners", "mnsyncreset"];
    for command in named.chain(more) {
        let family = FAMILIES.iter().find(|f| command.starts_with(*f) && command != **f);
        calls.insert(match family {
            Some(family) => ((*family).to_owned(), Some(command[family.len()..].to_owned())),
            None => (command.to_owned(), None),
        });
    }
    assert!(calls.len() > 100, "{} commands", calls.len());

    let mut failures = Vec::new();
    for user in users {
        let list = lists.iter().find(|(name, _)| *name == user).map(|(_, commands)| commands);
        let mut allowed = BTreeSet::new();
        for (command, sub) in &calls {
            let mut params = vec![json!(null); 40];
            if let Some(sub) = sub {
                params.insert(0, json!(sub));
            }
            let params = serde_json::Value::Array(params).to_string();
            let [theirs, ours] = nodes.each_ref().map(|node| {
                let reply = rpc(node.rpc_port, &format!("{user}:password123"), command, &params);
                (
                    reply.status,
                    if reply.status == 403 {
                        reply.body
                    } else {
                        String::new()
                    },
                )
            });
            if theirs != ours {
                failures
                    .push(format!("{user} {command} {sub:?}: dashd {theirs:?}, rdashd {ours:?}"));
            }
            if theirs.0 != 403 {
                assert_ne!(theirs.0, 200, "{command} {sub:?} ran");
                allowed.insert(format!("{command}{}", sub.as_deref().unwrap_or("")));
            }
        }
        // A family named whole allows each of its subcommands.
        let expected = |command: &String| {
            list.is_none_or(|list| {
                list.iter().any(|name| {
                    name == command || FAMILIES.contains(name) && command.starts_with(name)
                })
            })
        };
        let of = |call: &(String, Option<String>)| {
            format!("{}{}", call.0, call.1.as_deref().unwrap_or(""))
        };
        let want: BTreeSet<_> = calls.iter().map(of).filter(expected).collect();
        assert_eq!(allowed, want, "what dashd allows {user}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for node in &mut nodes {
        node.stop();
    }
}

/// US-NODE-11: a chain that activates rules neither node knows runs `-alertnotify` as often and
/// with the same text as on dashd.
// Core: v24.0.7 src/validation.cpp UpdateTip; src/warnings.cpp DoWarning
#[test]
fn unknown_rules_raise_dashds_alert() {
    let home = RetainedHome::new("story-alert-");
    let start = TIME_GENESIS_BLOCK + 600;
    let log = |index: usize| home.path().join(format!("alerts{index}"));
    let [mut theirs, mut ours] =
        [(0, Binary::dashd()), (1, Binary::rdashd())].map(|(index, binary)| {
            let alert = format!("-alertnotify=echo %s >> {}", log(index).display());
            // Version bit 27.
            node(&home, index, &binary, start, &[&alert, "-blockversion=671088640"])
        });
    let alerts = |index: usize| std::fs::read_to_string(log(index)).unwrap_or_default();
    let mut seen = Vec::new();
    for period in 0..5 {
        for hash in theirs.generate_to(144, NODE_ADDRESSES[3]) {
            assert_eq!(ours.submit(&theirs.raw_block(&hash)).write(), "null");
        }
        wait_for("the same alerts", 60, || alerts(0) == alerts(1));
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(alerts(1), alerts(0), "period {period}: rdashd's alerts, then dashd's");
        seen.push(alerts(0).lines().count());
        for method in ["getblockchaininfo", "getmininginfo", "getnetworkinfo"] {
            let [dashd, rdashd] = [&theirs, &ours].map(|node| {
                let warnings = field(&node.call(method, "[]"), "warnings").write();
                warnings.contains("Unknown new rules activated (versionbit 27)")
            });
            assert_eq!(rdashd, dashd, "period {period}: {method}'s warning");
        }
    }
    assert!(seen[0] == 0 && seen[4] == 1, "alerts after each period: {seen:?}");
    assert!(alerts(0).contains("Unknown new rules activated"), "{}", alerts(0));
    theirs.stop();
    ours.stop();
}

/// US-DEV-06: `getrpcinfo` names the call that runs, and the log, as dashd does.
#[test]
fn getrpcinfo_has_dashds_shape() {
    let mut pair = Pair::start(&[]);
    let shapes = pair.ports.map(|port| {
        let info = common::pair::reply_on(port, "getrpcinfo", "[]").write();
        // The duration and the directory are the node's own.
        let (before, rest) = info.split_once(r#""duration":"#).expect("a running call");
        let (duration, rest) = rest.split_once('}').unwrap();
        assert!(duration.parse::<u64>().is_ok(), "{duration}");
        let (between, path) = rest.split_once(r#""logpath":""#).expect("a log path");
        let file = path.rsplit_once('/').unwrap().1;
        format!("{before}{between}{file}")
    });
    assert_eq!(shapes[1], shapes[0]);
    pair.both("params", "getrpcinfo", "[1]");
    pair.finish();
}

/// How long a busy call keeps its thread.
const BUSY: Duration = Duration::from_secs(15);

/// What becomes of `busy` calls that each keep a thread for [`BUSY`], and of a quick one after
/// them: how many of the busy ones are refused, and whether the quick one is, or waits for a
/// thread. `threads` is how many calls the node runs at once. Its log says when a call has arrived
/// and when it runs, and the next one is sent only then. `None` if sending them took so long that
/// a busy call may have ended before the quick one.
fn under_load(node: &Node, threads: usize, busy: usize) -> Option<(usize, &'static str)> {
    let auth = common::cookie(&node.datadir);
    let answered = |method, params: &str| {
        let reply = rpc(node.rpc_port, &auth, method, params);
        if reply.status != 200 {
            assert_eq!((reply.status, reply.body.trim()), (503, "Work queue depth exceeded"));
        }
        reply.status == 200
    };
    let logged = |line: &str| {
        let log = std::fs::read_to_string(debug_log(&node.datadir)).unwrap();
        log.matches(line).count()
    };
    let arrived = || logged("Received a POST request for / from ");
    let ran = || logged("ThreadRPCServer method=waitfornewblock ");
    let ran_before = ran();
    std::thread::scope(|scope| {
        let first = Instant::now();
        let calls: Vec<_> = (1..=busy)
            .map(|call| {
                let before = arrived();
                let sent =
                    scope.spawn(|| answered("waitfornewblock", &format!("[{}]", BUSY.as_millis())));
                wait_for("the call to arrive and to run", 60, || {
                    arrived() > before && ran() - ran_before >= call.min(threads)
                });
                sent
            })
            .collect();
        let in_time = first.elapsed() < BUSY / 2;
        let quick = match answered("getblockcount", "[]") {
            false => "refused",
            true if first.elapsed() < BUSY => "at once",
            true => "waited",
        };
        let answers = calls.into_iter().map(|call| call.join().unwrap());
        let refused = answers.filter(|answered| !answered).count();
        in_time.then_some((refused, quick))
    })
}

/// US-NODE-09: `-rpcthreads` calls run at once, `-rpcworkqueue` more wait, and the next is refused,
/// at the same number of calls as on dashd.
// Core: v24.0.7 src/httpserver.cpp InitHTTPServer, StartHTTPServer, WorkQueue::Enqueue
#[test]
fn calls_run_wait_and_are_refused_as_on_dashd() {
    const DEBUG: [&str; 2] = ["-debug=http", "-debug=rpc"];
    /// Options, threads, busy calls, and what [`under_load`] finds.
    type Case<'a> = (&'a [&'a str], usize, usize, (usize, &'a str));
    let cases: [Case; 11] = [
        (&[], 4, 3, (0, "at once")),
        (&[], 4, 4, (0, "waited")),
        (&["-rpcthreads=0"], 1, 1, (0, "waited")),
        (&["-rpcthreads=1"], 1, 1, (0, "waited")),
        (&["-rpcthreads=2"], 2, 1, (0, "at once")),
        (&["-rpcthreads=2"], 2, 2, (0, "waited")),
        (&["-rpcthreads=8"], 8, 7, (0, "at once")),
        (&["-rpcthreads=8"], 8, 8, (0, "waited")),
        (&["-rpcthreads=2", "-rpcworkqueue=2"], 2, 4, (0, "refused")),
        (&["-rpcthreads=2", "-rpcworkqueue=2"], 2, 5, (1, "refused")),
        (&["-rpcthreads=1", "-rpcworkqueue=0"], 1, 2, (0, "refused")),
    ];
    let home = RetainedHome::new("story-rpc-load-");
    std::thread::scope(|scope| {
        for (index, (options, threads, busy, expected)) in cases.iter().enumerate() {
            for (offset, binary) in [Binary::dashd(), Binary::rdashd()].into_iter().enumerate() {
                let home = &home;
                scope.spawn(move || {
                    let options = [&DEBUG, *options].concat();
                    let node =
                        node(home, 2 * index + offset, &binary, TIME_GENESIS_BLOCK, &options);
                    let found = (0..5)
                        .find_map(|_| under_load(&node, *threads, *busy))
                        .expect("the busy calls sent in time");
                    assert_eq!(
                        &found,
                        expected,
                        "{options:?}, {busy} busy calls, {}",
                        ["dashd", "rdashd"][offset]
                    );
                });
            }
        }
    });
}
