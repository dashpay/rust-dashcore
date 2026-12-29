//! Prune mode against dashd v24.0.7. Both nodes start on fresh regtest datadirs with the same
//! prune arguments and mine the same blocks under one mock time, and every reply must be equal
//! byte for byte ([`Pair::both`]): pruneblockchain and getblockchaininfo's prune fields, the reads
//! of a pruned block and of the first stored one (getmerkleblocks among them, BL-522), a restart
//! in prune mode (BL-523), a start with `-prune=0` on each pruned datadir (BL-129), and
//! getblockfrompeer's prune-mode check under `-prune=550` (BL-733). Unlike the other dashd tests
//! these cannot be skipped (`common::require_dashd`).
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use common::pair::*;
use common::*;

/// The blocks both nodes mine under `-fastprune`: past regtest's prune height there, over several
/// of its block files, with more than the kept blocks above the first file's.
const BLOCKS: u32 = 1000;

/// A bloom filter every element matches: one set byte, one hash function, no tweak, no updates.
const MATCH_ALL: &str = "01ff010000000000000000";

/// `-prune=1 -fastprune`, with feature_index_prune.py's deployment heights: pruneblockchain's
/// refusals, its timestamp form and its clamp to the kept blocks, the prune fields, the reads of
/// the pruned block at height 1 and of the first stored block, the same after a restart in prune
/// mode, then more blocks and a second prune (BL-523), then each pruned datadir started with
/// `-prune=0` (BL-129): the exit code and stderr.
// Core: rpc/blockchain.cpp:786-792 GetBlockChecked, :827-926 getmerkleblocks, :1077-1135
// pruneblockchain, :1612-1621 getblockchaininfo; node/chainstate.cpp:200-204; init.cpp:2108-2129;
// test/functional/feature_index_prune.py:14-18
/// The manual test's history arguments besides `-prune`: feature_index_prune.py's own.
const HISTORY: [&str; 4] = [
    "-fastprune",
    "-dip3params=3000:3000",
    "-testactivationheight=v20@3000",
    "-testactivationheight=mn_rr@3000",
];

#[test]
fn manual_prune_mode_matches_dashd_v24() {
    let mut pair = Pair::start(&[&["-prune=1"][..], &HISTORY].concat());
    let now = pair.mock_now().as_secs();
    pair.both("info_genesis", "getblockchaininfo", "[]");
    pair.both("prune_too_short", "pruneblockchain", "[0]");
    for i in 0..BLOCKS / 100 {
        pair.both(&format!("mine_{i}"), "generatetodescriptor", r#"[100, "raw(51)"]"#);
    }
    for (name, params) in [
        ("negative", "[-1]".to_owned()),
        ("above_tip", format!("[{}]", BLOCKS + 1)),
        ("unmined_time", "[2000000000]".to_owned()),
        ("str", r#"["1"]"#.to_owned()),
        ("time", format!("[{now}]")),
        ("in_the_first_file", "[1]".to_owned()),
        ("tip", format!("[{BLOCKS}]")),
        ("again", "[1]".to_owned()),
    ] {
        pair.both(&format!("prune_{name}"), "pruneblockchain", &params);
    }
    pair.both("info_pruned", "getblockchaininfo", "[]");
    let first = field(&pair.result("info_pruned"), "pruneheight").get_int64().unwrap();
    assert!(first > 1, "dashd pruned no file: {}", pair.body("info_pruned"));
    reads(&mut pair, first, "pruned");

    pair.restart();
    pair.both("info_restarted", "getblockchaininfo", "[]");
    reads(&mut pair, first, "restarted");
    pair.both("mine_restarted", "generatetodescriptor", r#"[10, "raw(51)"]"#);
    pair.both("prune_restarted", "pruneblockchain", &format!("[{}]", BLOCKS + 10));
    pair.both("info_reprune", "getblockchaininfo", "[]");

    pair.stop();
    let [core, ours] =
        [("core", require_dashd()), ("ours", PathBuf::from(RDASHD))].map(|(name, binary)| {
            let datadir = pair.home().join(name);
            let own: &[&str] = if name == "core" {
                &["-disablewallet"]
            } else {
                &[]
            };
            let args = [&["-printtoconsole=0", "-prune=0"][..], &HISTORY, own].concat();
            let child = regtest_on(&binary, pair.home(), &datadir, &args)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let out = finish(child);
            let text = stderr(&out).replace(&datadir.display().to_string(), "$DATADIR");
            (out.status.code(), text)
        });
    let core = (core.0, core.1.replace("Dash Core", "rdashd"));
    assert_ne!(core.0, Some(0), "dashd started unpruned on its pruned datadir");
    assert_eq!(core, ours, "-prune=0 on a pruned datadir");
    pair.finish();
}

/// The index part of feature_index_prune.py: the filter index's prune lock holds back a prune up
/// to the kept blocks, and a reorg moves the lock back. The log lines of both are equal.
// Core: validation.cpp:3016-3036, :3324-3329; test/functional/feature_index_prune.py:92-98,
// :168-178
#[test]
fn index_prune_locks_log_as_dashd_does() {
    let own = ["-prune=1", "-blockfilterindex=1", "-debug=prune"];
    let mut pair = Pair::start(&[&own[..], &HISTORY].concat());
    pair.mock_now();
    let mine = |pair: &mut Pair, from: usize, to: i64| {
        for n in (from..to as usize).step_by(100) {
            pair.both(&format!("mine_{n}"), "generatetodescriptor", r#"[100, "raw(51)"]"#);
        }
        for port in pair.ports {
            let height = || {
                let info = field(&reply_on(port, "getindexinfo", "[]"), "result");
                let index = field(&info, "basic block filter index");
                field(&index, "best_block_height").get_int64().unwrap()
            };
            let end = Instant::now() + common::net::scaled(120);
            while height() != to {
                assert!(Instant::now() < end, "the index never reached the tip");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    // Only the lines of one call are compared: what the checks while mining say depends on how
    // far behind the index's thread is.
    let logged = |pair: &mut Pair, method: &str, params: &str| {
        let home = pair.home().to_owned();
        let read = || {
            ["core", "ours"].map(|name| {
                std::fs::read_to_string(home.join(name).join("regtest/debug.log")).unwrap()
            })
        };
        let before = read().map(|log| log.len());
        pair.both(method, method, params);
        let [core, ours] = read();
        [(core, before[0]), (ours, before[1])].map(|(log, from)| {
            let lines = log[from..].lines().filter(|l| l.contains("[prune] basic block filter"));
            lines.map(|l| l.split_once(' ').unwrap().1.to_owned()).collect::<Vec<_>>()
        })
    };
    let mut seen = Vec::new();
    mine(&mut pair, 0, 700);
    seen.push(logged(&mut pair, "pruneblockchain", "[400]"));
    mine(&mut pair, 700, 2500);
    seen.push(logged(&mut pair, "pruneblockchain", "[2500]"));
    pair.both("hash", "getblockhash", "[2480]");
    let hash = pair.result("hash").get_str().unwrap().to_owned();
    seen.push(logged(&mut pair, "invalidateblock", &format!(r#"["{hash}"]"#)));
    for ([core, ours], line) in seen.into_iter().zip([
        "basic block filter index limited pruning to height 689",
        "basic block filter index limited pruning to height 2489",
        "basic block filter index prune lock moved back to 2480",
    ]) {
        assert!(core.iter().any(|l| l.ends_with(line)), "{line}: {core:?}");
        assert_eq!(core, ours);
    }
    pair.finish();
}

/// The reads of the pruned block at height 1 and of the first stored block at `first`.
fn reads(pair: &mut Pair, first: i64, tag: &str) {
    for (name, height) in [("pruned", 1), ("first", first)] {
        let name = format!("{name}_{tag}");
        pair.both(&format!("hash_{name}"), "getblockhash", &format!("[{height}]"));
        let hash = pair.result(&format!("hash_{name}")).get_str().unwrap().to_owned();
        pair.both(&format!("raw_{name}"), "getblock", &format!(r#"["{hash}", 0]"#));
        pair.both(&format!("block_{name}"), "getblock", &format!(r#"["{hash}", 1]"#));
        pair.both(&format!("header_{name}"), "getblockheader", &format!(r#"["{hash}"]"#));
        pair.both(&format!("stats_{name}"), "getblockstats", &format!("[{height}]"));
        let params = format!(r#"["{MATCH_ALL}", "{hash}", 3]"#);
        pair.both(&format!("merkle_{name}"), "getmerkleblocks", &params);
    }
}

/// `-prune=550`: getblockchaininfo's automatic pruning and target, pruneblockchain on a chain
/// below regtest's prune height, and getblockfrompeer's prune-mode check (BL-733) on a block
/// above the active tip (invalidated), ahead of the data check that answers once it is
/// back on the active chain.
// Core: rpc/blockchain.cpp:483-531 getblockfrompeer, :1077-1135, :1612-1621
#[test]
fn automatic_prune_mode_matches_dashd_v24() {
    let mut pair = Pair::start(&["-prune=550"]);
    pair.mock_now();
    pair.both("info_genesis", "getblockchaininfo", "[]");
    pair.both("mine", "generatetodescriptor", r#"[3, "raw(51)"]"#);
    pair.both("hash_top", "getblockhash", "[3]");
    let top = pair.result("hash_top").get_str().unwrap().to_owned();
    pair.both("invalidate", "invalidateblock", &format!(r#"["{top}"]"#));
    pair.both("fetch_above_tip", "getblockfrompeer", &format!(r#"["{top}", 0]"#));
    assert!(pair.body("fetch_above_tip").contains("In prune mode"), "the prune check answers");
    pair.both("fetch_unknown", "getblockfrompeer", &format!(r#"["{}", 0]"#, "11".repeat(32)));
    pair.both("reconsider", "reconsiderblock", &format!(r#"["{top}"]"#));
    pair.both("fetch_at_tip", "getblockfrompeer", &format!(r#"["{top}", 0]"#));
    pair.both("prune_too_short", "pruneblockchain", "[3]");
    pair.both("info_mined", "getblockchaininfo", "[]");
    pair.finish();
}
