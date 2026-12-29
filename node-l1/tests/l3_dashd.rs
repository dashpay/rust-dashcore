//! L3's tier 1 (CH3a a10) against a real regtest dashd v24: the version checks of plan §3.1,
//! then the legs. It fails closed: an unset or disagreeing `DASHVERSION`, no binary, or no
//! `L3_DASH_TREE` is an error, never a skip. `contrib/node/l3-tier1.sh` runs it.

use std::path::Path;

use node_l1::l3::dashd::{Process, is_synced};
use node_l1::l3::leg::Set;
use node_l1::l3::version::{self, private_dir};
use node_l1::l3::{Config, mempool, run};
use serde_json::json;

fn repo() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
}

/// The resolved dashd starts on a private datadir, answers on regtest with no masternode sync,
/// and stops.
#[test]
fn the_pinned_dashd_starts_answers_and_stops() {
    let scratch = tempfile::tempdir().expect("a temp dir");
    let dashd = version::resolve(repo(), scratch.path()).expect("the run's dashd (plan §3.1)");
    assert_eq!(dashd.line, version::version_line(&dashd.version));
    assert_eq!(dashd.commit.len(), 40);
    let datadir = private_dir(scratch.path(), "node").expect("a datadir");
    let node = Process::start(&dashd.binary, &datadir, &[], 1_700_000_000).expect("started");
    let info = node.rpc().ok("getblockchaininfo", json!([])).expect("getblockchaininfo");
    assert_eq!(info["chain"], "regtest");
    assert_eq!(info["blocks"], 0);
    assert_eq!(is_synced(&node.rpc().ok("mnsync", json!(["status"])).expect("mnsync")), Ok(false));
    let e = node.rpc().call("submitblock", json!(["00"])).expect("an answer").expect_err("refused");
    assert_eq!((e.code, e.message.as_str()), (-22, "Block decode failed"));
    assert_eq!(node.rpc().ok("getbestblockhash", json!([])).map(|h| h.is_string()), Ok(true));
    assert!(node.argv().iter().any(|a| a == "-mocktime=1700000000"));
    node.stop().expect("stopped");
}

/// The operator the filtered run repeats: its expectations differ by `-par`.
const FILTERED: &str = "queued_script_then_bip68";

/// tier 1 (plan §3.4): both main legs and their replays, every plane after every op. The report
/// goes to `L3_REPORT`; a failed run keeps its directory (named in the panic). A full run then
/// runs [`FILTERED`] alone, whose every trial record (its bytes' hash, reply, effects, binding and
/// class) must equal the full run's (plan §3.2, M-2).
#[test]
fn tier1() {
    let config = Config::from_env().expect("the run's set");
    let report = run_kept(&config);
    assert!(report["cases"].as_u64().is_some_and(|n| n > 0), "no cases");
    if config.only.is_some() {
        return;
    }
    let filtered = run_kept(&Config {
        only: Some(FILTERED.into()),
        report: None,
        record: None,
        ..config
    });
    let trials = |r: &serde_json::Value| -> Vec<serde_json::Value> {
        r["legs"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|l| l["trials"].as_array().cloned().unwrap_or_default())
            .collect()
    };
    let full = trials(&report);
    let alone = trials(&filtered);
    assert!(!alone.is_empty(), "the filtered run ran no trial");
    for t in &alone {
        let id = &t["trial_id"];
        let same = full.iter().find(|f| f["trial_id"] == *id).expect("the full run's trial");
        assert_eq!(t, same, "{id}: the filtered run's record differs from the full run's");
    }
}

/// The nightly's full set (plan §3.4; `node-l1-nightly.sh l3_full`): both main legs at every
/// site, with their replays, then their ops asked of a dashd and the checkout's rdashd over RPC
/// ([`node_l1::l3::mining`]), the report to `L3_REPORT` for the census union.
#[test]
#[ignore = "nightly: the full set against a real dashd (node-l1-nightly.sh l3_full)"]
fn l3_full() {
    let config = Config {
        set: Set::Full,
        rdashd: Some(mempool::build_rdashd(repo()).expect("the checkout's rdashd")),
        ..Config::from_env().expect("the run's arguments")
    };
    let report = run_kept(&config);
    assert!(report["cases"].as_u64().is_some_and(|n| n > 0), "no cases");
}

/// O10-2's pair set (O10 plan §4.4, §4.5) at par1 and par4: every pair cold and as a proposal,
/// every solo control cold, each trial's want the walker's over its block's measured instances;
/// P8 passes every one (dashd's bound occurrence the walker's, V's reply dashd's), the report
/// is complete and every O10-2 census case passes. Timed: each leg's seconds are in the report.
#[test]
#[ignore = "O10-2: the o10-pairs set against a real dashd (L3_SET=o10_pairs, about an hour)"]
fn o10_pairs() {
    let config = Config {
        set: Set::O10Pairs,
        ..Config::from_env().expect("the run's arguments")
    };
    let report = run_kept(&config);
    let p8: usize = report["legs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l["p8"].as_array())
        .map(Vec::len)
        .sum();
    assert!(p8 > 0, "no P8 trial");
    if config.only.is_some() {
        return;
    }
    assert_eq!(report["complete"], true, "an incomplete run");
    let cases = report["o10_cases"].as_object().expect("the O10 cases");
    let failed: Vec<&String> = cases.iter().filter(|(_, v)| *v != "pass").map(|(k, _)| k).collect();
    assert!(failed.is_empty(), "O10 cases not passed: {failed:?}");
}

/// O10-3's generator set (O10 plan §3.1, §3.4, §8.2) at par1 and par4, each over the
/// generator's shards (`L3_GEN_SEED`, `L3_GEN_N`, `L3_GEN_SHARDS`; the nightly's N = 2,000 per
/// `-par` over two): the header twins in Submit, Proposal and Header with their reject controls,
/// then every generated case's picked blocks cold and as proposals, V's reply dashd's (P1) on
/// every op. Complete only with §3.4's minimums met; every O10-3 case passes. Timed: each leg's
/// seconds are in the report.
#[test]
#[ignore = "O10-3: the o10-gen set against a real dashd (L3_SET=o10_gen, about an hour)"]
fn o10_gen() {
    let config = Config {
        set: Set::O10Gen,
        ..Config::from_env().expect("the run's arguments")
    };
    let report = run_kept(&config);
    let generated: usize = report["legs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l["generated"].as_array())
        .map(Vec::len)
        .sum();
    assert!(generated > 0 || config.only.is_some(), "no generated case");
    if config.only.is_some() {
        return;
    }
    let cases = report["o10_cases"].as_object().expect("the O10 cases");
    let failed: Vec<&String> = cases.iter().filter(|(_, v)| *v != "pass").map(|(k, _)| k).collect();
    assert!(
        failed.is_empty(),
        "O10 cases not passed: {failed:?} ({})",
        report["generator"]["minimums"]
    );
    assert_eq!(report["complete"], true, "an incomplete run");
}

/// One run; a failed one keeps its directory and panics with each failed leg's error.
fn run_kept(config: &Config) -> serde_json::Value {
    let scratch = tempfile::tempdir().expect("a temp dir");
    let (report, done) = run(config, repo(), scratch.path()).expect("the run started");
    if !done {
        let kept = scratch.keep();
        let failed: Vec<String> = report["legs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|l| l["status"] != "done")
            .map(|l| format!("{}: {}", l["name"], l["error"]))
            .collect();
        let mining = &report["mining"]["missed"];
        panic!("L3 run failed (kept {}): {failed:?}, mining {mining}", kept.display());
    }
    report
}
