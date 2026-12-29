//! `masternode winners` and `masternode payments` against dashd v24.0.7 on the O8 recorded runs
//! (RP2b M-2), with the txindex both nodes run by default: winners with the default count, 0, 10,
//! one past the chain, a negative count and a matching and a non-matching filter; payments at the
//! tip, at a hash, with positive and negative counts, at the genesis block, at block 1 with -2
//! and the lowest count, over the whole chain both ways, and the argument errors. On
//! `feature_dip3_deterministicmns` also a block whose header alone is known ("Block is not in
//! main chain", as `rpc_masternode.py` makes one), and payments with `-txindex=0`, which fail
//! on the first block spending a confirmed output.

use super::Pair;
use super::common;
use super::golden::live_test;

use common::pair::{diff_chunks, field, replay, reply_on};
use common::recorded::{RecordedRun, recorded_run};
use dash_args::univalue::SettingsValue as UniValue;

const LOWEST: &str = "-9223372036854775808";

/// The winners cases, the filter taken from dashd's first unfiltered entry.
fn winners(pair: &mut Pair, run: &RecordedRun, tag: &str) {
    let mut calls = Vec::new();
    for (name, params) in [
        ("default", "[]"),
        ("null", "[null]"),
        ("zero", "[0]"),
        ("ten", "[10]"),
        ("large", &format!("[{}]", run.tip() + 1)),
        ("max", "[2147483647]"),
        ("negative", "[-1]"),
        ("nomatch", r#"[10,"zz-no"]"#),
        ("empty_filter", r#"[3,""]"#),
    ] {
        calls.push((format!("{tag}_winners_{name}"), "masternode winners", params.to_owned()));
    }
    calls.push((format!("{tag}_winners_family"), "masternode", r#"["winners",2]"#.to_owned()));
    let results = diff_chunks(pair, &calls);
    let UniValue::Obj(entries) = &results[0] else {
        panic!("{}", results[0].write())
    };
    let (_, first) = entries.first().expect("a winner");
    let payee = first.get_str().unwrap();
    let filter = &payee[..payee.len().min(12)];
    let calls = [(
        format!("{tag}_winners_match"),
        "masternode winners",
        format!(r#"[{},"{filter}"]"#, run.tip()),
    )];
    diff_chunks(pair, &calls);
}

/// The payments cases at `tip` (the run's height both nodes are at).
fn payments(pair: &mut Pair, run: &RecordedRun, tip: usize, tag: &str) {
    let genesis = field(&reply_on(pair.ports[0], "getblockhash", "[0]"), "result");
    let genesis = genesis.get_str().unwrap().to_owned();
    let at = |h: usize, count: &str| format!(r#"["{}",{count}]"#, run.hash(h));
    let mid = tip / 2;
    let mut calls = vec![
        ("tip".to_owned(), "[]".to_owned()),
        ("tip_hash".to_owned(), format!(r#"["{}"]"#, run.hash(tip))),
        ("tip_null".to_owned(), at(tip, "null")),
        ("tip_minus_one".to_owned(), at(tip, "-1")),
        ("tip_two".to_owned(), at(tip, "2")),
        ("tip_minus_two".to_owned(), at(tip, "-2")),
        ("mid_five".to_owned(), at(mid, "5")),
        ("mid_minus_five".to_owned(), at(mid, "-5")),
        ("mid_zero".to_owned(), at(mid, "0")),
        ("genesis".to_owned(), format!(r#"["{genesis}"]"#)),
        ("genesis_minus".to_owned(), format!(r#"["{genesis}",-3]"#)),
        ("one_minus_two".to_owned(), at(1, "-2")),
        ("one_lowest".to_owned(), at(1, LOWEST)),
        ("all_forward".to_owned(), at(1, &tip.to_string())),
        ("all_backward".to_owned(), at(tip, &format!("-{tip}"))),
        ("unknown".to_owned(), format!(r#"["{}"]"#, "ab".repeat(32))),
        ("unknown_bad_count".to_owned(), format!(r#"["{}","x"]"#, "ab".repeat(32))),
        ("short".to_owned(), r#"["00"]"#.to_owned()),
        ("count_type".to_owned(), at(tip, r#""1""#)),
        ("count_range".to_owned(), at(tip, "9223372036854775808")),
        ("extra".to_owned(), at(tip, "1,1")),
    ];
    calls.push(("family".to_owned(), format!(r#"["payments","{}",-2]"#, run.hash(tip))));
    let calls: Vec<_> = calls
        .into_iter()
        .map(|(name, params)| {
            let method = if name == "family" {
                "masternode"
            } else {
                "masternode payments"
            };
            (format!("{tag}_payments_{name}"), method, params)
        })
        .collect();
    diff_chunks(pair, &calls);
}

fn help(pair: &mut Pair) {
    let calls = ["winners", "payments"]
        .map(|sub| (format!("help_{sub}"), "help", format!(r#"["masternode","{sub}"]"#)));
    diff_chunks(pair, &calls);
}

/// Replays `name` with `extra` and compares every case at its tip.
fn run(name: &str, extra: &[&str]) {
    let run = recorded_run(name);
    let mut args = run.args();
    args.extend(extra);
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    winners(&mut pair, &run, "tip");
    payments(&mut pair, &run, run.tip(), "tip");
    help(&mut pair);
    eprintln!("{name} {extra:?}: {} comparisons", pair.count);
    pair.finish();
}

/// On `feature_dip3_deterministicmns`: the tip's block first known by its header alone, then
/// connected, and every case at the tip.
pub fn masternode_payments_dip3() {
    let _dashd = common::require_dashd();
    let run = recorded_run("feature_dip3_deterministicmns");
    let mut pair = Pair::start(&run.args());
    replay(&mut pair, &run, 1..=run.tip() - 1);
    let tip = run.tip();
    let header = &run.blocks[tip - 1][..160];
    pair.both("submitheader", "submitheader", &format!(r#"["{header}"]"#));
    let hash = format!(r#"["{}"]"#, run.hash(tip));
    pair.both("header_only_payments", "masternode payments", &hash);
    pair.both(
        "header_only_payments_back",
        "masternode payments",
        &format!(r#"["{}",-2]"#, run.hash(tip)),
    );
    replay(&mut pair, &run, tip..=tip);
    winners(&mut pair, &run, "tip");
    payments(&mut pair, &run, tip, "tip");
    help(&mut pair);
    eprintln!("dip3: {} comparisons", pair.count);
    pair.finish();
}

live_test!(masternode_payments_dip3_matches_dashd => masternode_payments_dip3);

/// With `-txindex=0` the backward walk from the tip fails on the first block spending a
/// confirmed output; a block of a coinbase alone still answers.
pub fn masternode_payments_no_txindex() {
    let _dashd = common::require_dashd();
    let run = recorded_run("feature_dip3_deterministicmns");
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    let tip = run.tip();
    let back = format!(r#"["{}",-{tip}]"#, run.hash(tip));
    pair.both("no_txindex_all_backward", "masternode payments", &back);
    let forward = format!(r#"["{}",{tip}]"#, run.hash(1));
    pair.both("no_txindex_all_forward", "masternode payments", &forward);
    pair.both("no_txindex_one", "masternode payments", &format!(r#"["{}"]"#, run.hash(1)));
    let refused = pair.body("no_txindex_all_backward");
    assert!(refused.contains("previous transaction not found"), "{refused}");
    winners(&mut pair, &run, "no_txindex");
    eprintln!("no txindex: {} comparisons", pair.count);
    pair.finish();
}

live_test!(masternode_payments_no_txindex_matches_dashd => masternode_payments_no_txindex);

pub fn masternode_payments_evo() {
    let _dashd = common::require_dashd();
    run("feature_llmq_evo", &[]);
}

live_test!(masternode_payments_evo_matches_dashd => masternode_payments_evo);

pub fn masternode_payments_simplepose() {
    let _dashd = common::require_dashd();
    run("feature_llmq_simplepose", &[]);
}

live_test!(masternode_payments_simplepose_matches_dashd => masternode_payments_simplepose);

/// On `feature_masternode_shares`, whose masternodes are all removed by its tip: at the tip, then
/// with the tip moved back to the last height whose payee is a shared masternode.
pub fn masternode_payments_shares() {
    let _dashd = common::require_dashd();
    let run = recorded_run("feature_masternode_shares");
    let mut pair = Pair::start(&run.args());
    replay(&mut pair, &run, 1..=run.tip());
    winners(&mut pair, &run, "tip");
    payments(&mut pair, &run, run.tip(), "tip");
    let shared = |h: &usize| {
        let params = format!(r#"["registered",true,{h}]"#);
        let list = field(&reply_on(pair.ports[0], "protx list", &params), "result");
        matches!(&list, UniValue::Arr(dmns) if dmns.iter().any(|dmn| {
            matches!(field(dmn, "state"), UniValue::Obj(f) if f.iter().any(|(k, _)| k == "shares"))
        }))
    };
    let h = (2..run.tip()).rev().find(shared).expect("a shared masternode");
    let next = format!(r#"["{}"]"#, run.hash(h + 1));
    pair.both("invalidate", "invalidateblock", &next);
    winners(&mut pair, &run, "shared");
    payments(&mut pair, &run, h, "shared");
    pair.both("reconsider", "reconsiderblock", &next);
    eprintln!("shares: at {h}; {} comparisons", pair.count);
    pair.finish();
}

live_test!(masternode_payments_shares_matches_dashd => masternode_payments_shares);
