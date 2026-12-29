//! `masternode count`, `masternode list` and `masternodelist` against dashd v24.0.7 on the O8
//! recorded runs (RP2b M-1): every mode through both names, unfiltered and with a matching and a
//! non-matching filter, the argument forms, an unknown mode and the help texts. On
//! `feature_masternode_shares` the lists are compared where shared masternodes are listed, and on
//! `feature_llmq_simplepose`, whose masternodes PoSe bans, with the tip one superblock cycle
//! after a ban and one block later.

use super::Pair;
use super::common;
use super::golden::live_test;

use common::pair::{diff_chunks, field, replay, reply_on};
use common::recorded::{RecordedRun, recorded_run};
use dash_args::univalue::SettingsValue as UniValue;
use std::collections::BTreeMap;

const MODES: [&str; 13] = [
    "addr",
    "full",
    "info",
    "json",
    "owneraddress",
    "votingaddress",
    "lastpaidtime",
    "lastpaidblock",
    "payee",
    "pubkeyoperator",
    "status",
    "recent",
    "evo",
];

fn entries(value: &UniValue) -> Vec<(String, UniValue)> {
    match value {
        UniValue::Obj(fields) => fields.clone(),
        other => panic!("{}", other.write()),
    }
}

/// A filter that keeps the first of `mode`'s entries: text of its value where the mode matches
/// one (`json`'s `payee`), else its outpoint.
fn matching(mode: &str, (outpoint, value): &(String, UniValue)) -> String {
    match mode {
        "addr" | "full" | "info" | "payee" | "status" => value.get_str().unwrap().to_owned(),
        "json" | "recent" | "evo" => field(value, "payee").get_str().unwrap().to_owned(),
        _ => outpoint.clone(),
    }
}

fn params(args: &[&str]) -> String {
    UniValue::Arr(args.iter().map(|a| UniValue::from(*a)).collect()).write()
}

/// Every mode through both names, unfiltered, then filtered by a match and by no match, and the
/// argument forms. Returns how many entries dashd listed in each mode.
fn lists(pair: &mut Pair, tag: &str) -> BTreeMap<&'static str, usize> {
    let mut calls = vec![
        (format!("{tag}_count"), "masternode count", "[]".to_owned()),
        (format!("{tag}_count_family"), "masternode", r#"["count"]"#.to_owned()),
    ];
    for mode in MODES {
        calls.push((format!("{tag}_list_{mode}"), "masternode list", params(&[mode])));
        calls.push((format!("{tag}_masternodelist_{mode}"), "masternodelist", params(&[mode])));
    }
    let results = diff_chunks(pair, &calls);
    let mut listed = BTreeMap::new();
    let mut calls = Vec::new();
    for (mode, result) in MODES.iter().zip(results[2..].iter().step_by(2)) {
        let entries = entries(result);
        listed.insert(*mode, entries.len());
        if let Some(first) = entries.first() {
            let filter = matching(mode, first);
            calls.push((format!("{tag}_match_{mode}"), "masternodelist", params(&[mode, &filter])));
            calls.push((
                format!("{tag}_list_match_{mode}"),
                "masternode list",
                params(&[mode, &filter]),
            ));
        }
        calls.push((format!("{tag}_nomatch_{mode}"), "masternodelist", params(&[mode, "zz-no"])));
    }
    diff_chunks(pair, &calls);
    listed
}

/// The argument forms, unknown modes and help texts, which read no list state.
fn arguments(pair: &mut Pair) {
    let mut calls = Vec::new();
    for (name, method, params) in [
        ("default", "masternodelist", "[]"),
        ("null", "masternodelist", "[null]"),
        ("null_filter", "masternodelist", r#"["status",null]"#),
        ("upper", "masternodelist", r#"["JSON"]"#),
        ("mixed", "masternode list", r#"["PubKeyOperator"]"#),
        ("named", "masternodelist", r#"{"mode":"status","filter":"ENABLED"}"#),
        ("family", "masternode", r#"["list","status"]"#),
        ("family_bare", "masternode", r#"["list"]"#),
        ("family_named", "masternode", r#"{"command":"list","mode":"addr"}"#),
        ("unknown", "masternodelist", r#"["foo"]"#),
        ("unknown_upper", "masternode list", r#"["FOO","x"]"#),
        ("unknown_empty", "masternodelist", r#"[""]"#),
        ("type_mode", "masternodelist", "[1]"),
        ("type_filter", "masternodelist", r#"["json",1]"#),
        ("extra", "masternodelist", r#"["json","",1]"#),
        ("count_extra", "masternode count", "[1]"),
        ("count_family_extra", "masternode", r#"["count",1]"#),
        ("help_masternodelist", "help", r#"["masternodelist"]"#),
        ("help_masternode_list", "help", r#"["masternode","list"]"#),
        ("help_masternode_count", "help", r#"["masternode","count"]"#),
        ("help_masternode", "help", r#"["masternode"]"#),
    ] {
        calls.push((format!("args_{name}"), method, params.to_owned()));
    }
    diff_chunks(pair, &calls);
}

/// Replays `name` with `extra` and compares every list case at its tip.
fn run(name: &str, extra: &[&str]) -> usize {
    let run = recorded_run(name);
    let mut args = run.args();
    args.push("-txindex=0");
    args.extend(extra);
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    let listed = lists(&mut pair, "tip");
    arguments(&mut pair);
    eprintln!("{name} {extra:?}: {listed:?} entries; {} comparisons", pair.count);
    pair.finish();
    listed["json"]
}

pub fn masternode_list_dip3() {
    let _dashd = common::require_dashd();
    assert!(run("feature_dip3_deterministicmns", &[]) > 0);
}

live_test!(masternode_list_dip3_matches_dashd => masternode_list_dip3);

pub fn masternode_list_evo() {
    let _dashd = common::require_dashd();
    for extra in [&[][..], &["-deprecatedrpc=service"][..]] {
        assert!(run("feature_llmq_evo", extra) > 0);
    }
}

live_test!(masternode_list_evo_matches_dashd => masternode_list_evo);

/// dashd's `protx list registered true <h>`: each masternode's state.
fn states_at(pair: &Pair, h: usize) -> Vec<UniValue> {
    let params = format!(r#"["registered",true,{h}]"#);
    match field(&reply_on(pair.ports[0], "protx list", &params), "result") {
        UniValue::Arr(dmns) => dmns.iter().map(|dmn| field(dmn, "state")).collect(),
        other => panic!("{}", other.write()),
    }
}

/// Each PoSe ban height listed at `h`.
fn bans_at(pair: &Pair, h: usize) -> Vec<usize> {
    let ban = |state: &UniValue| field(state, "PoSeBanHeight").get_int64().unwrap();
    let bans = states_at(pair, h).into_iter().map(|s| ban(&s)).filter(|b| *b > 0);
    bans.map(|b| usize::try_from(b).unwrap()).collect()
}

/// Moves both tips back to `h` with `invalidateblock` on the block after it.
fn rewind(pair: &mut Pair, run: &RecordedRun, h: usize) {
    pair.both(&format!("invalidate_{h}"), "invalidateblock", &params(&[run.hash(h + 1)]));
}

/// On `feature_masternode_shares`, whose masternodes are all removed by its tip: the lists at
/// the last height listing a shared masternode, with the tip moved back there.
pub fn masternode_list_shares() {
    let _dashd = common::require_dashd();
    let run = recorded_run("feature_masternode_shares");
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    lists(&mut pair, "tip");
    let shared = |h: &usize| {
        states_at(&pair, *h)
            .iter()
            .any(|state| matches!(state, UniValue::Obj(f) if f.iter().any(|(k, _)| k == "shares")))
    };
    let h = (1..run.tip()).rev().find(shared).expect("a shared masternode");
    rewind(&mut pair, &run, h);
    let listed = lists(&mut pair, "shared");
    assert!(listed["json"] > 0, "{listed:?}");
    pair.both("reconsider", "reconsiderblock", &params(&[run.hash(h + 1)]));
    eprintln!("shares: at {h}: {listed:?}; {} comparisons", pair.count);
    pair.finish();
}

live_test!(masternode_list_shares_matches_dashd => masternode_list_shares);

/// On `feature_llmq_simplepose`: the lists at the tip, then at the first ban's height plus one
/// superblock cycle plus one (`recent` drops it) and plus one cycle (`recent` keeps it), each
/// reached with `invalidateblock`, then reconsidered.
pub fn masternode_list_pose_bans() {
    let _dashd = common::require_dashd();
    let run = recorded_run("feature_llmq_simplepose");
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    lists(&mut pair, "tip");
    let info = field(&reply_on(pair.ports[0], "getgovernanceinfo", "[]"), "result");
    let cycle = field(&info, "superblockcycle").get_int64().unwrap();
    let cycle = usize::try_from(cycle).unwrap();
    let first = (1..=run.tip()).step_by(10).find(|h| !bans_at(&pair, *h).is_empty());
    let ban = *bans_at(&pair, first.expect("a PoSe ban")).iter().min().unwrap();
    let kept_tip = ban + cycle;
    assert!(kept_tip + 1 < run.tip(), "tip {} within a cycle of the ban at {ban}", run.tip());
    for h in [kept_tip, kept_tip + 1] {
        assert!(bans_at(&pair, h).contains(&ban), "the ban at {ban} is revived by {h}");
    }
    let mut recent = Vec::new();
    for tip in [kept_tip + 1, kept_tip] {
        rewind(&mut pair, &run, tip);
        let listed = lists(&mut pair, &format!("at_{tip}"));
        recent.push((listed["recent"], listed["json"]));
    }
    let [(dropped, all_dropped), (kept, all_kept)] = recent[..] else {
        unreachable!()
    };
    assert!(dropped < all_dropped, "the ban at {ban} is kept at {}", kept_tip + 1);
    assert_eq!(kept, all_kept, "a ban is dropped at {kept_tip}");
    pair.both("reconsider", "reconsiderblock", &params(&[run.hash(kept_tip + 1)]));
    lists(&mut pair, "reconsidered");
    eprintln!(
        "simplepose: ban at {ban}, cycle {cycle}, tip {}: recent {dropped}/{all_dropped} at {}, \
         {kept}/{all_kept} at {kept_tip}; {} comparisons",
        run.tip(),
        kept_tip + 1,
        pair.count
    );
    pair.finish();
}

live_test!(masternode_list_pose_bans_match_dashd => masternode_list_pose_bans);
