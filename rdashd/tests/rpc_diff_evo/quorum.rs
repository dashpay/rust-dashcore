use super::Pair;
use super::common;
use super::golden::live_test;
use common::pair::{assert_tips, diff_chunks, field, replay};
use common::recorded::{RecordedRun, chain_txt_run, recorded_run};
use dash_args::univalue::SettingsValue as UniValue;
use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};
use dash_primitives::SpecialPayload;
use dash_types::Numeric;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Debug)]
struct Reached {
    commitments: usize,
    partial: usize,
    invalid: usize,
    failures: usize,
    single: usize,
    member_of: usize,
}

/// The quorums with valid members whose commitments the block at `hex` mines: (type, hash).
fn mined_quorums(hex: &str) -> Vec<(String, String)> {
    let bytes = common::mine::parse_hex(hex);
    let block =
        dash_consensus::primitives::decode_block(&mut bytes.as_slice()).unwrap().into_value();
    let mut quorums = Vec::new();
    for tx in block.txs() {
        let Some(Ok(payload)) = tx.payload() else {
            continue;
        };
        let SpecialPayload::QuorumCommitment(qc) = payload.payload() else {
            continue;
        };
        let qc = qc.commitment();
        if qc.valid_members().count_ones() == 0 {
            continue;
        }
        quorums.push((qc.llmq_type().to_base().to_string(), qc.quorum_hash().to_string()));
    }
    quorums
}

fn run(name: &str, partial: bool, invalid: bool, failures: bool, single: bool) {
    if common::available_dashd().is_none() {
        eprintln!("Skipping quorum RPC DIFF: dashd v24.0.7 is absent");
        return;
    }
    let run = recorded_run(name);
    let mut builder = ChainParamsBuilder::new(Network::Regtest, Release::V24_0);
    for arg in &run.args {
        let (option, value) = arg.split_once('=').unwrap();
        builder = builder.arg(ChainOption::from_name(option).unwrap(), value);
    }
    let setup = builder.build().unwrap();
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    let mut reached = Reached::default();
    let mut seen = BTreeSet::new();
    let mut last = 0;
    for (i, block) in run.blocks.iter().enumerate() {
        let quorums: Vec<_> =
            mined_quorums(block).into_iter().filter(|key| seen.insert(key.clone())).collect();
        if quorums.is_empty() {
            continue;
        }
        let height = i + 1;
        replay(&mut pair, &run, last + 1..=height);
        last = height;
        let calls: Vec<_> = ["[]", "[null]", "[-1]", "[0]", "[1]", "[25]"]
            .into_iter()
            .map(|args| (format!("list_{height}_{args}"), "quorum list", args.to_owned()))
            .chain(std::iter::once((
                format!("extended_{height}"),
                "quorum listextended",
                "[]".into(),
            )))
            .collect();
        diff_chunks(&mut pair, &calls);
        let calls: Vec<_> = quorums
            .iter()
            .flat_map(|(t, hash)| {
                ["", ",null", ",false", ",true", ",\"1\""].into_iter().map(move |tail| {
                    (
                        format!("info_{height}_{t}_{hash}_{tail}"),
                        "quorum info",
                        format!(r#"[{t},"{hash}"{tail}]"#),
                    )
                })
            })
            .collect();
        let results = diff_chunks(&mut pair, &calls);
        for ((_, _, params), result) in calls.iter().zip(&results) {
            if !params.ends_with(",true]") {
                continue;
            }
            reached.commitments += 1;
            let UniValue::Arr(members) = field(result, "members") else {
                panic!("{}", result.write())
            };
            let type_name = field(result, "type").get_str().unwrap().to_owned();
            let configured_size = setup
                .consensus
                .llmq_params()
                .find_map(|(t, p)| (t.to_string() == type_name).then_some(usize::from(p.size)))
                .unwrap();
            reached.partial += usize::from(members.len() < configured_size);
            reached.invalid +=
                usize::from(members.iter().any(|m| field(m, "valid") == false.into()));
            if let UniValue::Obj(fields) = result {
                if let Some((_, value)) =
                    fields.iter().find(|(k, _)| k == "previousConsecutiveDKGFailures")
                {
                    reached.failures += usize::from(value.get_int64().unwrap() > 0);
                }
                assert!(!fields.iter().any(|(k, _)| k == "secretKeyShare"));
            }
            if configured_size == 1 {
                assert_eq!(members.len(), 1);
                assert_eq!(field(&members[0], "pubKeyShare"), field(&members[0], "pubKeyOperator"));
                reached.single += 1;
            } else {
                for member in members {
                    let UniValue::Obj(fields) = member else {
                        panic!()
                    };
                    assert!(!fields.iter().any(|(k, _)| k == "pubKeyShare"));
                }
            }
        }
        // BL-953: `quorum memberof` for every member of the quorums just mined, at the default
        // scan count and at 1 and 25.
        let members: BTreeSet<String> = calls
            .iter()
            .zip(&results)
            .filter(|((_, _, params), _)| params.ends_with(",true]"))
            .flat_map(|(_, result)| match field(result, "members") {
                UniValue::Arr(members) => members
                    .iter()
                    .map(|m| field(m, "proTxHash").get_str().unwrap().to_owned())
                    .collect::<Vec<_>>(),
                other => panic!("{}", other.write()),
            })
            .collect();
        let calls: Vec<_> = members
            .iter()
            .flat_map(|h| {
                ["", ",1", ",25"].into_iter().map(move |tail| {
                    (
                        format!("memberof_{height}_{h}{tail}"),
                        "quorum memberof",
                        format!(r#"["{h}"{tail}]"#),
                    )
                })
            })
            .collect();
        reached.member_of += diff_chunks(&mut pair, &calls)
            .iter()
            .filter(|r| matches!(r, UniValue::Arr(quorums) if !quorums.is_empty()))
            .count();
    }
    if last < run.tip() {
        replay(&mut pair, &run, last + 1..=run.tip());
    }
    assert_tips(&pair, &run, run.tip());
    let calls: Vec<_> = (0..=run.tip())
        .map(|height| {
            (format!("extended_history_{height}"), "quorum listextended", format!("[{height}]"))
        })
        .collect();
    let historical = diff_chunks(&mut pair, &calls);
    if name == "feature_new_quorum_type_activation" {
        let enabled = |value: &UniValue| {
            let UniValue::Obj(fields) = value else {
                panic!("{}", value.write())
            };
            fields.iter().any(|(name, _)| name == "llmq_test_v17")
        };
        assert!(!enabled(historical.first().unwrap()), "type already enabled at genesis");
        assert!(enabled(historical.last().unwrap()), "type activation was not reached");
        eprintln!("{name}: llmq_test_v17 activation reached");
    } else {
        assert!(reached.commitments > 0, "no mined quorum info: {name}");
        assert!(reached.member_of > 0, "no quorum memberof: {name}");
    }
    let mut calls: Vec<_> = ["[]", "[null]", "[-1]", "[0]", "[1]", "[25]"]
        .into_iter()
        .map(|args| (format!("list_tip_{args}"), "quorum list", args.to_owned()))
        .chain(std::iter::once(("extended_tip".into(), "quorum listextended", "[]".into())))
        .collect();
    for (method, args) in [
        ("quorum list", "[-2]".to_owned()),
        ("quorum list", r#"["x"]"#.to_owned()),
        ("quorum list", "[1.5]".to_owned()),
        ("quorum listextended", "[-1]".to_owned()),
        ("quorum listextended", format!("[{}]", run.tip() + 1)),
        ("quorum info", format!(r#"[100,"{}"]"#, "0".repeat(64))),
        ("quorum info", format!(r#"[100,"{}"]"#, run.hash(1))),
        ("quorum info", r#"[100,"x"]"#.to_owned()),
        ("quorum memberof", format!(r#"["{}"]"#, "0".repeat(64))),
        ("quorum memberof", format!(r#"["{}",0]"#, "0".repeat(64))),
        ("quorum memberof", format!(r#"["{}",-1]"#, "0".repeat(64))),
        ("quorum memberof", r#"["x"]"#.to_owned()),
        ("quorum memberof", "[]".to_owned()),
    ] {
        calls.push((format!("params_{method}_{args}"), method, args));
    }
    for t in [255, -1] {
        calls.push((
            format!("unknown_type_{t}"),
            "quorum info",
            format!(r#"[{t},"{}"]"#, "0".repeat(64)),
        ));
    }
    for (t, hash) in &seen {
        if t == "100" {
            calls.push((format!("alias_{hash}"), "quorum info", format!(r#"[356,"{hash}"]"#)));
        }
    }
    calls.extend(signing_calls(&seen));
    let chain_locks = setup.consensus.llmq_type_chain_locks.to_base();
    let verify = verify_calls(&run, chain_locks, &seen);
    calls.extend(verify.iter().cloned());
    let results = diff_chunks(&mut pair, &calls);
    let verified = results[calls.len() - verify.len()..].iter().filter(|r| **r == true.into());
    eprintln!("{name}: quorum verify true {} of {}", verified.count(), verify.len());
    assert!(!partial || reached.partial > 0, "no partial quorum: {name} {reached:?}");
    assert!(!invalid || reached.invalid > 0, "no invalid member: {name} {reached:?}");
    assert!(!failures || reached.failures > 0, "no previous failures: {name} {reached:?}");
    assert!(!single || reached.single > 0, "no single-member share: {name} {reached:?}");
    eprintln!("{name}: {reached:?}; {} comparisons", pair.count);
    pair.finish();
    let mut args = run.args();
    args.extend(["-txindex=0", "-deprecatedrpc=permissive_bool", "-deprecatedrpc=service"]);
    let mut pair = Pair::start(&args);
    replay(&mut pair, &run, 1..=run.tip());
    let calls: Vec<_> = seen
        .iter()
        .flat_map(|(t, hash)| {
            [
                "",
                ",null",
                ",false",
                ",true",
                ",\"1\"",
                ",\"YES\"",
                ",1",
                ",1.0",
                ",1e0",
                ",2147483648",
                ",\"X\"",
            ]
            .into_iter()
            .map(move |tail| {
                (
                    format!("permissive_{t}_{hash}_{tail}"),
                    "quorum info",
                    format!(r#"[{t},"{hash}"{tail}]"#),
                )
            })
        })
        .collect();
    diff_chunks(&mut pair, &calls);
    eprintln!("{name}: permissive bool and deprecated service: {} comparisons", pair.count);
    pair.finish();
}

/// `quorum selectquorum` for each mined quorum's type, by request ids that include the quorum
/// hash, and every type's "no quorums active"; `quorum sign` and `platformsign` on a node that is
/// not a masternode, and the argument errors that come before that check.
fn signing_calls(seen: &BTreeSet<(String, String)>) -> Vec<(String, &'static str, String)> {
    let (zero, one) = ("0".repeat(64), format!("{}1", "0".repeat(63)));
    let mut calls = Vec::new();
    for (t, hash) in seen {
        for id in [hash, &zero, &one] {
            calls.push((
                format!("select_{t}_{id}"),
                "quorum selectquorum",
                format!(r#"[{t},"{id}"]"#),
            ));
        }
    }
    for t in [1, 2, 3, 4, 5, 6, 100, 101, 102, 103, 104, 105, 106, 107, 255, -1, 356] {
        calls.push((
            format!("select_type_{t}"),
            "quorum selectquorum",
            format!(r#"[{t},"{one}"]"#),
        ));
    }
    for (method, args) in [
        ("quorum selectquorum", r#"[100,"x"]"#.to_owned()),
        ("quorum selectquorum", r#"[1.5,"x"]"#.to_owned()),
        ("quorum selectquorum", "[100]".to_owned()),
        ("quorum sign", format!(r#"[100,"{one}","{one}"]"#)),
        ("quorum sign", format!(r#"[100,"{one}","{one}","",false]"#)),
        ("quorum sign", r#"[255,"x","y"]"#.to_owned()),
        ("quorum sign", r#"[1.5,"x","y"]"#.to_owned()),
        ("quorum sign", "[100]".to_owned()),
        ("quorum platformsign", format!(r#"["{one}","{one}"]"#)),
        ("quorum platformsign", r#"["x","y"]"#.to_owned()),
        ("quorum platformsign", "[]".to_owned()),
    ] {
        calls.push((format!("signing_{method}_{args}"), method, args));
    }
    calls
}

/// The newest ChainLock a coinbase carries: its height, block hash and signature.
fn coinbase_chainlock(run: &RecordedRun) -> Option<(usize, String, String)> {
    run.blocks.iter().enumerate().rev().find_map(|(i, hex)| {
        let bytes = common::mine::parse_hex(hex);
        let block =
            dash_consensus::primitives::decode_block(&mut bytes.as_slice()).unwrap().into_value();
        let Some(Ok(payload)) = block.txs().first()?.payload() else {
            return None;
        };
        let SpecialPayload::CoinbaseCommitment(cb) = payload.payload() else {
            return None;
        };
        let sig = cb.best_cl_signature().as_ref()?.to_bytes();
        let height = i.checked_sub(usize::try_from(cb.best_cl_height_diff()?).ok()?)?;
        let sig: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        (height > 0 && sig.bytes().any(|c| c != b'0'))
            .then(|| (height, run.hash(height).to_owned(), sig))
    })
}

/// `quorum verify` over the newest coinbase ChainLock, which the ChainLock type's quorum selected
/// at its height less `SIGN_HEIGHT_OFFSET` signed for `("clsig", height)`: the latest quorums at
/// the tip and at heights around it, each quorum of the type by hash, another message hash, a
/// quorum not held, and the argument errors.
// Core: v24.0.3 src/rpc/quorums.cpp:670-728; src/chainlock/clsig.cpp:248-262
fn verify_calls(
    run: &RecordedRun,
    t: u8,
    seen: &BTreeSet<(String, String)>,
) -> Vec<(String, &'static str, String)> {
    let Some((height, msg, sig)) = coinbase_chainlock(run) else {
        return Vec::new();
    };
    let request = [&[5u8][..], b"clsig", &(height as i32).to_le_bytes()].concat();
    let id = bitcoin_hashes::sha256d::Hash::hash(&request).to_string();
    let other = run.hash(height - 1);
    let mut tails =
        vec![String::new(), r#","",-1"#.into(), format!(r#",null,{}"#, height.saturating_sub(8))];
    for h in [height.saturating_sub(8), height, height + 1, height + 16, height + 24, run.tip() + 1]
    {
        tails.push(format!(r#","",{h}"#));
    }
    let quorums = seen.iter().filter(|(q, _)| *q == t.to_string());
    tails.extend(quorums.map(|(_, hash)| format!(r#","{hash}""#)));
    tails.push(format!(r#","{}""#, "0".repeat(64)));
    let mut args: Vec<_> =
        tails.iter().map(|tail| format!(r#"[{t},"{id}","{msg}","{sig}"{tail}]"#)).collect();
    args.extend(tails.iter().map(|tail| format!(r#"[{t},"{id}","{other}","{sig}"{tail}]"#)));
    let zeros = "0".repeat(192);
    for bad in [
        format!(r#"[{t},"{id}","{msg}","{zeros}"]"#),
        format!(r#"[{t},"{id}","{msg}","{}"]"#, &sig[2..]),
        format!(r#"[{t},"{id}","{msg}","zz"]"#),
        format!(r#"[{t},"{id}","{msg}",7]"#),
        format!(r#"[{t},"{id}","{msg}","{sig}",""]"#),
        format!(r#"[{t},"{id}","{msg}","{sig}","",null]"#),
        format!(r#"[{t},"{id}","{msg}","{sig}","","x"]"#),
        format!(r#"[{t},"{id}","{msg}","{sig}","z"]"#),
        format!(r#"[255,"{id}","{msg}","{sig}"]"#),
        format!(r#"[{t},"x","{msg}","{sig}"]"#),
        format!(r#"[{t},"{id}","y","{sig}"]"#),
        format!("[{t}]"),
    ] {
        args.push(bad);
    }
    args.into_iter().map(|args| (format!("verify_{args}"), "quorum verify", args)).collect()
}

pub fn quorum_rotation() {
    run("feature_llmq_rotation", false, false, false, false);
}

live_test!(quorum_rotation_matches_dashd => quorum_rotation);

pub fn quorum_type_activation() {
    run("feature_new_quorum_type_activation", false, false, false, false);
}

live_test!(quorum_type_activation_matches_dashd => quorum_type_activation);

pub fn quorum_simplepose() {
    run("feature_llmq_simplepose", true, true, true, false);
}

live_test!(quorum_simplepose_matches_dashd => quorum_simplepose);

pub fn quorum_chainlocks() {
    run("feature_llmq_chainlocks", false, false, true, false);
}

live_test!(quorum_chainlocks_matches_dashd => quorum_chainlocks);

pub fn quorum_single_member() {
    run("feature_evo_shares_activation", false, false, false, true);
}

live_test!(quorum_single_member_matches_dashd => quorum_single_member);

/// BL-1053: `quorum dkginfo` on `feature_llmq_rotation.py`'s chain, both nodes observers
/// (`-watchquorums`), at tips around the cycles: before V20 at the work block, with the work block
/// not yet mined, inside and outside the rotated type's signing window, and with membership known
/// at the work block; for each registered masternode, a proTxHash that is none, and the default
/// (no argument, an empty string, null). Then the argument errors, and a node in neither mode.
/// Neither node is an active masternode, so the default is no proTxHash.
// Core: v24.0.2 src/rpc/quorums.cpp:1007-1175
pub fn quorum_dkginfo() {
    if common::available_dashd().is_none() {
        eprintln!("Skipping quorum RPC DIFF: dashd v24.0.7 is absent");
        return;
    }
    let run = recorded_run("feature_llmq_rotation");
    let mut args = run.args();
    args.extend(["-txindex=0", "-watchquorums"]);
    let mut pair = Pair::start(&args);
    let none = "ee".repeat(32);
    let mut known = 0;
    let mut last = 0;
    for height in [264, 275, 280, 290, 291, 428, 432, 433, 444, 450, run.tip()] {
        replay(&mut pair, &run, last + 1..=height);
        last = height;
        let listed = diff_chunks(
            &mut pair,
            &[(format!("dkginfo_list_{height}"), "protx list", "[]".into())],
        );
        let UniValue::Arr(listed) = &listed[0] else {
            panic!("{}", listed[0].write())
        };
        let mut calls: Vec<_> = ["[]", r#"[""]"#, "[null]"]
            .into_iter()
            .map(|args| (format!("dkginfo_{height}_{args}"), "quorum dkginfo", args.to_owned()))
            .collect();
        for hash in listed.iter().map(|h| h.get_str().unwrap().to_owned()).chain([none.clone()]) {
            calls.push((
                format!("dkginfo_{height}_{hash}"),
                "quorum dkginfo",
                format!(r#"["{hash}"]"#),
            ));
        }
        for result in diff_chunks(&mut pair, &calls) {
            let UniValue::Obj(fields) = &result else {
                panic!("{}", result.write())
            };
            if let Some((_, UniValue::Arr(upcoming))) =
                fields.iter().find(|(k, _)| k == "upcoming_dkgs")
            {
                known += upcoming.iter().filter(|e| field(e, "known") == true.into()).count();
            }
        }
    }
    assert!(known > 0, "no upcoming session with known membership");
    let zero = "0".repeat(64);
    let mut calls = Vec::new();
    for (method, args) in [
        ("quorum dkginfo", format!(r#"["{zero}"]"#)),
        ("quorum dkginfo", format!(r#"{{"proTxHash":"{none}"}}"#)),
        ("quorum dkginfo", r#"{"proTxHash":""}"#.to_owned()),
        ("quorum", format!(r#"["dkginfo","{none}"]"#)),
        ("quorum", r#"["dkginfo"]"#.to_owned()),
        ("quorum", format!(r#"{{"command":"dkginfo","proTxHash":"{none}"}}"#)),
        ("quorum dkginfo", r#"["xx"]"#.to_owned()),
        ("quorum dkginfo", format!(r#"["{}"]"#, "z".repeat(64))),
        ("quorum dkginfo", "[5]".to_owned()),
        ("quorum dkginfo", "[true]".to_owned()),
        ("quorum dkginfo", "[{}]".to_owned()),
        ("quorum dkginfo", r#"["",1]"#.to_owned()),
        ("help", r#"["quorum","dkginfo"]"#.to_owned()),
    ] {
        calls.push((format!("dkginfo_params_{method}_{args}"), method, args));
    }
    diff_chunks(&mut pair, &calls);
    eprintln!("quorum dkginfo: {known} known entries; {} comparisons", pair.count);
    pair.finish();
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    let calls: Vec<_> = ["[]", r#"[""]"#, r#"["xx"]"#, &format!(r#"["{none}"]"#), "[5]"]
        .into_iter()
        .map(|args| (format!("dkginfo_neither_{args}"), "quorum dkginfo", args.to_owned()))
        .collect();
    diff_chunks(&mut pair, &calls);
    eprintln!("quorum dkginfo in neither mode: {} comparisons", pair.count);
    pair.finish();
}

live_test!(quorum_dkginfo_matches_dashd => quorum_dkginfo);

/// BL-1093: `quorum rotationinfo` on `feature_llmq_rotation.py`'s chain, before V20/DIP0024
/// activation, at and between rotation cycles, and at the tip: tip/cycle/older request blocks,
/// `extraShare` forms, `baseBlockHashes` forms, early-cycle snapshot refusals, argument errors,
/// named/`quorum` dispatch forms and `help`.
// Core: v24.0.7 src/rpc/quorums.cpp:952-998
pub fn quorum_rotationinfo() {
    if common::available_dashd().is_none() {
        eprintln!("Skipping quorum RPC DIFF: dashd v24.0.7 is absent");
        return;
    }
    let run = recorded_run("feature_llmq_rotation");
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    let genesis =
        diff_chunks(&mut pair, &[("rotationinfo_genesis".into(), "getblockhash", "[0]".into())])[0]
            .get_str()
            .unwrap()
            .to_owned();
    let none = "ee".repeat(32);
    let mut built_with_commitments = 0usize;
    let mut built_with_extra_share = 0usize;
    let mut last = 0;
    for height in [264, 275, 280, 290, 291, 428, 432, 433, 444, 450, run.tip()] {
        replay(&mut pair, &run, last + 1..=height);
        last = height;
        let tip_hash = run.hash(height);
        let cycle_h = if height % 24 == 0 {
            height - 24
        } else {
            height - (height % 24)
        };
        let cycle_hash = run.hash(cycle_h);
        let older_hash = run.hash(height - 48);
        let mut calls = Vec::new();
        for (tag, block) in [("tip", tip_hash), ("cycle", cycle_hash), ("older", older_hash)] {
            for (etag, tail) in [("omit", ""), ("false", ",false"), ("true", ",true")] {
                calls.push((
                    format!("rot_{height}_{tag}_{etag}"),
                    "quorum rotationinfo",
                    format!(r#"["{block}"{tail}]"#),
                ));
            }
        }
        calls.push((
            format!("rot_{height}_extra_str"),
            "quorum rotationinfo",
            format!(r#"["{tip_hash}","yes"]"#),
        ));
        for (btag, bases) in [
            ("empty", "[]".to_owned()),
            ("genesis", format!(r#"["{genesis}"]"#)),
            ("cycle", format!(r#"["{cycle_hash}"]"#)),
            ("several", format!(r#"["{cycle_hash}","{older_hash}","{cycle_hash}"]"#)),
            ("unknown", format!(r#"["{none}"]"#)),
        ] {
            calls.push((
                format!("rot_{height}_base_{btag}"),
                "quorum rotationinfo",
                format!(r#"["{tip_hash}",false,{bases}]"#),
            ));
        }
        for result in diff_chunks(&mut pair, &calls) {
            let UniValue::Obj(fields) = &result else {
                continue;
            };
            if let Some((_, UniValue::Arr(qcs))) =
                fields.iter().find(|(k, _)| k == "lastCommitmentPerIndex")
                && !qcs.is_empty()
            {
                built_with_commitments += 1;
            }
            if fields.iter().any(|(k, v)| k == "extraShare" && *v == true.into())
                && fields.iter().any(|(k, _)| k == "quorumSnapshotAtHMinus4C")
            {
                built_with_extra_share += 1;
            }
        }
    }
    assert_eq!(built_with_commitments, 69, "built rotation infos with non-empty commitments");
    assert_eq!(built_with_extra_share, 30, "built rotation infos with extraShare true");
    let tip_hash = run.hash(run.tip());
    let bad_hex = "g".repeat(64);
    let short = "a".repeat(63);
    let mut calls = Vec::new();
    for (method, params) in [
        ("quorum rotationinfo", format!(r#"["{none}"]"#)),
        ("quorum rotationinfo", format!(r#"["{bad_hex}"]"#)),
        ("quorum rotationinfo", format!(r#"["{short}"]"#)),
        ("quorum rotationinfo", "[5]".to_owned()),
        ("quorum rotationinfo", format!(r#"["{tip_hash}",false,{{}}]"#)),
        ("quorum rotationinfo", format!(r#"["{tip_hash}",false,"x"]"#)),
        ("quorum rotationinfo", format!(r#"["{tip_hash}",false,["{genesis}","xx"]]"#)),
        ("quorum rotationinfo", format!(r#"["{tip_hash}",false,["{bad_hex}"]]"#)),
        ("quorum rotationinfo", format!(r#"{{"blockRequestHash":"{tip_hash}"}}"#)),
        (
            "quorum rotationinfo",
            format!(
                r#"{{"blockRequestHash":"{tip_hash}","extraShare":true,"baseBlockHashes":["{genesis}"]}}"#
            ),
        ),
        ("quorum", r#"["rotationinfo"]"#.to_owned()),
        ("quorum", format!(r#"["rotationinfo","{tip_hash}"]"#)),
        ("quorum", format!(r#"["rotationinfo","{tip_hash}",true,["{genesis}"]]"#)),
        (
            "quorum",
            format!(
                r#"{{"command":"rotationinfo","blockRequestHash":"{tip_hash}","extraShare":false}}"#
            ),
        ),
        ("help", r#"["quorum","rotationinfo"]"#.to_owned()),
        ("help", r#"["quorum rotationinfo"]"#.to_owned()),
    ] {
        calls.push((format!("rot_err_{method}_{params}"), method, params));
    }
    for h in [1, 30, 60, 100] {
        let low = run.hash(h);
        for (etag, tail) in [("omit", ""), ("true", ",true")] {
            calls.push((
                format!("rot_low_{h}_{etag}"),
                "quorum rotationinfo",
                format!(r#"["{low}"{tail}]"#),
            ));
        }
    }
    let many = vec![format!(r#""{genesis}""#); 4097].join(",");
    calls.push((
        "rot_too_many_bases".into(),
        "quorum rotationinfo",
        format!(r#"["{tip_hash}",false,[{many}]]"#),
    ));
    diff_chunks(&mut pair, &calls);
    eprintln!(
        "quorum rotationinfo: {built_with_commitments} with commitments, {built_with_extra_share} with extraShare; {} comparisons",
        pair.count
    );
    pair.finish();
}

live_test!(quorum_rotationinfo_matches_dashd => quorum_rotationinfo);

pub fn quorum_parameter_forms() {
    if common::available_dashd().is_none() {
        eprintln!("Skipping quorum RPC DIFF: dashd v24.0.7 is absent");
        return;
    }
    for extra in [vec!["-txindex=0"], vec!["-txindex=0", "-deprecatedrpc=permissive_bool"]] {
        let mut pair = Pair::start(&extra);
        let mut calls = Vec::new();
        for method in ["quorum list", "quorum listextended"] {
            for args in [
                "[]",
                "[null]",
                "[0]",
                "[-1]",
                "[1]",
                "[25]",
                "[-2]",
                r#"["x"]"#,
                "[1.5]",
                "[1.0]",
                "[1e0]",
                "[2147483648]",
                "[true]",
                "[{}]",
                "[[]]",
                "[null,null]",
            ] {
                calls.push((format!("{method}_{args}"), method, args.into()));
            }
        }
        let hash = "0".repeat(64);
        for t in
            ["100", "356", "255", "-1", "null", r#""x""#, "true", "[]", "{}", "1.5", "2147483648"]
        {
            for tail in [
                "",
                ",null",
                ",false",
                ",true",
                ",\"1\"",
                ",1",
                ",1.0",
                ",1e0",
                ",2147483648",
                ",\"X\"",
                ",[]",
                ",{}",
            ] {
                calls.push((
                    format!("info_{t}_{tail}"),
                    "quorum info",
                    format!(r#"[{t},"{hash}"{tail}]"#),
                ));
            }
        }
        for t in [100, 356, 255, -1] {
            for hash in ["x".to_string(), "0".repeat(64)] {
                for tail in ["", r#", "x""#, ", {}"] {
                    calls.push((
                        format!("combined_{t}_{hash}_{tail}"),
                        "quorum info",
                        format!(r#"[{t},"{hash}"{tail}]"#),
                    ));
                }
            }
        }
        for value in ["null", "1", "true", "[]", "{}", r#""x""#] {
            calls.push((format!("info_hash_{value}"), "quorum info", format!("[100,{value}]")));
        }
        for (method, args) in [
            ("quorum", r#"["list",1]"#.to_string()),
            ("quorum list", r#"{"count":1}"#.to_string()),
            ("quorum", r#"{"command":"list","count":1}"#.to_string()),
            ("quorum listextended", r#"{"height":0}"#.to_string()),
            (
                "quorum info",
                format!(r#"{{"quorumHash":"{hash}","llmqType":356,"includeSkShare":true}}"#),
            ),
        ] {
            calls.push((format!("named_{method}_{args}"), method, args));
        }
        diff_chunks(&mut pair, &calls);
        eprintln!("quorum parameter forms {extra:?}: {} comparisons", pair.count);
        pair.finish();
    }
}

live_test!(quorum_parameter_forms_match_dashd => quorum_parameter_forms);

/// `quorum info` of the quorums mined before V19, from two blocks before its activation to the
/// tip, on `v19-window/r2` (V19 at 236): Core v24.0.0 prints a quorum's public key under the
/// node-wide scheme, the tip's, not the scheme the quorum was mined under, so a pre-V19 quorum's
/// key prints in the basic encoding from tip V19 - 1 on, once the next block activates V19.
// Core: rpc/quorums.cpp BuildQuorumInfo (quorumPublicKey.ToString()), bls/bls.h
// bls_legacy_scheme (v24.0.0)
pub fn quorum_pre_v19_key_after_v19() {
    let _dashd = common::require_dashd();
    let run = chain_txt_run("v19-window-r2", "v19-window/r2/chain.txt");
    let v19: usize = run
        .args
        .iter()
        .find_map(|a| a.strip_prefix("-testactivationheight=v19@"))
        .expect("the chain's V19 height")
        .parse()
        .unwrap();
    let early = v19 - 2;
    let quorums: BTreeSet<_> = run.blocks[..early].iter().flat_map(|b| mined_quorums(b)).collect();
    assert!(!quorums.is_empty(), "no quorum mined before V19");
    let mut args = run.args();
    args.push("-txindex=0");
    let mut pair = Pair::start(&args);
    let mut keys: BTreeMap<&(String, String), BTreeMap<usize, BTreeSet<String>>> = BTreeMap::new();
    let mut last = 0;
    for height in [early, v19 - 1, v19, run.tip()] {
        replay(&mut pair, &run, last + 1..=height);
        last = height;
        let mut calls = vec![
            (format!("v19_list_{height}"), "quorum list", "[]".to_owned()),
            (format!("v19_extended_{height}"), "quorum listextended", "[]".to_owned()),
        ];
        for (t, hash) in &quorums {
            for tail in ["", ",true"] {
                calls.push((
                    format!("v19_info_{height}_{t}_{hash}{tail}"),
                    "quorum info",
                    format!(r#"[{t},"{hash}"{tail}]"#),
                ));
            }
        }
        let results = diff_chunks(&mut pair, &calls);
        for (quorum, result) in quorums.iter().flat_map(|q| [q, q]).zip(&results[2..]) {
            let key = field(result, "quorumPublicKey").get_str().unwrap().to_owned();
            keys.entry(quorum).or_default().entry(height).or_default().insert(key);
        }
    }
    assert_tips(&pair, &run, run.tip());
    assert_eq!(keys.len(), quorums.len(), "{keys:?}");
    for (quorum, printed) in &keys {
        let at = |height: usize| {
            let forms = &printed[&height];
            assert_eq!(forms.len(), 1, "{quorum:?} at {height}: {forms:?}");
            forms.first().unwrap()
        };
        assert_ne!(at(early), at(v19 - 1), "{quorum:?}: key not switched at tip V19 - 1");
        assert_eq!(at(v19 - 1), at(v19), "{quorum:?}");
        assert_eq!(at(v19), at(run.tip()), "{quorum:?}");
    }
    eprintln!(
        "v19-window-r2: {} pre-V19 quorums, every key switched at tip V19 - 1; {} comparisons",
        quorums.len(),
        pair.count
    );
    pair.finish();
}

live_test!(quorum_pre_v19_key_after_v19_matches_dashd => quorum_pre_v19_key_after_v19);

/// C4-0: `quorum dkgsimerror` on a node with no DKG session, as a direct call and through the
/// `quorum` family: the server's count and type refusals, the rate refusal before the type's,
/// an unknown type, each of the seven types at rate 0 and the help. Live only, with no golden
/// section; no call can set a rate above 0.
// Core: v24.0.2 src/rpc/quorums.cpp:870-894
pub fn quorum_dkgsimerror() {
    let _dashd = common::require_dashd();
    let mut pair = Pair::start(&["-txindex=0"]);
    pair.both("help_quorum_dkgsimerror", "help", r#"["quorum","dkgsimerror"]"#);
    pair.both("help_quorum_dkgsimerror_joined", "help", r#"["quorum dkgsimerror"]"#);
    let mut args: Vec<String> = [
        "",
        r#""commit-omit""#,
        r#""commit-omit",0,0"#,
        "5,0",
        "null,0",
        r#"["commit-omit"],0"#,
        r#""commit-omit","0""#,
        r#""commit-omit",null"#,
        r#""commit-omit",true"#,
        r#"5,"x""#,
        "5,101",
        r#""nosuchkind","x""#,
        r#""commit-omit",-1.5"#,
        r#""commit-omit",-1e0"#,
        r#""commit-omit",0.0"#,
        r#""commit-omit",0e0"#,
        r#""commit-omit",2147483648"#,
        r#""commit-omit",-2147483649"#,
        r#""commit-omit",-1"#,
        r#""commit-omit",101"#,
        r#""commit-omit",-2147483648"#,
        r#""commit-omit",2147483647"#,
        r#""nosuchkind",-1"#,
        r#""nosuchkind",101"#,
        r#""nosuchkind",0"#,
        r#""",0"#,
        r#""COMMIT-OMIT",0"#,
        r#"" commit-omit",0"#,
    ]
    .map(str::to_owned)
    .to_vec();
    for kind in [
        "contribution-omit",
        "contribution-lie",
        "justify-omit",
        "justify-lie",
        "complain-lie",
        "commit-omit",
        "commit-lie",
    ] {
        args.push(format!(r#""{kind}",0"#));
    }
    for args in &args {
        pair.both(&format!("dkgsimerror_[{args}]"), "quorum dkgsimerror", &format!("[{args}]"));
        let family = if args.is_empty() {
            r#"["dkgsimerror"]"#.to_owned()
        } else {
            format!(r#"["dkgsimerror",{args}]"#)
        };
        pair.both(&format!("quorum_dkgsimerror_[{args}]"), "quorum", &family);
    }
    for (method, params) in [
        ("quorum dkgsimerror", r#"{"type":"commit-omit","rate":-1}"#),
        ("quorum dkgsimerror", r#"{"type":"nosuchkind","rate":0}"#),
        ("quorum dkgsimerror", r#"{"rate":0}"#),
        ("quorum dkgsimerror", r#"{"type":"commit-lie","rate":0}"#),
        ("quorum", r#"{"command":"dkgsimerror","type":"nosuchkind","rate":101}"#),
        ("quorum", r#"{"command":"dkgsimerror","type":"justify-omit","rate":0}"#),
    ] {
        pair.both(&format!("named_{method}_{params}"), method, params);
    }
    assert_eq!(pair.dashd_replies().len(), pair.count);
    for (name, reply) in [
        ("dkgsimerror_[\"commit-lie\",0]", r#""result":null,"error":null"#),
        ("quorum_dkgsimerror_[\"justify-lie\",0]", r#""result":null,"error":null"#),
        (
            "dkgsimerror_[\"nosuchkind\",101]",
            r#""code":-8,"message":"invalid rate. Must be between 0 and 100""#,
        ),
        (
            "quorum_dkgsimerror_[\"nosuchkind\",0]",
            r#""code":-8,"message":"invalid type. See DKGError class implementation""#,
        ),
        ("dkgsimerror_[\"commit-omit\",0.0]", r#""code":-1,"message":"JSON integer out of range""#),
        ("dkgsimerror_[5,101]", r#""code":-3,"message":"Wrong type passed:"#),
        ("help_quorum_dkgsimerror", r#""result":"quorum dkgsimerror \"type\" rate"#),
    ] {
        assert!(pair.body(name).contains(reply), "{name}: dashd answered {}", pair.body(name));
    }
    eprintln!("quorum dkgsimerror: {} comparisons", pair.count);
    pair.finish();
}

#[test]
fn quorum_dkgsimerror_matches_dashd() {
    quorum_dkgsimerror();
}
