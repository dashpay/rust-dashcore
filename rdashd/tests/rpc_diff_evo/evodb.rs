//! `evodb verify` and `evodb repair` against dashd v24.0.7 on a fresh regtest chain mined past
//! height 1152. On the clean chain repair rebuilds nothing, so its replies are deterministic.

use super::Pair;
use super::common;
use super::golden::live_test;

const GENERATOR_ADDRESS: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";
const MOCKTIME: u64 = 1_700_000_000;

pub fn evodb_verify() {
    let _dashd = common::require_dashd();
    let mut pair = Pair::start(&["-txindex=0"]);
    pair.mock_at(MOCKTIME);

    // Before DIP0003 activation (height 432): default startBlock fails with -32603.
    pair.both("pre_dip3_default", "evodb verify", "[]");

    // Mine 1160 blocks in chunks so there are 2 full snapshot pairs after DIP0003 (432-576, 576-1152).
    let mut mined = Vec::new();
    for (i, n) in [200, 200, 200, 200, 200, 160].into_iter().enumerate() {
        let name = format!("mine_{i}");
        pair.both(&name, "generatetoaddress", &format!(r#"[{n},"{GENERATOR_ADDRESS}"]"#));
        let hashes =
            pair.result(&name).get_values().unwrap().into_iter().cloned().collect::<Vec<_>>();
        for h in hashes {
            mined.push(h.get_str().unwrap().to_owned());
        }
    }
    assert_eq!(mined.len(), 1160);
    let hash_432 = &mined[431];
    let hash_1152 = &mined[1151];
    let unknown = "ab".repeat(32);

    for (name, method, params) in [
        ("default", "evodb verify", "[]".to_owned()),
        ("default_family", "evodb", r#"["verify"]"#.to_owned()),
        ("height_range_full", "evodb verify", "[432,1152]".to_owned()),
        ("height_range_second", "evodb verify", "[576,1152]".to_owned()),
        ("hash_range", "evodb verify", format!(r#"["{hash_432}","{hash_1152}"]"#)),
        ("start_inside_period", "evodb verify", "[500,1160]".to_owned()),
        ("start_eq_stop", "evodb verify", "[576,576]".to_owned()),
        ("null_start", "evodb verify", "[null,600]".to_owned()),
        ("start_below_dip3", "evodb verify", "[100,1160]".to_owned()),
        ("stop_below_dip3", "evodb verify", "[100,400]".to_owned()),
        ("fewer_than_2_snapshots", "evodb verify", "[432,500]".to_owned()),
        ("height_0_start", "evodb verify", "[0]".to_owned()),
        ("height_0_stop", "evodb verify", "[432,0]".to_owned()),
        ("above_tip_start", "evodb verify", "[1161]".to_owned()),
        ("above_tip_stop", "evodb verify", "[432,1161]".to_owned()),
        ("non_number_start", "evodb verify", r#"["notanumber"]"#.to_owned()),
        ("non_number_stop", "evodb verify", r#"[432,"notanumber"]"#.to_owned()),
        ("unknown_hash_start", "evodb verify", format!(r#"["{unknown}"]"#)),
        ("unknown_hash_stop", "evodb verify", format!(r#"[432,"{unknown}"]"#)),
        ("stop_lt_start", "evodb verify", "[600,500]".to_owned()),
        ("bool_start", "evodb verify", "[true]".to_owned()),
        ("bool_stop", "evodb verify", "[432,false]".to_owned()),
        ("bare_evodb", "evodb", "[]".to_owned()),
        ("unknown_subcommand", "evodb", r#"["unknown"]"#.to_owned()),
        ("help_evodb_verify", "help", r#"["evodb verify"]"#.to_owned()),
    ] {
        pair.both(name, method, &params);
    }

    for (name, method, params) in [
        ("repair_default", "evodb repair", "[]".to_owned()),
        ("repair_family", "evodb", r#"["repair"]"#.to_owned()),
        ("repair_height_range_full", "evodb repair", "[432,1152]".to_owned()),
        ("repair_hash_range", "evodb repair", format!(r#"["{hash_432}","{hash_1152}"]"#)),
        ("repair_start_inside_period", "evodb repair", "[500,1160]".to_owned()),
        ("repair_start_eq_stop", "evodb repair", "[576,576]".to_owned()),
        ("repair_null_start", "evodb repair", "[null,600]".to_owned()),
        ("repair_start_below_dip3", "evodb repair", "[100,1160]".to_owned()),
        ("repair_stop_below_dip3", "evodb repair", "[100,400]".to_owned()),
        ("repair_fewer_than_2_snapshots", "evodb repair", "[432,500]".to_owned()),
        ("repair_height_0_start", "evodb repair", "[0]".to_owned()),
        ("repair_above_tip_stop", "evodb repair", "[432,1161]".to_owned()),
        ("repair_non_number_start", "evodb repair", r#"["notanumber"]"#.to_owned()),
        ("repair_unknown_hash_stop", "evodb repair", format!(r#"[432,"{unknown}"]"#)),
        ("repair_stop_lt_start", "evodb repair", "[600,500]".to_owned()),
        ("repair_bool_stop", "evodb repair", "[432,false]".to_owned()),
        ("help_evodb_repair", "help", r#"["evodb repair"]"#.to_owned()),
        ("verify_after_repair", "evodb verify", "[]".to_owned()),
    ] {
        pair.both(name, method, &params);
    }

    assert_eq!(
        pair.result("repair_default").write(),
        r#"{"startHeight":432,"stopHeight":1160,"diffsRecalculated":0,"snapshotsVerified":2,"verificationErrors":[],"repairErrors":[]}"#
    );
    assert_eq!(
        pair.result("default").write(),
        r#"{"startHeight":432,"stopHeight":1160,"diffsRecalculated":0,"snapshotsVerified":2,"verificationErrors":[]}"#
    );
    eprintln!("evodb verify and repair: {} comparisons", pair.count);
    pair.finish();
}

live_test!(evodb_verify_matches_dashd => evodb_verify);
