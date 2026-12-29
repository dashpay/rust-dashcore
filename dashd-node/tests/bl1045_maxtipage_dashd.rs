//! BL-1045: `-maxtipage` against dashd v24.0.7. Both nodes start on regtest's genesis with the
//! same `-maxtipage` and mock clock, and `getblockchaininfo.initialblockdownload` agrees on both
//! sides of the edge, as `feature_maxtipage.py` checks: a tip at now - maxtipage - 1 is in IBD,
//! one at now - maxtipage is not (and the answer latches). Ages 0 and negative are taken as given.
//!
//! Needs dashd v24.0.7: `DASHD_V24_PATH`, else setup-dashd's cache
//! (`DASHVERSION=24.0.7 python3 contrib/setup-dashd.py`). `SKIP_DASHD_TESTS` skips it.
// Core: v24.0.2 src/node/chainstatemanager_args.cpp:35, src/validation.cpp:1998;
// test/functional/feature_maxtipage.py

mod v24;

use serde_json::{Value, json};

use v24::{Harness, T0};

/// Both nodes' `initialblockdownload` at mock time `now`.
fn ibd(h: &Harness, now: i64) -> (Value, Value) {
    h.dashd().call("setmocktime", json!([now]));
    h.sut.clock().set_mocktime(now);
    let core = h.dashd().call("getblockchaininfo", json!([]))["initialblockdownload"].clone();
    let ours = h.sut.rpc("getblockchaininfo", "[]").expect("V runs").expect("an answer");
    let ours: Value = serde_json::from_str(&ours).expect("JSON");
    (core, ours["initialblockdownload"].clone())
}

#[test]
fn initialblockdownload_at_the_maxtipage_edge_matches_dashd_v24() {
    for age in [None, Some(60), Some(0), Some(-60)] {
        let arg = age.map(|a| format!("-maxtipage={a}"));
        let Some(h) = Harness::start_at(&arg.iter().map(String::as_str).collect::<Vec<_>>(), T0)
        else {
            return;
        };
        let genesis = h.dashd().call("getblockhash", json!([0]));
        let genesis = h.dashd().call("getblockheader", json!([genesis]))["time"].as_i64().unwrap();
        let edge = genesis + age.unwrap_or(6 * 60 * 60);
        assert_eq!(ibd(&h, edge + 1), (json!(true), json!(true)), "{arg:?}: one second past");
        assert_eq!(ibd(&h, edge), (json!(false), json!(false)), "{arg:?}: at the edge");
        assert_eq!(ibd(&h, edge + 1), (json!(false), json!(false)), "{arg:?}: latched");
    }
}
