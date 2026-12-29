//! One `mockscheduler` call brings the peer manager's 45 s stale tip check due, as Core's does
//! (net_processing.cpp v24.0.2:2155; rpc/node.cpp v24.0.2:913-914).
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::mine::{GENESIS_TIME, coinbase, next_with};
use common::peer::unhex_hash;
use common::*;

/// The node's mock time when block 1 connects.
const T: u32 = GENESIS_TIME + 3_600;

/// Core: net_processing.cpp v24.0.2:6151-6152
const STALE_TIP: &str = "Potential stale tip detected, will try using extra outbound peer (last tip update: 1000 seconds ago)";

/// The node's own check comes due 45 s after the network starts and would print the same line
/// without `mockscheduler`: the bound leaves the setup 30 s before that.
const BOUND: Duration = Duration::from_secs(15);

#[test]
fn one_mockscheduler_call_runs_the_stale_tip_check() {
    let (home, datadir) = home_and_datadir();
    // No `-connect`: the check needs `GetUseAddrmanOutgoing`.
    let node = RpcNode::start(home.path(), &datadir, &[&format!("-mocktime={T}")]);

    let genesis = node.call("getblockhash", "[0]").result().trim_matches('"').to_owned();
    let b1 = next_with(&unhex_hash(&genesis), 1, coinbase(1, 0));
    assert_eq!(node.call("submitblock", &format!(r#"["{}"]"#, b1.hex)).result(), "null");
    // `BlockConnected` sets the last tip update at T.
    assert_eq!(node.call("syncwithvalidationinterfacequeue", "[]").result(), "null");

    assert_eq!(node.call("setmocktime", &format!("[{}]", T + 1_000)).result(), "null");
    let log = debug_log(&datadir);
    assert!(!read(&log).contains(STALE_TIP));
    assert_eq!(node.call("mockscheduler", "[45]").result(), "null");

    let deadline = Instant::now() + BOUND;
    while !read(&log).contains(STALE_TIP) {
        assert!(Instant::now() < deadline, "no stale tip check within {BOUND:?} of mockscheduler");
        std::thread::sleep(Duration::from_millis(50));
    }
    node.stop();
}
