//! A peer's score by the result class of what it sent, on a live dashd and the checkout's rdashd
//! ([`node_l1::l3::penalty`]). `examples/peer_penalties.rs` writes the M5 claim's report from the
//! same run.

use std::path::Path;

use node_l1::chain::penalties;
use node_l1::l3::{mempool, penalty, version};

#[test]
fn both_nodes_score_each_message_alike() {
    let repo = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let dir = tempfile::tempdir().expect("a temp dir");
    let dashd = version::resolve(repo, dir.path()).expect("the run's dashd");
    let rdashd = mempool::build_rdashd(repo).expect("the checkout's rdashd");
    let outcomes = penalty::run(&dashd, &rdashd, dir.path()).expect("both nodes run every case");
    assert_eq!(outcomes.len(), penalties::rows().count());
    let mut misses = Vec::new();
    for (name, outcome) in &outcomes {
        match outcome.missed() {
            None => println!("{name}: {:?}", outcome.dashd.as_ref().map(|a| &a.case)),
            Some(e) => misses.push(format!("{name}: {e}")),
        }
    }
    let missed = misses.join("\n");
    assert!(misses.is_empty(), "{} of {} missed:\n{missed}", misses.len(), outcomes.len());
}
