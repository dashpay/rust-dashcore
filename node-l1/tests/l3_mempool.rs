//! The mempool's transaction rejects on a live dashd and the checkout's rdashd
//! ([`node_l1::l3::mempool`]). `examples/mempool_rejects.rs` writes the M5 claim's report from the
//! same run.

use std::path::Path;

use node_l1::chain::payload_rejects::mempool::{BLOCK_CASES, CASES};
use node_l1::l3::{mempool, version};

#[test]
fn both_nodes_refuse_each_transaction_alike() {
    let repo = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let dir = tempfile::tempdir().expect("a temp dir");
    let dashd = version::resolve(repo, dir.path()).expect("the run's dashd");
    let rdashd = mempool::build_rdashd(repo).expect("the checkout's rdashd");
    let answers = mempool::run(&dashd, &rdashd, dir.path()).expect("both nodes run every case");
    assert_eq!(answers.len(), CASES.len() + BLOCK_CASES.len());
    let mut misses = Vec::new();
    for (name, answer) in &answers {
        match answer {
            Ok(a) => println!("{name}: {} {}", a.reply, a.error),
            Err(e) => misses.push(format!("{name}: {e}")),
        }
    }
    assert!(misses.is_empty(), "{} of {} missed: {misses:#?}", misses.len(), answers.len());
}
