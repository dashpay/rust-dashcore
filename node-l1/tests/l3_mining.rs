//! `submitblock`, `submitheader` and a proposal's answers to every block the reject seeds and the
//! payload sessions refuse, on a live dashd and the checkout's rdashd ([`node_l1::l3::mining`]).
//! The main legs' blocks are asked in `l3_dashd`'s `l3_full`.
//!
//! `L3_MINING_REPORT`: where the report goes, if anywhere.

use std::path::Path;

use node_l1::l3::{mempool, mining, rdc_head, version};
use serde_json::json;

#[test]
fn both_nodes_answer_the_three_calls_alike() {
    let repo = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let dir = tempfile::tempdir().expect("a temp dir");
    let dashd = version::resolve(repo, dir.path()).expect("the run's dashd");
    let rdashd = mempool::build_rdashd(repo).expect("the checkout's rdashd");
    let (walks, left_out) = mining::cut_walks().expect("the sessions run");
    let mut outcome = mining::run(&dashd, &rdashd, &walks, dir.path()).expect("both nodes run");
    outcome.left_out = left_out;
    if let Some(path) = std::env::var_os("L3_MINING_REPORT") {
        let report =
            json!({"rdc_head": rdc_head(repo), "dashd": dashd.version, "mining": outcome.json()});
        let text = serde_json::to_string_pretty(&report).expect("a JSON value");
        std::fs::write(path, text + "\n").expect("the report is written");
    }
    println!("{} walks, {} ops, left out {:?}", outcome.walks, outcome.ops, outcome.left_out);
    if let Err(e) = outcome.check("cuts") {
        panic!("{e}\nkept {}", dir.keep().display());
    }
}
