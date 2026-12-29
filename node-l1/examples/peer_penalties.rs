//! The peer-score report `l3-census.py --claim m5` reads beside `chain_rejects`' and
//! `mempool_rejects`': each case of [`node_l1::l3::penalty`] on a live dashd and the checkout's
//! rdashd, with what each did to the peer.
//!
//! The report names both nodes and the checkout's `HEAD`, and there is none from a tree with
//! changes. The dashd is `l3::version::resolve`'s: `DASHVERSION`, `L3_DASH_TREE` and, for a binary
//! elsewhere, `L3_DASHD`.
//!
//! `cargo run -p node-l1 --features l3 --example peer_penalties -- --out <path>`

use std::path::Path;

use node_l1::checkout::clean_head;
use node_l1::l3::{mempool, penalty, version};
use serde_json::{Map, json};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [flag, out] = &args[..] else {
        return Err("usage: peer_penalties --out <path>".into());
    };
    if flag != "--out" {
        return Err(format!("unknown argument {flag}").into());
    }
    let repo = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let head = clean_head(repo)?;
    let dir = tempfile::tempdir()?;
    let dashd = version::resolve(repo, dir.path())?;
    let rdashd = mempool::build_rdashd(repo)?;
    let outcomes = penalty::run(&dashd, &rdashd, dir.path())?;
    let missed = outcomes.values().filter(|o| o.missed().is_some()).count();
    let cases: Map<_, _> = outcomes.iter().map(|(name, o)| (name.clone(), o.json())).collect();
    eprintln!("peer_penalties: {} cases on {}, {missed} missed", cases.len(), dashd.line);
    if clean_head(repo)? != head {
        return Err("the checkout moved during the run".into());
    }
    let report = json!({
        "schema": "l3-peer-penalties/1",
        "head": head,
        "dashd": {"version": dashd.version, "commit": dashd.commit, "sha256": dashd.sha256},
        "rdashd": {"sha256": version::file_sha256(&rdashd)?},
        "cases": cases,
    });
    std::fs::write(out, serde_json::to_string_pretty(&report)? + "\n")?;
    if missed > 0 {
        return Err(format!("{missed} cases missed").into());
    }
    Ok(())
}
