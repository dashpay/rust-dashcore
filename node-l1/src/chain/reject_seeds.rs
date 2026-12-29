//! The public seeds that reach a census reject, per target: what the reject report
//! (`examples/chain_rejects.rs`) runs and [`crate::l3::mining`] asks of live nodes.

use std::path::{Path, PathBuf};

use super::core::Schedule;

/// The chain seeds whose blocks and headers reach an M4 reject no evo seed does.
const CHAIN_SEEDS: &[&str] = &[
    "cl_conflict.prog",
    "chain-v2/inv-testblockvalidity-1.prog",
    "chain-v2/inv-connectblock-1-held-top.prog",
];

/// The evo targets whose directories hold `evo.reject.*` seeds: (target, cut).
const EVO_TARGETS: &[(&str, Schedule)] = &[
    ("diff_chain_evo_s3", Schedule::S3),
    ("diff_chain_evo_s4", Schedule::S4),
    ("diff_chain_evo_s5", Schedule::S5),
    ("diff_chain_evo_s5a", Schedule::S5a),
    ("diff_chain_evo_is", Schedule::S3is),
];

/// The seeds' directory.
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/chain_seeds")
}

/// Each target, its cut and its seeds, by their path below [`root`].
pub fn all() -> std::io::Result<Vec<(&'static str, Schedule, Vec<String>)>> {
    let chain = CHAIN_SEEDS.iter().map(|n| (*n).to_owned()).collect();
    let mut all = vec![("diff_chain_s0", Schedule::S0, chain)];
    for &(target, schedule) in EVO_TARGETS {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(root().join(target))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with("evo.reject.") && name.ends_with(".prog") {
                names.push(format!("{target}/{name}"));
            }
        }
        names.sort();
        all.push((target, schedule, names));
    }
    Ok(all)
}
