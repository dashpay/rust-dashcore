//! L3 (CH3a a10): the non-evo mutation harness against a real dashd v24, with V and the shim
//! beside it. Test-only, behind `l3`.
//!
//! A run resolves its dashd (plan §3.1), runs the main legs `par1` and `par4` in parallel
//! threads ([`leg`]; an `o10-gen` run splits each over the generator's shards, `par1.s0`), then
//! replays each on the shim, one session at a time ([`replay`]), and writes the report
//! ([`report`]). With an rdashd it then asks the legs' ops of it and of a dashd by RPC
//! ([`mining`]).

// A failed expectation of the harness's own construction is a harness bug: panicking is the
// report.
#![allow(clippy::expect_used)]

pub mod dashd;
pub mod devnet;
pub mod devnet_walk;
pub mod evo;
pub mod footprint;
pub mod generator;
pub mod inventory;
pub mod ledger;
pub mod leg;
pub mod live;
pub mod measure;
pub mod mempool;
pub mod mining;
pub mod model;
pub mod pairs;
pub mod pairset;
pub mod penalty;
pub mod planes;
pub mod precedence;
pub mod replay;
pub mod report;
pub mod trial;
pub mod version;
pub mod warn;
#[cfg(test)]
mod witness;

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::chain::mutate::Par;

/// What a run runs, from the environment the test and the CLI share.
#[derive(Clone, Debug)]
pub struct Config {
    /// `L3_SET`: `tier1` (the default), `full`, `o10_pairs` or `o10_gen`.
    pub set: leg::Set,
    /// `L3_REPORT`: where the report goes, if anywhere.
    pub report: Option<PathBuf>,
    /// `L3_ONLY`: one operator, case id, or `<op>.<variant>` on both legs (plan §3.2's
    /// filtered run).
    pub only: Option<String>,
    /// The main legs to run (both, from the environment).
    pub legs: Vec<Par>,
    /// `L3_RECORD`: a directory for each leg's recorded planes (`<leg>.json`), the witnesses'
    /// fixture source.
    pub record: Option<PathBuf>,
    /// The rdashd to ask the legs' ops of over RPC beside another dashd ([`mining`]), if any.
    pub rdashd: Option<PathBuf>,
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let set = leg::Set::parse(&std::env::var("L3_SET").unwrap_or_else(|_| "tier1".into()))?;
        Ok(Config {
            set,
            report: std::env::var_os("L3_REPORT").map(PathBuf::from),
            only: std::env::var("L3_ONLY").ok().filter(|o| !o.is_empty()),
            legs: vec![Par::One, Par::Four],
            record: std::env::var_os("L3_RECORD").map(PathBuf::from),
            rdashd: None,
        })
    }
}

/// Run `config` from the repository at `repo`, in `dir` (each leg's datadirs under it). `Err`
/// for a run that could not start (the version checks, the inventory, the report's write); a
/// leg that failed is in the report, with `done` false.
pub fn run(config: &Config, repo: &Path, dir: &Path) -> Result<(Value, bool), String> {
    let (dashd, inventory) = dashd_and_inventory(repo, dir)?;
    let only = config.only.as_deref();
    // O10 §8.2: an `o10-gen` run's `-par` legs each split over the generator's shards.
    let shards = match config.set {
        leg::Set::O10Gen => {
            let shards = generator::config().as_ref().map_err(Clone::clone)?.shards;
            (0..shards).map(|k| Some((k, shards))).collect()
        }
        _ => vec![None],
    };
    let legs: Vec<(Par, Option<(u32, u32)>)> =
        config.legs.iter().flat_map(|&par| shards.iter().map(move |&s| (par, s))).collect();
    let logs: Vec<leg::LegLog> = std::thread::scope(|s| {
        let handles: Vec<_> = legs
            .iter()
            .map(|&(par, shard)| {
                let (dashd, inventory) = (&dashd, &inventory);
                s.spawn(move || {
                    let config = leg::LegConfig {
                        dashd,
                        set: config.set,
                        par,
                        inventory,
                        only,
                        record: config.record.is_some(),
                        fixture: None,
                        shard,
                    };
                    leg::run(&config, dir)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("a leg's thread")).collect()
    });
    let replays: Vec<replay::Replayed> = logs.iter().map(replay::replay).collect();
    let legs: Vec<(Value, bool)> =
        logs.iter().zip(&replays).map(|(log, r)| report::leg(log, r, only)).collect();
    let head = rdc_head(repo);
    if let Some(record) = &config.record {
        for (log, r) in logs.iter().zip(&replays) {
            let snapshots = log
                .recorded
                .iter()
                .map(|s| {
                    let mut s = s.clone();
                    let op = s["op"].as_u64().map(|i| i as usize);
                    s["core_post"] = match op.and_then(|i| r.posts.get(&i)) {
                        Some(p) => serde_json::from_str(p)
                            .map_err(|e| format!("{}: Core's post at op {op:?}: {e}", log.name))?,
                        None => Value::Null,
                    };
                    Ok(s)
                })
                .collect::<Result<Vec<Value>, String>>()?;
            let file = serde_json::json!({
                "provenance": {
                    "note": "recorded by L3_RECORD: dashd's replies (dashd below) and Core's posts (the shim's replay at the pin) after each trial op; V's reads under v",
                    "dashd": {"version": dashd.version, "tag": dashd.tag, "commit": dashd.commit, "sha256": dashd.sha256},
                    "rdc_head": head,
                    "leg": log.name,
                    "chain_args": log.chain_args,
                },
                "snapshots": snapshots,
            });
            let path = record.join(format!("{}.json", log.name));
            let text = serde_json::to_string_pretty(&file).expect("a JSON value");
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    let mut done = legs.iter().all(|(_, d)| *d);
    let mut value = report::run(&dashd, &head, config.set.name(), &legs);
    if let Some(rdashd) = &config.rdashd {
        let walks: Vec<_> = logs.iter().map(mining::leg_walk).collect();
        let outcome = mining::run(&dashd, rdashd, &walks, dir)?;
        value["mining"] = outcome.json();
        let checked = match only {
            Some(_) => outcome.whole(),
            None => outcome.check("legs"),
        };
        if let Err(e) = checked {
            eprintln!("mining: {e}");
            done = false;
        }
    }
    if let Some(path) = &config.report {
        let text = serde_json::to_string_pretty(&value).expect("a JSON value");
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok((value, done))
}

/// The run's dashd and the inventory, which must be for the same tag and commit (every L3
/// entry point's check, OD-L3-72 n2).
fn dashd_and_inventory(
    repo: &Path,
    dir: &Path,
) -> Result<(version::Dashd, inventory::Inventory), String> {
    let dashd = version::resolve(repo, dir)?;
    let inventory = inventory::Inventory::load()?;
    if inventory.provenance.commit != dashd.commit || inventory.provenance.tag != dashd.tag {
        return Err(format!(
            "the inventory is for {} {}, the run's dashd for {} {}",
            inventory.provenance.tag, inventory.provenance.commit, dashd.tag, dashd.commit
        ));
    }
    Ok((dashd, inventory))
}

/// The repository's HEAD, or "" where git cannot say.
pub fn rdc_head(repo: &Path) -> String {
    std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// One MNHF body's leg: its log, its report value, and whether it is done.
pub type MnhfLeg = (leg::LegLog, Value, bool);

/// OD-L3-18's MNHF witness bodies (plan §9): a pre-DIP3 body with one Core-mined MNHF signal,
/// then one with two for a bit, each a fixture leg on the census arguments, replayed on the
/// shim. The dashd they ran on and their legs, as for [`run_av`]; not a census set.
pub fn run_mnhf(repo: &Path, dir: &Path) -> Result<(version::Dashd, Vec<MnhfLeg>), String> {
    let (dashd, inventory) = dashd_and_inventory(repo, dir)?;
    let mut legs = Vec::new();
    for defect in leg::av::Defect::MNHF {
        let fixture = leg::av::Fixture {
            defect,
            on: None,
        };
        let config = leg::LegConfig {
            dashd: &dashd,
            set: leg::Set::Full,
            par: Par::One,
            inventory: &inventory,
            only: None,
            record: false,
            fixture: Some(&fixture),
            shard: None,
        };
        let log = leg::run(&config, dir);
        let (value, done) = report::leg(&log, &replay::replay(&log), None);
        legs.push((log, value, done));
    }
    Ok((dashd, legs))
}

/// The six AV fixtures (plan §7.4), one after another: each defect's AV-off fixture, then its
/// AV-on fixture on what the AV-off one recorded; each replayed on the shim. Its report's set
/// is `av`; `report` is where it goes. `Err` as for [`run`]; a fixture that failed is in the
/// report, with `done` false.
pub fn run_av(repo: &Path, dir: &Path, report: Option<&Path>) -> Result<(Value, bool), String> {
    let (dashd, inventory) = dashd_and_inventory(repo, dir)?;
    let mut legs = Vec::new();
    let run = |fixture: &leg::av::Fixture| {
        let config = leg::LegConfig {
            dashd: &dashd,
            set: leg::Set::Full,
            par: Par::One,
            inventory: &inventory,
            only: None,
            record: false,
            fixture: Some(fixture),
            shard: None,
        };
        let log = leg::run(&config, dir);
        let (value, done) = report::leg(&log, &replay::replay(&log), None);
        (log, value, done)
    };
    for defect in leg::av::Defect::ALL {
        let (off, value, done) = run(&leg::av::Fixture {
            defect,
            on: None,
        });
        legs.push((value, done));
        if !done {
            continue;
        }
        match leg::av::Recorded::from_off(&off) {
            Ok(recorded) => {
                let (_, value, done) = run(&leg::av::Fixture {
                    defect,
                    on: Some(recorded),
                });
                legs.push((value, done));
            }
            Err(e) => {
                let name = format!("av-on-{}", defect.name());
                legs.push((
                    serde_json::json!({"name": name, "status": "failed", "error": e}),
                    false,
                ));
            }
        }
    }
    let done = legs.iter().all(|(_, d)| *d) && legs.len() == 2 * leg::av::Defect::ALL.len();
    let value = report::run(&dashd, &rdc_head(repo), "av", &legs);
    if let Some(path) = report {
        let text = serde_json::to_string_pretty(&value).expect("a JSON value");
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok((value, done))
}
