//! The reject report `l3-census.py --claim m4` and `--claim m5` read: which census occurrences a
//! run reaches with Core and the node refusing alike.
//!
//! - `seeds`: per cut, each public reject seed run in `Mode::Diff` on its target's encoding, with
//!   the occurrences it credited (`Census::credit`: the reply carried the reason of the site its
//!   op names). A step the two sides answer differently ends a run early, and only a run that
//!   ends done credits any.
//! - `cases`: each `payload_rejects` case, after its tip's controls, with the reply and class both
//!   sides gave.
//!
//! The report names the checkout's `HEAD`, and there is none from a tree with changes.
//!
//! `cargo run -p node-l1 --features sut --example chain_rejects -- --out <path>`

use std::path::Path;

use dash_oracle_sys::Pin;
use node_l1::chain::core::Schedule;
use node_l1::chain::intent::{Program, chain_encodings};
use node_l1::chain::payload_rejects::{Builder, Session, Start, cases as payload_cases};
use node_l1::chain::run::{End, Mode};
use node_l1::chain::{Runner, reject_seeds};
use node_l1::checkout::clean_head;
use serde_json::{Map, Value, json};

fn arg(args: &[String], flag: &str) -> String {
    let i = args.iter().position(|a| a == flag).unwrap_or_else(|| panic!("{flag} is required"));
    args.get(i + 1).unwrap_or_else(|| panic!("{flag} needs a value")).clone()
}

/// Each seed's end and the occurrences it credited, on `target`'s encoding; and the seeds that
/// did not end done.
fn run_seeds(
    target: &str,
    schedule: Schedule,
    names: &[String],
) -> Result<(Map<String, Value>, usize), Box<dyn std::error::Error>> {
    let root = reject_seeds::root();
    let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::Diff)
        .map_err(|e| format!("start: {}", e.0))?;
    runner.encoding = chain_encodings()
        .into_iter()
        .find(|&(n, _)| n == target)
        .ok_or_else(|| format!("{target} is not in node-l1/chain-encodings.toml"))?
        .1;
    let mut seeds = Map::new();
    let mut missed = 0;
    for name in names {
        let program = Program::parse(&std::fs::read_to_string(root.join(name))?)
            .map_err(|e| format!("{name}: {e}"))?;
        let run = runner.run(&program).map_err(|e| format!("{name}: {}", e.0))?;
        let done = run.end == End::Done;
        missed += usize::from(!done);
        let credited: Vec<_> = if done {
            run.census.inventory.into_keys().collect()
        } else {
            Vec::new()
        };
        seeds.insert(name.clone(), json!({"end": format!("{:?}", run.end), "credited": credited}));
    }
    eprintln!("chain_rejects {target}: {} seeds, {missed} not done", names.len());
    Ok((seeds, missed))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (head, out) = (clean_head(repo)?, arg(&args, "--out"));
    let mut seeds = Map::new();
    let mut missed = 0;
    for (target, schedule, names) in reject_seeds::all()? {
        let (ran, bad) = run_seeds(target, schedule, &names)?;
        seeds.insert(schedule.name().into(), ran.into());
        missed += bad;
    }

    let mut cases = Map::new();
    for start in Start::ALL {
        let mut session = Session::open(start)?.ok_or("the evo images are not present")?;
        for &tip in start.tips() {
            session.reach(tip)?;
            for builder in Builder::ALL {
                session.control(builder)?;
            }
            for case in payload_cases().filter(|c| c.tip == tip) {
                let row = match session.run(case) {
                    Ok(r) => json!({
                        "cut": start.name(),
                        "tip": tip.name(),
                        "occurrence": case.occurrence,
                        "reply": r.reply,
                        "class": r.class,
                    }),
                    Err(e) => {
                        missed += 1;
                        json!({"cut": start.name(), "tip": tip.name(), "error": e})
                    }
                };
                cases.insert(case.name.into(), row);
            }
        }
    }
    eprintln!("chain_rejects: {} cases, {missed} seeds and cases missed", cases.len());

    if clean_head(repo)? != head {
        return Err("the checkout moved during the run".into());
    }
    let report = json!({"schema": "l3-rejects/1", "head": head, "seeds": seeds, "cases": cases});
    std::fs::write(&out, serde_json::to_string_pretty(&report)? + "\n")?;
    if missed > 0 {
        return Err(format!("{missed} seeds and cases missed").into());
    }
    Ok(())
}
