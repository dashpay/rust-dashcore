//! Replays the inputs it is given on the chain schedule `CHAIN_SEEDS_SCHEDULE` names, one verdict
//! line each: `contrib/node/check-oracle-seeds.sh`, which gives it a target's public seeds. It
//! never fuzzes; `node-fuzz/run.sh` stays the only way to do that.
#![no_main]

use dash_oracle_sys::Pin;
use node_l1::chain::core::Schedule;
use node_l1::chain::run::{fuzz_one_diff, start_diff};

const SCHEDULES: [Schedule; 5] =
    [Schedule::S3, Schedule::S3is, Schedule::S4, Schedule::S5, Schedule::S5a];

fn schedule() -> Schedule {
    let name =
        std::env::var("CHAIN_SEEDS_SCHEDULE").expect("CHAIN_SEEDS_SCHEDULE names a schedule");
    SCHEDULES.into_iter().find(|s| s.name() == name).expect("an evo schedule's name")
}

libfuzzer_sys::fuzz_target!(
    init: { start_diff(Pin::V24_0, schedule()); },
    |data: &[u8]| {
        let verdict = match fuzz_one_diff(data, Pin::V24_0, schedule()) {
            Ok(outcome) => format!("{outcome:?}"),
            Err(_) => "Diverged".into(),
        };
        eprintln!("chain-seeds: {verdict}");
    }
);
