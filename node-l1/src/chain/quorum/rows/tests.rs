use std::path::PathBuf;

use dash_oracle_sys::Pin;

use crate::chain::core::Schedule;
use crate::chain::intent::{Encoding, Program};
use crate::chain::run::{End, Mode, Run, Runner};

fn seed(schedule: Schedule, row: &str) -> String {
    let dir = format!("tests/chain_seeds/diff_chain_evo_{}", schedule.name().to_lowercase());
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(dir).join(format!("{row}.prog"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn run(schedule: Schedule, mode: Mode, row: &str) -> Run {
    run_text(schedule, mode, row, &seed(schedule, row))
}

fn run_text(schedule: Schedule, mode: Mode, row: &str, text: &str) -> Run {
    let program = Program::parse(text).unwrap_or_else(|e| panic!("{row}: {e}"));
    let mut runner = Runner::with_mode(Pin::V24_0, schedule, mode).expect("a runner");
    runner.encoding = Encoding::Evo1;
    runner.run(&program).expect("no shim fault")
}

/// O2b-5 §2.1 (carry 1): each Runner row's seed, on Core and the node, ends `Done` and credits
/// its row. Only the refused base's seed credits `evo.rot.cycle_base_fail_late`.
#[test]
fn seeds_hit_their_rows() {
    let rows = [
        (Schedule::S3, "evo.qc.null_in_window"),
        (Schedule::S4, "evo.rot.cycle_base_connect"),
        (Schedule::S4, "evo.rot.cycle_base_proposal"),
        (Schedule::S4, "evo.rot.cycle_base_fail_late"),
        (Schedule::S4, "evo.rot.quarter_reuse_c1"),
        (Schedule::S4, "evo.rot.quarter_reuse_c2"),
        (Schedule::S4, "evo.rot.reorg_across_base"),
    ];
    for (schedule, row) in rows {
        let run = run(schedule, Mode::Diff, row);
        assert!(matches!(run.end, End::Done), "{row}: {:?}", run.end);
        assert!(run.census.rows.get(row).is_some_and(|&n| n > 0), "{row}: {:?}", run.census.rows);
        let refused = run.census.rows.get("evo.rot.cycle_base_fail_late").is_some_and(|&n| n > 0);
        assert_eq!(refused, row.ends_with("fail_late"), "{row}: {:?}", run.census.rows);
    }
}

fn count(run: &Run, row: &str) -> u64 {
    run.census.rows.get(row).copied().unwrap_or(0)
}

/// A refused block without Core's snapshot (a rotated commitment Core rejects as
/// `bad-qc-invalid`) credits no `evo.rot.cycle_base_fail_late`. The witness credits it at the
/// refused base itself: cut after the block its `mutate_evo` op arms, it credits it once and
/// connects no base.
#[test]
fn only_a_refused_base_credits_fail_late() {
    let late = "evo.rot.cycle_base_fail_late";
    for row in ["evo.reject.rot_wrong_quorum_index", "evo.reject.rot_signer_bit_false"] {
        let run = run(Schedule::S4, Mode::Diff, row);
        assert!(matches!(run.end, End::Done), "{row}: {:?}", run.end);
        let refused = run.census.rejects.keys().any(|r| r.starts_with("bad-qc-invalid"));
        assert!(refused, "{row}: {:?}", run.census.rejects);
        assert_eq!(count(&run, late), 0, "{row}: {:?}", run.census.rows);
    }
    let text = seed(Schedule::S4, late);
    let lines: Vec<&str> = text.lines().collect();
    let armed = lines.iter().position(|l| l.starts_with("mutate_evo")).expect("its mutate_evo op");
    assert!(lines[armed + 1].starts_with("extend main 1"), "{}", lines[armed + 1]);
    let cut = lines[..=armed + 1].join("\n");
    let run = run_text(Schedule::S4, Mode::Diff, late, &cut);
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
    assert_eq!(count(&run, late), 1, "{:?}", run.census.rows);
    assert_eq!(count(&run, "evo.rot.cycle_base_connect"), 0, "{:?}", run.census.rows);
}
