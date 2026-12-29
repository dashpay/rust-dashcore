//! O2b-4 4f: the X-check against real dashds ([`node_l1::chain::xcheck`]): stock v24.0.0 from
//! `O2B_XCHECK_STOCK` and the published hooked build from `O2B_XCHECK_HOOKED`. Either unset
//! fails every test: a missing binary is never a skip. Datadirs go under `O2B_XCHECK_ROOT` (else
//! the temporary directory), one 0700 directory per test, removed after; each test runs one dashd
//! at a time, so `--test-threads=4` keeps to the X-check's four.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use dash_oracle_sys::{IsLockRow, Pin};
use dash_params::LlmqType;
use node_l1::chain::core::Schedule;
use node_l1::chain::intent::{Encoding, Program};
use node_l1::chain::quorum::ops::QF_OPS;
use node_l1::chain::run::{Mode, Runner, Traced};
use node_l1::chain::xcheck::compare::refused;
use node_l1::chain::xcheck::qfrun::QfRun;
use node_l1::chain::xcheck::sample::{
    CONTEXTS, Category, Executed, M3, Minimums, Sampled, contexts, project,
};
use node_l1::chain::xcheck::{
    Agreement, Binary, Config, DISABLE_GOVERNANCE, Dashd, KEEP_DEBUG_LOG, Kind, Replay, SessionRun,
    build_base, compare_binaries, execute, governance_disabled, private_dir, replay, replay_all,
    session_sample, spork,
};

/// One binary from its variable; unset or unreadable fails the test.
fn binary(var: &str, kind: Kind) -> Binary {
    let path = std::env::var_os(var).unwrap_or_else(|| {
        panic!(
            "{var} is unset: the X-check tests need both dashds (a missing one fails, never skips)"
        )
    });
    Binary::new(Path::new(&path), kind).unwrap_or_else(|e| panic!("{var}: {e}"))
}

fn binaries() -> [Binary; 2] {
    [binary("O2B_XCHECK_STOCK", Kind::Stock), binary("O2B_XCHECK_HOOKED", Kind::Hooked)]
}

/// A test's work dir, kept when the test fails so its replays' `log/` and dashd data survive.
struct WorkDir(Option<tempfile::TempDir>);

impl WorkDir {
    fn path(&self) -> &Path {
        self.0.as_ref().unwrap().path()
    }
}

impl Drop for WorkDir {
    #[allow(clippy::print_stderr)]
    fn drop(&mut self) {
        if let Some(dir) = self.0.take().filter(|_| std::thread::panicking()) {
            eprintln!("kept {}", dir.keep().display());
        }
    }
}

fn work_dir() -> WorkDir {
    let root = std::env::var_os("O2B_XCHECK_ROOT").map_or_else(std::env::temp_dir, PathBuf::from);
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("l1_chain_xcheck")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(root)
        .unwrap();
    WorkDir(Some(dir))
}

fn runner(schedule: Schedule) -> Runner {
    let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::Diff).unwrap();
    runner.encoding = Encoding::V2;
    runner.trace(true);
    runner
}

/// The session's run of `program`, which must map whole and run untainted.
fn session(runner: &mut Runner, program: &Program) -> SessionRun {
    match execute(runner, program).unwrap() {
        Executed::Ran(run, _) => run,
        Executed::Excluded(why) => panic!("an excluded op: {why}"),
        Executed::Tainted => panic!("tie-tainted"),
    }
}

/// Each binary's base for `schedule` under `dir`, and its replay of `run`.
fn on_both(dir: &Path, schedule: Schedule, label: &str, run: &SessionRun) -> [Replay; 2] {
    binaries().map(|b| {
        let base = dir.join(format!("base-{}", b.kind.name()));
        if !base.exists() {
            let (_, arguments) = build_base(&b, &base, schedule).unwrap();
            for flag in [DISABLE_GOVERNANCE, KEEP_DEBUG_LOG] {
                assert!(arguments.iter().any(|a| a == flag), "{flag}: {arguments:?}");
            }
        }
        let work = dir.join(format!("p-{}", b.kind.name()));
        replay(&b, &base, &work, &dir.join("log"), schedule, label, run).unwrap()
    })
}

/// Neither binary differs from the session, nor from each other; the agreement both gave.
fn agreed(schedule: Schedule, label: &str, replays: &[Replay; 2]) -> Agreement {
    let [stock, hooked] = replays;
    for r in replays {
        assert_eq!(r.disagreements, [], "{label}");
        assert_eq!(r.faults, Vec::<String>::new(), "{label}");
    }
    let mut agreement = Agreement::new();
    let between = compare_binaries(schedule, label, stock, hooked, &mut agreement);
    assert_eq!(between, [], "{label}: stock against hooked");
    for r in replays {
        for (k, (eq, ne)) in &r.agreement {
            let e = agreement.entry(*k).or_default();
            e.0 += eq;
            e.1 += ne;
        }
    }
    agreement
}

fn seed(name: &str) -> Program {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/chain_seeds").join(name);
    Program::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Equal comparisons of `plane` on `pair`, none differing.
fn equal(agreement: &Agreement, pair: &str, plane: &str) -> u64 {
    let (eq, ne) = agreement.get(&(pair, plane)).copied().unwrap_or_default();
    assert_eq!(ne, 0, "{pair} {plane}");
    eq
}

/// 4f test 8: the twelve spork assertions, each named: the session and `NodeSut` on S0's image,
/// and stock dashd on S0's base, each trial fresh.
#[test]
fn the_spork_experiment_holds_on_all_three_systems() {
    let dir = work_dir();
    let [stock, _] = binaries();
    let mut rows = spork::session_rows(&dir.path().join("session")).unwrap();
    let base = dir.path().join("base");
    build_base(&stock, &base, Schedule::S0).unwrap();
    rows.extend(spork::dashd_rows(&stock, &base, dir.path()).unwrap());
    for system in spork::SYSTEMS {
        for trial in spork::TRIALS {
            for check in spork::CHECKS {
                let row = rows
                    .iter()
                    .find(|r| {
                        r.system == system
                            && r.trial == spork::trial_name(trial)
                            && r.check == check
                    })
                    .unwrap_or_else(|| panic!("{system}/{trial:?}/{check}: missing"));
                assert!(row.passed(), "{row:?}");
            }
        }
    }
    assert_eq!(spork::verdict(&rows), Ok(()));
}

/// 4f test 9: on each schedule the image is the same on the session and both dashds: the restore
/// step's planes (tip, best header, tips, sporks) and, at the end, `gettxoutsetinfo`'s fields
/// with MuHash against `NodeSut`'s coins.
#[test]
fn the_image_prefix_is_the_same_on_the_session_and_both_dashds() {
    for schedule in [Schedule::S0, Schedule::S1, Schedule::S2] {
        let dir = work_dir();
        let run = session(&mut runner(schedule), &Program::parse("").unwrap());
        assert!(run.trace.is_empty() && run.start_muhash.is_some());
        let agreement = agreed(schedule, "image", &on_both(dir.path(), schedule, "image", &run));
        for pair in ["session-stock", "session-hooked"] {
            for plane in ["tip", "best_header", "tips", "sporks", "ibd"] {
                assert_eq!(equal(&agreement, pair, plane), 1, "{} {pair} {plane}", schedule.name());
            }
            for plane in ["utxo.txouts", "utxo.total_amount", "utxo.bestblock", "utxo.muhash"] {
                assert_eq!(equal(&agreement, pair, plane), 1, "{} {pair} {plane}", schedule.name());
            }
        }
    }
}

/// 4f test 10: `basic.prog`, projected to the ops dashd runs, replays the same everywhere: every
/// plane at every step.
#[test]
fn a_seed_replays_the_same_on_the_session_and_both_dashds() {
    let dir = work_dir();
    let program = project(&seed("basic.prog"));
    let run = session(&mut runner(Schedule::S0), &program);
    let agreement =
        agreed(Schedule::S0, "basic", &on_both(dir.path(), Schedule::S0, "basic", &run));
    let steps = run.trace.len() as u64;
    for pair in ["session-stock", "session-hooked"] {
        assert_eq!(equal(&agreement, pair, "reply"), steps);
        assert_eq!(equal(&agreement, pair, "tip"), steps + 1);
        assert!(equal(&agreement, pair, "utxo.muhash") >= 2, "a flush and the end");
    }
    assert_eq!(
        equal(&agreement, "stock-hooked", "reply"),
        steps + 2,
        "the restore, the ops, the end"
    );
}

/// 4f test 11: `refused_load.prog`'s refused load is dashd's reindex question (a `failure`
/// status), with Core's message as the session's restart reply has it; the program ends there
/// on every side. No test drives a real dashd's `InitError` refusal: no seed reaches one.
#[test]
fn a_refused_load_is_the_reindex_question_with_cores_message() {
    let dir = work_dir();
    let run = session(&mut runner(Schedule::S0), &seed("refused_load.prog"));
    let at = run
        .trace
        .iter()
        .position(|t| refused(&t.step.reply.outcome.clone().map_err(|e| (e.code, e.message))));
    let at = at.expect("the session refuses the load");
    let replays = on_both(dir.path(), Schedule::S0, "refused_load", &run);
    agreed(Schedule::S0, "refused_load", &replays);
    for r in &replays {
        assert_eq!(r.observed.len(), at + 2, "the restore and the ops through the refusal");
        let answer = r.observed.last().unwrap().answer.clone().unwrap().unwrap();
        assert_eq!(answer["status"], "failure");
        let session = run.trace[at].step.reply.outcome.clone().unwrap();
        assert_eq!(answer["message"], session["message"]);
        assert!(!answer["message"].as_str().unwrap().is_empty());
    }
}

/// 4f test 12: the killed and the clean restarts of `kill_unflushed.prog` and
/// `invalidate_restart.prog` match on every plane.
#[test]
fn kill_and_clean_restarts_match() {
    for name in ["kill_unflushed.prog", "invalidate_restart.prog"] {
        let dir = work_dir();
        let run = session(&mut runner(Schedule::S0), &seed(name));
        let restarts = run
            .trace
            .iter()
            .filter(|t| matches!(t.op, dash_oracle_sys::ChainOp::Restart(_)))
            .count();
        assert!(restarts > 0, "{name}");
        let agreement = agreed(Schedule::S0, name, &on_both(dir.path(), Schedule::S0, name, &run));
        assert_eq!(equal(&agreement, "session-stock", "reply"), run.trace.len() as u64, "{name}");
    }
}

/// 4f test 13: stock and hooked give the same outcomes on shared programs; one side's recorded
/// reply perturbed (test-only) surfaces as an undisposed stock-hooked disagreement, never
/// resolved by taking either binary.
#[test]
fn stock_and_hooked_outcomes_agree_on_shared_programs() {
    let dir = work_dir();
    let mut runner = runner(Schedule::S0);
    for name in ["proposals.prog", "reorg.prog"] {
        let program = project(&seed(name));
        let run = session(&mut runner, &program);
        let sub = dir.path().join(name);
        node_l1::chain::xcheck::private_dir(&sub).unwrap();
        let replays = on_both(&sub, Schedule::S0, name, &run);
        agreed(Schedule::S0, name, &replays);
        let [stock, mut hooked] = replays;
        let step = hooked.observed.iter().position(|o| o.answer.is_some()).expect("an op");
        hooked.observed[step].answer = Some(Ok(serde_json::json!("perturbed")));
        let mut agreement = Agreement::new();
        let found = compare_binaries(Schedule::S0, name, &stock, &hooked, &mut agreement);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].pair, found[0].plane, found[0].disposition),
            ("stock-hooked", "reply", None)
        );
        assert_eq!(agreement[&("stock-hooked", "reply")].1, 1);
    }
}

/// 4f test 14: the hooked build's C/R/D and A records, read from its O8 logs, compare strictly
/// with the session's at every step.
#[test]
fn the_hooked_records_compare_in_stream_mode() {
    let dir = work_dir();
    let run = session(&mut runner(Schedule::S0), &project(&seed("basic.prog")));
    let agreement =
        agreed(Schedule::S0, "basic", &on_both(dir.path(), Schedule::S0, "basic", &run));
    for plane in ["records", "attempts", "sparse records"] {
        assert_eq!(
            equal(&agreement, "session-hooked", plane),
            run.trace.len() as u64 + 1,
            "{plane}"
        );
        assert!(!agreement.contains_key(&("session-stock", plane)), "stock has no O8 logs");
    }
}

/// 4f test 15: every proposal context is executed on dashd and compared: sampled S0 programs
/// covering the seven, and S4 programs covering a valid cycle base, each replayed on both
/// binaries with every plane equal.
#[test]
fn every_proposal_context_reaches_dashd() {
    for (schedule, want) in [(Schedule::S0, &CONTEXTS[..7]), (Schedule::S4, &CONTEXTS[7..8])] {
        let dir = work_dir();
        assert!(want.iter().all(|c| c.required_on(schedule.name())));
        let min = Minimums {
            programs: 1,
            per_context: 1,
        };
        let (sampled, _) = session_sample(schedule, min, 5_000).unwrap();
        let mut covered = BTreeMap::new();
        let mut chosen = Vec::new();
        for s in &sampled {
            if s.contexts.iter().any(|c| want.contains(c) && !covered.contains_key(c)) {
                for c in s.contexts.iter().filter(|c| want.contains(c)) {
                    *covered.entry(*c).or_insert(0) += 1;
                }
                chosen.push(s);
            }
        }
        assert_eq!(covered.len(), want.len(), "{}: {covered:?}", schedule.name());
        for s in chosen {
            let agreement =
                agreed(schedule, &s.label, &on_both(dir.path(), schedule, &s.label, &s.run));
            assert_eq!(
                equal(&agreement, "session-stock", "reply"),
                s.run.trace.len() as u64,
                "{}",
                s.label
            );
            if schedule == Schedule::S4 {
                let proposals = s
                    .run
                    .trace
                    .iter()
                    .filter(|t| matches!(t.op, dash_oracle_sys::ChainOp::Proposal(_)));
                let at = contexts(&s.run.restore, &s.run.trace);
                let bases: Vec<_> =
                    proposals.zip(at).filter(|(_, c)| want.contains(c)).map(|(t, _)| t).collect();
                assert!(!bases.is_empty(), "{}: no base_valid step", s.label);
                for t in bases {
                    assert!(
                        snapped(&t.step.records),
                        "{}: a base_valid step without snap",
                        s.label
                    );
                }
            }
        }
    }
}

/// Whether a step's records hold an fx `snap`: the rotated member computation's snapshot row.
fn snapped(records: &[dash_statedigest::Record]) -> bool {
    use dash_statedigest::{Record, Value};
    let snap = |e: &Value| matches!(e, Value::Arr(e) if e.first() == Some(&Value::string("snap")));
    records.iter().any(|r| match r {
        Record::Outcome(o) => {
            matches!(o.o().get("fx"), Some(Value::Arr(fx)) if fx.iter().any(snap))
        }
        _ => false,
    })
}

/// The governance start guard (OD-L3-113) on a real stock dashd: a start without
/// `-disablegovernance=1` fails it, naming the binary; one with it passes, read from that start's
/// lines only.
#[test]
fn the_governance_guard_needs_the_init_warning() {
    use node_l1::chain::core::T_RECENT;
    use node_l1::l3::dashd::{Process, Started};
    let dir = work_dir();
    let [stock, _] = binaries();
    let log = dir.path().join("regtest/debug.log");
    let mut args: Vec<String> = Schedule::S0.args().into_iter().map(str::to_owned).collect();
    let start = |args: &[String]| match Process::start_once(&stock.path, dir.path(), args, T_RECENT)
        .unwrap()
    {
        Started::Up(process) => process,
        Started::Refused(r) => panic!("{r:?}"),
    };
    start(&args).stop().unwrap();
    let err = governance_disabled(Kind::Stock, &log, 0).unwrap_err();
    assert!(err.starts_with("stock dashd did not warn"), "{err}");
    let from = std::fs::metadata(&log).unwrap().len();
    args.push(DISABLE_GOVERNANCE.to_owned());
    start(&args).stop().unwrap();
    governance_disabled(Kind::Stock, &log, from).unwrap();
}

/// The guard's wiring (OD-L3-113 (3)): a `Dashd` whose arguments lack `-disablegovernance=1`
/// fails `start()` with the guard's error and is left down.
#[test]
fn a_dashd_without_the_flag_fails_its_start() {
    let dir = work_dir();
    let [stock, _] = binaries();
    let datadir = dir.path().join("node");
    private_dir(&datadir).unwrap();
    let mut node = Dashd::new(&stock, &datadir, Schedule::S0, node_l1::chain::core::T_RECENT)
        .unwrap()
        .without_arg(DISABLE_GOVERNANCE);
    let err = node.start().unwrap_err();
    assert!(err.starts_with("stock dashd did not warn"), "{err}");
    assert!(!node.up());
}

/// A Diff runner tracing on evo schedule `schedule`, in `chain-evo1`.
fn evo_runner(schedule: Schedule) -> Runner {
    let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::Diff).unwrap();
    runner.encoding = Encoding::Evo1;
    runner.trace(true);
    runner
}

/// `name`'s session run on `schedule` replayed on both dashds with every plane equal; each evo
/// plane compared at every step, `mnl` on the hooked build alone (MGR DEC-3317).
fn evo_agreed(dir: &Path, schedule: Schedule, name: &str) -> SessionRun {
    let run = session(&mut evo_runner(schedule), &seed(name));
    evo_run_agreed(dir, schedule, name, &run);
    run
}

/// `run` replayed on both dashds with every plane equal, as [`evo_agreed`]; `mineable` at every
/// step it is not masked at, and `llmq_s` at the restore, each op that can write a row and the
/// end, on both pairs.
fn evo_run_agreed(dir: &Path, schedule: Schedule, name: &str, run: &SessionRun) -> Agreement {
    let agreement = agreed(schedule, name, &on_both(dir, schedule, name, run));
    let steps = run.trace.len() as u64 + 1;
    let writes = run.trace.iter().filter(|t| {
        use dash_oracle_sys::ChainOp::*;
        matches!(
            t.op,
            Block(_)
                | Proposal(_)
                | Template
                | Invalidate(_)
                | Reconsider { .. }
                | Precious(_)
                | Restart(_)
        )
    });
    for pair in ["session-stock", "session-hooked"] {
        let masked = agreement.get(&(pair, "evo.mask.mineable_after_rollback")).map_or(0, |c| c.0);
        assert_eq!(equal(&agreement, pair, "mineable") + masked, steps, "{name} {pair} mineable");
        assert_eq!(
            equal(&agreement, pair, "llmq_s"),
            writes.clone().count() as u64 + 2,
            "{name} {pair}"
        );
    }
    assert_eq!(equal(&agreement, "session-hooked", "mnl"), steps, "{name}");
    assert!(!agreement.contains_key(&("session-stock", "mnl")), "{name}: stock reads no mnl");
    for pair in ["session-stock", "session-hooked"] {
        for plane in ["mn_meta", "credit_pool", "ehf"] {
            assert_eq!(equal(&agreement, pair, plane), steps, "{name} {pair} {plane}");
        }
    }
    assert_eq!(equal(&agreement, "stock-hooked", "evo"), steps + 1, "{name}: and the end");
    agreement
}

/// O2b-5 §6.4 (5e): two same-block registrations on S3 replay the same on the session and both
/// dashds, evo planes included; the session's post `mnl` changed at the registrations' block
/// (test-only) is reported there on the hooked pair by RPC, as an undisposed `mnl` disagreement.
#[test]
fn an_s3_seed_replays_the_same_and_a_planted_mnl_difference_is_reported() {
    let dir = work_dir();
    let name = "diff_chain_evo_s3/evo.protx.two_reg_one_block.prog";
    let mut run = evo_agreed(dir.path(), Schedule::S3, name);
    let at = 1;
    assert!(matches!(run.trace[at].op, dash_oracle_sys::ChainOp::Block(_)));
    run.trace[at].step.post.mnl = Some(Some(dash_oracle_sys::ChainHash([0xee; 32])));
    let [_, hooked] = binaries();
    let work = dir.path().join("planted");
    let replay = replay(
        &hooked,
        &dir.path().join("base-hooked"),
        &work,
        &dir.path().join("log"),
        Schedule::S3,
        "planted",
        &run,
    )
    .unwrap();
    let found: Vec<_> = replay
        .disagreements
        .iter()
        .map(|d| (d.pair, d.step.as_str(), d.plane, d.disposition))
        .collect();
    assert_eq!(found, [("session-hooked", "2", "mnl", None)]);
}

/// O2b-5 §6.4 (5e): the V24 edges replay the same on the session and both dashds, evo planes
/// included: S5's credit limit across V24's activation, S5a's lock-in.
#[test]
fn the_v24_edge_seeds_replay_the_same() {
    for (schedule, name) in [
        (Schedule::S5, "diff_chain_evo_s5/evo.credit.limit_v22_to_v24.prog"),
        (Schedule::S5a, "diff_chain_evo_s5a/evo.mnhf.v24_lockin.prog"),
    ] {
        let dir = work_dir();
        evo_agreed(dir.path(), schedule, name);
    }
}

/// An old start on an evo schedule replays the same: `ibd_flip` on S3, where dashd starts on the
/// session's clock, six hours past the cut's.
#[test]
fn an_old_start_on_an_evo_schedule_replays_the_same() {
    let dir = work_dir();
    evo_agreed(dir.path(), Schedule::S3, "ibd_flip.prog");
}

/// S4: a proposal at the next cycle base, the base connected, a longer branch from below it that
/// holds its own base, then that branch on into the cycle's mining windows.
const S4_CYCLE_BASE: &str =
    "extend main 5\npropose main@-0\nextend main 2\nfork 3 4\nextend main 8\nextend main 2\n";

fn s4_cycle_base_run() -> SessionRun {
    session(&mut evo_runner(Schedule::S4), &Program::parse(S4_CYCLE_BASE).unwrap())
}

/// The first step at which the rotated type is due (quorum index 1): its `mineable` compares a
/// commitment with an index and an indexed version.
fn rotated_due(run: &SessionRun) -> Option<usize> {
    let due = |t: &Traced| t.step.post.llmq_due.iter().flatten().any(|d| d.2 == 1);
    run.trace.iter().position(due)
}

/// Across [`s4_cycle_base_run`], each step's `llmq_s` (dashd's `llmq_S` rows read from its
/// datadir) and `mineable` are equal on both pairs, the base proposal's accepted, the rotated
/// type due at some step and no step masked.
#[test]
fn llmq_s_and_mineable_agree_across_an_s4_cycle_base() {
    let dir = work_dir();
    let run = s4_cycle_base_run();
    let proposal = run.trace.iter().find(|t| matches!(t.op, dash_oracle_sys::ChainOp::Proposal(_)));
    assert_eq!(proposal.unwrap().step.reply.outcome, Ok(serde_json::Value::Null));
    assert!(rotated_due(&run).is_some(), "the rotated type is never due");
    let agreement = evo_run_agreed(dir.path(), Schedule::S4, "s4_cycle_base", &run);
    for pair in ["session-stock", "session-hooked"] {
        assert_eq!(equal(&agreement, pair, "evo.mask.mineable_after_rollback"), 0, "{pair}");
    }
}

/// Both binaries' S4 bases, `seed` given each one's `evodb-read` path.
fn s4_bases(dir: &Path, seed: impl Fn(Kind, &Path)) -> Vec<(Binary, PathBuf)> {
    let mut out = Vec::new();
    for b in binaries() {
        let base = dir.join(format!("base-{}", b.kind.name()));
        build_base(&b, &base, Schedule::S4).unwrap();
        seed(b.kind, &base.join("evodb-read"));
        out.push((b, base));
    }
    out
}

/// A failed `llmq_S` read on one binary (its datadir's `evodb-read` a file the read cannot
/// clear) is one harness fault at the restore, with the restore's checks kept, and no
/// disagreement on any pair; a stale copy on the other (a log that does not read) is cleared.
#[test]
fn a_failed_llmq_s_read_on_one_binary_is_one_fault_and_no_disagreement() {
    let dir = work_dir();
    let run = s4_cycle_base_run();
    let bases = s4_bases(dir.path(), |kind, copy| match kind {
        Kind::Hooked => std::fs::write(copy, b"not a directory").unwrap(),
        Kind::Stock => {
            private_dir(copy).unwrap();
            std::fs::write(copy.join("999999.log"), [0, 0, 0, 0, 1, 0, 1, 0]).unwrap();
        }
    });
    let replays: Vec<Replay> = bases
        .iter()
        .map(|(b, base)| {
            let work = dir.path().join(format!("p-{}", b.kind.name()));
            replay(b, base, &work, &dir.path().join("log"), Schedule::S4, "fault", &run).unwrap()
        })
        .collect();
    let [stock, hooked] = &replays[..] else {
        unreachable!()
    };
    assert_eq!(stock.disagreements, [], "stock");
    assert_eq!(stock.faults, Vec::<String>::new(), "stock");
    assert_eq!(hooked.disagreements, [], "hooked");
    assert_eq!(hooked.faults.len(), 1, "{:?}", hooked.faults);
    let fault = &hooked.faults[0];
    assert!(fault.starts_with("harness fault: hooked step 0: "), "{fault}");
    assert!(
        fault.contains("<datadir>/evodb-read") && !fault.contains(&*dir.path().to_string_lossy()),
        "{fault}"
    );
    assert_eq!(hooked.observed.len(), 1);
    assert_eq!(equal(&hooked.agreement, "session-hooked", "tip"), 1);
    let mut agreement = Agreement::new();
    let between = compare_binaries(Schedule::S4, "fault", stock, hooked, &mut agreement);
    assert_eq!(between, []);
    assert_eq!(equal(&agreement, "stock-hooked", "state"), 1);
    assert_eq!(equal(&hooked.agreement, "session-hooked", "mineable"), 1);
    assert_eq!((stock.fault_step, hooked.fault_step), (None, Some(0)));
    let found = contexts(&run.restore, &run.trace);
    assert!(!found.is_empty());
    let sampled = [Sampled {
        category: Category::Seed,
        label: "fault".into(),
        program: Program::parse(S4_CYCLE_BASE).unwrap(),
        run,
        contexts: found,
    }];
    let [stock, hooked] = binaries();
    let config = Config {
        root: dir.path().to_owned(),
        stock,
        hooked,
        schedules: vec![Schedule::S4],
        concurrency: 2,
        minimums: M3,
        max_draws: 0,
    };
    let by_kind: BTreeMap<Kind, PathBuf> = bases.iter().map(|(b, p)| (b.kind, p.clone())).collect();
    let all = replay_all(&config, Schedule::S4, &dir.path().join("all"), &by_kind, &sampled);
    let (_, disagreements, faults, compared) = all.unwrap();
    assert_eq!((disagreements, faults.len()), (vec![], 1));
    assert_eq!(compared, [(Some(0), vec![])], "the faulted program's contexts are not counted");
}

/// The session's post at step `at` of [`s4_cycle_base_run`] changed by `plant` (test-only):
/// reported there on both session pairs as one undisposed `plane` disagreement, and nowhere
/// else.
fn a_plant_is_reported(
    plane: &str,
    at: fn(&SessionRun) -> Option<usize>,
    plant: fn(&mut dash_oracle_sys::Post),
) {
    let dir = work_dir();
    let mut run = s4_cycle_base_run();
    let at = at(&run).unwrap();
    plant(&mut run.trace[at].step.post);
    let step = (at + 1).to_string();
    for (b, base) in s4_bases(dir.path(), |_, _| {}) {
        let work = dir.path().join(format!("planted-{}", b.kind.name()));
        let r = replay(&b, &base, &work, &dir.path().join("log"), Schedule::S4, "planted", &run);
        let found: Vec<_> =
            r.unwrap().disagreements.iter().map(|d| (d.pair, d.step.clone(), d.plane)).collect();
        let pair = format!("session-{}", b.kind.name());
        assert_eq!(found, [(pair.as_str(), step.clone(), plane)]);
    }
}

/// `llmq_s` planted at the S4 base's proposal.
#[test]
fn the_planted_llmq_s_divergence_is_reported() {
    let proposal = |run: &SessionRun| {
        run.trace.iter().position(|t| matches!(t.op, dash_oracle_sys::ChainOp::Proposal(_)))
    };
    a_plant_is_reported("llmq_s", proposal, |post| {
        post.llmq_s = Some(dash_oracle_sys::ChainHash([0xee; 32]));
    });
}

/// `mineable` planted where the rotated type is due: its due quorum's hash changed.
#[test]
fn the_planted_mineable_divergence_is_reported() {
    a_plant_is_reported("mineable", rotated_due, |post| {
        for d in post.llmq_due.iter_mut().flatten().filter(|d| d.2 == 1) {
            d.1 = dash_oracle_sys::ChainHash([0xee; 32]);
        }
    });
}

/// An S3 run into LLMQ_TEST's window, then QFCOMMIT of the due quorum's commitment
/// ([`QfRun::full`]): Core's class `added`.
fn qfcommit_added_run() -> SessionRun {
    let mut r = QfRun::open(Schedule::S3, false).unwrap();
    let due = r.extend_to_due(LlmqType::LlmqTest).unwrap();
    let qc = r.full(&due).unwrap();
    assert_eq!(r.qfcommit(&qc).unwrap().reply.outcome.unwrap()["class"], "added");
    r.run
}

/// The QFCOMMIT steps of `run`, as the replay numbers them.
fn qfcommit_steps(run: &SessionRun) -> Vec<usize> {
    let qf = |t: &Traced| matches!(t.op, dash_oracle_sys::ChainOp::QfCommit(_));
    run.trace.iter().enumerate().filter(|(_, t)| qf(t)).map(|(i, _)| i + 1).collect()
}

/// O2b-5 §3: INV, dashd's GETDATA, then QFCOMMIT: Core's commitment `added`, dashd's link alive
/// after it (no score), and every plane equal at every step on both pairs, `mineable` before
/// and after the delivery included.
#[test]
fn a_qfcommit_over_the_peer_is_added_on_dashd_as_in_the_session() {
    let dir = work_dir();
    let run = qfcommit_added_run();
    let replays = on_both(dir.path(), Schedule::S3, "qfcommit_added", &run);
    let [step] = qfcommit_steps(&run)[..] else {
        panic!("one QFCOMMIT")
    };
    for r in &replays {
        let answer = r.observed[step].answer.clone();
        assert_eq!(answer, Some(Ok(serde_json::json!({"kind": null, "score": null}))));
    }
    let agreement = agreed(Schedule::S3, "qfcommit_added", &replays);
    for pair in ["session-stock", "session-hooked"] {
        assert_eq!(equal(&agreement, pair, "reply"), run.trace.len() as u64, "{pair}");
        assert_eq!(equal(&agreement, pair, "mineable"), run.trace.len() as u64 + 1, "{pair}");
    }
}

/// §5.2's row through the peer: the session's post `mineable` at the QFCOMMIT step with its
/// added entry removed (test-only) is one undisposed `mineable` disagreement at that step on
/// each session pair, and nothing else.
#[test]
fn the_planted_mineable_divergence_is_reported_through_the_peer() {
    let dir = work_dir();
    let mut run = qfcommit_added_run();
    let [step] = qfcommit_steps(&run)[..] else {
        panic!("one QFCOMMIT")
    };
    let pool = run.trace[step - 1].step.post.mineable.as_mut().unwrap();
    assert_eq!((pool.by_quorum.len(), pool.commitments.len()), (1, 1), "{pool:?}");
    pool.by_quorum.clear();
    pool.commitments.clear();
    let replays = on_both(dir.path(), Schedule::S3, "planted", &run);
    for (r, pair) in replays.iter().zip(["session-stock", "session-hooked"]) {
        let found: Vec<_> = r
            .disagreements
            .iter()
            .map(|d| (d.pair, d.step.clone(), d.plane, d.disposition))
            .collect();
        assert_eq!(found, [(pair, step.to_string(), "mineable", None)]);
        assert_eq!(r.faults, Vec::<String>::new());
    }
}

/// Each QFCOMMIT class the peer may carry (DEC-3314 (2)), with Core's kind and score on dashd:
/// 5d's QFCOMMIT operators on LLMQ_TEST's due quorum but `mined` (never sent over the peer),
/// `invalid` while the quorum has no pool entry, then the quorum's own commitment (`added`) and
/// its bytes again (`pool-entry`: dashd asks for nothing it holds, Q6). A misbehaving class
/// closes the link; the next step connects again.
#[test]
fn each_qfcommit_class_has_the_sessions_kind_on_dashd() {
    let mut r = QfRun::open(Schedule::S3, false).unwrap();
    let due = r.extend_to_due(LlmqType::LlmqTest).unwrap();
    r.fork_header().unwrap();
    let dues = r.dues().unwrap();
    let pick = dues.iter().position(|d| *d == due).unwrap();
    let late = ["qfcommit_mined", "qfcommit_existing_pool_entry"];
    let mut qcs: Vec<_> = QF_OPS
        .iter()
        .filter(|op| !late.contains(&op.name))
        .map(|op| (op.build)(&r.cx(&dues, pick, None)).unwrap_or_else(|s| panic!("{s:?}")))
        .collect();
    let good = r.full(&due).unwrap();
    let pool_entry = QF_OPS.iter().find(|op| op.name == late[1]).unwrap().build;
    qcs.push(good.clone());
    qcs.push(pool_entry(&r.cx(&dues, pick, Some(&good))).unwrap());
    let mut classes = Vec::new();
    for qc in &qcs {
        let reply = r.qfcommit(qc).unwrap().reply.outcome.unwrap();
        classes.push(reply["class"].as_str().unwrap().to_owned());
    }
    let want = [
        "null",
        "unknown-type",
        "unknown-block",
        "not-active",
        "not-first-block",
        "too-old",
        "invalid",
        "added",
        "pool-entry",
    ];
    assert_eq!(classes, want);
    let dir = work_dir();
    let replays = on_both(dir.path(), Schedule::S3, "qfcommit_classes", &r.run);
    let agreement = agreed(Schedule::S3, "qfcommit_classes", &replays);
    for pair in ["session-stock", "session-hooked"] {
        assert_eq!(equal(&agreement, pair, "reply"), r.run.trace.len() as u64, "{pair}");
    }
    let steps = qfcommit_steps(&r.run);
    for rep in &replays {
        let kinds: Vec<_> =
            steps.iter().map(|&s| rep.observed[s].answer.clone().unwrap().unwrap()).collect();
        let misbehaving = serde_json::json!({"kind": "misbehaving", "score": 100});
        let alive = serde_json::json!({"kind": null, "score": null});
        let ignored = serde_json::json!({"kind": "ignored", "score": null});
        let m = || misbehaving.clone();
        let a = || alive.clone();
        assert_eq!(kinds, [m(), m(), a(), a(), m(), m(), m(), a(), ignored.clone()]);
    }
}

/// An old S3 run, its blocks a second past their MTP so the session and dashd stay in IBD, into
/// LLMQ_TEST's window; a proposal; then QFCOMMIT of the due quorum's commitment.
fn qfcommit_in_ibd_run() -> SessionRun {
    let mut r = QfRun::open(Schedule::S3, true).unwrap();
    let due = r.extend_to_due(LlmqType::LlmqTest).unwrap();
    r.propose().unwrap();
    let qc = r.full(&due).unwrap();
    let s = r.qfcommit(&qc).unwrap();
    assert_eq!(
        (s.reply.outcome.unwrap()["class"].clone(), s.post.ibd),
        ("added".into(), Some(true))
    );
    r.run
}

/// §5.2: dashd in IBD asks for no announced commitment (net_processing's INV handler, at the
/// oracle pin), so the QFCOMMIT step is one harness fault on each binary naming the binary, the
/// step and `ibd=true`, with no disagreement; the replay ends there.
#[test]
fn a_missing_getdata_is_a_harness_fault() {
    let dir = work_dir();
    let run = qfcommit_in_ibd_run();
    let step = run.trace.len();
    assert_eq!(qfcommit_steps(&run), [step]);
    for (r, kind) in on_both(dir.path(), Schedule::S3, "ibd", &run).iter().zip(["stock", "hooked"])
    {
        assert_eq!(r.disagreements, [], "{kind}");
        let line = format!("harness fault: {kind} step {step}: no getdata within 10s, ibd=true");
        assert_eq!(r.faults, [line]);
        assert_eq!((r.fault_step, r.observed.len()), (Some(step), step), "{kind}");
    }
}

/// r3 N4: [`replay_all`] counts a program's contexts before the earlier of its binaries' fault
/// steps. [`qfcommit_in_ibd_run`] with one binary's `llmq_S` read failing at the restore (its
/// `evodb-read` a file): that binary faults at step 0, the other at the QFCOMMIT, after the
/// proposal; the proposal is counted on neither binary's account, either way round.
#[test]
fn replay_all_counts_contexts_before_the_earlier_fault_step() {
    let run = qfcommit_in_ibd_run();
    let found = contexts(&run.restore, &run.trace);
    assert_eq!(found.len(), 1, "{found:?}");
    for early in [Kind::Stock, Kind::Hooked] {
        let dir = work_dir();
        let mut bases = BTreeMap::new();
        for b in binaries() {
            let base = dir.path().join(format!("base-{}", b.kind.name()));
            build_base(&b, &base, Schedule::S3).unwrap();
            if b.kind == early {
                std::fs::write(base.join("evodb-read"), b"not a directory").unwrap();
            }
            bases.insert(b.kind, base);
        }
        let sampled = [Sampled {
            category: Category::Seed,
            label: "early".into(),
            program: Program::parse("").unwrap(),
            run: run.clone(),
            contexts: found.clone(),
        }];
        let [stock, hooked] = binaries();
        let config = Config {
            root: dir.path().to_owned(),
            stock,
            hooked,
            schedules: vec![Schedule::S3],
            concurrency: 2,
            minimums: M3,
            max_draws: 0,
        };
        let all = replay_all(&config, Schedule::S3, &dir.path().join("all"), &bases, &sampled);
        let (_, disagreements, faults, compared) = all.unwrap();
        assert_eq!(disagreements, [], "{early:?}");
        let steps: Vec<bool> = faults.iter().map(|f| f.contains(" step 0: ")).collect();
        assert_eq!(steps.len(), 2, "{faults:?}");
        assert!(steps.contains(&true) && steps.contains(&false), "{faults:?}");
        assert_eq!(compared, [(Some(0), vec![])], "{early:?}");
    }
}

fn is_runner() -> Runner {
    let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3is, Mode::Diff).unwrap();
    runner.encoding = Encoding::Is1;
    runner.trace(true);
    runner
}

fn is_seed(name: &str) -> Program {
    seed(&format!("diff_chain_evo_is/{name}.prog"))
}

/// Each `diff_chain_evo_is` seed whose name starts with one of `prefixes`, run by the session
/// and replayed on both dashds with every plane equal ([`evo_run_agreed`]), `is_locks` at the
/// restore, each step and the end on both pairs; the seeds `execute` leaves out, each with what
/// it leaves out.
fn is_seeds_agreed(prefixes: &[&str]) -> BTreeMap<String, &'static str> {
    let dir = work_dir();
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/chain_seeds/diff_chain_evo_is");
    let mut names: Vec<String> = std::fs::read_dir(seeds)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap().replace(".prog", ""))
        .filter(|n| prefixes.iter().any(|p| n.starts_with(p)))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "{prefixes:?}");
    let mut excluded = BTreeMap::new();
    for name in names {
        let run = match execute(&mut is_runner(), &is_seed(&name)).unwrap() {
            Executed::Ran(run, _) => run,
            Executed::Excluded(why) => {
                excluded.insert(name, why);
                continue;
            }
            Executed::Tainted => panic!("{name}: tie-tainted"),
        };
        let agreement = evo_run_agreed(dir.path(), Schedule::S3is, &name, &run);
        for pair in ["session-stock", "session-hooked"] {
            let steps = run.trace.len() as u64 + 2;
            assert_eq!(equal(&agreement, pair, "is_locks"), steps, "{name} {pair}");
        }
    }
    excluded
}

/// O2b-5 §6.4 (5f-x): the `evo.is.` and `evo.reject.` seeds replay the same on the session and
/// both dashds; the one that records a ChainLock is left out (`cl_record`).
#[test]
fn the_is_seeds_replay_the_same_on_s3is() {
    let excluded = is_seeds_agreed(&["evo.is.", "evo.reject."]);
    let want = BTreeMap::from([("evo.is.mined_then_cl_confirmed".to_owned(), "cl_record")]);
    assert_eq!(excluded, want);
}

/// O2b-5 §6.4 (5f-x): the `evo.islock.` seeds replay the same on the session and both dashds;
/// left out are the one that records a ChainLock (`cl_record`) and the one Core answers
/// `conflicting` (`islock_conflicting`).
#[test]
fn the_islock_seeds_replay_the_same_on_s3is() {
    let excluded = is_seeds_agreed(&["evo.islock."]);
    let want = BTreeMap::from([
        ("evo.islock.cl_dropped".to_owned(), "cl_record"),
        ("evo.islock.conflicting_input".to_owned(), "islock_conflicting"),
    ]);
    assert_eq!(excluded, want);
}

/// DEC-3518 m1: the image's last block invalidated, a block of spends mined at its height and a
/// lock on one of them: the session writes the lock's mark at the image's top, and both dashds'
/// rows read the same there, `is_locks` equal at the restore, each step and the end.
#[test]
fn a_lock_mined_at_the_image_top_replays_the_same_on_s3is() {
    let dir = work_dir();
    let text = "invalidate main@-0\nextend main 1 tx=spends\nislock is_lock_mined 0\n";
    let run = match execute(&mut is_runner(), &Program::parse(text).unwrap()).unwrap() {
        Executed::Ran(run, _) => run,
        _ => panic!("the program did not run"),
    };
    let top = node_l1::chain::evo_image::load_cut("S3is").unwrap().manifest.tip.height;
    let rows = run.trace.last().unwrap().step.post.is_locks.clone().unwrap();
    let heights: Vec<_> = rows.iter().map(|r| r.2).collect();
    assert_eq!(heights, [Some(i32::try_from(top).unwrap())], "{rows:?}");
    let agreement = evo_run_agreed(dir.path(), Schedule::S3is, "mined_at_image_top", &run);
    for pair in ["session-stock", "session-hooked"] {
        let steps = run.trace.len() as u64 + 2;
        assert_eq!(equal(&agreement, pair, "is_locks"), steps, "{pair}");
    }
}

/// An ISLOCK closes dashd's link to the test peer where Core's class scores 100 (`oversized`),
/// and leaves it open where it scores 1 (`unknown-cycle`).
#[test]
fn an_islock_closes_dashds_link_only_where_core_scores_100() {
    for (name, closed) in [("evo.islock.oversized", true), ("evo.islock.unknown_cycle", false)] {
        let dir = work_dir();
        let run = session(&mut is_runner(), &is_seed(name));
        for r in on_both(dir.path(), Schedule::S3is, name, &run) {
            let answer = r.observed[1].answer.clone();
            assert_eq!(answer, Some(Ok(serde_json::json!({ "closed": closed }))), "{name}");
        }
    }
}

/// The session's row at `same_txid`'s first ISLOCK given a mined height (test-only): dashd's
/// written row there is an `is_locks` difference on each session pair, which ends the replay as
/// an error naming both row sets before the second lock is pushed.
#[test]
fn a_planted_is_locks_difference_ends_the_s3is_replay() {
    let dir = work_dir();
    let mut run = session(&mut is_runner(), &is_seed("evo.islock.same_txid"));
    let hash = |t: &Traced| match &t.op {
        dash_oracle_sys::ChainOp::IsLock {
            lock,
            ..
        } => node_l1::chain::xcheck::opmap::display(&dash_consensus::hash::sha256d(lock)),
        op => panic!("{op:?}"),
    };
    let (first, second) = (hash(&run.trace[0]), hash(&run.trace[1]));
    let written = run.trace[0].step.post.is_locks.clone().unwrap();
    assert_eq!(written.iter().map(|r| r.2).collect::<Vec<_>>(), [None], "{written:?}");
    let planted: Vec<_> = written.iter().map(|r| IsLockRow(r.0, r.1, Some(1))).collect();
    run.trace[0].step.post.is_locks = Some(planted.clone());
    for b in binaries() {
        let base = dir.path().join(format!("base-{}", b.kind.name()));
        build_base(&b, &base, Schedule::S3is).unwrap();
        let (work, log) = (dir.path().join("planted"), dir.path().join("log"));
        let r = replay(&b, &base, &work, &log, Schedule::S3is, "planted", &run);
        let pair = format!("session-{}", b.kind.name());
        let rows = format!("{:?} / {written:?}", Some(&planted));
        assert_eq!(r.err(), Some(format!("planted: {pair} step 1: is_locks differs {rows}")));
        let name = format!("S3is-planted-{}.log", b.kind.name());
        let messages = std::fs::read_to_string(log.join(name)).unwrap();
        assert!(messages.contains(&first) && !messages.contains(&second), "{pair}");
    }
}
