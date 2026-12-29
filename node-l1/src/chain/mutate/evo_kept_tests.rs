//! MGR DEC-3111: a kept row's block ([`EVO_KEPT`]) on S3. Its operator runs, and the generator
//! then keeps it like a plain block: its creates (with the family's keyed outputs), the evo
//! model's state and the plain expectation. Either side refusing it is a generator fault; both
//! accepting it in a Diff run credits its row (MGR DEC-3112), and a Core-only run credits none
//! (MGR DEC-3126).

use super::evo_cx_tests::s3_world_after;
use super::*;
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::generate::{Gen, TEST_APPLY};
use crate::chain::intent::{Encoding, Intent};

const PKH: [u8; 20] = [0x22; 20];

/// A test operator body: a spend of coin 0 to an `OP_TRUE` output and a P2PKH one.
fn pays_to_a_key(p: &mut BlockPlan, cx: &Cx<'_>) {
    let mut tx = spend(cx, 0, 2);
    tx.outputs[1].1 = Lock::P2pkh(PKH).script_pubkey();
    p.txs.push(tx);
}

/// A test family's keyed-output tracking: the outputs to [`PKH`].
fn tracks_the_key(
    _: &mut World,
    plan: &BlockPlan,
    built: &Built,
    height: u32,
    creates: &mut Vec<Coin>,
) {
    let script = Lock::P2pkh(PKH).script_pubkey();
    for (tx, txid) in plan.txs.iter().zip(&built.txids) {
        for (o, (value, s)) in tx.outputs.iter().enumerate() {
            if *s == script {
                creates.push(Coin {
                    outpoint: (*txid, o as u32),
                    value: *value,
                    lock: Lock::P2pkh(PKH),
                    height,
                    coinbase: false,
                });
            }
        }
    }
}

const DECLARED: Kept = Kept {
    name: "script_false",
    row: None,
    track: tracks_the_key,
};

const ROW: &str = "kept_test_row";

/// [`DECLARED`] with a census row.
const ROWED: Kept = Kept {
    row: Some(ROW),
    ..DECLARED
};

fn script_false() -> usize {
    (0..OPERATORS.len()).find(|&m| chain_operator(m).name == "script_false").expect("script_false")
}

/// `script_false` armed on `w` with [`pays_to_a_key`] as its body and `kept` as the declaration
/// of its row: the operator's block.
fn operator_block(w: &mut World, kept: Option<Kept>) -> usize {
    let op = u8::try_from(script_false()).expect("a byte");
    armed_block(
        w,
        &Intent::Mutate {
            op,
        },
        Some(pays_to_a_key),
        kept,
    )
}

/// `arm` resolved on `w`, then one block, with `body` as the armed operator's body where given
/// and `kept` as its declaration where given: the block.
fn armed_block(
    w: &mut World,
    arm: &Intent,
    body: Option<crate::chain::generate::Apply>,
    kept: Option<Kept>,
) -> usize {
    let era = load_cut("S3").expect("S3").require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    g.resolve(w, arm, &mut census);
    TEST_APPLY.set(body);
    TEST_KEPT.set(kept);
    g.resolve(
        w,
        &Intent::Extend {
            branch: 0,
            n: 1,
            flags: 0,
        },
        &mut census,
    );
    TEST_APPLY.set(None);
    TEST_KEPT.set(None);
    w.blocks.len() - 1
}

fn recorded(w: &World, id: usize) -> bool {
    w.evo.as_ref().expect("an evo model").has_state(id)
}

/// A declared row's block keeps its creates, with the outputs its family tracks, and the evo
/// model records it; it is no mutation.
#[test]
fn a_declared_block_keeps_its_creates_and_is_recorded() {
    let Some(mut w) = s3_world_after(3) else {
        return;
    };
    let id = operator_block(&mut w, Some(DECLARED));
    let b = &w.blocks[id];
    assert_eq!(b.mutation, None, "a kept block is plain");
    assert_eq!(w.kept.get(&id), Some(&None), "kept, with no row");
    let txid = *b.built.as_ref().expect("built").txids.last().expect("the operator's tx");
    let created: Vec<_> = b.creates.iter().map(|c| (c.outpoint, c.lock)).collect();
    assert!(created.contains(&((txid, 0), Lock::True)), "{created:?}");
    assert!(created.contains(&((txid, 1), Lock::P2pkh(PKH))), "{created:?}");
    assert!(b.creates.iter().any(|c| c.coinbase), "the coinbase's outputs");
    assert!(w.utxos(id).contains_key(&(txid, 1)), "the keyed output is spendable");
    assert!(recorded(&w, id), "the evo model records it");
}

/// The same operator undeclared stays a mutation: no creates, no state, not kept.
#[test]
fn an_undeclared_operator_stays_a_mutation() {
    let Some(mut w) = s3_world_after(3) else {
        return;
    };
    let id = operator_block(&mut w, None);
    let b = &w.blocks[id];
    assert_eq!(b.mutation, Some(script_false()));
    assert!(b.creates.is_empty());
    assert!(!w.kept.contains_key(&id));
    assert!(!recorded(&w, id));
}

/// DEC-3195 (B-r1-2): armed on S3, an EVO_BANK row's block is kept exactly where EVO_KEPT
/// declares the row: a declared row's block its operator built is plain and carries the row's
/// census row, never a mutation, and an undeclared row's block is never kept.
#[test]
fn every_evo_bank_rows_block_is_kept_only_where_declared() {
    let Some(base) = s3_world_after(3) else {
        return;
    };
    let evo_start = OPERATORS.len() + usize::from(BANK_CAPACITY);
    let mut kept_blocks = 0;
    for (at, row) in EVO_BANK.iter().enumerate() {
        let mut w = base.clone();
        let slot = u8::try_from(at).expect("a byte");
        let id = armed_block(
            &mut w,
            &Intent::MutateEvo {
                slot,
            },
            None,
            None,
        );
        let name = row.op.name;
        match EVO_KEPT.iter().find(|k| k.name == name) {
            Some(k) => {
                assert_ne!(w.blocks[id].mutation, Some(evo_start + at), "{name}: kept");
                if let Some(&kept_row) = w.kept.get(&id) {
                    assert_eq!(kept_row, k.row, "{name}");
                    kept_blocks += 1;
                }
            }
            None => assert!(!w.kept.contains_key(&id), "{name}: not kept"),
        }
    }
    assert!(kept_blocks > 0, "no declared row's block was kept");
}

/// Only EVO_BANK rows are declared, each by an EVO_BANK operator's name.
#[test]
fn only_evo_bank_rows_are_declared() {
    let evo_start = OPERATORS.len() + usize::from(BANK_CAPACITY);
    assert!((0..evo_start).all(|m| kept(m).is_none()));
    for k in EVO_KEPT {
        let at = EVO_BANK.iter().position(|r| r.op.name == k.name).expect("an EVO_BANK row");
        assert_eq!(kept(evo_start + at).map(|k| k.name), Some(k.name));
    }
}

/// `text` run on S3 in `mode` with [`pays_to_a_key`] as script_false's body (when `body`) and
/// `kept` as its row's declaration; `None` without the images.
fn run_s3(
    mode: crate::chain::run::Mode,
    text: &str,
    body: bool,
    kept: Option<Kept>,
) -> Option<std::thread::Result<crate::chain::run::Run>> {
    run_s3_with(mode, text, body.then_some(pays_to_a_key), kept)
}

/// [`run_s3`] with `body` as script_false's body.
fn run_s3_with(
    mode: crate::chain::run::Mode,
    text: &str,
    body: Option<crate::chain::generate::Apply>,
    kept: Option<Kept>,
) -> Option<std::thread::Result<crate::chain::run::Run>> {
    use crate::chain::intent::Program;
    use crate::chain::run::Runner;
    use dash_oracle_sys::Pin;

    match load_cut("S3") {
        Err(LoadError::MissingDefault(_)) => return None,
        r => drop(r.expect("the S3 image")),
    }
    let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3, mode).expect("a runner");
    runner.encoding = Encoding::Evo1;
    let program = Program::parse(text).expect("parsed");
    TEST_APPLY.set(body);
    TEST_KEPT.set(kept);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner.run(&program)));
    TEST_APPLY.set(None);
    TEST_KEPT.set(None);
    Some(caught.map(|r| r.expect("no harness fault")))
}

const ARMED: &str = "extend main 1 tx=spends\nmutate script_false\nextend main 1\nextend main 1\n";

/// A kept block Core refuses (here `script_false`'s own body, declared) ends the run in a
/// generator fault, never as a census mismatch.
#[test]
fn a_kept_block_core_refuses_is_a_generator_fault() {
    use crate::chain::run::Mode;

    let Some(caught) = run_s3(Mode::CoreOnly, ARMED, false, Some(ROWED)) else {
        return;
    };
    let Err(payload) = caught else {
        panic!("the run ended without a generator fault");
    };
    let msg = payload.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(msg.contains("generator fault (MGR DEC-3111)"), "{msg}");
}

/// A kept block on a side branch (stored, not connected), which a longer branch on it then
/// connects.
const SIDE: &str = "extend main 1 tx=spends\nextend main 1\nmutate script_false\nfork 1 1\nextend b1 1\nextend main 1\n";

/// A test operator body that `CheckBlock` refuses: an output over `MAX_MONEY`.
fn too_large(p: &mut BlockPlan, cx: &Cx<'_>) {
    let mut tx = spend(cx, 0, 1);
    tx.outputs[0].0 = MAX_MONEY + 1;
    p.txs.push(tx);
}

fn generator_fault(caught: std::thread::Result<crate::chain::run::Run>) {
    let Err(payload) = caught else {
        panic!("the run ended without a generator fault");
    };
    let msg = payload.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(msg.contains("generator fault (MGR DEC-3111)"), "{msg}");
}

/// DEC-3195 (B-r1-1): a kept block on a side branch that Core refuses when a reorg connects it
/// (script_false's own body), or refuses as it is stored, ends the run in a generator fault, never
/// as a census mismatch.
#[test]
fn a_kept_side_branch_block_core_refuses_is_a_generator_fault() {
    use crate::chain::run::Mode;

    let Some(caught) = run_s3(Mode::CoreOnly, SIDE, false, Some(ROWED)) else {
        return;
    };
    generator_fault(caught);
    generator_fault(run_s3_with(Mode::CoreOnly, SIDE, Some(too_large), Some(ROWED)).expect("S3"));
}

/// DEC-3195 (B-r1-1): a reorg both sides take onto a kept side-branch block credits
/// [`KEPT_SIDE_BRANCH`]; a Core-only run credits it nothing.
#[test]
fn a_kept_side_branch_block_both_sides_connect_credits_its_row() {
    use crate::chain::run::{End, KEPT_SIDE_BRANCH, Mode};

    let Some(caught) = run_s3(Mode::CoreOnly, SIDE, true, Some(ROWED)) else {
        return;
    };
    let run = caught.expect("no panic");
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
    assert_eq!(run.census.rows.get(KEPT_SIDE_BRANCH), None);
    #[cfg(feature = "sut")]
    {
        let run = run_s3(Mode::Diff, SIDE, true, Some(ROWED)).expect("S3").expect("no panic");
        assert!(matches!(run.end, End::Done), "{:?}", run.end);
        assert_eq!(run.census.rows.get(KEPT_SIDE_BRANCH), Some(&1));
        let seed =
            include_str!("../../../tests/chain_seeds/diff_chain_evo_s3/evo.kept.side_branch.prog");
        let run = run_s3(Mode::Diff, seed, false, None).expect("S3").expect("no panic");
        assert!(matches!(run.end, End::Done), "the row's seed: {:?}", run.end);
        assert_eq!(run.census.rows.get(KEPT_SIDE_BRANCH), Some(&1), "the row's seed");
    }
}

/// A Core-only run goes on past a kept block Core accepts and credits its row nothing
/// (MGR DEC-3126).
#[test]
fn a_kept_block_in_a_core_only_run_credits_nothing() {
    use crate::chain::run::{End, Mode};

    let Some(caught) = run_s3(Mode::CoreOnly, ARMED, true, Some(ROWED)) else {
        return;
    };
    let run = caught.expect("no panic");
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
    assert_eq!(run.census.rows.get(ROW), None);
}

/// In Diff mode the row is credited when both sides accept the kept block, and a declaration
/// without a row credits nothing.
#[cfg(feature = "sut")]
#[test]
fn a_kept_block_both_sides_accept_credits_its_row() {
    use crate::chain::run::{End, Mode};

    let Some(caught) = run_s3(Mode::Diff, ARMED, true, Some(ROWED)) else {
        return;
    };
    let run = caught.expect("no panic");
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
    assert_eq!(run.census.rows.get(ROW), Some(&1));
    let run = run_s3(Mode::Diff, ARMED, true, Some(DECLARED)).expect("S3").expect("no panic");
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
    assert_eq!(run.census.rows.get(ROW), None);
}

/// The row is credited only when Core and the node both accept: never without a node.
#[test]
fn a_kept_row_is_credited_only_when_both_sides_accept() {
    use crate::chain::run::kept_row;
    use crate::chain::step::ReplyClass;

    let ok = ReplyClass::Ok;
    let no = ReplyClass::Reject("bad-protx-dup-key".into());
    let dup = ReplyClass::Duplicate;
    assert_eq!(kept_row(Some(ROW), &ok, None), None);
    assert_eq!(kept_row(Some(ROW), &ok, Some(&ok)), Some(ROW));
    assert_eq!(kept_row(Some(ROW), &ok, Some(&no)), None);
    assert_eq!(kept_row(Some(ROW), &no, Some(&ok)), None);
    assert_eq!(kept_row(Some(ROW), &no, None), None);
    assert_eq!(kept_row(Some(ROW), &dup, Some(&ok)), None);
    assert_eq!(kept_row(Some(ROW), &ok, Some(&dup)), None);
    assert_eq!(kept_row(None, &ok, Some(&ok)), None);
}

/// The programs in seed directory `dir`, by file name; none where it does not exist.
#[cfg(feature = "l3")]
fn seed_programs(dir: &str) -> Vec<(String, crate::chain::intent::Program)> {
    use crate::chain::intent::Program;

    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "prog"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).expect("a seed");
            let program = Program::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p.file_name().expect("a name").to_string_lossy().into_owned(), program)
        })
        .collect()
}

/// `intent` on the block after a block of spends, then one plain block.
#[cfg(feature = "l3")]
fn armed(intent: Intent) -> crate::chain::intent::Program {
    let extend = |flags| Intent::Extend {
        branch: 0,
        n: 1,
        flags,
    };
    crate::chain::intent::Program {
        old: false,
        w_hold: false,
        intents: vec![extend(1 << 3), intent, extend(0)],
    }
}

/// MGR DEC-3111 (2): every input on S0-S2, S0p, S3 and S3is (each schedule's seeds, and each
/// chain operator, bank slot and evo bank slot its encoding arms) plans the same ops, ends the
/// same and counts the same with the keep as without it ([`TEST_UNKEPT`]), unless a declared
/// row ([`EVO_KEPT`]) kept a block in it.
#[cfg(feature = "l3")]
#[test]
fn every_input_plans_the_same_with_and_without_the_keep() {
    use crate::chain::run::{Mode, Runner};
    use dash_oracle_sys::Pin;

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/chain_seeds");
    let v2 = seed_programs(&format!("{root}/chain-v2"));
    let evo = seed_programs(&format!("{root}/diff_chain_evo_s3"));
    let av = seed_programs(&format!("{root}/diff_chain_av"));
    let prodflush = seed_programs(&format!("{root}/diff_chain_prodflush"));
    let combos = [
        (Schedule::S0, Encoding::V1, seed_programs(root)),
        (Schedule::S0, Encoding::V2, v2.clone()),
        (Schedule::S1, Encoding::V2, v2.clone()),
        (Schedule::S2, Encoding::V2, [v2.clone(), av].concat()),
        (Schedule::S0p, Encoding::V2, [v2, prodflush].concat()),
        (Schedule::S3, Encoding::Evo1, evo.clone()),
        (Schedule::S3is, Encoding::Evo1, evo),
    ];
    let mut compared = 0;
    for (schedule, encoding, mut programs) in combos {
        if schedule.is_evo() {
            match load_cut(schedule.name()) {
                Err(LoadError::MissingDefault(_)) => continue,
                r => drop(r.expect("the image")),
            }
        }
        let slots = |n: usize, intent: fn(u8) -> Intent| (0..n).map(move |s| intent(s as u8));
        let mut arms: Vec<Intent> = slots(OPERATORS.len(), |op| Intent::Mutate {
            op,
        })
        .collect();
        match encoding {
            Encoding::V1 => {}
            Encoding::V2 => arms.extend(slots(BANK.len(), |slot| Intent::MutateX {
                slot,
            })),
            Encoding::Evo1 | Encoding::Is1 => {
                arms.extend(slots(EVO_BANK.len(), |slot| Intent::MutateEvo {
                    slot,
                }))
            }
        }
        programs.extend(arms.into_iter().map(|i| (format!("{i:?}"), armed(i))));
        let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::CoreOnly).expect("a runner");
        runner.encoding = encoding;
        runner.trace(true);
        for (name, program) in &programs {
            let mut plans = |unkept: bool| {
                TEST_UNKEPT.set(unkept);
                TEST_KEPT_HITS.set(0);
                let run = runner.run(program).expect("no shim fault");
                TEST_UNKEPT.set(false);
                let ops: Vec<_> = run.trace.iter().map(|t| &t.op).collect();
                (format!("{:?}\n{:?}\n{ops:?}", run.end, run.census), TEST_KEPT_HITS.get())
            };
            let (with, hits) = plans(false);
            let (without, _) = plans(true);
            if hits == 0 {
                assert!(with == without, "{} {name}: the keep changed its plans", schedule.name());
                compared += 1;
            }
        }
    }
    assert!(compared > 0);
}
