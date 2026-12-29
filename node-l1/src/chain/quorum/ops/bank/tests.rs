//! The commitment and rotation rows' `EVO_BANK` builders: their place in the bank, their
//! precondition and what each does on the generator's own S3 and S4 blocks.

use std::collections::BTreeMap;

use super::*;
use crate::chain::build::BlockPlan;
use crate::chain::census::Census;
use crate::chain::core::{EraTable, Schedule};
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::generate::Gen;
use crate::chain::intent::{Encoding, Intent, Program};
use crate::chain::is::ops::CONFLICT_BLOCK;
use crate::chain::mutate::{BANK, EVO_BANK, IS_BANK_START, OPERATORS, chain_operator};
use crate::chain::quorum::check_evo_apply;
use crate::chain::quorum::ops::check_qc_apply;
use crate::chain::world::World;

/// `schedule`'s image world after `n` generated spend blocks, or `None` without the images.
#[allow(clippy::print_stdout)]
fn generated(cut: &str, schedule: Schedule, n: usize) -> Option<World> {
    let img = match load_cut(cut) {
        Ok(img) => img,
        Err(LoadError::MissingDefault(path)) => {
            println!("evo-v24 images not present at {}: skipped", path.display());
            return None;
        }
        Err(LoadError::Invalid(msg)) => panic!("load_cut({cut}) failed: {msg}"),
    };
    let mut w = img.world(schedule);
    w.loaded();
    let era = img.require_s3_era().expect("an era");
    let mut g = Gen::for_schedule(Encoding::Evo1, schedule, Some(era));
    let mut census = Census::default();
    let spends = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 1 << 3,
    };
    for _ in 0..n {
        g.resolve(&mut w, &spends, &mut census);
        w.tip = w.blocks.len() - 1;
    }
    Some(w)
}

/// The generated or image block `id`.
fn plan_of(w: &World, id: usize) -> BlockPlan {
    BlockPlan::from_block(&w.blocks[id].built.as_ref().expect("built").bytes).expect("a block")
}

/// The builders' quorum key and other key are dash-testkit's derivations under seeds 0x11 and
/// 0x22 (§1.0 Keys, DEC-1666 (c)), not raw scalars.
#[test]
fn the_builders_keys_are_dash_testkits_derivations() {
    let pk = |sk: &BasicSk| dash_pkc::bls::BlsPkBytes::from(sk.public_key());
    let (quorum_sk, other_sk) = qc_keys();
    assert_eq!(pk(&quorum_sk), derive_basic_bls_key(&[0x11; 32], 0).pk, "the quorum key");
    assert_eq!(pk(&other_sk), derive_basic_bls_key(&[0x22; 32], 0).pk, "the other key");
}

/// `Gen::block` holds an armed builder that is not a commitment row to `check_evo_apply`
/// exactly: on a generated S3 block with a due commitment, an operator body that rewrites one
/// in place as `qc_payload` does, in its slot, stops the generator (DEC-1666).
#[test]
fn a_builder_not_a_commitment_row_that_rewrites_a_due_commitment_stops_the_generator() {
    use crate::chain::generate::TEST_APPLY;

    fn rewrites_a_due_commitment(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let row = QC_OPS.iter().find(|op| op.name == "qc_payload").expect("qc_payload");
        let evo = cx.evo.expect("an evo block");
        with_qc_cx(evo, |qc| (row.apply)(plan, qc)).expect("a due commitment rewritten");
    }

    let img = match load_cut("S3") {
        Err(LoadError::MissingDefault(_)) => return,
        r => r.expect("the S3 image"),
    };
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let era = img.require_s3_era().expect("an era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    let m = (0..OPERATORS.len())
        .find(|&m| crate::chain::mutate::chain_operator(m).name == "script_false")
        .expect("script_false");
    let arm = Intent::Mutate {
        op: u8::try_from(m).expect("a byte"),
    };
    let spends = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 1 << 3,
    };
    let plain = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 0,
    };
    for n in 0..64 {
        let height = w.blocks[w.tip].height + 1;
        if n >= 3 && !w.quorums.due_slots(&w, w.tip, height).is_empty() {
            TEST_APPLY.set(Some(rewrites_a_due_commitment));
            g.resolve(&mut w, &arm, &mut census);
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                g.resolve(&mut w, &plain, &mut census)
            }));
            TEST_APPLY.set(None);
            let mutated = w.blocks.last().and_then(|b| b.mutation);
            let e =
                built.expect_err(&format!("the generator built the block, mutation {mutated:?}"));
            let why = e.downcast_ref::<String>().map(String::as_str).unwrap_or_default();
            assert!(why.starts_with("the generator invariant (DEC-1666)"), "{why}");
            return;
        }
        g.resolve(&mut w, &spends, &mut census);
        w.tip = w.blocks.len() - 1;
    }
    panic!("no generated S3 block with a due commitment in 64");
}

/// A builder that is not a commitment row declares nothing, so the generator holds it to
/// `check_evo_apply` exactly. On a generated S3 block where a commitment row declares its
/// allowance, every other row of the three banks declares nothing, and the check with no
/// declaration answers as `check_evo_apply` does, on a block kept, cut, repeated, copied from
/// the parent or reordered.
#[test]
fn a_builder_not_a_commitment_row_gets_check_evo_apply_exactly() {
    const BLOCKS: usize = 30;
    let Some(mut w) = generated("S3", Schedule::S3, BLOCKS) else {
        return;
    };
    let others: Vec<&str> = OPERATORS
        .iter()
        .chain(BANK)
        .chain(EVO_BANK.iter().map(|row| &row.op))
        .map(|op| op.name)
        .filter(|name| QC_OPS.iter().all(|op| op.name != *name))
        .collect();
    assert!(!others.is_empty());
    let mut live = 0;
    for id in w.blocks.len() - BLOCKS..w.blocks.len() {
        let txs = plan_of(&w, id).txs;
        let parent = w.blocks[id].parent.expect("a parent");
        let parent_txs = plan_of(&w, parent).txs;
        let height = w.blocks[id].height;
        let evo = EvoCx::new(&mut w, parent, 0);
        let cx = Cx {
            height,
            mtp: 0,
            mocktime: 0,
            coins: &[],
            immature: None,
            l3: None,
            prior: &[],
            evo: Some(&evo),
        };
        if QC_OPS.iter().all(|op| declared(op.name, &cx).is_none()) {
            continue;
        }
        live += 1;
        for name in &others {
            assert_eq!(declared(name, &cx), None, "{name} at {height}");
        }
        let mut cut = txs.clone();
        cut.pop();
        let mut repeated = txs.clone();
        repeated.push(txs[txs.len() - 1].clone());
        let mut copied = txs.clone();
        copied.push(parent_txs[parent_txs.len() - 1].clone());
        let mut reordered = txs.clone();
        let last = reordered.len() - 1;
        reordered.swap(0, last);
        for (case, after) in [
            ("kept", &txs),
            ("cut", &cut),
            ("repeated", &repeated),
            ("copied", &copied),
            ("reordered", &reordered),
        ] {
            assert_eq!(
                check_qc_apply(None, &txs, after, &parent_txs),
                check_evo_apply(&txs, after, &parent_txs),
                "{case} at {height}"
            );
        }
    }
    assert!(live > 0, "no generated block with a declaring commitment row");
}

/// The bank's commitment block holds every [`QC_OPS`] row once, in its order, after every other
/// family's rows and before the InstantSend row; each is a `ConnectBlock` builder expecting its
/// row's reject at its census row.
#[test]
fn the_bank_holds_each_commitment_row_once_in_order_at_its_block() {
    let at = start();
    assert_eq!(IS_BANK_START, at + QC_OPS.len(), "the last family before InstantSend");
    assert_eq!(EVO_BANK[IS_BANK_START].op.name, CONFLICT_BLOCK, "the InstantSend row");
    for (row, qc) in EVO_BANK[at..IS_BANK_START].iter().zip(QC_OPS) {
        let op = &row.op;
        assert_eq!(op.name, qc.name);
        assert_eq!(op.rejects, [qc.reject]);
        assert_eq!(op.stage, Stage::Connect, "{}", qc.name);
        assert!(!op.par);
        assert_eq!(op.variants.len(), 1);
        let v = &op.variants[0];
        assert_eq!(v.sites, [Site::Reg]);
        assert_eq!(
            (v.expect)(Mode::Submit, Par::One, Site::Reg),
            Expect::Reject {
                reason: qc.reject,
                occurrence: qc.occurrence,
            }
        );
    }
}

/// The generator finds a builder's declaration by its name, so no operator of the three banks
/// outside the commitment block has a commitment row's name.
#[test]
fn no_row_outside_the_commitment_block_has_a_commitment_rows_name() {
    let outside: Vec<&str> = OPERATORS
        .iter()
        .chain(BANK)
        .chain(EVO_BANK[..start()].iter().map(|row| &row.op))
        .chain(EVO_BANK[start() + QC_OPS.len()..].iter().map(|row| &row.op))
        .map(|op| op.name)
        .collect();
    assert!(!outside.is_empty());
    for qc in QC_OPS {
        assert!(!outside.contains(&qc.name), "{} outside the commitment block", qc.name);
    }
}

/// A row's census row names the file of its site and its reject.
#[test]
fn each_rows_occurrence_names_its_sites_file_and_its_reject() {
    for op in QC_OPS {
        let file = op.site.rsplit_once(':').expect("file:line").0.rsplit('/').next();
        let (head, template) = op.occurrence.rsplit_once(':').expect("an occurrence");
        assert_eq!(template, op.reject, "{}", op.name);
        let (occ_file, function) = head.split_once(':').expect("file:function#n");
        assert_eq!(Some(occ_file), file, "{}", op.name);
        let (_, ordinal) = function.split_once('#').expect("function#n");
        assert!(ordinal.parse::<u32>().is_ok_and(|n| n > 0), "{}", op.name);
    }
}

/// The index of the commitment block's first row in [`EVO_BANK`].
fn start() -> usize {
    EVO_BANK
        .iter()
        .position(|row| row.op.name == QC_OPS[0].name)
        .expect("the commitment block in the bank")
}

/// Each row's apply on the generated blocks of `w` after its image tip, for each due a tag
/// picks: the heights where it builds. The row's `EVO_BANK` precondition holds exactly there,
/// but never for a [`PAIRED_ONLY`] row, and every build passes the generator's evo plan check
/// under the row's declaration.
fn builds(w: &mut World, first: usize) -> BTreeMap<&'static str, Vec<u32>> {
    let at = start();
    let mut out: BTreeMap<&'static str, Vec<u32>> = BTreeMap::new();
    for id in first..w.blocks.len() {
        let height = w.blocks[id].height;
        let plan = plan_of(w, id);
        let parent = w.blocks[id].parent.expect("a parent");
        let parent_txs = plan_of(w, parent).txs;
        for tag in 0..2u64 {
            let evo = EvoCx::new(w, parent, tag);
            let cx = Cx {
                height,
                mtp: 0,
                mocktime: 0,
                coins: &[],
                immature: None,
                l3: None,
                prior: &[],
                evo: Some(&evo),
            };
            for (i, op) in QC_OPS.iter().enumerate() {
                let mut after = plan.clone();
                let built = apply(op, &mut after, &evo).is_ok();
                let paired = PAIRED_ONLY.contains(&op.name);
                assert_eq!(
                    (EVO_BANK[at + i].can_build)(&plan, &cx),
                    built && !paired,
                    "{}'s precondition at {height} (tag {tag})",
                    op.name
                );
                if !built {
                    assert_eq!(after.txs, plan.txs, "{} skipped at {height} yet edited", op.name);
                    continue;
                }
                let declared = with_qc_cx(&evo, |cx| op.declared(cx));
                if let Err(e) = check_qc_apply(declared, &plan.txs, &after.txs, &parent_txs) {
                    panic!("{} at {height} (tag {tag}): {e}", op.name);
                }
                let heights = out.entry(op.name).or_default();
                if heights.last() != Some(&height) {
                    heights.push(height);
                }
            }
        }
    }
    out
}

/// On the generator's S3 and S4 blocks each row builds only where its target is, its
/// precondition holds exactly there unless it is [`PAIRED_ONLY`], and it passes the evo plan
/// check under its declaration. Every row but the paired-only ones builds on both.
#[test]
#[allow(clippy::print_stdout)]
fn each_row_builds_on_generated_blocks_only_where_its_target_is() {
    const BLOCKS: usize = 60;
    let (Some(mut s3), Some(mut s4)) =
        (generated("S3", Schedule::S3, BLOCKS), generated("S4", Schedule::S4, BLOCKS))
    else {
        return;
    };
    let first3 = s3.blocks.len() - BLOCKS;
    let first4 = s4.blocks.len() - BLOCKS;
    let on_s3 = builds(&mut s3, first3);
    let on_s4 = builds(&mut s4, first4);
    let runs = |on: &BTreeMap<&str, Vec<u32>>, name: &str| {
        let mut out: Vec<String> = Vec::new();
        let mut start = None;
        let heights = on.get(name).map_or(&[][..], Vec::as_slice);
        for (i, &h) in heights.iter().enumerate() {
            let s = *start.get_or_insert(h);
            if heights.get(i + 1) != Some(&(h + 1)) {
                out.push(if s == h {
                    format!("{h}")
                } else {
                    format!("{s}-{h}")
                });
                start = None;
            }
        }
        if out.is_empty() {
            "-".to_owned()
        } else {
            out.join(",")
        }
    };
    for op in QC_OPS {
        println!("{:28} S3 {} S4 {}", op.name, runs(&on_s3, op.name), runs(&on_s4, op.name));
    }
    for op in QC_OPS {
        let paired = PAIRED_ONLY.contains(&op.name);
        for (schedule, on) in [("S3", &on_s3), ("S4", &on_s4)] {
            assert_eq!(on.contains_key(op.name), !paired, "{} on {schedule}", op.name);
        }
    }
}

/// A generated block's tag picks its target among the block's dues: on a block with two or
/// more, tags 0 and 1 target two of them.
#[test]
fn consecutive_tags_target_two_dues_of_a_block() {
    const BLOCKS: usize = 30;
    let Some(mut w) = generated("S4", Schedule::S4, BLOCKS) else {
        return;
    };
    let op = QC_OPS.iter().find(|op| op.name == "qc_payload_height").expect("the row");
    let mut blocks = 0;
    for id in w.blocks.len() - BLOCKS..w.blocks.len() {
        let parent = w.blocks[id].parent.expect("a parent");
        let slots: Vec<_> = (0..2u64)
            .map(|tag| {
                let evo = EvoCx::new(&mut w, parent, tag);
                with_qc_cx(&evo, |cx| (cx.due.len(), op.declared(cx).map(|d| d.slot)))
            })
            .collect();
        if slots[0].0 >= 2 {
            blocks += 1;
            assert_ne!(slots[0].1, slots[1].1, "block {id}");
        }
    }
    assert!(blocks > 0, "no block with two dues");
}

/// A row whose apply fails after its precondition passed is a generator fault: its builder
/// panics, here `qc_missing` on a block with no due quorum.
#[test]
fn a_builder_that_cannot_build_past_its_precondition_panics() {
    let Some(mut w) = generated("S3", Schedule::S3, 30) else {
        return;
    };
    let id = (w.blocks.len() - 30..w.blocks.len())
        .find(|&id| {
            let parent = w.blocks[id].parent.expect("a parent");
            let height = w.blocks[id].height;
            w.quorums.due_slots(&w, parent, height).is_empty()
        })
        .expect("a generated block with no due quorum");
    let mut plan = plan_of(&w, id);
    let parent = w.blocks[id].parent.expect("a parent");
    let height = w.blocks[id].height;
    let evo = EvoCx::new(&mut w, parent, 0);
    let cx = Cx {
        height,
        mtp: 0,
        mocktime: 0,
        coins: &[],
        immature: None,
        l3: None,
        prior: &[],
        evo: Some(&evo),
    };
    assert!(!(EVO_BANK[start()].can_build)(&plan, &cx), "no due: not ready");
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (EVO_BANK[start()].op.apply)(&mut plan, &cx)
    }));
    let e = built.expect_err("qc_missing built past its precondition");
    let why = e.downcast_ref::<String>().map(String::as_str).unwrap_or_default();
    assert!(why.starts_with("qc_missing past its precondition: no due quorum"), "{why}");
}

/// The rows that build on the block the generator makes next on `w`'s tip (a plain extend of
/// branch 0, the tag it takes): the block made on a copy of the world.
fn build_next(w: &World, schedule: Schedule, era: Option<EraTable>) -> Vec<usize> {
    let mut probe = w.clone();
    let mut g = Gen::for_schedule(Encoding::Evo1, schedule, era);
    g.resolve(&mut probe, &PLAIN, &mut Census::default());
    let id = probe.blocks.len() - 1;
    let parent = probe.blocks[id].parent.expect("a parent");
    let plan = BlockPlan::from_block(&probe.blocks[id].built.as_ref().expect("built").bytes)
        .expect("a block");
    let tag = probe.tag;
    let evo = EvoCx::new(&mut probe, parent, tag);
    (0..QC_OPS.len())
        .filter(|&i| !PAIRED_ONLY.contains(&QC_OPS[i].name))
        .filter(|&i| apply(&QC_OPS[i], &mut plan.clone(), &evo).is_ok())
        .collect()
}

const PLAIN: Intent = Intent::Extend {
    branch: 0,
    n: 1,
    flags: 0,
};

/// A block of spends: what keeps mature coins for the generator's operator blocks.
const SPENDS: Intent = Intent::Extend {
    branch: 0,
    n: 1,
    flags: 1 << 3,
};

/// Core's run of the rows' generated blocks on `schedule` from its image tip (after three blocks
/// of spends): the generator's next block is armed with the first row left that builds on it, and
/// a block no row builds on is a block of spends. Core refuses each armed block with its row's
/// reject and accepts each other. The program run and the rows armed, in order; `None` without
/// the image.
fn core_program(cut: &str, schedule: Schedule) -> Option<(Program, Vec<usize>)> {
    use crate::chain::core::CoreSut;
    use crate::chain::generate::What;
    use crate::chain::step::ReplyClass;
    use dash_oracle_sys::Pin;

    const BLOCKS: usize = 80;
    match load_cut(cut) {
        Err(LoadError::MissingDefault(_)) => return None,
        r => drop(r.expect("the image")),
    }
    let start = start();
    let (mut core, mut w) = CoreSut::start(Pin::V24_0, schedule).expect("Core");
    let restored = core.restore(w.mocktime).expect("the image restored");
    assert!(!restored.step.post.down);
    w.loaded();
    let era = core.evo_era();
    let mut g = Gen::for_schedule(Encoding::Evo1, schedule, era);
    let mut census = Census::default();
    let mut left: Vec<usize> =
        (0..QC_OPS.len()).filter(|&i| !PAIRED_ONLY.contains(&QC_OPS[i].name)).collect();
    let mut intents = Vec::new();
    let mut armed_rows = Vec::new();
    for n in 0..BLOCKS {
        if left.is_empty() {
            break;
        }
        let here = if n < 3 {
            Vec::new()
        } else {
            build_next(&w, schedule, era)
        };
        let armed = left.iter().position(|i| here.contains(i)).map(|at| left.remove(at));
        if let Some(i) = armed {
            let arm = Intent::MutateEvo {
                slot: u8::try_from(start + i).expect("a slot"),
            };
            assert!(g.resolve(&mut w, &arm, &mut census).is_empty());
            intents.push(arm);
            armed_rows.push(i);
        }
        let extend = if armed.is_some() {
            PLAIN
        } else {
            SPENDS
        };
        let mut blocks = Vec::new();
        for p in g.resolve(&mut w, &extend, &mut census) {
            let step = core.step(&p.op).expect("a Core step").step;
            if let What::Block(id) = p.what {
                blocks.push((id, step.class(&p.op)));
            }
            w.observe(&p.op, &step);
        }
        intents.push(extend);
        assert_eq!(blocks.len(), 1, "one block");
        let (id, class) = blocks.pop().expect("a block");
        let height = w.blocks[id].height;
        match armed {
            Some(i) => {
                let op = &QC_OPS[i];
                assert_eq!(w.blocks[id].mutation.map(|m| chain_operator(m).name), Some(op.name));
                assert_eq!(
                    class,
                    ReplyClass::Reject(op.reject.to_owned()),
                    "{} at {height} on {cut}",
                    op.name
                );
            }
            None => assert_eq!(class, ReplyClass::Ok, "spends at {height} on {cut}"),
        }
    }
    let names: Vec<&str> = left.iter().map(|&i| QC_OPS[i].name).collect();
    assert!(names.is_empty(), "no block on {cut} for {}", names.join(", "));
    let program = Program {
        old: false,
        w_hold: false,
        intents,
    };
    Some((program, armed_rows))
}

/// On S3 and S4 Core refuses each row's generated block with the row's reject; every row but
/// the [`PAIRED_ONLY`] ones gets its block ([`core_program`]).
#[test]
fn core_refuses_each_rows_generated_block_with_its_reject() {
    for (cut, schedule) in [("S3", Schedule::S3), ("S4", Schedule::S4)] {
        let Some((_, armed)) = core_program(cut, schedule) else {
            return;
        };
        assert_eq!(armed.len(), QC_OPS.len() - PAIRED_ONLY.len(), "{cut}");
    }
}

/// §5.2 (5d): each commitment and rotation row reaches its site. Core's program of the rows'
/// blocks ([`core_program`]) runs in Diff mode on S3 and S4: it ends `Done` (both sides refuse
/// each armed block alike, as the model expects), and the census credits each armed row's
/// census row. The failed cycle base of `rot_cycle_base_fail_late` keeps its snapshot (CH7 D8:
/// stored before the failure): Core's step of the refused block has a `snap` effect, and the
/// step is in the run's trace, which holds only the steps the node ran as Core did.
#[cfg(all(feature = "sut", feature = "l3"))]
#[test]
#[allow(clippy::print_stdout)]
fn each_rows_generated_block_reaches_its_site_on_both_sides() {
    use crate::chain::run::{End, Mode, Runner};
    use crate::chain::step::{ReplyClass, Step};
    use dash_oracle_sys::Pin;
    use dash_statedigest::{Record, Value as SdValue};

    /// The `fx` entries named `name` in `step`'s outcome records.
    fn fx_count(step: &Step, name: &str) -> usize {
        step.records
            .iter()
            .filter_map(|r| match r {
                Record::Outcome(o) => match o.o().get("fx") {
                    Some(SdValue::Arr(fx)) => Some(fx),
                    _ => None,
                },
                _ => None,
            })
            .flatten()
            .filter(|e| {
                matches!(e, SdValue::Arr(e)
                    if matches!(e.first(), Some(SdValue::Str(n)) if n.as_slice() == name.as_bytes()))
            })
            .count()
    }

    let fail_late = QC_OPS
        .iter()
        .position(|op| op.name == "rot_cycle_base_fail_late")
        .expect("the cycle base row");
    let mut bases = 0;
    for (cut, schedule) in [("S3", Schedule::S3), ("S4", Schedule::S4)] {
        let Some((program, armed)) = core_program(cut, schedule) else {
            return;
        };
        let mut runner = Runner::with_mode(Pin::V24_0, schedule, Mode::Diff).expect("a runner");
        runner.encoding = Encoding::Evo1;
        runner.trace(true);
        let run = runner.run(&program).expect("no shim fault");
        let why = match &run.end {
            End::Done => None,
            End::Unexpected(what) => Some(what.clone()),
            End::Diverged(_) => Some("diverged".to_owned()),
            _ => Some("another end".to_owned()),
        };
        assert_eq!(why, None, "{cut}: {program}");
        let mut want: BTreeMap<&str, u64> = BTreeMap::new();
        for &i in &armed {
            *want.entry(QC_OPS[i].occurrence).or_default() += 1;
        }
        for (occurrence, n) in want {
            let got = run.census.inventory.get(occurrence).copied().unwrap_or(0);
            assert!(got >= n, "{occurrence} on {cut}: {got} credited for {n} armed rows");
        }
        if armed.contains(&fail_late) {
            let reject = ReplyClass::Reject(QC_OPS[fail_late].reject.to_owned());
            let refused: Vec<&Step> = run
                .trace
                .iter()
                .filter(|t| t.step.class(&t.op) == reject)
                .map(|t| &t.step)
                .collect();
            assert_eq!(refused.len(), 1, "{cut}: the failed cycle base's step, traced");
            let snaps = fx_count(refused[0], "snap");
            println!("{cut}: the failed cycle base's step keeps {snaps} snapshot effects");
            assert!(snaps > 0, "{cut}: the failed cycle base keeps its snapshot");
            bases += 1;
        }
    }
    assert!(bases > 0, "no failed cycle base on S3 or S4");
}

/// The rows that build on generated blocks, each with its seed's schedule: S4 for a rotation
/// row, S3 for the others.
fn seeded() -> Vec<(&'static QcOp, Schedule)> {
    QC_OPS
        .iter()
        .filter(|op| !PAIRED_ONLY.contains(&op.name))
        .map(|op| {
            let schedule = if op.name.starts_with("rot_") {
                Schedule::S4
            } else {
                Schedule::S3
            };
            (op, schedule)
        })
        .collect()
}

/// Each generated row has one seed, `evo.reject.<row>` in its schedule's
/// `diff_chain_evo_<schedule>/` directory, which arms it by name; no paired-only row has one.
#[test]
fn each_generated_row_has_its_seed_and_no_paired_only_row_has_one() {
    let schedules: Vec<Schedule> = seeded().iter().map(|&(_, s)| s).collect();
    assert_eq!(schedules, [[Schedule::S3; 14].as_slice(), &[Schedule::S4; 3]].concat());
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/chain_seeds");
    for op in QC_OPS {
        for schedule in [Schedule::S3, Schedule::S4] {
            let dir = format!("{root}/diff_chain_evo_{}", schedule.name().to_lowercase());
            let path = format!("{dir}/evo.reject.{}.prog", op.name);
            let want = seeded().iter().any(|(o, s)| o.name == op.name && *s == schedule);
            assert_eq!(std::path::Path::new(&path).exists(), want, "{path}");
            if want {
                let text = std::fs::read_to_string(&path).expect("the seed");
                let program = Program::parse(&text).expect("a program");
                let arm = format!("mutate_evo {}", op.name);
                let armed: Vec<String> = program
                    .intents
                    .iter()
                    .map(|i| i.to_string())
                    .filter(|i| i.starts_with("mutate_evo"))
                    .collect();
                assert_eq!(armed, [arm], "{path}");
            }
        }
    }
}

/// `rows`' seeds reach their rejects, once each, with both sides equal at every step.
#[cfg(feature = "sut")]
fn seeds_reach_on(rows: std::ops::Range<usize>) {
    use crate::chain::credit::tests::seeds_reach;

    let mut misses = Vec::new();
    for (op, schedule) in &seeded()[rows] {
        misses.extend(seeds_reach(*schedule, &[(op.name, op.reject)]));
    }
    assert!(misses.is_empty(), "{misses:#?}");
}

/// The first seven commitment rows' S3 seeds reach their rejects on both sides.
#[cfg(feature = "sut")]
#[test]
fn the_commitment_row_seeds_reach_their_rejects_on_both_sides_1() {
    seeds_reach_on(0..7);
}

/// The other seven commitment rows' S3 seeds reach their rejects on both sides.
#[cfg(feature = "sut")]
#[test]
fn the_commitment_row_seeds_reach_their_rejects_on_both_sides_2() {
    seeds_reach_on(7..14);
}

/// The rotation rows' S4 seeds reach their rejects on both sides.
#[cfg(feature = "sut")]
#[test]
fn the_rotation_row_seeds_reach_their_rejects_on_both_sides() {
    seeds_reach_on(14..17);
}
