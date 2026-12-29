use dash_oracle_sys::ChainOp;

use super::ops::{ENCODING_FLIP, OPS, Op};
use super::*;
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::generate::Gen;
use crate::chain::intent::{Encoding, Intent, Program};
use crate::chain::mutate::{EVO_BANK, EvoCx, Expect, Mode, Par, Site, Stage};

/// S3's image world after `n` generated blocks of spends, or `None` without the images.
fn s3_world_after(n: usize) -> Option<World> {
    let img = match load_cut("S3") {
        Ok(img) => img,
        Err(LoadError::MissingDefault(_)) => return None,
        Err(e) => panic!("S3: {e}"),
    };
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let era = img.require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let mut census = Census::default();
    for _ in 0..n {
        let spends = Intent::Extend {
            branch: 0,
            n: 1,
            flags: 1 << 3,
        };
        g.resolve(&mut w, &spends, &mut census);
        w.tip = w.blocks.len() - 1;
    }
    Some(w)
}

/// On an evo schedule a ChainLock record carries the quorum's signature over the block, as Core
/// verifies it on its active chain, and the model notes it for the draft.
#[test]
fn an_evo_cl_record_carries_the_quorums_signature() {
    let Some(mut w) = s3_world_after(1) else {
        return;
    };
    let era = load_cut("S3").expect("S3").require_s3_era().expect("an S3 era");
    let mut g = Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era));
    let tip = w.tip;
    let cl = Program::parse("cl main@-0").expect("a program").intents.remove(0);
    let ops = g.resolve(&mut w, &cl, &mut Census::default());
    let sig = sign(&w, tip).expect("the tip's lock signed");
    assert_ne!(sig, [0; 96]);
    let sent: Vec<[u8; 96]> = ops
        .iter()
        .filter_map(|p| match &p.op {
            ChainOp::ClRecord {
                hash,
                sig,
                ..
            } if *hash == w.blocks[tip].hash => Some(*sig),
            _ => None,
        })
        .collect();
    assert_eq!(sent, [sig], "{ops:?}");
    assert_eq!(w.evo.as_ref().expect("an evo model").signed_lock(tip), Some(sig));
}

/// The ChainLock type is regtest's `llmqTypeChainLocks`, `LLMQ_TEST`.
#[test]
fn the_chainlock_type_is_regtests() {
    assert_eq!(cl_type(), LlmqType::LlmqTest);
}

/// A second lock noted on a block keeps the first: Core keeps the first lock it accepts at a
/// height.
#[test]
fn a_second_lock_on_a_block_keeps_the_first() {
    let Some(mut w) = s3_world_after(0) else {
        return;
    };
    let tip = w.tip;
    let evo = w.evo.as_mut().expect("an evo model");
    evo.sign_lock(tip, [1; 96]);
    evo.sign_lock(tip, [2; 96]);
    assert_eq!(evo.signed_lock(tip), Some([1; 96]));
}

/// `CalcCbTxBestChainlock` as the draft follows it: a lock the input signed on the parent is the
/// newest, carried at difference 0; a signed lock older than the carried one, or off the
/// parent's chain, changes nothing.
#[test]
fn best_for_takes_a_signed_lock_unless_older_than_the_carried() {
    let Some(w) = s3_world_after(2) else {
        return;
    };
    let tip = w.tip;
    let (lock, cl) = cl_of(&w, tip).expect("the tip's lock");
    let carried = Some((cl.0 + 1, cl.1));
    let sig = sign(&w, tip).expect("the tip's lock signed");
    assert_eq!(best_for(&w, [tip], tip, carried), Some((0, sig)));
    let none = best_for(&w, [], tip, carried);
    let old = w.ancestor(tip, lock - 1).expect("an older block");
    assert_eq!(best_for(&w, [old], tip, carried), none);
    let parent = w.blocks[tip].parent.expect("a parent");
    assert_eq!(best_for(&w, [tip], parent, None), best_for(&w, [], parent, None));
}

/// The coinbase value rule: only the old budget window's heights (1000-1499, `h % 50 < 10`) pay
/// over the reward.
#[test]
fn only_budget_window_heights_overpay() {
    for (height, over) in [
        (999, 0),
        (1000, BUDGET_OVERPAY),
        (1009, BUDGET_OVERPAY),
        (1010, 0),
        (1399, 0),
        (1400, BUDGET_OVERPAY),
        (1409, BUDGET_OVERPAY),
        (1410, 0),
        (1450, BUDGET_OVERPAY),
        (1499, 0),
        (1500, 0),
    ] {
        assert_eq!(overpay(height), over, "{height}");
    }
}

fn decoded(plan: &BlockPlan) -> Block {
    decode_block(&mut &plan.build().bytes[..]).expect("a block").into_value()
}

/// The coinbase ChainLock block of `EVO_BANK`: each operator's builder in order, named, staged
/// at `ConnectBlock` and rejecting as the operator, with one `@Reg` variant expecting its reject
/// at its census site.
#[test]
fn the_bank_holds_each_coinbase_cl_builder_in_order() {
    let start = EVO_BANK.iter().position(|r| r.op.name == OPS[0].name()).expect("the block");
    for (i, op) in OPS.into_iter().enumerate() {
        assert_eq!(op as usize, i, "{}", op.name());
        let b = &EVO_BANK[start + i].op;
        assert_eq!((b.name, b.stage, b.par), (op.name(), Stage::Connect, false));
        assert_eq!(b.rejects, [op.reject()], "{}", op.name());
        assert_eq!(b.variants.len(), 1);
        let Expect::Reject {
            reason,
            occurrence,
        } = (b.variants[0].expect)(Mode::Submit, Par::One, Site::Reg)
        else {
            panic!("{}: not a reject", op.name());
        };
        assert_eq!((reason, occurrence), (op.reject(), op.occurrence()));
        assert!(occurrence.ends_with(&format!(":{reason}")), "{occurrence}");
    }
}

/// On S3 each operator rewrites the generated block's coinbase alone, from its draft with its
/// one change: the null lock, the parent's lock one block older, a lock of the quorum over
/// another hash, the signature's infinity flag (a payload no reader takes), the height one up.
#[test]
fn each_coinbase_cl_operator_rewrites_the_coinbase_alone() {
    let Some(mut w) = s3_world_after(2) else {
        return;
    };
    let id = w.tip;
    let parent = w.blocks[id].parent.expect("a parent");
    let height = w.blocks[id].height;
    let generated =
        BlockPlan::from_block(&w.blocks[id].built.as_ref().expect("built").bytes).expect("a block");
    let (_, parent_cl) = cl_of(&w, parent).expect("the parent's lock");
    let ours = block_cl(&decoded(&generated)).expect("the generated block's lock");
    let tag = w.tag;
    let cx = EvoCx::new(&mut w, parent, tag);
    for op in OPS {
        let mut plan = generated.clone();
        ops::apply(op, &mut plan, &cx).unwrap_or_else(|e| panic!("{}: {e}", op.name()));
        assert_eq!(plan.txs[1..], generated.txs[1..], "{}", op.name());
        assert_ne!(plan.txs[0], generated.txs[0], "{}", op.name());
        let block = decoded(&plan);
        match op {
            Op::NullAfterNonNull => {
                assert!(evo::block_cbtx(&block).is_some());
                assert_eq!(block_cl(&block), None);
            }
            Op::Older => assert_eq!(block_cl(&block), Some((parent_cl.0 + 2, parent_cl.1))),
            Op::InvalidSig => {
                let (diff, sig) = block_cl(&block).expect("a lock");
                assert!(diff <= parent_cl.0 + 1, "no older than the parent's");
                assert_ne!(sig, ours.1);
                assert_ne!(sig, parent_cl.1);
            }
            Op::SigEncoding => {
                assert!(evo::block_cbtx(&block).is_none(), "the payload does not decode");
                let (at, bits) = ENCODING_FLIP;
                let (new, old) = (&plan.txs[0].extra_payload, &generated.txs[0].extra_payload);
                let flipped: Vec<usize> = (0..new.len()).filter(|&i| new[i] != old[i]).collect();
                assert_eq!(flipped.len(), 1);
                let i = flipped[0];
                assert_eq!(&old[i - at..][..96], &ours.1[..]);
                assert_eq!(new[i] ^ old[i], bits);
            }
            Op::Height => {
                let c = evo::block_cbtx(&block).expect("a CbTx");
                assert_eq!(u32::from(c.height()), height + 1);
                assert_eq!(block_cl(&block), Some(ours));
            }
        }
    }
}

/// The family's S3 seeds (`diff_chain_evo_s3/<row>.prog`) on Core and the node.
#[cfg(feature = "sut")]
mod seeds {
    use std::path::PathBuf;

    use dash_oracle_sys::Pin;

    use super::*;
    use crate::chain::intent::Program;
    use crate::chain::run::{End, Mode, Run, Runner};

    fn seed(row: &str) -> Program {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/chain_seeds/diff_chain_evo_s3")
            .join(format!("{row}.prog"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Program::parse(&text).unwrap_or_else(|e| panic!("{row}: {e}"))
    }

    fn s3_runner(mode: Mode) -> Runner {
        let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3, mode).expect("a runner");
        runner.encoding = Encoding::Evo1;
        runner
    }

    fn run(runner: &mut Runner, program: &str) -> Run {
        let program = Program::parse(program).unwrap_or_else(|e| panic!("{program}: {e}"));
        runner.run(&program).expect("no shim fault")
    }

    /// `row`'s run, unless every op ran as the generator expected, alike on both sides, and
    /// `hit`.
    fn miss(row: &str, run: &Run, hit: bool) -> Option<String> {
        let clean = matches!(run.end, End::Done)
            && run.partial.is_empty()
            && run.census.unexpected.is_empty();
        (!clean || !hit).then(|| {
            format!(
                "{row}: {:?}, rows {:?}, avoided {:?}, rejects {:?}",
                run.end, run.census.rows, run.census.avoided, run.census.rejects
            )
        })
    }

    /// Each named row's seed and each operator's, on S3 on Core and the node: every op runs as
    /// the generator expected and every step is equal, the named row is reached, and each
    /// operator's block is refused with its reject at its own site.
    #[test]
    fn every_coinbase_cl_seed_reaches_its_row_on_both_sides() {
        if s3_world_after(0).is_none() {
            return;
        }
        let mut runner = s3_runner(Mode::Diff);
        let mut misses = Vec::new();
        for row in NAMED_ROWS {
            let run = runner.run(&seed(row)).expect("no shim fault");
            let hit = run.census.rows.get(row).is_some_and(|&n| n > 0);
            misses.extend(miss(row, &run, hit));
        }
        for op in OPS {
            let row = format!("evo.reject.{}", op.name());
            let run = runner.run(&seed(&row)).expect("no shim fault");
            let hit = run.census.inventory.get(op.occurrence()).is_some_and(|&n| n > 0);
            misses.extend(miss(&row, &run, hit));
        }
        assert!(misses.is_empty(), "{misses:#?}");
    }

    /// MGR DEC-3245 (1): after a restart, a block whose CbTx carries Core's best lock at height
    /// difference 0 takes Core's equal-best path, which returns before it reads the cache: the
    /// block is `evo.cbcl.equal_best` and no `evo.cbcl.restart_cold_cache`.
    #[test]
    fn an_equal_best_block_after_a_restart_reads_no_cold_cache() {
        if s3_world_after(0).is_none() {
            return;
        }
        let run = run(&mut s3_runner(Mode::Diff), "restart clean\ncl main@-0\nextend main 1");
        let hit = run.census.rows.contains_key(EQUAL_BEST);
        assert_eq!(miss(EQUAL_BEST, &run, hit), None);
        assert_eq!(run.census.rows.get(RESTART_COLD_CACHE), None, "{:?}", run.census.rows);
    }

    /// MGR DEC-3245 (2): a KILL that loses the block carrying a newer lock than its parent's
    /// moves the tip back across it, and is no `evo.cbcl.reorg_across`.
    #[test]
    fn a_kill_that_loses_a_locked_block_is_no_reorg_across() {
        if s3_world_after(0).is_none() {
            return;
        }
        let program = "extend main 1\ncl main@-0\nextend main 1\nrestart kill";
        let run = run(&mut s3_runner(Mode::Diff), program);
        let lost = run.census.rows.contains_key("kill_with_unflushed_entries");
        assert_eq!(miss("kill", &run, lost), None);
        assert_eq!(run.census.rows.get(REORG_ACROSS), None, "{:?}", run.census.rows);
    }

    /// MGR DEC-3126: a Core-only run of each named row's seed credits none of the family's rows.
    #[test]
    fn a_core_only_run_credits_no_coinbase_row() {
        if s3_world_after(0).is_none() {
            return;
        }
        let mut runner = s3_runner(Mode::CoreOnly);
        for row in NAMED_ROWS {
            let run = runner.run(&seed(row)).expect("no shim fault");
            assert!(matches!(run.end, End::Done), "{row}: {:?}", run.end);
            let credited: Vec<_> =
                NAMED_ROWS.iter().filter(|r| run.census.rows.contains_key(*r)).collect();
            assert!(credited.is_empty(), "{row}: {credited:?}");
        }
    }
}
