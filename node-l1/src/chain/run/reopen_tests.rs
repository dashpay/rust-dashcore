//! DESIGN-O2b-5 §1.0's reopen guard (DEC-1666) [OPUS-ONLY] at the runner: a test of a row that
//! puts a RESTART or KILL after an in-session ProTx op turns the guard off for its own runs
//! ([`Runner::without_reopen_guard`]); every other run keeps it.

use dash_oracle_sys::Pin;

use super::{End, Mode, Run, Runner};
use crate::chain::build::{BlockPlan, TxPlan, VERSION_BITS_TOP};
use crate::chain::core::Schedule;
use crate::chain::credit::tests::pair::mine_with;
use crate::chain::evo;
use crate::chain::evo_image::{LoadError, load_cut};
use crate::chain::intent::{Encoding, Intent, Program};
use crate::chain::protx::{
    Collateral, Reg, collateral_spend, fee_coin, fresh_operator, pool_collateral, pro_reg,
    pro_up_reg, pro_up_rev, pro_up_serv, session_of, track_collaterals,
};
use crate::chain::reopen::{KILL_AFTER, RESTART_CLEAN_AFTER};
use crate::chain::world::{Coin, Outpoint, World};

/// A block of `body` on `w`'s tip, sealed and recorded as the generator records one, its session
/// collaterals tracked; the tip moves to it. Its bytes.
fn mine(w: &mut World, body: Vec<TxPlan>) -> Vec<u8> {
    let (id, bytes) = mine_with(w, w.tip, body, None, true, VERSION_BITS_TOP);
    let plan = BlockPlan::from_block(&bytes).expect("its plan");
    let built = w.blocks[id].built.clone().expect("its bytes");
    let mut creates = std::mem::take(&mut w.blocks[id].creates);
    track_collaterals(w, &plan, &built, w.blocks[id].height, &mut creates);
    w.blocks[id].creates = creates;
    w.tip = id;
    bytes
}

/// A pool coin `pick` finds at `w`'s tip, not in `taken`, then added to it.
fn take(
    w: &World,
    taken: &mut Vec<Outpoint>,
    pick: impl Fn(&World, usize, u32, &[Outpoint]) -> Option<Coin>,
) -> Coin {
    let height = w.blocks[w.tip].height + 1;
    let coin = pick(w, w.tip, height, taken).expect("a coin");
    taken.push(coin.outpoint);
    coin
}

/// The ProTx op kinds of MGR DEC-3123's O3 seeds, one block each on S3's tip, as A's builders
/// make them valid: session masternodes 0 and 1 registered, a `ProUpReg` of 0 with a new
/// operator key, a `ProUpServ` of 0 under it, a `ProUpRev` of 1, and the spend of 0's
/// collateral (a plain transaction, not a ProTx). `None` without the images.
fn protx_blocks() -> Option<Vec<Vec<u8>>> {
    let img = match load_cut(Schedule::S3.name()) {
        Ok(img) => img,
        Err(LoadError::MissingDefault(_)) => return None,
        Err(e) => panic!("S3: {e}"),
    };
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let mut blocks = Vec::new();
    for kind in 0..5 {
        let parent = w.tip;
        let height = w.blocks[parent].height + 1;
        let list = evo::state(&mut w, parent).expect("the tip's state").list.clone();
        let mn = |n| {
            let dmn = list.iter().find(|d| session_of(d) == Some(n)).expect("the masternode");
            *dmn.pro_tx_hash.as_bytes()
        };
        let mut taken = Vec::new();
        let body = match kind {
            0 => (0..2)
                .map(|n| {
                    let collateral = take(&w, &mut taken, |w, p, h, t| {
                        pool_collateral(w, p, h, &list, false, t)
                    });
                    let reg = Reg {
                        collateral: Collateral::Internal(collateral),
                        evo: false,
                        empty: false,
                        operator_reward: 0,
                    };
                    pro_reg(&w, height, n, &reg, &take(&w, &mut taken, fee_coin))
                })
                .collect(),
            1 => {
                let key = fresh_operator(&list, &[]);
                vec![pro_up_reg(&w, height, &list, mn(0), key, &take(&w, &mut taken, fee_coin))]
            }
            2 => vec![pro_up_serv(&w, height, &list, mn(0), &take(&w, &mut taken, fee_coin))],
            3 => vec![pro_up_rev(&w, height, &list, mn(1), &take(&w, &mut taken, fee_coin))],
            _ => {
                let fee = take(&w, &mut taken, fee_coin);
                vec![collateral_spend(&w, parent, &list, mn(0), None, &fee)]
            }
        };
        let body: Result<Vec<_>, _> = body.into_iter().collect();
        blocks.push(mine(&mut w, body.unwrap_or_else(|e| panic!("op kind {kind}: {e}"))));
    }
    Some(blocks)
}

/// A restart (`k`: 0 clean, 1 KILL), then each of `blocks` followed by one.
fn interleaved(blocks: &[Vec<u8>], k: u8) -> Program {
    let mut intents = vec![Intent::Restart(k)];
    for block in blocks {
        intents.extend([Intent::Raw(block.clone()), Intent::Restart(k)]);
    }
    Program {
        old: false,
        w_hold: false,
        intents,
    }
}

fn s3_runner(mode: Mode) -> Runner {
    let mut runner = Runner::with_mode(Pin::V24_0, Schedule::S3, mode).expect("a runner");
    runner.encoding = Encoding::Evo1;
    runner
}

fn restarts(run: &Run) -> usize {
    run.kinds.iter().filter(|&&k| k == "restart").count()
}

fn clean(run: &Run) -> bool {
    matches!(run.end, End::Done) && run.partial.is_empty() && run.census.unexpected.is_empty()
}

/// §5.2 5c [OPUS-ONLY] [SOL-EXCLUDED]: with the guard off for this test, a clean restart and a
/// KILL after an in-session registration run on Core and the node alike, every plane equal
/// after each reopen (post `mnl` included, under the reopen rule). With the guard on, the same
/// input drops the restart.
#[test]
fn restarts_after_an_in_session_protx_op_run_alike_on_both_sides() {
    let Some(blocks) = protx_blocks() else {
        return;
    };
    let program = |k| Program {
        old: false,
        w_hold: false,
        intents: vec![Intent::Raw(blocks[0].clone()), Intent::Restart(k)],
    };
    let mut runner = s3_runner(Mode::Diff);
    for k in [0, 1] {
        let guarded = runner.run(&program(k)).expect("no shim fault");
        assert!(clean(&guarded), "guard on, restart {k}: {:?}", guarded.end);
        assert_eq!(restarts(&guarded), 0, "guard on, restart {k}: {:?}", guarded.kinds);
        assert_eq!(guarded.census.avoided.get("reopen_guard"), Some(&1));
    }
    runner.without_reopen_guard();
    for k in [0, 1] {
        let run = runner.run(&program(k)).expect("no shim fault");
        assert!(
            clean(&run),
            "guard off, restart {k}: {:?}, rejects {:?}",
            run.end,
            run.census.rejects
        );
        assert_eq!(run.kinds, ["restore", "block", "restart"], "guard off, restart {k}");
        assert_eq!(run.census.avoided.get("reopen_guard"), None);
        assert!(run.census.rejects.is_empty(), "{:?}", run.census.rejects);
    }
}

/// MGR DEC-3123 O3 [OPUS-ONLY] [SOL-EXCLUDED]: with the guard off, a clean restart and a KILL
/// after each op kind's block run alike on both sides. The first block's registrations set the
/// row's latch (a block carrying a ProTx, types 1-4), so each restart after a block credits its
/// row, `evo.protx.restart_clean_after` or `evo.protx.kill_after`: five in all. The last of them
/// (the sixth restart) follows the collateral spend, a type-0 transaction the latch does not
/// read: it shows that a restart after a spend runs alike and credits through the earlier
/// registrations, not that a spend alone sets the latch. The restart before any ProTx block
/// credits nothing, and neither does a Core-only run.
#[test]
fn a_restart_after_each_protx_op_kind_credits_its_row_on_both_sides() {
    let Some(blocks) = protx_blocks() else {
        return;
    };
    let after = blocks.len() as u64;
    let mut runner = s3_runner(Mode::Diff);
    runner.without_reopen_guard();
    for (k, row, other) in
        [(0, RESTART_CLEAN_AFTER, KILL_AFTER), (1, KILL_AFTER, RESTART_CLEAN_AFTER)]
    {
        let run = runner.run(&interleaved(&blocks, k)).expect("no shim fault");
        assert!(clean(&run), "restart {k}: {:?}, rejects {:?}", run.end, run.census.rejects);
        assert_eq!(restarts(&run), blocks.len() + 1, "restart {k}: {:?}", run.kinds);
        assert_eq!(run.census.rows.get(row), Some(&after), "restart {k}: {:?}", run.census.rows);
        assert_eq!(run.census.rows.get(other), None, "restart {k}");
    }
    drop(runner);
    let mut core_only = s3_runner(Mode::CoreOnly);
    core_only.without_reopen_guard();
    for k in [0, 1] {
        let run = core_only.run(&interleaved(&blocks, k)).expect("no shim fault");
        assert!(matches!(run.end, End::Done), "Core only, restart {k}: {:?}", run.end);
        assert_eq!(restarts(&run), blocks.len() + 1, "Core only, restart {k}");
        for row in [RESTART_CLEAN_AFTER, KILL_AFTER] {
            assert_eq!(run.census.rows.get(row), None, "Core only, restart {k}");
        }
    }
}
