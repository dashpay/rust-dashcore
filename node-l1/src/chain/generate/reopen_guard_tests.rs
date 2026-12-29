//! DESIGN-O2b-5 §1.0's reopen guard (DEC-1666) [OPUS-ONLY]: on an evo schedule the generator
//! drops a RESTART or KILL after an op whose block carries a ProTx. Before the ProTx operators
//! exist, the ProTx reaches a generated input as a raw block.

use dash_oracle_sys::ChainOp;

use super::{Gen, carries_protx};
use crate::chain::build::{BlockPlan, TxPlan, coinbase};
use crate::chain::census::Census;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::intent::{Encoding, Intent, Program};
use crate::chain::world::World;

/// S3's cut, `None` when the images are not present.
#[allow(clippy::print_stdout)]
fn s3() -> Option<EvoImage> {
    match load_cut(Schedule::S3.name()) {
        Ok(img) => Some(img),
        Err(LoadError::MissingDefault(path)) => {
            println!("evo-v24 images not present at {}: skipped", path.display());
            None
        }
        Err(LoadError::Invalid(msg)) => panic!("load_cut(S3) failed: {msg}"),
    }
}

/// A block on `w`'s tip whose second transaction is a ProRegTx (type 1, version 3): what the
/// guard reads is the type, so its payload is a stand-in.
fn protx_block(w: &World) -> Vec<u8> {
    let tip = &w.blocks[w.tip];
    let mut reg = TxPlan::simple(Vec::new(), vec![(0, vec![0x6a])]);
    (reg.version, reg.tx_type, reg.extra_payload) = (3, 1, vec![0x02; 8]);
    let plan = BlockPlan {
        prev: tip.hash,
        version: 0x2000_0000,
        time: tip.time + 1,
        bits: crate::chain::build::REGTEST_BITS,
        txs: vec![coinbase(tip.height + 1, 0, 1), reg],
        merkle_override: None,
    };
    plan.build().bytes
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The ops `intents` plan on S3's cut, with the census.
fn plan(img: &EvoImage, g: Gen, intents: &[Intent]) -> (Vec<ChainOp>, Census) {
    let mut w = img.world(Schedule::S3);
    w.loaded();
    let mut g = g;
    let mut census = Census::default();
    let mut ops = Vec::new();
    for intent in intents {
        ops.extend(g.resolve(&mut w, intent, &mut census).into_iter().map(|p| p.op));
    }
    (ops, census)
}

fn s3_gen(img: &EvoImage) -> Gen {
    let era = img.require_s3_era().expect("S3's era");
    Gen::for_schedule(Encoding::Evo1, Schedule::S3, Some(era))
}

fn avoided(census: &Census) -> u64 {
    census.avoided.get("reopen_guard").copied().unwrap_or(0)
}

fn restarts_after_protx(ops: &[ChainOp]) -> usize {
    ops.iter()
        .skip_while(|op| !carries_protx(op))
        .filter(|op| matches!(op, ChainOp::Restart(_)))
        .count()
}

/// §5.2 5c: with the reopen guard on, no generated S3 input has a RESTART or KILL after an
/// in-session ProTx op. Each generated program gets a raw ProTx block and a clean and a KILL
/// restart after it; the guard drops them, and a restart before the ProTx stays.
#[test]
fn no_generated_s3_input_restarts_after_an_in_session_protx_op() {
    let Some(img) = s3() else {
        return;
    };
    let reg = protx_block(&img.world(Schedule::S3));
    assert!(carries_protx(&ChainOp::Block(reg.clone())), "the stand-in carries a ProTx");

    let control = [Intent::Restart(0), Intent::Raw(reg.clone()), Intent::Restart(0)];
    let (ops, census) = plan(&img, s3_gen(&img), &control);
    let first = ops.iter().position(carries_protx).expect("the ProTx block is sent");
    assert!(
        ops[..first].iter().any(|op| matches!(op, ChainOp::Restart(_))),
        "the restart before the ProTx stays: {ops:?}"
    );
    assert_eq!(restarts_after_protx(&ops), 0, "{ops:?}");
    assert_eq!(avoided(&census), 1);

    let mut seed = 0x05c0_6e0a_u64;
    let mut dropped = 0;
    for _ in 0..64 {
        let bytes: Vec<u8> = (0..48).map(|_| splitmix(&mut seed) as u8).collect();
        let mut intents = Program::decode(&bytes, Encoding::Evo1).intents;
        intents.retain(|i| !matches!(i, Intent::Raw(_)));
        let at = (splitmix(&mut seed) as usize) % (intents.len() + 1);
        let tail = [Intent::Raw(reg.clone()), Intent::Restart(0), Intent::Restart(1)];
        intents.splice(at..at, tail);
        let (ops, census) = plan(&img, s3_gen(&img), &intents);
        assert!(ops.iter().any(carries_protx), "the ProTx block is sent");
        assert_eq!(restarts_after_protx(&ops), 0, "a restart after the ProTx: {intents:?}");
        dropped += avoided(&census);
    }
    assert!(dropped >= 128, "the guard dropped {dropped} restarts");
}

/// The guard keys on the ProTx, not on any block: Extend, RESTART, the ProTx block, RESTART
/// keeps the first restart and drops the second.
#[test]
fn a_restart_after_a_plain_block_stays_and_one_after_the_protx_drops() {
    let Some(img) = s3() else {
        return;
    };
    let reg = protx_block(&img.world(Schedule::S3));
    let extend = Intent::Extend {
        branch: 0,
        n: 1,
        flags: 0,
    };
    let intents = [extend, Intent::Restart(0), Intent::Raw(reg), Intent::Restart(0)];
    let (ops, census) = plan(&img, s3_gen(&img), &intents);
    let block = ops.iter().position(|op| matches!(op, ChainOp::Block(_))).expect("a block");
    let protx = ops.iter().position(carries_protx).expect("the ProTx block is sent");
    let restarts: Vec<usize> =
        (0..ops.len()).filter(|&i| matches!(ops[i], ChainOp::Restart(_))).collect();
    assert_eq!(restarts.len(), 1, "{ops:?}");
    assert!(block < restarts[0] && restarts[0] < protx, "{ops:?}");
    assert_eq!(avoided(&census), 1);
}

/// A transaction of type 1 below version 3 is no ProTx to Core, and a proposal changes no
/// state: neither turns the guard on.
#[test]
fn only_a_delivered_special_protx_turns_the_guard_on() {
    let Some(img) = s3() else {
        return;
    };
    let w = img.world(Schedule::S3);
    let reg = protx_block(&w);
    assert!(!carries_protx(&ChainOp::Proposal(reg.clone())), "a proposal");
    let mut plan = BlockPlan::from_block(&reg).expect("a block");
    plan.txs[1].version = 2;
    assert!(!carries_protx(&ChainOp::Block(plan.build().bytes)), "a version-2 transaction");
}

/// The test-only switch: with the guard off, the same input restarts after the ProTx, clean
/// and KILL alike.
#[test]
fn the_switch_turns_the_reopen_guard_off_for_a_test() {
    let Some(img) = s3() else {
        return;
    };
    let reg = protx_block(&img.world(Schedule::S3));
    let intents = [Intent::Raw(reg), Intent::Restart(0), Intent::Restart(1)];
    let (ops, census) = plan(&img, s3_gen(&img).without_reopen_guard(), &intents);
    assert_eq!(restarts_after_protx(&ops), 2, "{ops:?}");
    assert_eq!(avoided(&census), 0);
}

/// The guard reads only evo schedules: S0 restarts after the same raw block.
#[test]
fn the_reopen_guard_is_off_before_the_evo_schedules() {
    let mut w = Schedule::S0.world();
    w.loaded();
    let reg = protx_block(&w);
    let mut g = Gen::for_schedule(Encoding::V2, Schedule::S0, None);
    let mut census = Census::default();
    let mut ops = Vec::new();
    for intent in [Intent::Raw(reg), Intent::Restart(0)] {
        ops.extend(g.resolve(&mut w, &intent, &mut census).into_iter().map(|p| p.op));
    }
    assert_eq!(restarts_after_protx(&ops), 1, "{ops:?}");
}
