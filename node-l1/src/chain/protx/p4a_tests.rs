//! W-P4a (O2b-5 §6.1): `evo.protx.two_reg_one_block` on S3, a seed with no reopen. Its second
//! block holds two registrations in descending txid order. Core gives them internal ids in block
//! order, the planted node in txid order, so the input diverges at that block on its C record's
//! `mnl`. Before the catch, a planted node stepped through the same ops shows the txid order: a
//! plant the node never arms fails as "plant not live", never as a missed catch.

use dash_oracle_sys::{ChainOp, Pin};

use crate::Divergence;
use crate::chain::build::BlockPlan;
use crate::chain::core::Schedule;
use crate::chain::diff::Diff;
use crate::chain::intent::{Encoding, Program};
use crate::chain::run::{ChainPlant, End, Mode, Run, Runner};

const WITNESS: &str =
    include_str!("../../../tests/chain_seeds/diff_chain_evo_s3/evo.protx.two_reg_one_block.prog");

fn run(mode: Mode, plant: ChainPlant) -> Run {
    let mut runner = Runner::with_plant(Pin::V24_0, Schedule::S3, mode, plant).expect("a session");
    runner.encoding = Encoding::Evo1;
    runner.trace(true);
    let run = runner.run(&Program::parse(WITNESS).expect("parses")).expect("the shim");
    assert!(run.partial.is_empty(), "no partial refusal: {:?}", run.partial);
    assert_eq!(run.end.discard(), None, "no tie discard: {:?}", run.end);
    run
}

/// The registrations' block, stepped on a node with `plant` after the blocks before it: its two
/// registrations' txids (internal bytes) in block order, and in the order of the internal ids
/// the node gave them.
fn registration_ids(plant: ChainPlant) -> ([[u8; 32]; 2], [[u8; 32]; 2]) {
    let ops: Vec<ChainOp> =
        run(Mode::CoreOnly, ChainPlant::None).trace.into_iter().map(|t| t.op).collect();
    assert_eq!(ops.len(), 3, "three blocks: {ops:?}");
    let mut node = Diff::start(Pin::V24_0, Schedule::S3, plant).expect("the node");
    node.reset().expect("a reset");
    node.begin(node.side().default_clock()).expect("the image");
    for op in &ops[..2] {
        node.step(op).expect("served");
    }
    let ChainOp::Block(bytes) = &ops[1] else {
        panic!("a block: {:?}", ops[1])
    };
    let txs = BlockPlan::from_block(bytes).expect("decodes").txs;
    let block = [txs[1].txid(), txs[2].txid()];
    let list = node.side().tip_list().expect("the node's list");
    let last = u64::from(list.total_registered());
    let pro_tx = |id: u64| *list.get_by_internal_id(id).expect("registered").pro_tx_hash.as_bytes();
    (block, [pro_tx(last - 2), pro_tx(last - 1)])
}

/// Unplanted, the node gives the block's registrations ids in block order, which is not txid
/// order, and the input runs `Done`.
#[test]
fn w_p4a_unplanted() {
    let (block, ids) = registration_ids(ChainPlant::None);
    assert!(block[0] > block[1], "the block's registrations are in descending txid order");
    assert_eq!(ids, block, "block order");
    let run = run(Mode::Diff, ChainPlant::None);
    assert!(matches!(run.end, End::Done), "{:?}", run.end);
}

/// Planted, the node gives them ids in txid order (the plant is live), and the input diverges at
/// the registrations' block on its records.
#[test]
fn w_p4a_planted() {
    let (block, ids) = registration_ids(ChainPlant::P4a);
    assert_eq!(ids, [block[1], block[0]], "plant not live: the node kept block order");
    let run = run(Mode::Diff, ChainPlant::P4a);
    assert_eq!(
        run.end,
        End::Diverged(Divergence {
            field: "records"
        })
    );
    assert_eq!(
        run.kinds,
        ["restore", "block", "block"],
        "the divergence is at the registrations' block"
    );
}
