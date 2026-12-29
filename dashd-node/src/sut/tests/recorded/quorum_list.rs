//! `quorum list` on the recorded `feature_llmq_simplepose.py` chain, whose 34 quorums are of
//! three types: its turns on V, and a block that leaves the chain between two of them.

use std::cell::RefCell;
use std::rc::Rc;

use dash_params::LlmqType;
use dashd_rpc::evo::NodeEvo as _;

use super::*;
use crate::rpc::ChainSlot;
use crate::rpc::evo::quorum::{BEFORE_TURN, QUORUMS_PER_TURN};

/// A type's name and its quorums' hashes.
type List = (String, Vec<BlockHash>);

/// A turn's type and, where it builds, how many quorums were left to build.
type Turn = (LlmqType, Option<usize>);

/// The lists of `quorum list 100` while the tip leaves the chain before the scan's second turn,
/// and the turns after the first.
fn list_as_the_tip_leaves(sut: &NodeSut, slot: &ChainSlot) -> (Vec<List>, Vec<Turn>) {
    let turns = Rc::new(RefCell::new(Vec::new()));
    let (seen, chain, tip) = (Rc::clone(&turns), sut.chain().unwrap().clone(), view_tip(sut));
    BEFORE_TURN.set(Some(Box::new(move |llmq_type, unbuilt| {
        if seen.borrow().is_empty() {
            assert_eq!(chain.invalidate_block(tip).recv(), Ok(Ok(())));
        }
        seen.borrow_mut().push((llmq_type, unbuilt));
    })));
    let lists = slot.quorum_list(Some(100)).unwrap();
    BEFORE_TURN.set(None);
    eprintln!("turns: {:?}", turns.borrow());
    (lists.into_iter().map(|l| (l.type_name, l.quorums)).collect(), turns.take())
}

/// A scan starts again from the new tip once a block has left the chain between two of its turns,
/// whether the turn builds quorums or reads older ones. It takes the quorums to build a few a
/// turn, a later scan builds none, and the lists are those of dashd's `quorum info`.
#[test]
fn quorum_list_builds_a_few_a_turn_and_starts_again_after_a_reorg() {
    let run = Recording::open(SIMPLEPOSE);
    let dir = tempfile::tempdir().unwrap();
    let sut = run.node(dir.path(), &[], ui());
    for h in 1..run.blocks.len() {
        connect(&sut, &run, h);
    }
    let chain = sut.steps.chain().unwrap();
    let slot = ChainSlot::default();
    slot.attach(chain.handle(), chain.signals(), None, None, None);
    let assert_dashds = |lists: &[List], left: usize| {
        let gone = &run.blocks[run.blocks.len() - left..];
        let mut infos = run.quorum_infos();
        infos.retain(|q| gone.iter().all(|b| b.hash() != q.mined));
        for (name, quorums) in lists {
            let mined = infos.iter().filter(|q| q.llmq_type.to_string() == *name);
            let mut want: Vec<_> = mined.map(|q| q.base).collect();
            let mut got = quorums.clone();
            want.sort();
            got.sort();
            assert_eq!(got, want, "{name}");
        }
        assert_eq!(lists.iter().map(|(_, l)| l.len()).sum::<usize>(), infos.len());
    };

    let (lists, turns) = list_as_the_tip_leaves(&sut, &slot);
    assert_dashds(&lists, 1);
    assert_eq!(turns[0], turns[1], "from the start again");
    let builds: Vec<_> = turns[1..].iter().filter_map(|(t, n)| Some((*t, (*n)?))).collect();
    for pair in builds.windows(2) {
        let ((of, n), next) = (pair[0], pair[1]);
        match n {
            0 => assert!(next.1 > 0 && next.0 != of, "a turn with nothing to build"),
            n => assert_eq!(next, (of, n.saturating_sub(QUORUMS_PER_TURN))),
        }
    }
    assert_eq!(builds.last().unwrap().1, 0, "the last type's scan finds its quorums built");
    assert!(builds.iter().any(|(_, n)| *n > QUORUMS_PER_TURN), "a type of several turns");

    let (lists, turns) = list_as_the_tip_leaves(&sut, &slot);
    assert_dashds(&lists, 2);
    assert!(turns.iter().all(|(_, unbuilt)| unbuilt.is_none()), "every quorum is built");
    assert_eq!(turns[0], turns[1], "from the start again");
}
