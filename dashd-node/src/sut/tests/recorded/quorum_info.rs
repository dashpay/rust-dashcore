//! `quorum info` of a quorum V has built is read from the published chain without a turn on V,
//! and answers what V does, also across a reorg of the block that mined the quorum.

use dash_primitives::BlockHeader;
use dash_types::Numeric as _;
use dashd_rpc::evo::{EvoError, NodeEvo as _};

use super::*;
use crate::rpc::ChainSlot;
use crate::rpc::cl_reads_tests::hold_v;
use crate::rpc::evo::quorum::published_info;

/// The node's chain slot over V, with V's quorum caches as step 7c sets them if `cached`.
fn slot(sut: &NodeSut, cached: bool) -> ChainSlot {
    let chain = sut.steps.chain().unwrap();
    let slot = ChainSlot::default();
    slot.attach(chain.handle(), chain.signals(), None, None, None);
    if cached {
        let facade = chain.facade().expect("a node with evo state");
        slot.set_quorum_cache(Arc::new(sut.params.chain.clone()), facade);
    }
    slot
}

/// `block` with a later time: another block on the same parent, with the same commitments.
fn twin(sut: &NodeSut, block: &dash_consensus::Block) -> Arc<dash_consensus::Block> {
    let raw = block.header().raw();
    let (version, prev, root) = (raw.version(), raw.prev_hash(), raw.merkle_root());
    let raw = BlockHeader::new(version, prev, root, raw.time() + 1, raw.bits(), 0);
    Arc::new(dash_consensus::Block::new(grind(&sut.params.chain, raw), block.txs().to_vec()))
}

#[test]
fn a_built_quorums_info_does_not_wait_for_v() {
    let run = Recording::open("feature_llmq_rotation");
    let dir = tempfile::tempdir().unwrap();
    let mut sut = run.node(dir.path(), &["-assumevalid=0"], ui());
    imported(&mut sut);
    for h in 1..run.blocks.len() {
        connect(&sut, &run, h);
    }
    let (on_v, published) = (slot(&sut, false), slot(&sut, true));
    let info =
        |slot: &ChainSlot, q: &QuorumInfo| slot.quorum_info(q.llmq_type.to_base(), q.base, true);
    let quorums = run.quorum_infos();
    let rotates = |q: &&QuorumInfo| {
        sut.params.chain.consensus.llmq(q.llmq_type).expect("a type of the chain").use_rotation
    };
    let (rotated, plain): (Vec<_>, Vec<_>) = quorums.iter().partition(rotates);
    assert!(!rotated.is_empty() && !plain.is_empty());

    for q in &plain {
        let expected = info(&on_v, q).unwrap();
        assert_eq!(expected.mined_block, q.mined);
        let release = hold_v(sut.chain().unwrap());
        let (done, answered) = std::sync::mpsc::channel();
        let answer = std::thread::scope(|scope| {
            scope.spawn(|| done.send(info(&published, q)).unwrap());
            let answer = answered.recv_timeout(std::time::Duration::from_secs(60));
            drop(release);
            answer
        });
        let answer = answer.expect("the read waited for V").unwrap();
        assert_eq!(format!("{answer:?}"), format!("{expected:?}"));
    }
    // The previous quorum of a rotated one is in V's stores.
    for q in &rotated {
        let expected = info(&on_v, q).unwrap();
        assert!(expected.prev_failures.is_some());
        assert!(published_info(&published, q.llmq_type.to_base(), &q.base).is_none());
        assert_eq!(format!("{:?}", info(&published, q).unwrap()), format!("{expected:?}"));
    }

    // What the cache can't answer gets V's errors.
    let (llmq_type, no_block) = (plain[0].llmq_type.to_base(), BlockHash::from([7; 32]));
    for slot in [&on_v, &published] {
        let error = |llmq_type, hash| slot.quorum_info(llmq_type, hash, true).unwrap_err();
        assert_eq!(error(250, plain[0].base), EvoError::InvalidQuorumType);
        assert_eq!(error(llmq_type, no_block), EvoError::QuorumNotFound);
        assert_eq!(error(llmq_type, run.blocks[0].hash()), EvoError::QuorumNotFound);
    }

    // The cache keeps a quorum whose mining block a reorg disconnected. As on V, an answer makes the
    // quorum the most recent one and a refused lookup doesn't: that decides what the cache keeps.
    let last = plain.last().unwrap();
    let cached = || published_info(&published, last.llmq_type.to_base(), &last.base).is_some();
    let chain = sut.chain().unwrap();
    let facade = sut.steps.chain().unwrap().facade().unwrap();
    let stamp = || facade.quorum_stamp(last.llmq_type, &last.base).expect("in the cache");
    info(&published, last).unwrap();
    let before = stamp();
    assert!(cached());
    assert!(stamp() > before);
    chain.invalidate_block(last.mined).recv().expect("V").expect("in the index");
    let before = stamp();
    assert!(!cached());
    assert_eq!(info(&published, last).unwrap_err(), EvoError::QuorumNotFound);
    assert_eq!(stamp(), before);
    // Another block at the mining block's height, which mines the same commitment.
    let mined = run.blocks.iter().find(|b| b.hash() == last.mined).unwrap();
    let twin = twin(&sut, mined);
    let r = chain.process_block(Arc::clone(&twin), true, None, true).recv().expect("V");
    assert!(r.accepted && r.state.is_valid(), "{}", r.state);
    assert_eq!(view_tip(&sut), twin.hash());
    let before = stamp();
    assert!(!cached());
    assert_eq!(stamp(), before);
    chain.invalidate_block(twin.hash()).recv().expect("V").expect("in the index");
    chain.reconsider_block(last.mined, false).recv().expect("V").expect("in the index");
    assert!(cached());

    published.detach();
    assert!(!cached() && !published.has_quorum_cache());
    assert_eq!(info(&published, last).unwrap_err(), EvoError::Unavailable);
}
