//! CH8-2: the RPC chainman's `prune_tip` (BL-733) on the production composition. Each start
//! takes the parsed value directly. Every history here is clean.

use dashd_rpc::blockchain::NodeChain as _;

use super::ch8_1::{mine, next_start};
use super::*;
use crate::init::flags::Prune;

/// The RPC chainman's `prune_tip` over `sut`'s V.
fn prune_tip(sut: &NodeSut) -> Option<i32> {
    let slot = crate::rpc::ChainSlot::default();
    slot.attach(sut.chain().unwrap(), sut.steps.chain().unwrap().signals(), None, None, None);
    let tip = slot.chainman().expect("attached").prune_tip();
    slot.detach();
    tip
}

// Core: v24.0.2 src/rpc/blockchain.cpp:520 (getblockfrompeer)
/// In prune mode `prune_tip` is the active tip's height, and with `-prune` off it is `None`.
#[test]
fn prune_tip_is_the_active_height_in_prune_mode_only() {
    let dir = tempfile::tempdir().unwrap();
    let (ui, _) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = ["-regtest", "-printtoconsole=0", "-noconsensusxcheck"];
    let mut sut = NodeSut::unopened(dir.path(), &argv, MOCKTIME, ui, coins).expect("accepted");
    next_start(&mut sut, Prune::Manual);
    sut.open();
    loaded(&sut);
    assert_eq!(prune_tip(&sut), Some(0));
    mine(&sut, 3);
    assert_eq!(prune_tip(&sut), Some(3));

    sut.teardown(Teardown::Clean);
    next_start(&mut sut, Prune::Off);
    sut.open();
    loaded(&sut);
    assert_eq!(prune_tip(&sut), None);
}
