//! `setnetworkactive` makes Core's unforced `mn_sync->Reset()` on a change of the value.
// Core: v24.0.7 src/rpc/net.cpp:933; src/net.cpp:3922-3942, :3961; src/masternode/sync.cpp:27-44

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dash_clock::MockClock;
use dashd_masternode::sync::{
    BlockRef, MASTERNODE_SYNC_BLOCKCHAIN, MasternodeSync, NodeSyncNotifier,
};
use dashd_rpc::peers::NodeNet;

use super::{ChainSlot, NetSlot, SyncSlot, command_table};
use crate::scheduler::Scheduler;
use crate::shutdown::ShutdownState;

const T0: i64 = 1_700_000_000;

struct Resets(Arc<AtomicUsize>);

impl NodeSyncNotifier for Resets {
    fn sync_reset(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn sync_finished(&self) {}
}

/// A toggle resets a synced `mn_sync` once the last tip is 900 s old, and notifies; under 900 s,
/// or for an unchanged value, nothing happens. The start-up `-networkactive` call goes to the
/// core alone (Core passes no `mn_sync`), so it resets nothing. The command table binds the
/// sync slot to the network slot.
#[test]
fn setnetworkactive_resets_mn_sync_on_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let argv = ["-connect=0", "-dnsseed=0", "-fixedseeds=0", "-listen=0"];
    let node = crate::p2p::amb::node(dir.path(), &argv);
    let slot = Arc::new(NetSlot::default());
    *slot.slot() = node.rpc_net().slot().clone();
    let clock = Arc::new(MockClock::at(T0));
    let count = Arc::new(AtomicUsize::new(0));
    let sync = Arc::new(MasternodeSync::new(
        Arc::clone(&clock) as _,
        Box::new(Resets(Arc::clone(&count))),
    ));
    let syncs = Arc::new(SyncSlot::default());
    syncs.attach(&sync);
    let (logger, _) = crate::init::test_logger();
    let scheduler = Scheduler::new();
    let _table = command_table(
        &crate::chain::tests::regtest(),
        &logger,
        &Arc::new(ShutdownState::new()),
        &Arc::new(MockClock::new()),
        (true, &scheduler),
        &Arc::new(ChainSlot::default()),
        &slot,
        &syncs,
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    assert!(Arc::ptr_eq(slot.sync.get().expect("bound"), &syncs));
    let finish = || {
        sync.switch_to_next_asset();
        sync.switch_to_next_asset();
        assert!(sync.is_synced());
    };
    let resets = || count.load(Ordering::SeqCst);
    let core = slot.core().expect("attached");
    let net: &dyn NodeNet = &*slot;
    finish();

    assert_eq!(net.set_network_active(true), Some(true), "unchanged");
    assert!(sync.is_synced());

    core.set_network_active(false);
    assert!(!core.network_active(), "the start-up call's route");
    core.set_network_active(true);
    assert!(sync.is_synced());
    assert_eq!(resets(), 0);

    let tip = BlockRef {
        height: 1,
        hash: [1; 32],
    };
    sync.updated_block_tip(Some(tip), tip, false);
    clock.set_mocktime(T0 + 899);
    assert_eq!(net.set_network_active(false), Some(false));
    assert_eq!(net.set_network_active(true), Some(true));
    assert!(sync.is_synced(), "under 900 s");
    assert_eq!(resets(), 0);

    clock.set_mocktime(T0 + 900);
    assert_eq!(net.set_network_active(false), Some(false));
    assert_eq!(sync.asset_id(), MASTERNODE_SYNC_BLOCKCHAIN);
    assert_eq!(resets(), 1);

    finish();
    assert_eq!(net.set_network_active(false), Some(false), "unchanged");
    assert!(sync.is_synced());
    assert_eq!(resets(), 1);
    assert_eq!(net.set_network_active(true), Some(true));
    assert_eq!(sync.asset_id(), MASTERNODE_SYNC_BLOCKCHAIN);
    assert_eq!(resets(), 2);
    slot.detach();
}
