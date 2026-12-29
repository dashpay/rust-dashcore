//! ChainLocks on the live seam (SB15 §2.8, S4-3b-2): a running client with masternodes on, whose
//! CL manager binds the owner's link and runs step 7 on the header task, through the client's own
//! wiring. Only the owner seam's verify step is replaced: every lock verifies, with a quorum
//! verified from the testnet capture.
//!
//! The fixture: A1…A6 on genesis, and B3, B4 on A2, with less work. The lock is on B4, so it
//! also locks B3, and A3 is the root of the branch it conflicts with.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use dash_chain::Status;
use dash_evo::llmq::VerifiedQuorum;
use dash_mnlist::{CaptureRig, VerifiedChainLock};
use dash_params::ChainOption;
use dashcore::bls_sig_utils::BLSSignature;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::hash_types::ChainLockHash;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use key_wallet_manager::WalletInterface;

use super::client_rig::{mn_config, peer, Book, ClientRig, Recording, WALLET};
use super::*;
use crate::bridge::headers::block_hash_to_base;
use crate::bridge::messages::clsig_from_base;
use crate::client::chain::driver::MnProbe;
use crate::client::chain::mn_owner::{MnInput, MnPayload, MnReply};
use crate::client::chain::pump::Outcome;
use crate::client::chain_mode::{ChainMode, ChainRun};
use crate::client::event_handler::resync_chain_lock;
use crate::error::{SpvError, SyncError};
use crate::storage::{FilterStorage, MetadataStorage, StorageManager};
use crate::sync::{SyncEvent, SyncState, BEST_CHAINLOCK_METADATA_STORAGE_KEY};

const WAIT: Duration = Duration::from_secs(60);

/// A quorum the capture's engine verified a real ChainLock with.
fn quorum() -> VerifiedQuorum {
    static QUORUM: OnceLock<VerifiedQuorum> = OnceLock::new();
    QUORUM
        .get_or_init(|| {
            let mut rig = CaptureRig::testnet(1_574_496);
            rig.advance(1_574_508);
            rig.chain.set_tip(1_574_520);
            let cl = rig.chainlock(1_574_516).expect("captured");
            let CaptureRig {
                engine,
                chain,
                config,
            } = &mut rig;
            engine.tip_changed(chain, config).expect("the rig's chain reads");
            engine.verify_chainlock(&cl, chain, config).expect("verifies").quorum
        })
        .clone()
}

fn base(hash: dashcore::BlockHash) -> BlockHash {
    block_hash_to_base(&hash)
}

async fn chain<T>(r: &ClientRig, f: impl FnOnce(&ChainRun) -> T) -> T {
    let sync_loop = r.client.sync_loop.lock().await;
    match &sync_loop.as_ref().expect("running").chain {
        ChainMode::Chain(run) => f(run),
        ChainMode::Headers(_) => panic!("a running client follows the chain"),
    }
}

/// Every lock the owner seam checks verifies, at its own height and block.
fn verify_all(r: &ClientRig) -> Arc<MnProbe> {
    verify_all_but(r, None)
}

/// [`verify_all`], except a lock at `unverified`, which takes the owner's own check.
fn verify_all_but(r: &ClientRig, unverified: Option<u32>) -> Arc<MnProbe> {
    let probe = r.client.mn_probe.clone();
    *probe.verifies.0.lock() = Some(Box::new(move |cl| {
        let lock = clsig_from_base(cl).expect("bridges");
        if Some(lock.block_height) == unverified {
            return None;
        }
        Some(VerifiedChainLock {
            height: i32::try_from(lock.block_height).expect("a height"),
            block_hash: base(lock.block_hash),
            quorum: quorum(),
        })
    }));
    probe
}

/// Each step 7's height, and whether a peer is named.
fn step7(probe: &MnProbe) -> Vec<(u32, bool)> {
    probe.step7.lock().iter().map(|(h, peer)| (*h, peer.is_some())).collect()
}

/// The masternodes manager reported the owner linked.
async fn ready(r: &mut ClientRig) {
    r.event(|e| matches!(e, SyncEvent::MasternodeStateUpdated { .. }).then_some(())).await;
}

async fn eventually(mut f: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !f().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("within the test's bound");
}

struct Fork {
    a: Vec<dashcore::BlockHash>,
    b: Vec<dashcore::BlockHash>,
}

fn fork(r: &ClientRig) -> Fork {
    let a = r.peer.mine(r.genesis, 6, 1, &r.script, &[]);
    let b = r.peer.mine(a[1], 2, 2, &r.script, &[]);
    Fork {
        a,
        b,
    }
}

/// The lock on `block` at `height`.
fn lock_on(height: u32, block: dashcore::BlockHash) -> ChainLock {
    ChainLock {
        block_height: height,
        block_hash: block,
        signature: BLSSignature::from([0; 96]),
    }
}

/// `h`'s status in the published chain; `None` while the chain does not hold it.
async fn status(r: &ClientRig, h: dashcore::BlockHash) -> Option<Status> {
    chain(r, |run| {
        let SourceState::Live {
            reader,
            ..
        } = run.host.source().borrow().state.clone()
        else {
            panic!("not live");
        };
        let id = reader.try_lookup(&base(h)).unwrap()?;
        Some(reader.try_entry(id).unwrap().expect("stored").status)
    })
    .await
}

async fn conflicting(r: &ClientRig, h: dashcore::BlockHash) -> bool {
    status(r, h).await.is_some_and(|s| s.has(Status::CONFLICT_CHAINLOCK))
}

async fn tip(r: &ClientRig) -> BlockHash {
    chain(r, |run| run.host.pinned().expect("live").snap.tip.tip_hash).await
}

/// The client runs on A1, A2, B3, B4, with the owner linked.
async fn on_b(r: &mut ClientRig, f: &Fork) {
    r.peer.serve(f.b[1]);
    r.run(4).await;
    ready(r).await;
    r.synced_to(4, f.b[1]).await;
}

/// A peer's `clsig` for `lock`.
async fn clsig(r: &ClientRig, lock: &ChainLock) {
    r.mock.inject(peer(), NetworkMessage::CLSig(lock.clone())).await;
}

/// A barrier on the CL manager's queue: a ChainLock announcement after the messages injected
/// before it, whose `getdata` is sent only once those were handled.
async fn handled(r: &ClientRig) {
    let announced = Inventory::ChainLock(ChainLockHash::from_byte_array([0xb7; 32]));
    r.mock.inject(peer(), NetworkMessage::Inv(vec![announced])).await;
    eventually(async || {
        r.mock
            .sent_to_messages()
            .await
            .iter()
            .any(|(_, m)| matches!(m, NetworkMessage::GetData(items) if items.contains(&announced)))
    })
    .await;
}

async fn validated(r: &mut ClientRig, lock: &ChainLock) {
    r.event(|e| {
        matches!(
            e,
            SyncEvent::ChainLockReceived { chain_lock, validated: true } if chain_lock == lock
        )
        .then_some(())
    })
    .await;
}

/// The lock a lagged wallet dispatch resyncs from in the running client.
async fn lag_resync(r: &ClientRig) -> Option<ChainLock> {
    let resync = {
        let sync_loop = r.client.sync_loop.lock().await;
        sync_loop.as_ref().expect("running").chain.chain_lock_resync(true)
    };
    resync_chain_lock("test", resync.as_ref()).await
}

/// The CL manager's metadata row.
async fn stored_row(r: &ClientRig) -> Option<ChainLock> {
    let metadata = r.client.storage.lock().await.metadata();
    let row = metadata.read().await.load_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await;
    row.unwrap()
}

/// [`on_b`], then the lock on B4 verified and applied.
async fn locked_on_b(chainlocks: bool) -> (ClientRig, Fork, Arc<MnProbe>) {
    let mut r = ClientRig::masternodes(chainlocks).await;
    let f = fork(&r);
    on_b(&mut r, &f).await;
    let probe = verify_all(&r);
    let lock = lock_on(4, f.b[1]);
    clsig(&r, &lock).await;
    validated(&mut r, &lock).await;
    (r, f, probe)
}

/// A3…A6 arrive. Either the tip stays on B4 behind the lock on it, A3 is marked
/// `BLOCK_CONFLICT_CHAINLOCK` as the root of the branch the lock conflicts with, and nothing above
/// it is kept (true); or the tip moves to A6 with nothing marked (false).
async fn heavier_arrives(r: &mut ClientRig, f: &Fork, kept: bool) {
    r.peer.serve(f.a[5]);
    r.peer.announce(2).await;
    if kept {
        eventually(async || conflicting(r, f.a[2]).await).await;
        assert_eq!(tip(r).await, base(f.b[1]), "the tip stays on the locked branch");
        assert_eq!(status(r, f.a[3]).await, None);
    } else {
        r.synced_to(6, f.a[5]).await;
        assert_eq!(tip(r).await, base(f.a[5]), "the tip moves to the heavier branch");
        for h in &f.a[2..] {
            assert!(!conflicting(r, *h).await);
        }
    }
    assert!(!conflicting(r, f.a[1]).await);
    assert!(!r.client.fail_stop.is_tripped());
}

/// The stopped rig's client on its storage again, SPORK_19 at `chainlocks`, on A1, A2, B3, B4.
async fn restarted(r: ClientRig, f: &Fork, chainlocks: bool) -> (ClientRig, Arc<MnProbe>) {
    let mut r = r.reopen(mn_config(chainlocks)).await;
    let probe = verify_all(&r);
    on_b(&mut r, f).await;
    (r, probe)
}

/// A peer's lock on the lighter branch, the tip, verified through the owner seam, keeps the tip
/// there when the heavier branch arrives, and A3 is marked conflicting.
#[tokio::test]
async fn the_locked_branch_wins_over_more_work_in_the_client() {
    let (mut r, f, probe) = locked_on_b(true).await;
    assert_eq!(step7(&probe), [(4, true)]);
    heavier_arrives(&mut r, &f, true).await;
    r.client.stop().await;
}

/// The heavier branch is active first; the lock on the stored lighter branch moves the tip back to
/// it and marks A3, where the old path dropped it with no event.
#[tokio::test]
async fn a_lock_on_an_overtaken_branch_moves_the_tip_back() {
    let mut r = ClientRig::masternodes(true).await;
    let f = fork(&r);
    r.peer.serve(f.a[5]);
    r.run(6).await;
    ready(&mut r).await;
    r.synced_to(6, f.a[5]).await;
    r.peer.serve(f.b[1]);
    r.peer.announce(2).await;
    eventually(async || status(&r, f.b[1]).await.is_some()).await;
    assert_eq!(tip(&r).await, base(f.a[5]));

    verify_all(&r);
    let lock = lock_on(4, f.b[1]);
    clsig(&r, &lock).await;
    validated(&mut r, &lock).await;
    assert_eq!(tip(&r).await, base(f.b[1]), "the tip moves back to the locked branch");
    assert!(conflicting(&r, f.a[2]).await);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// With SPORK_19 off the manager drops the lock: the heavier branch wins and nothing is marked.
#[tokio::test]
async fn with_chainlocks_off_the_heavier_branch_wins() {
    let mut r = ClientRig::masternodes(false).await;
    let f = fork(&r);
    on_b(&mut r, &f).await;
    let probe = verify_all(&r);
    clsig(&r, &lock_on(4, f.b[1])).await;
    handled(&r).await;
    assert!(probe.step7.lock().is_empty(), "the handled lock reached no step 7");
    heavier_arrives(&mut r, &f, false).await;
    assert!(probe.step7.lock().is_empty());
    r.client.stop().await;
}

/// Step 7 on the owner path writes the best-ChainLock metadata row (Q4).
#[tokio::test]
async fn step7_writes_the_best_chainlock_metadata_row() {
    let (r, f, _) = locked_on_b(true).await;
    let metadata = r.client.storage.lock().await.metadata();
    let row = metadata.read().await.load_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await;
    assert_eq!(row.unwrap(), Some(lock_on(4, f.b[1])));
    r.client.stop().await;
}

/// On the owner path the lag resync reads the lock the owner verified in this run.
#[tokio::test]
async fn the_lag_resync_reads_the_lock_verified_in_this_run() {
    let (r, f, _) = locked_on_b(true).await;
    assert_eq!(lag_resync(&r).await, Some(lock_on(4, f.b[1])));
    r.client.stop().await;
}

/// The rows case: the published floor covers the stored lock, so the owner checks nothing at
/// open and the lag resync has no lock, though the metadata row holds it.
#[tokio::test]
async fn the_lag_resync_skips_a_stored_lock_covered_by_the_floor() {
    let (r, f, _) = locked_on_b(true).await;
    r.client.stop().await;
    let (r, probe) = restarted(r, &f, true).await;
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    assert_eq!(probe.lock_checks[0].load(Ordering::SeqCst), 0);
    assert_eq!(stored_row(&r).await, Some(lock_on(4, f.b[1])));
    assert_eq!(lag_resync(&r).await, None);
    r.client.stop().await;
}

/// The header store restores its ChainLock rows at open: the lock an earlier run applied binds
/// fork choice before any lock arrives, and no step 7 runs.
#[tokio::test]
async fn after_a_restart_the_stored_lock_binds_fork_choice() {
    let (r, f, _) = locked_on_b(true).await;
    r.client.stop().await;
    let (mut r, probe) = restarted(r, &f, true).await;
    heavier_arrives(&mut r, &f, true).await;
    assert_eq!(probe.lock_checks[0].load(Ordering::SeqCst), 0);
    assert!(probe.step7.lock().is_empty());
    r.client.stop().await;
}

/// Restarts on a store whose rows lack the best lock, as one written before S4-3b-0 has it: B4
/// is the tip and only the metadata row carries the lock on it.
async fn restarted_without_rows(enabled: bool) -> (ClientRig, Fork) {
    let mut r = ClientRig::masternodes(true).await;
    let f = fork(&r);
    on_b(&mut r, &f).await;
    r.client.stop().await;
    let metadata = r.client.storage.lock().await.metadata();
    let bytes = serde_json::to_vec(&lock_on(4, f.b[1])).unwrap();
    metadata
        .write()
        .await
        .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes)
        .await
        .unwrap();
    drop(metadata);
    (r.reopen(mn_config(enabled)).await, f)
}

#[tokio::test]
async fn without_stored_rows_the_restored_lock_binds_fork_choice_at_open() {
    let (mut r, f) = restarted_without_rows(true).await;
    let probe = verify_all(&r);
    on_b(&mut r, &f).await;
    heavier_arrives(&mut r, &f, true).await;
    assert_eq!(step7(&probe), [(4, false)]);
    assert!(r.book.borrow().truncates.is_empty());
    r.client.stop().await;
}

#[tokio::test]
async fn a_heavier_branch_active_before_the_restore_is_undone_before_the_wallets_check() {
    let (mut r, f) = restarted_without_rows(true).await;
    let probe = verify_all(&r);
    probe.restore.arm();
    r.peer.serve(f.a[5]);
    r.run(6).await;
    tokio::time::timeout(WAIT, probe.restore.held()).await.expect("restore reached");
    eventually(async || tip(&r).await == base(f.a[5])).await;
    assert!(!chain(&r, |run| run.host.subs.started().0).await);
    probe.restore.release();
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    assert_eq!(tip(&r).await, base(f.b[1]));
    assert!(conflicting(&r, f.a[2]).await);
    r.synced_to(4, f.b[1]).await;
    assert!(r.book.borrow().truncates.is_empty());
    assert_eq!(step7(&probe), [(4, false)]);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// Pauses the restore of [`restarted_without_rows`]' lock until the peer's heavier branch,
/// A1…A6, is the tip.
async fn heavier_while_restoring(r: &ClientRig, f: &Fork) -> Arc<MnProbe> {
    let probe = verify_all(r);
    probe.restore.arm();
    r.peer.serve(f.a[5]);
    r.run(6).await;
    tokio::time::timeout(WAIT, probe.restore.held()).await.expect("restore reached");
    eventually(async || tip(r).await == base(f.a[5])).await;
    assert!(!chain(r, |run| run.host.subs.started().0).await);
    probe
}

/// The filters manager has stored the filters to A6: its frontier is A6.
async fn filters_to_a6(r: &ClientRig) {
    eventually(async || {
        let storage = r.client.storage.lock().await;
        FilterStorage::filter_tip_height(&*storage).await.unwrap() == 6
    })
    .await;
    assert!(!chain(r, |run| run.host.subs.started().0).await);
}

/// Releases the restore: the lock binds fork choice back to B4 before the subscribers start.
async fn restored(r: &ClientRig, f: &Fork, probe: &MnProbe) {
    probe.restore.release();
    eventually(async || chain(r, |run| run.host.subs.started().0).await).await;
    assert_eq!(tip(r).await, base(f.b[1]));
    assert!(conflicting(r, f.a[2]).await);
}

/// BL-1135: the filters manager stores A3…A6's filters before the restored lock binds fork
/// choice back to B4. No wallet commit was made on A and no A block applied, so no wallet is
/// rewound when the first notice finds the filters' frontier off the chain.
#[tokio::test]
async fn filters_stored_on_a_branch_the_restore_undoes_leave_the_wallets_alone() {
    let (mut r, f) = restarted_without_rows(true).await;
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    restored(&r, &f, &probe).await;
    let book = r.when(|b| b.synced == 4 || !b.truncates.is_empty()).await;
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert!(book.blocks.is_empty());
    assert_eq!(step7(&probe), [(4, false)]);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// As above, with the rig wallet at synced height 0 and a ChainLock floor at 4. It stands for a
/// new wallet seeded at or below the fork at A2 (birth - 1 <= 2), beside one at B4 with that
/// floor: the rig refuses any truncate below its lock, while `WalletManager` refuses one only for
/// a wallet holding something above the height, as the wallet at B4 does. A rewind to A2 would be
/// refused, and stop the client. A new wallet seeded above the fork is still owed it, and that
/// rewind is still refused, as at base: a known limit.
#[tokio::test]
async fn filters_stored_on_a_branch_the_restore_undoes_rewind_no_wallet_below_its_floor() {
    let (mut r, f) = restarted_without_rows(true).await;
    r.wallet.write().await.apply_chain_lock(lock_on(4, f.b[1]));
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    restored(&r, &f, &probe).await;
    let book = r.when(|b| b.synced == 4 || !b.truncates.is_empty()).await;
    let tripped = r.client.fail_stop.is_tripped();
    assert!(book.truncates.is_empty(), "truncates {:?}, tripped {tripped}", book.truncates);
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert_eq!(book.lock, 4);
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.errors.0.lock().is_empty(), "{:?}", r.errors.0.lock());
    r.client.stop().await;
}

/// The open check: a wallet that committed A6 in an earlier run, whose checkpoint left the chain
/// the restored lock binds, is rewound to A2 before any notice, and syncs to B4. No filter is
/// stored before the release, so the first notice is `Unplaced`, with no frontier: it does not
/// reach the first-notice frontier cut.
#[tokio::test]
async fn the_open_check_rewinds_a_wallet_checkpoint_off_the_restored_chain() {
    let (mut r, f) = restarted_without_rows(true).await;
    let mut locator: Vec<_> = f.a.iter().rev().copied().collect();
    locator.push(r.genesis);
    r.wallet.write().await.update_wallet_synced_checkpoint(&WALLET, 6, locator);
    let probe = heavier_while_restoring(&r, &f).await;
    restored(&r, &f, &probe).await;
    let book = r.synced_to(4, f.b[1]).await;
    assert_eq!(book.open_rewinds, [2]);
    assert_eq!(book.commits, [(6, Some(f.a[5])), (4, Some(f.b[1]))]);
    assert_eq!(step7(&probe), [(4, false)]);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// A client reopened on a store whose lock on A2 binds nothing new, with a wallet that committed
/// A3 in an earlier run. The restore is paused until A6 is the tip, the filters are stored to A6,
/// and B3, B4 are stored on A2.
async fn a3_wallet_with_b4_stored() -> (ClientRig, Fork, Arc<MnProbe>) {
    let mut r = ClientRig::masternodes(true).await;
    let f = fork(&r);
    r.peer.serve(f.a[1]);
    r.run(2).await;
    ready(&mut r).await;
    r.synced_to(2, f.a[1]).await;
    r.client.stop().await;
    let metadata = r.client.storage.lock().await.metadata();
    let bytes = serde_json::to_vec(&lock_on(2, f.a[1])).unwrap();
    metadata
        .write()
        .await
        .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes)
        .await
        .unwrap();
    drop(metadata);
    let r = r.reopen(mn_config(true)).await;
    let mut locator: Vec<_> = f.a[..3].iter().rev().copied().collect();
    locator.push(r.genesis);
    r.wallet.write().await.update_wallet_synced_checkpoint(&WALLET, 3, locator);
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    r.peer.serve(f.b[1]);
    r.peer.announce(2).await;
    eventually(async || status(&r, f.b[1]).await.is_some()).await;
    assert_eq!(tip(&r).await, base(f.a[5]));
    (r, f, probe)
}

/// The open check pins A6, where the wallet's A3 is active, and waits for the wallet lock; a lock
/// on B4 then moves the tip back before the subscribers start. Once the lock is taken, the check
/// reads B4, where A3 left the chain, and rewinds the wallet to A2 at open. At the filters' first
/// notice, with the frontier A6 off the chain, the wallet applied nothing above A2 and is owed
/// nothing more.
#[tokio::test]
async fn a_reorg_while_the_open_check_waits_for_the_lock_rewinds_the_wallet_at_open() {
    let (mut r, f, probe) = a3_wallet_with_b4_stored().await;
    let wallets = r.wallet.write().await;
    probe.restore.release();
    eventually(async || !probe.step7.lock().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!chain(&r, |run| run.host.subs.started().0).await);
    eventually(async || r.client.open_check.placed.lock().is_some()).await;
    clsig(&r, &lock_on(4, f.b[1])).await;
    eventually(async || tip(&r).await == base(f.b[1])).await;
    assert!(!chain(&r, |run| run.host.subs.started().0).await);
    drop(wallets);
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    let book = r.synced_to(4, f.b[1]).await;
    assert_eq!(book.open_rewinds, [2], "the open check read B4 once the lock was taken");
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert_eq!(book.commits, [(3, Some(f.a[2])), (4, Some(f.b[1]))]);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// As above, with the lock on B4 moving the tip back after the open check took the wallet lock
/// and read A6, in its first wallet read. The check leaves the wallet at A3. The filters' first
/// notice finds its frontier A6 off the chain, and the wallet, whose own A3 left it, is rewound
/// to A2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorg_after_the_open_check_repin_still_rewinds_the_wallet_at_the_first_notice() {
    let (mut r, f, probe) = a3_wallet_with_b4_stored().await;
    let release = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    {
        let (release, paused) = (Arc::clone(&release), Arc::clone(&paused));
        *r.client.open_check.repinned.lock() = Some(Arc::new(move || {
            if paused.swap(true, Ordering::SeqCst) {
                return;
            }
            tokio::task::block_in_place(|| {
                let start = std::time::Instant::now();
                while !release.load(Ordering::SeqCst) {
                    assert!(start.elapsed() < WAIT, "released");
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }));
    }
    probe.restore.release();
    eventually(async || paused.load(Ordering::SeqCst)).await;
    assert_eq!(tip(&r).await, base(f.a[5]));
    clsig(&r, &lock_on(4, f.b[1])).await;
    eventually(async || tip(&r).await == base(f.b[1])).await;
    assert!(!chain(&r, |run| run.host.subs.started().0).await);
    release.store(true, Ordering::SeqCst);
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.open_rewinds.is_empty(), "the open check read A6: {:?}", book.open_rewinds);
    assert_eq!(book.truncates, [2], "the wallet at A3 was rewound");
    assert_eq!(book.commits, [(3, Some(f.a[2])), (4, Some(f.b[1]))]);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// A wallet at synced height 2 whose locator names a block the store does not have, then A2.
/// The open check rewinds it to A2. At the filters' first notice, with the frontier A6 off the
/// chain, its first block cannot be placed on the pin, so it is owed the frontier's fork, 2,
/// only if it synced above it. It did not, and it is not rewound again, least of all to the floor.
#[tokio::test]
async fn a_wallet_locator_the_store_does_not_have_is_not_owed_the_floor() {
    let (mut r, f) = restarted_without_rows(true).await;
    let lost = dashcore::BlockHash::from_byte_array([0x35; 32]);
    let locator = vec![lost, f.a[1], f.a[0], r.genesis];
    r.wallet.write().await.update_wallet_synced_checkpoint(&WALLET, 2, locator);
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    restored(&r, &f, &probe).await;
    let book = r.synced_to(4, f.b[1]).await;
    assert_eq!(book.open_rewinds, [2]);
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// As above, with a ChainLock floor at A2 as well. A rewind to the floor would be refused, and
/// stop the client: the wallet is not rewound, and the client syncs to B4.
#[tokio::test]
async fn an_unplaced_wallet_locator_with_a_chainlock_floor_does_not_stop_the_client() {
    let (mut r, f) = restarted_without_rows(true).await;
    let lost = dashcore::BlockHash::from_byte_array([0x35; 32]);
    let locator = vec![lost, f.a[1], f.a[0], r.genesis];
    r.wallet.write().await.update_wallet_synced_checkpoint(&WALLET, 2, locator);
    r.wallet.write().await.apply_chain_lock(lock_on(2, f.a[1]));
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    restored(&r, &f, &probe).await;
    let book = r.when(|b| b.synced == 4 || !b.truncates.is_empty()).await;
    let tripped = r.client.fail_stop.is_tripped();
    assert!(book.truncates.is_empty(), "truncates {:?}, tripped {tripped}", book.truncates);
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// As [`a_reorg_while_the_open_check_waits_for_the_lock_rewinds_the_wallet_at_open`], with a
/// wallet committed at 3 by height alone, with no locator. The open check leaves it unchecked;
/// at the first notice it synced above the frontier's fork, so it is rewound to A2.
#[tokio::test]
async fn a_wallet_with_no_locator_is_owed_the_frontier_fork_at_the_first_notice() {
    let mut r = ClientRig::masternodes(true).await;
    let f = fork(&r);
    r.peer.serve(f.a[1]);
    r.run(2).await;
    ready(&mut r).await;
    r.synced_to(2, f.a[1]).await;
    r.client.stop().await;
    let metadata = r.client.storage.lock().await.metadata();
    let bytes = serde_json::to_vec(&lock_on(2, f.a[1])).unwrap();
    metadata
        .write()
        .await
        .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes)
        .await
        .unwrap();
    drop(metadata);
    let mut r = r.reopen(mn_config(true)).await;
    r.wallet.write().await.update_wallet_synced_height(&WALLET, 3);
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    r.peer.serve(f.b[1]);
    r.peer.announce(2).await;
    eventually(async || status(&r, f.b[1]).await.is_some()).await;
    let wallets = r.wallet.write().await;
    probe.restore.release();
    eventually(async || !probe.step7.lock().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    clsig(&r, &lock_on(4, f.b[1])).await;
    eventually(async || tip(&r).await == base(f.b[1])).await;
    drop(wallets);
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    let book = r.synced_to(4, f.b[1]).await;
    assert_eq!(book.truncates, [2], "the wallet at 3 with no locator was rewound");
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// [`a_wallet_with_no_locator_is_owed_the_frontier_fork_at_the_first_notice`] with the wallet
/// set by `setup`, given the fork and the genesis hash. The book once a truncate is attempted, one
/// the wallet refuses included, which stops the client, or the wallet syncs to 4.
async fn at_the_first_notice(
    setup: impl FnOnce(&mut Recording, &Fork, dashcore::BlockHash),
) -> (ClientRig, Fork, Book) {
    let mut r = ClientRig::masternodes(true).await;
    let f = fork(&r);
    r.peer.serve(f.a[1]);
    r.run(2).await;
    ready(&mut r).await;
    r.synced_to(2, f.a[1]).await;
    r.client.stop().await;
    let metadata = r.client.storage.lock().await.metadata();
    let bytes = serde_json::to_vec(&lock_on(2, f.a[1])).unwrap();
    metadata
        .write()
        .await
        .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes)
        .await
        .unwrap();
    drop(metadata);
    let mut r = r.reopen(mn_config(true)).await;
    let genesis = r.genesis;
    setup(&mut *r.wallet.write().await, &f, genesis);
    let probe = heavier_while_restoring(&r, &f).await;
    filters_to_a6(&r).await;
    r.peer.serve(f.b[1]);
    r.peer.announce(2).await;
    eventually(async || status(&r, f.b[1]).await.is_some()).await;
    let subs = chain(&r, |run| Arc::clone(&run.host.subs)).await;
    let wallets = r.wallet.write().await;
    probe.restore.release();
    eventually(async || !probe.step7.lock().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    clsig(&r, &lock_on(4, f.b[1])).await;
    eventually(async || tip(&r).await == base(f.b[1])).await;
    drop(wallets);
    eventually(async || subs.started().0).await;
    let book = r.when(|b| b.synced == 4 || !b.truncates.is_empty()).await;
    (r, f, book)
}

/// The wallet born at 4, seeded at 3 with no locator, processed to `processed`, and a ChainLock
/// floor at B4. The floor stands for another wallet whose locator is on the chain, as in
/// [`filters_stored_on_a_branch_the_restore_undoes_rewind_no_wallet_below_its_floor`]: a rewind
/// below it is refused.
async fn a_new_wallet_at_the_first_notice(processed: u32) -> (ClientRig, Fork, Book) {
    at_the_first_notice(|wallet, f, _| {
        wallet.birth = 4;
        wallet.update_wallet_synced_height(&WALLET, 3);
        wallet.update_wallet_last_processed_height(&WALLET, processed);
        wallet.apply_chain_lock(lock_on(4, f.b[1]));
    })
    .await
}

/// A wallet that committed A`height`, still on the chain, and processed A3…A5 in an earlier run.
/// The first notice finds the frontier A6 off the chain. The book once the client syncs to B4.
async fn processed_past_its_locator_at_the_first_notice(height: usize) -> Book {
    let (mut r, f, _) = at_the_first_notice(|wallet, f, genesis| {
        let mut locator: Vec<_> = f.a[..height].iter().rev().copied().collect();
        locator.push(genesis);
        wallet.update_wallet_synced_checkpoint(&WALLET, height as u32, locator);
        wallet.update_wallet_last_processed_height(&WALLET, 5);
    })
    .await;
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.open_rewinds.is_empty(), "open rewinds {:?}", book.open_rewinds);
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
    book
}

/// A wallet processed past its locator block A2, which stays on the chain, applied blocks on the
/// branch the frontier left. Its locator alone places it on the chain, so it is still owed the
/// frontier's fork at the first notice, and rewound to A2.
#[tokio::test]
async fn a_wallet_processed_past_its_locator_is_owed_the_frontier_fork_at_the_first_notice() {
    let book = processed_past_its_locator_at_the_first_notice(2).await;
    assert_eq!(book.truncates, [2], "the wallet processed to A5 was rewound");
}

/// As above, with the locator block A1 below the frontier's fork: the wallet is owed that fork,
/// A2, not its locator block's height.
#[tokio::test]
async fn a_wallet_processed_past_a_locator_below_the_frontier_fork_is_owed_that_fork() {
    let book = processed_past_its_locator_at_the_first_notice(1).await;
    assert_eq!(book.truncates, [2], "the wallet was rewound to the frontier's fork");
}

/// BL-1141: a new wallet that has applied no block is not owed the frontier's fork, though it
/// synced above it. A rewind to A2 would be refused at the other wallet's floor and stop the
/// client: none is made, and the client syncs to B4.
#[tokio::test]
async fn a_new_wallet_that_applied_no_block_is_not_owed_the_frontier_fork() {
    let (mut r, f, book) = a_new_wallet_at_the_first_notice(3).await;
    let tripped = r.client.fail_stop.is_tripped();
    assert!(book.truncates.is_empty(), "truncates {:?}, tripped {tripped}", book.truncates);
    let book = r.synced_to(4, f.b[1]).await;
    assert!(book.truncates.is_empty(), "truncates {:?}", book.truncates);
    assert!(!r.client.fail_stop.is_tripped());
    assert!(r.errors.0.lock().is_empty(), "{:?}", r.errors.0.lock());
    r.client.stop().await;
}

/// The guard: as above, but the wallet processed a block at 4, its birth. It is still owed the
/// frontier's fork, A2, and the floor refuses that rewind, as before BL-1141.
#[tokio::test]
async fn a_new_wallet_that_applied_a_block_is_still_owed_the_frontier_fork() {
    let (r, _, book) = a_new_wallet_at_the_first_notice(4).await;
    assert_eq!(book.truncates, [2], "the wallet that applied a block at 4 was rewound");
    eventually(async || r.client.fail_stop.is_tripped()).await;
    r.client.stop().await;
}

#[tokio::test]
async fn with_chainlocks_off_at_open_without_rows_nothing_is_restored() {
    let (mut r, f) = restarted_without_rows(false).await;
    let probe = verify_all(&r);
    on_b(&mut r, &f).await;
    heavier_arrives(&mut r, &f, false).await;
    assert_eq!(probe.lock_checks[0].load(Ordering::SeqCst), 0);
    assert!(step7(&probe).is_empty());
    r.client.stop().await;
}

#[tokio::test]
async fn a_restored_lock_the_owner_cannot_verify_falls_back_to_the_next_peer_lock() {
    let (mut r, f) = restarted_without_rows(true).await;
    on_b(&mut r, &f).await;
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    let probe = verify_all_but(&r, Some(5));
    assert_eq!(probe.lock_checks[0].load(Ordering::SeqCst), 1);
    assert!(step7(&probe).is_empty());
    let lock = lock_on(4, f.b[1]);
    clsig(&r, &lock).await;
    validated(&mut r, &lock).await;
    clsig(&r, &lock).await;
    let after = lock_on(5, f.a[4]);
    clsig(&r, &after).await;
    r.event(|e| {
        matches!(
            e,
            SyncEvent::ChainLockReceived { chain_lock, validated: false } if *chain_lock == after
        )
        .then_some(())
    })
    .await;
    assert_eq!(step7(&probe), [(4, true)], "step 7 once");
    heavier_arrives(&mut r, &f, true).await;
    r.client.stop().await;
}

/// A stored lock the owner refused at open is not the lag resync's lock, though the metadata row
/// holds it, until the owner verifies it from a peer.
#[tokio::test]
async fn the_lag_resync_skips_a_stored_lock_refused_at_open() {
    let (mut r, f) = restarted_without_rows(true).await;
    on_b(&mut r, &f).await;
    eventually(async || chain(&r, |run| run.host.subs.started().0).await).await;
    let probe = verify_all(&r);
    assert_eq!(probe.lock_checks[0].load(Ordering::SeqCst), 1);
    let lock = lock_on(4, f.b[1]);
    assert_eq!(stored_row(&r).await, Some(lock.clone()));
    assert_eq!(lag_resync(&r).await, None);
    clsig(&r, &lock).await;
    validated(&mut r, &lock).await;
    assert_eq!(lag_resync(&r).await, Some(lock));
    r.client.stop().await;
}

/// With SPORK_19 off at the next open, the restored rows don't bind fork choice.
#[tokio::test]
async fn with_chainlocks_off_at_open_the_stored_lock_does_not_bind() {
    let (r, f, _) = locked_on_b(true).await;
    r.client.stop().await;
    let (mut r, _) = restarted(r, &f, false).await;
    heavier_arrives(&mut r, &f, false).await;
    r.client.stop().await;
}

/// A header-store reset drops the restored rows with the store: the heavier branch is synced
/// from genesis with nothing marked.
#[tokio::test]
async fn a_header_store_reset_drops_the_stored_lock() {
    let (r, f, _) = locked_on_b(true).await;
    r.client.stop().await;
    let generation = r.client.storage.lock().await.store().store().generation();
    let path = r.client.config.read().await.storage_path.join("version.json");
    let mut version: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    version["mismatch"] = generation.into();
    std::fs::write(&path, serde_json::to_vec(&version).unwrap()).unwrap();
    let mut r = r.reopen(mn_config(true)).await;
    r.peer.serve(f.a[5]);
    r.run(6).await;
    ready(&mut r).await;
    r.synced_to(6, f.a[5]).await;
    assert_eq!(status(&r, f.b[1]).await, None, "the reset dropped the locked branch");
    for h in &f.a {
        assert!(!conflicting(&r, *h).await);
    }
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// The owner's `Stop` and ack come before the coordinator awaits the lock managers, whose lock
/// arms close on the owner's dropped sender: the stop needs no task's join bound. The header task
/// has stopped once the stop returns.
#[tokio::test(start_paused = true)]
async fn the_stop_ends_the_owner_before_the_lock_managers() {
    let mut r = ClientRig::masternodes(true).await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    ready(&mut r).await;
    r.synced_to(3, a[2]).await;
    let (owner, source) = chain(&r, |run| {
        let owner = run.mn.as_ref().unwrap().route().owner().expect("linked");
        (owner, run.host.source())
    })
    .await;
    let started = tokio::time::Instant::now();
    r.client.try_stop().await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert!(owner.handle.status.borrow().stopped);
    assert!(matches!(source.borrow().state, SourceState::Stopped));
    assert!(!r.client.fail_stop.is_tripped());
}

/// The owner's fault while the client runs trips the fail-stop and stops the client.
#[tokio::test]
async fn an_owner_fault_trips_the_fail_stop_and_stops_the_client() {
    let mut r = ClientRig::masternodes(true).await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    ready(&mut r).await;
    let owner = chain(&r, |run| run.mn.as_ref().unwrap().route().owner().expect("linked")).await;
    let fault = SpvError::from(SyncError::InvalidState("a test fault".into()));
    owner.inputs.send(MnInput::Fault(fault)).await.unwrap();
    r.stopped_itself_once(FailStopSource::Other, "masternode owner: ").await;
    assert!(r.client.fail_stop.reason().unwrap().contains("a test fault"));
}

/// The driver's fault before it links the owner trips the fail-stop with that fault, and also
/// takes the starter's failure path. The run ends once, `on_fail_stop` alone reports it, and the
/// client stops itself.
#[tokio::test]
async fn a_driver_fault_trips_the_fail_stop_and_stops_the_client() {
    let r = ClientRig::masternodes(true).await;
    r.client.run().await.unwrap();
    let route = chain(&r, |run| run.mn.as_ref().unwrap().route()).await;
    assert!(route.owner().is_none(), "no peer: the driver has not linked the owner");
    let fault = SpvError::from(SyncError::InvalidState("a driver fault".into()));
    assert!(route.driver_fault(fault));
    r.stopped_itself_once(FailStopSource::Other, "the masternode sync's driver: ").await;
    assert!(r.client.fail_stop.reason().unwrap().contains("a driver fault"));
}

/// Review r2 R3, F2's queue close: a reply routed once the driver forwarded its queue to the
/// owner, and before the Durable barrier, is refused by the driver's closed queue though the
/// driver lives. It waits for the owner's link and reaches the owner's pump, which correlates it
/// with its peer (`Obsolete`, as the owner asked for no such diff).
#[tokio::test(start_paused = true)]
async fn a_reply_after_the_forward_waits_for_the_owner_link() {
    let r = ClientRig::masternodes(true).await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.client.run().await.unwrap();
    let (route, probe) = chain(&r, |run| {
        let mn = run.mn.as_ref().expect("masternodes on");
        (mn.route(), Arc::clone(&mn.probe))
    })
    .await;
    probe.forwarded.arm();
    r.connect(3).await;
    tokio::time::timeout(WAIT, probe.forwarded.held()).await.expect("the driver forwards");
    let from = r.mock.peer(peer());
    let reply = || MnReply {
        peer: from.clone(),
        payload: MnPayload::Diff(Box::new(super::pump::from_genesis(&super::mn_owner::oracle()).1)),
    };
    assert!(route.driver_reply(reply()).is_err(), "the closed queue refuses it");
    assert!(route.owner().is_none(), "the driver lives, and has not linked the owner");
    let routed = tokio::spawn({
        let (route, reply) = (route.clone(), reply());
        async move { route.reply(reply).await }
    });
    probe.forwarded.release();
    tokio::time::timeout(WAIT, routed).await.expect("routed once linked").unwrap();
    let owner = route.owner().expect("linked");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let read = Box::new(move |pump: &crate::client::chain::pump::Pump| {
        let _ = tx.send(pump.log.clone());
    });
    owner.inputs.send(MnInput::ReadPump(read)).await.unwrap();
    let log = rx.await.expect("the owner has a pump");
    eventually(async || log.count(Outcome::Obsolete) > 0).await;
    let obsolete = log.entries().into_iter().filter(|e| e.outcome == Outcome::Obsolete);
    assert_eq!(obsolete.map(|e| e.peer).collect::<Vec<_>>(), vec![Some(from)]);
    r.client.stop().await;
}

/// Q8: with masternodes off the client builds no masternode sync and no lock manager.
#[tokio::test]
async fn with_masternodes_off_no_lock_manager_is_built() {
    let r = ClientRig::new().await;
    let config = r.client.config.read().await.clone();
    let mut mode = ChainMode::Chain(r.client.open_chain(&config).await.unwrap());
    assert!(mode.mn_route().is_none());
    let managers = r.client.build_sync_managers(&config, &mut mode).await.unwrap();
    assert!(managers.masternode.is_none());
    assert!(managers.chainlock.is_none() && managers.instantsend.is_none());
    drop(managers);
    mode.stop().await.unwrap();
}

/// With masternodes on, the lock managers the client builds wait for the masternode owner's link
/// (the `Waiting` seam), so they verify through the owner once linked, not on `NoEngine`.
#[tokio::test]
async fn the_clients_lock_managers_wait_for_the_masternode_owner() {
    use crate::sync::SyncManager as _;
    let r = ClientRig::masternodes(true).await;
    let config = r.client.config.read().await.clone();
    let mut mode = ChainMode::Chain(r.client.open_chain(&config).await.unwrap());
    assert!(mode.mn_route().is_some());
    let mut managers = r.client.build_sync_managers(&config, &mut mode).await.unwrap();
    assert!(managers.masternode.is_some());
    assert!(managers.chainlock.as_mut().expect("built").take_lock_link().is_some());
    assert!(managers.instantsend.as_mut().expect("built").take_lock_link().is_some());
    drop(managers);
    mode.stop().await.unwrap();
}

/// A store established with masternodes off, reopened with them on above the first queried
/// height, opens no masternode list: the owner owes its requests, which the peer never answers,
/// and the masternodes progress reads `Syncing`, not `Synced`, with no list (review r1 F1).
#[tokio::test]
async fn an_established_store_reopened_with_masternodes_syncs_while_owed() {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 4, 1, &r.script, &[]);
    r.peer.serve(a[3]);
    r.run(4).await;
    r.synced_to(4, a[3]).await;
    r.client.stop().await;
    let r = r
        .reopen(|config| {
            mn_config(true)(config);
            let dip3 = ChainOption::from_name("-dip3params").expect("a chain option");
            config.chain_args = vec![(dip3, Some("2:2".into()))];
        })
        .await;
    r.run(4).await;
    let (route, probe) = chain(&r, |run| {
        let mn = run.mn.as_ref().expect("masternodes on");
        (mn.route(), Arc::clone(&mn.probe))
    })
    .await;
    // A tick after the first that read `owed`: that one's progress is published.
    eventually(async || {
        let reads = probe.owed_reads.lock();
        reads.iter().position(|owed| *owed > 0).is_some_and(|first| reads.len() > first + 1)
    })
    .await;
    let owner = route.owner().expect("linked");
    let status = owner.handle.status.borrow().clone();
    assert!(status.snapshot.list.is_none() && status.owed > 0, "{status:?}");
    let progress = r.client.progress().await;
    assert_eq!(progress.masternodes().map(|p| p.state()).ok(), Some(SyncState::Syncing));
    r.client.stop().await;
}

/// The running client emits `MasternodeStateUpdated`, and its masternode progress reaches
/// `Synced` from the driver's phase and the owner's status.
#[tokio::test]
async fn masternode_progress_reaches_synced() {
    let mut r = ClientRig::masternodes(true).await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.event(|e| matches!(e, SyncEvent::MasternodeStateUpdated { .. }).then_some(())).await;
    eventually(async || {
        let progress = r.client.progress().await;
        progress.masternodes().is_ok_and(|p| p.state() == SyncState::Synced)
    })
    .await;
    r.client.stop().await;
}
