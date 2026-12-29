//! The ChainLock dispatch's chain view: a validated lock waits until every wallet's synced
//! checkpoint is on a branch that holds its block, read on a real pinned chain with real
//! wallets.
//!
//! The fixture: A1…A10, and B6…B12 forked at h = A5 and heavier, so the active tip is B, as
//! after the host's EnforceBestChainLock. The lock is on B7, at L = at(7).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dash_chain::test_util::SpvRig;
use dash_consensus::Header;
use dashcore::bls_sig_utils::BLSSignature;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::Txid;
use key_wallet::transaction_checking::TransactionContext;
use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use key_wallet_manager::{RewindKind, WalletEvent, WalletId, WalletInterface};
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio_util::sync::CancellationToken;

use super::host::core_hash;
use super::open_check::{at, fork, rig, Recorder};
use super::*;
use crate::client::event_handler::{spawn_chainlock_wallet_dispatch, ChainView};
use crate::sync::SyncProgress;

/// The fork height h.
const FORK: u32 = 5;
/// The lock's height index: L = at(7).
const LOCKED: u32 = 7;

/// A1…A10 and the heavier B6…B12 on A5.
fn forked() -> (SpvRig, Vec<Header>, Vec<Header>) {
    let mut rig = rig(64);
    let a = rig.mine_on_anchor(0, 10);
    rig.extend(&a);
    let b = fork(&rig, &a, FORK as usize, 7);
    rig.extend(&b);
    assert_eq!(rig.chain.snapshot().tip.tip_hash, b[6].hash(), "the active tip is B");
    (rig, a, b)
}

/// The header at `at(i)` on `branch`, whose first header is at `at(first)`.
fn on(branch: &[Header], first: u32, i: u32) -> &Header {
    &branch[(i - first) as usize]
}

fn a_at(a: &[Header], i: u32) -> &Header {
    on(a, 1, i)
}

fn b_at(b: &[Header], i: u32) -> &Header {
    on(b, FORK + 1, i)
}

/// The lock on B7.
fn lock(b: &[Header]) -> ChainLock {
    ChainLock {
        block_height: at(LOCKED),
        block_hash: core_hash(b_at(b, LOCKED)),
        signature: BLSSignature::from([0u8; 96]),
    }
}

/// A dispatch in the chain view over `rig`'s chain, pinned at every read.
struct Hold {
    bus: broadcast::Sender<SyncEvent>,
    wallets: Arc<RwLock<Recorder>>,
    events: broadcast::Receiver<WalletEvent>,
    failures: mpsc::Receiver<String>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Hold {
    fn spawn(rig: &SpvRig, wallets: Recorder) -> Self {
        Self::spawn_with(rig, wallets, Arc::default(), || true)
    }

    /// Pins `rig`'s chain under `guard`, and only while `live` says so: else the pinner
    /// returns `None`, as while the host replaces its chain.
    fn spawn_with(
        rig: &SpvRig,
        wallets: Recorder,
        guard: Arc<GenGuard>,
        live: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        let reader = rig.chain.reader();
        let pinner =
            move || live().then(|| PinnedChain::new(&reader, ChainGen(1), Arc::clone(&guard)));
        let dispatch_events = wallets.subscribe_events();
        let events = wallets.subscribe_events();
        let wallets = Arc::new(RwLock::new(wallets));
        let bus = broadcast::Sender::new(64);
        let shutdown = CancellationToken::new();
        let (failure_tx, failures) = mpsc::channel(1);
        let task = spawn_chainlock_wallet_dispatch(
            bus.subscribe(),
            dispatch_events,
            watch::channel(SyncProgress::default()).1,
            None,
            wallets.clone(),
            ChainView::Chain(Arc::new(pinner)),
            shutdown.clone(),
            failure_tx,
        );
        Self {
            bus,
            wallets,
            events,
            failures,
            shutdown,
            task,
        }
    }

    /// The end of the initial sync.
    async fn complete(&self) {
        self.bus
            .send(SyncEvent::SyncComplete {
                header_tip: at(12),
                cycle: 0,
            })
            .unwrap();
        settle().await;
    }

    async fn send(&self, chain_lock: &ChainLock) {
        self.bus
            .send(SyncEvent::ChainLockReceived {
                chain_lock: chain_lock.clone(),
                validated: true,
            })
            .unwrap();
        settle().await;
    }

    /// `id`'s checkpoint at `tip`, at `at(i)`.
    async fn synced_to(&self, rig: &SpvRig, id: &WalletId, tip: &Header, i: u32) {
        self.wallets.write().await.synced_to(id, rig, tip, at(i));
        settle().await;
    }

    async fn applied(&self) -> Vec<ChainLock> {
        self.wallets.read().await.applied.clone()
    }

    async fn noted(&self) -> Vec<u32> {
        self.wallets.read().await.noted.clone()
    }

    async fn floor(&self, id: &WalletId) -> u32 {
        self.wallets.read().await.inner.get_wallet_info(id).unwrap().finality_floor()
    }

    async fn last_applied(&self, id: &WalletId) -> Option<ChainLock> {
        let wallets = self.wallets.read().await;
        wallets.inner.get_wallet_info(id).unwrap().last_applied_chain_lock().cloned()
    }

    /// The `ChainLockProcessed` events since the last call: each one's wallet and its
    /// promoted txids.
    fn processed(&mut self) -> Vec<(WalletId, ChainLock, Vec<Txid>)> {
        let mut processed = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let WalletEvent::ChainLockProcessed {
                wallet_id,
                chain_lock,
                locked_transactions,
            } = event
            {
                let txids = locked_transactions.into_values().flatten().collect();
                processed.push((wallet_id, chain_lock, txids));
            }
        }
        processed
    }

    async fn stop(mut self) {
        assert!(matches!(self.failures.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

/// Runs the dispatch until it is idle, a millisecond on the paused clock: well inside the
/// re-check interval, so only an event re-checks.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// The wallet's records, none of them chainlocked.
async fn unlocked(hold: &Hold, id: &WalletId) -> BTreeSet<Txid> {
    let wallets = hold.wallets.read().await;
    let info = wallets.inner.get_wallet_info(id).unwrap();
    let history = info.transaction_history();
    assert!(
        history.iter().all(|record| matches!(record.context, TransactionContext::InBlock(_))),
        "a record was chainlocked"
    );
    history.iter().map(|record| record.txid).collect()
}

/// T1: a held lock waits for the wallet's synced height, and is applied once, when it reaches
/// the lock on its branch.
#[tokio::test(start_paused = true)]
async fn held_lock_applies_once_the_wallets_reach_it() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, a_at(&a, 4), at(4));
    let mut hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 6), 6).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 7), 7).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    hold.synced_to(&rig, &ids[0], b_at(&b, 8), 8).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    assert_eq!(hold.processed().len(), 1);
    assert!(hold.noted().await.is_empty());
    hold.stop().await;
}

/// T4: a lock buffered during the initial sync, before the wallet reaches it, is not noted,
/// and at `SyncComplete` it moves into the hold rather than being applied.
#[tokio::test(start_paused = true)]
async fn buffered_lock_is_held_past_sync_complete() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, a_at(&a, 4), at(4));
    let hold = Hold::spawn(&rig, wallets);
    let cl = lock(&b);

    hold.send(&cl).await;
    hold.complete().await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 7), 7).await;
    assert_eq!(hold.applied().await, [cl]);
    assert!(hold.noted().await.is_empty());
    hold.stop().await;
}

/// T6: one wallet behind the lock holds it for every wallet, until it reaches it.
#[tokio::test(start_paused = true)]
async fn a_wallet_behind_the_lock_holds_it_for_every_wallet() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(2);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 10), at(10));
    wallets.synced_to(&ids[1], &rig, a_at(&a, 4), at(4));
    let mut hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[1], b_at(&b, 7), 7).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    for id in &ids {
        assert_eq!(hold.last_applied(id).await, Some(cl.clone()));
    }
    assert_eq!(hold.processed().len(), 2);
    hold.stop().await;
}

/// T7: removing the one wallet behind the lock emits nothing; the re-check interval applies
/// the held lock.
#[tokio::test(start_paused = true)]
async fn removing_the_blocking_wallet_releases_the_held_lock() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(2);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 10), at(10));
    wallets.synced_to(&ids[1], &rig, a_at(&a, 4), at(4));
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    hold.wallets.write().await.inner.remove_wallet(&ids[1]).unwrap();
    settle().await;
    assert!(hold.applied().await.is_empty());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.applied().await, [cl]);
    hold.stop().await;
}

/// While the host has no chain to pin the lock is held; once it has, with nothing emitted,
/// the re-check interval applies it once.
#[tokio::test(start_paused = true)]
async fn a_lock_is_held_while_the_chain_is_unpinned() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 7), at(7));
    let live = Arc::new(AtomicBool::new(false));
    let pinned = Arc::clone(&live);
    let hold =
        Hold::spawn_with(&rig, wallets, Arc::default(), move || pinned.load(Ordering::SeqCst));
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(hold.applied().await.is_empty());
    live.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    hold.stop().await;
}

/// A pin whose generation was replaced reads `Retired`: the lock is held, through every
/// re-check, and never applied.
#[tokio::test(start_paused = true)]
async fn a_lock_is_held_on_a_retired_pin() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 7), at(7));
    let guard = Arc::new(GenGuard::default());
    guard.retire();
    let hold = Hold::spawn_with(&rig, wallets, guard, || true);
    hold.complete().await;

    hold.send(&lock(&b)).await;
    hold.synced_to(&rig, &ids[0], b_at(&b, 8), 8).await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(hold.applied().await.is_empty());
    hold.stop().await;
}

/// During the initial sync, removing the one wallet behind a buffered lock emits nothing; the
/// re-check interval notes it, once.
#[tokio::test(start_paused = true)]
async fn removing_the_blocking_wallet_notes_the_buffered_lock() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(2);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 10), at(10));
    wallets.synced_to(&ids[1], &rig, a_at(&a, 4), at(4));
    let hold = Hold::spawn(&rig, wallets);

    hold.send(&lock(&b)).await;
    hold.wallets.write().await.inner.remove_wallet(&ids[1]).unwrap();
    settle().await;
    assert!(hold.noted().await.is_empty());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.noted().await, [at(LOCKED)]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.noted().await, [at(LOCKED)]);
    assert!(hold.applied().await.is_empty());
    hold.stop().await;
}

/// With no wallet, the lock is held.
#[tokio::test(start_paused = true)]
async fn a_lock_with_no_wallet_is_held() {
    let (rig, _, b) = forked();
    let (wallets, _) = Recorder::new(0);
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;

    hold.send(&lock(&b)).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(hold.applied().await.is_empty());
    hold.stop().await;
}

/// T8, binding test 1: a wallet synced along A, with records at A6 and A7, holds the lock on
/// B7. Nothing is promoted or noted, so its reorg's truncation to h passes. After the new
/// branch's processing the lock is applied once.
#[tokio::test(start_paused = true)]
async fn old_branch_wallet_holds_a_new_branch_lock_until_its_reorg() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    let id = ids[0];
    let paid = [
        wallets.pay(&id, a_at(&a, 6), at(6), 6_000).await,
        wallets.pay(&id, a_at(&a, 7), at(7), 7_000).await,
    ];
    wallets.synced_to(&id, &rig, a_at(&a, 10), at(10));
    let mut hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert_eq!(unlocked(&hold, &id).await, BTreeSet::from(paid));
    assert!(hold.floor(&id).await <= at(FORK));
    assert_eq!(hold.last_applied(&id).await, None);
    assert!(hold.processed().is_empty());

    hold.wallets.write().await.truncate_above(at(FORK)).unwrap();
    settle().await;
    assert!(hold.applied().await.is_empty(), "synced to h, the stale A10 locator kept");

    let new = hold.wallets.write().await.pay(&id, b_at(&b, 6), at(6), 60_000).await;
    hold.synced_to(&rig, &id, b_at(&b, 7), 7).await;
    let processed = hold.processed();
    assert_eq!(processed.len(), 1, "{processed:?}");
    assert_eq!((processed[0].0, &processed[0].1), (id, &cl));
    assert!(processed[0].2.contains(&new), "{processed:?}");
    assert_eq!(hold.last_applied(&id).await, Some(cl.clone()));
    assert_eq!(hold.floor(&id).await, at(LOCKED));
    hold.stop().await;
}

/// T9, binding test 2 (H3): a wallet synced along A with no record above h. The held lock
/// leaves its floor at or below h, so its reorg's truncation passes; after the new branch's
/// commit the lock is applied.
#[tokio::test(start_paused = true)]
async fn h3_wallet_floor_stays_until_the_reorg_lands() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    let id = ids[0];
    wallets.synced_to(&id, &rig, a_at(&a, 10), at(10));
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.floor(&id).await <= at(FORK));
    hold.wallets.write().await.truncate_above(at(FORK)).unwrap();
    settle().await;
    assert!(hold.applied().await.is_empty());

    hold.synced_to(&rig, &id, b_at(&b, 7), 7).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    assert_eq!(hold.last_applied(&id).await, Some(cl));
    assert!(hold.noted().await.is_empty());
    hold.stop().await;
}

/// T10: a wallet synced exactly to the lock's block is ready.
#[tokio::test(start_paused = true)]
async fn a_wallet_synced_exactly_to_the_lock_on_its_branch_applies() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 7), at(7));
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert_eq!(hold.applied().await, [cl]);
    hold.stop().await;
}

/// T11: a wallet past the lock without a locator holds it, until a checkpoint with one.
#[tokio::test(start_paused = true)]
async fn a_wallet_without_a_locator_holds_after_the_wiring() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.inner.update_wallet_last_processed_height(&ids[0], at(9));
    wallets.inner.update_wallet_synced_height(&ids[0], at(9));
    assert_eq!(wallets.wallet_synced_locator(&ids[0]), Some(Vec::new()));
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 10), 10).await;
    assert_eq!(hold.applied().await, [cl]);
    hold.stop().await;
}

/// T11: a wallet past the lock whose locator holds no block the chain knows holds it, though
/// the active chain's block at its height is the lock's, until a checkpoint on the chain.
#[tokio::test(start_paused = true)]
async fn a_wallet_with_an_unknown_locator_holds() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    let unknown = (1..=3).map(|i| dashcore::BlockHash::from_byte_array([i; 32])).collect();
    wallets.inner.update_wallet_last_processed_height(&ids[0], at(9));
    wallets.inner.update_wallet_synced_checkpoint(&ids[0], at(9), unknown);
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 10), 10).await;
    assert_eq!(hold.applied().await, [cl]);
    hold.stop().await;
}

/// A truncation keeps the wallet's locator: its top, B10, is not at its synced height, so the
/// lock waits for the next checkpoint, though B10 descends from the lock's block.
#[tokio::test(start_paused = true)]
async fn a_stale_locator_holds_until_the_next_checkpoint() {
    let (rig, _, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 10), at(10));
    wallets.truncate_above(at(8)).unwrap();
    assert_eq!(wallets.wallet_synced_height(&ids[0]), at(8));
    assert_eq!(wallets.wallet_synced_locator(&ids[0]).unwrap()[0], core_hash(b_at(&b, 10)));
    let hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 9), 9).await;
    assert_eq!(hold.applied().await, [cl]);
    hold.stop().await;
}

/// T12: every wallet must be on the lock's branch. One on A holds it for both until its
/// rewind and the new branch's checkpoint; then it is applied once, to both.
#[tokio::test(start_paused = true)]
async fn every_wallet_must_be_on_the_locks_branch() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(2);
    wallets.synced_to(&ids[0], &rig, b_at(&b, 10), at(10));
    wallets.synced_to(&ids[1], &rig, a_at(&a, 10), at(10));
    let mut hold = Hold::spawn(&rig, wallets);
    hold.complete().await;
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.applied().await.is_empty());
    hold.wallets.write().await.rewind_wallet_above(&ids[1], at(FORK), RewindKind::Live).unwrap();
    settle().await;
    assert!(hold.applied().await.is_empty());
    hold.synced_to(&rig, &ids[1], b_at(&b, 10), 10).await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    for id in &ids {
        assert_eq!(hold.last_applied(id).await, Some(cl.clone()));
    }
    assert_eq!(hold.processed().len(), 2);
    hold.stop().await;
}

/// T13: during the initial sync, a lock on B arrives while one wallet holds A6 and A7 and an
/// H3 wallet holds nothing above h, both synced along A. It is not noted, so the reorg's
/// truncation to h passes. Once both wallets reach it on B it is noted, and at `SyncComplete`
/// applied once.
#[tokio::test(start_paused = true)]
async fn a_reorg_pending_during_the_initial_sync_is_not_refused() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(2);
    wallets.pay(&ids[0], a_at(&a, 6), at(6), 6_000).await;
    wallets.pay(&ids[0], a_at(&a, 7), at(7), 7_000).await;
    for id in &ids {
        wallets.synced_to(id, &rig, a_at(&a, 10), at(10));
    }
    let mut hold = Hold::spawn(&rig, wallets);
    let cl = lock(&b);

    hold.send(&cl).await;
    assert!(hold.noted().await.is_empty());
    for id in &ids {
        assert!(hold.floor(id).await <= at(FORK));
    }
    hold.wallets.write().await.truncate_above(at(FORK)).unwrap();
    settle().await;

    hold.wallets.write().await.pay(&ids[0], b_at(&b, 6), at(6), 60_000).await;
    hold.synced_to(&rig, &ids[0], b_at(&b, 7), 7).await;
    assert!(hold.noted().await.is_empty(), "the H3 wallet is still at h");
    hold.synced_to(&rig, &ids[1], b_at(&b, 7), 7).await;
    assert_eq!(hold.noted().await, [at(LOCKED)]);
    assert!(hold.applied().await.is_empty());

    hold.complete().await;
    assert_eq!(hold.applied().await, std::slice::from_ref(&cl));
    for id in &ids {
        assert_eq!(hold.last_applied(id).await, Some(cl.clone()));
    }
    assert_eq!(hold.processed().len(), 2);
    hold.stop().await;
}

/// T14: a buffered lock that is not ready is not noted; once the wallet reaches it, still
/// before `SyncComplete`, it is noted exactly once.
#[tokio::test(start_paused = true)]
async fn a_buffered_lock_noted_once_it_becomes_ready() {
    let (rig, a, b) = forked();
    let (mut wallets, ids) = Recorder::new(1);
    wallets.synced_to(&ids[0], &rig, a_at(&a, 4), at(4));
    let hold = Hold::spawn(&rig, wallets);
    let cl = lock(&b);

    hold.send(&cl).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(hold.noted().await.is_empty());
    hold.synced_to(&rig, &ids[0], b_at(&b, 7), 7).await;
    assert_eq!(hold.noted().await, [at(LOCKED)]);
    hold.synced_to(&rig, &ids[0], b_at(&b, 10), 10).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(hold.noted().await, [at(LOCKED)]);
    assert!(hold.applied().await.is_empty());
    hold.stop().await;
}
