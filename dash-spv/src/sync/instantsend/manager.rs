//! InstantSend manager.
//!
//! Handles InstantSendLock messages (islock) from the network through the verifier seam: on a
//! chain with masternodes on, the masternode owner verifies them. Locks it cannot verify yet wait
//! in the retry set.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::client::chain::{LockSeam, OwnerSeam, Retry};
use dash_evo::locks::ISLOCK_MAX_INPUTS;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hashes::sha256d;
use dashcore::Txid;

use crate::sync::{InstantSendProgress, SyncState};

/// Maximum number of pending InstantLocks awaiting validation.
const MAX_PENDING_INSTANTLOCKS: usize = 500;

/// Maximum number of inputs the pending InstantLocks hold together: two of the largest valid
/// locks, about 3.5 MB. A pending lock's signature is not checked yet, so without it 500 of the
/// largest locks take about 880 MB.
const MAX_PENDING_INPUTS: usize = 2 * ISLOCK_MAX_INPUTS;

/// Maximum number of validated InstantLocks to cache.
const MAX_CACHE_SIZE: usize = 5000;

/// TTL for cached InstantLocks (1 hour).
pub(crate) const CACHE_TTL: Duration = Duration::from_secs(3600);

/// How long a pending InstantLock is retained while awaiting the quorum data
/// needed to verify it. Locks that stay unverifiable for longer than this are
/// dropped. Expiry is time-based (not attempt-based): a lock is retried on each
/// of the owner's generations, so an attempt counter would overrun long before
/// an hour elapsed during a fresh sync.
pub(crate) const PENDING_TTL: Duration = Duration::from_secs(3600);

/// The counted IS checks a peer's deliveries get in a window on the owner's path; past them its
/// further locks are dropped unchecked.
pub(crate) const PEER_CHECKS: u32 = 8;

/// The alternate locks a txid's retry entry keeps: other locks for it that read `Retry`.
pub(super) const ALTERNATE_LOCKS: usize = 4;

/// A peer's counted checks since its window started, at an instant and the owner's `tip_seq`.
pub(super) struct PeerWindow {
    pub(super) start: tokio::time::Instant,
    pub(super) tip_seq: u64,
    pub(super) n: u32,
}

impl PeerWindow {
    /// Whether the window is open at `now` and the owner's `tip_seq`: within [`PENDING_TTL`] of
    /// its start, and the tip not moved past its own.
    pub(super) fn open(&self, now: tokio::time::Instant, tip_seq: u64) -> bool {
        now < self.start + PENDING_TTL && tip_seq <= self.tip_seq
    }
}

/// Entry in the InstantLock cache.
#[derive(Debug, Clone)]
pub struct InstantLockEntry {
    /// When the InstantLock was received.
    pub received_at: SystemTime,
    /// Whether the BLS signature was validated.
    pub validated: bool,
}

/// Pending InstantLock awaiting the quorum data required to verify it.
#[derive(Debug, Clone)]
pub(super) struct PendingInstantLock {
    /// The InstantLock data.
    pub(super) instant_lock: InstantLock,
    /// When the lock was first received, used to expire locks that never
    /// become verifiable. Uses a monotonic `Instant` so the elapsed-time TTL
    /// check is unaffected by wall-clock adjustments.
    first_seen: Instant,
    /// Its peer and `g_lock`.
    pub(super) retry: Retry,
    /// The hashes of the other locks for its txid checked against it. The locks themselves can be
    /// large, and nothing limits their inputs.
    pub(super) shadows: Vec<sha256d::Hash>,
}

impl PendingInstantLock {
    pub(super) fn new(instant_lock: InstantLock, first_seen: Instant, retry: Retry) -> Self {
        Self {
            instant_lock,
            first_seen,
            retry,
            shadows: Vec::new(),
        }
    }

    /// Whether this pending lock has outlived [`PENDING_TTL`] as of `now`.
    ///
    /// Uses [`Instant::saturating_duration_since`], which clamps to zero
    /// instead of panicking when `now` precedes `first_seen`. The current time
    /// is threaded in by the caller (production passes `Instant::now()`; tests
    /// pass a fabricated future instant) so expiry can be exercised without
    /// back-dating `first_seen`. Back-dating an `Instant` by subtraction
    /// (`Instant::now() - PENDING_TTL`) underflows and panics on platforms
    /// whose `Instant` epoch sits near zero — notably Windows, where the clock
    /// starts at boot — because an `Instant` cannot represent a time before its
    /// epoch.
    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.first_seen) > PENDING_TTL
    }

    /// [`is_expired`](Self::is_expired), logging the drop when it returns true.
    fn is_expired_logged(&self, now: Instant) -> bool {
        let expired = self.is_expired(now);
        if expired {
            tracing::warn!(
                "Dropping InstantLock for txid {} after awaiting quorum data for over {}s",
                self.instant_lock.txid,
                PENDING_TTL.as_secs()
            );
        }
        expired
    }
}

/// InstantSend manager.
///
/// This manager:
/// - Subscribes to ISLock messages from the network
/// - Verifies InstantLocks through its seam
/// - Keeps the locks it cannot verify yet in the retry set
/// - Emits InstantLockReceived events
pub struct InstantSendManager {
    /// Current progress of the manager.
    pub(super) progress: InstantSendProgress,
    /// InstantLocks indexed by txid.
    pub(super) instantlocks: HashMap<Txid, InstantLockEntry>,
    /// Pending InstantLocks awaiting the quorum data required to verify them.
    pub(super) pending_instantlocks: Vec<PendingInstantLock>,
    /// The verifier seam: on a chain, the masternode owner once linked; `NoEngine` without one.
    pub(super) seam: LockSeam<OwnerSeam>,
    /// Each peer address's counted checks in its current window: a reconnect keeps it.
    pub(super) peer_checks: HashMap<SocketAddr, PeerWindow>,
}

impl InstantSendManager {
    /// Create a new InstantSend manager.
    pub(crate) fn new() -> Self {
        Self {
            progress: InstantSendProgress::default(),
            instantlocks: HashMap::new(),
            pending_instantlocks: Vec::new(),
            seam: LockSeam::NoEngine(Arc::default()),
            peer_checks: HashMap::new(),
        }
    }

    /// This manager on `seam`.
    pub(crate) fn with_seam(mut self, seam: LockSeam<OwnerSeam>) -> Self {
        self.seam = seam;
        self
    }

    /// Queue an InstantLock for later validation.
    pub(super) fn queue_pending(&mut self, pending: PendingInstantLock) {
        let mut inputs: usize =
            self.pending_instantlocks.iter().map(|p| p.instant_lock.inputs.len()).sum();
        // Remove the oldest while the queue is at capacity
        while self.pending_instantlocks.len() >= MAX_PENDING_INSTANTLOCKS
            || (!self.pending_instantlocks.is_empty()
                && inputs + pending.instant_lock.inputs.len() > MAX_PENDING_INPUTS)
        {
            let dropped = self.pending_instantlocks.remove(0);
            inputs -= dropped.instant_lock.inputs.len();
            tracing::warn!(
                "Pending InstantLocks queue at capacity, dropping oldest for txid {}",
                dropped.instant_lock.txid
            );
            self.progress.add_invalid(1);
            self.drop_unvalidated(dropped.instant_lock.txid);
        }
        self.pending_instantlocks.push(pending);
    }

    /// Store an InstantLock in the cache, or validate the entry `txid` already has. Over
    /// [`MAX_CACHE_SIZE`] validated entries, the oldest of them leaves. An unvalidated entry
    /// neither counts nor leaves here: its txid keeps a retry entry, and those are capped.
    pub(super) fn store_instantlock(&mut self, txid: Txid, entry: InstantLockEntry) {
        let validated = entry.validated;
        let cached = self.instantlocks.entry(txid).or_insert(entry);
        cached.validated |= validated;

        if self.instantlocks.len() <= MAX_CACHE_SIZE {
            return;
        }
        let validated = || self.instantlocks.iter().filter(|(_, e)| e.validated);
        if validated().count() > MAX_CACHE_SIZE {
            let oldest = validated().min_by_key(|(_, e)| e.received_at).map(|(txid, _)| *txid);
            if let Some(txid) = oldest {
                self.instantlocks.remove(&txid);
            }
        }
    }

    /// `txid`'s retry entries.
    pub(super) fn retry_entries(&self, txid: Txid) -> impl Iterator<Item = &PendingInstantLock> {
        self.pending_instantlocks.iter().filter(move |p| p.instant_lock.txid == txid)
    }

    /// Drops `txid`'s cache entry unless it is validated or `txid` keeps a retry entry, so a later
    /// delivery is checked again.
    pub(super) fn drop_unvalidated(&mut self, txid: Txid) {
        if self.retry_entries(txid).next().is_none()
            && self.instantlocks.get(&txid).is_some_and(|entry| !entry.validated)
        {
            self.instantlocks.remove(&txid);
        }
    }

    /// Prune old entries from the cache.
    pub(super) fn prune_old_entries(&mut self) {
        self.prune_at(SystemTime::now());
    }

    /// [`Self::prune_old_entries`] at `now`. An unvalidated entry whose txid keeps a retry entry
    /// stays, as in [`Self::drop_unvalidated`].
    pub(crate) fn prune_at(&mut self, now: SystemTime) {
        let pending = &self.pending_instantlocks;
        self.instantlocks.retain(|txid, entry| {
            let fresh =
                now.duration_since(entry.received_at).map(|d| d < CACHE_TTL).unwrap_or(true);
            let held = || pending.iter().any(|p| p.instant_lock.txid == *txid);
            fresh || (!entry.validated && held())
        });
    }

    /// Drop cached InstantLock entries that were never BLS-validated and keep no retry entry.
    ///
    /// Called on disconnect. The `instantlocks` cache is what a delivery dedupes against, so if
    /// an unvalidated entry survived a disconnect the same lock re-announced after reconnect would
    /// be treated as a duplicate and never checked again. Validated entries are kept — their
    /// locks are already final. The retry-set entries survive, with their cache entries.
    pub(super) fn clear_unvalidated_on_disconnect(&mut self) {
        let kept: HashSet<Txid> =
            self.pending_instantlocks.iter().map(|pending| pending.instant_lock.txid).collect();
        self.instantlocks.retain(|txid, entry| entry.validated || kept.contains(txid));
        self.progress.update_pending(self.pending_instantlocks.len());
    }

    /// Drop pending locks that have outlived [`PENDING_TTL`] without running BLS
    /// verification.
    ///
    /// `tick` calls it on every tick so a lock that never becomes verifiable is dropped after
    /// an hour. Returns the number of locks expired.
    ///
    /// `now` is the current time used for TTL expiry; production callers pass
    /// `Instant::now()`. It is threaded in (rather than read here) so tests can
    /// drive expiry with a future instant without back-dating `first_seen` —
    /// see [`PendingInstantLock::is_expired`].
    pub(crate) fn expire_pending(&mut self, now: Instant) -> usize {
        let before = self.pending_instantlocks.len();
        let mut retried = Vec::new();
        self.pending_instantlocks.retain(|pending| {
            let expired = pending.is_expired_logged(now);
            if expired {
                retried.push(pending.instant_lock.txid);
            }
            !expired
        });
        for txid in retried {
            self.drop_unvalidated(txid);
        }
        let expired = before - self.pending_instantlocks.len();
        if expired > 0 {
            self.progress.add_invalid(expired as u32);
            self.progress.update_pending(self.pending_instantlocks.len());
        }
        expired
    }

    /// Transition to [`SyncState::Synced`] once no pending validations remain.
    ///
    /// Shared by the event-driven (`handle_sync_event`) and tick-driven paths so both resolve
    /// the manager's state the same way when the last pending lock is validated or expired. No-op
    /// unless the manager is currently `Syncing` or `WaitForEvents`.
    pub(super) fn transition_synced_if_idle(&mut self) {
        if self.pending_instantlocks.is_empty()
            && matches!(self.progress.state(), SyncState::Syncing | SyncState::WaitForEvents)
        {
            self.progress.set_state(SyncState::Synced);
            tracing::info!("InstantSend manager synced (no pending validations)");
        }
    }

    /// The lock in `txid`'s retry entry.
    #[cfg(test)]
    pub(crate) fn retry_lock(&self, txid: Txid) -> Option<&InstantLock> {
        let mut entries = self.pending_instantlocks.iter();
        entries.find(|p| p.instant_lock.txid == txid).map(|p| &p.instant_lock)
    }

    /// Get the number of pending InstantLocks awaiting validation.
    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.pending_instantlocks.len()
    }
}

impl std::fmt::Debug for InstantSendManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstantSendManager")
            .field("progress", &self.progress)
            .field("cached", &self.instantlocks.len())
            .field("pending", &self.pending_instantlocks.len())
            .finish()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::chain::Verdict;
    use crate::network::{MessageType, NetworkManager, PeerRef};
    use crate::sync::{ManagerIdentifier, SyncEvent, SyncManager, SyncManagerProgress, SyncState};
    use crate::test_utils::{test_socket_address, MockNetworkManager};
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::hash_types::CycleHash;
    use dashcore::OutPoint;

    fn no_op_network() -> Arc<dyn NetworkManager> {
        Arc::new(MockNetworkManager::new())
    }

    fn peer() -> PeerRef {
        PeerRef::mock(test_socket_address(1), 0)
    }

    fn retry() -> Retry {
        Retry {
            peer: peer(),
            g_lock: 0,
        }
    }

    /// A pending lock whose `first_seen` is the current instant. Expiry is
    /// driven by the `now` passed to `tick_at`/`expire_pending`, not by
    /// back-dating this field — see [`past_ttl`].
    fn fresh_pending(txid: Txid) -> PendingInstantLock {
        PendingInstantLock::new(create_test_instantlock(txid), Instant::now(), retry())
    }

    /// An injected "now" far enough past a [`fresh_pending`] lock's `first_seen`
    /// that the lock counts as expired (`first_seen + PENDING_TTL + 1s`).
    ///
    /// Built additively from `Instant::now()`, so it never underflows. Expiry
    /// used to be simulated by back-dating `first_seen` to
    /// `Instant::now() - PENDING_TTL`, but subtracting from an `Instant` panics
    /// on platforms whose `Instant` epoch is near zero — notably Windows, whose
    /// monotonic clock starts at boot — because an `Instant` cannot represent a
    /// time before its epoch. Driving expiry with a future `now` instead keeps
    /// the test portable.
    fn past_ttl() -> Instant {
        Instant::now() + PENDING_TTL + Duration::from_secs(1)
    }

    fn create_test_instantlock(txid: Txid) -> InstantLock {
        InstantLock {
            version: 1,
            inputs: vec![OutPoint::new(Txid::from_byte_array([2u8; 32]), 0)],
            txid,
            cyclehash: CycleHash::all_zeros(),
            signature: BLSSignature::from([1u8; 96]), // Non-zero signature
        }
    }

    fn entry(validated: bool) -> InstantLockEntry {
        InstantLockEntry {
            received_at: SystemTime::now(),
            validated,
        }
    }

    #[tokio::test]
    async fn inventory_requests_follow_the_announcing_connection() {
        use dashcore::network::message::NetworkMessage;
        use dashcore::network::message_blockdata::Inventory;

        let mut manager = InstantSendManager::new();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let old = mock.peer(test_socket_address(1));
        mock.set_connected(0);
        mock.set_connected(1);
        let live = mock.peer(old.addr());
        let item =
            Inventory::InstantSendLock(dashcore::hash_types::InstantSendLockHash::all_zeros());
        let inv = NetworkMessage::Inv(vec![item]);
        manager.handle_message(old, inv.clone().into(), &network).await.unwrap();
        assert!(
            mock.sent_to_messages().await.is_empty(),
            "stale inventory reached the new connection"
        );
        manager.handle_message(live.clone(), inv.into(), &network).await.unwrap();
        assert_eq!(mock.sent_on_messages(), [(live, NetworkMessage::GetData(vec![item]))]);
    }

    #[tokio::test]
    async fn test_instantsend_manager_new() {
        let manager = InstantSendManager::new();
        assert_eq!(manager.identifier(), ManagerIdentifier::InstantSend);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), [MessageType::IsDLock, MessageType::Inv]);
        assert!(matches!(manager.seam, LockSeam::NoEngine(_)));
    }

    /// Buffered `MasternodeStateUpdated` events delivered during
    /// `WaitingForConnections` must not transition state.
    #[tokio::test]
    async fn test_handle_sync_event_drops_masternode_state_updated_in_waiting_for_connections() {
        let mut manager = InstantSendManager::new();
        manager.set_state(SyncState::WaitingForConnections);

        let event = SyncEvent::MasternodeStateUpdated {
            height: 100,
        };
        let events = manager.handle_sync_event(&event, &no_op_network()).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
    }

    /// Without the owner, each delivered lock reads unvalidated, counts invalid, and is neither
    /// kept pending nor cached, so a later delivery of its txid is checked again.
    #[tokio::test]
    async fn the_no_engine_seam_reads_every_lock_unvalidated_and_keeps_none() {
        let mut manager = InstantSendManager::new();
        let lock = create_test_instantlock(Txid::from_byte_array([1u8; 32]));
        for n in 1..=2 {
            let events = manager.instantlock_by_seam(&lock, Some(&peer())).await.unwrap();
            assert!(matches!(
                events.as_slice(),
                [SyncEvent::InstantLockReceived {
                    validated: false,
                    ..
                }]
            ));
            assert_eq!(manager.pending_count(), 0);
            assert!(manager.instantlocks.is_empty());
            assert_eq!(manager.progress.invalid(), n);
        }
        assert!(manager.instantlock_by_seam(&lock, None).await.unwrap().is_empty());
    }

    /// A lock for a txid with a validated cache entry is not checked again.
    #[tokio::test]
    async fn a_lock_for_a_validated_txid_is_not_checked_again() {
        let mut manager = InstantSendManager::new();
        let txid = Txid::from_byte_array([1u8; 32]);
        manager.store_instantlock(txid, entry(true));
        let lock = create_test_instantlock(txid);
        assert!(manager.instantlock_by_seam(&lock, Some(&peer())).await.unwrap().is_empty());
        assert_eq!(manager.progress.invalid(), 0);
    }

    #[tokio::test]
    async fn test_instantsend_progress() {
        let mut manager = InstantSendManager::new();
        manager.set_state(SyncState::Syncing);
        manager.progress.update_pending(2);
        manager.progress.add_valid(8);
        manager.progress.add_invalid(2);

        let progress = manager.progress();
        if let SyncManagerProgress::InstantSend(progress) = progress {
            assert_eq!(progress.state(), SyncState::Syncing);
            assert_eq!(progress.valid(), 8);
            assert_eq!(progress.invalid(), 2);
            assert_eq!(progress.pending(), 2);
            assert!(progress.last_activity().elapsed().as_secs() < 1);
        } else {
            panic!("Expected SyncManagerProgress::InstantSend");
        }
    }

    #[test]
    fn test_instantsend_cache_limit() {
        let mut manager = InstantSendManager::new();
        for i in 0..MAX_CACHE_SIZE + 10 {
            let mut bytes = [0u8; 32];
            bytes[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            manager.store_instantlock(Txid::from_byte_array(bytes), entry(true));
        }
        assert_eq!(manager.instantlocks.len(), MAX_CACHE_SIZE);
    }

    /// The size limit counts and evicts validated entries only: a full cache loses none of them
    /// to locks waiting for a retry, and the oldest one when a waiting lock is validated.
    #[test]
    fn waiting_locks_do_not_evict_validated_entries() {
        let mut manager = InstantSendManager::new();
        let txid = |i: u32| {
            let mut bytes = [0u8; 32];
            bytes[0..4].copy_from_slice(&i.to_le_bytes());
            Txid::from_byte_array(bytes)
        };
        let at = |i: u32| InstantLockEntry {
            received_at: SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(i)),
            validated: true,
        };
        let full = MAX_CACHE_SIZE as u32;
        for i in 0..full {
            manager.store_instantlock(txid(i), at(i));
        }
        let waiting: Vec<_> = (full..full + 10).map(|i| create_test_instantlock(txid(i))).collect();
        for lock in &waiting {
            manager.on_islock(lock, peer(), Verdict::Retry, 0);
        }
        assert_eq!(manager.pending_count(), waiting.len());
        assert!((0..full).all(|i| manager.instantlocks.contains_key(&txid(i))));

        manager.on_islock(&waiting[0], peer(), Verdict::Verified, 0);

        assert_eq!(manager.instantlocks.len(), MAX_CACHE_SIZE + waiting.len() - 1);
        assert!(!manager.instantlocks.contains_key(&txid(0)), "the oldest validated entry leaves");
        assert!(waiting.iter().all(|lock| manager.instantlocks.contains_key(&lock.txid)));
    }

    /// The pending locks hold at most two of the largest valid locks' inputs together.
    #[test]
    fn pending_locks_are_capped_by_their_inputs() {
        let mut manager = InstantSendManager::new();
        for b in 1..=3u8 {
            let mut pending = fresh_pending(Txid::from_byte_array([b; 32]));
            pending.instant_lock.inputs = vec![pending.instant_lock.inputs[0]; ISLOCK_MAX_INPUTS];
            manager.queue_pending(pending);
        }
        let kept: Vec<Txid> =
            manager.pending_instantlocks.iter().map(|p| p.instant_lock.txid).collect();
        assert_eq!(kept, [2u8, 3].map(|b| Txid::from_byte_array([b; 32])));
        assert_eq!(manager.progress.invalid(), 1);
    }

    /// A lock that verifies on arrival and drains the pending set leaves `Syncing`.
    #[test]
    fn a_verified_lock_that_drains_the_pending_set_leaves_syncing() {
        let mut manager = InstantSendManager::new();
        let pending = fresh_pending(Txid::from_byte_array([4u8; 32]));
        let lock = pending.instant_lock.clone();
        manager.set_state(SyncState::Syncing);
        manager.queue_pending(pending);

        manager.on_islock(&lock, peer(), Verdict::Verified, 0);

        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// A fresh pending lock (well within its TTL) survives a tick untouched.
    #[tokio::test]
    async fn test_tick_keeps_a_fresh_pending_lock() {
        let mut manager = InstantSendManager::new();
        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([7u8; 32])));

        let events = manager.tick(&no_op_network()).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
        assert_eq!(manager.progress.invalid(), 0);
    }

    /// A pending lock past its [`PENDING_TTL`] is dropped by `tick` and counted invalid.
    #[tokio::test]
    async fn test_tick_expires_pending_after_ttl() {
        let mut manager = InstantSendManager::new();
        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([8u8; 32])));

        let events = manager.tick_at(past_ttl(), &no_op_network()).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.progress.invalid(), 1);
    }

    /// When `tick` resolves the final pending lock — here by expiring it — the manager must
    /// leave `Syncing`, exactly as it would had the resolution come from a
    /// `MasternodeStateUpdated` event via `handle_sync_event`. Otherwise it stays stuck in
    /// `Syncing` indefinitely.
    #[tokio::test]
    async fn test_tick_transitions_synced_when_last_pending_resolved() {
        let mut manager = InstantSendManager::new();

        manager.set_state(SyncState::Syncing);
        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([4u8; 32])));

        let events = manager.tick_at(past_ttl(), &no_op_network()).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// A disconnect drops the unvalidated cache entries of txids without a retry entry, so a
    /// lock re-announced after reconnect is checked again; validated entries and the retry set
    /// with its entries stay.
    #[test]
    fn a_disconnect_drops_unvalidated_entries_without_a_retry_entry() {
        let mut manager = InstantSendManager::new();
        let [seen, retried, validated] = [5u8, 6, 7].map(|b| Txid::from_byte_array([b; 32]));
        manager.store_instantlock(seen, entry(false));
        manager.store_instantlock(retried, entry(false));
        manager.store_instantlock(validated, entry(true));
        manager.queue_pending(fresh_pending(retried));

        manager.on_disconnect();

        assert!(!manager.instantlocks.contains_key(&seen));
        assert!(manager.instantlocks.contains_key(&retried));
        assert!(manager.instantlocks.contains_key(&validated));
        assert_eq!(manager.pending_count(), 1);
    }
}
