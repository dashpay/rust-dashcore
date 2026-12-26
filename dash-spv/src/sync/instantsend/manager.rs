//! InstantSend manager.
//!
//! Handles InstantSendLock messages (islock) from the network. Validates locks
//! when masternode data is available, queues them when not.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crate::sml_engine::MasternodeListEngine;
use crate::storage::BlockHeaderStorage;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::{CycleHash, InstantSendLockHash};
use dashcore::network::message_blockdata::Inventory;
use dashcore::Txid;
use tokio::sync::RwLock;

use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::sync::{InstantSendProgress, SyncEvent, SyncState};
use crate::validation::{
    InstantLockCycleValidator, InstantLockStructureValidator, InstantLockValidationError,
    InstantLockValidator, Validator,
};

/// Maximum number of pending InstantLocks awaiting validation.
const MAX_PENDING_INSTANTLOCKS: usize = 500;

/// Maximum number of inputs the pending InstantLocks hold together: two of the largest valid
/// locks, about 3.5 MB. A pending lock's signature is not checked yet, so without it 500 of the
/// largest locks take about 880 MB.
const MAX_PENDING_INPUTS: usize = 2 * InstantLockStructureValidator::MAX_INPUTS;

/// Maximum number of InstantLocks to cache.
const MAX_CACHE_SIZE: usize = 5000;

/// TTL for cached InstantLocks (1 hour).
const CACHE_TTL: Duration = Duration::from_secs(3600);

/// How long the hash of a received InstantLock is kept, so that the other peers announcing
/// the lock shortly after do not make us download it again.
const RECEIVED_TTL: Duration = Duration::from_secs(60);

/// Maximum number of InstantLocks one peer's announcements make us request per
/// [`RECEIVED_TTL`], so a peer announcing made-up hashes cannot make us track requests
/// without bound.
const MAX_REQUESTS_PER_PEER: usize = MAX_CACHE_SIZE;

/// How long a pending InstantLock is retained while awaiting the quorum data
/// needed to verify it. Locks that stay unverifiable for longer than this are
/// dropped. Expiry is time-based (not attempt-based) because re-validation can
/// now be driven from `tick` as the engine advances, so an attempt counter
/// would overrun long before an hour elapsed during a fresh sync.
const PENDING_TTL: Duration = Duration::from_secs(3600);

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
    instant_lock: InstantLock,
    hash: InstantSendLockHash,
    /// When the lock was first received, used to expire locks that never
    /// become verifiable. Uses a monotonic `Instant` so the elapsed-time TTL
    /// check is unaffected by wall-clock adjustments.
    first_seen: Instant,
}

impl PendingInstantLock {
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
    ///
    /// Both expiry paths — the advancement-independent sweep in
    /// [`expire_pending`](InstantSendManager::expire_pending) and the
    /// re-validation loop in
    /// [`validate_pending`](InstantSendManager::validate_pending) — report a
    /// dropped lock identically, so the check and its warning live here and
    /// cannot drift apart when the TTL or the message changes. Callers remain
    /// responsible for their own bookkeeping (progress counters, removal).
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
/// - Validates InstantLocks when masternode engine is available
/// - Queues InstantLocks for later validation when engine not ready
/// - Emits InstantLockReceived events
pub struct InstantSendManager<H: BlockHeaderStorage> {
    /// Current progress of the manager.
    pub(super) progress: InstantSendProgress,
    /// Shared Masternode list engine.
    engine: Arc<RwLock<MasternodeListEngine<H>>>,
    /// InstantLocks indexed by txid.
    instantlocks: HashMap<Txid, InstantLockEntry>,
    /// Pending InstantLocks awaiting the quorum data required to verify them.
    pub(super) pending_instantlocks: Vec<PendingInstantLock>,
    /// Highest masternode-list height at which every pending InstantLock has
    /// already been (re)validated.
    ///
    /// `tick` uses this to re-run validation only once the engine has advanced
    /// past this height, so a lock received before quorum sync completed is
    /// re-checked as soon as new quorum data lands — instead of waiting for the
    /// next `MasternodeStateUpdated` event, which for a freshly broadcast
    /// transaction may not arrive until the block that mines it.
    pub(super) last_validated_engine_height: Option<u32>,
    /// Hashes of the received InstantLocks, with the time they arrived.
    received: HashMap<InstantSendLockHash, Instant>,
    /// Per announcing peer, when its request window started and the locks requested in it.
    requests_by_peer: HashMap<SocketAddr, (Instant, usize)>,
}

impl<H: BlockHeaderStorage> InstantSendManager<H> {
    /// Create a new InstantSend manager.
    pub(crate) fn new(engine: Arc<RwLock<MasternodeListEngine<H>>>) -> Self {
        Self {
            progress: InstantSendProgress::default(),
            engine,
            instantlocks: HashMap::new(),
            pending_instantlocks: Vec::new(),
            last_validated_engine_height: None,
            received: HashMap::new(),
            requests_by_peer: HashMap::new(),
        }
    }

    /// Process an incoming InstantLock message, and record its hash as received unless its
    /// cycle block is not in our header chain yet. Such a lock can become valid once the
    /// headers catch up, so the other peers' copies stay wanted.
    pub(super) async fn process_instantlock(
        &mut self,
        instantlock: &InstantLock,
    ) -> SyncResult<Vec<SyncEvent>> {
        let txid = instantlock.txid;
        let hash = instantlock.hash();

        tracing::info!("Processing InstantLock for txid {}", txid);

        // Check for duplicates
        if self.instantlocks.contains_key(&txid) {
            tracing::debug!("Already have InstantLock for txid {}", txid);
            self.record_received(hash, Instant::now());
            return Ok(vec![]);
        }

        let (cycle, cycle_unknown) = {
            let engine = self.engine.read().await;
            // `height_of` reads the all-zero hash as genesis, which no lock names.
            let zero = instantlock.cyclehash == CycleHash::all_zeros();
            let height = if zero {
                None
            } else {
                engine.height_of(&instantlock.cyclehash).await?
            };
            (InstantLockCycleValidator::new(height, engine.network()), !zero && height.is_none())
        };
        let structure = InstantLockStructureValidator.validate(instantlock);
        if structure.is_err() || !cycle_unknown {
            self.record_received(hash, Instant::now());
        }
        // A malformed lock is dropped before it is queued or cached, so it can
        // neither stay pending nor shadow the genuine lock for its txid.
        let malformed = match structure {
            Err(e) => Some(e.to_string()),
            Ok(()) => cycle.validate(instantlock).err().map(|e| e.to_string()),
        };
        if let Some(e) = malformed {
            tracing::warn!("Invalid InstantLock for txid {}: {}", txid, e);
            self.progress.add_invalid(1);
            return Ok(vec![]);
        }

        // A lock stays pending while its quorum is missing; a held quorum refutes it.
        let validated = match self.verify(instantlock).await {
            Ok(()) => {
                self.progress.add_valid(1);
                true
            }
            Err(InstantLockValidationError::MissingQuorumData) => {
                if self.pending_instantlocks.iter().any(|pending| pending.hash == hash) {
                    return Ok(vec![]);
                }
                tracing::debug!("InstantLock for txid {} awaits quorum data", txid);
                self.queue_pending(PendingInstantLock {
                    instant_lock: instantlock.clone(),
                    hash,
                    first_seen: Instant::now(),
                });
                self.progress.update_pending(self.pending_instantlocks.len());
                return Ok(vec![]);
            }
            Err(e) => {
                tracing::warn!("Refuted InstantLock for txid {}: {}", txid, e);
                self.progress.add_invalid(1);
                return Ok(vec![]);
            }
        };

        // Store in cache
        let entry = InstantLockEntry {
            received_at: SystemTime::now(),
            validated,
        };
        self.store_instantlock(txid, entry);
        self.transition_synced_if_idle();

        Ok(vec![SyncEvent::InstantLockReceived {
            instant_lock: instantlock.clone(),
            validated,
        }])
    }

    /// Verifies `lock` against its stored cycle.
    async fn verify(&self, lock: &InstantLock) -> Result<(), InstantLockValidationError> {
        self.engine
            .read()
            .await
            .rotated_quorums_of_cycle(&lock.cyclehash)
            .ok_or(InstantLockValidationError::MissingQuorumData)
            .and_then(|cycle| InstantLockValidator::new(cycle).validate(lock))
    }

    /// Queue an InstantLock for later validation.
    fn queue_pending(&mut self, pending: PendingInstantLock) {
        let mut inputs: usize =
            self.pending_instantlocks.iter().map(|p| p.instant_lock.inputs.len()).sum();
        // Remove the oldest while the queue is at capacity
        while self.pending_instantlocks.len() >= MAX_PENDING_INSTANTLOCKS
            || (!self.pending_instantlocks.is_empty()
                && inputs + pending.instant_lock.inputs.len() > MAX_PENDING_INPUTS)
        {
            let dropped = self.pending_instantlocks.remove(0);
            inputs -= dropped.instant_lock.inputs.len();
            self.received.remove(&dropped.hash);
            tracing::warn!(
                "Pending InstantLocks queue at capacity, dropping oldest for txid {}",
                dropped.instant_lock.txid
            );
            self.progress.add_invalid(1);
        }
        self.pending_instantlocks.push(pending);
    }

    /// Store an InstantLock in the cache.
    fn store_instantlock(&mut self, txid: Txid, entry: InstantLockEntry) {
        self.instantlocks.insert(txid, entry);
        self.pending_instantlocks.retain(|pending| pending.instant_lock.txid != txid);
        self.progress.update_pending(self.pending_instantlocks.len());

        // Enforce cache limit by removing oldest
        if self.instantlocks.len() > MAX_CACHE_SIZE {
            let oldest =
                self.instantlocks.iter().min_by_key(|(_, e)| e.received_at).map(|(k, _)| *k);
            if let Some(key) = oldest {
                self.instantlocks.remove(&key);
            }
        }
    }

    /// Latest masternode-list height known to the shared engine, if any.
    pub(super) async fn engine_height(&self) -> Option<u32> {
        self.engine.read().await.masternode_lists.keys().next_back().copied()
    }

    /// Re-validate every pending InstantLock against the current engine state.
    ///
    /// Called both when a `MasternodeStateUpdated` event arrives and from `tick`
    /// once the engine has advanced. Locks that verify are emitted as validated
    /// `InstantLockReceived` events, and locks a held quorum refutes are
    /// dropped. Locks that still can't be verified are re-queued until they
    /// either become verifiable or exceed [`PENDING_TTL`].
    ///
    /// `now` is the current time used for TTL expiry; production callers pass
    /// `Instant::now()`. It is threaded in (rather than read here) so tests can
    /// drive expiry with a future instant without back-dating `first_seen` —
    /// see [`PendingInstantLock::is_expired`].
    pub(super) async fn validate_pending(&mut self, now: Instant) -> SyncResult<Vec<SyncEvent>> {
        // Snapshot the height we are validating against before doing the work so
        // `tick` knows not to re-run until the engine advances past it.
        let engine_height = self.engine_height().await;

        let pending = std::mem::take(&mut self.pending_instantlocks);
        let mut events = Vec::new();
        let mut rejected = 0;

        for pending_lock in pending {
            let txid = pending_lock.instant_lock.txid;
            if self.instantlocks.contains_key(&txid) {
                continue;
            }

            // Drop locks that have been awaiting quorum data for too long.
            if pending_lock.is_expired_logged(now) {
                self.received.remove(&pending_lock.hash);
                self.progress.add_invalid(1);
                continue;
            }

            match self.verify(&pending_lock.instant_lock).await {
                Ok(()) => {
                    self.progress.add_valid(1);
                    self.store_instantlock(
                        txid,
                        InstantLockEntry {
                            received_at: SystemTime::now(),
                            validated: true,
                        },
                    );
                    events.push(SyncEvent::InstantLockReceived {
                        instant_lock: pending_lock.instant_lock.clone(),
                        validated: true,
                    });
                }
                // Still can't validate, re-queue
                Err(InstantLockValidationError::MissingQuorumData) => {
                    self.queue_pending(pending_lock)
                }
                Err(_) => {
                    if self.instantlocks.get(&txid).is_some_and(|entry| !entry.validated) {
                        self.instantlocks.remove(&txid);
                    }
                    rejected += 1;
                }
            }
        }

        if rejected > 0 {
            tracing::warn!("Dropped {} pending InstantLocks refuted by a held quorum", rejected);
            self.progress.add_invalid(rejected);
        }
        self.last_validated_engine_height = engine_height;
        self.progress.update_pending(self.pending_instantlocks.len());
        Ok(events)
    }

    /// Returns the InstantLocks announced in `inv` that were not received yet.
    pub(super) fn locks_to_request(&self, inv: &[Inventory]) -> Vec<InstantSendLockHash> {
        inv.iter()
            .filter_map(|item| match item {
                Inventory::InstantSendLock(hash) if !self.received.contains_key(hash) => {
                    Some(*hash)
                }
                _ => None,
            })
            .collect()
    }

    /// Requests `locks`, announced by `peer`, until [`MAX_REQUESTS_PER_PEER`] is used up. A lock
    /// `peer` is already to be asked for does not count again, since repeating it sends nothing.
    pub(super) async fn request_locks(
        &mut self,
        peer: SocketAddr,
        locks: &[InstantSendLockHash],
        now: Instant,
        network: &Arc<dyn NetworkManager>,
    ) {
        let (start, requested) = self.requests_by_peer.entry(peer).or_insert((now, 0));
        if now.saturating_duration_since(*start) >= RECEIVED_TTL {
            *start = now;
            *requested = 0;
        }
        for (done, hash) in locks.iter().enumerate() {
            if *requested >= MAX_REQUESTS_PER_PEER {
                tracing::warn!(
                    "Requested {} InstantLocks announced by {} within {}s, ignoring {}",
                    MAX_REQUESTS_PER_PEER,
                    peer,
                    RECEIVED_TTL.as_secs(),
                    locks.len() - done
                );
                break;
            }
            if network.request_instant_lock(peer, *hash).await {
                *requested += 1;
            }
        }
    }

    /// Records the hash of a received InstantLock, so that its later announcements are not
    /// requested. At [`MAX_CACHE_SIZE`] the oldest hash makes room, since the newest locks are
    /// the ones other peers are still announcing.
    fn record_received(&mut self, hash: InstantSendLockHash, now: Instant) {
        if self.received.len() >= MAX_CACHE_SIZE && !self.received.contains_key(&hash) {
            let oldest = self.received.iter().min_by_key(|(_, at)| **at).map(|(h, _)| *h);
            if let Some(oldest) = oldest {
                self.received.remove(&oldest);
            }
        }
        self.received.insert(hash, now);
    }

    /// Forgets the received hashes and the request windows older than [`RECEIVED_TTL`].
    pub(super) fn expire_received(&mut self, now: Instant) {
        self.received.retain(|_, at| now.saturating_duration_since(*at) < RECEIVED_TTL);
        self.requests_by_peer
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < RECEIVED_TTL);
    }

    /// Prune old entries from the cache.
    pub(super) fn prune_old_entries(&mut self) {
        let now = SystemTime::now();
        self.instantlocks.retain(|_, entry| {
            now.duration_since(entry.received_at).map(|d| d < CACHE_TTL).unwrap_or(true)
        });
    }

    /// Clears pending locks on disconnect while retaining verified cache entries. Their hashes
    /// are forgotten too, so a peer announcing them again makes us download them again.
    pub(super) fn clear_unvalidated_on_disconnect(&mut self) {
        for pending in self.pending_instantlocks.drain(..) {
            self.received.remove(&pending.hash);
        }
        self.instantlocks.retain(|_, entry| entry.validated);
        self.progress.update_pending(0);
    }

    /// Drop pending locks that have outlived [`PENDING_TTL`] without running BLS
    /// verification.
    ///
    /// This is the cheap, advancement-independent half of expiry: `tick` calls
    /// it on every tick so a lock that never becomes verifiable is dropped after
    /// an hour even when the masternode engine height is static. Full
    /// re-validation (which does run BLS) stays in
    /// [`validate_pending`](Self::validate_pending) and only runs when the engine
    /// advances. Returns the number of locks expired.
    ///
    /// `now` is the current time used for TTL expiry; production callers pass
    /// `Instant::now()`. It is threaded in (rather than read here) so tests can
    /// drive expiry with a future instant without back-dating `first_seen` —
    /// see [`PendingInstantLock::is_expired`].
    pub(super) fn expire_pending(&mut self, now: Instant) -> usize {
        let before = self.pending_instantlocks.len();
        let received = &mut self.received;
        self.pending_instantlocks.retain(|pending| {
            let expired = pending.is_expired_logged(now);
            if expired {
                received.remove(&pending.hash);
            }
            !expired
        });
        let expired = before - self.pending_instantlocks.len();
        if expired > 0 {
            self.progress.add_invalid(expired as u32);
            self.progress.update_pending(self.pending_instantlocks.len());
        }
        expired
    }

    /// Transition to [`SyncState::Synced`] once no pending validations remain.
    ///
    /// Shared by the event-driven (`handle_sync_event`) and tick-driven
    /// revalidation paths so both resolve the manager's state the same way when
    /// the last pending lock is validated or expired. No-op unless the manager
    /// is currently `Syncing` or `WaitForEvents`.
    pub(super) fn transition_synced_if_idle(&mut self) {
        if self.pending_instantlocks.is_empty()
            && matches!(self.progress.state(), SyncState::Syncing | SyncState::WaitForEvents)
        {
            self.progress.set_state(SyncState::Synced);
            tracing::info!("InstantSend manager synced (no pending validations)");
        }
    }

    /// Get the number of pending InstantLocks awaiting validation.
    pub fn pending_count(&self) -> usize {
        self.pending_instantlocks.len()
    }
}

impl<H: BlockHeaderStorage> std::fmt::Debug for InstantSendManager<H> {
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
    use crate::network::{MessageType, NetworkManager, RequestKey};
    use crate::sml_engine::test_support::{mainnet_fixture_is_lock, TestEngine};
    use crate::sync::{ManagerIdentifier, SyncManager, SyncManagerProgress, SyncState};
    use crate::test_utils::{
        test_socket_address, FailingFrom, MockHeaderStorage, MockNetworkManager,
    };
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::hash_types::CycleHash;
    use dashcore::network::message::NetworkMessage;
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::{BlockHash, Network, OutPoint};
    use std::sync::atomic::AtomicUsize;
    use test_case::test_case;

    /// Insert an empty masternode list at `height` so the shared engine reports a
    /// new tip height. Empty lists carry no rotated quorums, so InstantLock
    /// verification still fails — which is exactly what we want when exercising
    /// the "engine advanced but the needed quorum is still absent" path.
    async fn advance_engine_height(manager: &TestInstantSendManager, height: u32) {
        let mut engine = manager.engine.write().await;
        engine.masternode_lists.insert(
            height,
            MasternodeList::empty(BlockHash::from_byte_array([height as u8; 32]), height),
        );
    }

    fn no_op_network() -> Arc<dyn NetworkManager> {
        Arc::new(crate::test_utils::MockNetworkManager::new())
    }

    /// A pending lock whose `first_seen` is the current instant. Expiry is
    /// driven by the `now` passed to `tick_at`/`expire_pending`, not by
    /// back-dating this field — see [`past_ttl`].
    fn fresh_pending(txid: Txid) -> PendingInstantLock {
        let instant_lock = create_test_instantlock(txid);
        PendingInstantLock {
            hash: instant_lock.hash(),
            instant_lock,
            first_seen: Instant::now(),
        }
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
            cyclehash: BlockHash::dummy(CYCLE_START),
            signature: BLSSignature::from([1u8; 96]), // Non-zero signature
        }
    }

    type TestInstantSendManager = InstantSendManager<MockHeaderStorage>;

    /// A height that starts a DKG cycle on mainnet and testnet.
    const CYCLE_START: u32 = 288;

    fn engine_knowing_the_cycle(network: Network) -> TestEngine {
        let mut engine = TestEngine::empty(network);
        engine.feed_block_height(CYCLE_START, BlockHash::dummy(CYCLE_START));
        engine
    }

    fn create_test_manager() -> TestInstantSendManager {
        let engine = engine_knowing_the_cycle(Network::Testnet);
        InstantSendManager::new(Arc::new(RwLock::new(engine)))
    }

    #[tokio::test]
    async fn test_instantsend_manager_new() {
        let manager = create_test_manager();
        assert_eq!(manager.identifier(), ManagerIdentifier::InstantSend);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), [MessageType::IsDLock, MessageType::Inv]);
    }

    /// Buffered `MasternodeStateUpdated` events delivered during
    /// `WaitingForConnections` must not run validation or transition state.
    /// `pending_instantlocks` is cleared on disconnect and
    /// `MasternodesManager` re-emits the event after reconnect.
    #[tokio::test]
    async fn test_handle_sync_event_drops_masternode_state_updated_in_waiting_for_connections() {
        use crate::network::NetworkManager;
        use crate::sync::SyncEvent;
        use crate::test_utils::MockNetworkManager;

        let mut manager = create_test_manager();
        manager.set_state(SyncState::WaitingForConnections);

        let event = SyncEvent::MasternodeStateUpdated {
            height: 100,
            qr_info_result: None,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
    }

    #[tokio::test]
    async fn test_instantsend_duplicate_handling() {
        let mut manager = create_test_manager();

        let txid = Txid::from_byte_array([1u8; 32]);
        let islock1 = create_test_instantlock(txid);
        let islock2 = create_test_instantlock(txid);

        // First should process
        let events1 = manager.process_instantlock(&islock1).await.unwrap();
        assert!(events1.is_empty());
        assert_eq!(manager.pending_count(), 1);

        // Second should be ignored as duplicate
        let events2 = manager.process_instantlock(&islock2).await.unwrap();
        assert!(events2.is_empty());
        assert_eq!(manager.pending_count(), 1);
    }

    /// An announced InstantLock is requested from each peer announcing it, and not again once
    /// received until [`RECEIVED_TTL`] passed. One peer's announcements request at most
    /// [`MAX_REQUESTS_PER_PEER`] locks per [`RECEIVED_TTL`], not counting repeated ones.
    #[tokio::test]
    async fn test_islock_announcements_are_requested_until_received_and_bounded() {
        let mut manager = create_test_manager();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let lock = create_test_instantlock(Txid::from_byte_array([1; 32]));
        let announce = |hashes: &[InstantSendLockHash]| {
            NetworkMessage::Inv(hashes.iter().map(|h| Inventory::InstantSendLock(*h)).collect())
                .into()
        };
        let requested = |peers: &[u8], hashes: &[InstantSendLockHash]| {
            peers
                .iter()
                .flat_map(|peer| hashes.iter().map(|h| (test_socket_address(*peer), *h)))
                .collect::<Vec<_>>()
        };

        for peer in [1, 2] {
            let peer = test_socket_address(peer);
            manager.handle_message(peer, announce(&[lock.hash()]), &network).await.unwrap();
        }
        assert_eq!(mock.instant_lock_requests().await, requested(&[1, 2], &[lock.hash()]));

        let reply = NetworkMessage::ISLock(lock.clone()).into();
        manager.handle_message(test_socket_address(1), reply, &network).await.unwrap();
        assert_eq!(mock.released_keys().await, [RequestKey::InstantLock(lock.hash())]);
        manager
            .handle_message(test_socket_address(3), announce(&[lock.hash()]), &network)
            .await
            .unwrap();
        assert_eq!(mock.instant_lock_requests().await, requested(&[1, 2], &[lock.hash()]));

        mock.clear_sent().await;
        manager.tick_at(Instant::now() + RECEIVED_TTL, &network).await.unwrap();
        manager
            .handle_message(test_socket_address(3), announce(&[lock.hash()]), &network)
            .await
            .unwrap();
        assert_eq!(mock.instant_lock_requests().await, requested(&[3], &[lock.hash()]));

        mock.clear_sent().await;
        let flood: Vec<InstantSendLockHash> = (0..=MAX_REQUESTS_PER_PEER as u32)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..4].copy_from_slice(&i.to_le_bytes());
                InstantSendLockHash::from_byte_array(bytes)
            })
            .collect();
        let (within, beyond) = flood.split_at(MAX_REQUESTS_PER_PEER - 1);
        let flooder = test_socket_address(4);
        for hashes in [within, within, beyond] {
            manager.handle_message(flooder, announce(hashes), &network).await.unwrap();
        }
        let expected = requested(&[4], &[within, within, &beyond[..1]].concat());
        assert_eq!(mock.instant_lock_requests().await, expected);

        mock.clear_sent().await;
        let last = &flood[MAX_REQUESTS_PER_PEER..];
        manager.handle_message(test_socket_address(5), announce(last), &network).await.unwrap();
        let expected = requested(&[5], last);
        assert_eq!(mock.instant_lock_requests().await, expected, "other peers keep their budget");

        mock.clear_sent().await;
        manager.tick_at(Instant::now() + RECEIVED_TTL, &network).await.unwrap();
        let next = [create_test_instantlock(Txid::from_byte_array([2; 32])).hash()];
        manager.handle_message(flooder, announce(&next), &network).await.unwrap();
        assert_eq!(mock.instant_lock_requests().await, requested(&[4], &next));
    }

    /// A full set of received hashes drops the oldest for a new one. The locks are malformed, so
    /// none waits in the pending queue, which forgets the hashes it drops.
    #[tokio::test]
    async fn test_received_hashes_at_capacity_evict_the_oldest() {
        let mut manager = create_test_manager();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);
        let mut hashes = Vec::new();
        for i in 0..=MAX_CACHE_SIZE as u32 {
            let mut txid = [2; 32];
            txid[..4].copy_from_slice(&i.to_le_bytes());
            let mut lock = create_test_instantlock(Txid::from_byte_array(txid));
            lock.signature = BLSSignature::from([0; 96]);
            hashes.push(lock.hash());
            let reply = NetworkMessage::ISLock(lock).into();
            manager.handle_message(peer, reply, &network).await.unwrap();
        }

        let (oldest, newest) = (hashes[0], hashes[MAX_CACHE_SIZE]);
        let inv = vec![Inventory::InstantSendLock(oldest), Inventory::InstantSendLock(newest)];
        manager.handle_message(peer, NetworkMessage::Inv(inv).into(), &network).await.unwrap();
        assert_eq!(mock.instant_lock_requests().await, [(peer, oldest)]);
    }

    enum Discard {
        Disconnect,
        FullQueue,
        Expiry,
        /// Expiry found while the pending locks are validated again.
        ExpiryOnValidation,
    }

    /// A lock dropped while it waits for its quorum is requested again when announced.
    #[test_case(Discard::Disconnect; "on disconnect")]
    #[test_case(Discard::FullQueue; "by a full pending queue")]
    #[test_case(Discard::Expiry; "by its expiry")]
    #[test_case(Discard::ExpiryOnValidation; "by its expiry on validation")]
    #[tokio::test]
    async fn test_discarded_pending_islock_is_requested_again(discard: Discard) {
        let mut manager = create_test_manager();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);
        let lock = create_test_instantlock(Txid::from_byte_array([1; 32]));
        let reply = NetworkMessage::ISLock(lock.clone()).into();
        manager.handle_message(peer, reply, &network).await.unwrap();
        assert_eq!(manager.pending_count(), 1);

        match discard {
            Discard::Disconnect => manager.on_disconnect(),
            Discard::FullQueue => {
                for i in 0..MAX_PENDING_INSTANTLOCKS as u32 {
                    let mut txid = [2; 32];
                    txid[..4].copy_from_slice(&i.to_le_bytes());
                    let other = create_test_instantlock(Txid::from_byte_array(txid));
                    let reply = NetworkMessage::ISLock(other).into();
                    manager.handle_message(peer, reply, &network).await.unwrap();
                }
            }
            Discard::Expiry => assert_eq!(manager.expire_pending(past_ttl()), 1),
            Discard::ExpiryOnValidation => {
                assert!(manager.validate_pending(past_ttl()).await.unwrap().is_empty());
            }
        }
        assert!(manager.pending_instantlocks.iter().all(|pending| pending.hash != lock.hash()));

        let announce = NetworkMessage::Inv(vec![Inventory::InstantSendLock(lock.hash())]).into();
        manager.handle_message(peer, announce, &network).await.unwrap();
        assert_eq!(mock.instant_lock_requests().await, [(peer, lock.hash())]);
    }

    /// A lock whose processing fails, or whose cycle block the headers do not hold yet, is
    /// requested again when another peer announces it.
    #[test_case(false; "on a storage failure")]
    #[test_case(true; "while its cycle block is unknown")]
    #[tokio::test]
    async fn test_islock_failing_to_process_is_requested_again(unknown_cycle: bool) {
        let cycle = BlockHash::dummy(CYCLE_START);
        let headers = FailingFrom {
            inner: MockHeaderStorage::new([(cycle, CYCLE_START)].into()),
            unreadable: cycle,
            readable: 0,
            reads: AtomicUsize::new(0),
            hangs: false,
        };
        let engine = MasternodeListEngine::new_without_validation(
            Network::Testnet,
            Arc::new(RwLock::new(headers)),
        );
        let mut manager = InstantSendManager::new(Arc::new(RwLock::new(engine)));
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut lock = create_test_instantlock(Txid::from_byte_array([1; 32]));
        if unknown_cycle {
            lock.cyclehash = CycleHash::from_byte_array([9; 32]);
        }

        let reply = NetworkMessage::ISLock(lock.clone()).into();
        let result = manager.handle_message(test_socket_address(1), reply, &network).await;
        assert_eq!(result.is_ok(), unknown_cycle, "{result:?}");

        let peer = test_socket_address(2);
        let announce = NetworkMessage::Inv(vec![Inventory::InstantSendLock(lock.hash())]).into();
        manager.handle_message(peer, announce, &network).await.unwrap();
        assert_eq!(mock.instant_lock_requests().await, [(peer, lock.hash())]);
    }

    #[test_case(|lock| lock.txid = Txid::all_zeros(); "null txid")]
    #[test_case(|lock| lock.signature = BLSSignature::from([0; 96]); "zero signature")]
    #[test_case(|lock| lock.inputs.clear(); "no inputs")]
    #[test_case(|lock| lock.inputs[0].txid = Txid::all_zeros(); "null input txid")]
    #[tokio::test]
    async fn a_malformed_lock_of_an_unknown_cycle_is_dropped(malform: fn(&mut InstantLock)) {
        let mut manager = create_test_manager();
        let txid = Txid::from_byte_array([1u8; 32]);
        let mut malformed = create_test_instantlock(txid);
        malform(&mut malformed);

        let events = manager.process_instantlock(&malformed).await.unwrap();

        assert!(events.is_empty(), "no InstantLockReceived for a malformed lock");
        assert_eq!(manager.pending_count(), 0, "a malformed lock is not kept pending");
        assert!(manager.instantlocks.is_empty(), "a malformed lock is not cached");
        assert_eq!(manager.progress.invalid(), 1);

        // Not cached, so the well-formed lock for the transaction still gets in.
        let events = manager.process_instantlock(&create_test_instantlock(txid)).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
    }

    /// A lock its complete, verified cycle refutes is not kept pending.
    #[tokio::test]
    async fn should_reject_lock_refuted_by_its_complete_cycle() {
        let engine = TestEngine::mainnet_fixture();
        let mut manager = InstantSendManager::new(Arc::new(RwLock::new(engine)));
        let mut forged = mainnet_fixture_is_lock();
        forged.signature = BLSSignature::from([1; 96]);

        let events = manager.process_instantlock(&forged).await.unwrap();
        assert!(events.is_empty(), "a refuted lock emits no event: {events:?}");
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.progress.invalid(), 1);

        // A known block that does not start a DKG cycle is no cycle.
        let mut inside_cycle = mainnet_fixture_is_lock();
        let engine = manager.engine.read().await;
        let cycle_height = engine.height_of(&inside_cycle.cyclehash).await.unwrap().unwrap();
        inside_cycle.cyclehash = engine.block_hash_at(cycle_height + 1).unwrap();
        drop(engine);
        assert!(manager.process_instantlock(&inside_cycle).await.unwrap().is_empty());
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.progress.invalid(), 2);

        let events = manager.process_instantlock(&mainnet_fixture_is_lock()).await.unwrap();
        assert!(
            matches!(
                events.as_slice(),
                [SyncEvent::InstantLockReceived {
                    validated: true,
                    ..
                }]
            ),
            "the genuine lock for the txid still gets in: {events:?}"
        );
    }

    #[tokio::test]
    async fn should_queue_distinct_locks_once_while_cycle_is_missing() {
        let engine = Arc::new(RwLock::new(engine_knowing_the_cycle(Network::Mainnet)));
        let mut manager = InstantSendManager::new(engine);
        let mut genuine = mainnet_fixture_is_lock();
        genuine.cyclehash = BlockHash::dummy(CYCLE_START);
        let mut forged = genuine.clone();
        forged.inputs[0].vout += 1;
        for lock in [&forged, &genuine, &genuine] {
            assert!(manager.process_instantlock(lock).await.unwrap().is_empty());
        }
        assert_eq!(manager.pending_count(), 2);
    }

    #[tokio::test]
    async fn test_instantsend_pending_queue() {
        let mut manager = create_test_manager();

        // Without masternode engine, InstantLocks should be queued
        let txid = Txid::from_byte_array([1u8; 32]);
        let islock = create_test_instantlock(txid);
        let _ = manager.process_instantlock(&islock).await.unwrap();

        assert_eq!(manager.pending_count(), 1);

        // A lock naming a block the chain does not hold can never verify.
        let mut unknown_cycle = create_test_instantlock(Txid::from_byte_array([12; 32]));
        unknown_cycle.cyclehash = CycleHash::from_byte_array([9; 32]);
        manager.process_instantlock(&unknown_cycle).await.unwrap();
        assert_eq!(manager.pending_count(), 1);

        // Diffs use the all-zero hash for genesis, but no lock names it.
        let mut zero_cycle = create_test_instantlock(Txid::from_byte_array([13; 32]));
        zero_cycle.cyclehash = CycleHash::all_zeros();
        manager.process_instantlock(&zero_cycle).await.unwrap();
        assert_eq!(manager.pending_count(), 1);

        // Large locks a peer can send without signing them are capped by their inputs.
        for i in 2..12 {
            let mut large = create_test_instantlock(Txid::from_byte_array([i; 32]));
            let spent = Txid::from_byte_array([i; 32]);
            large.inputs = (0..40_000).map(|vout| OutPoint::new(spent, vout)).collect();
            manager.process_instantlock(&large).await.unwrap();
        }
        let inputs: usize =
            manager.pending_instantlocks.iter().map(|p| p.instant_lock.inputs.len()).sum();
        assert_eq!(manager.pending_count(), 2);
        assert_eq!(inputs, 80_000);
    }

    #[tokio::test]
    async fn a_lock_of_a_stored_cycle_is_queued_before_headers_are_synced() {
        let mut manager = create_test_manager();
        let network = no_op_network();
        let islock = create_test_instantlock(Txid::from_byte_array([1; 32]));

        manager
            .handle_message(test_socket_address(0), NetworkMessage::ISLock(islock).into(), &network)
            .await
            .unwrap();

        assert_eq!(manager.pending_count(), 1);
    }

    #[tokio::test]
    async fn test_instantsend_progress() {
        let mut manager = create_test_manager();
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

    #[tokio::test]
    async fn test_instantsend_accessors() {
        let mut manager = create_test_manager();

        let txid = Txid::from_byte_array([1u8; 32]);
        let islock = create_test_instantlock(txid);
        let _ = manager.process_instantlock(&islock).await.unwrap();

        assert!(!manager.instantlocks.contains_key(&txid));

        // Unknown txid
        let unknown = Txid::from_byte_array([2u8; 32]);
        assert!(!manager.instantlocks.contains_key(&unknown));
    }

    #[tokio::test]
    async fn test_unverified_locks_do_not_evict_verified_cache_entries() {
        let mut manager =
            InstantSendManager::new(Arc::new(RwLock::new(TestEngine::mainnet_fixture())));
        let genuine = mainnet_fixture_is_lock();
        manager.process_instantlock(&genuine).await.unwrap();
        for i in 0..MAX_CACHE_SIZE + 10 {
            let mut bytes = [7; 32];
            bytes[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            let lock = create_test_instantlock(Txid::from_byte_array(bytes));
            assert!(manager.process_instantlock(&lock).await.unwrap().is_empty());
        }
        assert_eq!(manager.instantlocks.len(), 1);
        assert!(manager.process_instantlock(&genuine).await.unwrap().is_empty());
    }

    /// A queued InstantLock must be re-validated by `tick` as soon as the
    /// masternode engine advances — not only when a `MasternodeStateUpdated`
    /// event happens to arrive. This is the regression behind the on-device
    /// incident: an islock received right after a fresh SPV start stayed pending
    /// until the transaction was mined because nothing re-checked it.
    #[tokio::test]
    async fn test_tick_revalidates_pending_when_engine_advances() {
        let mut manager = create_test_manager();
        let network = no_op_network();

        // A lock arrives before quorum sync: the empty engine can't verify it,
        // so it is queued.
        let txid = Txid::from_byte_array([3u8; 32]);
        let _ = manager.process_instantlock(&create_test_instantlock(txid)).await.unwrap();
        assert_eq!(manager.pending_count(), 1);
        assert_eq!(manager.last_validated_engine_height, None);

        // Engine has not advanced yet (still empty): tick must not re-validate,
        // and the pending-validation marker stays untouched.
        let events = manager.tick(&network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
        assert_eq!(manager.last_validated_engine_height, None);

        // The engine gains a new masternode-list height: tick now re-validates.
        // The needed rotated quorum is still absent, so the lock is re-queued,
        // but the marker records the height we validated against.
        advance_engine_height(&manager, 200).await;
        let events = manager.tick(&network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
        assert_eq!(manager.last_validated_engine_height, Some(200));

        // No further advance: tick must not spend work re-validating again.
        let events = manager.tick(&network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.last_validated_engine_height, Some(200));

        // Another advance re-arms re-validation.
        advance_engine_height(&manager, 201).await;
        let _ = manager.tick(&network).await.unwrap();
        assert_eq!(manager.last_validated_engine_height, Some(201));
    }

    /// Without an engine advance, `tick` must not run (potentially expensive) BLS
    /// re-validation. A *fresh* pending lock (well within its TTL) must survive
    /// the tick untouched: the advancement-independent expiry pass leaves it in
    /// place and validation never runs.
    #[tokio::test]
    async fn test_tick_skips_revalidation_without_engine_advance() {
        let mut manager = create_test_manager();
        let network = no_op_network();

        // Engine at height 100, but the marker is deliberately set ABOVE it so
        // the advancement gate (current > last) stays closed. If `validate_pending`
        // ran it would overwrite the marker down to 100 — so an unchanged marker
        // proves it did not run.
        advance_engine_height(&manager, 100).await;
        manager.last_validated_engine_height = Some(150);

        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([7u8; 32])));

        let events = manager.tick(&network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
        assert_eq!(manager.last_validated_engine_height, Some(150));
        if let SyncManagerProgress::InstantSend(progress) = manager.progress() {
            assert_eq!(progress.invalid(), 0);
        } else {
            panic!("Expected SyncManagerProgress::InstantSend");
        }
    }

    /// TTL expiry must be independent of engine advancement (finding: expire
    /// pending locks even when the engine height is static). A lock past its TTL
    /// is dropped by `tick` without the engine ever advancing and without running
    /// BLS re-validation.
    #[tokio::test]
    async fn test_tick_expires_pending_without_engine_advance() {
        let mut manager = create_test_manager();
        let network = no_op_network();

        // Close the advancement gate: engine at 100, already validated at 100.
        // `validate_pending` therefore cannot run this tick.
        advance_engine_height(&manager, 100).await;
        manager.last_validated_engine_height = Some(100);

        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([8u8; 32])));

        // Drive the tick with a `now` past the lock's TTL so the cheap expiry
        // pass drops it without back-dating `first_seen`.
        let events = manager.tick_at(past_ttl(), &network).await.unwrap();

        assert!(events.is_empty());
        // Expired purely by the advancement-independent pass.
        assert_eq!(manager.pending_count(), 0);
        // Marker untouched: only cheap expiry ran, not validation.
        assert_eq!(manager.last_validated_engine_height, Some(100));
        if let SyncManagerProgress::InstantSend(progress) = manager.progress() {
            assert_eq!(progress.invalid(), 1);
        } else {
            panic!("Expected SyncManagerProgress::InstantSend");
        }
    }

    /// When `tick` resolves the final pending lock — here by expiring it under a
    /// static engine height — the manager must leave `Syncing`, exactly as it
    /// would had the resolution come from a `MasternodeStateUpdated` event via
    /// `handle_sync_event`. Otherwise it stays stuck in `Syncing` indefinitely.
    #[tokio::test]
    async fn test_tick_transitions_synced_when_last_pending_resolved() {
        let mut manager = create_test_manager();
        let network = no_op_network();

        manager.set_state(SyncState::Syncing);
        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([4u8; 32])));

        // A `now` past the lock's TTL expires it during the tick, draining the
        // last pending lock and forcing the synced-state transition.
        let events = manager.tick_at(past_ttl(), &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// A pending lock is queued again when re-announced after a disconnect.
    #[tokio::test]
    async fn test_reannounce_after_disconnect_is_not_duplicate() {
        let mut manager = create_test_manager();

        let txid = Txid::from_byte_array([5u8; 32]);

        // The empty engine leaves the lock pending until its quorum arrives.
        let events = manager.process_instantlock(&create_test_instantlock(txid)).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
        assert!(!manager.instantlocks.contains_key(&txid));

        // Disconnect clears the pending lock before its re-announcement.
        manager.on_disconnect();
        assert_eq!(manager.pending_count(), 0);
        assert!(!manager.instantlocks.contains_key(&txid));

        // Re-announcement of the same txid is processed fresh, not deduped away.
        let events = manager.process_instantlock(&create_test_instantlock(txid)).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 1);
    }

    /// A pending lock past its [`PENDING_TTL`] is dropped and counted invalid,
    /// even when the engine has also advanced. Expiry is handled by the cheap
    /// advancement-independent pass, which drains the queue before the
    /// validation gate — so `validate_pending` never runs and the marker is left
    /// untouched (it is meaningless with no pending locks anyway).
    #[tokio::test]
    async fn test_pending_expires_after_ttl_on_revalidation() {
        let mut manager = create_test_manager();
        let network = no_op_network();

        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([9u8; 32])));

        // The lock is past its TTL (driven by the injected `now`) and still
        // unverifiable, so it is dropped and counted invalid regardless of the
        // engine advancing to height 300.
        advance_engine_height(&manager, 300).await;
        let events = manager.tick_at(past_ttl(), &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.pending_count(), 0);
        // Expiry drained the queue before the validation gate, so the marker was
        // never set by a validation pass.
        assert_eq!(manager.last_validated_engine_height, None);
        if let SyncManagerProgress::InstantSend(progress) = manager.progress() {
            assert_eq!(progress.invalid(), 1);
        } else {
            panic!("Expected SyncManagerProgress::InstantSend");
        }
    }

    /// `on_disconnect` clears queued locks and resets the re-validation marker so
    /// a lock re-received after reconnect is validated fresh.
    #[tokio::test]
    async fn test_on_disconnect_resets_validation_marker() {
        let mut manager = create_test_manager();

        advance_engine_height(&manager, 100).await;
        manager.last_validated_engine_height = Some(100);
        manager.pending_instantlocks.push(fresh_pending(Txid::from_byte_array([1u8; 32])));

        manager.on_disconnect();

        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.last_validated_engine_height, None);
    }
}
