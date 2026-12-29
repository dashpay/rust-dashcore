//! ChainLock manager for parallel sync.
//!
//! Handles ChainLock messages (clsig) from the network through the verifier seam: on a chain
//! with masternodes on, the masternode owner verifies them. Since ChainLocks are cumulative (all
//! blocks below the best ChainLock are implicitly locked), we only track the best validated
//! ChainLock.

use std::sync::Arc;

use dash_chain::SporkView;

use super::seam::ClOwner;
use crate::client::chain::{ChainSub, LockSeam};
use crate::client::{FailStopSource, SpvFailStop};
use crate::error::StorageError;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::hash_types::ChainLockHash;
use std::collections::HashSet;
use tokio::sync::{watch, RwLock};

use crate::storage::MetadataStorage;
use crate::sync::{ChainLockProgress, SyncEvent, BEST_CHAINLOCK_METADATA_STORAGE_KEY};

/// ChainLock manager for the parallel sync coordinator.
///
/// This manager:
/// - Subscribes to CLSig messages from the network
/// - Verifies them through its seam
/// - Tracks only the best validated ChainLock
/// - Emits ChainLockReceived events
pub struct ChainLockManager<M: MetadataStorage> {
    /// SPORK_19, the client's one instance: while it reads off, a P2P CLSIG is dropped unread.
    sporks: Arc<dyn SporkView>,
    /// Current progress of the manager.
    pub(super) progress: ChainLockProgress,
    /// Metadata storage for persisting the best chainlock.
    metadata_storage: Arc<RwLock<M>>,
    /// The best ChainLock: one validated in this run, or the metadata row loaded at open. It is
    /// the highest except on the owner path, where a lock step 7 applies replaces, at any height,
    /// a best lock the owner did not verify. `best_verified` says whether the owner verified it.
    best_chainlock: Option<ChainLock>,
    /// Whether the owner verified the current best lock in this run.
    pub(super) best_verified: bool,
    /// Wakes the starter after the stored lock was checked or skipped.
    pub(super) restore_done: Option<tokio::sync::oneshot::Sender<()>>,
    /// On the owner path, where the best lock goes once the owner verified it in this run: the
    /// lagged wallet dispatch resyncs from it.
    verified_tx: Option<watch::Sender<Option<ChainLock>>>,
    /// ChainLock hashes that have been requested (to avoid duplicate requests).
    pub(super) requested_chainlocks: HashSet<ChainLockHash>,
    /// Whether masternode data is ready: the one-shot ready transition ran.
    pub(super) masternode_ready: bool,
    /// The verifier seam: on a chain, the masternode owner once linked; `NoEngine` without one.
    pub(super) seam: LockSeam<Box<ClOwner>>,
    /// The owner path's chain subscriber, for the published `cl_floor`.
    pub(super) chain: Option<ChainSub>,
    /// On a chain, the fail-stop latch a failed save of the best lock's row trips.
    fail: Option<Arc<SpvFailStop>>,
}

impl<M: MetadataStorage> ChainLockManager<M> {
    /// Create a new ChainLock manager.
    #[cfg(test)]
    pub(crate) async fn new(metadata_storage: Arc<RwLock<M>>) -> Self {
        let on = crate::client::config_sporks(&crate::client::ClientConfig::testnet());
        Self::new_with_sporks(metadata_storage, on).await
    }

    /// Create a manager on the client's SPORK_19 instance. With ChainLocks on it loads the best
    /// lock's metadata row, which the owner path checks at restore.
    pub(crate) async fn new_with_sporks(
        metadata_storage: Arc<RwLock<M>>,
        sporks: Arc<dyn SporkView>,
    ) -> Self {
        let chainlocks_enabled = sporks.chainlocks_enabled();
        let mut manager = Self {
            sporks,
            progress: ChainLockProgress::default(),
            metadata_storage,
            best_chainlock: None,
            best_verified: false,
            restore_done: None,
            verified_tx: None,
            requested_chainlocks: HashSet::new(),
            masternode_ready: false,
            seam: LockSeam::NoEngine(Arc::default()),
            chain: None,
            fail: None,
        };

        // TODO: Move load_best_chainlock() and save_best_chainlock() to MetadataStorage trait.
        if chainlocks_enabled {
            manager.load_best_chainlock().await;
        }

        manager
    }

    /// This manager tripping `fail` when the best lock's row cannot be saved.
    pub(crate) fn with_fail_stop(mut self, fail: Arc<SpvFailStop>) -> Self {
        self.fail = Some(fail);
        self
    }

    /// This manager on `seam`.
    pub(crate) fn with_seam(mut self, seam: LockSeam<Box<ClOwner>>) -> Self {
        self.seam = seam;
        self
    }

    /// The owner path, when the seam is the owner's.
    #[cfg(test)]
    pub(crate) fn owner(&self) -> Option<&ClOwner> {
        match &self.seam {
            LockSeam::Owner(o) => Some(o),
            _ => None,
        }
    }

    /// This manager with a chain subscriber, for the owner path's late lock; `None` leaves it off.
    pub(crate) fn with_chain(mut self, chain: Option<ChainSub>) -> Self {
        self.chain = chain;
        self
    }

    /// Hands the owner path the owner's `PendingVerified` receiver.
    #[cfg(test)]
    pub(crate) fn set_pending(&mut self, pending: crate::client::chain::PendingRx) {
        if let LockSeam::Owner(o) = &mut self.seam {
            o.pending = Some(pending);
        }
    }

    pub(crate) fn restore_signal(&mut self) -> tokio::sync::oneshot::Receiver<()> {
        let (done, restored) = tokio::sync::oneshot::channel();
        self.restore_done = Some(done);
        restored
    }

    pub(crate) fn set_verified_sender(&mut self, verified: watch::Sender<Option<ChainLock>>) {
        self.verified_tx = Some(verified);
    }

    /// Sends the best lock to the verified channel while the owner verified it in this run.
    pub(super) fn publish_verified(&self) {
        if let Some(verified) = self.verified_tx.as_ref().filter(|_| self.best_verified) {
            verified.send_replace(self.best_chainlock.clone());
        }
    }

    pub(crate) fn stored_chainlock(&self) -> Option<&ChainLock> {
        self.best_chainlock.as_ref()
    }

    pub(super) fn chainlocks_enabled(&self) -> bool {
        self.sporks.chainlocks_enabled()
    }

    /// Apply the masternode-ready transition. Returns the [`Self::ready_event`] to
    /// re-broadcast, if any.
    pub(super) fn on_masternode_ready(&mut self) -> Option<SyncEvent> {
        self.masternode_ready = true;
        self.ready_event()
    }

    /// The best lock as a validated event for downstream consumers once masternode data is
    /// ready and ChainLocks are on: on the owner path only when the owner verified that exact
    /// lock in this run, and on any other seam never.
    pub(super) fn ready_event(&self) -> Option<SyncEvent> {
        let can_rebroadcast = match self.seam {
            LockSeam::Owner(_) => self.best_verified,
            _ => false,
        };
        if !self.masternode_ready || !can_rebroadcast || !self.chainlocks_enabled() {
            return None;
        }
        Some(SyncEvent::ChainLockReceived {
            chain_lock: self.best_chainlock.clone()?,
            validated: true,
        })
    }

    /// A lock step 7 applied on the owner path, which moved the header chain's floor to it: the
    /// best lock, verified in this run, and its metadata row, so the dispatch's resync and the
    /// ready re-broadcast read what the owner applied. It replaces a best lock the owner did not
    /// verify in this run at any height, as a stored lock refused at open. A lock at or below a
    /// verified best lock counts as valid and leaves the best lock and its row.
    pub(super) async fn applied(&mut self, chainlock: &ChainLock) {
        self.progress.add_valid(1);
        if self.best_verified
            && self
                .best_chainlock
                .as_ref()
                .is_some_and(|best| best.block_height >= chainlock.block_height)
        {
            return;
        }
        self.best_verified = true;
        self.progress.update_best_validated_height(chainlock.block_height);
        self.best_chainlock = Some(chainlock.clone());
        self.save_best_chainlock().await;
        self.publish_verified();
    }

    /// Persist the best chainlock to metadata storage. The header step already committed the lock
    /// (`ChainMeta.cl`), so a failure loses no floor, but it means the store refuses every later
    /// write: it trips the fail-stop, except when the store is closing for a stop.
    async fn save_best_chainlock(&self) {
        let Some(chainlock) = &self.best_chainlock else {
            return;
        };
        let bytes = match serde_json::to_vec(chainlock) {
            Ok(bytes) => bytes,
            Err(e) => {
                tracing::warn!("Failed to serialize best chainlock: {}", e);
                return;
            }
        };
        let mut storage = self.metadata_storage.write().await;
        match storage.store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes).await {
            Ok(()) => {}
            Err(e @ StorageError::ShuttingDown) => {
                tracing::debug!("The best chainlock was not saved: {}", e);
            }
            Err(e) => match &self.fail {
                Some(fail) => {
                    let what = "saving the best ChainLock";
                    fail.trip_error(what, &e.into(), FailStopSource::Storage);
                }
                None => tracing::warn!("Failed to persist best chainlock: {}", e),
            },
        }
    }

    /// Load the best chainlock from metadata storage and restore progress.
    pub(super) async fn load_best_chainlock(&mut self) {
        let storage = self.metadata_storage.read().await;
        match storage.load_metadata::<ChainLock>(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await {
            Ok(Some(chainlock)) => {
                let height = chainlock.block_height;
                tracing::info!("Restored persisted ChainLock at height {}", height);
                self.progress.update_best_validated_height(height);
                self.best_chainlock = Some(chainlock);
            }
            Ok(None) => {
                tracing::debug!("No persisted chainlock found (fresh start)");
            }
            Err(e) => {
                tracing::warn!("Failed to load persisted chainlock: {}", e);
            }
        }
    }
}

impl<M: MetadataStorage> std::fmt::Debug for ChainLockManager<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainLockManager")
            .field("progress", &self.progress)
            .field("best_height", &self.best_chainlock.as_ref().map(|cl| cl.block_height))
            .field("masternode_ready", &self.masternode_ready)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::StorageResult;
    use crate::network::{MessageType, NetworkManager, PeerRef};
    use crate::storage::{DiskStorageManager, PersistentMetadataStorage, StorageManager};
    use crate::sync::{ManagerIdentifier, SyncManager, SyncManagerProgress, SyncState};
    use crate::test_utils::{test_socket_address, MockNetworkManager};
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::BlockHash;

    type TestChainLockManager = ChainLockManager<PersistentMetadataStorage>;

    async fn create_test_manager() -> TestChainLockManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        ChainLockManager::new(storage.metadata()).await
    }

    async fn create_test_manager_with_config(
        config: &crate::client::ClientConfig,
    ) -> TestChainLockManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let sporks = crate::client::config_sporks(config);
        ChainLockManager::new_with_sporks(storage.metadata(), sporks).await
    }

    fn testnet_sporks(enabled: bool) -> Arc<dash_chain::StaticSporks> {
        let config = crate::client::ClientConfig::testnet().with_chainlocks_enabled(Some(enabled));
        crate::client::config_sporks(&config)
    }

    async fn create_test_manager_with_storage(
        storage: &DiskStorageManager,
    ) -> TestChainLockManager {
        ChainLockManager::new(storage.metadata()).await
    }

    fn peer() -> PeerRef {
        PeerRef::mock(test_socket_address(1), 0)
    }

    fn create_test_chainlock(height: u32) -> ChainLock {
        ChainLock {
            block_height: height,
            block_hash: BlockHash::all_zeros(),
            signature: BLSSignature::from([0u8; 96]),
        }
    }

    #[tokio::test]
    async fn inventory_requests_follow_the_announcing_connection() {
        use dashcore::network::message::NetworkMessage;
        use dashcore::network::message_blockdata::Inventory;

        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let old = mock.peer(test_socket_address(1));
        mock.set_connected(0);
        mock.set_connected(1);
        let live = mock.peer(old.addr());
        let item = Inventory::ChainLock(dashcore::hash_types::ChainLockHash::all_zeros());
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
    async fn test_chainlock_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::ChainLock);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), [MessageType::ChainLock, MessageType::Inv]);
    }

    /// Buffered `MasternodeStateUpdated` events delivered during
    /// `WaitingForConnections` must not force a `Synced` transition.
    /// `MasternodesManager` re-emits the event once it completes its next
    /// sync cycle after reconnect, so dropping it here is safe.
    #[tokio::test]
    async fn test_handle_sync_event_drops_masternode_state_updated_in_waiting_for_connections() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::WaitingForConnections);

        let event = SyncEvent::MasternodeStateUpdated {
            height: 100,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert!(!manager.masternode_ready);
    }

    /// The first `MasternodeStateUpdated` is the one-shot ready transition: the manager reads
    /// `Synced`, and later updates and header batches emit nothing.
    #[tokio::test]
    async fn the_first_masternode_update_is_the_one_shot_ready_transition() {
        let mut manager = create_test_manager().await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let headers = SyncEvent::BlockHeadersStored {
            tip_height: 100,
        };
        assert!(manager.handle_sync_event(&headers, &network).await.unwrap().is_empty());
        assert!(!manager.masternode_ready);
        let event = SyncEvent::MasternodeStateUpdated {
            height: 100,
        };
        assert!(manager.handle_sync_event(&event, &network).await.unwrap().is_empty());
        assert!(manager.masternode_ready);
        assert_eq!(manager.state(), SyncState::Synced);
        for event in [event, headers] {
            assert!(manager.handle_sync_event(&event, &network).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn explicit_off_disables_chainlocks_on_a_test_chain() {
        let config = crate::client::ClientConfig::testnet().with_chainlocks_enabled(Some(false));
        let mut manager = create_test_manager_with_config(&config).await;
        manager.masternode_ready = true;
        let chainlock = create_test_chainlock(100);

        let events = manager.chainlock_by_seam(&chainlock, Some(&peer())).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.progress.valid(), 0);
        assert_eq!(manager.progress.invalid(), 0);
        assert!(manager.best_chainlock.is_none());

        let fork = crate::client::chain::tests::step::Forked::new(Some(false)).await;
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager =
            ChainLockManager::new_with_sporks(storage.metadata(), fork.setup.sporks.clone()).await;
        manager.masternode_ready = true;
        assert_eq!(
            Arc::as_ptr(&manager.sporks) as *const (),
            Arc::as_ptr(&fork.setup.sporks) as *const ()
        );
        let lock = fork.lock_on_b();
        let clsig = ChainLock {
            block_height: lock.height,
            block_hash: crate::bridge::headers::block_hash_from_base(&lock.hash),
            signature: BLSSignature::from([0u8; 96]),
        };
        assert!(manager.chainlock_by_seam(&clsig, Some(&peer())).await.unwrap().is_empty());
        let reply = fork.host.handle().apply_chainlock(lock).await.unwrap();
        assert!(!reply.snap.cl_enabled_observed);
        assert_eq!(reply.snap.tip.tip_hash, fork.a[5].hash(), "the heavier branch, by work");
    }

    #[tokio::test]
    async fn regtest_default_disables_chainlocks() {
        let config = crate::client::ClientConfig::regtest();
        let mut manager = create_test_manager_with_config(&config).await;
        manager.masternode_ready = true;

        let lock = create_test_chainlock(100);
        let events = manager.chainlock_by_seam(&lock, Some(&peer())).await.unwrap();

        assert!(events.is_empty());
        assert!(manager.best_chainlock.is_none());
    }

    /// With ChainLocks on, the `NoEngine` seam verifies nothing: a lock reads unvalidated and
    /// never becomes the best one.
    #[tokio::test]
    async fn the_no_engine_seam_reads_every_lock_unvalidated() {
        let mut manager = create_test_manager().await;
        manager.masternode_ready = true;
        let lock = create_test_chainlock(100);
        let events = manager.chainlock_by_seam(&lock, Some(&peer())).await.unwrap();
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::ChainLockReceived {
                validated: false,
                ..
            }]
        ));
        assert!(manager.best_chainlock.is_none());
        assert_eq!(manager.progress.valid(), 0);
    }

    /// The owner path's `applied`: an older lock step 7 floors after a best lock loaded at H,
    /// which the owner never verified, replaces the best lock, the progress and the metadata
    /// row. Once verified, the best lock keeps an older applied lock out.
    #[tokio::test]
    async fn an_older_applied_lock_replaces_an_unverified_loaded_best() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(create_test_chainlock(200));
            manager.save_best_chainlock().await;
        }
        let best = |m: &ChainLockManager<_>| m.best_chainlock.as_ref().map(|c| c.block_height);
        let mut manager = create_test_manager_with_storage(&storage).await;
        assert_eq!(best(&manager), Some(200), "loaded");
        assert!(!manager.best_verified);

        manager.applied(&create_test_chainlock(150)).await;
        assert_eq!(best(&manager), Some(150));
        assert!(manager.best_verified);
        assert_eq!(manager.progress.best_validated_height(), 150);
        assert_eq!(manager.progress.valid(), 1);
        assert_eq!(best(&create_test_manager_with_storage(&storage).await), Some(150), "the row");

        manager.applied(&create_test_chainlock(120)).await;
        manager.applied(&create_test_chainlock(150)).await;
        assert_eq!(best(&manager), Some(150));
        assert_eq!(manager.progress.best_validated_height(), 150);
        assert_eq!(manager.progress.valid(), 3);
        assert_eq!(best(&create_test_manager_with_storage(&storage).await), Some(150), "the row");

        manager.applied(&create_test_chainlock(250)).await;
        assert_eq!(best(&manager), Some(250));
        assert_eq!(best(&create_test_manager_with_storage(&storage).await), Some(250), "the row");
    }

    /// SB18 condition (c): a lock whose row cannot be saved trips the fail-stop, and a store
    /// closing for a stop trips nothing.
    #[tokio::test]
    async fn a_failed_save_of_the_best_lock_trips_the_fail_stop() {
        for (error, trips) in [
            (StorageError::WriteFailed("disk full".into()), Some("disk full")),
            (StorageError::ShuttingDown, None),
        ] {
            let fail = SpvFailStop::shared();
            let row = Arc::new(RwLock::new(FailingMetadata(Some(error))));
            let sporks = crate::client::config_sporks(&crate::client::ClientConfig::testnet());
            let mut manager = ChainLockManager::new_with_sporks(row, sporks)
                .await
                .with_fail_stop(Arc::clone(&fail));
            manager.applied(&create_test_chainlock(200)).await;
            assert_eq!(manager.progress.best_validated_height(), 200);
            match (trips, fail.cause()) {
                (None, None) => {}
                (Some(text), Some(cause)) => {
                    assert_eq!(cause.source, FailStopSource::Storage);
                    assert!(cause.message.starts_with("saving the best ChainLock: "), "{cause}");
                    assert!(cause.message.contains(text), "{cause}");
                }
                (_, cause) => panic!("{trips:?}: {cause:?}"),
            }
        }
    }

    /// Metadata whose one write fails.
    struct FailingMetadata(Option<StorageError>);

    #[async_trait::async_trait]
    impl MetadataStorage for FailingMetadata {
        async fn store_metadata(&mut self, _: &str, _: &[u8]) -> StorageResult<()> {
            Err(self.0.take().expect("one write"))
        }

        async fn load_metadata<T: serde::de::DeserializeOwned + Send>(
            &self,
            _: &str,
        ) -> StorageResult<Option<T>> {
            Ok(None)
        }

        async fn store_last_target_height(&mut self, _: u32) -> StorageResult<()> {
            Ok(())
        }

        async fn load_last_target_height(&self) -> StorageResult<Option<u32>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn test_chainlock_progress() {
        let mut manager = create_test_manager().await;
        manager.set_state(SyncState::Syncing);
        manager.progress.update_best_validated_height(500);
        manager.progress.add_valid(8);
        manager.progress.add_invalid(2);

        let progress = manager.progress();
        if let SyncManagerProgress::ChainLock(cp) = progress {
            assert_eq!(cp.state(), SyncState::Syncing);
            assert_eq!(cp.best_validated_height(), 500);
            assert_eq!(cp.valid(), 8);
            assert_eq!(cp.invalid(), 2);
        } else {
            panic!("Expected SyncManagerProgress::ChainLock");
        }
    }

    #[tokio::test]
    async fn test_load_from_empty_storage_returns_none() {
        let mut manager = create_test_manager().await;

        manager.load_best_chainlock().await;

        assert!(manager.best_chainlock.as_ref().is_none());
        assert_eq!(manager.progress.best_validated_height(), 0);
    }

    #[tokio::test]
    async fn test_save_and_load_chainlock_round_trip() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let chainlock = create_test_chainlock(42000);

        // Save a chainlock via the first manager
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(chainlock.clone());
            manager.save_best_chainlock().await;
        }

        // Fresh manager sharing the same storage should load the chainlock automatically
        {
            let manager = create_test_manager_with_storage(&storage).await;

            let restored = manager.best_chainlock.as_ref().expect("chainlock should be restored");
            assert_eq!(restored.block_height, 42000);
            assert_eq!(restored.block_hash, chainlock.block_hash);
            assert_eq!(restored.signature, chainlock.signature);
            assert_eq!(manager.progress.best_validated_height(), 42000);
        }
    }

    /// With ChainLocks off a stored lock is not loaded; with them on it is loaded (the row the
    /// owner path checks at restore), and a seam without the owner re-broadcasts nothing.
    #[tokio::test]
    async fn disabled_chainlocks_do_not_restore_or_rebroadcast_a_stored_lock() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let chainlock = create_test_chainlock(42000);
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(chainlock.clone());
            manager.save_best_chainlock().await;
        }
        let mut manager =
            ChainLockManager::new_with_sporks(storage.metadata(), testnet_sporks(false)).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let ready = SyncEvent::MasternodeStateUpdated {
            height: 0,
        };
        let events = manager.handle_sync_event(&ready, &network).await.unwrap();
        assert!(manager.best_chainlock.is_none());
        assert!(events.is_empty());

        assert!(storage
            .metadata()
            .read()
            .await
            .load_metadata::<ChainLock>(BEST_CHAINLOCK_METADATA_STORAGE_KEY)
            .await
            .unwrap()
            .is_some());

        let mut manager =
            ChainLockManager::new_with_sporks(storage.metadata(), testnet_sporks(true)).await;
        assert_eq!(manager.stored_chainlock(), Some(&chainlock));
        let events = manager.handle_sync_event(&ready, &network).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.masternode_ready);
    }

    #[tokio::test]
    async fn test_initialize_restores_persisted_chainlock() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let chainlock = create_test_chainlock(99999);

        // Persist a chainlock directly via metadata storage
        {
            let bytes = serde_json::to_vec(&chainlock).unwrap();
            let meta_storage = storage.metadata();
            let mut meta = meta_storage.write().await;
            meta.store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes).await.unwrap();
        }

        // Create a new manager and call initialize (the SyncManager trait method)
        let manager = create_test_manager_with_storage(&storage).await;

        let restored =
            manager.best_chainlock.as_ref().expect("chainlock should be restored after initialize");
        assert_eq!(restored.block_height, 99999);
        assert_eq!(manager.progress.best_validated_height(), 99999);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
    }

    #[tokio::test]
    async fn test_save_overwrites_previous_chainlock() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();

        // Save first chainlock
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(create_test_chainlock(100));
            manager.save_best_chainlock().await;
        }

        // Save a higher chainlock
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(create_test_chainlock(200));
            manager.save_best_chainlock().await;
        }

        // Load and verify only the latest is stored
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.load_best_chainlock().await;

            let restored = manager.best_chainlock.as_ref().expect("chainlock should be restored");
            assert_eq!(restored.block_height, 200);
        }
    }
}
