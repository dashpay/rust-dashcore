//! ChainLock manager for parallel sync.
//!
//! Handles ChainLock messages (clsig) from the network. Validates ChainLocks
//! only after masternode data is available. Since ChainLocks are cumulative
//! (all blocks below the best ChainLock are implicitly locked), we only track
//! the best validated ChainLock.

use std::sync::Arc;

use crate::sml_engine::MasternodeListEngine;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::hash_types::ChainLockHash;
use std::collections::HashSet;
use tokio::sync::RwLock;

use crate::error::{StorageError, StorageResult, SyncResult};
use crate::storage::{BlockHeaderStorage, MetadataStorage};
use crate::sync::{ChainLockProgress, SyncEvent, BEST_CHAINLOCK_METADATA_STORAGE_KEY};
use crate::validation::{ChainLockValidationError, ChainLockValidator, Validator};
use dashcore::sml::llmq_type::network::NetworkLLMQExt;

/// ChainLock manager for the parallel sync coordinator.
///
/// This manager:
/// - Subscribes to CLSig messages from the network
/// - Validates ChainLocks only after masternode sync is complete
/// - Tracks only the best (highest) validated ChainLock
/// - Emits ChainLockReceived events
pub struct ChainLockManager<H: BlockHeaderStorage, M: MetadataStorage> {
    /// Current progress of the manager.
    pub(super) progress: ChainLockProgress,
    /// Block header storage for hash verification.
    header_storage: Arc<RwLock<H>>,
    /// Metadata storage for persisting the best chainlock.
    metadata_storage: Arc<RwLock<M>>,
    /// Masternode engine for BLS signature validation.
    masternode_engine: Arc<RwLock<MasternodeListEngine<H>>>,
    /// The best (highest height) validated ChainLock.
    best_chainlock: Option<ChainLock>,
    /// ChainLock hashes that have been requested (to avoid duplicate requests).
    pub(super) requested_chainlocks: HashSet<ChainLockHash>,
    /// Whether masternode sync is complete and we can validate signatures.
    pub(super) masternode_ready: bool,
    /// Chainlock that could not be validated yet: one that arrived before
    /// `masternode_ready`, one that failed while the engine's newest
    /// masternode list was still below its height, or one whose header has
    /// not been stored yet. Re-validated on every masternode state update and
    /// every header batch (see [`Self::revalidate_pending`]).
    pending_validation: Option<ChainLock>,
    /// Whether the signature of `pending_validation` verified.
    pending_verified: bool,
}

/// How a ChainLock's block hash compares with the stored header at its height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderMatch {
    Matches,
    Mismatch,
    /// The header is not stored yet.
    Unknown,
}

impl<H: BlockHeaderStorage, M: MetadataStorage> ChainLockManager<H, M> {
    /// Create a new ChainLock manager.
    pub(crate) async fn new(
        header_storage: Arc<RwLock<H>>,
        metadata_storage: Arc<RwLock<M>>,
        masternode_engine: Arc<RwLock<MasternodeListEngine<H>>>,
    ) -> StorageResult<Self> {
        let mut manager = Self {
            progress: ChainLockProgress::default(),
            header_storage,
            metadata_storage,
            masternode_engine,
            best_chainlock: None,
            requested_chainlocks: HashSet::new(),
            masternode_ready: false,
            pending_validation: None,
            pending_verified: false,
        };

        // TODO: Move load_best_chainlock() and save_best_chainlock() to MetadataStorage trait.
        manager.load_best_chainlock().await?;

        Ok(manager)
    }

    /// Apply the masternode-ready transition.
    ///
    /// Validates any chainlock cached in `pending_validation` (i.e. a
    /// chainlock that arrived before masternode state was available)
    /// and promotes it to `best_chainlock` on success. Returns the
    /// chainlock that should be re-broadcast to downstream consumers,
    /// preferring a freshly-promoted one over the persisted-from-disk
    /// `best_chainlock`. Returns `None` if there's nothing to surface.
    ///
    /// Re-checks the pending chainlock against its header before
    /// validating the BLS signature: at the time the chainlock was
    /// cached the header for that height may still have been missing,
    /// but by the time masternode state is ready the header has
    /// usually arrived. If the resolved header's hash disagrees with
    /// the chainlock's claimed block hash, the chainlock is dropped
    /// instead of moving the finality boundary onto a block the local
    /// chain doesn't match. While the header is still missing it stays
    /// pending.
    pub(super) async fn on_masternode_ready(&mut self) -> SyncResult<Option<ChainLock>> {
        self.masternode_ready = true;
        self.revalidate_pending().await?;
        Ok(self.best_chainlock.clone())
    }

    /// Re-validates the chainlock cached in `pending_validation` against the
    /// current masternode state and stored headers. Returns it if it validated
    /// and became the best chainlock. It stays cached while the engine still
    /// lags it or its header is missing.
    pub(super) async fn revalidate_pending(&mut self) -> SyncResult<Option<ChainLock>> {
        let Some(pending) = self.pending_validation.take() else {
            return Ok(None);
        };
        if self
            .best_chainlock
            .as_ref()
            .is_some_and(|best| best.block_height >= pending.block_height)
        {
            return Ok(None);
        }

        let header = self.match_header(&pending).await?;
        if header == HeaderMatch::Mismatch {
            self.progress.add_invalid(1);
            return Ok(None);
        }

        let validated = self.verify_signature(&pending).await.is_ok();
        if validated && header == HeaderMatch::Unknown {
            self.defer(&pending, true);
            return Ok(None);
        }
        if validated {
            self.progress.add_valid(1);
            self.progress.update_best_validated_height(pending.block_height);
            self.best_chainlock = Some(pending.clone());
            self.save_best_chainlock().await;
            return Ok(Some(pending));
        }

        if self.masternode_lists_lag(&pending).await {
            self.defer(&pending, false);
        } else {
            self.progress.add_invalid(1);
        }
        Ok(None)
    }

    /// Caches `chainlock` for a later retry in place of a lower one. One whose signature
    /// verified always takes the place of one whose signature did not, and never the reverse,
    /// so an unverified ChainLock can't evict a genuine one waiting for its header.
    fn defer(&mut self, chainlock: &ChainLock, verified: bool) {
        let replace = match &self.pending_validation {
            None => true,
            Some(_) if verified != self.pending_verified => verified,
            Some(existing) => chainlock.block_height > existing.block_height,
        };
        if replace {
            self.pending_validation = Some(chainlock.clone());
            self.pending_verified = verified;
        }
    }

    /// Verifies the signature of `chainlock` against the masternode lists around its height.
    async fn verify_signature(
        &self,
        chainlock: &ChainLock,
    ) -> Result<(), ChainLockValidationError> {
        let engine = self.masternode_engine.read().await;
        let (before, after) = engine.masternode_lists_around_height(chainlock.signing_height());
        ChainLockValidator::new(engine.network().chain_locks_type(), before, after)
            .validate(chainlock)
    }

    /// Whether the engine's newest masternode list is below the chainlock's
    /// height, so a failed validation may only mean the lists covering its
    /// signing quorum have not arrived yet.
    async fn masternode_lists_lag(&self, chainlock: &ChainLock) -> bool {
        let engine = self.masternode_engine.read().await;
        engine
            .masternode_lists
            .last_key_value()
            .is_some_and(|(&newest, _)| newest < chainlock.block_height)
    }

    /// Process an incoming ChainLock message.
    pub(super) async fn process_chainlock(
        &mut self,
        chainlock: &ChainLock,
    ) -> SyncResult<Vec<SyncEvent>> {
        let height = chainlock.block_height;
        let block_hash = chainlock.block_hash;

        tracing::info!("Processing ChainLock for height {} hash {}", height, block_hash);

        // Skip if we already have a better or equal ChainLock
        if let Some(best) = &self.best_chainlock {
            if height <= best.block_height {
                tracing::debug!(
                    "Ignoring ChainLock at height {} (best is {})",
                    height,
                    best.block_height
                );
                return Ok(vec![]);
            }
        }

        // Verify block hash matches our chain (if we have the header)
        let header = self.match_header(chainlock).await?;
        if header == HeaderMatch::Mismatch {
            tracing::warn!("ChainLock hash mismatch at height {}, rejecting", height);
            return Ok(vec![]);
        }

        // Only validate once masternode sync is complete; until then the
        // chainlock is cached for the retry `on_masternode_ready` makes.
        let validated = self.masternode_ready
            && match self.verify_signature(chainlock).await {
                Ok(()) => {
                    tracing::info!("ChainLock signature verified for height {}", height);
                    true
                }
                Err(e) => {
                    tracing::warn!("{}", e);
                    false
                }
            };
        let accepted = validated && header == HeaderMatch::Matches;

        if accepted {
            self.progress.add_valid(1);
            self.progress.update_best_validated_height(height);

            // Update best ChainLock and persist to storage
            self.best_chainlock = Some(chainlock.clone());
            self.save_best_chainlock().await;
        } else if validated {
            // A genuine signature does not make it ours: keep it pending until
            // the header arrives and its hash can be checked.
            tracing::debug!("Deferring ChainLock at height {} until its header is stored", height);
            self.defer(chainlock, true);
        } else if !self.masternode_ready {
            tracing::debug!(
                "Caching ChainLock at height {} for validation once masternode sync completes",
                height
            );
            self.defer(chainlock, false);
        } else if self.masternode_lists_lag(chainlock).await {
            tracing::debug!(
                "Deferring ChainLock at height {} until masternode lists reach it",
                height
            );
            self.defer(chainlock, false);
        } else {
            self.progress.add_invalid(1);
        }

        if !accepted {
            return Ok(vec![]);
        }
        Ok(vec![SyncEvent::ChainLockReceived(chainlock.clone())])
    }

    /// Persist the best chainlock to metadata storage. A failure is only logged: until the next
    /// chainlock is saved, a restart knows an older one.
    async fn save_best_chainlock(&self) {
        let Some(chainlock) = &self.best_chainlock else {
            return;
        };
        let saved = match serde_json::to_vec(chainlock) {
            Ok(bytes) => {
                let mut storage = self.metadata_storage.write().await;
                storage.store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes).await
            }
            Err(e) => Err(StorageError::WriteFailed(e.to_string())),
        };
        if let Err(e) = saved {
            tracing::warn!("Failed to store the best ChainLock: {}", e);
        }
    }

    /// Load the best chainlock from metadata storage and restore progress.
    pub(super) async fn load_best_chainlock(&mut self) -> StorageResult<()> {
        let storage = self.metadata_storage.read().await;
        match storage.load_metadata::<ChainLock>(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await? {
            Some(chainlock) => {
                let height = chainlock.block_height;
                tracing::info!("Restored persisted ChainLock at height {}", height);
                self.progress.update_best_validated_height(height);
                self.best_chainlock = Some(chainlock);
            }
            None => {
                tracing::debug!("No persisted chainlock found (fresh start)");
            }
        }
        Ok(())
    }

    /// Compares the ChainLock block hash with our stored header at its height.
    async fn match_header(&self, chainlock: &ChainLock) -> StorageResult<HeaderMatch> {
        let storage = self.header_storage.read().await;
        Ok(match storage.get_header(chainlock.block_height).await? {
            Some(header) if *header.hash() == chainlock.block_hash => HeaderMatch::Matches,
            Some(_) => HeaderMatch::Mismatch,
            None => HeaderMatch::Unknown,
        })
    }
}

impl<H: BlockHeaderStorage, M: MetadataStorage> std::fmt::Debug for ChainLockManager<H, M> {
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
    use crate::error::SyncError;
    use crate::network::{MessageType, NetworkManager};
    use crate::sml_engine::test_support::TestEngine;
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentMetadataStorage, StorageManager,
    };
    use crate::sync::{ManagerIdentifier, SyncManager, SyncManagerProgress, SyncState};
    use crate::test_utils::{test_socket_address, FailingMetadataStorage, MockNetworkManager};
    use crate::Network;
    use dashcore::bls_sig_utils::BLSSignature;
    use dashcore::network::message::NetworkMessage;
    use dashcore::sml::masternode_list::MasternodeList;
    use dashcore::BlockHash;
    use test_case::test_case;

    type TestChainLockManager =
        ChainLockManager<PersistentBlockHeaderStorage, PersistentMetadataStorage>;

    async fn create_test_manager() -> TestChainLockManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let engine = Arc::new(RwLock::new(MasternodeListEngine::new(
            Network::Testnet,
            storage.block_headers(),
        )));
        ChainLockManager::new(storage.block_headers(), storage.metadata(), engine).await.unwrap()
    }

    async fn create_test_manager_with_storage(
        storage: &DiskStorageManager,
    ) -> TestChainLockManager {
        let engine = Arc::new(RwLock::new(MasternodeListEngine::new(
            Network::Testnet,
            storage.block_headers(),
        )));
        ChainLockManager::new(storage.block_headers(), storage.metadata(), engine).await.unwrap()
    }

    fn create_test_chainlock(height: u32) -> ChainLock {
        ChainLock {
            block_height: height,
            block_hash: BlockHash::all_zeros(),
            signature: BLSSignature::from([0u8; 96]),
        }
    }

    /// A storage corruption met while matching a ChainLock's header is reported.
    #[tokio::test]
    async fn test_corrupted_header_storage_is_reported() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        storage.store_headers_and_corrupt_the_first_segment(20_000).await;
        let mut manager = create_test_manager_with_storage(&storage).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let result = manager
            .handle_message(
                test_socket_address(1),
                NetworkMessage::CLSig(create_test_chainlock(5)).into(),
                &network,
            )
            .await;

        assert!(matches!(result, Err(SyncError::Storage(StorageError::Corruption(_)))));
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
            qr_info_result: None,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert!(!manager.masternode_ready);
    }

    #[tokio::test]
    async fn test_chainlock_skips_validation_before_masternode_ready() {
        let mut manager = create_test_manager().await;

        // Before masternode sync, ChainLocks should not be validated
        let chainlock = create_test_chainlock(100);
        let events = manager.process_chainlock(&chainlock).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.progress.valid(), 0);
        assert_eq!(manager.progress.invalid(), 0);
        assert!(manager.best_chainlock.as_ref().is_none());
        // But the chainlock must be cached for retry once masternode
        // state arrives, rather than discarded.
        assert!(manager.pending_validation.is_some());
    }

    #[tokio::test]
    async fn test_pending_validation_keeps_highest() {
        let mut manager = create_test_manager().await;

        // Lower height first, then higher — pending_validation tracks
        // the highest seen pre-ready chainlock so the retry on
        // masternode-ready always validates the most recent.
        let _ = manager.process_chainlock(&create_test_chainlock(100)).await.unwrap();
        let _ = manager.process_chainlock(&create_test_chainlock(200)).await.unwrap();
        let _ = manager.process_chainlock(&create_test_chainlock(150)).await.unwrap();

        assert_eq!(manager.pending_validation.as_ref().map(|cl| cl.block_height), Some(200));
    }

    #[tokio::test]
    async fn test_on_masternode_ready_rejects_pending_chainlock_on_block_hash_mismatch() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = create_test_manager_with_storage(&storage).await;

        // Cache a chainlock for height 100 BEFORE any header exists.
        // It can't be checked against a header yet, so it lands in
        // `pending_validation`.
        let _ = manager.process_chainlock(&create_test_chainlock(100)).await.unwrap();
        assert!(manager.pending_validation.is_some());

        // Header for height 100 resolves later with a hash that differs
        // from the cached chainlock's `BlockHash::all_zeros()`. The
        // readiness transition must re-check the header and
        // drop the chainlock instead of moving the finality boundary.
        let header = dashcore::block::Header::dummy(100);
        storage
            .block_headers()
            .write()
            .await
            .store_headers_at_height(&[crate::types::HashedBlockHeader::from(header)], 100)
            .await
            .expect("store header at 100");

        let rebroadcast = manager.on_masternode_ready().await.unwrap();
        assert!(rebroadcast.is_none(), "mismatched chainlock must not be re-broadcast");
        assert!(
            manager.best_chainlock.as_ref().is_none(),
            "mismatched chainlock must not be persisted"
        );
        assert!(manager.pending_validation.is_none(), "pending_validation must be consumed");
        assert_eq!(manager.progress.invalid(), 1);
        assert_eq!(manager.progress.valid(), 0);
    }

    #[tokio::test]
    async fn test_on_masternode_ready_retries_pending_validation() {
        let mut manager = create_test_manager().await;
        let _ = manager.process_chainlock(&create_test_chainlock(100)).await.unwrap();
        assert!(manager.pending_validation.is_some());

        // With the default empty engine, validation fails — the
        // pending chainlock is consumed (cleared) and counted as
        // invalid; `best_chainlock` stays `None`.
        let rebroadcast = manager.on_masternode_ready().await.unwrap();
        assert!(rebroadcast.is_none());
        assert!(manager.pending_validation.is_none());
        assert!(manager.best_chainlock.as_ref().is_none());
        assert_eq!(manager.progress.invalid(), 1);
        assert!(manager.masternode_ready);
    }

    #[tokio::test]
    async fn test_chainlock_validates_after_masternode_ready() {
        let mut manager = create_test_manager().await;
        let _ = manager.on_masternode_ready().await.unwrap();

        // After masternode sync, ChainLocks should be validated (will fail with empty engine)
        let chainlock = create_test_chainlock(100);
        let events = manager.process_chainlock(&chainlock).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(manager.progress.invalid(), 1);
        assert_eq!(manager.progress.valid(), 0);
    }

    #[tokio::test]
    async fn test_chainlock_signed_above_the_newest_list_is_not_accepted() {
        let mut manager = create_test_manager().await;
        manager
            .masternode_engine
            .write()
            .await
            .masternode_lists
            .insert(100, MasternodeList::empty(BlockHash::all_zeros(), 100));
        let _ = manager.on_masternode_ready().await.unwrap();

        let events = manager.process_chainlock(&create_test_chainlock(1_000)).await.unwrap();

        assert!(events.is_empty());
        assert!(manager.best_chainlock.as_ref().is_none());
        assert_eq!(manager.progress.invalid(), 0);
        assert_eq!(manager.pending_validation.as_ref().map(|cl| cl.block_height), Some(1_000));
    }

    #[tokio::test]
    async fn test_deferred_chainlock_is_rejected_once_lists_reach_it() {
        let mut manager = create_test_manager().await;
        manager
            .masternode_engine
            .write()
            .await
            .masternode_lists
            .insert(100, MasternodeList::empty(BlockHash::all_zeros(), 100));
        let _ = manager.on_masternode_ready().await.unwrap();
        let _ = manager.process_chainlock(&create_test_chainlock(1_000)).await.unwrap();

        let event = SyncEvent::MasternodeStateUpdated {
            height: 500,
            qr_info_result: None,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        assert!(manager.handle_sync_event(&event, &network).await.unwrap().is_empty());
        assert_eq!(manager.progress.invalid(), 0);
        assert!(manager.pending_validation.is_some());

        manager
            .masternode_engine
            .write()
            .await
            .masternode_lists
            .insert(1_000, MasternodeList::empty(BlockHash::all_zeros(), 1_000));
        let event = SyncEvent::MasternodeStateUpdated {
            height: 1_000,
            qr_info_result: None,
        };
        assert!(manager.handle_sync_event(&event, &network).await.unwrap().is_empty());
        assert_eq!(manager.progress.invalid(), 1);
        assert!(manager.pending_validation.is_none());
        assert!(manager.best_chainlock.as_ref().is_none());
    }

    #[tokio::test]
    async fn test_chainlock_below_the_newest_list_is_rejected_immediately() {
        let mut manager = create_test_manager().await;
        manager
            .masternode_engine
            .write()
            .await
            .masternode_lists
            .insert(2_000, MasternodeList::empty(BlockHash::all_zeros(), 2_000));
        let _ = manager.on_masternode_ready().await.unwrap();

        let _ = manager.process_chainlock(&create_test_chainlock(1_000)).await.unwrap();

        assert_eq!(manager.progress.invalid(), 1);
        assert!(manager.pending_validation.is_none());
    }

    /// A genuine ChainLock is only accepted once its header is stored and matches, and a
    /// forged one received meanwhile does not evict it.
    #[test_case(true, false; "header matches")]
    #[test_case(false, false; "header mismatches")]
    #[test_case(true, true; "forged chainlock in between")]
    #[tokio::test]
    async fn test_genuine_chainlock_waits_for_its_header(header_matches: bool, forged: bool) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let engine = TestEngine::mainnet_fixture();
        let headers = engine.headers();
        let engine = Arc::new(RwLock::new(engine));
        let mut manager =
            ChainLockManager::new(headers, storage.metadata(), engine.clone()).await.unwrap();
        let _ = manager.on_masternode_ready().await.unwrap();

        let [chain_lock, _] = ChainLock::mainnet_fixture_pair();
        let events = manager.process_chainlock(&chain_lock).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.best_chainlock.as_ref().is_none());
        assert!(manager.pending_validation.is_some());

        if forged {
            // Signed by no quorum, above the newest masternode list.
            let forged = create_test_chainlock(chain_lock.block_height + 10_000);
            let _ = manager.process_chainlock(&forged).await.unwrap();
            assert_eq!(manager.pending_validation, Some(chain_lock.clone()));
        }

        let block_hash = if header_matches {
            chain_lock.block_hash
        } else {
            BlockHash::all_zeros()
        };
        engine.write().await.feed_block_height(chain_lock.block_height, block_hash);
        let event = SyncEvent::BlockHeadersStored {
            tip_height: chain_lock.block_height,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(manager.pending_validation.is_none());
        if header_matches {
            assert!(matches!(events.as_slice(), [SyncEvent::ChainLockReceived(_)]));
            assert_eq!(manager.best_chainlock.as_ref(), Some(&chain_lock));
        } else {
            assert!(events.is_empty());
            assert!(manager.best_chainlock.as_ref().is_none());
            assert_eq!(manager.progress.invalid(), 1);
        }
    }

    /// A genuine ChainLock whose header is already stored is accepted and reported at once.
    #[tokio::test]
    async fn test_genuine_chainlock_with_its_header_is_reported() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut engine = TestEngine::mainnet_fixture();
        let [chain_lock, _] = ChainLock::mainnet_fixture_pair();
        engine.feed_block_height(chain_lock.block_height, chain_lock.block_hash);
        let headers = engine.headers();
        let engine = Arc::new(RwLock::new(engine));
        let mut manager = ChainLockManager::new(headers, storage.metadata(), engine).await.unwrap();
        let _ = manager.on_masternode_ready().await.unwrap();

        let events = manager.process_chainlock(&chain_lock).await.unwrap();

        assert!(
            matches!(events.as_slice(), [SyncEvent::ChainLockReceived(lock)] if *lock == chain_lock)
        );
    }

    /// An error would end the manager's task and stop the client, and lose the event.
    #[tokio::test]
    async fn a_failed_save_does_not_lose_the_chainlock() {
        let [chain_lock, _] = ChainLock::mainnet_fixture_pair();
        let mut engine = TestEngine::mainnet_fixture();
        engine.feed_block_height(chain_lock.block_height, chain_lock.block_hash);
        let metadata = Arc::new(RwLock::new(FailingMetadataStorage));
        let mut manager =
            ChainLockManager::new(engine.headers(), metadata, Arc::new(RwLock::new(engine)))
                .await
                .unwrap();
        let _ = manager.on_masternode_ready().await.unwrap();

        let events = manager.process_chainlock(&chain_lock).await.unwrap();

        assert!(
            matches!(events.as_slice(), [SyncEvent::ChainLockReceived(lock)] if *lock == chain_lock)
        );
    }

    #[tokio::test]
    async fn test_chainlock_keeps_only_best() {
        let mut manager = create_test_manager().await;

        // Manually set a best chainlock
        manager.best_chainlock = Some(create_test_chainlock(200));

        // Lower height should be ignored
        let chainlock_lower = create_test_chainlock(150);
        manager.process_chainlock(&chainlock_lower).await.unwrap();
        assert!(manager.pending_validation.is_none());

        // Equal height should also be ignored
        let chainlock_equal = create_test_chainlock(200);
        manager.process_chainlock(&chainlock_equal).await.unwrap();
        assert!(manager.pending_validation.is_none());

        // Higher height should be processed
        let chainlock_higher = create_test_chainlock(300);
        manager.process_chainlock(&chainlock_higher).await.unwrap();
        assert_eq!(manager.pending_validation, Some(chainlock_higher));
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
    async fn test_corrupted_persisted_chainlock_fails_construction() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        storage
            .metadata()
            .write()
            .await
            .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, b"not json")
            .await
            .unwrap();
        let engine = Arc::new(RwLock::new(MasternodeListEngine::new(
            Network::Testnet,
            storage.block_headers(),
        )));

        let result =
            ChainLockManager::new(storage.block_headers(), storage.metadata(), engine).await;

        assert!(matches!(result, Err(StorageError::Corruption(_))));
    }

    #[tokio::test]
    async fn test_load_from_empty_storage_returns_none() {
        let mut manager = create_test_manager().await;

        manager.load_best_chainlock().await.unwrap();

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
    async fn test_process_chainlock_persists_on_validation() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = create_test_manager_with_storage(&storage).await;

        // Without masternode ready, chainlocks are not validated and not persisted
        let chainlock = create_test_chainlock(500);
        manager.process_chainlock(&chainlock).await.unwrap();
        assert!(manager.best_chainlock.as_ref().is_none());

        // Verify nothing was persisted
        {
            let meta_storage = storage.metadata();
            let meta = meta_storage.read().await;
            let loaded =
                meta.load_metadata::<ChainLock>(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await.unwrap();
            assert!(loaded.is_none());
        }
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
            manager.load_best_chainlock().await.unwrap();

            let restored = manager.best_chainlock.as_ref().expect("chainlock should be restored");
            assert_eq!(restored.block_height, 200);
        }
    }

    #[tokio::test]
    async fn test_lower_chainlock_rejected_after_load() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();

        // Save chainlock at height 200
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.best_chainlock = Some(create_test_chainlock(200));
            manager.save_best_chainlock().await;
        }

        // Load and try to process a lower chainlock
        {
            let mut manager = create_test_manager_with_storage(&storage).await;
            manager.load_best_chainlock().await.unwrap();

            // Try to process a lower chainlock
            let lower_chainlock = create_test_chainlock(100);
            let events = manager.process_chainlock(&lower_chainlock).await.unwrap();

            // Should be rejected (no events)
            assert_eq!(events.len(), 0);

            // Best should still be 200
            let best = manager.best_chainlock.as_ref().expect("should have best chainlock");
            assert_eq!(best.block_height, 200);
        }
    }
}
