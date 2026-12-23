//! Filter headers manager for parallel sync.
//!
//! Downloads compact block filter headers (BIP 157/158). Reacts to BlockHeadersStored
//! events to know when new headers are available. Emits FilterHeadersStored events.

use std::net::SocketAddr;
use std::sync::Arc;

use dashcore::hash_types::FilterHeader;
use dashcore::network::message_filter::CFHeaders;
use tokio::sync::RwLock;

use super::pipeline::FilterHeadersPipeline;
use super::record::FilterRecord;
use crate::error::{SyncError, SyncResult};
use crate::network::{NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage};
use crate::sync::filter_headers::util::compute_filter_headers;
use crate::sync::progress::ProgressPercentage;
use crate::sync::{FilterHeadersProgress, SyncEvent, SyncManager, SyncState};

/// Filter headers manager for downloading compact block filter headers.
///
/// This manager:
/// - Subscribes to BlockHeadersStored events to know when to start/resume
/// - Downloads filter headers using pipelined requests
/// - Emits FilterHeadersStored events for FiltersManager
///
/// Generic over:
/// - `H: BlockHeaderStorage` for reading block headers
/// - `FH: FilterHeaderStorage` for storing filter headers
pub struct FilterHeadersManager<H: BlockHeaderStorage, FH: FilterHeaderStorage> {
    /// Current progress of the manager.
    pub(super) progress: FilterHeadersProgress,
    /// Block header storage (for reading headers).
    header_storage: Arc<RwLock<H>>,
    /// Filter header storage (for storing filter headers).
    pub(super) filter_header_storage: Arc<RwLock<FH>>,
    /// Pipeline for downloading filter headers.
    pub(super) pipeline: FilterHeadersPipeline,
    /// Checkpoint start height - set when syncing from checkpoint to store prev header once.
    pub(super) checkpoint_start_height: Option<u32>,
    /// Whether block header sync has completed. Gates FilterHeadersSyncComplete emission
    /// to ensure it never fires before BlockHeaderSyncComplete.
    pub(super) block_headers_synced: bool,
    pub(super) record: Arc<FilterRecord>,
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage> FilterHeadersManager<H, FH> {
    /// The tip height block-header storage holds right now.
    ///
    /// Distinct from `progress.block_header_tip_height()`, which is only ever
    /// as fresh as the last `BlockHeadersStored` / `BlockHeaderSyncComplete`
    /// this manager was handed. Storage can move without either arriving —
    /// an out-of-order segment completing promotes a run of buffered headers —
    /// so the tick reads storage directly to notice.
    pub(super) async fn stored_block_header_tip(&self) -> Option<u32> {
        self.header_storage.read().await.get_tip_height().await
    }

    /// Transition to `Synced` and return `FilterHeadersSyncComplete` if block headers
    /// are done and filter headers have reached the target. Returns `None` if already
    /// `Synced` or conditions are not met.
    pub(super) fn try_complete_sync(&mut self) -> Option<SyncEvent> {
        if self.block_headers_synced
            && self.progress.missing_below() == 0
            && self.progress.current_height() >= self.progress.target_height()
        {
            if self.state() == SyncState::Synced {
                return None;
            }
            self.set_state(SyncState::Synced);
            tracing::info!(
                "Filter header sync complete at height {}",
                self.progress.current_height()
            );
            return Some(SyncEvent::FilterHeadersSyncComplete {
                tip_height: self.progress.current_height(),
            });
        }
        None
    }

    /// Create a new filter headers manager with the given storage references.
    pub async fn new(
        header_storage: Arc<RwLock<H>>,
        filter_header_storage: Arc<RwLock<FH>>,
    ) -> SyncResult<Self> {
        // Load current filter tip
        let filter_tip =
            filter_header_storage.read().await.get_filter_tip_height().await?.unwrap_or(0);

        // Load block header tip for progress display
        let header_tip =
            header_storage.read().await.get_tip().await.map(|t| t.height()).unwrap_or(0);

        let mut initial_progress = FilterHeadersProgress::default();
        initial_progress.update_current_height(filter_tip);
        initial_progress.update_target_height(header_tip);
        initial_progress.update_block_header_tip_height(header_tip);

        Ok(Self {
            progress: initial_progress,
            header_storage,
            filter_header_storage,
            pipeline: FilterHeadersPipeline::default(),
            checkpoint_start_height: None,
            block_headers_synced: false,
            record: Arc::default(),
        })
    }

    /// Process a CFHeaders response - store headers and update state.
    ///
    /// The batch must be one [`Self::is_usable`] lets through.
    pub(super) async fn process_cfheaders(
        &mut self,
        sender: SocketAddr,
        cfheaders: &CFHeaders,
        start_height: u32,
    ) -> SyncResult<u32> {
        let is_first_checkpoint_batch =
            start_height > 0 && self.checkpoint_start_height == Some(start_height);
        let mut storage = self.filter_header_storage.write().await;

        // The filter hashes tell which filters the peer has. Its filter header below them says
        // only that it and the peers before it differ somewhere.
        let mut cfheaders = cfheaders.clone();
        if start_height == 0 {
            cfheaders.previous_filter_header = FilterHeader::all_zeros();
        } else if !is_first_checkpoint_batch {
            let stored = storage.get_filter_header(start_height - 1).await?.ok_or_else(|| {
                SyncError::MissingDependency(format!("filter header {}", start_height - 1))
            })?;
            if stored != cfheaders.previous_filter_header {
                tracing::warn!(
                    "{} has other filter headers below {} than those stored",
                    sender,
                    start_height
                );
            }
            cfheaders.previous_filter_header = stored;
        }

        let filter_headers = compute_filter_headers(&cfheaders);
        let count = filter_headers.len() as u32;

        // For checkpoint sync, store previous_filter_header at start_height - 1
        // so filter verification can chain correctly. Only on first batch.
        if is_first_checkpoint_batch {
            storage
                .store_filter_headers_at_height(
                    &[cfheaders.previous_filter_header],
                    start_height - 1,
                )
                .await?;
            tracing::debug!(
                "Stored checkpoint previous filter header at height {}",
                start_height - 1
            );
            // Clear so we don't check again
            self.checkpoint_start_height = None;
        }

        storage.store_filter_headers_at_height(&filter_headers, start_height).await?;

        drop(storage);
        // The first batch of a checkpoint start brings the filter header below it, too.
        let lowest = start_height - u32::from(is_first_checkpoint_batch);
        self.record.note_sender(lowest, sender).await;

        self.progress.add_processed(count);

        Ok(count)
    }

    /// Keeps what this learns in `record`, over a restart too.
    pub(crate) fn with_record(mut self, record: Arc<FilterRecord>) -> Self {
        self.record = record;
        self
    }

    /// Counts a strike against `peer`, and bans it after the last one it had.
    pub(super) async fn strike(&self, peer: SocketAddr, network: &Arc<dyn NetworkManager>) {
        if self.record.add(peer).await {
            tracing::warn!("Banning {} for useless filter headers", peer);
            network.ban_peer(peer).await;
        }
    }

    /// Whether `cfheaders` holds all filter hashes from `start_height` to its last block, and the
    /// filter header below if that is needed.
    pub(super) async fn is_usable(
        &self,
        cfheaders: &CFHeaders,
        start_height: u32,
    ) -> SyncResult<bool> {
        let storage = self.header_storage.read().await;
        let stop_height = storage.get_header_height_by_hash(&cfheaders.stop_hash).await?;
        let count = stop_height.and_then(|stop| (stop + 1).checked_sub(start_height));
        // Only the genesis block has none below it, and storage takes that for a missing one.
        let is_below_missing = self.checkpoint_start_height == Some(start_height)
            && cfheaders.previous_filter_header == FilterHeader::all_zeros();
        Ok(count == Some(cfheaders.filter_hashes.len() as u32) && !is_below_missing)
    }

    /// Queue the batches below the lowest stored filter header while block headers
    /// reach below it, which the pipeline downloads in parallel.
    pub(super) async fn extend_down(&mut self) -> SyncResult<()> {
        let header_storage = self.header_storage.read().await;
        let header_start = header_storage.get_start_height().await;
        let filter_start = self.filter_header_storage.read().await.get_filter_start_height().await;
        // A chain anchored at a checkpoint holds the filter header below it too.
        let (Some(header_start), Some(end)) = (header_start, filter_start) else {
            return Ok(());
        };
        self.progress.update_missing_below(end.saturating_sub(header_start.saturating_sub(1)));
        if end <= header_start.saturating_sub(1) {
            return Ok(());
        }
        self.pipeline.extend_below(&*header_storage, end, header_start).await?;
        drop(header_storage);

        if self.state() == SyncState::Synced {
            self.set_state(SyncState::Syncing);
        }
        Ok(())
    }

    /// Store the received batches below, from the one ending at the lowest stored
    /// filter header down. A batch that does not match the header it ends at is
    /// requested again.
    pub(super) async fn store_lower_batches(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();
        loop {
            let Some(end) = self.filter_header_storage.read().await.get_filter_start_height().await
            else {
                break;
            };
            let Some((start, sender, cfheaders)) = self.pipeline.take_below(end) else {
                break;
            };
            let Some(stored) = self.store_lower_batch(start, end, &cfheaders).await? else {
                self.pipeline.want_below(cfheaders.stop_hash, start, end);
                // Without a strike. The stored header it does not end at can be the wrong one, and it
                // can answer an earlier request that started elsewhere.
                network.reject_reply(RequestKey::CfHeaders(cfheaders.stop_hash), sender).await;
                break;
            };
            events.push(stored);
        }
        if events.is_empty() {
            return Ok(events);
        }
        let header_start = self.header_storage.read().await.get_start_height().await.unwrap_or(0);
        let filter_start =
            self.filter_header_storage.read().await.get_filter_start_height().await.unwrap_or(0);
        self.progress
            .update_missing_below(filter_start.saturating_sub(header_start.saturating_sub(1)));
        events.extend(self.try_complete_sync());
        Ok(events)
    }

    /// Store the batch `start..=end` below, if it ends at the stored filter header at `end`.
    pub(super) async fn store_lower_batch(
        &mut self,
        start: u32,
        end: u32,
        cfheaders: &CFHeaders,
    ) -> SyncResult<Option<SyncEvent>> {
        let mut headers = compute_filter_headers(cfheaders);
        let mut storage = self.filter_header_storage.write().await;
        if start + headers.len() as u32 != end + 1
            || (start > 0 && cfheaders.previous_filter_header == FilterHeader::all_zeros())
            || headers.pop() != storage.get_filter_header(end).await?
        {
            tracing::warn!(
                "CFHeaders batch at {} does not end at the stored filter headers",
                start
            );
            return Ok(None);
        }
        if start > 0 {
            headers.insert(0, cfheaders.previous_filter_header);
        }
        let first = start.saturating_sub(1);
        storage.store_filter_headers_at_height(&headers, first).await?;
        Ok(Some(SyncEvent::FilterHeadersStored {
            start_height: first,
            end_height: end - 1,
            tip_height: self.progress.current_height(),
        }))
    }

    /// Returns the stored filter header tip and the height the download resumes from.
    async fn resume_height(&self) -> SyncResult<(Option<u32>, u32)> {
        let filter_headers_tip =
            self.filter_header_storage.read().await.get_filter_tip_height().await?;

        let header_start_height =
            self.header_storage.read().await.get_start_height().await.unwrap_or(0);

        let start_height = match filter_headers_tip {
            None => header_start_height,
            Some(n) => (n + 1).max(header_start_height),
        };

        Ok((filter_headers_tip, start_height))
    }

    /// Start or resume filter header download.
    async fn start_download(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let (filter_headers_tip, start_height) = self.resume_height().await?;

        self.progress.update_current_height(filter_headers_tip.unwrap_or(0));

        // Check if already at target (nothing to download)
        if start_height > self.progress.block_header_tip_height() {
            if let Some(event) = self.try_complete_sync() {
                return Ok(vec![event]);
            }
            return Ok(vec![]);
        }

        tracing::info!(
            "Starting filter header sync from {} to {}",
            start_height,
            self.progress.block_header_tip_height()
        );

        // Track checkpoint start height for storing prev header on first batch.
        // Only needed on fresh checkpoint sync (no existing filter headers).
        // On resume, start_height-1 is already stored so re-inserting would panic in debug builds.
        if start_height > 0 && filter_headers_tip.is_none() {
            self.checkpoint_start_height = Some(start_height);
        }

        // Initialize pipeline with storage references
        let header_storage = self.header_storage.read().await;
        self.pipeline
            .init(&*header_storage, start_height, self.progress.block_header_tip_height())
            .await?;
        drop(header_storage);

        self.pipeline.send_pending(network).await?;

        self.set_state(SyncState::Syncing);

        Ok(vec![])
    }

    /// Handle notification that new headers are available.
    ///
    /// Unified handler for both BlockHeaderSyncComplete and BlockHeadersStored events.
    /// Uses pipeline state to determine whether to init or extend.
    pub(super) async fn handle_new_headers(
        &mut self,
        tip_height: u32,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Read from storage: progress counts an empty store as height 0.
        let (_, next_height) = self.resume_height().await?;
        self.progress.update_block_header_tip_height(tip_height);
        self.update_target_height(tip_height);

        if next_height > self.progress.block_header_tip_height() {
            let mut events = Vec::new();
            if let Some(event) = self.try_complete_sync() {
                events.push(event);
            }
            return Ok(events);
        }

        match self.state() {
            SyncState::Synced | SyncState::Syncing => {
                // Configure pipeline based on its current state
                let header_storage = self.header_storage.read().await;
                if self.pipeline.is_complete() {
                    // Pipeline done/empty, need fresh init
                    self.pipeline
                        .init(
                            &*header_storage,
                            next_height,
                            self.progress.block_header_tip_height(),
                        )
                        .await?;
                } else {
                    // Pipeline active, extend it
                    self.pipeline
                        .extend_target(&*header_storage, self.progress.block_header_tip_height())
                        .await?;
                }
                drop(header_storage);
                self.pipeline.send_pending(network).await?;
                Ok(vec![])
            }
            SyncState::WaitingForConnections | SyncState::WaitForEvents => {
                // Need full startup (calculates start from storage, handles checkpoints)
                self.start_download(network).await
            }
            _ => Ok(vec![]),
        }
    }
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage> std::fmt::Debug
    for FilterHeadersManager<H, FH>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterHeadersManager").field("progress", &self.progress).finish()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{MessageType, NetworkEvent};
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentFilterHeaderStorage,
        StorageManager,
    };
    use crate::sync::{ManagerIdentifier, SyncManagerProgress};
    use crate::test_utils::{test_socket_address, MockNetworkManager};
    use crate::types::HashedBlockHeader;
    use dashcore::hash_types::FilterHash;
    use dashcore::network::message::NetworkMessage;
    use dashcore::{block::Version, BlockHash, CompactTarget, Header as BlockHeader};
    use dashcore_hashes::sha256d;
    use std::time::Duration;
    use test_case::test_case;
    use tokio::time;

    type TestFilterHeadersManager =
        FilterHeadersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage>;
    type TestSyncManager = dyn SyncManager;

    async fn create_test_manager() -> TestFilterHeadersManager {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
            .await
            .expect("Failed to create FilterHeadersManager")
    }

    #[tokio::test]
    async fn test_filter_headers_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::FilterHeader);
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        assert_eq!(manager.wanted_message_types(), [MessageType::CfHeaders]);
        assert!(!manager.block_headers_synced);
    }

    #[tokio::test]
    async fn test_filter_headers_manager_progress() {
        let mut manager = create_test_manager().await;
        manager.progress.update_current_height(500);
        manager.progress.update_target_height(2000);
        manager.progress.update_block_header_tip_height(1000);
        manager.progress.add_processed(500);

        let manager_ref: &TestSyncManager = &manager;
        let progress = manager_ref.progress();
        if let SyncManagerProgress::FilterHeaders(progress) = progress {
            assert_eq!(progress.state(), SyncState::WaitForEvents);
            assert_eq!(progress.current_height(), 500);
            assert_eq!(progress.target_height(), 2000);
            assert_eq!(progress.block_header_tip_height(), 1000);
            assert_eq!(progress.processed(), 500);
            assert!(progress.last_activity().elapsed().as_secs() < 1);
        } else {
            panic!("Expected SyncManagerProgress::FilterHeaders");
        }
    }

    #[tokio::test]
    async fn test_try_complete_sync() {
        let mut manager = create_test_manager().await;
        manager.progress.update_current_height(1000);
        manager.progress.update_target_height(1000);
        manager.progress.update_block_header_tip_height(1000);
        manager.set_state(SyncState::Syncing);

        // Gated: returns None when block_headers_synced is false
        assert!(manager.try_complete_sync().is_none());
        assert_eq!(manager.state(), SyncState::Syncing);

        // Emits once block_headers_synced is set
        manager.block_headers_synced = true;
        assert!(matches!(
            manager.try_complete_sync(),
            Some(SyncEvent::FilterHeadersSyncComplete { .. })
        ));
        assert_eq!(manager.state(), SyncState::Synced);

        // Idempotent: returns None when already Synced
        assert!(manager.try_complete_sync().is_none());
        assert_eq!(manager.state(), SyncState::Synced);
    }

    #[tokio::test]
    async fn test_block_headers_synced_event_gating() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = caught_up_manager(&storage, 1000).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // BlockHeadersStored does NOT set block_headers_synced, no completion emitted
        let event = SyncEvent::BlockHeadersStored {
            tip_height: 1000,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();
        assert!(!manager.block_headers_synced);
        assert!(!events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. })));

        // BlockHeaderSyncComplete sets the flag and emits completion
        let event = SyncEvent::BlockHeaderSyncComplete {
            tip_height: 1000,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();
        assert!(manager.block_headers_synced);
        assert!(events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. })));
        assert_eq!(manager.state(), SyncState::Synced);
    }

    #[tokio::test]
    async fn test_block_header_sync_complete_during_active_download() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = caught_up_manager(&storage, 1000).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Filter headers caught up to block tip, but target is higher (more headers coming)
        manager.progress.update_target_height(2000);

        // BlockHeaderSyncComplete arrives but target not reached yet
        let event = SyncEvent::BlockHeaderSyncComplete {
            tip_height: 1000,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(manager.block_headers_synced);
        assert!(!events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. })));
    }

    /// The tick must notice block-header storage advancing on its own.
    ///
    /// `handle_new_headers` — the only path that extends the CFHeaders queue —
    /// runs off `BlockHeadersStored` / `BlockHeaderSyncComplete`. Storage can
    /// move without either arriving, because a segment completing out of order
    /// promotes a run of buffered headers. When that happened on a mainnet
    /// restore the queue stayed at its old target and filter headers stopped
    /// permanently, while block headers and ChainLocks carried on.
    #[tokio::test]
    async fn test_tick_extends_when_storage_tip_advanced_without_an_event() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let header_storage = storage.block_headers();
        let mut manager =
            FilterHeadersManager::new(header_storage.clone(), storage.filter_headers())
                .await
                .expect("Failed to create FilterHeadersManager");
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        // Mid-sync: this manager was last told the tip was 1000.
        manager.progress.update_current_height(1000);
        manager.progress.update_target_height(1000);
        manager.progress.update_block_header_tip_height(1000);
        manager.set_state(SyncState::Syncing);

        // Storage moves past that on its own — no event is delivered.
        let mut headers = Vec::new();
        let mut prev = BlockHash::from_byte_array([0u8; 32]);
        for nonce in 0..1200u32 {
            let header = HashedBlockHeader::from(BlockHeader {
                version: Version::from_consensus(1),
                prev_blockhash: prev,
                merkle_root: dashcore::TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0x2100ffff),
                nonce,
            });
            prev = *header.hash();
            headers.push(header);
        }
        header_storage.write().await.store_headers_at_height(&headers, 0).await.unwrap();
        let stored_tip = manager.stored_block_header_tip().await.expect("storage has a tip");
        assert!(stored_tip > 1000, "test setup: storage tip must exceed the known tip");

        let manager_ref: &mut TestSyncManager = &mut manager;
        manager_ref.tick(&network).await.unwrap();

        assert_eq!(
            manager.progress.block_header_tip_height(),
            stored_tip,
            "tick must pick up a tip that advanced without an event"
        );

        // The tip alone is not the fix. `handle_new_headers` updates that
        // field before it touches the pipeline, so a version that noticed the
        // advance and then failed to queue anything would still satisfy the
        // assertion above — and would leave sync exactly as stuck as before.
        // What has to be true is that a request for the new range went out.
        let requested_stops: Vec<_> = mock
            .sent_messages()
            .await
            .into_iter()
            .filter_map(|msg| match msg {
                NetworkMessage::GetCFHeaders(get) => Some(get.stop_hash),
                _ => None,
            })
            .collect();
        assert!(
            !requested_stops.is_empty(),
            "tick must queue and send CFHeaders requests for the newly available range"
        );
        // Every stop hash must be a header the new range actually contains, so
        // a request built from the stale target cannot pass this.
        let storage = header_storage.read().await;
        for stop in &requested_stops {
            let mut found = false;
            for height in 1001..=stored_tip {
                if let Ok(Some(header)) = storage.get_header(height).await {
                    if header.hash() == stop {
                        found = true;
                        break;
                    }
                }
            }
            assert!(found, "CFHeaders stop hash {stop} is not in the newly discovered range");
        }
    }

    #[tokio::test]
    async fn test_on_disconnect() {
        let mut manager = create_test_manager().await;

        // Set all fields that on_disconnect resets
        manager.block_headers_synced = true;
        manager.checkpoint_start_height = Some(500);

        manager.on_disconnect();

        assert!(!manager.block_headers_synced);
        assert!(manager.checkpoint_start_height.is_none());
        assert!(manager.pipeline.is_complete());
    }

    /// Store a chain of `count` block headers starting at `start` and return their hashes.
    async fn store_block_headers(
        storage: &DiskStorageManager,
        start: u32,
        count: u32,
    ) -> Vec<BlockHash> {
        let mut headers = Vec::new();
        let mut prev = BlockHash::from_byte_array([0u8; 32]);
        for nonce in 0..count {
            let header = HashedBlockHeader::from(BlockHeader {
                version: Version::from_consensus(1),
                prev_blockhash: prev,
                merkle_root: dashcore::TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0x2100ffff),
                nonce,
            });
            prev = *header.hash();
            headers.push(header);
        }
        storage
            .block_headers()
            .write()
            .await
            .store_headers_at_height(&headers, start)
            .await
            .unwrap();
        headers.iter().map(|h| *h.hash()).collect()
    }

    /// A manager over block and filter headers both stored up to `tip`.
    async fn caught_up_manager(storage: &DiskStorageManager, tip: u32) -> TestFilterHeadersManager {
        let hashes = store_block_headers(storage, 0, tip + 1).await;
        let headers = compute_filter_headers(&cfheaders(
            FilterHeader::all_zeros(),
            hashes[tip as usize],
            tip + 1,
        ));
        storage
            .filter_headers()
            .write()
            .await
            .store_filter_headers_at_height(&headers, 0)
            .await
            .unwrap();
        FilterHeadersManager::new(storage.block_headers(), storage.filter_headers()).await.unwrap()
    }

    /// A CFHeaders response with `count` filter hashes chained from `previous_filter_header`.
    fn cfheaders(
        previous_filter_header: FilterHeader,
        stop_hash: BlockHash,
        count: u32,
    ) -> CFHeaders {
        CFHeaders {
            filter_type: 0,
            stop_hash,
            previous_filter_header,
            filter_hashes: (0..count)
                .map(|i| FilterHash::from_raw_hash(sha256d::Hash::hash(&i.to_le_bytes())))
                .collect(),
        }
    }

    /// Deliver a CFHeaders response. Returns the batches it stored and the
    /// `(start_height, stop_hash)` of every GetCFHeaders it sent.
    async fn deliver(
        manager: &mut TestFilterHeadersManager,
        mock: &Arc<MockNetworkManager>,
        msg: CFHeaders,
    ) -> (Vec<(u32, u32)>, Vec<(u32, BlockHash)>) {
        mock.clear_sent().await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = "127.0.0.1:19999".parse().unwrap();
        let manager: &mut TestSyncManager = manager;
        let events = manager
            .handle_message(peer, NetworkMessage::CFHeaders(msg).into(), &network)
            .await
            .unwrap();
        let requests = mock
            .sent_messages()
            .await
            .into_iter()
            .filter_map(|msg| match msg {
                NetworkMessage::GetCFHeaders(get) => Some((get.start_height, get.stop_hash)),
                _ => None,
            })
            .collect();
        (stored_ranges(&events), requests)
    }

    fn stored_ranges(events: &[SyncEvent]) -> Vec<(u32, u32)> {
        events
            .iter()
            .filter_map(|e| match e {
                SyncEvent::FilterHeadersStored {
                    start_height,
                    end_height,
                    ..
                } => Some((*start_height, *end_height)),
                _ => None,
            })
            .collect()
    }

    /// Start a fresh sync to the stored block header tip and drain the initial requests.
    async fn start_sync(
        storage: &DiskStorageManager,
        tip: u32,
    ) -> (TestFilterHeadersManager, Arc<MockNetworkManager>) {
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.handle_new_headers(tip, &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Syncing);
        (manager, mock)
    }

    async fn filter_tip(storage: &DiskStorageManager) -> Option<u32> {
        storage.filter_headers().read().await.get_filter_tip_height().await.unwrap()
    }

    /// A batch below the stored filter headers that doesn't end at them stores nothing, and is
    /// asked of another peer. Nobody is blamed, as it can be the answer to an earlier request.
    #[test_case(0, b"prev"; "empty")]
    #[test_case(1999, b"prev"; "wrong end")]
    #[test_case(2000, b"other"; "last header mismatch")]
    #[tokio::test]
    async fn test_lower_batch_not_ending_at_stored_filter_headers_is_rejected(
        count: u32,
        previous: &[u8],
    ) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2001).await;
        let stop_hash = hashes[2000];
        let stored = compute_filter_headers(&cfheaders(
            FilterHeader::from_raw_hash(sha256d::Hash::hash(b"prev")),
            stop_hash,
            2000,
        ));
        let filter_headers = storage.filter_headers();
        filter_headers
            .write()
            .await
            .store_filter_headers_at_height(&stored[1999..], 2000)
            .await
            .unwrap();
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), filter_headers.clone())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());

        let batch =
            cfheaders(FilterHeader::from_raw_hash(sha256d::Hash::hash(previous)), stop_hash, count);
        manager.pipeline.want_below(stop_hash, 1, 2000);
        let sender = "127.0.0.1:19999".parse().unwrap();
        for round in 1..=3 {
            assert_eq!(deliver(&mut manager, &mock, batch.clone()).await.0, []);
            let rejected = (RequestKey::CfHeaders(stop_hash), sender);
            assert_eq!(mock.rejected_replies().await, vec![rejected; round]);
        }
        assert_eq!(mock.banned_peers().await, []);
        assert_eq!(filter_headers.read().await.get_filter_start_height().await, Some(2000));
    }

    /// A batch with another filter header below it is stored on the one we have, since its filter
    /// hashes can be right all the same.
    #[tokio::test]
    async fn a_batch_is_stored_on_the_filter_header_below_it() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let (mut manager, network) = start_sync(&storage, 3999).await;
        let first = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        assert_eq!(deliver(&mut manager, &network, first.clone()).await.0, vec![(0, 1999)]);
        let below = *compute_filter_headers(&first).last().unwrap();

        let other = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"other"));
        let next = cfheaders(other, hashes[3999], 2000);
        assert_eq!(deliver(&mut manager, &network, next).await.0, vec![(2000, 3999)]);

        let expected = compute_filter_headers(&cfheaders(below, hashes[3999], 2000));
        let stored = storage.filter_headers();
        let stored = stored.read().await.get_filter_header(3999).await.unwrap();
        assert_eq!(stored, expected.last().copied());

        // It knows who to blame for them.
        let sender = "127.0.0.1:19999".parse().unwrap();
        assert_eq!(manager.record.convict_sender(3000, 0, None).await, (Some(sender), 0));
    }

    /// A batch that waited for the one below it is blamed on the peer that sent it.
    #[tokio::test]
    async fn a_buffered_batch_keeps_its_sender() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let (mut manager, mock) = start_sync(&storage, 3999).await;
        let network: Arc<dyn NetworkManager> = mock;
        let peers = [1, 2].map(test_socket_address);
        for (peer, stop) in [(peers[1], 3999), (peers[0], 1999)] {
            let batch = cfheaders(FilterHeader::all_zeros(), hashes[stop], 2000);
            let batch = NetworkMessage::CFHeaders(batch);
            manager.handle_message(peer, batch.into(), &network).await.unwrap();
        }

        assert_eq!(filter_tip(&storage).await, Some(3999));
        assert_eq!(manager.record.convict_sender(3000, 0, None).await, (Some(peers[1]), 2000));
        assert_eq!(manager.record.convict_sender(1000, 0, None).await, (Some(peers[0]), 0));
    }

    /// The broker settles a request when its reply arrives, so a reply the pipeline does
    /// not take must still release the key or a later declaration of the batch sends nothing.
    #[test_case(0, false; "an empty reply")]
    #[test_case(2000, true; "a reply reaching a pipeline dropped by a disconnect")]
    #[tokio::test]
    async fn test_cfheaders_reply_matching_nothing_releases_its_key(
        count: u32,
        disconnected: bool,
    ) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2000).await;
        let (mut manager, network) = start_sync(&storage, 1999).await;
        if disconnected {
            manager.on_disconnect();
        }

        let reply = cfheaders(FilterHeader::all_zeros(), hashes[1999], count);
        let (stored, _) = deliver(&mut manager, &network, reply).await;

        assert!(stored.is_empty());
        let key = RequestKey::CfHeaders(hashes[1999]);
        assert_eq!(network.released_keys().await[0], key);
        let rejected = network.rejected_replies().await;
        assert_eq!(rejected.len(), usize::from(!disconnected), "another peer is asked");
    }

    #[tokio::test]
    async fn test_cfheaders_batch_shorter_than_its_range_is_rejected() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2000).await;
        let (mut manager, network) = start_sync(&storage, 1999).await;

        let short = cfheaders(FilterHeader::all_zeros(), hashes[1999], 1999);
        let (stored, requests) = deliver(&mut manager, &network, short).await;
        assert!(stored.is_empty());
        assert_eq!(requests, vec![(0, hashes[1999])]);
        assert_eq!(filter_tip(&storage).await, None);
        assert_eq!(manager.pipeline.next_expected(), 0);

        let full = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        assert_eq!(deliver(&mut manager, &network, full).await.0, vec![(0, 1999)]);
    }

    #[tokio::test]
    async fn test_first_checkpoint_cfheaders_batch_is_accepted() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 5000, 100).await;
        let (mut manager, network) = start_sync(&storage, 5099).await;
        assert_eq!(manager.checkpoint_start_height, Some(5000));

        // Nothing is stored below the checkpoint, so its previous header is taken as is.
        let checkpoint_prev = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"checkpoint"));
        let first = cfheaders(checkpoint_prev, hashes[99], 100);
        assert_eq!(deliver(&mut manager, &network, first).await.0, vec![(5000, 5099)]);
        let filter_headers = storage.filter_headers();
        let filter_headers = filter_headers.read().await;
        assert_eq!(filter_headers.get_filter_header(4999).await.unwrap(), Some(checkpoint_prev));
        assert_eq!(filter_headers.get_filter_tip_height().await.unwrap(), Some(5099));
        // Its sender answers for the one below the checkpoint, too.
        let sender = "127.0.0.1:19999".parse().unwrap();
        let convicted = manager.record.convict_sender(5050, 5040, Some(4999)).await;
        assert_eq!(convicted, (Some(sender), 4999));
    }

    #[test_case(1 ; "genesis only")]
    #[test_case(2000 ; "first batch")]
    #[tokio::test]
    async fn test_resumed_cfheaders_batch_chains_from_stored_header(stored: u32) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let first_headers = compute_filter_headers(&cfheaders(
            FilterHeader::all_zeros(),
            hashes[stored as usize - 1],
            stored,
        ));
        storage
            .filter_headers()
            .write()
            .await
            .store_filter_headers_at_height(&first_headers, 0)
            .await
            .unwrap();

        let (mut manager, network) = start_sync(&storage, 3999).await;
        assert_eq!(manager.pipeline.next_expected(), stored);
        assert_eq!(manager.checkpoint_start_height, None);

        let end = stored + 1999;
        let next = cfheaders(*first_headers.last().unwrap(), hashes[end as usize], 2000);
        assert_eq!(deliver(&mut manager, &network, next).await.0, vec![(stored, end)]);
    }

    /// A batch with the wrong number of filters is asked for again on its own and its peer is
    /// not suspected of a wrong filter, but one that keeps sending them is banned.
    #[tokio::test]
    async fn a_batch_of_another_size_costs_no_other_batch() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 6000).await;
        let (mut manager, mock) = start_sync(&storage, 5999).await;
        let above = cfheaders(FilterHeader::all_zeros(), hashes[5999], 2000);
        assert_eq!(deliver(&mut manager, &mock, above).await.0, vec![]);

        for round in 1..=3 {
            let short = cfheaders(FilterHeader::all_zeros(), hashes[3999], 1);
            let (stored, asked) = deliver(&mut manager, &mock, short).await;
            assert_eq!(stored, vec![]);
            assert_eq!(asked, [(2000, hashes[3999])]);
            assert_eq!(mock.banned_peers().await.len(), usize::from(round == 3));
        }

        assert_eq!(mock.rejected_replies().await.len(), 3);
    }

    /// A peer that sent useless replies and stays connected is not asked for filter headers while
    /// there is another.
    #[tokio::test]
    async fn filter_headers_of_a_struck_out_peer_are_not_taken() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2000).await;
        let (mut manager, mock) = start_sync(&storage, 1999).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let sender = "127.0.0.1:19999".parse().unwrap();
        for _ in 0..3 {
            let short = cfheaders(FilterHeader::all_zeros(), hashes[1999], 1);
            assert_eq!(deliver(&mut manager, &mock, short).await.0, vec![]);
        }
        assert_eq!(mock.banned_peers().await, [sender]);
        let batch = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);

        for (peers, waited, stored) in [
            (vec![sender, test_socket_address(1)], 20, vec![]),
            (vec![sender], 0, vec![]),
            (vec![sender], 20, vec![(0, 1999)]),
        ] {
            let event = NetworkEvent::PeersUpdated {
                addresses: peers,
                best_height: 1999,
            };
            manager.handle_network_event(&event, &network).await.unwrap();
            time::pause();
            time::advance(Duration::from_secs(waited)).await;
            time::resume();
            assert_eq!(deliver(&mut manager, &mock, batch.clone()).await.0, stored);
        }
    }

    /// No filter header but the one below genesis is all zeros.
    #[tokio::test]
    async fn a_first_checkpoint_batch_without_a_previous_header_is_rejected() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 5000, 100).await;
        let (mut manager, mock) = start_sync(&storage, 5099).await;

        let first = cfheaders(FilterHeader::all_zeros(), hashes[99], 100);
        let (stored, asked) = deliver(&mut manager, &mock, first).await;

        assert_eq!((stored, asked), (vec![], vec![(5000, hashes[99])]));
        assert_eq!(mock.rejected_replies().await.len(), 1, "another peer is asked");
        assert_eq!(filter_tip(&storage).await, None);
    }
}
