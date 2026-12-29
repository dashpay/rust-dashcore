//! Filter headers manager for parallel sync.
//!
//! Downloads compact block filter headers (BIP 157/158). Reacts to BlockHeadersStored
//! events to know when new headers are available. Emits FilterHeadersStored events.

use std::sync::Arc;

use dashcore::network::message_filter::CFHeaders;
use tokio::sync::RwLock;

use super::pipeline::{FilterHeadersPipeline, FILTER_HEADERS_BATCH_SIZE};
use crate::client::chain::{ChainNotice, ChainSub, PinnedChain, SubItem};
use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage};
use crate::sync::chain_input::{cut, frontier_at, locator_fork, Cut};
use crate::sync::filter_headers::util::compute_filter_headers;
use crate::sync::progress::ProgressPercentage;
use crate::sync::requests::ManagerRequests;
use crate::sync::{FilterHeadersProgress, HeaderCompletionGate, SyncEvent, SyncManager, SyncState};

/// A CFHeaders batch `process_cfheaders` would not store.
pub(super) struct Rejected {
    pub(super) reason: String,
    /// The reply is wrong by itself, so its sender is kicked (DEC-2611). A batch that does not
    /// chain from the stored header may be right against a stale store. A count is wrong by
    /// itself only above what any request for its stop could get (DEC-2622).
    pub(super) by_sender: bool,
}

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
    pub(super) header_storage: Arc<RwLock<H>>,
    /// Filter header storage (for storing filter headers).
    pub(super) filter_header_storage: Arc<RwLock<FH>>,
    /// Pipeline for downloading filter headers.
    pub(super) pipeline: FilterHeadersPipeline,
    pub(super) requests: ManagerRequests,
    /// Checkpoint start height - set when syncing from checkpoint to store prev header once.
    pub(super) checkpoint_start_height: Option<u32>,
    /// Whether block headers have caught up since every peer was last lost. Gates
    /// FilterHeadersSyncComplete emission to ensure it never fires before
    /// BlockHeaderSyncComplete.
    pub(super) header_gate: HeaderCompletionGate,
    /// The chain subscriber [`SyncManager::run`] takes; `None` in production until the chain
    /// is wired.
    pub(super) chain: Option<ChainSub>,
    /// The stop block of the last batch stored, in memory only.
    pub(super) frontier: Option<dashcore::BlockHash>,
}

impl<H: BlockHeaderStorage, FH: FilterHeaderStorage> FilterHeadersManager<H, FH> {
    /// Whether block headers have caught up since every peer was last lost.
    pub(super) fn block_headers_synced(&self, current_epoch: u64) -> bool {
        self.header_gate.synced(current_epoch)
    }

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
    pub(super) fn try_complete_sync(&mut self, current_epoch: u64) -> Option<SyncEvent> {
        if self.block_headers_synced(current_epoch)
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

        // Load the block header tip used to set the sync target.
        let header_tip = header_storage.read().await.get_tip_height().await.unwrap_or(0);

        let mut initial_progress = FilterHeadersProgress::default();
        initial_progress.update_current_height(filter_tip);
        initial_progress.update_target_height(header_tip);
        initial_progress.update_block_header_tip_height(header_tip);

        Ok(Self {
            progress: initial_progress,
            header_storage,
            filter_header_storage,
            pipeline: FilterHeadersPipeline::default(),
            requests: ManagerRequests::default(),
            checkpoint_start_height: None,
            header_gate: HeaderCompletionGate::default(),
            chain: None,
            frontier: None,
        })
    }

    /// The manager following `sub` (PLAN-r1 §2.5); `None` leaves its chain input off.
    pub(crate) fn with_chain(mut self, sub: Option<ChainSub>) -> Self {
        self.chain = sub;
        self
    }

    /// PLAN-r0 §2.5's filter-headers row: `Advanced` extends what it may request. A notice
    /// whose chain leaves the frontier, or a `Reorg`, truncates above the fork and requests
    /// again from there; a `Resync` with no frontier starts again from its locator.
    pub(super) async fn on_chain_item(
        &mut self,
        item: SubItem,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let Some((cut, pin)) = cut(&item, &mut self.frontier)? else {
            return Ok(vec![]);
        };
        let resync = matches!(item, SubItem::Notice(ChainNotice::Resync { .. }));
        let keep = match cut {
            Cut::Keep if !resync => {
                return self.handle_new_headers(pin.tip().height, network).await
            }
            Cut::Keep => None,
            Cut::At(fork) => Some(fork),
            Cut::Unplaced => {
                let locator = self.filter_header_storage.read().await.locator().await?;
                match locator {
                    Some((hash, height)) => Some(locator_fork(pin, &hash)?.unwrap_or(height)),
                    None => None,
                }
            }
        };
        self.rewind(keep, pin, network).await
    }

    /// Drops the filter headers above `keep`, and every request in flight, then requests
    /// from the stored tip up to the pinned tip.
    async fn rewind(
        &mut self,
        keep: Option<u32>,
        pin: &PinnedChain,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let mut storage = self.filter_header_storage.write().await;
        if let Some(keep) = keep {
            storage.truncate_above(keep).await?;
        }
        let stored = storage.get_filter_tip_height().await?.unwrap_or(0);
        drop(storage);
        self.frontier = frontier_at(pin, stored)?;
        self.replan(pin.tip().height, network).await
    }

    /// Drops every request in flight, and requests up to `tip` from the stored filter headers,
    /// or from the header store's start with none stored on its chain, as after a generation's
    /// reset.
    pub(super) async fn replan(
        &mut self,
        tip: u32,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        self.requests.reset();
        self.pipeline = FilterHeadersPipeline::default();
        self.checkpoint_start_height = None;
        self.progress.update_block_header_tip_height(tip);
        self.update_target_height(tip);
        self.start_download(network).await
    }

    /// Process a CFHeaders response - store headers and update state.
    ///
    /// Returns [`Rejected`] without storing anything if the batch does not cover exactly
    /// `start_height..=height(stop_hash)` or does not connect to the filter header stored at
    /// `start_height - 1`, and `None` if its stop hash is off the active chain.
    pub(super) async fn process_cfheaders(
        &mut self,
        cfheaders: &CFHeaders,
        start_height: u32,
    ) -> SyncResult<Result<Option<u32>, Rejected>> {
        let header_storage = self.header_storage.read().await;
        let stop = header_storage.get_header_height_by_hash(&cfheaders.stop_hash).await?;
        drop(header_storage);
        let Some(stop_height) = stop else {
            return Ok(Ok(None));
        };
        let expected = stop_height.checked_sub(start_height).map(|n| n as usize + 1);
        if expected != Some(cfheaders.filter_hashes.len()) {
            let most = stop_height.saturating_add(1).min(FILTER_HEADERS_BATCH_SIZE) as usize;
            return Ok(Err(Rejected {
                reason: format!(
                    "CFHeaders batch {}..={} has {} filter hashes",
                    start_height,
                    stop_height,
                    cfheaders.filter_hashes.len()
                ),
                by_sender: cfheaders.filter_hashes.len() > most,
            }));
        }

        let is_first_checkpoint_batch =
            start_height > 0 && self.checkpoint_start_height == Some(start_height);

        let mut storage = self.filter_header_storage.write().await;

        // Every batch except the very first one must chain from the stored header.
        if start_height > 0 && !is_first_checkpoint_batch {
            let stored_prev = storage.get_filter_header(start_height - 1).await?;
            if stored_prev != Some(cfheaders.previous_filter_header) {
                return Ok(Err(Rejected {
                    reason: format!(
                        "CFHeaders batch at {} has previous filter header {}, stored header at {} is {:?}",
                        start_height,
                        cfheaders.previous_filter_header,
                        start_height - 1,
                        stored_prev
                    ),
                    by_sender: false,
                }));
            }
        }

        let filter_headers = compute_filter_headers(cfheaders);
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

        let stop = (stop_height, cfheaders.stop_hash);
        if !storage.store_filter_headers_on_chain(&filter_headers, start_height, stop).await? {
            return Ok(Ok(None));
        }
        drop(storage);
        self.frontier = Some(cfheaders.stop_hash);

        self.progress.add_processed(count);

        Ok(Ok(Some(count)))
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
            if let Some(event) = self.try_complete_sync(network.disconnects()) {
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

        self.requests.reset();
        let header_storage = self.header_storage.read().await;
        self.pipeline
            .init(&*header_storage, start_height, self.progress.block_header_tip_height())
            .await?;
        drop(header_storage);

        self.pipeline.send_pending(&mut self.requests)?;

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
        // A lower tip, as across a generation: start again from what is stored on it.
        if tip_height < self.progress.block_header_tip_height() {
            return self.replan(tip_height, network).await;
        }
        // Read from storage: progress counts an empty store as height 0.
        let (_, next_height) = self.resume_height().await?;
        self.progress.update_block_header_tip_height(tip_height);
        self.update_target_height(tip_height);

        if next_height > self.progress.block_header_tip_height() {
            let mut events = Vec::new();
            if let Some(event) = self.try_complete_sync(network.disconnects()) {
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
                self.pipeline.send_pending(&mut self.requests)?;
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
    use crate::network::{Inbound, Priority, RequestKey};
    use crate::network::{MessageType, NetworkEvent};
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentFilterHeaderStorage,
        StorageManager,
    };
    use crate::sync::{ManagerIdentifier, SyncManagerProgress};
    use crate::test_utils::{test_socket_address, MockNetworkManager};
    use crate::types::HashedBlockHeader;
    use dashcore::hash_types::{FilterHash, FilterHeader};
    use dashcore::network::message::NetworkMessage;
    use dashcore::network::message_filter::GetCFHeaders;
    use dashcore::{block::Version, BlockHash, CompactTarget, Header as BlockHeader};
    use dashcore_hashes::sha256d;
    use futures::FutureExt;
    use std::time::Duration;
    use test_case::test_case;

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
        assert!(!manager.block_headers_synced(0));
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

        // Gated: returns None until block headers have completed
        assert!(manager.try_complete_sync(0).is_none());
        assert_eq!(manager.state(), SyncState::Syncing);

        // Emits once block headers have completed
        manager.header_gate.record(0, 0);
        assert!(matches!(
            manager.try_complete_sync(0),
            Some(SyncEvent::FilterHeadersSyncComplete { .. })
        ));
        assert_eq!(manager.state(), SyncState::Synced);

        // Idempotent: returns None when already Synced
        assert!(manager.try_complete_sync(0).is_none());
        assert_eq!(manager.state(), SyncState::Synced);
    }

    #[tokio::test]
    async fn test_block_headers_synced_event_gating() {
        use crate::network::NetworkManager;
        use crate::test_utils::MockNetworkManager;

        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = caught_up_manager(&storage, 1000).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // BlockHeadersStored does not complete block headers, no completion emitted
        let event = SyncEvent::BlockHeadersStored {
            tip_height: 1000,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();
        assert!(!manager.block_headers_synced(0));
        assert!(!events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. })));

        // BlockHeaderSyncComplete from the current connection opens the gate and emits completion
        let event = SyncEvent::BlockHeaderSyncComplete {
            tip_height: 1000,
            connection_epoch: 0,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();
        assert!(manager.block_headers_synced(0));
        assert!(events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. })));
        assert_eq!(manager.state(), SyncState::Synced);
    }

    #[tokio::test]
    async fn test_block_header_sync_complete_during_active_download() {
        use crate::network::NetworkManager;
        use crate::test_utils::MockNetworkManager;

        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = caught_up_manager(&storage, 1000).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        // Filter headers caught up to block tip, but target is higher (more headers coming)
        manager.progress.update_target_height(2000);

        // BlockHeaderSyncComplete arrives but target not reached yet
        let event = SyncEvent::BlockHeaderSyncComplete {
            tip_height: 1000,
            connection_epoch: 0,
        };
        let events = manager.handle_sync_event(&event, &network).await.unwrap();

        assert!(manager.block_headers_synced(0));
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

        let _sub = manager.subscription(&network).await.unwrap();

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
        manager.header_gate.record(0, 0);
        manager.checkpoint_start_height = Some(500);

        manager.on_disconnect();

        assert!(!manager.block_headers_synced(1), "a completion from before a loss is stale");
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
        sub: &mut crate::network::Subscription,
        msg: CFHeaders,
    ) -> (Vec<(u32, u32)>, Vec<(u32, BlockHash)>) {
        mock.clear_sent().await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let item = mock.capped_reply(sub, NetworkMessage::CFHeaders(msg)).await;
        let events = manager.handle_capped(item, &network).await.unwrap();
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
    ) -> (TestFilterHeadersManager, Arc<MockNetworkManager>, crate::network::Subscription) {
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let sub = manager.subscription(&network).await.unwrap();
        manager.handle_new_headers(tip, &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Syncing);
        (manager, mock, sub)
    }

    async fn filter_tip(storage: &DiskStorageManager) -> Option<u32> {
        storage.filter_headers().read().await.get_filter_tip_height().await.unwrap()
    }

    #[tokio::test]
    async fn test_cfheaders_batch_not_connecting_to_stored_header_is_requeued() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let (mut manager, network, mut sub) = start_sync(&storage, 3999).await;

        let first = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        assert_eq!(
            deliver(&mut manager, &network, &mut sub, first.clone()).await.0,
            vec![(0, 1999)]
        );
        let stored_prev = *compute_filter_headers(&first).last().unwrap();

        // A second batch with a different previous filter header is not stored
        // and is requested again.
        let wrong = cfheaders(
            FilterHeader::from_raw_hash(sha256d::Hash::hash(b"other")),
            hashes[3999],
            2000,
        );
        let (stored, requests) = deliver(&mut manager, &network, &mut sub, wrong).await;
        assert!(stored.is_empty());
        assert!(requests.is_empty());
        assert!(manager.requests.delayed(
            &RequestKey::CfHeaders(hashes[3999]),
            crate::network::ledger::RequestRoute::Any
        ));
        assert_eq!(filter_tip(&storage).await, Some(1999));
        assert_eq!(manager.pipeline.next_expected(), 2000);

        // A connecting response is stored.
        let right = cfheaders(stored_prev, hashes[3999], 2000);
        assert_eq!(deliver(&mut manager, &network, &mut sub, right).await.0, vec![(2000, 3999)]);
        assert_eq!(filter_tip(&storage).await, Some(3999));
    }

    #[tokio::test]
    async fn test_buffered_cfheaders_batch_not_connecting_is_requeued_when_ready() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let (mut manager, network, mut sub) = start_sync(&storage, 3999).await;

        // The second batch arrives first and is buffered.
        let wrong = cfheaders(
            FilterHeader::from_raw_hash(sha256d::Hash::hash(b"other")),
            hashes[3999],
            2000,
        );
        assert_eq!(deliver(&mut manager, &network, &mut sub, wrong).await, (vec![], vec![]));

        // The first batch is stored; the buffered one is rejected and requested again.
        let first = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        let (stored, requests) = deliver(&mut manager, &network, &mut sub, first).await;
        assert_eq!(stored, vec![(0, 1999)]);
        assert!(requests.is_empty());
        assert!(manager.requests.delayed(
            &RequestKey::CfHeaders(hashes[3999]),
            crate::network::ledger::RequestRoute::Any
        ));
        assert_eq!(filter_tip(&storage).await, Some(1999));
        assert_eq!(manager.pipeline.next_expected(), 2000);
    }

    #[tokio::test]
    async fn test_cfheaders_batch_shorter_than_its_range_is_rejected() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2000).await;
        let (mut manager, network, mut sub) = start_sync(&storage, 1999).await;

        let short = cfheaders(FilterHeader::all_zeros(), hashes[1999], 1999);
        let (stored, requests) = deliver(&mut manager, &network, &mut sub, short).await;
        assert!(stored.is_empty());
        assert!(requests.is_empty());
        assert!(manager.requests.delayed(
            &RequestKey::CfHeaders(hashes[1999]),
            crate::network::ledger::RequestRoute::Any
        ));
        assert_eq!(filter_tip(&storage).await, None);
        assert_eq!(manager.pipeline.next_expected(), 0);

        let full = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        assert_eq!(deliver(&mut manager, &network, &mut sub, full).await.0, vec![(0, 1999)]);
    }

    /// DEC-2585 (2), DEC-2601, DEC-2611: an empty tagged reply, or one with more filter hashes
    /// than any request for its stop could get, reports its sender as invalid filter headers,
    /// once; the good reply after it reports nobody.
    #[tokio::test]
    async fn unusable_filter_header_replies_report_their_sender() {
        let reported = [(test_socket_address(1), crate::network::Misbehaviour::InvalidCfHeaders)];
        for count in [0, 2001] {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            let hashes = store_block_headers(&storage, 0, 2000).await;
            let (mut manager, mock, mut sub) = start_sync(&storage, 1999).await;
            tokio::time::pause();
            let unusable = cfheaders(FilterHeader::all_zeros(), hashes[1999], count);
            deliver(&mut manager, &mock, &mut sub, unusable).await;
            assert_eq!(mock.misbehaved(), reported, "{count} filter hashes");
            tokio::time::advance(Duration::from_secs(1)).await;
            manager.pipeline.send_pending(&mut manager.requests).unwrap();
            let full = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
            deliver(&mut manager, &mock, &mut sub, full).await;
            assert_eq!(mock.misbehaved(), reported);
            assert_eq!(filter_tip(&storage).await, Some(1999));
            tokio::time::resume();
        }
    }

    /// DEC-2622, DEC-2626: a count kicks only above min(2000, stop height + 1). Asked for stop
    /// 1500 from 1001, 1501 hashes may answer a request from 0 and report nobody, and 1502
    /// report the sender. Asked for stop 2500 from 1501, 2001 hashes report the sender.
    #[tokio::test]
    async fn the_kick_bound_is_the_lower_of_the_batch_size_and_the_stop_height_plus_one() {
        let reported = (test_socket_address(1), crate::network::Misbehaviour::InvalidCfHeaders);
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2501).await;
        let (mut manager, mock, mut sub) = start_sync(&storage, 1000).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        tokio::time::pause();
        let first = cfheaders(FilterHeader::all_zeros(), hashes[1000], 1001);
        assert_eq!(deliver(&mut manager, &mock, &mut sub, first.clone()).await.0, vec![(0, 1000)]);
        manager.handle_new_headers(1500, &network).await.unwrap();
        for (count, reports) in [(1501, 0), (1502, 1)] {
            tokio::time::advance(Duration::from_secs(1)).await;
            manager.pipeline.send_pending(&mut manager.requests).unwrap();
            let reply = cfheaders(FilterHeader::all_zeros(), hashes[1500], count);
            assert!(deliver(&mut manager, &mock, &mut sub, reply).await.0.is_empty());
            assert_eq!(mock.misbehaved(), vec![reported; reports], "{count} hashes for stop 1500");
        }
        tokio::time::advance(Duration::from_secs(10)).await;
        manager.pipeline.send_pending(&mut manager.requests).unwrap();
        let prev = *compute_filter_headers(&first).last().unwrap();
        let own = cfheaders(prev, hashes[1500], 500);
        assert_eq!(deliver(&mut manager, &mock, &mut sub, own).await.0, vec![(1001, 1500)]);
        manager.handle_new_headers(2500, &network).await.unwrap();
        let long = cfheaders(FilterHeader::all_zeros(), hashes[2500], 2001);
        assert!(deliver(&mut manager, &mock, &mut sub, long).await.0.is_empty());
        assert_eq!(mock.misbehaved(), vec![reported; 2], "2001 hashes for stop 2500");
        tokio::time::resume();
    }

    /// DEC-2611: a reply that doesn't chain from the stored header may be right against a stale
    /// store. After another peer's batch is stored, two connections answer the next batch with
    /// another previous header: each is asked again elsewhere, and neither is reported.
    #[tokio::test]
    async fn a_reply_off_the_stored_header_reports_nobody() {
        use crate::network::{ledger::RequestRoute, Inbound};
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 4000).await;
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(3);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        manager.handle_new_headers(3999, &network).await.unwrap();
        tokio::time::pause();
        let stored_by = crate::network::PeerRef::mock(test_socket_address(9), 9);
        let first = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        let msg = NetworkMessage::CFHeaders(first).into();
        manager.handle_message(stored_by.clone(), msg, &network).await.unwrap();
        assert_eq!(filter_tip(&storage).await, Some(1999));
        let key = RequestKey::CfHeaders(hashes[3999]);
        let other = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"other"));
        let mut senders = Vec::new();
        for round in 0..2 {
            if round > 0 {
                tokio::time::advance(Duration::from_secs(31)).await;
                manager.pipeline.send_pending(&mut manager.requests).unwrap();
            }
            let asked = mock.live_peer(&key).expect("the batch is asked");
            let wrong = NetworkMessage::CFHeaders(cfheaders(other, hashes[3999], 2000));
            mock.inject(asked.addr(), wrong).await;
            let reply = loop {
                match sub.recv().await.unwrap() {
                    Inbound::CreditAvailable => continue,
                    item => break item,
                }
            };
            manager.handle_capped(reply, &network).await.unwrap();
            assert!(manager.requests.delayed(&key, RequestRoute::PreferOther(asked)));
            senders.push(asked);
        }
        assert_ne!(senders[0], senders[1], "asked the same connection again");
        assert!(mock.misbehaved().is_empty(), "a reply off the stored header was reported");
        assert_eq!(filter_tip(&storage).await, Some(1999));
    }

    /// DEC-2622: a replan asks stop 4500 again from 4000 while the connection's reader waits.
    /// Its late reply to the cancelled 2501..=4500 batch lands on that send once the cancelled
    /// send expires. The count is wrong for 4000 but may be honest, so nobody is reported and
    /// the batch is asked again. A spare request wakes the router, as the monitor does.
    #[tokio::test]
    async fn a_late_reply_to_a_replanned_batch_reports_nobody() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 6001).await;
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(1);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut sub = manager.subscription(&network).await.unwrap();
        tokio::time::pause();
        manager.handle_new_headers(2500, &network).await.unwrap();
        manager.handle_new_headers(6000, &network).await.unwrap();
        let first = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);
        assert_eq!(deliver(&mut manager, &mock, &mut sub, first.clone()).await.0, vec![(0, 1999)]);
        manager.handle_new_headers(4500, &network).await.unwrap();
        let conn = test_socket_address(1);
        mock.reader_waits(conn, true);
        let ceiling = crate::network::ledger::wait_ceiling(Duration::from_secs(30));
        assert_eq!(mock.expire_after(ceiling + Duration::from_secs(1)).await, Default::default());
        mock.reader_waits(conn, false);
        let spare = GetCFHeaders {
            filter_type: 0,
            start_height: 6000,
            stop_hash: hashes[6000],
        };
        sub.requester()
            .request(6000, NetworkMessage::GetCFHeaders(spare), Priority::CfHeaders)
            .unwrap();
        let key = RequestKey::CfHeaders(hashes[4500]);
        assert_eq!(mock.live_peer(&key), Some(mock.peer(conn).id()));
        let late = cfheaders(FilterHeader::all_zeros(), hashes[4500], 2000);
        let item = mock.capped_reply(&mut sub, NetworkMessage::CFHeaders(late)).await;
        assert!(matches!(
            &item,
            Inbound::Message {
                request: Some(_),
                ..
            }
        ));
        manager.handle_capped(item, &network).await.unwrap();
        let own = cfheaders(*compute_filter_headers(&first).last().unwrap(), hashes[3999], 2000);
        assert_eq!(deliver(&mut manager, &mock, &mut sub, own).await.0, vec![(2000, 3999)]);
        assert!(mock.misbehaved().is_empty(), "an honest connection was reported");
        assert!(manager.requests.delayed(&key, crate::network::ledger::RequestRoute::Any));
        assert_eq!(filter_tip(&storage).await, Some(3999));
    }

    #[tokio::test]
    async fn test_first_checkpoint_cfheaders_batch_is_accepted() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 5000, 100).await;
        let (mut manager, network, mut sub) = start_sync(&storage, 5099).await;
        assert_eq!(manager.checkpoint_start_height, Some(5000));

        // Nothing is stored below the checkpoint, so its previous header is taken as is.
        let checkpoint_prev = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"checkpoint"));
        let first = cfheaders(checkpoint_prev, hashes[99], 100);
        assert_eq!(deliver(&mut manager, &network, &mut sub, first).await.0, vec![(5000, 5099)]);
        let filter_headers = storage.filter_headers();
        let filter_headers = filter_headers.read().await;
        assert_eq!(filter_headers.get_filter_header(4999).await.unwrap(), Some(checkpoint_prev));
        assert_eq!(filter_headers.get_filter_tip_height().await.unwrap(), Some(5099));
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

        let (mut manager, network, mut sub) = start_sync(&storage, 3999).await;
        assert_eq!(manager.pipeline.next_expected(), stored);
        assert_eq!(manager.checkpoint_start_height, None);

        let end = stored + 1999;
        let next = cfheaders(*first_headers.last().unwrap(), hashes[end as usize], 2000);
        assert_eq!(deliver(&mut manager, &network, &mut sub, next).await.0, vec![(stored, end)]);
    }

    fn peers_updated(connected: u8) -> NetworkEvent {
        NetworkEvent::PeersUpdated {
            addresses: (1..=connected).map(test_socket_address).collect(),
            best_height: 0,
        }
    }

    fn headers_complete(tip_height: u32, connection_epoch: u64) -> SyncEvent {
        SyncEvent::BlockHeaderSyncComplete {
            tip_height,
            connection_epoch,
        }
    }

    fn completes(events: &[SyncEvent]) -> bool {
        events.iter().any(|e| matches!(e, SyncEvent::FilterHeadersSyncComplete { .. }))
    }

    /// A manager over `tip + 1` block headers whose filter headers have caught up with
    /// them, connected, waiting only for block headers to report completion.
    async fn create_caught_up_manager(
        tip: u32,
    ) -> (TestFilterHeadersManager, Arc<MockNetworkManager>, Arc<dyn NetworkManager>) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, tip + 1).await;
        let filter_headers = compute_filter_headers(&cfheaders(
            FilterHeader::all_zeros(),
            hashes[tip as usize],
            tip + 1,
        ));
        storage
            .filter_headers()
            .write()
            .await
            .store_filter_headers_at_height(&filter_headers, 0)
            .await
            .unwrap();
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_tip(tip);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let manager_ref: &mut TestSyncManager = &mut manager;
        manager_ref.handle_network_event(&peers_updated(1), &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::WaitForEvents);
        (manager, mock, network)
    }

    /// Every peer drops; the block-header task handles the disconnect, reconnects, catches
    /// up and announces it, and this task handles that announcement before the disconnect
    /// it followed (sync and network events reach a task on separate channels). There is
    /// no second announcement, so the reconnect must still end in `Synced`, or the client
    /// never reports SyncComplete.
    #[tokio::test]
    async fn test_header_completion_handled_before_its_disconnect_is_kept() {
        let tip = 100;
        let (mut manager, mock, network) = create_caught_up_manager(tip).await;
        let manager_ref: &mut TestSyncManager = &mut manager;
        mock.set_connected(0);
        mock.set_connected(1);

        let events =
            manager_ref.handle_sync_event(&headers_complete(tip, 1), &network).await.unwrap();
        assert!(completes(&events), "test setup: the completion completes");

        manager_ref.handle_network_event(&peers_updated(0), &network).await.unwrap();
        let mut events =
            manager_ref.handle_network_event(&peers_updated(1), &network).await.unwrap();
        events.extend(manager_ref.tick(&network).await.unwrap());

        assert_eq!(manager.state(), SyncState::Synced);
        assert!(completes(&events), "the reconnect must complete again: {events:?}");
    }

    /// The other order: after a disconnect, a completion from before it, including a late
    /// copy, does not count; the next one does.
    #[tokio::test]
    async fn test_header_completion_from_before_a_disconnect_does_not_count() {
        let tip = 100;
        let (mut manager, mock, network) = create_caught_up_manager(tip).await;
        let manager_ref: &mut TestSyncManager = &mut manager;

        let events =
            manager_ref.handle_sync_event(&headers_complete(tip, 0), &network).await.unwrap();
        assert!(completes(&events));

        mock.set_connected(0);
        manager_ref.handle_network_event(&peers_updated(0), &network).await.unwrap();
        mock.set_connected(1);
        let events = manager_ref.handle_network_event(&peers_updated(1), &network).await.unwrap();
        assert!(!completes(&events));
        assert_eq!(manager_ref.state(), SyncState::WaitForEvents);

        let events =
            manager_ref.handle_sync_event(&headers_complete(tip, 0), &network).await.unwrap();
        assert!(!completes(&events), "a completion from before the disconnect: {events:?}");
        assert_eq!(manager_ref.state(), SyncState::WaitForEvents);

        let events =
            manager_ref.handle_sync_event(&headers_complete(tip, 1), &network).await.unwrap();
        assert!(completes(&events));
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// The same order, with filter headers behind block headers: the reconnect has to
    /// resume the download, and the batch's answer (the broker re-sends the request to the
    /// new peer) has to complete it.
    #[tokio::test]
    async fn test_header_completion_handled_before_its_disconnect_resumes_a_download() {
        let tip = 1200;
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, tip + 1).await;
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_tip(tip);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        let manager_ref: &mut TestSyncManager = &mut manager;
        manager_ref.handle_network_event(&peers_updated(1), &network).await.unwrap();
        mock.set_connected(0);
        mock.set_connected(1);

        manager_ref.handle_sync_event(&headers_complete(tip, 1), &network).await.unwrap();
        assert!(
            mock.sent_messages().await.iter().any(|m| matches!(m, NetworkMessage::GetCFHeaders(_))),
            "test setup: the download starts"
        );

        manager_ref.handle_network_event(&peers_updated(0), &network).await.unwrap();
        manager_ref.handle_network_event(&peers_updated(1), &network).await.unwrap();
        manager_ref.tick(&network).await.unwrap();

        let answer = cfheaders(FilterHeader::all_zeros(), hashes[tip as usize], tip + 1);
        let peer = "127.0.0.1:19999".parse().unwrap();
        let events = manager_ref
            .handle_message(
                crate::network::PeerRef::mock(peer, 1),
                NetworkMessage::CFHeaders(answer).into(),
                &network,
            )
            .await
            .unwrap();

        assert_eq!(filter_tip(&storage).await, Some(tip), "the download must resume");
        assert!(completes(&events), "and complete: {events:?}");
    }

    /// A chain of 4001 block headers with filter headers for every height, a filter-header
    /// manager over it with nothing stored yet, and the broker it sends through.
    struct Replay {
        sub: crate::network::Subscription,
        manager: TestFilterHeadersManager,
        headers: Vec<HashedBlockHeader>,
        chain: Vec<FilterHeader>,
        mock: Arc<MockNetworkManager>,
        network: Arc<dyn NetworkManager>,
    }

    impl Replay {
        const TIP: u32 = 4000;

        async fn new() -> Self {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            let header_storage = storage.block_headers();
            let mut headers = Vec::new();
            let mut prev = BlockHash::from_byte_array([0u8; 32]);
            for nonce in 0..=Self::TIP {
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
            let mut manager =
                FilterHeadersManager::new(header_storage.clone(), storage.filter_headers())
                    .await
                    .expect("Failed to create FilterHeadersManager");
            let chain = compute_filter_headers(&CFHeaders {
                filter_type: 0,
                stop_hash: *headers[Self::TIP as usize].hash(),
                previous_filter_header: FilterHeader::all_zeros(),
                filter_hashes: (0..=Self::TIP).map(Self::filter_hash).collect(),
            });
            let mock = Arc::new(MockNetworkManager::new());
            mock.set_tip(Self::TIP);
            let network: Arc<dyn NetworkManager> = mock.clone();
            let sub = manager.subscription(&network).await.unwrap();
            Self {
                sub,
                manager,
                headers,
                chain,
                mock,
                network,
            }
        }

        fn filter_hash(height: u32) -> FilterHash {
            FilterHash::from_raw_hash(sha256d::Hash::hash(&height.to_le_bytes()))
        }

        fn stop_hash(&self, height: u32) -> BlockHash {
            *self.headers[height as usize].hash()
        }

        /// The peer's reply to a request for `range`.
        fn answer(&self, range: std::ops::RangeInclusive<u32>) -> NetworkMessage {
            let previous_filter_header = match *range.start() {
                0 => FilterHeader::all_zeros(),
                h => self.chain[h as usize - 1],
            };
            NetworkMessage::CFHeaders(CFHeaders {
                filter_type: 0,
                stop_hash: self.stop_hash(*range.end()),
                previous_filter_header,
                filter_hashes: range.map(Self::filter_hash).collect(),
            })
        }

        /// Block headers reach each tip in turn while connected.
        async fn headers_reach(&mut self, tips: &[u32]) {
            for tip in tips {
                self.manager.handle_new_headers(*tip, &self.network).await.unwrap();
            }
        }

        /// Every peer drops and one comes back, then block headers report `TIP` again.
        /// The broker keeps every request in play across the loss and re-sends it to the
        /// next peer, so the mock's keys are left as they are.
        async fn reconnect(&mut self) {
            let manager: &mut TestSyncManager = &mut self.manager;
            self.mock.set_connected(0);
            manager.handle_network_event(&peers_updated(0), &self.network).await.unwrap();
            self.mock.set_connected(1);
            manager.handle_network_event(&peers_updated(1), &self.network).await.unwrap();
            manager
                .handle_sync_event(&headers_complete(Self::TIP, 1), &self.network)
                .await
                .unwrap();
        }

        /// Feed replies for these ranges, in order, returning the events.
        async fn receive(
            &mut self,
            ranges: impl IntoIterator<Item = std::ops::RangeInclusive<u32>>,
        ) -> Vec<SyncEvent> {
            let mut events = Vec::new();
            for range in ranges {
                let message = self.answer(range);
                let item = self.mock.capped_reply(&mut self.sub, message).await;
                events.extend(self.manager.handle_capped(item, &self.network).await.unwrap());
            }
            events
        }

        /// The GetCFHeaders sent since the last `clear_sent`.
        async fn sent_requests(&self) -> Vec<NetworkMessage> {
            self.mock
                .sent_messages()
                .await
                .into_iter()
                .filter(|m| matches!(m, NetworkMessage::GetCFHeaders(_)))
                .collect()
        }

        fn request(&self, start_height: u32, stop_height: u32) -> NetworkMessage {
            NetworkMessage::GetCFHeaders(GetCFHeaders {
                filter_type: 0,
                start_height,
                stop_hash: self.stop_hash(stop_height),
            })
        }

        /// Filter headers end at `TIP` and match the chain at `heights`, no event reported
        /// a range the chain does not have, and no request is left in play.
        async fn assert_stored(&self, events: &[SyncEvent], heights: &[u32]) {
            for event in events {
                if let SyncEvent::FilterHeadersStored {
                    end_height,
                    ..
                } = event
                {
                    assert!(*end_height <= Self::TIP, "stored past the chain: {event:?}");
                }
            }
            let storage = self.manager.filter_header_storage.read().await;
            assert_eq!(storage.get_filter_tip_height().await.unwrap(), Some(Self::TIP));
            for &height in heights {
                assert_eq!(
                    storage.get_filter_header(height).await.unwrap(),
                    Some(self.chain[height as usize]),
                    "filter header at {height}"
                );
            }
            assert_eq!(
                self.mock.capped_requests_in_play(),
                0,
                "every request must be settled once filter headers are synced"
            );
        }
    }

    #[tokio::test]
    async fn filter_headers_replan_cancels_live_requests() {
        let mut run = Replay::new().await;
        run.headers_reach(&[1999, 3999]).await;
        run.receive(std::iter::once(0..=1999)).await;
        assert_eq!(run.mock.capped_requests_in_play(), 1);
        run.manager.replan(1999, &run.network).await.unwrap();
        assert_eq!(run.mock.capped_requests_in_play(), 0, "replan kept an old credit");
    }

    #[tokio::test]
    async fn disconnect_returns_filter_header_credits() {
        let mut run = Replay::new().await;
        run.headers_reach(&[1999, 3999]).await;
        assert_eq!(run.mock.capped_requests_in_play(), 2);
        run.mock.set_connected(0);
        run.manager.handle_network_event(&peers_updated(0), &run.network).await.unwrap();
        assert_eq!(run.mock.capped_requests_in_play(), 0, "disconnect kept an old credit");
    }

    #[tokio::test]
    async fn an_untagged_wanted_batch_returns_the_routed_credit() {
        let mut run = Replay::new().await;
        run.headers_reach(&[1999]).await;
        assert_eq!(run.mock.capped_requests_in_play(), 1);
        run.mock.set_connected(2);
        run.mock.inject(test_socket_address(2), run.answer(0..=1999)).await;
        let item = run.sub.recv().await.unwrap();
        assert!(matches!(
            &item,
            Inbound::Message {
                request: None,
                ..
            }
        ));
        run.manager.handle_capped(item, &run.network).await.unwrap();
        assert_eq!(run.mock.capped_requests_in_play(), 0, "accepted batch kept the routed credit");
    }

    #[tokio::test]
    async fn a_credit_wake_submits_the_next_filter_header_batch() {
        let cap = crate::network::SubCap {
            requests: std::num::NonZeroUsize::MIN,
            ..crate::network::SubCap::for_kind(MessageType::CfHeaders)
        };
        let mut run = crate::test_utils::SUBSCRIPTION_CAP.scope(cap, Replay::new()).await;
        let outside = run.sub.request(0, run.request(0, 10), Priority::CfHeaders).unwrap();
        run.headers_reach(&[1999]).await;
        assert_eq!(run.sent_requests().await, [run.request(0, 10)]);
        run.network.cancel(outside);
        let item = run.sub.recv().now_or_never().flatten();
        assert!(matches!(item, Some(Inbound::CreditAvailable)));
        run.manager.handle_capped(item.unwrap(), &run.network).await.unwrap();
        assert_eq!(run.sent_requests().await, [run.request(0, 10), run.request(0, 1999)]);
    }

    #[tokio::test]
    async fn stale_filter_header_reply_returns_its_credit() {
        let mut run = Replay::new().await;
        let msg = run.request(0, 10);
        let id = run.sub.request(0, msg, Priority::CfHeaders).unwrap();
        run.mock.inject(test_socket_address(1), run.answer(0..=10)).await;
        let item = run.sub.recv().now_or_never().flatten();
        assert!(matches!(&item, Some(Inbound::Message { request: Some(tag), .. }) if tag.id == id));
        let events = run.manager.handle_capped(item.unwrap(), &run.network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(run.mock.capped_requests_in_play(), 0, "unwanted reply kept its credit");
    }

    #[test_case::test_case(1; "sole connection")]
    #[test_case::test_case(2; "another connection")]
    #[tokio::test]
    async fn empty_filter_batch_retries_after_backoff(peers: u32) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2).await;
        let (mut manager, mock, mut sub) = start_sync(&storage, 1).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let key = RequestKey::CfHeaders(hashes[1]);
        tokio::time::pause();
        let empty = cfheaders(FilterHeader::all_zeros(), hashes[1], 0);
        deliver(&mut manager, &mock, &mut sub, empty).await;
        mock.set_connected(peers);
        tokio::time::advance(Duration::from_millis(999)).await;
        manager.pipeline.send_pending(&mut manager.requests).unwrap();
        assert!(manager.requests.id(&key).is_none(), "retry preceded its back-off");
        tokio::time::advance(Duration::from_millis(1)).await;
        manager.pipeline.send_pending(&mut manager.requests).unwrap();
        let retry = manager.requests.id(&key);
        assert!(retry.is_some(), "the retry was not admitted");
        let batch = cfheaders(FilterHeader::all_zeros(), hashes[1], 2);
        mock.inject(test_socket_address(peers as u8), NetworkMessage::CFHeaders(batch)).await;
        loop {
            let item = sub.recv().now_or_never().flatten().expect("delivery");
            if let Inbound::Message {
                request,
                ..
            } = &item
            {
                assert_eq!(request.as_ref().map(|tag| tag.id), retry, "retry connection");
                manager.handle_capped(item, &network).await.unwrap();
                break;
            }
            manager.handle_capped(item, &network).await.unwrap();
        }
        assert_eq!(filter_tip(&storage).await, Some(1));
    }

    #[tokio::test]
    async fn failed_request_reissued_after_backoff() {
        let mut run = Replay::new().await;
        run.headers_reach(&[Replay::TIP]).await;
        let key = RequestKey::CfHeaders(run.stop_hash(1999));
        let id = run.manager.requests.id(&key).unwrap();
        tokio::time::pause();
        for attempt in 0..3 {
            if attempt != 0 {
                run.sub.request(0, run.request(0, 1999), Priority::CfHeaders).unwrap();
            }
            run.mock.fail_write(id);
        }
        run.mock.clear_sent().await;
        let item = run.sub.recv().now_or_never().flatten();
        assert!(matches!(&item, Some(Inbound::RequestFailed(f, _)) if f.id == id), "{item:?}");
        run.manager.handle_capped(item.unwrap(), &run.network).await.unwrap();
        tokio::time::advance(Duration::from_millis(999)).await;
        run.manager.tick(&run.network).await.unwrap();
        assert!(run.sent_requests().await.is_empty(), "retry preceded the delay");
        tokio::time::advance(Duration::from_millis(1)).await;
        run.manager.tick(&run.network).await.unwrap();
        assert_eq!(run.sent_requests().await, [run.request(0, 1999)]);
    }

    /// The queue is extended to 4000 in 2000-height steps from 2001, so 2000..=2000 and
    /// 2001..=4000 are in flight when every peer drops. The rebuilt queue runs 2000..=3999
    /// then 4000..=4000, whose stop hash is the old 2001..=4000's. The broker re-sends the
    /// old requests and their answers arrive: the 2000-header answer must not land at
    /// 4000..=5999, its batch must be asked for again, and filter headers end at 4000 and
    /// match the chain with nothing left in play.
    #[tokio::test]
    async fn test_stale_cfheaders_after_a_reset_do_not_land_at_the_wrong_heights() {
        let mut replay = Replay::new().await;

        // First connection: tip 2000 queues 0..=1999 and 2000..=2000, the tip moving to
        // 4000 extends with 2001..=4000.
        replay.headers_reach(&[2000, 4000]).await;
        replay.receive(std::iter::once(0..=1999)).await;

        replay.reconnect().await;

        replay.mock.clear_sent().await;
        tokio::time::pause();
        let mut events = replay.receive([2001..=4000, 2000..=2000, 2000..=3999]).await;
        assert!(replay.sent_requests().await.is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        replay.manager.tick(&replay.network).await.unwrap();
        assert_eq!(replay.sent_requests().await, vec![replay.request(4000, 4000)]);
        events.extend(replay.receive(std::iter::once(4000..=4000)).await);
        replay.assert_stored(&events, &[2000, 3999, 4000]).await;
    }

    /// The mirror case: the stale answer is shorter than the rebuilt batch that shares its
    /// stop hash. The old queue has 2001..=3000 and 3001..=4000 in flight; the rebuilt one
    /// asks for 2001..=4000 in one batch. The old 1000-header answer must not land at
    /// 2001..=3000, the batch must be asked for again, and the real answer completes it.
    #[tokio::test]
    async fn test_short_stale_cfheaders_after_a_reset_do_not_land_at_the_wrong_heights() {
        let mut replay = Replay::new().await;

        // First connection: tip 2000 queues 0..=1999 and 2000..=2000, then 2001..=3000
        // and 3001..=4000 as the tip moves on.
        replay.headers_reach(&[2000, 3000, 4000]).await;
        replay.receive([0..=1999, 2000..=2000]).await;

        replay.reconnect().await;

        replay.mock.clear_sent().await;
        tokio::time::pause();
        let mut events = replay.receive([3001..=4000, 2001..=3000]).await;
        assert!(replay.sent_requests().await.is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        replay.manager.tick(&replay.network).await.unwrap();
        assert_eq!(replay.sent_requests().await, vec![replay.request(2001, 4000)]);
        events.extend(replay.receive(std::iter::once(2001..=4000)).await);
        replay.assert_stored(&events, &[2001, 3000, 3001, 4000]).await;
    }
}
