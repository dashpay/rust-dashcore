//! Filter headers manager for parallel sync.
//!
//! Downloads compact block filter headers (BIP 157/158). Reacts to BlockHeadersStored
//! events to know when new headers are available. Emits FilterHeadersStored events.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use dashcore::hash_types::FilterHeader;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::{CFHeaders, CFilter};
use tokio::sync::RwLock;

use super::audit::{AuditOutcome, FilterAudit};
use super::checks::{is_distrusted, strike, strike_out, Check, Checks, Strikes};
use super::pipeline::FilterHeadersPipeline;
use crate::error::{SyncError, SyncResult};
use crate::network::{NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage, FilterStorage};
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
    pub(super) checks: Checks,
    /// What the peers have in place of the lowest stored filter header, which is at the height
    /// that comes with it.
    lowest: HashMap<SocketAddr, (u32, FilterHeader)>,
    /// Who sent the batch that starts at each height, of those stored in this run.
    senders: BTreeMap<u32, SocketAddr>,
    /// The stored filters, which are compared with those of the peers.
    filter_storage: Option<Arc<RwLock<dyn FilterStorage>>>,
    strikes: Strikes,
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
            checks: Checks::default(),
            lowest: HashMap::new(),
            senders: BTreeMap::new(),
            filter_storage: None,
            strikes: Strikes::default(),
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
        // only that it and the peers before it differ somewhere, which the checks find.
        let mut cfheaders = cfheaders.clone();
        if start_height == 0 {
            cfheaders.previous_filter_header = FilterHeader::all_zeros();
        } else if !is_first_checkpoint_batch {
            cfheaders.previous_filter_header =
                storage.get_filter_header(start_height - 1).await?.ok_or_else(|| {
                    SyncError::MissingDependency(format!("filter header {}", start_height - 1))
                })?;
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
        self.senders.insert(start_height, sender);

        self.progress.add_processed(count);

        Ok(count)
    }

    /// Lets the audits compare the stored filters with those of the peers.
    pub(crate) fn with_filters(mut self, filter_storage: Arc<RwLock<dyn FilterStorage>>) -> Self {
        self.filter_storage = Some(filter_storage);
        self
    }

    /// Counts the strikes in `strikes`, to keep them over a restart.
    pub(crate) fn with_strikes(mut self, strikes: Strikes) -> Self {
        self.strikes = strikes;
        self
    }

    /// Starts the checks that are due and acts on the outcome of those that ended.
    pub(super) async fn check(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        while let Some(finished) = self.checks.running.try_join_next() {
            let (check, outcome) = finished.map_err(|e| {
                self.checks.forget_running();
                SyncError::InvalidState(format!("filter check: {e}"))
            })?;
            self.checks.finish(check, outcome.as_ref().ok());
            let outcome = outcome?;
            self.penalize(&outcome, network).await;
            if let Some((block_hash, filter)) = outcome.filter {
                let filter = CFilter {
                    filter_type: 0,
                    block_hash,
                    filter,
                };
                network.dispatch_local(NetworkMessage::CFilter(filter)).await;
            }
            if let Some((height, header)) = outcome.correction {
                // It can deny it when asked, so it is not banned.
                if let Some((_, sender)) = self.senders.range(..=height).next_back() {
                    strike_out(&mut *self.strikes.lock().await, *sender);
                }
                tracing::warn!("The stored filter header at {} is wrong", height);
                return Ok(vec![SyncEvent::FilterHeadersRejected {
                    height,
                    header,
                }]);
            }
        }

        if let Some(event) = self.replace_lowest().await {
            return Ok(vec![event]);
        }

        let mut stored = None;
        if let Some(filters) = &self.filter_storage {
            let filters = filters.read().await;
            if let Some(start) = filters.filter_start_height().await {
                stored = Some((start, filters.filter_tip_height().await?));
            }
        }
        for check in self.checks.due(stored) {
            let audit = FilterAudit {
                header_storage: Arc::clone(&self.header_storage),
                filter_header_storage: Arc::clone(&self.filter_header_storage),
                network: Arc::clone(network),
            };
            let mut peers = self.checks.peers();
            match (check, &self.filter_storage) {
                (
                    Check::Peer {
                        peer,
                        from,
                        to,
                        ..
                    },
                    Some(filters),
                ) => {
                    peers.remove(&peer);
                    let (others, filters) = (peers.into_iter().collect(), Arc::clone(filters));
                    self.checks.running.spawn(async move {
                        (check, audit.check_peer(peer, others, filters, from, to).await)
                    });
                }
                (
                    Check::Height {
                        height,
                        sender,
                    },
                    _,
                ) => {
                    let peers = peers.into_iter().collect();
                    self.checks.running.spawn(async move {
                        (check, audit.check_height(height, sender, peers).await)
                    });
                }
                _ => {}
            }
        }
        Ok(vec![])
    }

    async fn penalize(&self, outcome: &AuditOutcome, network: &Arc<dyn NetworkManager>) {
        for &peer in &outcome.wrong {
            tracing::warn!("Banning {} for a wrong filter", peer);
            strike_out(&mut *self.strikes.lock().await, peer);
            network.ban_peer(peer).await;
        }
        // One that left meanwhile could not show it.
        let peers = self.checks.peers();
        for &peer in outcome.withheld.iter().filter(|peer| peers.contains(peer)) {
            self.strike(peer, network).await;
        }
        for &peer in &outcome.outdone {
            strike_out(&mut *self.strikes.lock().await, peer);
        }
    }

    /// Whether filter headers of `peer` are better asked of another one. A configured peer stays
    /// connected after a ban.
    pub(super) async fn is_distrusted(&self, peer: SocketAddr) -> bool {
        // After a start others can still connect.
        let others = self.checks.settled_peers().unwrap_or_default();
        is_distrusted(&*self.strikes.lock().await, peer, &others)
    }

    /// Counts a strike against `peer`, and bans it after the last one it had.
    pub(super) async fn strike(&self, peer: SocketAddr, network: &Arc<dyn NetworkManager>) {
        if strike(&mut *self.strikes.lock().await, peer) {
            tracing::warn!("Banning {} for filter headers without filters", peer);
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
                network.reject_reply(RequestKey::CfHeaders(cfheaders.stop_hash), sender).await;
                let headers = compute_filter_headers(&cfheaders);
                let is_whole = headers.len() == (end - start + 1) as usize
                    && (start == 0
                        || cfheaders.previous_filter_header != FilterHeader::all_zeros());
                match headers.last() {
                    Some(header) if is_whole => {
                        self.lowest.insert(sender, (end, *header));
                    }
                    _ => self.strike(sender, network).await,
                }
                break;
            };
            self.lowest.clear();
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

    /// Returns the event that replaces the lowest stored filter header if no peer has it. Nothing
    /// can be stored below it then.
    async fn replace_lowest(&self) -> Option<SyncEvent> {
        let peers = self.checks.settled_peers()?;
        let start = self.filter_header_storage.read().await.get_filter_start_height().await?;
        let headers: Option<Vec<FilterHeader>> = peers
            .iter()
            .map(|peer| {
                self.lowest.get(peer).filter(|(height, _)| *height == start).map(|(_, h)| *h)
            })
            .collect();
        let headers = headers?;
        let backers = |header: &FilterHeader| headers.iter().filter(|h| *h == header).count();
        let header = *headers.iter().max_by_key(|header| (backers(header), **header))?;
        tracing::warn!("No peer has the lowest stored filter header, at {}", start);
        Some(SyncEvent::FilterHeadersRejected {
            height: start,
            header,
        })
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
    use crate::sync::filter_headers::checks::CHECK_DELAY;
    use crate::sync::{ManagerIdentifier, SyncManagerProgress};
    use crate::test_utils::{filter_of, test_socket_address, MockNetworkManager, MockNode};
    use crate::types::HashedBlockHeader;
    use dashcore::hash_types::FilterHash;
    use dashcore::{
        block::Version, BlockHash, CompactTarget, Header as BlockHeader, PubkeyHash, ScriptBuf,
    };
    use dashcore_hashes::sha256d;
    use std::time::Duration;
    use test_case::test_case;
    use tokio::time::{self, sleep};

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
    /// asked of another peer.
    #[test_case(0, b"prev" ; "empty")]
    #[test_case(1999, b"prev" ; "wrong end")]
    #[test_case(2000, b"other" ; "last header mismatch")]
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
        let (stored, _) = deliver(&mut manager, &mock, batch).await;

        assert_eq!(stored, []);
        assert_eq!(
            mock.rejected_replies().await,
            [(RequestKey::CfHeaders(stop_hash), "127.0.0.1:19999".parse().unwrap())]
        );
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

    /// Runs ticks until the manager returns an event, or `None` after a while.
    async fn next_event(
        manager: &mut TestFilterHeadersManager,
        network: &Arc<dyn NetworkManager>,
    ) -> Option<SyncEvent> {
        for _ in 0..200 {
            if let Some(event) = manager.tick(network).await.unwrap().pop() {
                return Some(event);
            }
            sleep(Duration::from_millis(5)).await;
        }
        None
    }

    fn a_script(height: u32) -> ScriptBuf {
        ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([height as u8; 20]))
    }

    /// A manager over the chain of `node`, with its filter headers, and a network of `peers`.
    async fn manager_among(
        node: &MockNode,
        peers: Vec<MockNode>,
    ) -> (TestFilterHeadersManager, Arc<MockNetworkManager>) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let headers: Vec<_> = node.headers().iter().map(HashedBlockHeader::from).collect();
        storage.block_headers().write().await.store_headers_at_height(&headers, 0).await.unwrap();
        storage
            .filter_headers()
            .write()
            .await
            .store_filter_headers_at_height(&node.filter_headers(), 0)
            .await
            .unwrap();
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), storage.filter_headers())
                .await
                .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let addresses: Vec<_> = (0..peers.len() as u8).map(test_socket_address).collect();
        let by_address = addresses.clone();
        mock.answer_with(move |address, request| {
            let peer = by_address.iter().position(|a| *a == address)?;
            peers[peer].answer(request).pop()
        })
        .await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let event = NetworkEvent::PeersUpdated {
            addresses,
            best_height: headers.len() as u32 - 1,
        };
        manager.handle_network_event(&event, &network).await.unwrap();
        (manager, mock)
    }

    fn mismatch_at_20(peer: SocketAddr) -> SyncEvent {
        SyncEvent::FilterMismatch {
            height: 20,
            peer,
        }
    }

    /// No filter matches a made-up filter header, so the first that is reported gets it replaced.
    #[tokio::test]
    async fn a_mismatch_has_the_stored_filter_header_checked() {
        let honest = MockNode::honest(30, a_script);
        let liar = honest.clone().with_made_up_hash(20);
        let (mut manager, mock) = manager_among(&liar, vec![liar.clone(), honest.clone()]).await;
        let network: Arc<dyn NetworkManager> = mock.clone();

        let mismatch = mismatch_at_20(test_socket_address(1));
        manager.handle_sync_event(&mismatch, &network).await.unwrap();
        let event = next_event(&mut manager, &network).await;

        let right = honest.filter_headers()[20];
        assert!(
            matches!(event, Some(SyncEvent::FilterHeadersRejected { height: 20, header })
                if header == right),
            "{event:?}"
        );
        assert_eq!(manager.strikes.lock().await[&test_socket_address(0)].0, 1);
        assert_eq!(mock.banned_peers().await, []);
    }

    /// Who sent the batch with a wrong filter hash is not asked for filter headers again, even if
    /// it denies that hash later.
    #[tokio::test]
    async fn the_sender_of_a_wrong_filter_hash_is_struck_out() {
        let honest = MockNode::honest(30, a_script);
        let peers = vec![honest.clone(), honest.clone()];
        let (mut manager, mock) = manager_among(&honest, peers).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.filter_header_storage.write().await.clear_filter_headers().await.unwrap();
        let synced = SyncEvent::BlockHeaderSyncComplete {
            tip_height: 30,
        };
        manager.handle_sync_event(&synced, &network).await.unwrap();
        let requests = mock.sent_messages().await;
        let reply = honest.with_made_up_hash(20).answer(&requests[0]).remove(0);
        let [sender, other] = [0, 1].map(test_socket_address);
        manager.handle_message(sender, reply.into(), &network).await.unwrap();

        manager.handle_sync_event(&mismatch_at_20(other), &network).await.unwrap();
        let event = next_event(&mut manager, &network).await;

        assert!(
            matches!(
                event,
                Some(SyncEvent::FilterHeadersRejected {
                    height: 20,
                    ..
                })
            ),
            "{event:?}"
        );
        assert!(manager.is_distrusted(sender).await);
        assert!(!manager.is_distrusted(other).await);
        assert_eq!(mock.banned_peers().await, []);
    }

    /// A peer that has the stored filter header of a block and still sent another filter for it
    /// is banned.
    #[tokio::test]
    async fn a_filter_against_its_own_header_bans_its_peer() {
        let honest = MockNode::honest(30, a_script);
        let (mut manager, mock) =
            manager_among(&honest, vec![honest.clone(), honest.clone()]).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);

        manager.handle_sync_event(&mismatch_at_20(peer), &network).await.unwrap();

        assert!(next_event(&mut manager, &network).await.is_none());
        assert_eq!(mock.banned_peers().await, [peer]);
    }

    /// Once no connected peer has the lowest stored filter header, it gives way to the one most
    /// have.
    #[tokio::test(start_paused = true)]
    async fn a_lowest_filter_header_no_peer_has_is_replaced() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2001).await;
        let made_up = [FilterHeader::from_raw_hash(sha256d::Hash::hash(b"made up"))];
        let filter_headers = storage.filter_headers();
        filter_headers.write().await.store_filter_headers_at_height(&made_up, 2000).await.unwrap();
        let mut manager =
            FilterHeadersManager::new(storage.block_headers(), filter_headers).await.unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peers = [1, 2, 3].map(test_socket_address);
        manager.checks.set_peers(&peers);
        let below = FilterHeader::from_raw_hash(sha256d::Hash::hash(b"below"));
        let batch = cfheaders(below, hashes[2000], 2000);
        let right = compute_filter_headers(&batch).pop().unwrap();

        let other = cfheaders(right, hashes[2000], 2000);
        for (peer, batch) in [(peers[0], &batch), (peers[1], &other), (peers[2], &batch)] {
            assert!(manager.replace_lowest().await.is_none());
            manager.pipeline.want_below(hashes[2000], 1, 2000);
            let message = NetworkMessage::CFHeaders(batch.clone()).into();
            let events = manager.handle_message(peer, message, &network).await.unwrap();
            assert!(events.is_empty(), "{events:?}");
        }
        assert!(manager.replace_lowest().await.is_none(), "another peer can still connect");
        time::advance(CHECK_DELAY).await;

        let event = manager.replace_lowest().await;
        assert!(
            matches!(event, Some(SyncEvent::FilterHeadersRejected { height: 2000, header })
                if header == right),
            "{event:?}"
        );
    }

    /// A filter that a peer shows for the stored filter header completes the batch, even if the
    /// peer leaves it out there.
    #[tokio::test]
    async fn a_filter_that_was_shown_is_passed_on() {
        let honest = MockNode::honest_hiding(30, a_script, Some(20));
        let block = &honest.blocks[20];
        let outputs = block.txdata.iter().map(|tx| tx.output[0].script_pubkey.as_bytes());
        let surplus = filter_of(block, &outputs.chain([&[7; 30][..]]).collect::<Vec<_>>());
        let stored = honest.clone().with_filter(20, surplus.clone());
        let (mut manager, mock) =
            manager_among(&stored, vec![stored.clone(), honest.clone()]).await;
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut filters = network.subscribe(&[MessageType::CFilter]).await;

        let mismatch = mismatch_at_20(test_socket_address(1));
        manager.handle_sync_event(&mismatch, &network).await.unwrap();
        assert!(next_event(&mut manager, &network).await.is_none());

        let (_, message) = filters.try_recv().unwrap();
        assert!(
            matches!(&**message, NetworkMessage::CFilter(filter)
                if filter.block_hash == block.block_hash() && filter.filter == surplus.content),
            "{message:?}"
        );
        assert_eq!(mock.banned_peers().await, []);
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

    /// A peer that had a wrong filter and stays connected is not asked for filter headers while
    /// there is another.
    #[tokio::test(start_paused = true)]
    async fn filter_headers_of_a_struck_out_peer_are_not_taken() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let hashes = store_block_headers(&storage, 0, 2000).await;
        let (mut manager, mock) = start_sync(&storage, 1999).await;
        let sender = "127.0.0.1:19999".parse().unwrap();
        strike_out(&mut *manager.strikes.lock().await, sender);
        let batch = cfheaders(FilterHeader::all_zeros(), hashes[1999], 2000);

        manager.checks.set_peers(&[sender, test_socket_address(1)]);
        assert_eq!(deliver(&mut manager, &mock, batch.clone()).await.0, vec![]);
        assert_eq!(mock.rejected_replies().await.len(), 1);
        manager.checks.set_peers(&[sender]);
        assert_eq!(deliver(&mut manager, &mock, batch.clone()).await.0, vec![], "alone so far");
        time::advance(CHECK_DELAY).await;
        assert_eq!(deliver(&mut manager, &mock, batch).await.0, vec![(0, 1999)]);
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
