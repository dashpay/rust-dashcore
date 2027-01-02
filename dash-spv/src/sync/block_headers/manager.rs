//! Headers manager for parallel sync.
//!
//! Downloads and validates block headers from peers. Handles both initial sync
//! and post-sync header updates. Emits BlockHeadersStored events for other managers.
//!
//! Uses HeadersPipeline for parallel downloads across checkpoint-defined segments
//! during initial sync. The same pipeline is reused for post-sync updates.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::chain::{Checkpoint, CheckpointManager};
use crate::error::{StorageError, StorageResult, SyncError, SyncResult};
use crate::network::{NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, BlockHeaderTip, MetadataStorage};
use crate::sync::block_headers::HeadersPipeline;
use crate::sync::{load_best_chainlock, BlockHeadersProgress, SyncEvent, SyncManager, SyncState};
use crate::types::HashedBlockHeader;
use crate::validation::{BlockHeaderValidator, Validator};
use dashcore::block::Header;
use dashcore::network::message_blockdata::Inventory;
use dashcore::pow::DGW_PAST_BLOCKS;
use dashcore::{BlockHash, Network};
use tokio::sync::RwLock;

/// Headers manager for downloading and validating block headers.
///
/// This manager handles:
/// - Initial header sync using parallel pipeline (checkpoint-based segments)
/// - Post-sync header updates via inventory announcements
///
/// Generic over `H: BlockHeaderStorage` to allow different storage implementations.
pub struct BlockHeadersManager<H: BlockHeaderStorage, M: MetadataStorage> {
    /// Current progress of the manager.
    pub(super) progress: BlockHeadersProgress,
    /// Block header storage.
    pub(super) header_storage: Arc<RwLock<H>>,
    /// Metadata storage for persisting the best peer tip height.
    pub(super) metadata_storage: Arc<RwLock<M>>,
    /// Pipeline for parallel header downloads (used for both initial sync and post-sync).
    pub(super) pipeline: HeadersPipeline,
    /// Compiled-in checkpoints, which no fork may branch off below.
    checkpoint_manager: &'static CheckpointManager,
    /// Pending block announcements waiting for headers message (post-sync).
    pub(super) pending_announcements: HashMap<BlockHash, Instant>,
    /// Peers we've sent a GetHeaders to after sync, so Dash Core knows our tip
    /// and can send us header announcements instead of inv.
    pub(super) announced_peers: HashSet<SocketAddr>,
    /// Network whose difficulty rules new headers are checked against.
    network: Network,
    /// Lowest height a wallet needs, which [`Self::extend_down`] syncs down to.
    pub(super) floor: Option<u32>,
}

impl<H: BlockHeaderStorage, M: MetadataStorage> std::fmt::Debug for BlockHeadersManager<H, M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockHeadersManager")
            .field("progress", &self.progress)
            .field("pipeline", &self.pipeline)
            .finish_non_exhaustive()
    }
}

impl<H: BlockHeaderStorage, M: MetadataStorage> BlockHeadersManager<H, M> {
    /// Create a new headers manager with the given storage and checkpoint manager.
    pub async fn new(
        header_storage: Arc<RwLock<H>>,
        metadata_storage: Arc<RwLock<M>>,
        checkpoint_manager: &'static CheckpointManager,
        network: Network,
    ) -> StorageResult<Self> {
        // The client stores the genesis or checkpoint header first, so no tip means lost data.
        let tip = header_storage
            .read()
            .await
            .get_tip()
            .await?
            .ok_or_else(|| StorageError::Corruption("No tip in storage".to_string()))?;

        // Restore persisted target height, fall back to tip height. Peers rebuild the target, so
        // a failed read must not block startup.
        let target_height = match metadata_storage.read().await.load_last_target_height().await {
            Ok(target_height) => target_height.unwrap_or(tip.height()),
            Err(e) => {
                tracing::warn!("Failed to load the last target height, using the tip: {e}");
                tip.height()
            }
        };

        let mut initial_progress = BlockHeadersProgress::default();
        initial_progress.set_state(SyncState::WaitingForConnections);
        initial_progress.update_tip_height(tip.height());
        initial_progress.update_tip_time(tip.header().time);
        initial_progress.update_target_height(target_height);

        tracing::info!("BlockHeadersManager initialized at height {}", tip.height());

        Ok(Self {
            progress: initial_progress,
            header_storage,
            metadata_storage,
            pipeline: HeadersPipeline::new(checkpoint_manager),
            checkpoint_manager,
            pending_announcements: HashMap::new(),
            announced_peers: HashSet::new(),
            network,
            floor: None,
        })
    }

    pub(super) async fn tip(&self) -> SyncResult<BlockHeaderTip> {
        self.header_storage
            .read()
            .await
            .get_tip()
            .await?
            .ok_or_else(|| SyncError::MissingDependency("storage not initialized".to_string()))
    }

    /// Stored hashes below the tip for a `getheaders` locator: ten one block apart, then
    /// twice as far apart each time, down to the lowest stored header. A peer that does not
    /// know the tip answers from the newest of them it knows, which is where a fork starts.
    pub(super) async fn locator_ancestors(&self) -> SyncResult<Vec<BlockHash>> {
        let storage = self.header_storage.read().await;
        let (Some(start), Some(tip)) =
            (storage.get_start_height().await, storage.get_tip_height().await)
        else {
            return Ok(vec![]);
        };
        let mut ancestors = Vec::new();
        let mut height = tip;
        let mut step = 1;
        while height > start {
            height = height.saturating_sub(step).max(start);
            if let Some(header) = storage.get_header(height).await? {
                ancestors.push(*header.hash());
            }
            if ancestors.len() >= 10 {
                step *= 2;
            }
        }
        Ok(ancestors)
    }

    /// Sets the tip segment's locator ancestors from storage, logging a failure.
    async fn refresh_tip_ancestors(&mut self) {
        match self.locator_ancestors().await {
            Ok(ancestors) => self.pipeline.set_tip_ancestors(ancestors),
            Err(e) => tracing::warn!("Failed to refresh the tip locator: {}", e),
        }
    }

    /// Sync the headers below the lowest stored one, down to [`Self::floor`].
    ///
    /// Splits the range at the checkpoints below the lowest stored header, down to the
    /// one that reaches the floor or genesis, and downloads the segments in parallel.
    /// It waits until the pipeline runs.
    pub(super) async fn extend_down(&mut self) -> SyncResult<()> {
        if self.pipeline.is_syncing_below() || !self.pipeline.is_initialized() {
            return Ok(());
        }
        let Some(floor) = self.floor else {
            return Ok(());
        };
        let storage = self.header_storage.read().await;
        let Some(start) = storage.get_start_height().await.filter(|start| floor < *start) else {
            self.floor = None;
            self.progress.update_missing_below(0);
            return Ok(());
        };
        self.progress.update_missing_below(start - floor);
        let mut join = storage
            .get_header(start)
            .await?
            .ok_or_else(|| SyncError::MissingDependency(format!("no header at {start}")))?
            .header()
            .prev_blockhash;
        drop(storage);

        let mut end = start;
        loop {
            let anchor = self.anchor_below(end);
            self.pipeline.sync_below(anchor.height(), *anchor.hash(), end - 1, join);
            if anchor.start_height() <= floor {
                tracing::info!(
                    "Syncing headers {}..{} below the stored ones",
                    anchor.height() + 1,
                    start
                );
                return Ok(());
            }
            end = anchor.start_height();
            join = anchor.headers().first().map(|first| first.header().prev_blockhash).ok_or_else(
                || {
                    SyncError::InvalidState(format!(
                        "checkpoint {} has no headers",
                        anchor.height()
                    ))
                },
            )?;
        }
    }

    /// The checkpoint below `start`, or genesis.
    fn anchor_below(&self, start: u32) -> Checkpoint {
        self.checkpoint_manager
            .last_checkpoint_before_height(start - 1)
            .cloned()
            .unwrap_or_else(|| Checkpoint::genesis(self.network))
    }

    /// Store the anchor below `start` and the `downloaded` headers joining it to `start`.
    /// Returns whether they were stored: invalid headers or ones that do not join are not.
    async fn store_below(
        &mut self,
        start: u32,
        downloaded: &[HashedBlockHeader],
    ) -> SyncResult<bool> {
        let anchor = self.anchor_below(start);
        if !downloaded.is_empty() {
            let ancestors = anchor.headers().iter().map(|header| *header.header()).collect();
            let validator = BlockHeaderValidator::new(self.network, ancestors, anchor.height());
            if let Err(e) = validator.validate(downloaded) {
                tracing::warn!("Invalid headers below {}: {}", start, e);
                return Ok(false);
            }
        }
        let mut headers = anchor.headers().to_vec();
        headers.extend_from_slice(downloaded);
        let mut storage = self.header_storage.write().await;
        let joins = storage.get_header(start).await?.map(|header| header.header().prev_blockhash)
            == headers.last().map(|last| *last.hash());
        if !joins {
            tracing::warn!("Headers below {} do not join it", start);
            return Ok(false);
        }
        storage.store_headers_at_height(&headers, anchor.start_height()).await?;
        if let Some(floor) = self.floor {
            self.progress.update_missing_below(anchor.start_height().saturating_sub(floor));
        }
        tracing::info!("Headers synced down to {}", anchor.start_height());
        Ok(true)
    }

    /// The stored headers up to `height` the next one's difficulty is computed from.
    async fn ancestors(&self, height: u32) -> SyncResult<Vec<Header>> {
        let storage = self.header_storage.read().await;

        // A storage started at a checkpoint holds less history than a full window.
        let first = height
            .saturating_sub(DGW_PAST_BLOCKS as u32 - 1)
            .max(storage.get_start_height().await.unwrap_or(0));

        let headers = storage.load_headers(first..height + 1).await?;
        Ok(headers.iter().map(|header| *header.header()).collect())
    }

    /// Height and ancestors of the block `headers` extend, a stored block or a
    /// segment's tip. `None` if it's neither, as then nothing follows from them.
    async fn attach_point(
        &self,
        headers: &[HashedBlockHeader],
    ) -> SyncResult<Option<(u32, Vec<Header>)>> {
        let Some(first) = headers.first() else {
            return Ok(None);
        };
        let parent = first.header().prev_blockhash;
        let height = self.header_storage.read().await.get_header_height_by_hash(&parent).await?;
        match height {
            Some(height) => Ok(Some((height, self.ancestors(height).await?))),
            None => Ok(self.pipeline.segment_ancestors(&parent)),
        }
    }

    /// Store an already validated headers batch.
    async fn store_headers(&mut self, headers: &[HashedBlockHeader]) -> SyncResult<BlockHeaderTip> {
        debug_assert!(!headers.is_empty());

        // Store headers
        self.header_storage.write().await.store_headers(headers).await?;

        let tip = self.tip().await?;

        // Update state
        self.progress.update_tip_height(tip.height());
        self.progress.update_tip_time(tip.header().time);
        self.progress.add_processed(headers.len() as u32);

        Ok(tip)
    }

    /// Handle incoming headers message (used for both initial sync and post-sync).
    pub(super) async fn handle_headers_pipeline(
        &mut self,
        peer: SocketAddr,
        headers: &[HashedBlockHeader],
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if !self.pipeline.is_initialized() {
            // Pipeline not initialized (shouldn't happen in normal flow)
            tracing::warn!("Received headers but pipeline not initialized");
            return Ok(vec![]);
        }

        let was_syncing = self.state() == SyncState::Syncing;
        let tip_was_complete = self.pipeline.is_tip_complete();

        // Capture the answered locator before routing advances `current_tip_hash`. An
        // empty response has nothing to key on, so it answers the tip segment's locator.
        let answered_locator = match headers.first() {
            Some(first) => Some(first.header().prev_blockhash),
            None => self.pipeline.active_tip_locator(),
        };

        if let Some((height, ancestors)) = self.attach_point(headers).await? {
            let validator = BlockHeaderValidator::new(self.network, ancestors, height);
            if let Err(e) = validator.validate(headers) {
                tracing::warn!("Invalid headers from {}: {}", peer, e);
                network.ban_peer(peer).await;
                return Ok(vec![]);
            }
        }

        // Route headers to the pipeline, validates checkpoint match.
        let matched = match self.pipeline.receive_headers(headers) {
            Ok(matched) => matched,
            Err(e) => {
                tracing::warn!("Refused headers from {}: {}", peer, e);
                network.ban_peer(peer).await;
                return Ok(vec![]);
            }
        };

        if matched.is_some() {
            if let Some(locator) = answered_locator {
                network.release_request(RequestKey::Headers(locator)).await;
            }
        } else if !headers.is_empty() {
            if let Some(fork_height) = self.fork_height(headers).await? {
                return Ok(vec![SyncEvent::ForkDetected {
                    fork_height,
                }]);
            }
            tracing::debug!(
                "Headers not matched by pipeline (prev_hash: {}), may be post-sync update",
                headers[0].header().prev_blockhash
            );
        }

        // Process ready-to-store segments
        let mut events = Vec::new();
        let ready_batches = self.pipeline.take_ready_to_store();

        // Draining can expose new segments at the end of the active window, so
        // refill only after next_to_store has advanced. Skip unsolicited headers.
        if was_syncing || !tip_was_complete {
            let sent = self.pipeline.send_pending(network).await?;
            if sent > 0 {
                tracing::debug!("Pipeline declared {} new request(s)", sent);
            }
        }

        events.extend(self.store_ready_batches(ready_batches).await?);
        self.pipeline.send_below(network).await;

        // After storing unsolicited post-sync headers, mark the tip complete so the next header goes through
        // the clean reset path. Don't mark complete during active catch-up.
        if !was_syncing && tip_was_complete && !events.is_empty() {
            self.pipeline.mark_tip_complete();
        }

        if was_syncing {
            events.extend(self.finalize_sync_if_complete(network).await?);
        }

        if matched.is_some() {
            self.progress.bump_last_activity();
        }
        Ok(events)
    }

    /// Height where `headers` branch off the stored chain below its tip, if they
    /// do. A branch off below the best ChainLock, or below the newest checkpoint
    /// the stored chain reaches, is not followed: the blocks they fix are final.
    async fn fork_height(&self, headers: &[HashedBlockHeader]) -> SyncResult<Option<u32>> {
        let storage = self.header_storage.read().await;
        let Some(tip) = storage.get_tip_height().await.filter(|&tip| tip > 0) else {
            return Ok(None);
        };
        let chain_lock = load_best_chainlock(&*self.metadata_storage.read().await).await?;
        let checkpoint = self.checkpoint_manager.last_checkpoint_before_height(tip);
        let final_height = chain_lock
            .map_or(0, |cl| cl.block_height)
            .max(checkpoint.map_or(0, Checkpoint::height));

        // Skip the headers we already store: a peer may resend part of our chain.
        for header in headers {
            if storage.get_header_height_by_hash(header.hash()).await?.is_some() {
                continue;
            }

            let parent = storage.get_header_height_by_hash(&header.header().prev_blockhash).await?;
            let Some(parent) = parent.filter(|&parent| parent < tip) else {
                return Ok(None);
            };
            if parent < final_height {
                tracing::warn!(
                    "Ignoring a fork at height {}, below the final height {}",
                    parent,
                    final_height
                );
                return Ok(None);
            }
            return Ok(Some(parent));
        }

        Ok(None)
    }

    /// Write segments that finished downloading into storage.
    ///
    /// Split out of [`Self::handle_headers_pipeline`] so `tick` can promote
    /// headers too. Promotion used to be reachable only from there — i.e. only
    /// when a `Headers` message arrived — which leaves a sync no way to finish
    /// itself: once the last segment completes, no further `Headers` will ever
    /// come, and the already-downloaded, already-validated tail simply stays in
    /// memory. A testnet restore was found frozen exactly there, with 1,046,289
    /// headers buffered and the stored tip stuck at 1,474,000 while peers
    /// stayed connected and chain locks kept arriving.
    ///
    /// Takes the batches rather than draining them itself, so callers keep
    /// `take_ready_to_store` → `send_pending` → store ordering: draining can
    /// expose a new segment at the end of the active window, and the refill
    /// should pick it up in the same pass.
    pub(super) async fn store_ready_batches(
        &mut self,
        ready_batches: Vec<(u32, Vec<HashedBlockHeader>)>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let mut events = Vec::new();

        for (_start_height, batch_headers) in ready_batches {
            if !batch_headers.is_empty() {
                // Validate chain continuity with current tip
                let tip = self.tip().await?;
                if batch_headers[0].header().prev_blockhash != *tip.hash() {
                    return Err(SyncError::InvalidState(format!(
                        "Segment chain break: expected prev {}, got {}",
                        tip.hash(),
                        batch_headers[0].header().prev_blockhash
                    )));
                }

                // Clear any pending announcements for headers we're storing
                for header in &batch_headers {
                    self.pending_announcements.remove(header.hash());
                }

                let new_tip = self.store_headers(&batch_headers).await?;
                events.push(SyncEvent::BlockHeadersStored {
                    tip_height: new_tip.height(),
                });
            }
        }
        // The ancestors from `start_sync` stay valid during the initial sync, and a refresh
        // reads storage segments across the whole chain.
        if !events.is_empty() && self.state() == SyncState::Synced {
            self.refresh_tip_ancestors().await;
        }

        // Last, as the batches above already left the pipeline and an error drops their events.
        // Only a failed write or an I/O error is returned, it stops the client.
        match self.store_completed_below().await {
            Err(e @ SyncError::Storage(StorageError::WriteFailed(_) | StorageError::Io(_))) => {
                return Err(e)
            }
            Err(e) => tracing::warn!("Failed to store the headers synced below: {}", e),
            Ok(()) => {}
        }

        Ok(events)
    }

    /// Store the segments below that finished downloading, from the highest down.
    pub(super) async fn store_completed_below(&mut self) -> SyncResult<()> {
        while let Some(below) = self.pipeline.take_below() {
            let start = self.header_storage.read().await.get_start_height().await;
            let start = start.ok_or_else(|| {
                SyncError::MissingDependency("no headers stored to sync below".to_string())
            })?;
            let stored = self.store_below(start, &below).await;
            if !matches!(stored, Ok(true)) {
                // `extend_down` starts the segments again only once none is left.
                self.pipeline.clear_below();
                return stored.map(|_| ());
            }
        }
        Ok(())
    }

    /// Close out an initial sync whose pipeline has nothing left to download.
    ///
    /// Extracted alongside [`Self::store_ready_batches`] and for the same
    /// reason: a promotion driven by `tick` has to be able to reach the
    /// completion it just made possible, or the manager stores the last
    /// segment and then sits in `Syncing` forever.
    pub(super) async fn finalize_sync_if_complete(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        if !self.pipeline.is_complete() {
            return Ok(Vec::new());
        }

        // If blocks were announced during sync, request them before finalizing the sync
        if !self.pending_announcements.is_empty() {
            tracing::info!(
                "Pipeline complete but {} blocks announced during sync, requesting headers",
                self.pending_announcements.len()
            );
            self.pipeline.reset_tip_segment();
            self.pipeline.send_pending(network).await?;
            return Ok(Vec::new());
        }

        // Synced to the tip and no pending announcements, finalize and emit event
        let tip = self.tip().await?;
        self.refresh_tip_ancestors().await;
        self.progress.update_target_height(tip.height());
        self.progress.set_state(SyncState::Synced);
        tracing::info!("Headers sync complete at height {}", tip.height());
        Ok(vec![SyncEvent::BlockHeaderSyncComplete {
            tip_height: tip.height(),
        }])
    }

    /// Handle inventory announcements for new blocks.
    ///
    /// During initial sync, Dash Core sends inv (not header announcements) because
    /// it doesn't think we have the parent block. We track these announcements so
    /// we can request headers after sync completes.
    ///
    /// When synced, we expect unsolicited header announcements. The tick handler
    /// uses a timeout to send fallback GetHeaders if headers don't arrive.
    pub(super) async fn handle_inventory(
        &mut self,
        inv: &[Inventory],
        _network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        for inv_item in inv {
            if let Inventory::Block(block_hash) = inv_item {
                // Check if already pending
                if self.pending_announcements.contains_key(block_hash) {
                    continue;
                }

                // Check if we already have this block
                if self
                    .header_storage
                    .read()
                    .await
                    .get_header_height_by_hash(block_hash)
                    .await?
                    .is_some()
                {
                    continue;
                }

                tracing::info!("New block announced via inv: {}", block_hash);
                self.pending_announcements.insert(*block_hash, Instant::now());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::checkpoints::CHECKPOINT_HEADERS;
    use crate::chain::Checkpoint;
    use crate::network::{MessageType, NetworkEvent};
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentMetadataStorage,
        PersistentStorage, StorageManager,
    };
    use crate::sync::block_headers::pipeline::ACTIVE_SEGMENT_WINDOW;
    use crate::sync::block_headers::segment_state::SegmentState;
    use crate::sync::{
        ManagerIdentifier, ProgressPercentage, SyncManager, SyncManagerProgress,
        BEST_CHAINLOCK_METADATA_STORAGE_KEY,
    };
    use crate::test_utils::{
        corrupt_header_tip, test_socket_address, FailingMetadataStorage, MockNetworkManager,
    };
    use crate::ClientConfig;
    use dashcore::ephemerealdata::chain_lock::ChainLock;
    use dashcore::network::message::NetworkMessage;
    use std::fs;
    use std::iter;
    use tempfile::TempDir;
    use test_case::test_case;

    type TestBlockHeadersManager =
        BlockHeadersManager<PersistentBlockHeaderStorage, PersistentMetadataStorage>;

    fn create_test_checkpoint_manager() -> &'static CheckpointManager {
        CheckpointManager::for_network(Network::Regtest)
    }

    async fn create_test_manager() -> TestBlockHeadersManager {
        create_test_manager_with_metadata(DiskStorageManager::metadata).await
    }

    async fn create_test_manager_with_metadata<M: MetadataStorage>(
        metadata: impl FnOnce(&DiskStorageManager) -> Arc<RwLock<M>>,
    ) -> BlockHeadersManager<PersistentBlockHeaderStorage, M> {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        // Store a genesis header so the manager can initialize
        let genesis = Header::dummy_batch(0..1);
        storage
            .store_headers(
                &genesis.iter().map(crate::types::HashedBlockHeader::from).collect::<Vec<_>>(),
            )
            .await
            .unwrap();
        let checkpoint_manager = create_test_checkpoint_manager();
        BlockHeadersManager::new(
            storage.block_headers(),
            metadata(&storage),
            checkpoint_manager,
            Network::Regtest,
        )
        .await
        .expect("Failed to create BlockHeadersManager")
    }

    /// No peer height limits the checkpoints a sync checks: with no peer reported, every
    /// checkpoint above the tip still ends a segment.
    #[tokio::test]
    async fn sync_checks_every_checkpoint_whatever_the_peers_report() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let genesis = Header::dummy_batch(0..1);
        storage
            .store_headers(&genesis.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        let checkpoints = CheckpointManager::for_network(Network::Testnet);
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            checkpoints,
            Network::Regtest,
        )
        .await
        .unwrap();
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        manager.start_sync(&network).await.unwrap();

        let above_genesis = checkpoints.checkpoints().filter(|cp| cp.height() > 0).count();
        assert_eq!(manager.pipeline.segment_count(), above_genesis + 1);
    }

    /// A chain past the last compiled checkpoint syncs to its tip: the open tip segment
    /// follows the peer above the checkpoints, as on a client older than the chain.
    #[tokio::test]
    async fn sync_follows_the_chain_past_the_last_checkpoint() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let genesis = HashedBlockHeader::from(&Header::dummy_batch(0..1)[0]);
        let chain: Vec<_> = iter::once(genesis.clone())
            .chain(Header::dummy_chain(6_500, *genesis.hash()).iter().map(HashedBlockHeader::from))
            .collect();
        storage.store_headers(&chain[..1]).await.unwrap();
        let checkpoints = (1..=5)
            .map(|i| {
                let height = i * 1_000;
                let first = height as usize + 1 - CHECKPOINT_HEADERS;
                Checkpoint::new(height, chain[first..=height as usize].to_vec()).unwrap()
            })
            .collect();
        let checkpoints = Box::leak(Box::new(CheckpointManager::new(checkpoints)));
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            checkpoints,
            Network::Regtest,
        )
        .await
        .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        manager.start_sync(&network).await.unwrap();
        // Answers each request as a node does: the headers after the locator, up to the stop
        // hash or 2000 of them.
        while manager.state() != SyncState::Synced {
            let sent = mock.sent_messages().await;
            mock.clear_sent().await;
            assert!(!sent.is_empty(), "sync stalled at {}", manager.tip().await.unwrap().height());
            for message in sent {
                let NetworkMessage::GetHeaders(request) = message else {
                    continue;
                };
                let start = chain.iter().position(|h| *h.hash() == request.locator_hashes[0]);
                let start = start.unwrap() + 1;
                let stop = chain
                    .iter()
                    .position(|h| *h.hash() == request.stop_hash)
                    .map_or(chain.len(), |stop| stop + 1)
                    .min(start + 2_000);
                manager
                    .handle_headers_pipeline(test_socket_address(1), &chain[start..stop], &network)
                    .await
                    .unwrap();
            }
        }

        assert_eq!(manager.tip().await.unwrap().height(), 6_500);
    }

    /// A reply that fails a checkpoint stores none of its headers, not even those below it.
    #[tokio::test]
    async fn a_reply_failing_a_checkpoint_stores_none_of_its_headers() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let genesis = HashedBlockHeader::from(&Header::dummy_batch(0..1)[0]);
        let chain: Vec<_> = iter::once(genesis.clone())
            .chain(Header::dummy_chain(100, *genesis.hash()).iter().map(HashedBlockHeader::from))
            .collect();
        storage.store_headers(&chain[..1]).await.unwrap();
        let other: Vec<_> = Header::dummy_chain(50, BlockHash::dummy(7))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        let checkpoint = Checkpoint::new(50, other[50 - CHECKPOINT_HEADERS..].to_vec()).unwrap();
        let checkpoints = Box::leak(Box::new(CheckpointManager::new(vec![checkpoint])));
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            checkpoints,
            Network::Regtest,
        )
        .await
        .unwrap();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.start_sync(&network).await.unwrap();

        let peer = test_socket_address(1);
        let events = manager.handle_headers_pipeline(peer, &chain[1..=50], &network).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(mock.banned_peers().await, vec![peer]);
        manager.tick(&network).await.unwrap();

        assert_eq!(manager.tip().await.unwrap().height(), 0);
    }

    fn chain_lock(height: u32) -> Option<Vec<u8>> {
        Some(serde_json::to_vec(&ChainLock::dummy(height)).unwrap())
    }

    #[test_case(None, 5, Some(5); "no ChainLock")]
    #[test_case(chain_lock(6), 5, None; "below the ChainLock")]
    #[test_case(chain_lock(5), 5, Some(5); "at the ChainLock")]
    #[test_case(chain_lock(3), 5, Some(5); "above the ChainLock")]
    #[test_case(Some(b"not json".to_vec()), 5, Some(5); "an undecodable ChainLock")]
    #[tokio::test]
    async fn a_branch_off_below_the_best_chain_lock_is_no_fork(
        chain_lock: Option<Vec<u8>>,
        branch_off: u32,
        expected: Option<u32>,
    ) {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let stored = Header::dummy_batch(0..10);
        storage
            .store_headers(&stored.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        if let Some(bytes) = chain_lock {
            storage.store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes).await.unwrap();
        }
        let manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();

        let branch = Header {
            prev_blockhash: stored[branch_off as usize].block_hash(),
            ..Header::dummy(1_000)
        };

        assert_eq!(
            manager.fork_height(&[HashedBlockHeader::from(&branch)]).await.unwrap(),
            expected
        );
    }

    /// Blocks below the newest checkpoint the stored chain reaches are final, as
    /// below the best ChainLock. A checkpoint above the tip fixes nothing yet,
    /// or no fork could ever be followed before the chain reached it.
    #[test_case(49_999, None; "below the checkpoint")]
    #[test_case(50_000, Some(50_000); "at the checkpoint")]
    #[test_case(50_001, Some(50_001); "above the checkpoint")]
    #[tokio::test]
    async fn a_branch_off_below_the_newest_reached_checkpoint_is_no_fork(
        branch_off: u32,
        expected: Option<u32>,
    ) {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let start = 49_990;
        let stored: Vec<_> =
            Header::dummy_batch(start..50_010).iter().map(HashedBlockHeader::from).collect();
        storage.store_headers_at_height(&stored, start).await.unwrap();
        let manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            CheckpointManager::for_network(Network::Testnet),
            Network::Regtest,
        )
        .await
        .unwrap();

        let branch = Header {
            prev_blockhash: *stored[(branch_off - start) as usize].hash(),
            ..Header::dummy(1_000_000)
        };

        assert_eq!(
            manager.fork_height(&[HashedBlockHeader::from(&branch)]).await.unwrap(),
            expected
        );
    }

    /// Headers are validated as they arrive, on the tip or branching off below it:
    /// invalid ones are neither stored nor followed, and their peer is banned.
    #[test_case(4, true; "valid on the tip")]
    #[test_case(4, false; "invalid on the tip")]
    #[test_case(2, true; "valid fork")]
    #[test_case(2, false; "invalid fork")]
    #[tokio::test]
    async fn test_received_headers_are_validated(parent: usize, valid: bool) {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let chain: Vec<HashedBlockHeader> = Header::dummy_chain(5, BlockHash::dummy(0))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        storage.store_headers(&chain).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        manager.pipeline.init(4, *chain[4].hash(), vec![]);
        manager.progress.set_state(SyncState::Synced);

        let parent_hash = *chain[parent].hash();
        let header = if valid {
            Header::dummy_chain_after(1, chain[parent].header())[0]
        } else {
            Header {
                prev_blockhash: parent_hash,
                ..Header::dummy(5)
            }
        };
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);

        let events =
            manager.handle_headers_pipeline(peer, &[header.into()], &network).await.unwrap();

        assert_eq!(
            mock.banned_peers().await,
            if valid {
                vec![]
            } else {
                vec![peer]
            }
        );
        let forked = events.iter().any(|event| matches!(event, SyncEvent::ForkDetected { .. }));
        assert_eq!(forked, valid && parent < 4);
        let tip = if valid && parent == 4 {
            5
        } else {
            4
        };
        assert_eq!(manager.tip().await.unwrap().height(), tip);
    }

    /// Dash Core accepts such a header from nobody, so an honest peer does not have it.
    #[tokio::test]
    async fn the_sender_of_a_header_that_is_too_old_is_banned() {
        let mut manager = create_test_manager().await;
        let tip = manager.tip().await.unwrap();
        manager.pipeline.init(tip.height(), *tip.hash(), vec![]);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);
        let mut old = Header::dummy_chain(1, *tip.hash())[0];
        old.time = tip.header().time;

        let events = manager.handle_headers_pipeline(peer, &[old.into()], &network).await.unwrap();

        assert!(events.is_empty());
        assert_eq!(mock.banned_peers().await, [peer]);
        assert_eq!(manager.tip().await.unwrap().height(), tip.height());
    }

    /// Create a manager in synced state with an initialized pipeline.
    async fn create_synced_manager() -> TestBlockHeadersManager {
        let mut manager = create_test_manager().await;
        let tip = manager.tip().await.unwrap();
        manager.pipeline.init(tip.height(), *tip.hash(), vec![]);
        manager.progress.set_state(SyncState::Synced);
        manager
    }

    /// Headers that finished downloading must reach storage even if no further
    /// `Headers` message ever arrives.
    ///
    /// Promotion used to hang off `handle_headers_pipeline` alone, so the last
    /// segment of a sync had nothing left to trigger it — the pipeline sat on
    /// fully downloaded, fully validated headers forever. Seen in the field on
    /// a testnet restore: 1,046,289 headers buffered, stored tip frozen at
    /// 1,474,000, peers healthy, chain locks still arriving.
    ///
    /// Asserts the completion too, not just the store: a regression that keeps
    /// the last segment but leaves the manager in `Syncing` is the same stall
    /// wearing a different hat.
    #[tokio::test]
    async fn test_tick_promotes_buffered_headers_with_no_further_messages() {
        let mut manager = create_test_manager().await;
        let tip = manager.tip().await.unwrap();
        let start_height = tip.height();

        manager.pipeline.init(start_height, *tip.hash(), vec![]);
        manager.progress.set_state(SyncState::Syncing);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        // Issue the request the segment expects, so the headers below are a
        // legitimate answer to it rather than unsolicited.
        manager.pipeline.send_pending(&network).await.unwrap();

        // The headers land in the pipeline without the manager's own
        // message-driven promotion running — the state the field stall was in.
        let headers: Vec<HashedBlockHeader> =
            Header::dummy_chain(2, *tip.hash()).iter().map(HashedBlockHeader::from).collect();
        manager.pipeline.receive_headers(&headers).unwrap();
        assert!(
            manager.pipeline.total_buffered() > 0,
            "precondition: headers are downloaded but not yet promoted"
        );
        assert_eq!(
            manager.tip().await.unwrap().height(),
            start_height,
            "precondition: storage has not advanced"
        );

        // No further `Headers` will arrive. The periodic tick is the only
        // thing left that can finish the job.
        let events = manager.tick(&network).await.unwrap();

        assert!(
            manager.tip().await.unwrap().height() > start_height,
            "tick must promote buffered headers into storage"
        );
        assert!(
            events.iter().any(|e| matches!(e, SyncEvent::BlockHeadersStored { .. })),
            "the promotion must be reported, not done silently"
        );
        let new_tip_time = manager.tip().await.unwrap().header().time;
        assert_ne!(new_tip_time, tip.header().time, "precondition: the stored tip changed time");
        assert_eq!(manager.progress.tip_time(), new_tip_time);

        // Completing the pipeline must also be reachable from a tick: an empty
        // response closes the tip segment, and the next tick has to announce
        // the sync rather than leaving the manager in `Syncing` forever.
        manager.pipeline.send_pending(&network).await.unwrap();
        manager.pipeline.receive_headers(&[]).unwrap();
        assert!(manager.pipeline.is_complete(), "precondition: nothing left to download");

        let events = manager.tick(&network).await.unwrap();

        assert_eq!(
            manager.state(),
            SyncState::Synced,
            "a tick over a complete pipeline must finish the sync"
        );
        assert!(
            events.iter().any(|e| matches!(e, SyncEvent::BlockHeaderSyncComplete { .. })),
            "completion must be announced, or downstream managers never start"
        );
    }

    /// Headers below the stored ones that fail to store must not take the
    /// forward batches stored alongside them down too, nor their events: those
    /// already left the pipeline, so nothing would download them again.
    #[tokio::test]
    async fn test_failed_store_below_keeps_forward_batches() {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let stored: Vec<HashedBlockHeader> = Header::dummy_chain(3, BlockHash::dummy(1))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        storage.block_headers().write().await.store_headers_at_height(&stored, 10).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        let tip = manager.tip().await.unwrap();
        manager.pipeline.init(tip.height(), *tip.hash(), vec![]);

        // Headers below that join neither the anchor nor the stored ones.
        let below: Vec<HashedBlockHeader> = Header::dummy_chain(1, BlockHash::dummy(2))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        manager.pipeline.sync_below(0, BlockHash::dummy(2), 1, *below[0].hash());
        manager.pipeline.receive_headers(&below).unwrap();

        let forward: Vec<HashedBlockHeader> =
            Header::dummy_chain(2, *tip.hash()).iter().map(HashedBlockHeader::from).collect();
        manager.pipeline.receive_headers(&forward).unwrap();
        let ready = manager.pipeline.take_ready_to_store();
        assert!(!ready.is_empty(), "precondition: the forward batch is ready");

        let events = manager.store_ready_batches(ready).await.unwrap();

        let stored_tip = tip.height() + 2;
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::BlockHeadersStored { tip_height }] if *tip_height == stored_tip
        ));

        assert!(!manager.pipeline.is_syncing_below());
        assert_eq!(manager.tip().await.unwrap().height(), tip.height() + 2);
    }

    /// Headers below that can't be written would be downloaded over and over, so the error is
    /// returned, and so is a failed read of the ones above, if they have left the memory.
    #[test_case(true; "write")]
    #[test_case(false; "read")]
    #[tokio::test]
    async fn test_failed_storage_of_headers_below_is_returned(in_memory: bool) {
        let chain: Vec<HashedBlockHeader> = Header::dummy_chain(30_010, BlockHash::dummy(1))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        let temp_dir = TempDir::new().unwrap();
        let config = ClientConfig::regtest().with_storage_path(temp_dir.path());
        let storage = DiskStorageManager::new(&config).await.unwrap();
        let headers = storage.block_headers();
        headers.write().await.store_headers_at_height(&chain[10_010..], 10_010).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            headers.clone(),
            storage.metadata(),
            Box::leak(Box::new(CheckpointManager::dummy(&chain))),
            Network::Regtest,
        )
        .await
        .unwrap();
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.start_sync(&network).await.unwrap();
        let event = SyncEvent::HeadersBackfillNeeded {
            height: 9_990,
        };
        manager.handle_sync_event(&event, &network).await.unwrap();
        for height in [20_000, 30_000, 10_010].into_iter().take(2 + usize::from(in_memory)) {
            headers.read().await.get_header(height).await.unwrap();
        }
        // A folder in place of its file makes the lowest segment unusable.
        let segment = temp_dir.path().join("block_headers/segment_000001.dat");
        fs::remove_file(&segment).unwrap();
        fs::create_dir(&segment).unwrap();

        let below = chain[10_000..10_010].iter().map(|header| *header.header()).collect();
        let message = NetworkMessage::Headers(below).into();
        let result = manager.handle_message(test_socket_address(1), message, &network).await;

        match result {
            Err(SyncError::Storage(StorageError::WriteFailed(_))) => assert!(in_memory),
            Err(SyncError::Storage(StorageError::Io(_))) => assert!(!in_memory),
            other => panic!("{other:?}"),
        }
    }

    /// Headers below that fail validation are dropped without an error, and the segments
    /// below start again.
    #[tokio::test]
    async fn test_invalid_headers_below_are_synced_again() {
        let chain: Vec<HashedBlockHeader> = Header::dummy_chain(130, BlockHash::dummy(1))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();

        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let headers = storage.block_headers();
        headers.write().await.store_headers_at_height(&chain[100..], 100).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            headers.clone(),
            storage.metadata(),
            Box::leak(Box::new(CheckpointManager::dummy(&chain))),
            Network::Regtest,
        )
        .await
        .unwrap();
        manager.pipeline.init(129, *chain[129].hash(), vec![]);
        manager.floor = Some(30);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.tick(&network).await.unwrap();
        assert_eq!(headers.read().await.get_start_height().await, Some(75));

        let mut other = chain[50..75].to_vec();
        let mut broken = *other[10].header();
        broken.time += 1;
        other[10] = HashedBlockHeader::from(broken);
        manager.pipeline.receive_headers(&other).unwrap();
        manager.tick(&network).await.unwrap();
        assert_eq!(headers.read().await.get_start_height().await, Some(75));
        assert!(!manager.pipeline.is_syncing_below());

        manager.tick(&network).await.unwrap();
        assert!(manager.pipeline.is_syncing_below(), "the segments below start again");
    }

    /// Syncs every checkpoint segment down to the floor at once: one adjacent to its
    /// checkpoint needs no download, a distant one does, and it stops at the floor, not genesis.
    #[tokio::test]
    async fn test_extend_down_descends_checkpoints_to_the_floor() {
        let chain: Vec<HashedBlockHeader> = Header::dummy_chain(130, BlockHash::dummy(1))
            .iter()
            .map(HashedBlockHeader::from)
            .collect();

        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let headers = storage.block_headers();
        headers.write().await.store_headers_at_height(&chain[100..], 100).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            headers.clone(),
            storage.metadata(),
            Box::leak(Box::new(CheckpointManager::dummy(&chain))),
            Network::Regtest,
        )
        .await
        .unwrap();
        manager.pipeline.init(129, *chain[129].hash(), vec![]);
        manager.floor = Some(30);

        manager.extend_down().await.unwrap();
        manager.store_completed_below().await.unwrap();
        assert!(manager.pipeline.is_syncing_below());
        assert_eq!(headers.read().await.get_start_height().await, Some(75));

        manager.pipeline.receive_headers(&chain[50..75]).unwrap();
        manager.store_completed_below().await.unwrap();
        assert!(!manager.pipeline.is_syncing_below());
        assert_eq!(headers.read().await.get_start_height().await, Some(25));

        manager.extend_down().await.unwrap();
        assert_eq!(manager.floor, None);
        assert!(!manager.pipeline.is_syncing_below());
        assert_eq!(headers.read().await.get_start_height().await, Some(25));
        for height in 25..=129u32 {
            let stored = headers.read().await.get_header(height).await.unwrap();
            assert_eq!(stored.map(|header| *header.hash()), Some(*chain[height as usize].hash()));
        }
    }

    /// A tip our header storage fails to read is reported.
    #[tokio::test]
    async fn test_corrupted_header_tip_is_reported() {
        let tmp_dir = TempDir::new().unwrap();
        let headers = Arc::new(RwLock::new(
            PersistentBlockHeaderStorage::open(tmp_dir.path()).await.unwrap(),
        ));
        let genesis: Vec<_> =
            Header::dummy_batch(0..1).iter().map(HashedBlockHeader::from).collect();
        headers.write().await.store_headers(&genesis).await.unwrap();
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let manager = BlockHeadersManager::new(
            Arc::clone(&headers),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        corrupt_header_tip(&mut *headers.write().await, tmp_dir.path()).await;

        assert!(matches!(
            manager.tip().await,
            Err(SyncError::Storage(StorageError::Corruption(_)))
        ));
    }

    /// A storage corruption met while looking up an announced block is reported.
    #[tokio::test]
    async fn test_corrupted_header_storage_is_reported_on_inventory() {
        let tmp_dir = TempDir::new().unwrap();
        let mut header_storage = PersistentBlockHeaderStorage::open(tmp_dir.path()).await.unwrap();
        let headers: Vec<_> =
            Header::dummy_batch(0..20_001).iter().map(HashedBlockHeader::from).collect();
        header_storage.store_headers(&headers).await.unwrap();
        // The first segment is no longer cached, so the lookup reads its file.
        fs::File::options()
            .write(true)
            .open(tmp_dir.path().join("block_headers/segment_000000.dat"))
            .unwrap()
            .set_len(1)
            .unwrap();
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut manager = BlockHeadersManager::new(
            Arc::new(RwLock::new(header_storage)),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let result =
            manager.handle_inventory(&[Inventory::Block(*headers[5].hash())], &network).await;

        assert!(matches!(result, Err(SyncError::Storage(StorageError::Corruption(_)))));
    }

    #[tokio::test]
    async fn test_block_headers_manager_new() {
        let manager = create_test_manager().await;
        assert_eq!(manager.identifier(), ManagerIdentifier::BlockHeader);
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert_eq!(manager.wanted_message_types(), [MessageType::Headers, MessageType::Inv]);
    }

    #[tokio::test]
    async fn test_new_falls_back_to_tip_on_corrupt_target_height() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let genesis = HashedBlockHeader::from(Header::dummy(0));
        storage.store_headers(&[genesis]).await.unwrap();
        storage.store_metadata("last_target_height", b"not json").await.unwrap();

        let manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        assert_eq!(manager.progress.target_height(), 0);
    }

    #[tokio::test]
    async fn test_headers_manager_progress() {
        let mut manager = create_test_manager().await;
        manager.progress.update_tip_height(100);
        manager.progress.update_target_height(200);
        manager.progress.add_processed(50);

        let progress = manager.progress();
        if let SyncManagerProgress::BlockHeaders(progress) = progress {
            assert_eq!(progress.state(), SyncState::WaitingForConnections);
            assert_eq!(progress.tip_height(), 100);
            assert_eq!(progress.target_height(), 200);
            assert_eq!(progress.processed(), 50);
            assert!(progress.last_activity().elapsed().as_secs() < 1);
        } else {
            panic!("Expected SyncManagerProgress::BlockHeaders");
        }
    }

    /// A target restored from storage or reported by peers can lag the stored tip,
    /// since peers report their height only when they connect.
    #[tokio::test]
    async fn test_target_height_never_below_tip() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let stored = Header::dummy_batch(0..10);
        storage
            .store_headers(&stored.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        storage.store_last_target_height(5).await.unwrap();
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            storage.metadata(),
            create_test_checkpoint_manager(),
            Network::Regtest,
        )
        .await
        .unwrap();
        assert_eq!(manager.progress.target_height(), 9);
        assert_eq!(manager.progress.tip_time(), stored[9].time);

        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let lagging = NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: 3,
        };
        manager.handle_network_event(&lagging, &network).await.unwrap();
        assert_eq!(manager.progress.target_height(), 9);
        assert_eq!(storage.load_last_target_height().await.unwrap(), Some(9));
    }

    #[tokio::test]
    async fn test_headers_manager_has_pipeline() {
        let manager = create_test_manager().await;
        assert!(!manager.pipeline.is_initialized());
        assert_eq!(manager.pipeline.segment_count(), 0);
    }

    #[tokio::test]
    async fn test_unsolicited_post_sync_header_batch_does_not_trigger_get_headers() {
        let mut manager = create_test_manager().await;
        let tip = manager.tip().await.unwrap();
        let tip_hash = *tip.hash();

        // Simulate completed sync: pipeline initialized with tip segment marked complete
        manager.pipeline.init(0, tip_hash, vec![]);
        manager.pipeline.mark_tip_complete();
        manager.progress.set_state(SyncState::Synced);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let headers = Header::dummy_chain(2, tip_hash)
            .into_iter()
            .map(HashedBlockHeader::from)
            .collect::<Vec<_>>();

        let events = manager
            .handle_headers_pipeline(test_socket_address(1), &headers, &network)
            .await
            .unwrap();

        // Header should have been stored
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0],
            SyncEvent::BlockHeadersStored {
                tip_height: 2
            }
        ));

        // No GetHeaders request should have been sent
        assert!(mock.sent_messages().await.is_empty());
        assert!(mock.sent_to_messages().await.is_empty());

        // Tip segment marked complete again for the next unsolicited header
        assert!(manager.pipeline.is_tip_complete());
    }

    #[tokio::test]
    async fn test_response_cycle_refills_window_after_ordered_drain() {
        let mut manager = create_test_manager().await;
        let stored_tip = manager.tip().await.unwrap();
        let chain = Header::dummy_chain(ACTIVE_SEGMENT_WINDOW, *stored_tip.hash());

        let mut segments = Vec::new();
        for (id, header) in chain.iter().enumerate() {
            let start_hash = if id == 0 {
                *stored_tip.hash()
            } else {
                chain[id - 1].block_hash()
            };
            let target_hash = header.block_hash();
            let mut segment = SegmentState::new(
                id,
                id as u32,
                start_hash,
                Some(id as u32 + 1),
                Some(target_hash),
            );
            if id > 0 {
                segment.current_tip_hash = target_hash;
                segment.current_height = id as u32 + 1;
                segment.complete = true;
                segment.buffered_headers.push((*header).into());
            }
            segments.push(segment);
        }
        let next_locator = chain.last().expect("non-empty chain").block_hash();
        segments.push(SegmentState::new(
            ACTIVE_SEGMENT_WINDOW,
            ACTIVE_SEGMENT_WINDOW as u32,
            next_locator,
            None,
            None,
        ));
        manager.pipeline.set_segments_for_test(segments);
        manager.progress.set_state(SyncState::Syncing);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let events = manager
            .handle_headers_pipeline(test_socket_address(1), &[chain[0].into()], &network)
            .await
            .unwrap();

        assert_eq!(events.len(), ACTIVE_SEGMENT_WINDOW);
        let sent = mock.sent_messages().await;
        assert_eq!(sent.len(), 1, "response cycle did not refill active window");
        match &sent[0] {
            NetworkMessage::GetHeaders(request) => {
                assert_eq!(request.locator_hashes[0], next_locator);
            }
            other => panic!("Expected GetHeaders, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_peer_tip_announcement_lifecycle() {
        let mut manager = create_synced_manager().await;
        manager.pipeline.mark_tip_complete();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let addr = test_socket_address(1);
        let connect = NetworkEvent::PeerConnected(addr);

        // Connect sends a peer-targeted GetHeaders
        let events = manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.announced_peers.contains(&addr));
        let sent_to = mock.sent_to_messages().await;
        assert_eq!(sent_to.len(), 1);
        assert_eq!(sent_to[0].0, addr);
        assert!(matches!(sent_to[0].1, NetworkMessage::GetHeaders(_)));

        // Same peer again sends nothing (already announced)
        manager.handle_network_event(&connect, &network).await.unwrap();
        assert_eq!(mock.sent_to_messages().await.len(), 1);

        // Disconnect removes from announced set
        let disconnect = NetworkEvent::PeerDisconnected(addr);
        manager.handle_network_event(&disconnect, &network).await.unwrap();
        assert!(!manager.announced_peers.contains(&addr));

        // Reconnect sends GetHeaders again
        manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(manager.announced_peers.contains(&addr));
        assert_eq!(mock.sent_to_messages().await.len(), 2);
    }

    #[tokio::test]
    async fn test_peer_tip_announcement_guards() {
        // Not synced: peer connect does nothing
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let addr = test_socket_address(1);
        let connect = NetworkEvent::PeerConnected(addr);

        manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(!manager.announced_peers.contains(&addr));
        assert!(mock.sent_to_messages().await.is_empty());

        // Active catch-up: peer connect skipped while pipeline has pending request
        let mut manager = create_synced_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.pipeline.reset_tip_segment();
        manager.pipeline.send_pending(&network).await.unwrap();
        assert!(!mock.sent_messages().await.is_empty());

        manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(!manager.announced_peers.contains(&addr));
        assert!(mock.sent_to_messages().await.is_empty());
    }

    #[test_case(false; "working metadata storage")]
    #[test_case(true; "failing metadata storage")]
    #[tokio::test]
    async fn test_disconnect_preserves_pipeline_and_resumes_from_advanced_tip(
        failing_metadata: bool,
    ) {
        if failing_metadata {
            let failing = |_: &DiskStorageManager| Arc::new(RwLock::new(FailingMetadataStorage));
            disconnect_preserves_pipeline_and_resumes(
                create_test_manager_with_metadata(failing).await,
            )
            .await;
        } else {
            disconnect_preserves_pipeline_and_resumes(create_test_manager().await).await;
        }
    }

    async fn disconnect_preserves_pipeline_and_resumes<M: MetadataStorage>(
        mut manager: BlockHeadersManager<PersistentBlockHeaderStorage, M>,
    ) {
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        // Use a target below the first testnet checkpoint (50000) so the
        // pipeline produces a single open-ended tip segment.
        let initial_event = NetworkEvent::PeersUpdated {
            addresses: vec![test_socket_address(1)],
            best_height: 40_000,
        };
        let events = manager.handle_network_event(&initial_event, &network).await.unwrap();
        assert!(matches!(events.as_slice(), [SyncEvent::SyncStart { .. }]), "{events:?}");
        assert_eq!(manager.state(), SyncState::Syncing);
        assert!(manager.pipeline.is_initialized());
        assert_eq!(manager.pipeline.segment_count(), 1);

        let sent = mock.sent_messages().await;
        assert_eq!(sent.len(), 1, "initial GetHeaders not sent");
        let initial_locator = match &sent[0] {
            NetworkMessage::GetHeaders(msg) => msg.locator_hashes[0],
            other => panic!("Expected GetHeaders, got {:?}", other),
        };
        mock.clear_sent().await;

        // Simulate a peer response. The single tip segment drains its buffer
        // through take_ready_to_store, advancing the storage tip and the
        // segment's current_tip_hash to advanced_hash.
        let header = Header::dummy_chain(1, initial_locator).remove(0);
        let advanced_hash = header.block_hash();
        manager
            .handle_headers_pipeline(test_socket_address(1), &[header.into()], &network)
            .await
            .unwrap();

        // Drain the follow-up GetHeaders that send_pending issued.
        let sent = mock.sent_messages().await;
        assert_eq!(sent.len(), 1, "follow-up GetHeaders not sent");
        match &sent[0] {
            NetworkMessage::GetHeaders(msg) => {
                assert_eq!(msg.locator_hashes[0], advanced_hash);
            }
            other => panic!("Expected GetHeaders, got {:?}", other),
        }
        mock.clear_sent().await;

        let disconnect_event = NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: 40_000,
        };
        let events = manager.handle_network_event(&disconnect_event, &network).await.unwrap();
        assert!(events.is_empty(), "{events:?}");
        // The broker re-queues in-flight requests on disconnect, so the resumed request can go out.
        mock.release_requests_in_play().await;
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert!(
            manager.pipeline.is_initialized(),
            "pipeline must survive disconnect so resume can reuse validated state"
        );
        assert_eq!(manager.pipeline.segment_count(), 1);

        // Reconnect: start_sync must skip pipeline.init and resume by sending
        // GetHeaders from each segment's preserved current_tip_hash.
        let events = manager.handle_network_event(&initial_event, &network).await.unwrap();
        assert!(matches!(events.as_slice(), [SyncEvent::SyncStart { .. }]), "{events:?}");
        assert_eq!(manager.state(), SyncState::Syncing);

        let sent = mock.sent_messages().await;
        assert_eq!(sent.len(), 1, "resumed GetHeaders not sent");
        let resumed_locator = match &sent[0] {
            NetworkMessage::GetHeaders(msg) => msg.locator_hashes[0],
            other => panic!("Expected GetHeaders, got {:?}", other),
        };
        assert_eq!(
            resumed_locator, advanced_hash,
            "GetHeaders on reconnect must use the preserved current_tip_hash"
        );
        assert_ne!(resumed_locator, initial_locator);
    }

    /// Returns the locator of the only `getheaders` sent, and clears it.
    async fn sent_locator(mock: &MockNetworkManager) -> Vec<BlockHash> {
        let sent = mock.sent_messages().await;
        mock.clear_sent().await;
        match sent.as_slice() {
            [NetworkMessage::GetHeaders(msg)] => msg.locator_hashes.clone(),
            other => panic!("expected one GetHeaders, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn the_tip_locator_refreshes_from_storage_only_once_synced() {
        let mut manager = create_test_manager().await;
        let genesis = *manager.tip().await.unwrap().hash();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peers = |best_height| NetworkEvent::PeersUpdated {
            addresses: vec![test_socket_address(1)],
            best_height,
        };
        manager.handle_network_event(&peers(2), &network).await.unwrap();
        assert_eq!(sent_locator(&mock).await, vec![genesis]);

        let chain = Header::dummy_chain(2, genesis);
        let (first, second) = (chain[0].block_hash(), chain[1].block_hash());
        for (header, locator) in chain.into_iter().zip([vec![first], vec![second]]) {
            manager
                .handle_headers_pipeline(test_socket_address(1), &[header.into()], &network)
                .await
                .unwrap();
            mock.release_requests_in_play().await;
            assert_eq!(sent_locator(&mock).await, locator);
        }

        manager.handle_headers_pipeline(test_socket_address(1), &[], &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        mock.clear_sent().await;
        manager.handle_network_event(&peers(3), &network).await.unwrap();
        assert_eq!(sent_locator(&mock).await, vec![second, first, genesis]);
    }

    #[tokio::test]
    async fn test_disconnect_after_sync_resumes_and_catches_up() {
        let mut manager = create_synced_manager().await;
        let tip = manager.tip().await.unwrap();
        let synced_hash = *tip.hash();
        manager.pipeline.mark_tip_complete();
        assert!(manager.pipeline.is_tip_complete());

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let disconnect_event = NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: tip.height(),
        };
        manager.handle_network_event(&disconnect_event, &network).await.unwrap();
        // The broker re-queues in-flight requests on disconnect, so the resumed request can go out.
        mock.release_requests_in_play().await;
        assert_eq!(manager.state(), SyncState::WaitingForConnections);
        assert!(manager.pipeline.is_initialized());

        // Reconnect with a higher peer best_height (a new block was mined).
        let reconnect_event = NetworkEvent::PeersUpdated {
            addresses: vec![test_socket_address(1)],
            best_height: tip.height() + 1,
        };
        manager.handle_network_event(&reconnect_event, &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Syncing);

        let sent = mock.sent_messages().await;
        assert_eq!(sent.len(), 1, "resumed GetHeaders not sent");
        let resumed_locator = match &sent[0] {
            NetworkMessage::GetHeaders(msg) => msg.locator_hashes[0],
            other => panic!("Expected GetHeaders, got {:?}", other),
        };
        assert_eq!(resumed_locator, synced_hash);
    }

    #[tokio::test]
    async fn test_empty_headers_after_tip_announcement_is_harmless() {
        let mut manager = create_synced_manager().await;
        manager.pipeline.mark_tip_complete();
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        // Announce tip to a new peer
        let addr = test_socket_address(1);
        let connect = NetworkEvent::PeerConnected(addr);
        manager.handle_network_event(&connect, &network).await.unwrap();
        assert_eq!(mock.sent_to_messages().await.len(), 1); // the GetHeaders announcement
        mock.clear_sent().await;

        // Peer responds with empty headers (same height as us)
        let events =
            manager.handle_headers_pipeline(test_socket_address(1), &[], &network).await.unwrap();

        // No events emitted, no requests sent, tip segment stays complete
        assert!(events.is_empty());
        assert!(mock.sent_messages().await.is_empty());
        assert!(mock.sent_to_messages().await.is_empty());
        assert!(manager.pipeline.is_tip_complete());
    }
}
