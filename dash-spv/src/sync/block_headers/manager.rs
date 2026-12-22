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
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::chain::{Checkpoint, CheckpointManager};
use crate::error::{SyncError, SyncResult};
use crate::network::{NetworkManager, RequestKey};
use crate::storage::{BlockHeaderStorage, BlockHeaderTip, MetadataStorage};
use crate::sync::block_headers::ahead_of_clock::AheadOfClock;
use crate::sync::block_headers::HeadersPipeline;
use crate::sync::{
    BlockHeadersProgress, SyncEvent, SyncManager, SyncState, BEST_CHAINLOCK_METADATA_STORAGE_KEY,
};
use crate::types::HashedBlockHeader;
use crate::validation::{
    BlockHeaderValidationError, BlockHeaderValidator, Validator, MAX_FUTURE_BLOCK_TIME,
};
use dashcore::block::Header;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::network::message_blockdata::Inventory;
use dashcore::pow::DGW_PAST_BLOCKS;
use dashcore::{BlockHash, Network};
use tokio::sync::RwLock;

/// Seconds since the epoch on the clock of this device.
fn system_time() -> u32 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u32::try_from(now.as_secs()).unwrap_or(u32::MAX)
}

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
    /// Clock header times are checked against, in seconds since the epoch.
    pub(super) clock: fn() -> u32,
    /// Headers refused because their times are too far ahead of that clock.
    pub(super) ahead: AheadOfClock,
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
    ) -> SyncResult<Self> {
        let tip = header_storage
            .read()
            .await
            .get_tip()
            .await
            .ok_or_else(|| SyncError::MissingDependency("No tip in storage".to_string()))?;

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
            clock: system_time,
            ahead: AheadOfClock::default(),
        })
    }

    pub(super) async fn tip(&self) -> SyncResult<BlockHeaderTip> {
        self.header_storage
            .read()
            .await
            .get_tip()
            .await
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

    /// The time now. A clock behind the newest checkpoint is wrong, so the checkpoint's time
    /// stands in for it. The peers' clocks are not used, as nothing proves them.
    fn time(&self) -> u32 {
        let checkpoint = self.checkpoint_manager.last_checkpoint_before_height(u32::MAX);
        (self.clock)().max(checkpoint.map_or(0, |c| c.header().header().time))
    }

    /// The latest time a header may have.
    fn latest_time(&self) -> u32 {
        self.time().saturating_add(MAX_FUTURE_BLOCK_TIME)
    }

    /// Refuses `headers` of `peer` from `height` on, the first of which is too far ahead of our
    /// clock. The peer is not blamed, since our clock may be slow, but the headers after our tip are
    /// asked of another one. Only when every peer sends such headers does the sync wait.
    async fn refuse_ahead_of_clock(
        &mut self,
        peer: SocketAddr,
        height: u32,
        headers: &[HashedBlockHeader],
        network: &Arc<dyn NetworkManager>,
    ) {
        let times = headers.iter().map(|header| header.header().time);
        let (Some(time), Some(last_time)) = (times.clone().next(), times.max()) else {
            return;
        };
        tracing::debug!("Header {} of {} has time {}, ahead of our clock", height, peer, time);
        for header in headers {
            self.pending_announcements.remove(header.hash());
        }
        self.ahead.refuse(peer, (height, time), last_time.saturating_sub(MAX_FUTURE_BLOCK_TIME));
        if let Some(tip) = self.pipeline.active_tip_locator() {
            network.reject_reply(RequestKey::Headers(tip), peer).await;
        }
        self.pipeline.pause_tip(self.ahead.is_waiting());
    }

    /// Asks again for headers that were refused once our clock reaches them or a wait is over, and
    /// reports the clock when most peers have only such headers.
    pub(super) async fn check_clock(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let now = self.time();
        let is_reached = self.ahead.take_reached(now);
        // Before the retry, which forgets who sent such headers.
        let report = self.ahead.take_report();
        let is_everyone = self.ahead.is_everyone();
        let retry = self.ahead.take_retry() || is_reached;
        if retry {
            self.pipeline.reset_tip_segment();
        }
        let was_paused = self.pipeline.pause_tip(self.ahead.is_waiting());
        if retry || (was_paused && !self.ahead.is_waiting()) {
            self.pipeline.send_pending(network).await?;
        }
        let Some((height, time)) = report else {
            return Ok(vec![]);
        };
        tracing::warn!(
            "Most peers send headers ahead of our clock: height {} has time {}, now is {}",
            height,
            time,
            now
        );
        if is_everyone {
            self.set_state(SyncState::Syncing);
            self.pipeline.reset_tip_segment();
        }
        Ok(vec![SyncEvent::HeadersAheadOfClock {
            height,
            time,
            now,
        }])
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

    /// Whether `height` is not above the newest checkpoint. [`Self::time`] is never before that
    /// checkpoint, so a header there that is ahead of it is wrong whatever our clock says.
    fn is_checkpointed(&self, height: u32) -> bool {
        let last = self.checkpoint_manager.last_checkpoint_before_height(u32::MAX);
        last.is_some_and(|last| height <= last.height())
    }

    /// The checkpoint below `start`, or genesis.
    fn anchor_below(&self, start: u32) -> Checkpoint {
        self.checkpoint_manager
            .last_checkpoint_before_height(start - 1)
            .cloned()
            .unwrap_or_else(|| Checkpoint::genesis(self.network))
    }

    /// Store the anchor below `start` and the `downloaded` headers joining it to `start`.
    async fn store_below(
        &mut self,
        start: u32,
        downloaded: &[HashedBlockHeader],
    ) -> SyncResult<()> {
        let anchor = self.anchor_below(start);
        if !downloaded.is_empty() {
            let ancestors = anchor.headers().iter().map(|header| *header.header()).collect();
            BlockHeaderValidator::new(self.network, ancestors, anchor.height(), self.latest_time())
                .validate(downloaded)
                .map_err(|e| SyncError::Validation(e.to_string()))?;
        }
        let mut headers = anchor.headers().to_vec();
        headers.extend_from_slice(downloaded);
        let mut storage = self.header_storage.write().await;
        let joins = storage.get_header(start).await?.map(|header| header.header().prev_blockhash)
            == headers.last().map(|last| *last.hash());
        if !joins {
            return Err(SyncError::Validation(format!("headers below {start} do not join it")));
        }
        storage.store_headers_at_height(&headers, anchor.start_height()).await?;
        if let Some(floor) = self.floor {
            self.progress.update_missing_below(anchor.start_height().saturating_sub(floor));
        }
        tracing::info!("Headers synced down to {}", anchor.start_height());
        Ok(())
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
        self.progress.add_processed(headers.len() as u32);

        Ok(tip)
    }

    /// Handle incoming headers message (used for both initial sync and post-sync).
    pub(super) async fn handle_headers_pipeline(
        &mut self,
        peer: SocketAddr,
        mut headers: &[HashedBlockHeader],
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

        let mut refused = None;
        if let Some((height, ancestors)) = self.attach_point(headers).await? {
            let validator =
                BlockHeaderValidator::new(self.network, ancestors, height, self.latest_time());
            match validator.validate(headers) {
                Ok(()) => {}
                Err(BlockHeaderValidationError::TimeTooNew {
                    height: refused_height,
                    ..
                }) if !self.is_checkpointed(refused_height) => {
                    let (valid, ahead) = headers.split_at((refused_height - height - 1) as usize);
                    headers = valid;
                    refused = Some((refused_height, ahead));
                }
                Err(e) => {
                    network.ban_peer(peer).await;
                    return Err(SyncError::Validation(e.to_string()));
                }
            }
        }
        if let Some((height, ahead)) = refused.filter(|_| headers.is_empty()) {
            self.refuse_ahead_of_clock(peer, height, ahead, network).await;
            // Nothing else asks again for headers that were requested while synced.
            self.pipeline.send_pending(network).await?;
            return Ok(vec![]);
        }

        let tip = self.pipeline.tip_hash();
        // Route headers to the pipeline, validates checkpoint match.
        let matched = match self.pipeline.receive_headers(headers) {
            Ok(matched) => matched,
            Err(e) => {
                network.ban_peer(peer).await;
                return Err(e);
            }
        };
        if let Some(new_tip) = self.pipeline.tip_hash().filter(|new| Some(*new) != tip) {
            if refused.is_none() {
                self.ahead.advance();
            }
            // Asked first at each new tip, such a peer could move it again with a single header each
            // time, before the reply of another peer is there.
            for sender in self.ahead.senders() {
                network.reject_reply(RequestKey::Headers(new_tip), sender).await;
            }
        }
        if let Some((height, ahead)) = refused {
            self.refuse_ahead_of_clock(peer, height, ahead, network).await;
        }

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
        let chain_lock = self
            .metadata_storage
            .read()
            .await
            .load_metadata::<ChainLock>(BEST_CHAINLOCK_METADATA_STORAGE_KEY)
            .await?;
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
                    return Err(SyncError::Validation(format!(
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

        // Last, and without failing, as the batches above already left the pipeline
        // and their events would otherwise be dropped.
        if let Err(e) = self.store_completed_below().await {
            tracing::warn!("Failed to store the headers synced below: {}", e);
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
            if let Err(e) = self.store_below(start, &below).await {
                // `extend_down` starts the segments again only once none is left.
                self.pipeline.clear_below();
                return Err(e);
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
                if let Ok(Some(_)) =
                    self.header_storage.read().await.get_header_height_by_hash(block_hash).await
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
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentMetadataStorage, StorageManager,
    };
    use crate::sync::block_headers::pipeline::ACTIVE_SEGMENT_WINDOW;
    use crate::sync::block_headers::segment_state::SegmentState;
    use crate::sync::{ManagerIdentifier, ProgressPercentage, SyncManager, SyncManagerProgress};
    use crate::test_utils::{test_socket_address, FailingMetadataStorage, MockNetworkManager};
    use dashcore::network::message::NetworkMessage;
    use std::iter;
    use std::time::Duration;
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
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        manager.start_sync(&network).await.unwrap();

        let result =
            manager.handle_headers_pipeline(test_socket_address(1), &chain[1..=50], &network).await;
        assert!(matches!(result, Err(SyncError::Validation(_))));
        manager.tick(&network).await.unwrap();

        assert_eq!(manager.tip().await.unwrap().height(), 0);
    }

    #[test_case(None, 5, Some(5); "no ChainLock")]
    #[test_case(Some(6), 5, None; "below the ChainLock")]
    #[test_case(Some(5), 5, Some(5); "at the ChainLock")]
    #[test_case(Some(3), 5, Some(5); "above the ChainLock")]
    #[tokio::test]
    async fn a_branch_off_below_the_best_chain_lock_is_no_fork(
        chain_locked: Option<u32>,
        branch_off: u32,
        expected: Option<u32>,
    ) {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let stored = Header::dummy_batch(0..10);
        storage
            .store_headers(&stored.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        if let Some(height) = chain_locked {
            let bytes = serde_json::to_vec(&ChainLock::dummy(height)).unwrap();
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

        let parent_header = chain[parent].header();
        let header = if valid {
            Header::dummy_chain_after(1, parent_header)[0]
        } else {
            Header {
                prev_blockhash: *chain[parent].hash(),
                ..Header::dummy(5)
            }
        };
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);

        let result = manager.handle_headers_pipeline(peer, &[header.into()], &network).await;

        assert_eq!(result.is_ok(), valid);
        assert_eq!(
            mock.banned_peers().await,
            if valid {
                vec![]
            } else {
                vec![peer]
            }
        );
        let forked = result.is_ok_and(|events| {
            events.iter().any(|event| matches!(event, SyncEvent::ForkDetected { .. }))
        });
        assert_eq!(forked, valid && parent < 4);
        let tip = if valid && parent == 4 {
            5
        } else {
            4
        };
        assert_eq!(manager.tip().await.unwrap().height(), tip);
    }

    fn hashed(headers: Vec<Header>) -> Vec<HashedBlockHeader> {
        headers.iter().map(HashedBlockHeader::from).collect()
    }

    /// A chain of `count` headers after the genesis of [`create_test_manager`], `spacing`
    /// seconds apart.
    fn spaced_chain(count: usize, spacing: u32) -> Vec<HashedBlockHeader> {
        let mut parent = Header::dummy_batch(0..1)[0];
        let headers = (0..count)
            .map(|_| {
                parent = Header {
                    time: parent.time + spacing,
                    ..Header::dummy_chain_after(1, &parent)[0]
                };
                parent
            })
            .collect();
        hashed(headers)
    }

    /// Returns the event of headers ahead of the clock as height, time and time now.
    fn ahead_of_clock(events: &[SyncEvent]) -> Option<(u32, u32, u32)> {
        events.iter().find_map(|event| match event {
            SyncEvent::HeadersAheadOfClock {
                height,
                time,
                now,
            } => Some((*height, *time, *now)),
            _ => None,
        })
    }

    /// The locators requested since the last call.
    async fn requested(mock: &MockNetworkManager) -> Vec<BlockHash> {
        let sent = mock.sent_messages().await;
        mock.clear_sent().await;
        sent.iter()
            .filter_map(|message| match message {
                NetworkMessage::GetHeaders(get) => Some(get.locator_hashes[0]),
                _ => None,
            })
            .collect()
    }

    /// A manager whose clock is at 1 and that syncs from the peers 1 to `count`.
    async fn manager_with_peers(
        count: u8,
    ) -> (TestBlockHeadersManager, Arc<MockNetworkManager>, Arc<dyn NetworkManager>) {
        let mut manager = create_test_manager().await;
        manager.clock = || 1;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.ahead.set_connected(&(1..=count).map(test_socket_address).collect::<Vec<_>>());
        manager.start_sync(&network).await.unwrap();
        mock.clear_sent().await;
        (manager, mock, network)
    }

    /// Runs the next tick as if `secs` seconds had passed.
    async fn tick_after(
        manager: &mut TestBlockHeadersManager,
        network: &Arc<dyn NetworkManager>,
        secs: u64,
    ) -> Vec<SyncEvent> {
        manager.ahead.pass(Duration::from_secs(secs));
        manager.tick(network).await.unwrap()
    }

    /// Headers more than two hours ahead of a slow clock are asked of the next peer, and nobody is
    /// blamed. Once all sent them, the sync waits and reports the clock once. It asks again less and
    /// less often, and goes on by itself when the clock is set.
    #[tokio::test]
    async fn a_slow_clock_makes_the_sync_wait_until_it_is_set() {
        let (mut manager, mock, network) = manager_with_peers(2).await;
        let peers = [1, 2].map(test_socket_address);
        let chain = spaced_chain(4, 3_000);
        let tip = *chain[1].hash();

        manager.handle_headers_pipeline(peers[0], &chain, &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), &tip);
        assert_eq!(mock.rejected_replies().await, [(RequestKey::Headers(tip), peers[0])]);
        assert_eq!(requested(&mock).await, [tip], "the next peer is asked");
        manager.handle_headers_pipeline(peers[1], &chain[2..], &network).await.unwrap();
        for secs in [0, 29] {
            assert_eq!(ahead_of_clock(&tick_after(&mut manager, &network, secs).await), None);
            assert_eq!(requested(&mock).await, []);
        }

        let events = tick_after(&mut manager, &network, 1).await;
        assert_eq!(ahead_of_clock(&events), Some((3, 9_000, 1)));
        for wait in [60, 120, 240, 480, 960, 1_800, 1_800] {
            for peer in peers {
                assert_eq!(requested(&mock).await, [tip], "before a wait of {wait}");
                manager.handle_headers_pipeline(peer, &chain[2..], &network).await.unwrap();
            }
            for secs in [wait - 1, 1] {
                assert_eq!(requested(&mock).await, []);
                let events = tick_after(&mut manager, &network, secs).await;
                assert_eq!(ahead_of_clock(&events), None, "reported twice");
            }
        }
        assert_eq!(manager.state(), SyncState::Syncing);

        for peer in peers {
            manager.handle_headers_pipeline(peer, &chain[2..], &network).await.unwrap();
        }
        mock.clear_sent().await;
        manager.clock = || 12_000;
        manager.tick(&network).await.unwrap();
        assert_eq!(requested(&mock).await, [tip]);
        manager.handle_headers_pipeline(peers[0], &chain[2..], &network).await.unwrap();
        manager.handle_headers_pipeline(peers[0], &[], &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[3].hash());
        assert_eq!(manager.state(), SyncState::Synced);
        assert_eq!(mock.banned_peers().await, []);
    }

    /// The clock is reported again only after it was right, not after the peers were lost.
    #[tokio::test]
    async fn a_lost_connection_does_not_report_the_clock_again() {
        let (mut manager, _, network) = manager_with_peers(1).await;
        let peer = test_socket_address(1);
        let chain = spaced_chain(4, 3_000);
        manager.handle_headers_pipeline(peer, &chain, &network).await.unwrap();
        assert!(ahead_of_clock(&tick_after(&mut manager, &network, 30).await).is_some());

        for reported in [false, true] {
            manager.on_disconnect();
            manager.set_state(SyncState::WaitingForConnections);
            manager.ahead.set_connected(&[peer]);
            assert!(!manager.ahead.is_waiting(), "it is asked at once");
            manager.start_sync(&network).await.unwrap();
            manager.handle_headers_pipeline(peer, &chain[2..], &network).await.unwrap();
            let events = tick_after(&mut manager, &network, 30).await;
            assert_eq!(ahead_of_clock(&events).is_some(), reported);
            // The clock is right for a header, and slow again.
            manager.clock = || 4_800;
            manager.tick(&network).await.unwrap();
            manager.handle_headers_pipeline(peer, &chain[2..3], &network).await.unwrap();
            manager.clock = || 1;
        }
    }

    /// A peer that sends a real header and one ahead of the clock each time cannot keep the others
    /// from being heard.
    #[tokio::test]
    async fn one_peer_ahead_of_the_clock_does_not_hold_up_the_sync() {
        let (mut manager, mock, network) = manager_with_peers(2).await;
        let (liar, honest) = (test_socket_address(1), test_socket_address(2));
        let chain = spaced_chain(40, 60);
        for real in &chain[..5] {
            let ahead = Header {
                time: 9_000,
                ..Header::dummy_chain_after(1, real.header())[0]
            };
            let reply = [real.clone(), HashedBlockHeader::from(&ahead)];
            manager.handle_headers_pipeline(liar, &reply, &network).await.unwrap();
            assert!(ahead_of_clock(&tick_after(&mut manager, &network, 60).await).is_none());
            assert_eq!(requested(&mock).await, [*real.hash()], "the sync does not wait");
        }

        // Asked for before the tip moved. It does not start a second download beside the open one.
        manager.handle_headers_pipeline(honest, &chain, &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[4].hash());
        manager.handle_headers_pipeline(honest, &chain[5..], &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[39].hash());
        manager.handle_headers_pipeline(honest, &[], &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        assert_eq!(mock.banned_peers().await, []);
    }

    /// A valid header in front of the refused ones does not show that the clock is right.
    #[tokio::test]
    async fn a_valid_header_does_not_report_the_clock_again() {
        let (mut manager, _, network) = manager_with_peers(1).await;
        let peer = test_socket_address(1);
        let chain = spaced_chain(5, 3_000);
        for (reply, clock, is_reported) in [
            (&chain[..], (|| 1) as fn() -> u32, true),
            (&chain[2..], || 3_000, false),
            (&chain[3..4], || 7_800, false),
            (&chain[4..], || 7_000, true),
        ] {
            manager.clock = clock;
            assert_eq!(ahead_of_clock(&manager.tick(&network).await.unwrap()), None);
            manager.handle_headers_pipeline(peer, reply, &network).await.unwrap();
            let events = tick_after(&mut manager, &network, 30).await;
            assert_eq!(ahead_of_clock(&events).is_some(), is_reported);
        }
    }

    /// While synced, one peer with headers ahead of the clock changes nothing. If most send them,
    /// the clock is reported, also while another peer says that the chain ends at our tip. Only if
    /// all do, the client is no longer synced. The headers are asked for once the clock is right.
    #[test_case(3, 1, false; "one of three")]
    #[test_case(4, 2, false; "half of them")]
    #[test_case(3, 2, true; "two of three")]
    #[test_case(2, 2, true; "all")]
    #[tokio::test]
    async fn most_peers_ahead_of_the_clock_report_it(count: u8, ahead: u8, is_reported: bool) {
        let (mut manager, mock, network) = manager_with_peers(count).await;
        manager.handle_headers_pipeline(test_socket_address(count), &[], &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);

        let chain = spaced_chain(1, 9_000);
        for peer in 1..=ahead {
            let announced = [Inventory::Block(*chain[0].hash())];
            manager.handle_inventory(&announced, &network).await.unwrap();
            let peer = test_socket_address(peer);
            manager.handle_headers_pipeline(peer, &chain, &network).await.unwrap();
        }
        assert!(manager.pending_announcements.is_empty());
        let events = tick_after(&mut manager, &network, 30).await;
        assert_eq!(ahead_of_clock(&events).is_some(), is_reported);
        let is_everyone = ahead == count;
        let state = if is_everyone {
            SyncState::Syncing
        } else {
            SyncState::Synced
        };
        assert_eq!(manager.state(), state);
        assert_eq!(requested(&mock).await.len(), usize::from(is_everyone));

        manager.clock = || 9_000;
        manager.tick(&network).await.unwrap();
        // The request of the wait that is over is still open.
        assert_eq!(requested(&mock).await.len(), usize::from(!is_everyone));
    }

    /// The headers are asked for again once the clock reaches those of one peer, also if the others
    /// send ones far ahead.
    #[test_case(&[9_000, 20_000], false; "one of two is far ahead")]
    #[test_case(&[20_000, 9_000], false; "the other one is")]
    #[test_case(&[20_000, 20_000, 9_000], true; "two of three are")]
    #[tokio::test]
    async fn peers_far_ahead_do_not_hold_back_another_one(times: &[u32], is_reported: bool) {
        let (mut manager, mock, network) = manager_with_peers(times.len() as u8).await;
        for (peer, time) in (1..).map(test_socket_address).zip(times) {
            let ahead = spaced_chain(1, *time);
            manager.handle_headers_pipeline(peer, &ahead, &network).await.unwrap();
        }
        mock.clear_sent().await;

        for (clock, asked) in [((|| 1_799) as fn() -> u32, 0), (|| 1_800, 1)] {
            manager.clock = clock;
            manager.tick(&network).await.unwrap();
            assert_eq!(requested(&mock).await.len(), asked);
        }
        let events = tick_after(&mut manager, &network, 30).await;
        assert_eq!(ahead_of_clock(&events).is_some(), is_reported);
    }

    /// A peer whose headers are always reached a moment later neither keeps the clock from being
    /// reported nor makes the client ask all the time.
    #[tokio::test]
    async fn headers_that_are_reached_all_the_time_change_little() {
        let (mut manager, mock, network) = manager_with_peers(3).await;
        let peers = [1, 2, 3].map(test_socket_address);
        for peer in &peers[1..] {
            let ahead = spaced_chain(1, 20_000);
            manager.handle_headers_pipeline(*peer, &ahead, &network).await.unwrap();
        }
        mock.clear_sent().await;

        let mut asked = 0;
        let mut is_reported = false;
        for _ in 0..60 {
            manager.clock = || 1;
            let ahead = spaced_chain(1, 7_202);
            manager.handle_headers_pipeline(peers[0], &ahead, &network).await.unwrap();
            manager.clock = || 2;
            let events = tick_after(&mut manager, &network, 1).await;
            is_reported |= ahead_of_clock(&events).is_some();
            asked += requested(&mock).await.len();
        }
        assert!(is_reported);
        assert!(asked <= 3, "asked {asked} times in a minute");
    }

    /// While most peers have headers ahead of the clock, a new header of another one does not make
    /// the clock be reported again.
    #[tokio::test]
    async fn a_new_header_does_not_report_again_while_most_are_ahead() {
        let (mut manager, _, network) = manager_with_peers(3).await;
        let peers = [1, 2, 3].map(test_socket_address);
        for peer in &peers[..2] {
            let ahead = spaced_chain(1, 9_000);
            manager.handle_headers_pipeline(*peer, &ahead, &network).await.unwrap();
        }
        assert!(ahead_of_clock(&tick_after(&mut manager, &network, 30).await).is_some());

        let chain = spaced_chain(1, 60);
        manager.handle_headers_pipeline(peers[2], &chain, &network).await.unwrap();

        assert_eq!(ahead_of_clock(&tick_after(&mut manager, &network, 30).await), None);
    }

    /// Headers of a peer that left are handled after the news that it did. They are not counted, or
    /// the one that stays would look like the last one with others.
    #[tokio::test]
    async fn a_reply_of_a_peer_that_left_does_not_pause_the_sync() {
        let (mut manager, _, network) = manager_with_peers(1).await;
        let gone = test_socket_address(2);
        manager.handle_headers_pipeline(gone, &spaced_chain(1, 9_000), &network).await.unwrap();
        assert!(!manager.ahead.is_waiting());
        assert_eq!(ahead_of_clock(&tick_after(&mut manager, &network, 30).await), None);
    }

    /// A peer that sent headers ahead of the clock is not asked first at the next tip, or it could
    /// move the tip with one header after the other before another peer is heard.
    #[tokio::test]
    async fn a_peer_ahead_of_the_clock_is_not_asked_at_the_next_tip() {
        let (mut manager, mock, network) = manager_with_peers(2).await;
        let (liar, honest) = (test_socket_address(1), test_socket_address(2));
        let chain = spaced_chain(6, 60);
        manager.handle_headers_pipeline(liar, &chain[..1], &network).await.unwrap();
        manager.handle_headers_pipeline(liar, &spaced_chain(1, 9_000), &network).await.unwrap();
        // It was asked before the second message came.
        manager.handle_headers_pipeline(liar, &chain[1..2], &network).await.unwrap();

        let tip = *chain[1].hash();
        let rejected = mock.rejected_replies().await;
        assert_eq!(rejected.last(), Some(&(RequestKey::Headers(tip), liar)));
        assert_eq!(requested(&mock).await.last(), Some(&tip));
        manager.handle_headers_pipeline(honest, &chain[2..], &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[5].hash());
    }

    /// A synced client that asks for an announced block hears the next peer if the first one sends
    /// headers ahead of the clock, also if that one connects later.
    #[test_case(2; "at once")]
    #[test_case(1; "later")]
    #[tokio::test]
    async fn a_refused_reply_while_synced_is_asked_of_the_next_peer(count: u8) {
        let (mut manager, mock, network) = manager_with_peers(count).await;
        let peers = [1, 2].map(test_socket_address);
        manager.handle_headers_pipeline(peers[0], &[], &network).await.unwrap();
        assert_eq!(manager.state(), SyncState::Synced);
        let genesis = *manager.tip().await.unwrap().hash();
        // As the tick does for a block announced a while ago.
        manager.pipeline.reset_tip_segment();
        manager.pipeline.send_pending(&network).await.unwrap();
        mock.clear_sent().await;

        let ahead = spaced_chain(1, 9_000);
        manager.handle_headers_pipeline(peers[0], &ahead, &network).await.unwrap();
        if count == 1 {
            assert_eq!(requested(&mock).await, []);
            manager.ahead.set_connected(&peers);
            manager.tick(&network).await.unwrap();
        }
        assert_eq!(requested(&mock).await, [genesis]);

        let chain = spaced_chain(1, 60);
        manager.handle_headers_pipeline(peers[1], &chain, &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[0].hash());
    }

    /// The clock is in doubt only while most of the peers that are left send headers ahead of it.
    #[tokio::test]
    async fn a_peer_that_left_does_not_count() {
        let (mut manager, _, network) = manager_with_peers(3).await;
        let peers = [1, 2, 3].map(test_socket_address);
        for peer in &peers[..2] {
            let ahead = spaced_chain(1, 9_000);
            manager.handle_headers_pipeline(*peer, &ahead, &network).await.unwrap();
        }

        manager.ahead.set_connected(&[peers[0], peers[2]]);

        let events = tick_after(&mut manager, &network, 30).await;
        assert_eq!(ahead_of_clock(&events), None);
    }

    /// A peer that connects while the sync waits is asked at once.
    #[tokio::test]
    async fn a_new_peer_ends_the_wait() {
        let (mut manager, mock, network) = manager_with_peers(1).await;
        let (peer, honest) = (test_socket_address(1), test_socket_address(2));
        let ahead = spaced_chain(1, 9_000);
        manager.handle_headers_pipeline(peer, &ahead, &network).await.unwrap();
        manager.tick(&network).await.unwrap();
        assert_eq!(requested(&mock).await, []);

        let updated = NetworkEvent::PeersUpdated {
            addresses: vec![peer, honest],
            best_height: 3,
        };
        manager.handle_network_event(&updated, &network).await.unwrap();
        manager.tick(&network).await.unwrap();
        assert_eq!(requested(&mock).await.len(), 1);
        let chain = spaced_chain(3, 60);
        manager.handle_headers_pipeline(honest, &chain, &network).await.unwrap();
        manager.handle_headers_pipeline(honest, &[], &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().hash(), chain[2].hash());
        assert_eq!(manager.state(), SyncState::Synced);
    }

    /// Refused headers can replace stored ones. They are followed once the clock is set.
    #[tokio::test]
    async fn a_branch_ahead_of_the_clock_is_followed_later() {
        let (mut manager, mock, network) = manager_with_peers(1).await;
        let peer = test_socket_address(1);
        let chain = spaced_chain(4, 60);
        manager.handle_headers_pipeline(peer, &chain, &network).await.unwrap();
        let parent = Header {
            time: 9_000,
            ..Header::dummy_chain_after(1, chain[1].header())[0]
        };
        let mut branch = vec![parent];
        branch.extend(Header::dummy_chain_after(2, &parent));
        let branch = hashed(branch);

        manager.handle_headers_pipeline(peer, &branch, &network).await.unwrap();
        assert_eq!(manager.tip().await.unwrap().height(), 4);
        let events = tick_after(&mut manager, &network, 30).await;
        assert_eq!(ahead_of_clock(&events), Some((3, 9_000, 1)));

        manager.handle_headers_pipeline(peer, &branch, &network).await.unwrap();
        mock.clear_sent().await;
        manager.clock = || 9_000;
        manager.tick(&network).await.unwrap();
        assert_eq!(requested(&mock).await, [*chain[3].hash()]);
        let events = manager.handle_headers_pipeline(peer, &branch, &network).await.unwrap();
        assert!(
            matches!(
                events[..],
                [SyncEvent::ForkDetected {
                    fork_height: 2
                }]
            ),
            "{events:?}"
        );
        assert_eq!(mock.banned_peers().await, []);
    }

    /// A clock behind the newest checkpoint counts as being at it, so a header below that
    /// checkpoint and ahead of it is the peer's fault.
    #[tokio::test]
    async fn the_newest_checkpoint_bounds_the_clock_from_below() {
        let mut manager = create_synced_manager().await;
        manager.checkpoint_manager = CheckpointManager::for_network(Network::Mainnet);
        manager.clock = || 0;
        let newest = manager.checkpoint_manager.last_checkpoint_before_height(u32::MAX).unwrap();
        let latest = newest.header().header().time + 7_200;
        assert_eq!(manager.latest_time(), latest);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let peer = test_socket_address(1);

        let ahead = spaced_chain(1, latest + 1);
        assert!(manager.handle_headers_pipeline(peer, &ahead, &network).await.is_err());

        assert_eq!(mock.banned_peers().await, [peer]);
    }

    #[tokio::test]
    async fn a_header_not_after_the_median_time_bans_its_peer() {
        let mut manager = create_test_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        manager.start_sync(&network).await.unwrap();
        let mut chain: Vec<Header> = spaced_chain(12, 60).iter().map(|h| *h.header()).collect();
        // The median of the headers 2 to 12 is the time of header 7.
        chain.push(Header {
            time: chain[6].time,
            ..Header::dummy_chain_after(1, &chain[11])[0]
        });
        let peer = test_socket_address(1);

        let result = manager.handle_headers_pipeline(peer, &hashed(chain), &network).await;

        assert!(
            matches!(&result, Err(SyncError::Validation(e))
                if e.contains("height 13 has time 420, not after the median time 420")),
            "{result:?}"
        );
        assert_eq!(mock.banned_peers().await, [peer]);
        assert_eq!(manager.tip().await.unwrap().height(), 0);
    }

    /// Stored headers that break a time rule do not stop the sync: a peer sends the chain the
    /// network has instead, and it replaces them.
    #[tokio::test]
    async fn stored_headers_that_break_a_time_rule_are_replaced() {
        let mut manager = create_test_manager().await;
        let chain = spaced_chain(20, 60);
        let headers = chain.iter().map(|header| *header.header());
        let mut stored: Vec<Header> = headers.clone().take(14).collect();
        stored.push(Header {
            time: 1,
            ..Header::dummy_chain_after(1, &stored[13])[0]
        });
        stored.extend(Header::dummy_chain_after(3, &stored[14]));
        manager.header_storage.write().await.store_headers(&hashed(stored)).await.unwrap();
        manager.clock = || 1_200;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let events = manager.start_sync(&network).await.unwrap();
        assert!(matches!(events[..], [SyncEvent::SyncStart { .. }]), "{events:?}");
        let peer = test_socket_address(1);
        let events = manager.handle_headers_pipeline(peer, &chain[14..], &network).await.unwrap();

        assert!(
            matches!(
                events[..],
                [SyncEvent::ForkDetected {
                    fork_height: 14
                }]
            ),
            "{events:?}"
        );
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
