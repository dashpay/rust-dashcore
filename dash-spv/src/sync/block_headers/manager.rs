//! Headers manager for parallel sync.
//!
//! Downloads and validates block headers from peers. Handles both initial sync
//! and post-sync header updates. Emits BlockHeadersStored events for other managers.
//!
//! Uses HeadersPipeline for parallel downloads across checkpoint-defined segments
//! during initial sync. The same pipeline is reused for post-sync updates.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::chain_io::{report_header_misbehaviour, ChainIo};
use super::pipeline::ReadyBatch;
use crate::bridge::headers::{block_hash_from_base, BridgedHeaders};
use crate::chain::CheckpointManager;
use crate::client::chain::{Asked, HeaderMisbehaviour, Round};
use crate::error::{SyncError, SyncResult};
use crate::network::ledger::RequestRoute;
use crate::network::{NetworkManager, PeerRef, Priority, RequestId, RequestKey};
use crate::storage::{BlockHeaderStorage, BlockHeaderTip, MetadataStorage};
use crate::sync::block_headers::HeadersPipeline;
use crate::sync::{BlockHeadersProgress, SyncEvent, SyncManager, SyncState};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::{GetHeadersMessage, Inventory};
use dashcore::BlockHash;
use tokio::sync::RwLock;
use tokio::time::Instant;

/// How long a re-ask whose reply left the published state as it was, one the chain refused or
/// stopped, holds back the next.
pub(super) const REASK_WAIT: Duration = Duration::from_secs(30);

/// Core's `MAX_HEADERS_RESULTS`: a shorter reply ends a round.
pub(super) const MAX_HEADERS_RESULTS: usize = 2000;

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
    /// Pending block announcements waiting for headers message (post-sync).
    pub(super) pending_announcements: HashMap<BlockHash, Instant>,
    /// Peers we've sent a GetHeaders to after sync, so Dash Core knows our tip
    /// and can send us header announcements instead of inv.
    pub(super) announced_peers: HashSet<SocketAddr>,
    /// The losses of every peer this task has handled (`SyncManager::losses_handled`). No
    /// completion is emitted while the network has counted more: it was computed on a
    /// connection that is gone, and the re-sync after the loss emits the real one.
    pub(super) losses_handled: u64,
    /// The header task's ingress (PLAN-r1 §2.2.3): the chain stores every header. `None`
    /// only for a manager that reports the stored progress and never runs.
    pub(super) chain: Option<ChainIo>,
    /// The tip segment's declared locator, with what the published state asked then.
    tip_asked: Option<(BlockHash, Asked, RequestId)>,
    /// The tip segment's request, when the headers being handled are its reply.
    pub(super) answered: Option<RequestId>,
    /// What the published state asked for the fork reply being handled.
    fork_asked: Option<Asked>,
    /// A segment's reply started at a fork, and the task has yet to choose the chain.
    pub(super) fork_offered: bool,
    /// The state the last re-ask after a complete pipeline was made at, `(gen, tip_seq,
    /// observed)`, and when.
    reasked: Option<((u64, u64, u64), Instant)>,
    pub(super) pinned: VecDeque<PinnedAsk>,
    pub(super) reannounce: Vec<PeerRef>,
    generation: Option<u64>,
    pub(super) generation_catchup: bool,
    /// The tip whose block time `progress` has.
    timed_tip: Option<BlockHash>,
}

pub(super) struct PinnedAsk {
    pub(super) peer: PeerRef,
    pub(super) ask: GetHeadersMessage,
    pub(super) id: Option<RequestId>,
    waiting: Option<Instant>,
    announcement: bool,
}

impl PinnedAsk {
    pub(super) fn new(peer: PeerRef, ask: GetHeadersMessage, announcement: bool) -> Self {
        Self {
            peer,
            ask,
            id: None,
            waiting: None,
            announcement,
        }
    }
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
    /// Create a new headers manager with the given storage and checkpoint manager. An empty
    /// store, which the chain host's first open fills, reports height 0.
    pub async fn new(
        header_storage: Arc<RwLock<H>>,
        metadata_storage: Arc<RwLock<M>>,
        checkpoint_manager: &'static CheckpointManager,
    ) -> SyncResult<Self> {
        let (tip_height, tip) = {
            let storage = header_storage.read().await;
            (storage.get_tip_height().await.unwrap_or(0), storage.get_tip().await)
        };

        // Restore persisted target height, fall back to tip height. Peers rebuild the target, so
        // a failed read must not block startup.
        let target_height = match metadata_storage.read().await.load_last_target_height().await {
            Ok(target_height) => target_height.unwrap_or(tip_height),
            Err(e) => {
                tracing::warn!("Failed to load the last target height, using the tip: {e}");
                tip_height
            }
        };

        let mut initial_progress = BlockHeadersProgress::default();
        initial_progress.set_state(SyncState::WaitingForConnections);
        initial_progress.update_tip_height(tip_height);
        initial_progress.update_tip_time(tip.as_ref().map_or(0, |tip| tip.header().time));
        initial_progress.update_target_height(target_height);

        tracing::info!("BlockHeadersManager initialized at height {}", tip_height);

        Ok(Self {
            progress: initial_progress,
            header_storage,
            metadata_storage,
            pipeline: HeadersPipeline::new(checkpoint_manager),
            pending_announcements: HashMap::new(),
            announced_peers: HashSet::new(),
            losses_handled: 0,
            chain: None,
            tip_asked: None,
            answered: None,
            fork_asked: None,
            fork_offered: false,
            reasked: None,
            pinned: Default::default(),
            reannounce: Vec::new(),
            generation: None,
            generation_catchup: false,
            timed_tip: tip.map(|tip| *tip.hash()),
        })
    }

    /// The manager handing its batches to the header task through `io`.
    pub(crate) fn with_chain(mut self, io: Option<ChainIo>) -> Self {
        self.generation = io.as_ref().map(|io| io.status().gen.0);
        self.chain = io;
        self
    }

    pub(super) fn reset_requests(&mut self) {
        self.pipeline.requests.reset();
        self.pipeline.forget_declared();
        for pin in self.pinned.drain(..).filter(|pin| pin.announcement) {
            self.announced_peers.remove(&pin.peer.addr());
            self.reannounce.push(pin.peer);
        }
        self.tip_asked = None;
        self.generation_catchup = false;
    }

    pub(super) fn send_pinned(&mut self, network: &dyn NetworkManager) -> SyncResult<()> {
        self.pinned.retain(|pin| pin.id.is_some() || network.connection_open(&pin.peer));
        for pin in self.pinned.iter_mut().filter(|pin| pin.id.is_none()) {
            let Some(first) = pin.ask.locator_hashes.first() else {
                continue;
            };
            let key = RequestKey::Headers(*first);
            if self.pipeline.requests.id(&key).is_some() {
                pin.waiting.get_or_insert_with(Instant::now);
            } else {
                pin.id = self.pipeline.requests.send(
                    key,
                    0,
                    NetworkMessage::GetHeaders(pin.ask.clone()),
                    Priority::Headers,
                    RequestRoute::Pinned(pin.peer.id()),
                )?;
                if pin.id.is_some() {
                    if let Some(start) = pin.waiting.take() {
                        tracing::debug!(peer = %pin.peer.addr(), %first, wait_ms = start.elapsed().as_millis(), "same-key header wait ended");
                    }
                }
            }
        }
        Ok(())
    }

    /// Declares the pipeline's requests, recording what the published state asks when the tip
    /// segment declares a new one: its reply's [`Round`] carries it (DEC-1955, DEC-1972).
    pub(super) async fn send_pending(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<usize> {
        if self.state() == SyncState::WaitingForConnections {
            return Ok(0);
        }
        let asked = self.chain.as_ref().map(ChainIo::asked);
        self.send_pinned(network.as_ref())?;
        if let Some(io) = &self.chain {
            let stored = block_hash_from_base(&io.status().tip.hash);
            if let Some(segment) = self.pipeline.unlocated(stored) {
                match io.ingress.tip_locator() {
                    Ok(Some((_, locator))) if !locator.is_empty() => {
                        segment.catchup_locator = Some(locator)
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("Asking without the chain's locator: {e}"),
                }
            }
        }
        let sent = self.pipeline.send_pending(&self.pinned)?;
        if let (Some(asked), Some(locator)) = (asked, self.pipeline.tip_declared()) {
            if let Some(id) = self.pipeline.requests.id(&RequestKey::Headers(locator)) {
                if self.tip_asked.as_ref().map(|r| r.2) != Some(id) {
                    self.tip_asked = Some((locator, asked, id));
                }
            }
        }
        Ok(sent)
    }

    pub(super) fn check_generation(&mut self) {
        let Some(state) = self.chain.as_ref().map(ChainIo::status) else {
            return;
        };
        if self.generation.replace(state.gen.0) != Some(state.gen.0) {
            self.reset_requests();
            if self.pipeline.is_initialized() && !self.pipeline.is_complete() {
                self.pipeline.init(state.tip.height, block_hash_from_base(&state.tip.hash));
            } else if self.state() == SyncState::Synced {
                self.generation_catchup = true;
            }
        }
    }

    /// Hands over what waits for the header task and answers its replies; the published tip is
    /// the manager's.
    pub(super) async fn drain_chain(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        self.check_generation();
        let Some(io) = &mut self.chain else {
            return self.send_pinned(network.as_ref());
        };
        io.drain(network, &mut self.pinned)?;
        let s = io.status();
        self.progress.update_tip_height(s.tip.height);
        let tip = block_hash_from_base(&s.tip.hash);
        if self.timed_tip != Some(tip) {
            // The store can be ahead of `s`; the time is then taken on a later drain.
            let stored = self.header_storage.read().await.get_tip().await;
            if let Some(stored) = stored.filter(|stored| *stored.hash() == tip) {
                self.progress.update_tip_time(stored.header().time);
                self.timed_tip = Some(tip);
            }
        }
        if io.settled() {
            let left = self.pipeline.leaves_fork(tip, |hash| io.ingress.holds(hash));
            let moved = std::mem::take(&mut self.fork_offered) && !self.pipeline.continues(tip);
            if left || moved {
                tracing::info!("Asking on from the chain's tip {tip} at height {}", s.tip.height);
                self.reset_requests();
                self.pipeline.init(s.tip.height, tip);
            } else {
                self.pipeline.follow_tip(s.tip.height, tip);
            }
        }
        self.send_pinned(network.as_ref())
    }

    /// The round of a reply to the tip segment's request from `locator`, `n` headers long. Headers
    /// that no request asked for end no round, though they may start at the same tip. An empty
    /// reply that no request asked for is dropped before it gets here.
    fn round(
        &mut self,
        answered: Option<RequestId>,
        matched: Option<usize>,
        locator: Option<BlockHash>,
        n: usize,
    ) -> Option<Round> {
        let tip = matched.is_some_and(|id| self.pipeline.is_tip(id));
        let (declared, asked, _) = self.tip_asked.take_if(|(l, _, id)| {
            tip && (n == 0 || Some(*id) == answered) && Some(*l) == locator
        })?;
        debug_assert_eq!(Some(declared), locator);
        Some(Round {
            asked,
            complete: n < MAX_HEADERS_RESULTS,
            unknown_announced: false,
        })
    }

    /// Keeps what the tip segment's request `id` asked, for the round of its fork reply. The
    /// request is answered, so no later headers may take it.
    pub(super) fn fork_round_from(&mut self, id: RequestId) {
        self.fork_asked = self.tip_asked.take_if(|r| r.2 == id).map(|(_, asked, _)| asked);
    }

    pub(super) async fn tip(&self) -> SyncResult<BlockHeaderTip> {
        self.header_storage
            .read()
            .await
            .get_tip()
            .await
            .ok_or_else(|| SyncError::MissingDependency("storage not initialized".to_string()))
    }

    /// Handle incoming headers message (used for both initial sync and post-sync). Headers
    /// for a manager with no chain are dropped.
    pub(super) async fn handle_headers_pipeline(
        &mut self,
        sender: PeerRef,
        headers: &[dash_consensus::Header],
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let (fork_asked, answered) = (self.fork_asked.take(), self.answered.take());
        if self.chain.is_none() {
            tracing::debug!("Dropping headers with no chain");
            return Ok(vec![]);
        }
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
            Some(first) => Some(block_hash_from_base(&first.prev_hash())),
            None => self.pipeline.active_tip_locator(),
        };

        // Route headers to the pipeline, validates checkpoint match.
        let matched = match self.pipeline.receive_headers(headers, Some(&sender)) {
            Ok(matched) => matched,
            Err(e) => {
                if !matches!(e, SyncError::Network(_)) {
                    return Err(e);
                }
                tracing::warn!("Refused headers from {}: {}", sender.addr(), e);
                if let Some(parent) = answered_locator {
                    let storage = self.header_storage.read().await;
                    let stored = storage.get_header_height_by_hash(&parent).await.ok().flatten();
                    let segment =
                        self.pipeline.segment_ancestors(&parent).map(|(height, _)| height);
                    if stored.is_some() && stored == segment {
                        report_header_misbehaviour(
                            network,
                            &sender,
                            checkpoint_verdict(headers, &e),
                        );
                    }
                }
                return Ok(vec![]);
            }
        };

        // A sync keeps its locator until a fork reply: reading it again for every reply is costly.
        if let (false, Some(io), Some(locator)) =
            (was_syncing, &self.chain, matched.and_then(|id| self.pipeline.catchup_locator(id)))
        {
            match io.ingress.tip_locator() {
                Ok(Some((_, published))) => *locator = published,
                Ok(None) => {}
                Err(e) => tracing::warn!("Keeping the last header locator after a read error: {e}"),
            }
        }
        let round = self.round(answered, matched, answered_locator, headers.len());
        let last = headers.last().map(|h| block_hash_from_base(&h.hash()));
        let round = round.map(|r| (sender.clone(), last, r));
        if let Some(key) = answered_locator.filter(|_| matched.is_some()).map(RequestKey::Headers) {
            // A reply from another connection may advance a segment while its pin still waits.
            if let Some(id) = self.pipeline.requests.id(&key) {
                if !self.pinned.iter().any(|pin| pin.id == Some(id)) {
                    self.pipeline.requests.cancel(&key);
                }
            }
        }

        let ready_batches = self.pipeline.take_ready_to_store();

        // Draining can expose new segments at the end of the active window, so
        // refill only after next_to_store has advanced. Skip unsolicited headers.
        if was_syncing || !tip_was_complete {
            let sent = self.send_pending(network).await?;
            if sent > 0 {
                tracing::debug!("Pipeline declared {} new request(s)", sent);
            }
        }

        let offered = !ready_batches.is_empty();
        self.store_ready_batches(ready_batches, round)?;
        // Headers no segment takes, a fork's or a peer's announcement, go to the task as they
        // came: it chooses the chain, and answers an unconnecting batch.
        if let (None, false, Some(io)) = (matched, headers.is_empty(), &mut self.chain) {
            let bridged = BridgedHeaders::from_consensus(headers);
            let round = fork_asked.map(|asked| Round {
                asked,
                complete: headers.len() < MAX_HEADERS_RESULTS,
                unknown_announced: false,
            });
            io.offer(sender, bridged, round)?;
        }

        // After storing unsolicited post-sync headers, mark the tip complete so the next header goes through
        // the clean reset path. Don't mark complete during active catch-up.
        if !was_syncing && tip_was_complete && offered {
            self.pipeline.mark_tip_complete();
        }

        let mut events = Vec::new();
        if was_syncing {
            events.extend(self.finalize_sync_if_complete(network).await?);
        }

        if matched.is_some() {
            self.progress.bump_last_activity();
        }
        Ok(events)
    }

    /// Hands segments that finished downloading to the header task.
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
    pub(super) fn store_ready_batches(
        &mut self,
        ready_batches: Vec<ReadyBatch>,
        round: Option<(PeerRef, Option<BlockHash>, Round)>,
    ) -> SyncResult<()> {
        let Some(io) = &mut self.chain else {
            return Ok(());
        };
        let round = round.filter(|(_, last, _)| last.is_some() || self.pipeline.is_complete());
        offer_ready(io, ready_batches, round)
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

        let Some(io) = &self.chain else {
            return Ok(Vec::new());
        };
        let s = io.status();
        if !io.settled() {
            return Ok(Vec::new());
        }
        if !s.caught_up || s.behind {
            self.reask(network).await?;
            return Ok(Vec::new());
        }
        let tip_height = s.tip.height;

        let disconnects = network.disconnects();
        if disconnects > self.losses_handled {
            tracing::debug!(
                "Headers caught up on a lost connection (disconnects {} > {}), not complete",
                disconnects,
                self.losses_handled
            );
            return Ok(Vec::new());
        }

        // Caught up on the connections still counted: finalize and emit the event
        self.progress.update_target_height(tip_height);
        self.progress.set_state(SyncState::Synced);
        tracing::info!("Headers sync complete at height {}", tip_height);
        Ok(vec![SyncEvent::BlockHeaderSyncComplete {
            tip_height,
            connection_epoch: disconnects,
        }])
    }

    /// Whether a store that is not Established yet waits for the chain to be caught up while
    /// nothing would ask the tip again. A block announced as the headers sync ends leaves the chain
    /// behind so, as its header mostly comes on its own; a reorg or a refused batch does too.
    pub(super) fn first_start_waits(&self) -> bool {
        let waits = |io: &ChainIo| {
            let s = io.status();
            io.settled() && !s.caught_up && !s.established
        };
        self.chain.as_ref().is_some_and(waits)
            && self.pending_announcements.is_empty()
            && !self.pipeline.tip_segment_has_pending_request()
    }

    /// Asks the tip again from the published tip when the task has taken every batch to it but
    /// no round has caught it up: a round whose request named an older tip is dropped (PLAN-S6
    /// R3). Once per published state, and once more each [`REASK_WAIT`] while it stays.
    pub(super) async fn reask(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<()> {
        let Some(s) = self.chain.as_ref().map(ChainIo::status) else {
            return Ok(());
        };
        let at = (s.gen.0, s.tip_seq, s.observed);
        let tip = self.tip().await?;
        let waits =
            self.reasked.is_some_and(|(last, when)| last == at && when.elapsed() < REASK_WAIT);
        if waits || *tip.hash() != block_hash_from_base(&s.tip.hash) {
            return Ok(());
        }
        if !self.reopen_for_catchup().await? {
            return Ok(());
        }
        self.reasked = Some((at, Instant::now()));
        self.send_pending(network).await?;
        Ok(())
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
                if let Some(io) = &self.chain {
                    io.unknown_hash();
                }
                self.pending_announcements.insert(*block_hash, Instant::now());
            }
        }

        Ok(())
    }
}

/// The verdict on a reply whose header at a checkpoint's height is not the checkpoint: a reply
/// whose headers don't chain is charged 20 first, as Core charges it
/// (`net_processing.cpp:3357-3358`), and draws no ban.
pub(super) fn checkpoint_verdict(
    headers: &[dash_consensus::Header],
    e: &SyncError,
) -> HeaderMisbehaviour {
    if headers.windows(2).all(|w| w[1].prev_hash() == w[0].hash()) {
        return HeaderMisbehaviour {
            result: Some(dash_consensus::BlockValidationResult::Checkpoint),
            reason: e.to_string(),
            weight: 100,
        };
    }
    HeaderMisbehaviour {
        result: None,
        reason: "non-continuous headers sequence".into(),
        weight: 20,
    }
}

/// Hands `ready` to the task in order, each reply under its own sender,
/// with `round` on the batch that ends with its reply's last header, or after them for an empty
/// reply. A round whose headers wait behind a lower segment is dropped.
fn offer_ready(
    io: &mut ChainIo,
    ready: Vec<ReadyBatch>,
    mut round: Option<(PeerRef, Option<BlockHash>, Round)>,
) -> SyncResult<()> {
    for (_, batch, runs) in ready {
        let mut remaining = batch.as_slice();
        for (from, len) in runs {
            let (run, rest) = remaining
                .split_at_checked(len)
                .ok_or_else(|| SyncError::InvalidState("header run exceeds batch".into()))?;
            let last = run.last().map(|h| block_hash_from_base(&h.hash()));
            let r =
                round.take_if(|(p, l, _)| p.conn() == from.conn() && *l == last).map(|(.., r)| r);
            io.offer(from, BridgedHeaders::from_consensus(run), r)?;
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Err(SyncError::InvalidState("headers without a sending connection".into()));
        }
    }
    if let Some((peer, None, r)) = round {
        io.offer(peer, BridgedHeaders::default(), Some(r))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::headers::header_to_consensus;
    use crate::network::{MessageType, NetworkEvent};
    use crate::storage::{
        DiskStorageManager, PersistentBlockHeaderStorage, PersistentMetadataStorage, StorageManager,
    };
    use crate::sync::block_headers::pipeline::ACTIVE_SEGMENT_WINDOW;
    use crate::sync::block_headers::segment_state::SegmentState;
    use crate::sync::{ManagerIdentifier, ProgressPercentage, SyncManager, SyncManagerProgress};
    use crate::test_utils::{test_socket_address, FailingMetadataStorage, MockNetworkManager};
    use crate::types::HashedBlockHeader;
    use dashcore::block::Header;
    use dashcore::network::message::NetworkMessage;
    use test_case::test_case;

    type TestBlockHeadersManager =
        BlockHeadersManager<PersistentBlockHeaderStorage, PersistentMetadataStorage>;

    fn create_test_checkpoint_manager() -> &'static CheckpointManager {
        CheckpointManager::for_network(dashcore::Network::Regtest)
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
            .store_headers(&genesis.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        let checkpoint_manager = create_test_checkpoint_manager();
        BlockHeadersManager::new(storage.block_headers(), metadata(&storage), checkpoint_manager)
            .await
            .expect("Failed to create BlockHeadersManager")
    }

    /// Create a manager in synced state with an initialized pipeline.
    async fn create_synced_manager() -> TestBlockHeadersManager {
        let mut manager = create_test_manager().await;
        let tip = manager.tip().await.unwrap();
        manager.pipeline.init(tip.height(), *tip.hash());
        manager.progress.set_state(SyncState::Synced);
        manager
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

    /// No peer height limits the checkpoints a sync checks: with no peer reported, every
    /// checkpoint above the tip still ends a segment.
    #[tokio::test]
    async fn sync_checks_every_checkpoint_whatever_the_peers_report() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        storage.store_headers(&[HashedBlockHeader::from(Header::dummy(0))]).await.unwrap();
        let checkpoints = CheckpointManager::for_network(dashcore::Network::Testnet);
        let mut manager =
            BlockHeadersManager::new(storage.block_headers(), storage.metadata(), checkpoints)
                .await
                .unwrap();
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _sub = manager.subscription(&network).await.unwrap();

        manager.start_sync(&network).await.unwrap();

        let above_genesis = checkpoints.checkpoints().filter(|cp| cp.height() > 0).count();
        assert_eq!(manager.pipeline.segment_count(), above_genesis + 1);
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
                segment.buffered_headers.push(header_to_consensus(header));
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
        let _sub = manager.subscription(&network).await.unwrap();

        manager.pipeline.receive_headers(&[header_to_consensus(&chain[0])], None).unwrap();
        assert_eq!(manager.pipeline.take_ready_to_store().len(), ACTIVE_SEGMENT_WINDOW);
        manager.send_pending(&network).await.unwrap();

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
        let _sub = manager.subscription(&network).await.unwrap();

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
        mock.set_connected(0);
        let disconnect = NetworkEvent::PeerDisconnected(addr);
        manager.handle_network_event(&disconnect, &network).await.unwrap();
        assert!(!manager.announced_peers.contains(&addr));

        let mut sub = _sub;
        let failure = sub.recv().await.unwrap();
        manager.handle_capped(failure, &network).await.unwrap();
        mock.set_connected(1);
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
        let _sub = manager.subscription(&network).await.unwrap();
        let addr = test_socket_address(1);
        let connect = NetworkEvent::PeerConnected(addr);

        manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(!manager.announced_peers.contains(&addr));
        assert!(mock.sent_to_messages().await.is_empty());

        // An announcement from the same tip waits behind active catch-up.
        let mut manager = create_synced_manager().await;
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();
        manager.pipeline.reset_tip_segment();
        manager.pipeline.send_pending(&manager.pinned).unwrap();
        assert!(!mock.sent_messages().await.is_empty());

        manager.handle_network_event(&connect, &network).await.unwrap();
        assert!(manager.announced_peers.contains(&addr));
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
        let _sub = manager.subscription(&network).await.unwrap();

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

        // A peer's response drains through take_ready_to_store, advancing the segment's
        // current_tip_hash to advanced_hash, and the refill follows.
        let header = Header::dummy_chain(1, initial_locator).remove(0);
        let advanced_hash = header.block_hash();
        manager.pipeline.receive_headers(&[header_to_consensus(&header)], None).unwrap();
        assert!(!manager.pipeline.take_ready_to_store().is_empty());
        manager.send_pending(&network).await.unwrap();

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
        mock.set_connected(0);
        mock.set_connected(1);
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

    #[tokio::test]
    async fn test_disconnect_after_sync_resumes_and_catches_up() {
        let mut manager = create_synced_manager().await;
        let tip = manager.tip().await.unwrap();
        let synced_hash = *tip.hash();
        manager.pipeline.mark_tip_complete();
        assert!(manager.pipeline.is_tip_complete());

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = manager.subscription(&network).await.unwrap();

        let disconnect_event = NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: tip.height(),
        };
        manager.handle_network_event(&disconnect_event, &network).await.unwrap();
        mock.set_connected(0);
        mock.set_connected(1);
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
        let _sub = manager.subscription(&network).await.unwrap();

        // Announce tip to a new peer
        let addr = test_socket_address(1);
        let connect = NetworkEvent::PeerConnected(addr);
        manager.handle_network_event(&connect, &network).await.unwrap();
        assert_eq!(mock.sent_to_messages().await.len(), 1); // the GetHeaders announcement
        mock.clear_sent().await;

        // Peer responds with empty headers (same height as us)
        let events = manager
            .handle_headers_pipeline(mock.peer(test_socket_address(1)), &[], &network)
            .await
            .unwrap();

        // No events emitted, no requests sent, tip segment stays complete
        assert!(events.is_empty());
        assert!(mock.sent_messages().await.is_empty());
        assert!(mock.sent_to_messages().await.is_empty());
        assert!(manager.pipeline.is_tip_complete());
    }
    /// peer and a reconnect, with only the reconnect's `PeersUpdated` left after the skip, stops
    /// and starts once more.
    #[tokio::test]
    async fn a_lag_across_a_loss_and_a_reconnect_restarts_the_header_sync_once() {
        use crate::sync::sync_manager::SyncManagerTaskContext;
        use tokio::sync::{broadcast, mpsc, watch};
        use tokio_util::sync::CancellationToken;

        let mut manager = create_test_manager().await;
        manager.progress.set_state(SyncState::Synced);
        let mock = Arc::new(MockNetworkManager::new());
        let (_, message_receiver) = mpsc::unbounded_channel();
        let network_events = broadcast::Sender::<NetworkEvent>::new(1);
        let sync_events = broadcast::Sender::<SyncEvent>::new(100);
        let mut seen = sync_events.subscribe();
        let shutdown = CancellationToken::new();
        let network: Arc<dyn NetworkManager> = mock.clone();
        let context = SyncManagerTaskContext {
            capped: manager.subscription(&network).await,
            message_receiver,
            sync_event_sender: sync_events,
            network_event_receiver: network_events.subscribe(),
            network: mock.clone(),
            shutdown: shutdown.clone(),
            progress_sender: watch::channel(manager.progress()).0,
        };
        let handle = tokio::spawn(manager.run(context));
        tokio::task::yield_now().await;

        let peer = test_socket_address(1);
        mock.set_connected(0);
        mock.set_connected(1);
        for event in [
            NetworkEvent::PeerDisconnected(peer),
            NetworkEvent::PeersUpdated {
                addresses: vec![],
                best_height: 0,
            },
            NetworkEvent::PeerConnected(peer),
            NetworkEvent::PeersUpdated {
                addresses: vec![peer],
                best_height: 0,
            },
        ] {
            network_events.send(event).unwrap();
        }
        let mut starts = 0;
        let mut count = |seen: &mut broadcast::Receiver<SyncEvent>| {
            while let Ok(event) = seen.try_recv() {
                assert!(!matches!(event, SyncEvent::ManagerError { .. }), "{event}");
                starts += usize::from(matches!(event, SyncEvent::SyncStart { .. }));
            }
            starts
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while count(&mut seen) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        shutdown.cancel();
        assert_eq!(handle.await.unwrap().unwrap(), ManagerIdentifier::BlockHeader);
        assert_eq!(count(&mut seen), 1);
    }

    /// Metadata storage whose every call fails, as on a full or broken disk.
    struct BrokenMetadataStorage;

    #[async_trait::async_trait]
    impl MetadataStorage for BrokenMetadataStorage {
        async fn store_metadata(
            &mut self,
            _key: &str,
            _value: &[u8],
        ) -> crate::error::StorageResult<()> {
            Err(crate::StorageError::WriteFailed("disk full".to_string()))
        }
        async fn load_metadata<T: serde::de::DeserializeOwned + Send>(
            &self,
            _key: &str,
        ) -> crate::error::StorageResult<Option<T>> {
            Err(crate::StorageError::ReadFailed("disk gone".to_string()))
        }
        async fn store_last_target_height(
            &mut self,
            _height: u32,
        ) -> crate::error::StorageResult<()> {
            Err(crate::StorageError::WriteFailed("disk full".to_string()))
        }
        async fn load_last_target_height(&self) -> crate::error::StorageResult<Option<u32>> {
            Err(crate::StorageError::ReadFailed("disk gone".to_string()))
        }
    }

    /// A failed write of the target height must not cost the disconnect: the sync
    /// still stops when every peer is gone, and the reconnect still starts it.
    #[tokio::test]
    async fn test_peers_updated_survives_a_failed_target_height_write() {
        let mut storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let genesis = Header::dummy_batch(0..1);
        storage
            .store_headers(&genesis.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();
        let mut manager = BlockHeadersManager::new(
            storage.block_headers(),
            Arc::new(RwLock::new(BrokenMetadataStorage)),
            create_test_checkpoint_manager(),
        )
        .await
        .expect("Failed to create BlockHeadersManager");
        manager.progress.set_state(SyncState::Synced);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let manager_ref: &mut dyn SyncManager = &mut manager;
        let gone = NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: 100,
        };
        let _ = manager_ref.handle_network_event(&gone, &network).await;
        assert_eq!(manager_ref.state(), SyncState::WaitingForConnections);

        let back = NetworkEvent::PeersUpdated {
            addresses: vec![test_socket_address(1)],
            best_height: 100,
        };
        let _ = manager_ref.handle_network_event(&back, &network).await;
        assert_eq!(manager_ref.state(), SyncState::Syncing);
    }
}
