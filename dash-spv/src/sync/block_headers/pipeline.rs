//! Headers pipeline for parallel downloads across checkpoint-defined segments.
//!
//! Uses checkpoints to create independent download segments that can be
//! downloaded in parallel from multiple peers. Each segment tracks its own
//! progress and buffers headers until ready for ordered storage.

use crate::bridge::headers::{block_hash_from_base, header_from_base};
use crate::client::chain::HEADER_WINDOW;
use crate::network::ledger::RequestRoute;
use crate::network::{PeerRef, RequestKey};
use dashcore::block::Header;
use dashcore::pow::DGW_PAST_BLOCKS;
use dashcore::BlockHash;

use crate::chain::CheckpointManager;
use crate::error::SyncResult;
use crate::sync::block_headers::segment_state::SegmentState;
use std::collections::VecDeque;

pub(super) type ReadyBatch = (u32, Vec<dash_consensus::Header>, Vec<(PeerRef, usize)>);

/// Keep enough checkpoint segments active to saturate decompression while bounding buffered data.
pub(super) const ACTIVE_SEGMENT_WINDOW: usize = 8;

/// A fork of the stored chain: its first header not on that chain, and the height of the
/// header below it.
pub(super) struct Fork {
    pub(super) first: BlockHash,
    pub(super) parent: u32,
}

/// How many left forks are remembered.
pub(super) const LEFT_FORKS: usize = 8;

/// Pipeline for parallel header downloads across checkpoint-defined segments.
///
/// Divides the blockchain into segments based on checkpoints and downloads
/// them in parallel. Headers are buffered and stored in order to maintain
/// chain consistency.
pub struct HeadersPipeline {
    /// The fork the tip segment asks on from, until the chain takes it.
    fork: Option<Fork>,
    /// The chain's tip that forks were left for, and the first header of each of the last ones:
    /// they are not followed again while the chain keeps that tip.
    left: Option<(BlockHash, VecDeque<BlockHash>)>,
    /// The headers a fork may have before the chain takes it, and how far below the chain's
    /// tip it may start.
    pub(super) fork_window: u32,
    pub(super) requests: crate::sync::requests::ManagerRequests,
    /// Download segments (ordered by height).
    segments: Vec<SegmentState>,
    /// Index of the next segment to store (all previous must be complete).
    next_to_store: usize,
    /// Checkpoint manager reference.
    checkpoint_manager: &'static CheckpointManager,
    /// Whether the pipeline has been initialized.
    initialized: bool,
}

impl std::fmt::Debug for HeadersPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeadersPipeline")
            .field("segments", &self.segments)
            .field("next_to_store", &self.next_to_store)
            .field("initialized", &self.initialized)
            .finish_non_exhaustive()
    }
}

impl HeadersPipeline {
    /// Create a new headers pipeline with the given checkpoint manager.
    pub fn new(checkpoint_manager: &'static CheckpointManager) -> Self {
        Self {
            fork: None,
            left: None,
            fork_window: HEADER_WINDOW,
            requests: Default::default(),
            segments: Vec::new(),
            next_to_store: 0,
            checkpoint_manager,
            initialized: false,
        }
    }

    /// Initialize the pipeline for downloading from `current_height`, with a segment ending at
    /// every checkpoint above it. Peers do not decide which checkpoints are checked.
    pub fn init(&mut self, current_height: u32, current_hash: BlockHash) {
        self.segments.clear();
        self.fork = None;
        self.next_to_store = 0;
        self.initialized = true;

        // Find checkpoints above current_height
        let mut boundaries: Vec<(u32, BlockHash)> = Vec::new();

        // Start from current position
        boundaries.push((current_height, current_hash));

        // Add checkpoints that are above current_height
        for checkpoint in self.checkpoint_manager.checkpoints() {
            let height = checkpoint.height();
            if height > current_height {
                boundaries.push((height, *checkpoint.hash()));
            }
        }

        // Sort by height
        boundaries.sort_by_key(|(h, _)| *h);

        // Create segments between consecutive boundaries
        for i in 0..boundaries.len() {
            let (start_height, start_hash) = boundaries[i];
            let (target_height, target_hash) = if i + 1 < boundaries.len() {
                let (h, hash) = boundaries[i + 1];
                (Some(h), Some(hash))
            } else {
                // Last segment goes to tip (unknown target)
                (None, None)
            };

            let segment =
                SegmentState::new(i, start_height, start_hash, target_height, target_hash);

            tracing::info!(
                "Created segment {}: {} -> {:?} (start_hash: {})",
                i,
                start_height,
                target_height,
                start_hash
            );

            self.segments.push(segment);
        }

        tracing::info!(
            "HeadersPipeline initialized with {} segments from height {}",
            self.segments.len(),
            current_height
        );
    }

    /// Get the number of segments in the pipeline.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Declare incomplete segments within the active window and count new requests.
    pub(super) fn send_pending(
        &mut self,
        pins: &std::collections::VecDeque<super::manager::PinnedAsk>,
    ) -> SyncResult<usize> {
        self.requests.retain_retries(|key| {
            matches!(key, RequestKey::Headers(hash)
            if pins.iter().any(|pin| pin.ask.locator_hashes.first() == Some(hash))
            || self.segments.iter().any(|s| !s.complete && s.current_tip_hash == *hash))
        });
        let mut sent = 0;
        let window_end = (self.next_to_store + ACTIVE_SEGMENT_WINDOW).min(self.segments.len());
        for segment in &mut self.segments[self.next_to_store..window_end] {
            // Skip completed segments
            if !segment.can_send() {
                continue;
            }
            if segment.send_request(&mut self.requests)? {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Try to match incoming headers to the correct segment.
    /// Returns the segment index if matched, or None if headers don't belong to any segment.
    /// Returns an error if checkpoint validation fails.
    pub fn receive_headers(
        &mut self,
        headers: &[dash_consensus::Header],
        sender: Option<&PeerRef>,
    ) -> SyncResult<Option<usize>> {
        if headers.is_empty() {
            // Empty response means the peer has no more headers after our locator.
            // Route to the tip segment (target_height is None) if it has in-flight requests.
            // Middle segments complete via checkpoint validation, not empty responses.
            for segment in &mut self.segments {
                if !segment.complete && segment.target_height.is_none() {
                    tracing::debug!(
                        "Routing empty response to tip segment {} at height {}",
                        segment.segment_id,
                        segment.current_height
                    );
                    segment.receive_headers(headers)?;
                    return Ok(Some(segment.segment_id));
                }
            }
            return Ok(None);
        }

        let prev_hash = block_hash_from_base(&headers[0].prev_hash());

        // Find the segment that matches
        for (idx, segment) in self.segments.iter_mut().enumerate() {
            if segment.matches(&prev_hash) {
                // Skip completed non-tip segments. After a segment reaches its checkpoint,
                // its current_tip_hash equals the next segment's start_hash, so it would
                // incorrectly steal the next segment's responses.
                if segment.complete && segment.target_height.is_some() {
                    continue;
                }
                // Reopen a completed tip segment that receives new headers. The store cursor
                // only moves back to it, since earlier segments may still be downloading.
                if segment.complete && segment.target_height.is_none() {
                    segment.complete = false;
                    self.next_to_store = self.next_to_store.min(idx);
                    tracing::debug!(
                        "Tip segment {} receiving post-sync headers, reset for continued processing",
                        segment.segment_id
                    );
                }
                let before = segment.buffered_headers.len();
                let received = segment.receive_headers(headers);
                if let Some(peer) = sender {
                    match &received {
                        Ok(n) => segment.runs.push((peer.clone(), *n)),
                        Err(_) => segment.buffered_headers.truncate(before),
                    }
                }
                received?;
                return Ok(Some(segment.segment_id));
            }
        }

        // Check if these are duplicate headers from another peer. The first
        // header's hash matches a segment's current tip, meaning we already have it.
        let first_hash = block_hash_from_base(&headers[0].hash());
        if self.segments.iter().any(|s| s.current_tip_hash == first_hash) {
            tracing::debug!("Ignoring duplicate header {} from another peer", first_hash);
            return Ok(None);
        }

        tracing::warn!(
            "Received {} headers with prev_hash {} but no segment matched",
            headers.len(),
            prev_hash
        );
        Ok(None)
    }

    /// Height and ancestors of the segment whose tip is `hash`, if any: the
    /// checkpoint it starts at and the headers it has buffered since.
    pub(super) fn segment_ancestors(&self, hash: &BlockHash) -> Option<(u32, Vec<Header>)> {
        let segment = self.segments.iter().find(|segment| segment.matches(hash))?;
        let checkpoint = self
            .checkpoint_manager
            .last_checkpoint_before_height(segment.start_height)
            .filter(|checkpoint| checkpoint.height() == segment.start_height);
        let buffered = &segment.buffered_headers;
        let recent = &buffered[buffered.len().saturating_sub(DGW_PAST_BLOCKS)..];
        let ancestors = checkpoint
            .into_iter()
            .flat_map(|checkpoint| checkpoint.headers())
            .map(|header| *header.header())
            .chain(recent.iter().map(|header| header_from_base(header.raw())))
            .collect();
        Some((segment.current_height, ancestors))
    }

    /// Moves a complete, drained tip segment to the chain's tip at `height`, `hash`: after a
    /// reorg its next request asks from the chain's tip, not the branch it left.
    pub(super) fn follow_tip(&mut self, height: u32, hash: BlockHash) {
        let tip = self.segments.iter_mut().find(|s| s.target_height.is_none());
        if let Some(tip) = tip.filter(|s| s.complete && s.buffered_headers.is_empty()) {
            (tip.current_height, tip.current_tip_hash) = (height, hash);
        }
    }

    /// Whether segment `id` is the tip segment.
    pub(super) fn is_tip(&self, id: usize) -> bool {
        self.segments.iter().any(|s| s.segment_id == id && s.target_height.is_none())
    }

    /// The tip segment's declared and unanswered locator.
    pub(super) fn tip_declared(&self) -> Option<BlockHash> {
        self.segments.iter().find(|s| s.target_height.is_none())?.declared
    }

    /// Get segments that are ready to store (complete and in order).
    /// Returns tuples of (start_height, headers, the sender and length of each reply).
    pub fn take_ready_to_store(&mut self) -> Vec<ReadyBatch> {
        let mut ready = Vec::new();

        while self.next_to_store < self.segments.len() {
            // Check if segment has buffered headers
            if self.segments[self.next_to_store].buffered_headers.is_empty() {
                break;
            }

            // For non-first segments, check if previous segment completed
            if self.next_to_store > 0 {
                let prev_complete = self.segments[self.next_to_store - 1].complete;
                let prev_empty = self.segments[self.next_to_store - 1].buffered_headers.is_empty();
                if !prev_complete || !prev_empty {
                    break;
                }
            }

            let segment = &mut self.segments[self.next_to_store];
            let segment_id = segment.segment_id;
            let headers = segment.take_buffered();
            // A segment drains many times while it downloads, and each drained batch
            // ends at `current_height`.
            let start_height = segment.current_height + 1 - headers.len() as u32;
            let is_complete = segment.complete;
            let is_empty = segment.buffered_headers.is_empty();

            if !headers.is_empty() {
                tracing::info!(
                    "Segment {}: {} headers ready to store from height {}",
                    segment_id,
                    headers.len(),
                    start_height
                );
                ready.push((start_height, headers, std::mem::take(&mut segment.runs)));
            }

            // If this segment is complete and drained, move to next
            if is_complete && is_empty {
                self.next_to_store += 1;
            } else {
                break;
            }
        }

        ready
    }

    /// Whether all segments are complete.
    pub fn is_complete(&self) -> bool {
        self.segments.iter().all(|s| s.complete && s.buffered_headers.is_empty())
    }

    /// Get the total number of buffered headers across all segments.
    pub fn total_buffered(&self) -> u32 {
        self.segments.iter().map(|s| s.buffered_headers.len() as u32).sum()
    }

    /// Locator of the non-complete tip segment, used to key an empty `headers` response.
    pub(super) fn active_tip_locator(&self) -> Option<BlockHash> {
        self.segments
            .iter()
            .find(|s| !s.complete && s.target_height.is_none())
            .map(|s| s.current_tip_hash)
    }

    /// Check if pipeline is initialized.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Check if the tip segment is currently marked complete.
    pub(super) fn is_tip_complete(&self) -> bool {
        self.segments.iter().any(|s| s.target_height.is_none() && s.complete)
    }

    /// Mark the tip segment as complete.
    pub(super) fn mark_tip_complete(&mut self) {
        for segment in &mut self.segments {
            if segment.target_height.is_none() && !segment.complete {
                segment.complete = true;
                segment.catchup_locator = None;
                tracing::debug!(
                    "Tip segment {} marked complete at height {}",
                    segment.segment_id,
                    segment.current_height
                );
                break;
            }
        }
    }

    /// Treats every segment's next request as new, for a sync that starts again after
    /// losing its peers, when queued requests may have been dropped.
    pub(super) fn forget_declared(&mut self) {
        for segment in &mut self.segments {
            segment.forget_declared();
        }
    }

    pub(super) fn reopen_at_locator(
        &mut self,
        height: u32,
        locator: Vec<BlockHash>,
        settled: bool,
    ) {
        if let Some((&hash, tip)) = locator.first().zip(self.segments.last_mut()) {
            if tip.target_height.is_none() && tip.complete {
                if settled || tip.current_height <= height {
                    tip.current_height = height;
                    tip.current_tip_hash = hash;
                }
                tip.catchup_locator = Some(locator);
                self.reset_tip_segment();
            }
        }
    }

    pub(super) fn catchup_locator(&mut self, segment: usize) -> Option<&mut Vec<BlockHash>> {
        self.segments.get_mut(segment)?.catchup_locator.as_mut()
    }

    /// The segment being stored, when its next request would name its tip alone and that tip
    /// can be replaced: the tip segment, or one that asks from the `stored` tip. A peer that has
    /// replaced it answers from the fork only when the request carries the chain's locator.
    pub(super) fn unlocated(&mut self, stored: BlockHash) -> Option<&mut SegmentState> {
        self.segments.get_mut(self.next_to_store).filter(|s| {
            let key = RequestKey::Headers(s.current_tip_hash);
            !s.complete
                && s.catchup_locator.is_none()
                && (s.target_height.is_none() || s.current_tip_hash == stored)
                && self.requests.id(&key).is_none()
                && !self.requests.delayed(&key, RequestRoute::TipLocator)
        })
    }

    /// Whether a reply to `asked` that starts above `parent` starts at a fork below the tip its
    /// segment asked from.
    pub(super) fn starts_fork(&self, asked: &RequestKey, parent: BlockHash) -> bool {
        self.segments.iter().any(|s| {
            !s.complete
                && s.catchup_locator.is_some()
                && *asked == RequestKey::Headers(s.current_tip_hash)
                && s.current_tip_hash != parent
        })
    }

    /// Lets the segment that asked `key` take the chain's locator again for its next request.
    pub(super) fn forget_locator(&mut self, key: &RequestKey) {
        for s in &mut self.segments {
            if *key == RequestKey::Headers(s.current_tip_hash) {
                s.catchup_locator = None;
            }
        }
    }

    /// The locator that the segment asking `key` sends after its tip.
    pub(super) fn locator_below(&mut self, key: &RequestKey) -> Option<&mut Vec<BlockHash>> {
        let asks =
            |s: &&mut SegmentState| !s.complete && *key == RequestKey::Headers(s.current_tip_hash);
        self.segments.iter_mut().find(asks)?.catchup_locator.as_mut()
    }

    /// Moves the tip segment that asked `key` to `hash` at `height`, the last header of `fork`,
    /// unless it has left that fork for the chain's `tip` before.
    pub(super) fn follow_fork(
        &mut self,
        key: &RequestKey,
        fork: Fork,
        height: u32,
        hash: BlockHash,
        tip: BlockHash,
    ) -> bool {
        if self.left.as_ref().is_some_and(|(at, left)| *at == tip && left.contains(&fork.first)) {
            return false;
        }
        let tip = self.segments.iter_mut().find(|s| s.target_height.is_none() && !s.complete);
        let Some(tip) = tip.filter(|s| {
            s.buffered_headers.is_empty() && *key == RequestKey::Headers(s.current_tip_hash)
        }) else {
            return false;
        };
        (tip.current_height, tip.current_tip_hash) = (height, hash);
        tip.forget_declared();
        self.fork = Some(fork);
        true
    }

    /// Whether the tip segment, all its headers answered by the chain, leaves the fork it
    /// follows for the chain's `tip`: the chain does not hold the fork's last header, as it
    /// refused one, or it keeps `tip` over a window of them.
    pub(super) fn leaves_fork(
        &mut self,
        tip: BlockHash,
        holds: impl Fn(&BlockHash) -> bool,
    ) -> bool {
        let Some(fork) = &self.fork else {
            return false;
        };
        let open = self.segments.last().filter(|s| !s.complete && s.current_tip_hash != tip);
        let Some(segment) = open else {
            self.fork = None;
            return false;
        };
        if segment.current_height <= fork.parent.saturating_add(self.fork_window)
            && holds(&segment.current_tip_hash)
        {
            return false;
        }
        let (at, left) = self.left.get_or_insert_with(|| (tip, VecDeque::new()));
        if *at != tip {
            *at = tip;
            left.clear();
        }
        left.truncate(LEFT_FORKS - 1);
        left.push_front(fork.first);
        self.fork = None;
        true
    }

    /// Whether the segment being stored asks from `tip`.
    pub(super) fn continues(&self, tip: BlockHash) -> bool {
        self.segments.get(self.next_to_store).is_some_and(|s| s.current_tip_hash == tip)
    }

    /// Reset the tip segment for continued syncing after initial sync completes.
    /// This allows the pipeline to be reused for post-sync header updates.
    /// Returns true if the tip segment was reset, false if not found or not complete.
    pub fn reset_tip_segment(&mut self) -> bool {
        // Find the tip segment (target_height is None)
        for (idx, segment) in self.segments.iter_mut().enumerate() {
            if segment.target_height.is_none() && segment.complete {
                segment.complete = false;
                // Earlier segments may still be downloading, so the store cursor only moves back.
                self.next_to_store = self.next_to_store.min(idx);
                tracing::debug!(
                    "Reset tip segment {} at height {} for continued syncing",
                    segment.segment_id,
                    segment.current_height
                );
                return true;
            }
        }
        false
    }

    /// A non-complete tip segment re-declares its `getheaders` each tick, so another
    /// catch-up request would be redundant.
    pub fn tip_segment_has_pending_request(&self) -> bool {
        self.segments.iter().find(|s| s.target_height.is_none()).is_some_and(|s| !s.complete)
    }

    #[cfg(test)]
    pub(super) fn set_segments_for_test(&mut self, segments: Vec<SegmentState>) {
        self.segments = segments;
        self.next_to_store = 0;
        self.initialized = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dashcore::network::constants::NetworkExt;
    use dashcore::Network;

    use crate::bridge::headers::{
        header_to_consensus, headers_from_consensus, headers_to_consensus,
    };
    use crate::chain::checkpoints::CHECKPOINT_HEADERS;
    use crate::chain::Checkpoint;
    use crate::network::{MessageType, NetworkManager, SubCap};
    use crate::sync::block_headers::segment_state::SegmentState;
    use crate::test_utils::MockNetworkManager;
    use dashcore::network::message::NetworkMessage;
    use std::sync::Arc;

    fn create_test_checkpoint_manager(is_testnet: bool) -> &'static CheckpointManager {
        let network = if is_testnet {
            Network::Testnet
        } else {
            Network::Mainnet
        };
        CheckpointManager::for_network(network)
    }

    fn hash_of(header: &dash_consensus::Header) -> BlockHash {
        block_hash_from_base(&header.hash())
    }

    fn testnet_genesis_hash() -> BlockHash {
        Network::Testnet.known_genesis_block_hash()
    }

    async fn declared_locators(mock: &MockNetworkManager) -> Vec<BlockHash> {
        mock.sent_messages()
            .await
            .iter()
            .map(|msg| match msg {
                NetworkMessage::GetHeaders(request) => request.locator_hashes[0],
                other => panic!("Expected GetHeaders, got {other:?}"),
            })
            .collect()
    }

    #[test]
    fn test_pipeline_new() {
        let cm = create_test_checkpoint_manager(true);
        let pipeline = HeadersPipeline::new(cm);

        assert!(!pipeline.is_initialized());
        assert_eq!(pipeline.segment_count(), 0);
    }

    #[test]
    fn test_pipeline_init_testnet() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash());

        assert!(pipeline.is_initialized());
        // Should have segments: 0->500k, 500k->800k, 800k->1.1M, 1.1M->tip
        assert!(pipeline.segment_count() >= 3);
    }

    /// A finished segment ends at the hash the next one asks from; the locator is that one's.
    #[test]
    fn the_locator_below_a_request_is_an_open_segments() {
        let mut pipeline = HeadersPipeline::new(create_test_checkpoint_manager(true));
        pipeline.init(0, testnet_genesis_hash());
        let boundary = pipeline.segments[1].current_tip_hash;
        pipeline.segments[0].current_tip_hash = boundary;
        pipeline.segments[0].complete = true;
        for (segment, below) in pipeline.segments.iter_mut().zip([1, 2]) {
            segment.catchup_locator = Some(vec![BlockHash::dummy(below)]);
        }
        let locator = pipeline.locator_below(&RequestKey::Headers(boundary));
        assert_eq!(locator, Some(&mut vec![BlockHash::dummy(2)]));
    }

    #[test]
    fn test_pipeline_init_from_middle() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        // Start from checkpoint 500k
        let cp_500k = cm.last_checkpoint_before_height(500_000).unwrap();
        pipeline.init(500_000, *cp_500k.hash());

        // Should have fewer segments since we're starting from 500k
        assert!(pipeline.is_initialized());
        // Segments: 500k->800k, 800k->1.1M, 1.1M->tip
        assert!(pipeline.segment_count() >= 2);
    }

    /// A chain past the last compiled checkpoint syncs to its tip: the open tip segment
    /// follows the peer above the checkpoints, as on a client older than the chain.
    #[tokio::test]
    async fn sync_follows_the_chain_past_the_last_checkpoint() {
        let genesis = Header::dummy(0);
        let mut chain = vec![genesis];
        chain.extend(Header::dummy_chain(6_500, genesis.block_hash()));
        let chain = headers_to_consensus(&chain);
        let checkpoints = (1..=5).map(|i| {
            let height = i * 1_000;
            let first = height + 1 - CHECKPOINT_HEADERS;
            Checkpoint::new(height as u32, headers_from_consensus(&chain[first..=height])).unwrap()
        });
        let checkpoints = Box::leak(Box::new(CheckpointManager::new(checkpoints.collect())));
        let mut pipeline = HeadersPipeline::new(checkpoints);
        pipeline.init(0, genesis.block_hash());
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = pipeline
            .requests
            .subscribe(&network, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers))
            .await;

        // Answers each request as a node does: up to 2000 headers after the locator.
        let mut stored = 0;
        while !pipeline.is_complete() {
            pipeline.send_pending(&Default::default()).unwrap();
            let locators = declared_locators(&mock).await;
            mock.clear_sent().await;
            assert!(!locators.is_empty(), "sync stalled at {stored}");
            for locator in locators {
                let start = chain.iter().position(|h| hash_of(h) == locator).unwrap() + 1;
                let reply = &chain[start..chain.len().min(start + 2_000)];
                pipeline.receive_headers(reply, None).unwrap();
                pipeline.requests.cancel(&RequestKey::Headers(locator));
                for (height, headers, _) in pipeline.take_ready_to_store() {
                    assert_eq!(height, stored + 1);
                    stored += headers.len() as u32;
                }
            }
        }

        assert_eq!(stored, 6_500);
    }

    #[tokio::test]
    async fn test_pipeline_send_pending() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash());

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = pipeline
            .requests
            .subscribe(&network, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers))
            .await;

        let sent = pipeline.send_pending(&Default::default()).unwrap();

        assert_eq!(sent, ACTIVE_SEGMENT_WINDOW.min(pipeline.segment_count()));

        assert_eq!(
            declared_locators(&mock).await,
            pipeline.segments[..sent].iter().map(|s| s.current_tip_hash).collect::<Vec<_>>()
        );
        mock.clear_sent().await;

        if pipeline.segment_count() > ACTIVE_SEGMENT_WINDOW {
            pipeline.segments[0].complete = true;
            pipeline.next_to_store = 1;

            // A tick re-declares the whole window, but only the segment exposed by
            // draining the head has a new request.
            assert_eq!(pipeline.send_pending(&Default::default()).unwrap(), 1);
            assert!(declared_locators(&mock)
                .await
                .contains(&pipeline.segments[ACTIVE_SEGMENT_WINDOW].current_tip_hash));
        }
    }

    #[test]
    fn test_pipeline_is_complete_initially() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash());

        assert!(!pipeline.is_complete());
    }

    #[test]
    fn test_take_ready_to_store_empty() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash());

        let ready = pipeline.take_ready_to_store();
        assert!(ready.is_empty());
    }

    #[test]
    fn test_completed_tip_segment_accepts_unsolicited_post_sync_headers() {
        // After initial sync completes, peers may push new block headers without
        // us requesting them. The completed tip segment should accept these
        // unsolicited headers by marking them as in-flight before processing.
        let tip_hash = BlockHash::dummy(99);

        let mut tip_seg = SegmentState::new(0, 1000, tip_hash, None, None);
        tip_seg.complete = true;
        tip_seg.current_height = 1000;
        tip_seg.current_tip_hash = tip_hash;

        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;
        pipeline.segments = vec![tip_seg];

        // Simulate an unsolicited header arriving from a peer (no in-flight request)
        let mut header = Header::dummy(1);
        header.prev_blockhash = tip_hash;

        let matched = pipeline.receive_headers(&[header_to_consensus(&header)], None).unwrap();
        assert_eq!(matched, Some(0), "Tip segment should accept unsolicited post-sync headers");

        assert!(!pipeline.segments[0].complete, "Tip segment should be reset to non-complete");
        assert_eq!(pipeline.segments[0].buffered_headers.len(), 1);
        assert_eq!(pipeline.segments[0].current_height, 1001);
    }

    #[test]
    fn test_completed_tip_accepts_unsolicited_header_batch() {
        let tip_hash = BlockHash::dummy(99);
        let mut tip = SegmentState::new(0, 1000, tip_hash, None, None);
        tip.complete = true;

        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;
        pipeline.next_to_store = 1;
        pipeline.segments = vec![tip];

        let headers = headers_to_consensus(&Header::dummy_chain(2, tip_hash));
        let matched = pipeline.receive_headers(&headers, None).unwrap();

        assert_eq!(matched, Some(0));
        assert!(!pipeline.segments[0].complete);
        assert_eq!(pipeline.segments[0].current_tip_hash, hash_of(&headers[1]));
        assert_eq!(pipeline.segments[0].current_height, 1002);
        assert_eq!(pipeline.segments[0].buffered_headers, headers);
        assert_eq!(pipeline.next_to_store, 0);
        assert_eq!(pipeline.take_ready_to_store(), vec![(1001, headers.clone(), vec![])]);

        // The next batch starts above the stored one, not at the segment start.
        pipeline.mark_tip_complete();
        let next = headers_to_consensus(&Header::dummy_chain(1, hash_of(&headers[1])));
        assert_eq!(pipeline.receive_headers(&next, None).unwrap(), Some(0));
        assert_eq!(pipeline.take_ready_to_store(), vec![(1003, next, vec![])]);
    }

    #[tokio::test]
    async fn test_reopened_tip_does_not_strand_unfinished_segments() {
        let chain = headers_to_consensus(&Header::dummy_chain(6, BlockHash::dummy(0)));
        let checkpoint_hash = hash_of(&chain[3]);

        for reopen_with_header in [true, false] {
            let cm = create_test_checkpoint_manager(true);
            let mut pipeline = HeadersPipeline::new(cm);
            pipeline.set_segments_for_test(vec![
                SegmentState::new(0, 0, BlockHash::dummy(0), Some(4), Some(checkpoint_hash)),
                SegmentState::new(1, 4, checkpoint_hash, None, None),
            ]);

            // Segment 0 is half downloaded while the tip segment already reached the peer's tip.
            assert_eq!(pipeline.receive_headers(&chain[..2], None).unwrap(), Some(0));
            assert_eq!(pipeline.receive_headers(&chain[4..5], None).unwrap(), Some(1));
            assert_eq!(pipeline.receive_headers(&[], None).unwrap(), Some(1));
            assert!(pipeline.is_tip_complete());

            let tip_end = if reopen_with_header {
                assert_eq!(pipeline.receive_headers(&chain[5..], None).unwrap(), Some(1));
                6
            } else {
                assert!(pipeline.reset_tip_segment());
                5
            };

            let mock = Arc::new(MockNetworkManager::new());
            let network: Arc<dyn NetworkManager> = mock.clone();
            let _sub = pipeline
                .requests
                .subscribe(
                    &network,
                    &[MessageType::Headers],
                    SubCap::for_kind(MessageType::Headers),
                )
                .await;
            pipeline.send_pending(&Default::default()).unwrap();
            assert!(
                declared_locators(&mock).await.contains(&hash_of(&chain[1])),
                "unfinished segment 0 stopped requesting its headers"
            );

            assert_eq!(pipeline.receive_headers(&chain[2..4], None).unwrap(), Some(0));
            assert_eq!(
                pipeline.take_ready_to_store(),
                vec![(1, chain[..4].to_vec(), vec![]), (5, chain[4..tip_end].to_vec(), vec![])]
            );
        }
    }

    #[tokio::test]
    async fn test_draining_active_window_exposes_next_segment_for_refill() {
        let mut segments = Vec::new();
        for id in 0..ACTIVE_SEGMENT_WINDOW {
            let start_hash = BlockHash::dummy(id as u32);
            let mut segment =
                SegmentState::new(id, id as u32, start_hash, Some(id as u32 + 1), None);
            segment.complete = true;
            segment.buffered_headers.push(header_to_consensus(&Header::dummy(id as u32)));
            segments.push(segment);
        }
        segments.push(SegmentState::new(
            ACTIVE_SEGMENT_WINDOW,
            ACTIVE_SEGMENT_WINDOW as u32,
            BlockHash::dummy(ACTIVE_SEGMENT_WINDOW as u32),
            None,
            None,
        ));

        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.set_segments_for_test(segments);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let _sub = pipeline
            .requests
            .subscribe(&network, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers))
            .await;

        assert_eq!(pipeline.send_pending(&Default::default()).unwrap(), 0);
        assert_eq!(pipeline.take_ready_to_store().len(), ACTIVE_SEGMENT_WINDOW);
        assert_eq!(pipeline.next_to_store, ACTIVE_SEGMENT_WINDOW);
        assert_eq!(pipeline.send_pending(&Default::default()).unwrap(), 1);

        assert_eq!(
            declared_locators(&mock).await,
            vec![BlockHash::dummy(ACTIVE_SEGMENT_WINDOW as u32)],
            "newly exposed segment was not requested"
        );

        // Re-declaring an unanswered request is not new. After an empty reply, the same
        // locator is a new request again.
        assert_eq!(pipeline.send_pending(&Default::default()).unwrap(), 0);
        assert_eq!(pipeline.receive_headers(&[], None).unwrap(), Some(ACTIVE_SEGMENT_WINDOW));
        assert!(pipeline.reset_tip_segment());
        assert_eq!(pipeline.send_pending(&Default::default()).unwrap(), 1);
    }

    #[test]
    fn test_completed_segment_does_not_steal_next_segment_headers() {
        // Create two segments which share the checkpoint hash boundary.
        // - Segment 0: height 0 -> target 100
        // - Segment 1: height 100 -> target 200
        let shared_hash = BlockHash::dummy(42);

        let mut segment_0 =
            SegmentState::new(0, 0, BlockHash::dummy(0), Some(100), Some(shared_hash));
        // Mark segment 0 as complete at the checkpoint — its current_tip_hash is the shared hash
        segment_0.complete = true;
        segment_0.current_height = 100;
        segment_0.current_tip_hash = shared_hash;

        let segment_1 = SegmentState::new(1, 100, shared_hash, Some(200), None);

        // Build a pipeline with these two segments
        let checkpoint_manager = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(checkpoint_manager);
        pipeline.initialized = true;
        pipeline.segments = vec![segment_0, segment_1];

        // Create a header whose prev_blockhash is the shared hash
        let mut header = Header::dummy(1);
        header.prev_blockhash = shared_hash;

        // Route headers should go to segment 1, not the completed segment 0
        let matched = pipeline.receive_headers(&[header_to_consensus(&header)], None).unwrap();
        assert_eq!(matched, Some(1), "Headers should route to segment 1, not completed segment 0");

        // Segment 0 should still have no extra buffered headers
        assert!(pipeline.segments[0].buffered_headers.is_empty());
        // Segment 1 should have the header
        assert_eq!(pipeline.segments[1].buffered_headers.len(), 1);
    }

    #[test]
    fn test_duplicate_headers_from_another_peer_are_ignored() {
        let tip_hash = BlockHash::dummy(50);

        let mut tip_seg = SegmentState::new(0, 1000, tip_hash, None, None);
        tip_seg.current_height = 1001;
        // Simulate that we already received a header and advanced the tip
        let mut first_header = Header::dummy(1);
        first_header.prev_blockhash = tip_hash;
        let new_tip_hash = first_header.block_hash();
        tip_seg.current_tip_hash = new_tip_hash;

        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;
        pipeline.segments = vec![tip_seg];

        // Another peer sends the same header (prev_blockhash is old tip, first
        // header hash matches the segment's current tip)
        let matched =
            pipeline.receive_headers(&[header_to_consensus(&first_header)], None).unwrap();
        assert_eq!(matched, None, "Duplicate headers should be silently ignored");
        assert!(pipeline.segments[0].buffered_headers.is_empty());
    }

    /// A segment's ancestors are the checkpoint it starts at, if it starts at
    /// one, followed by the last headers it buffered.
    #[test]
    fn test_segment_ancestors() {
        let cm = create_test_checkpoint_manager(true);
        let checkpoint = cm.checkpoints().next().unwrap();
        let segment = |id, start_height, start_hash| {
            let buffered = headers_to_consensus(&Header::dummy_chain(30, start_hash));
            let mut segment = SegmentState::new(id, start_height, start_hash, None, None);
            segment.current_height = start_height + 30;
            segment.current_tip_hash = hash_of(&buffered[29]);
            segment.buffered_headers = buffered;
            segment
        };
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;
        pipeline.segments = vec![
            segment(0, checkpoint.height(), *checkpoint.hash()),
            // Above the checkpoint, so it must not take its headers.
            segment(1, checkpoint.height() + 100, BlockHash::dummy(10)),
        ];
        let recent = |segment: &SegmentState| -> Vec<Header> {
            segment.buffered_headers[6..].iter().map(|h| header_from_base(h.raw())).collect()
        };

        let at_checkpoint = &pipeline.segments[0];
        let mut expected: Vec<Header> =
            checkpoint.headers().iter().map(|header| *header.header()).collect();
        expected.extend(recent(at_checkpoint));
        assert_eq!(
            pipeline.segment_ancestors(&at_checkpoint.current_tip_hash),
            Some((checkpoint.height() + 30, expected))
        );

        let off_checkpoint = &pipeline.segments[1];
        assert_eq!(
            pipeline.segment_ancestors(&off_checkpoint.current_tip_hash),
            Some((checkpoint.height() + 130, recent(off_checkpoint)))
        );

        assert_eq!(pipeline.segment_ancestors(&BlockHash::dummy(999)), None);
    }

    #[test]
    fn test_disconnect_preserves_segment_chain_state() {
        let shared_hash = BlockHash::dummy(42);

        let mut completed =
            SegmentState::new(0, 0, BlockHash::dummy(0), Some(100), Some(shared_hash));
        completed.complete = true;
        completed.current_height = 100;
        completed.current_tip_hash = shared_hash;
        let mut completed_header = Header::dummy(1);
        completed_header.prev_blockhash = BlockHash::dummy(0);
        completed.buffered_headers.push(header_to_consensus(&completed_header));

        let mut mid = SegmentState::new(1, 100, shared_hash, Some(200), None);
        let mut mid_header = Header::dummy(2);
        mid_header.prev_blockhash = shared_hash;
        mid.receive_headers(&[header_to_consensus(&mid_header)]).unwrap();
        let mid_preserved_tip = mid.current_tip_hash;
        let mid_preserved_height = mid.current_height;
        let mid_preserved_buffered = mid.buffered_headers.len();

        let tip_hash = BlockHash::dummy(99);
        let tip = SegmentState::new(2, 500, tip_hash, None, None);

        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;
        pipeline.next_to_store = 0;
        pipeline.segments = vec![completed, mid, tip];

        assert!(pipeline.is_initialized());
        assert_eq!(pipeline.next_to_store, 0);

        // Completed segment keeps its buffer and complete flag.
        assert!(pipeline.segments[0].complete);
        assert_eq!(pipeline.segments[0].buffered_headers.len(), 1);
        assert_eq!(pipeline.segments[0].current_tip_hash, shared_hash);

        assert_eq!(pipeline.segments[1].current_tip_hash, mid_preserved_tip);
        assert_eq!(pipeline.segments[1].current_height, mid_preserved_height);
        assert_eq!(pipeline.segments[1].buffered_headers.len(), mid_preserved_buffered);
        assert!(!pipeline.segments[1].complete);
        // can_send returns true so a fresh GetHeaders can resume from preserved tip.
        assert!(pipeline.segments[1].can_send());

        assert_eq!(pipeline.segments[2].current_tip_hash, tip_hash);
        assert!(pipeline.segments[2].can_send());
    }

    #[test]
    fn test_tip_complete_lifecycle() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);
        pipeline.initialized = true;

        // No tip segment → not complete
        let checkpoint_seg = SegmentState::new(0, 0, BlockHash::dummy(0), Some(100), None);
        pipeline.segments = vec![checkpoint_seg];
        assert!(!pipeline.is_tip_complete());

        // Add a complete tip segment
        let mut tip_seg = SegmentState::new(1, 500, BlockHash::dummy(77), None, None);
        tip_seg.complete = true;
        pipeline.segments.push(tip_seg);
        assert!(pipeline.is_tip_complete());

        // mark_tip_complete is a no-op when already complete
        pipeline.mark_tip_complete();
        assert!(pipeline.is_tip_complete());

        // Simulate receive_headers resetting the tip segment
        pipeline.segments[1].complete = false;
        assert!(!pipeline.is_tip_complete());

        // mark_tip_complete restores the state after storing headers
        pipeline.mark_tip_complete();
        assert!(pipeline.is_tip_complete());
    }
}
