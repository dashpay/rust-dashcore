//! Headers pipeline for parallel downloads across checkpoint-defined segments.
//!
//! Uses checkpoints to create independent download segments that can be
//! downloaded in parallel from multiple peers. Each segment tracks its own
//! progress and buffers headers until ready for ordered storage.

use dashcore::block::Header;
use dashcore::pow::DGW_PAST_BLOCKS;
use dashcore::BlockHash;
use std::mem;
use std::sync::Arc;

use crate::chain::CheckpointManager;
use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::sync::block_headers::segment_state::SegmentState;
use crate::types::HashedBlockHeader;

/// Keep enough checkpoint segments active to saturate decompression while bounding buffered data.
pub(super) const ACTIVE_SEGMENT_WINDOW: usize = 8;

/// Pipeline for parallel header downloads across checkpoint-defined segments.
///
/// Divides the blockchain into segments based on checkpoints and downloads
/// them in parallel. Headers are buffered and stored in order to maintain
/// chain consistency.
pub struct HeadersPipeline {
    /// Download segments (ordered by height).
    segments: Vec<SegmentState>,
    /// Index of the next segment to store (all previous must be complete).
    next_to_store: usize,
    /// Checkpoint manager reference.
    checkpoint_manager: &'static CheckpointManager,
    /// Whether the pipeline has been initialized.
    initialized: bool,
    /// Segments syncing below the stored headers, highest first, each stored whole
    /// once it and the ones above it are.
    below: Vec<SegmentState>,
    /// Whether [`Self::send_pending`] leaves out the tip segment.
    tip_paused: bool,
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
            segments: Vec::new(),
            next_to_store: 0,
            checkpoint_manager,
            initialized: false,
            below: Vec::new(),
            tip_paused: false,
        }
    }

    /// Initialize the pipeline for downloading from `current_height`, with a segment ending at
    /// every checkpoint above it. Peers do not decide which checkpoints are checked.
    /// `ancestors` are the stored hashes below `current_hash` its locator also carries.
    pub fn init(
        &mut self,
        current_height: u32,
        current_hash: BlockHash,
        ancestors: Vec<BlockHash>,
    ) {
        self.segments.clear();
        self.next_to_store = 0;
        self.initialized = true;
        self.below.clear();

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
        if let Some(first) = self.segments.first_mut() {
            first.ancestors = ancestors;
        }

        tracing::info!(
            "HeadersPipeline initialized with {} segments from height {}",
            self.segments.len(),
            current_height
        );
    }

    /// Download `(start_height, end_height]` below the stored headers and the segments
    /// already added, the block at `end_height` being `end_hash`.
    pub(super) fn sync_below(
        &mut self,
        start_height: u32,
        start_hash: BlockHash,
        end_height: u32,
        end_hash: BlockHash,
    ) {
        let mut segment = SegmentState::new(
            self.segments.len() + self.below.len(),
            start_height,
            start_hash,
            Some(end_height),
            Some(end_hash),
        );
        segment.complete = start_height == end_height;
        self.below.push(segment);
    }

    /// Whether a [`Self::sync_below`] segment is still to be stored.
    pub(super) fn is_syncing_below(&self) -> bool {
        !self.below.is_empty()
    }

    /// Headers of the highest [`Self::sync_below`] segment, once complete.
    pub(super) fn take_below(&mut self) -> Option<Vec<HashedBlockHeader>> {
        if !self.below.first()?.complete {
            return None;
        }
        Some(self.below.remove(0).buffered_headers)
    }

    /// Drop the [`Self::sync_below`] segments, to sync below again from scratch.
    pub(super) fn clear_below(&mut self) {
        self.below.clear();
    }

    /// Declare the `getheaders` of the highest [`Self::sync_below`] segments still downloading.
    pub(super) async fn send_below(&mut self, network: &Arc<dyn NetworkManager>) {
        for below in
            self.below.iter_mut().take(ACTIVE_SEGMENT_WINDOW).filter(|below| below.can_send())
        {
            below.send_request(network).await;
        }
    }

    /// Get the number of segments in the pipeline.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Declare each non-complete segment's `getheaders`. Safe to call freely since the
    /// broker de-duplicates. Returns the number of segments with a new request.
    pub async fn send_pending(&mut self, network: &Arc<dyn NetworkManager>) -> SyncResult<usize> {
        let mut sent = 0;
        let window_end = (self.next_to_store + ACTIVE_SEGMENT_WINDOW).min(self.segments.len());
        for segment in &mut self.segments[self.next_to_store..window_end] {
            // Skip completed segments
            if !segment.can_send() || (self.tip_paused && segment.target_height.is_none()) {
                continue;
            }
            if segment.send_request(network).await {
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Try to match incoming headers to the correct segment.
    /// Returns the segment index if matched, or None if headers don't belong to any segment.
    /// Returns an error if checkpoint validation fails.
    pub fn receive_headers(&mut self, headers: &[HashedBlockHeader]) -> SyncResult<Option<usize>> {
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

        let prev_hash = headers[0].header().prev_blockhash;

        if let Some(below) =
            self.below.iter_mut().find(|below| !below.complete && below.matches(&prev_hash))
        {
            below.receive_headers(headers)?;
            return Ok(Some(below.segment_id));
        }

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
                segment.receive_headers(headers)?;
                return Ok(Some(segment.segment_id));
            }
        }

        // Check if these are duplicate headers from another peer. The first
        // header's hash matches a segment's current tip, meaning we already have it.
        let first_hash = *headers[0].hash();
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
            .chain(recent)
            .map(|header| *header.header())
            .collect();
        Some((segment.current_height, ancestors))
    }

    /// Get segments that are ready to store (complete and in order).
    /// Returns tuples of (start_height, headers).
    pub fn take_ready_to_store(&mut self) -> Vec<(u32, Vec<HashedBlockHeader>)> {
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
                ready.push((start_height, headers));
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

    /// Whether all segments above the stored headers are complete. The segments below
    /// do not count, so syncing below never holds back the sync to the tip.
    pub fn is_complete(&self) -> bool {
        self.segments.iter().all(|s| s.complete && s.buffered_headers.is_empty())
    }

    /// Get the total number of buffered headers across all segments.
    pub fn total_buffered(&self) -> u32 {
        self.segments.iter().chain(&self.below).map(|s| s.buffered_headers.len() as u32).sum()
    }

    /// Locator of the non-complete tip segment, used to key an empty `headers` response.
    pub(super) fn active_tip_locator(&self) -> Option<BlockHash> {
        self.segments
            .iter()
            .find(|s| !s.complete && s.target_height.is_none())
            .map(|s| s.current_tip_hash)
    }

    /// Sets the stored hashes the tip segment's locator carries below its tip.
    pub(super) fn set_tip_ancestors(&mut self, ancestors: Vec<BlockHash>) {
        if let Some(tip) = self.segments.iter_mut().find(|s| s.target_height.is_none()) {
            tip.ancestors = ancestors;
        }
    }

    /// Last header the tip segment received.
    pub(super) fn tip_hash(&self) -> Option<BlockHash> {
        self.segments.iter().find(|s| s.target_height.is_none()).map(|s| s.current_tip_hash)
    }

    /// Stops or resumes declaring the tip segment's `getheaders`. Returns whether it was stopped.
    pub(super) fn pause_tip(&mut self, paused: bool) -> bool {
        mem::replace(&mut self.tip_paused, paused)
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
        for segment in self.segments.iter_mut().chain(&mut self.below) {
            segment.forget_declared();
        }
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

    use crate::sync::block_headers::segment_state::SegmentState;
    use crate::test_utils::MockNetworkManager;
    use dashcore::network::message::NetworkMessage;

    fn create_test_checkpoint_manager(is_testnet: bool) -> &'static CheckpointManager {
        let network = if is_testnet {
            Network::Testnet
        } else {
            Network::Mainnet
        };
        CheckpointManager::for_network(network)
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

        pipeline.init(0, testnet_genesis_hash(), vec![]);

        assert!(pipeline.is_initialized());
        // Should have segments: 0->500k, 500k->800k, 800k->1.1M, 1.1M->tip
        assert!(pipeline.segment_count() >= 3);
    }

    #[test]
    fn test_pipeline_init_from_middle() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        // Start from checkpoint 500k
        let cp_500k = cm.last_checkpoint_before_height(500_000).unwrap();
        pipeline.init(500_000, *cp_500k.hash(), vec![]);

        // Should have fewer segments since we're starting from 500k
        assert!(pipeline.is_initialized());
        // Segments: 500k->800k, 800k->1.1M, 1.1M->tip
        assert!(pipeline.segment_count() >= 2);
    }

    #[tokio::test]
    async fn test_pipeline_send_pending() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash(), vec![]);

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let sent = pipeline.send_pending(&network).await.unwrap();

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
            assert_eq!(pipeline.send_pending(&network).await.unwrap(), 1);
            assert!(declared_locators(&mock)
                .await
                .contains(&pipeline.segments[ACTIVE_SEGMENT_WINDOW].current_tip_hash));
        }
    }

    /// While the headers after the tip wait, the segments up to the last checkpoint go on.
    #[tokio::test]
    async fn a_paused_tip_does_not_hold_up_the_other_segments() {
        let mut pipeline = HeadersPipeline::new(create_test_checkpoint_manager(true));
        pipeline.init(0, testnet_genesis_hash(), vec![]);
        pipeline.next_to_store = pipeline.segment_count() - 2;
        let last_two =
            [&pipeline.segments[pipeline.next_to_store], pipeline.segments.last().unwrap()]
                .map(|segment| segment.current_tip_hash);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        pipeline.pause_tip(true);
        pipeline.send_pending(&network).await.unwrap();
        assert_eq!(declared_locators(&mock).await, last_two[..1]);
        mock.clear_sent().await;

        pipeline.pause_tip(false);
        pipeline.send_pending(&network).await.unwrap();
        assert_eq!(declared_locators(&mock).await, last_two[1..], "the other one is in play");
    }

    #[test]
    fn test_pipeline_is_complete_initially() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash(), vec![]);

        assert!(!pipeline.is_complete());
    }

    #[test]
    fn test_take_ready_to_store_empty() {
        let cm = create_test_checkpoint_manager(true);
        let mut pipeline = HeadersPipeline::new(cm);

        pipeline.init(0, testnet_genesis_hash(), vec![]);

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

        let matched = pipeline.receive_headers(&[header.into()]).unwrap();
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

        let headers = Header::dummy_chain(2, tip_hash)
            .into_iter()
            .map(HashedBlockHeader::from)
            .collect::<Vec<_>>();
        let matched = pipeline.receive_headers(&headers).unwrap();

        assert_eq!(matched, Some(0));
        assert!(!pipeline.segments[0].complete);
        assert_eq!(pipeline.segments[0].current_tip_hash, *headers[1].hash());
        assert_eq!(pipeline.segments[0].current_height, 1002);
        assert_eq!(pipeline.segments[0].buffered_headers, headers);
        assert_eq!(pipeline.next_to_store, 0);
        assert_eq!(pipeline.take_ready_to_store(), vec![(1001, headers.clone())]);

        // The next batch starts above the stored one, not at the segment start.
        pipeline.mark_tip_complete();
        let next: Vec<HashedBlockHeader> = Header::dummy_chain(1, *headers[1].hash())
            .iter()
            .map(HashedBlockHeader::from)
            .collect();
        assert_eq!(pipeline.receive_headers(&next).unwrap(), Some(0));
        assert_eq!(pipeline.take_ready_to_store(), vec![(1003, next)]);
    }

    #[tokio::test]
    async fn test_reopened_tip_does_not_strand_unfinished_segments() {
        let chain = Header::dummy_chain(6, BlockHash::dummy(0))
            .into_iter()
            .map(HashedBlockHeader::from)
            .collect::<Vec<_>>();
        let checkpoint_hash = *chain[3].hash();

        for reopen_with_header in [true, false] {
            let cm = create_test_checkpoint_manager(true);
            let mut pipeline = HeadersPipeline::new(cm);
            pipeline.set_segments_for_test(vec![
                SegmentState::new(0, 0, BlockHash::dummy(0), Some(4), Some(checkpoint_hash)),
                SegmentState::new(1, 4, checkpoint_hash, None, None),
            ]);

            // Segment 0 is half downloaded while the tip segment already reached the peer's tip.
            assert_eq!(pipeline.receive_headers(&chain[..2]).unwrap(), Some(0));
            assert_eq!(pipeline.receive_headers(&chain[4..5]).unwrap(), Some(1));
            assert_eq!(pipeline.receive_headers(&[]).unwrap(), Some(1));
            assert!(pipeline.is_tip_complete());

            let tip_end = if reopen_with_header {
                assert_eq!(pipeline.receive_headers(&chain[5..]).unwrap(), Some(1));
                6
            } else {
                assert!(pipeline.reset_tip_segment());
                5
            };

            let mock = Arc::new(MockNetworkManager::new());
            let network: Arc<dyn NetworkManager> = mock.clone();
            pipeline.send_pending(&network).await.unwrap();
            assert!(
                declared_locators(&mock).await.contains(chain[1].hash()),
                "unfinished segment 0 stopped requesting its headers"
            );

            assert_eq!(pipeline.receive_headers(&chain[2..4]).unwrap(), Some(0));
            assert_eq!(
                pipeline.take_ready_to_store(),
                vec![(1, chain[..4].to_vec()), (5, chain[4..tip_end].to_vec())]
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
            segment.buffered_headers.push(Header::dummy(id as u32).into());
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

        assert_eq!(pipeline.send_pending(&network).await.unwrap(), 0);
        assert_eq!(pipeline.take_ready_to_store().len(), ACTIVE_SEGMENT_WINDOW);
        assert_eq!(pipeline.next_to_store, ACTIVE_SEGMENT_WINDOW);
        assert_eq!(pipeline.send_pending(&network).await.unwrap(), 1);

        assert_eq!(
            declared_locators(&mock).await,
            vec![BlockHash::dummy(ACTIVE_SEGMENT_WINDOW as u32)],
            "newly exposed segment was not requested"
        );

        // Re-declaring an unanswered request is not new. After an empty reply, the same
        // locator is a new request again.
        assert_eq!(pipeline.send_pending(&network).await.unwrap(), 0);
        assert_eq!(pipeline.receive_headers(&[]).unwrap(), Some(ACTIVE_SEGMENT_WINDOW));
        assert!(pipeline.reset_tip_segment());
        assert_eq!(pipeline.send_pending(&network).await.unwrap(), 1);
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
        let matched = pipeline.receive_headers(&[header.into()]).unwrap();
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
        let matched = pipeline.receive_headers(&[first_header.into()]).unwrap();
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
            let buffered: Vec<HashedBlockHeader> =
                Header::dummy_chain(30, start_hash).iter().map(HashedBlockHeader::from).collect();
            let mut segment = SegmentState::new(id, start_height, start_hash, None, None);
            segment.current_height = start_height + 30;
            segment.current_tip_hash = *buffered[29].hash();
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
            segment.buffered_headers[6..].iter().map(|header| *header.header()).collect()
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
        completed.buffered_headers.push(HashedBlockHeader::from(completed_header));

        let mut mid = SegmentState::new(1, 100, shared_hash, Some(200), None);
        let mut mid_header = Header::dummy(2);
        mid_header.prev_blockhash = shared_hash;
        mid.receive_headers(&[mid_header.into()]).unwrap();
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
