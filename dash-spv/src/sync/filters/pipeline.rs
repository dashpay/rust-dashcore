//! CFilters pipeline implementation.
//!
//! Handles pipelined download of compact block filters (BIP 157/158).
//!
//! Filters are buffered in a HashMap<FilterMatchKey, BlockFilter> until the entire batch
//! is complete, enabling batch verification and direct wallet matching.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use dashcore::bip158::BlockFilter;
use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::message_filter::GetCFilters;
use dashcore::BlockHash;
use tokio::sync::RwLock;
use tokio::time::Instant;

use crate::error::SyncResult;
use crate::network::{BlockRequest, NetworkManager, SendRequest};
use crate::storage::{BlockHeaderStorage, FilterHeaderStorage};
use crate::sync::filters::batch::FiltersBatch;
use crate::sync::filters::batch_tracker::BatchTracker;
use crate::sync::filters::util::get_prev_filter_header;
use crate::validation::BlockElements;

/// Batch size for filter requests.
const FILTER_BATCH_SIZE: u32 = 1000;
/// How many disputed blocks are requested at once.
const MAX_BLOCKS_AT_ONCE: usize = 32;
/// How many bytes are kept to find the peers to blame, their filters until the blocks come and what
/// the blocks show after. A dispute beyond that is settled all the same, only without blame, and its
/// block is fetched again if a filter that matches the filter header comes later.
const MAX_EVIDENCE_BYTES: usize = 8 << 20;
/// How long to wait for a disputed block that is requested, before it counts as lost.
const BLOCK_WAIT: Duration = Duration::from_secs(10);

/// Pipeline for downloading compact block filters.
#[derive(Debug)]
pub(super) struct FiltersPipeline {
    /// Tracks individual filter receipts per wanted batch (start_height -> tracker).
    batch_trackers: BTreeMap<u32, BatchTracker>,
    /// Stop hash per wanted batch whose request is registered, so re-declaring each tick doesn't
    /// re-read storage.
    batch_stops: HashMap<u32, BlockHash>,
    /// The filter header below each wanted batch that has received a filter, and those of its
    /// filters.
    expected: HashMap<u32, Vec<FilterHeader>>,
    /// Stored header heights by hash for every wanted batch that has received a filter.
    block_heights: HashMap<BlockHash, u32>,
    /// Blocks with a disputed filter. The batches they are in wait for them.
    disputes: BTreeMap<u32, BlockHash>,
    /// When the disputed blocks were requested.
    asked: HashMap<BlockHash, Instant>,
    /// Completed filter batches.
    completed_batches: BTreeSet<FiltersBatch>,
    /// Target height for sync.
    target_height: u32,
    /// Total filters received.
    filters_received: u32,
    /// Highest filter height received.
    highest_received: u32,
    /// Heights of the batches requested before the last [`Self::reset`], by stop hash. Their
    /// replies can still be arriving.
    draining: HashMap<BlockHash, RangeInclusive<u32>>,
}

impl Default for FiltersPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl FiltersPipeline {
    /// Create a new CFilters pipeline.
    pub(super) fn new() -> Self {
        Self {
            batch_trackers: BTreeMap::new(),
            batch_stops: HashMap::new(),
            expected: HashMap::new(),
            block_heights: HashMap::new(),
            disputes: BTreeMap::new(),
            asked: HashMap::new(),
            completed_batches: BTreeSet::new(),
            target_height: 0,
            filters_received: 0,
            highest_received: 0,
            draining: HashMap::new(),
        }
    }

    /// Returns true if the pipeline has no work left.
    pub(super) fn is_idle(&self) -> bool {
        self.batch_trackers.is_empty()
    }

    /// Take completed batches with their buffered filter data for processing.
    pub(super) fn take_completed_batches(&mut self) -> BTreeSet<FiltersBatch> {
        std::mem::take(&mut self.completed_batches)
    }

    /// Initialize the pipeline for a sync range.
    pub(super) fn init(&mut self, start_height: u32, target_height: u32) {
        self.batch_trackers.clear();
        self.batch_stops.clear();
        self.expected.clear();
        self.block_heights.clear();
        self.completed_batches.clear();
        self.target_height = target_height;
        self.highest_received = start_height.saturating_sub(1);
        self.filters_received = 0;

        let mut current = start_height;
        while current <= target_height {
            let batch_end = (current + FILTER_BATCH_SIZE - 1).min(target_height);
            self.batch_trackers.insert(current, self.tracker(current, batch_end));
            current = batch_end + 1;
        }
    }

    /// Wants `batch` again, whose filters were no use.
    pub(super) fn retry(&mut self, batch: &FiltersBatch) {
        let tracker = self.tracker(batch.start_height(), batch.end_height());
        self.batch_trackers.insert(batch.start_height(), tracker);
    }

    /// Drops every wanted batch, so a rescan can start a new range. Requested batches drain:
    /// their keys stay registered until their stop filter arrives, since a filter of their reply
    /// would settle a new request with the same stop hash.
    pub(super) fn reset(&mut self) {
        for (start, stop) in self.batch_stops.drain() {
            if let Some(tracker) = self.batch_trackers.get(&start) {
                self.draining.insert(stop, start..=tracker.end_height());
            }
        }
        *self = Self {
            draining: mem::take(&mut self.draining),
            ..Self::new()
        };
    }

    /// Returns whether `block_hash` ends the reply to a draining batch, and stops waiting for it.
    pub(super) fn finish_draining(&mut self, block_hash: &BlockHash) -> bool {
        self.draining.remove(block_hash).is_some()
    }

    /// Drops the cached stop `stop` after its request was released, so a rescan does not wait
    /// for its reply. The next [`Self::send_pending`] reads the stop again.
    pub(super) fn forget_stop(&mut self, stop: &BlockHash) {
        self.batch_stops.retain(|_, cached| cached != stop);
    }

    /// Extend the target height without resetting pipeline state.
    pub(super) fn extend_target(&mut self, new_target: u32) {
        if new_target <= self.target_height {
            return;
        }

        let old_target = self.target_height;
        self.target_height = new_target;

        let mut current = old_target + 1;
        while current <= new_target {
            let batch_end = (current + FILTER_BATCH_SIZE - 1).min(new_target);
            self.batch_trackers.insert(current, self.tracker(current, batch_end));
            current = batch_end + 1;
        }
    }

    /// Declare every wanted batch to the network manager. Batches whose stop header
    /// isn't stored yet, or that overlap a draining batch, are skipped and retried next tick.
    /// The network layer matches a `cfilter` to its request by stop hash only, so neither reply
    /// may deliver the other's stop.
    pub(super) async fn send_pending(
        &mut self,
        network: &Arc<dyn NetworkManager>,
        storage: &impl BlockHeaderStorage,
    ) -> SyncResult<usize> {
        if self.batch_trackers.is_empty() {
            return Ok(0);
        }

        // Draining ranges sorted by start, and the highest end of each prefix. The ranges of two
        // rescans can overlap, so the end of the last range alone is not enough.
        let mut draining: Vec<(u32, u32)> =
            self.draining.values().map(|range| (*range.start(), *range.end())).collect();
        draining.sort_unstable();
        let max_ends: Vec<u32> = draining
            .iter()
            .scan(0, |max_end, &(_, end)| {
                *max_end = end.max(*max_end);
                Some(*max_end)
            })
            .collect();
        let overlaps_draining = |start: u32, end: u32| {
            let below = draining.partition_point(|&(old_start, _)| old_start <= end);
            below > 0 && max_ends[below - 1] >= start
        };
        let uncached: Vec<(u32, u32)> = self
            .batch_trackers
            .iter()
            .filter(|(start, tracker)| !tracker.is_received(**start))
            .map(|(&start, tracker)| (start, tracker.end_height()))
            .filter(|&(start, end)| {
                !self.batch_stops.contains_key(&start) && !overlaps_draining(start, end)
            })
            .collect();
        // Cache the stops only once every read succeeded. A stop cached but never declared would
        // be waited on forever after a rescan.
        let mut stops = Vec::with_capacity(uncached.len());
        for (start, batch_end) in uncached {
            match storage.get_header(batch_end).await? {
                Some(h) => stops.push((start, *h.hash())),
                None => {
                    tracing::debug!(
                        "Header at height {} not yet available, deferring filter batch {}",
                        batch_end,
                        start
                    );
                }
            }
        }
        self.batch_stops.extend(stops);

        let mut ready: Vec<(u32, BlockHash)> = self
            .batch_stops
            .iter()
            .filter(|(start, _)| {
                self.batch_trackers.get(start).is_some_and(|tracker| !tracker.is_received(**start))
            })
            .map(|(&start, &stop)| (start, stop))
            .collect();
        ready.sort_unstable_by_key(|(start, _)| *start);

        let n = ready.len();
        for (start_height, stop_hash) in ready {
            network
                .send(GetCFilters {
                    filter_type: 0u8,
                    start_height,
                    stop_hash,
                })
                .await;
        }

        Ok(n)
    }

    /// Returns the height of the stored header with `block_hash`, or `None` if no stored header
    /// has it. The first filter of a wanted batch reads storage once and caches the header hashes
    /// of the whole batch, so the rest of the batch resolves without a storage read.
    pub(super) async fn resolve_height(
        &mut self,
        block_hash: &BlockHash,
        storage: &RwLock<impl BlockHeaderStorage>,
    ) -> SyncResult<Option<u32>> {
        if let Some(&height) = self.block_heights.get(block_hash) {
            return Ok(Some(height));
        }

        let storage = storage.read().await;
        let Some(height) = storage.get_header_height_by_hash(block_hash).await? else {
            return Ok(None);
        };
        if let Some((start, end)) = self
            .find_batch_for_height(height)
            .and_then(|start| self.batch_trackers.get(&start).map(|t| (start, t.end_height())))
        {
            let headers = storage.load_headers(start..end + 1).await?;
            self.block_heights.extend(headers.iter().zip(start..).map(|(h, i)| (*h.hash(), i)));
        }
        Ok(Some(height))
    }

    /// Whether `filter` matches the stored filter header at `height`. True for
    /// one no batch wants, and while its filter headers are not stored.
    pub(super) async fn matches_header(
        &mut self,
        height: u32,
        filter: FilterHash,
        storage: &RwLock<impl FilterHeaderStorage>,
    ) -> SyncResult<bool> {
        let Some(start) = self.find_batch_for_height(height) else {
            return Ok(true);
        };
        let Some(tracker) = self.batch_trackers.get(&start) else {
            return Ok(true);
        };
        if let Entry::Vacant(expected) = self.expected.entry(start) {
            let storage = storage.read().await;
            let tip = storage.get_filter_tip_height().await?;
            if tip.is_none_or(|tip| tip < tracker.end_height()) {
                return Ok(true);
            }
            let mut headers = vec![get_prev_filter_header(&*storage, start).await?];
            headers.extend(storage.load_filter_headers(start..tracker.end_height() + 1).await?);
            expected.insert(headers);
        }
        let i = (height - start) as usize;
        let headers = self.expected[&start].get(i..i + 2);
        Ok(headers.is_none_or(|headers| filter.filter_header(&headers[0]) == headers[1]))
    }

    /// The stop hash of the wanted batch whose last block is at `height`.
    pub(super) fn batch_ending_at(&self, height: u32) -> Option<BlockHash> {
        let start = self.find_batch_for_height(height)?;
        let ends = self.batch_trackers.get(&start)?.end_height() == height;
        self.batch_stops.get(&start).copied().filter(|_| ends)
    }

    /// Handle a received CFilter message with filter data.
    ///
    /// Buffers the filter data for batch verification and wallet matching.
    /// Returns the stop hash of the batch's `GetCFilters` request when that request is over:
    /// the batch completed, or its last filter arrived and earlier ones are missing. Peers
    /// answer in order, so nothing more will come and the request must be declared again.
    pub(super) fn receive_with_data(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        filter_data: &[u8],
    ) -> Option<BlockHash> {
        // Find which batch this filter belongs to
        let batch_start = self.find_batch_for_height(height)?;

        let tracker = self.batch_trackers.get_mut(&batch_start)?;
        tracker.insert_filter(height, block_hash, filter_data);
        self.filters_received += 1;
        self.highest_received = self.highest_received.max(height);

        // Check if batch is complete
        if !tracker.is_complete(batch_start) {
            // Log progress toward completion
            let received = tracker.received();
            let expected = (tracker.end_height() - batch_start + 1) as usize;
            if received > 0 && received % 100 == 0 {
                tracing::trace!(
                    "Filter batch {} progress: {}/{} filters received",
                    batch_start,
                    received,
                    expected
                );
            }
            if height != tracker.end_height() {
                return None;
            }
            if tracker.is_received(batch_start) {
                // The request is over, and only a dispute holds the batch.
                return self.batch_stops.remove(&batch_start);
            }
            // Without a cached stop the batch was not requested yet.
            let stop_hash = *self.batch_stops.get(&batch_start)?;
            tracing::warn!(
                "Filter batch {} ended incomplete with {}/{} filters, requesting it again",
                batch_start,
                received,
                expected
            );
            return Some(stop_hash);
        }

        self.complete(batch_start)
    }

    fn complete(&mut self, batch_start: u32) -> Option<BlockHash> {
        let mut tracker = self.batch_trackers.remove(&batch_start)?;
        let end_height = tracker.end_height();
        let filters = tracker.take_filters();
        let stop_hash = self.batch_stops.remove(&batch_start);
        self.expected.remove(&batch_start);
        for key in filters.keys() {
            self.block_heights.remove(key.hash());
        }

        tracing::info!(
            "Filter batch {}-{} complete ({} filters)",
            batch_start,
            end_height,
            filters.len()
        );
        let batch =
            FiltersBatch::new(batch_start, end_height, filters).with_own(tracker.take_own());
        self.completed_batches.insert(batch);

        stop_hash
    }

    /// Whether filters of the wanted batch that contains `height` are still missing.
    pub(super) fn lacks_filters(&self, height: u32) -> bool {
        self.find_batch_for_height(height)
            .and_then(|start| self.batch_trackers.get(&start).map(|t| !t.is_received(start)))
            .unwrap_or(false)
    }

    /// Takes over `disputes` from before the next [`Self::init`].
    pub(super) fn restore_disputes(&mut self, disputes: BTreeMap<u32, BlockHash>) {
        self.asked.clear();
        self.disputes = disputes;
    }

    /// A tracker for the batch from `start` to `end`, which waits for the disputed blocks in it.
    fn tracker(&self, start: u32, end: u32) -> BatchTracker {
        let mut tracker = BatchTracker::new(end);
        if start <= end {
            self.disputes.range(start..=end).for_each(|(height, _)| tracker.dispute(*height));
        }
        tracker
    }

    fn tracker_at(&mut self, height: u32) -> Option<&mut BatchTracker> {
        let start = self.find_batch_for_height(height)?;
        self.batch_trackers.get_mut(&start)
    }

    /// Holds the batch with the block `block_hash` until its filter is built from it, since
    /// `peer` has `filter` for it, which does not match the stored filter header. Returns whether
    /// a wanted batch has that block.
    pub(super) fn dispute(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        claim: Option<(SocketAddr, BlockFilter)>,
    ) -> bool {
        let room = self.room();
        let Some(tracker) = self.tracker_at(height) else {
            return false;
        };
        tracker.dispute(height);
        if let Some((peer, filter)) = claim {
            tracker.claim(height, peer, filter, room);
        }
        self.disputes.insert(height, block_hash);
        true
    }

    /// Whether the client built the filter at `height` from the block.
    pub(super) fn is_own(&mut self, height: u32) -> bool {
        self.tracker_at(height).is_some_and(|tracker| tracker.is_own(height))
    }

    /// Whether the block at `height` has to judge the filter header there again.
    pub(super) fn is_header_open(&mut self, height: u32) -> bool {
        self.tracker_at(height).is_some_and(|tracker| tracker.is_header_open(height))
    }

    /// How many bytes of evidence can still be kept.
    fn room(&self) -> usize {
        let kept: usize = self.batch_trackers.values().map(BatchTracker::evidence_bytes).sum();
        MAX_EVIDENCE_BYTES.saturating_sub(kept)
    }

    /// Notes that `peer` sent the filter at `height` that matches the stored filter header.
    pub(super) fn note_sender(&mut self, height: u32, peer: SocketAddr) {
        self.tracker_at(height).into_iter().for_each(|tracker| tracker.note_sender(height, peer));
    }

    /// What the block at `height` shows, if the client built its filter.
    pub(super) fn elements(&mut self, height: u32) -> Option<&BlockElements> {
        self.tracker_at(height)?.elements(height)
    }

    /// Takes the lowest disputed blocks that are not requested yet, or were a while ago.
    pub(super) fn take_wanted_blocks(&mut self) -> Vec<BlockRequest> {
        let heights = self.batch_trackers.values().flat_map(BatchTracker::disputed);
        let mut blocks = Vec::new();
        for height in heights.take(MAX_BLOCKS_AT_ONCE) {
            let Some(&hash) = self.disputes.get(&height) else {
                continue;
            };
            if self.asked.get(&hash).is_none_or(|at| at.elapsed() >= BLOCK_WAIT) {
                self.asked.insert(hash, Instant::now());
                blocks.push(BlockRequest {
                    height,
                    hash,
                });
            }
        }
        blocks
    }

    /// Counts a reply to the request that ends with `stop` that was no use.
    pub(super) fn count_useless_reply(&mut self, stop: &BlockHash) {
        let start = self.batch_stops.iter().find(|(_, cached)| *cached == stop).map(|(s, _)| *s);
        if let Some(tracker) = start.and_then(|start| self.batch_trackers.get_mut(&start)) {
            tracker.count_useless_reply();
        }
    }

    pub(super) fn is_disputed(&self) -> bool {
        self.batch_trackers.values().any(|tracker| tracker.disputed().next().is_some())
    }

    /// The height of the disputed block `block_hash`.
    pub(super) fn disputed_height(&self, block_hash: &BlockHash) -> Option<u32> {
        let height = *self.disputes.iter().find(|(_, disputed)| *disputed == block_hash)?.0;
        let start = self.find_batch_for_height(height)?;
        self.batch_trackers.get(&start).filter(|t| t.is_disputed(height)).map(|_| height)
    }

    /// Takes `filter`, built from the block at `height`, in place of any other. Returns the peers
    /// with one that the block proves wrong, and whether that is the one the filter header there
    /// stands for.
    pub(super) fn settle(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        elements: BlockElements,
        filter: &BlockFilter,
    ) -> (Vec<SocketAddr>, bool) {
        let room = self.room();
        let Some(tracker) = self.tracker_at(height) else {
            return (vec![], false);
        };
        let claims = tracker.claims(height).iter();
        let mut wrong: Vec<_> =
            claims.filter(|(_, f)| elements.refute(f)).map(|(peer, _)| *peer).collect();
        let stored = tracker.filter(height, block_hash);
        if stored.is_some_and(|stored| elements.refute(stored)) {
            // The dispute stays, so that the batch is not completed.
            wrong.extend(tracker.sender(height));
            return (wrong, true);
        }
        tracker.insert_own(height, block_hash, filter, elements, room);
        self.asked.remove(&block_hash);
        (wrong, false)
    }

    /// Completes the batches that only waited for a disputed block. Returns the stop hashes of
    /// their requests.
    pub(super) fn complete_settled(&mut self) -> Vec<BlockHash> {
        let trackers = self.batch_trackers.iter();
        let complete: Vec<u32> =
            trackers.filter(|(start, t)| t.is_complete(**start)).map(|(start, _)| *start).collect();
        complete.into_iter().filter_map(|start| self.complete(start)).collect()
    }

    /// Returns the start height of the wanted batch that contains `height`.
    fn find_batch_for_height(&self, height: u32) -> Option<u32> {
        let (&start, tracker) = self.batch_trackers.range(..=height).next_back()?;
        (height <= tracker.end_height()).then_some(start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{PersistentBlockHeaderStorage, PersistentStorage};
    use crate::test_utils::{FailingFrom, MockHeaderStorage, MockNetworkManager};
    use crate::types::HashedBlockHeader;
    use dashcore::block::Header;
    use dashcore::network::message::NetworkMessage;
    use key_wallet_manager::FilterMatchKey;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    /// Generate dummy filter data for testing.
    fn dummy_filter_data(height: u32) -> Vec<u8> {
        vec![height as u8, (height >> 8) as u8, 0x01, 0x02]
    }

    #[test]
    fn test_pipeline_new() {
        let pipeline = FiltersPipeline::new();
        assert!(pipeline.batch_trackers.is_empty());
        assert!(pipeline.completed_batches.is_empty());
        assert_eq!(pipeline.target_height, 0);
        assert_eq!(pipeline.filters_received, 0);
        assert_eq!(pipeline.highest_received, 0);
    }

    #[test]
    fn test_is_idle() {
        let mut pipeline = FiltersPipeline::new();
        assert!(pipeline.is_idle());

        pipeline.init(0, 999);
        assert!(!pipeline.is_idle());
    }

    #[test]
    fn test_pipeline_init() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(100, 500);

        // 100..=500 fits in a single batch.
        assert_eq!(pipeline.batch_trackers.len(), 1);
        assert_eq!(pipeline.target_height, 500);
        assert_eq!(pipeline.highest_received, 99);
        assert_eq!(pipeline.filters_received, 0);
    }

    #[test]
    fn test_pipeline_init_resets_state() {
        let mut pipeline = FiltersPipeline::new();

        pipeline.batch_trackers.insert(0, BatchTracker::new(99));
        pipeline.completed_batches.insert(FiltersBatch::new(100, 199, HashMap::new()));
        pipeline.filters_received = 50;

        pipeline.init(200, 300);

        assert!(pipeline.completed_batches.is_empty());
        assert_eq!(pipeline.filters_received, 0);
        assert_eq!(pipeline.batch_trackers.len(), 1);
        assert_eq!(pipeline.batch_trackers.get(&200).unwrap().end_height(), 300);
        assert_eq!(pipeline.target_height, 300);
    }

    #[test]
    fn test_init_creates_contiguous_batches() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 2500);

        // 0-999, 1000-1999, 2000-2500
        let mut ranges: Vec<(u32, u32)> =
            pipeline.batch_trackers.iter().map(|(&s, t)| (s, t.end_height())).collect();
        ranges.sort_unstable();
        assert_eq!(ranges, vec![(0, 999), (1000, 1999), (2000, 2500)]);
    }

    #[test]
    fn test_extend_target_increases() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 100);
        pipeline.extend_target(200);
        assert_eq!(pipeline.target_height, 200);
    }

    #[test]
    fn test_extend_target_contiguous_batches() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 3500);
        pipeline.extend_target(5000);

        let mut ranges: Vec<(u32, u32)> =
            pipeline.batch_trackers.iter().map(|(&s, t)| (s, t.end_height())).collect();
        ranges.sort_unstable_by_key(|&(s, _)| s);

        for window in ranges.windows(2) {
            assert_eq!(window[0].1 + 1, window[1].0, "gap or overlap between batches");
        }
        assert_eq!(ranges[3], (3000, 3500));
        assert_eq!(ranges[4], (3501, 4500));
    }

    #[test]
    fn test_extend_target_ignores_lower() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 100);
        pipeline.extend_target(50);
        assert_eq!(pipeline.target_height, 100);
        pipeline.extend_target(100);
        assert_eq!(pipeline.target_height, 100);
    }

    #[test]
    fn test_receive_single_filter() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 99;
        pipeline.batch_trackers.insert(0, BatchTracker::new(99));

        let height = 50;
        let hash = Header::dummy(height).block_hash();
        let result = pipeline.receive_with_data(height, hash, &dummy_filter_data(height));

        assert_eq!(result, None);
        assert_eq!(pipeline.filters_received, 1);
        assert_eq!(pipeline.highest_received, 50);
    }

    #[test]
    fn test_receive_unknown_height() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 99;

        let hash = Header::dummy(50).block_hash();
        let result = pipeline.receive_with_data(50, hash, &dummy_filter_data(50));

        assert_eq!(result, None);
        assert_eq!(pipeline.filters_received, 0);
    }

    #[test]
    fn test_receive_batch_completion_returns_the_stop_hash() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 2;
        pipeline.batch_trackers.insert(0, BatchTracker::new(2));
        let stop_hash = Header::dummy(2).block_hash();
        pipeline.batch_stops.insert(0, stop_hash);

        let mut completed_with = None;
        for h in 0..=2 {
            let hash = Header::dummy(h).block_hash();
            if let Some(stop) = pipeline.receive_with_data(h, hash, &dummy_filter_data(h)) {
                completed_with = Some(stop);
            }
        }

        assert_eq!(completed_with, Some(stop_hash));
        assert!(pipeline.batch_trackers.is_empty());
        assert!(!pipeline.batch_stops.contains_key(&0));
        assert_eq!(pipeline.completed_batches.len(), 1);

        let completed = pipeline.take_completed_batches();
        let batch = completed.into_iter().next().unwrap();
        assert_eq!(batch.start_height(), 0);
        assert_eq!(batch.end_height(), 2);
        assert_eq!(batch.filters().len(), 3);
    }

    #[test]
    fn test_receive_out_of_order() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 4;
        pipeline.batch_trackers.insert(0, BatchTracker::new(4));

        for h in [3, 1, 4, 0, 2] {
            let hash = Header::dummy(h).block_hash();
            pipeline.receive_with_data(h, hash, &dummy_filter_data(h));
        }

        assert!(pipeline.batch_trackers.is_empty());
        assert_eq!(pipeline.completed_batches.len(), 1);
    }

    #[test]
    fn test_receive_multiple_batches() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 9;
        pipeline.batch_trackers.insert(0, BatchTracker::new(4));
        pipeline.batch_trackers.insert(5, BatchTracker::new(9));

        for h in 0..=4 {
            let hash = Header::dummy(h).block_hash();
            pipeline.receive_with_data(h, hash, &dummy_filter_data(h));
        }
        assert_eq!(pipeline.completed_batches.len(), 1);
        assert_eq!(pipeline.batch_trackers.len(), 1);

        for h in 5..=9 {
            let hash = Header::dummy(h).block_hash();
            pipeline.receive_with_data(h, hash, &dummy_filter_data(h));
        }
        assert_eq!(pipeline.completed_batches.len(), 2);
        assert!(pipeline.batch_trackers.is_empty());
    }

    #[test]
    fn test_find_batch_for_height() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.batch_trackers.insert(0, BatchTracker::new(999));
        pipeline.batch_trackers.insert(1000, BatchTracker::new(1999));
        pipeline.batch_trackers.insert(3000, BatchTracker::new(3999));

        assert_eq!(pipeline.find_batch_for_height(500), Some(0));
        assert_eq!(pipeline.find_batch_for_height(1500), Some(1000));
        assert_eq!(pipeline.find_batch_for_height(2500), None);
        assert_eq!(pipeline.find_batch_for_height(3000), Some(3000));
        assert_eq!(pipeline.find_batch_for_height(5000), None);
    }

    #[test]
    fn test_find_batch_for_height_boundary() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.batch_trackers.insert(100, BatchTracker::new(199));

        assert_eq!(pipeline.find_batch_for_height(100), Some(100));
        assert_eq!(pipeline.find_batch_for_height(199), Some(100));
        assert_eq!(pipeline.find_batch_for_height(50), None);
        assert_eq!(pipeline.find_batch_for_height(250), None);
    }

    #[tokio::test]
    async fn test_resolve_height_caches_the_hashes_of_a_receiving_batch() {
        let stored_dir = TempDir::new().unwrap();
        let mut stored = PersistentBlockHeaderStorage::open(stored_dir.path()).await.unwrap();
        let headers: Vec<HashedBlockHeader> =
            Header::dummy_batch(0..300).into_iter().map(HashedBlockHeader::from).collect();
        stored.store_headers(&headers).await.unwrap();
        let stored = RwLock::new(stored);
        // Resolving against an empty storage succeeds only from the pipeline's cache.
        let empty_dir = TempDir::new().unwrap();
        let empty =
            RwLock::new(PersistentBlockHeaderStorage::open(empty_dir.path()).await.unwrap());

        let mut pipeline = FiltersPipeline::new();
        pipeline.init(100, 199);
        let hash = |h: u32| *headers[h as usize].hash();

        assert_eq!(pipeline.resolve_height(&hash(150), &empty).await.unwrap(), None);
        assert_eq!(
            pipeline.resolve_height(&Header::dummy(10_000).block_hash(), &stored).await.unwrap(),
            None
        );

        // A height outside every wanted batch resolves but caches nothing.
        assert_eq!(pipeline.resolve_height(&hash(50), &stored).await.unwrap(), Some(50));
        assert_eq!(pipeline.resolve_height(&hash(50), &empty).await.unwrap(), None);

        assert_eq!(pipeline.resolve_height(&hash(150), &stored).await.unwrap(), Some(150));
        assert_eq!(pipeline.resolve_height(&hash(100), &empty).await.unwrap(), Some(100));
        assert_eq!(pipeline.resolve_height(&hash(199), &empty).await.unwrap(), Some(199));
        assert_eq!(pipeline.resolve_height(&hash(200), &empty).await.unwrap(), None);

        for h in 100..=199 {
            let height = pipeline.resolve_height(&hash(h), &empty).await.unwrap().unwrap();
            pipeline.receive_with_data(height, hash(h), &dummy_filter_data(h));
        }
        assert_eq!(pipeline.completed_batches.len(), 1);
        assert_eq!(pipeline.resolve_height(&hash(150), &empty).await.unwrap(), None);
        assert_eq!(pipeline.resolve_height(&hash(150), &stored).await.unwrap(), Some(150));
    }

    #[test]
    fn test_take_completed_batches_clears() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.completed_batches.insert(FiltersBatch::new(0, 99, HashMap::new()));
        pipeline.completed_batches.insert(FiltersBatch::new(100, 199, HashMap::new()));

        let taken = pipeline.take_completed_batches();
        assert_eq!(taken.len(), 2);
        assert!(pipeline.completed_batches.is_empty());
    }

    #[test]
    fn test_filters_batch_filters_mut() {
        use dashcore::bip158::BlockFilter;
        let mut batch = FiltersBatch::new(0, 0, HashMap::new());
        batch
            .filters_mut()
            .insert(FilterMatchKey::new(0, BlockHash::all_zeros()), BlockFilter::new(&[0x01]));
        assert_eq!(batch.filters().len(), 1);
    }

    #[test]
    fn test_pipeline_default_trait() {
        let default_pipeline = FiltersPipeline::default();
        let new_pipeline = FiltersPipeline::new();

        assert_eq!(default_pipeline.is_idle(), new_pipeline.is_idle());
        assert_eq!(default_pipeline.target_height, new_pipeline.target_height);
        assert_eq!(default_pipeline.filters_received, new_pipeline.filters_received);
        assert_eq!(default_pipeline.highest_received, new_pipeline.highest_received);
    }

    #[test]
    fn test_extend_target_preserves_existing_batch_end_heights() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 2500);

        assert_eq!(pipeline.batch_trackers.get(&2000).unwrap().end_height(), 2500);

        pipeline.extend_target(4000);

        assert_eq!(
            pipeline.batch_trackers.get(&2000).unwrap().end_height(),
            2500,
            "an already-wanted batch must keep its original end height"
        );
        assert_eq!(pipeline.batch_trackers.get(&2501).unwrap().end_height(), 3500);
    }

    #[tokio::test]
    async fn test_full_batch_lifecycle() {
        let headers = Header::dummy_batch(0..100);
        let tmp_dir = TempDir::new().unwrap();
        let mut storage = PersistentBlockHeaderStorage::open(tmp_dir.path()).await.unwrap();
        storage
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();

        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 99);
        assert!(!pipeline.is_idle());

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();

        let declared = pipeline.send_pending(&network, &storage).await.unwrap();
        assert_eq!(declared, 1);
        let starts: Vec<u32> = mock
            .sent_messages()
            .await
            .iter()
            .filter_map(|m| match m {
                NetworkMessage::GetCFilters(gcf) => Some(gcf.start_height),
                _ => None,
            })
            .collect();
        assert_eq!(starts, vec![0]);

        // Receive all filters
        for h in 0..=99 {
            let hash = Header::dummy(h).block_hash();
            pipeline.receive_with_data(h, hash, &dummy_filter_data(h));
        }

        assert!(pipeline.is_idle());
        assert_eq!(pipeline.completed_batches.len(), 1);
        assert_eq!(pipeline.filters_received, 100);
        assert_eq!(pipeline.highest_received, 99);

        let completed = pipeline.take_completed_batches();
        assert_eq!(completed.len(), 1);
        assert!(pipeline.completed_batches.is_empty());
    }

    /// A header read that fails partway through `send_pending` caches no stop, so a rescan right
    /// after it does not wait for the reply to a batch that was never requested.
    #[tokio::test]
    async fn a_failed_header_read_caches_no_stop() {
        let heights = [999, 1999].map(|h| (Header::dummy(h).block_hash(), h)).into();
        let storage = FailingFrom {
            inner: MockHeaderStorage::new(heights),
            unreadable: Header::dummy(1999).block_hash(),
            readable: 0,
            reads: AtomicUsize::new(0),
            hangs: false,
        };
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 1999);

        assert!(pipeline.send_pending(&network, &storage).await.is_err());
        pipeline.reset();
        pipeline.init(0, 1999);

        assert_eq!(pipeline.send_pending(&network, &storage.inner).await.unwrap(), 2);
    }
}
