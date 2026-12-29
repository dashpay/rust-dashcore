//! CFilters pipeline implementation.
//!
//! Handles pipelined download of compact block filters (BIP 157/158).
//!
//! Filters are buffered in a HashMap<FilterMatchKey, BlockFilter> until the entire batch
//! is complete, enabling batch verification and direct wallet matching.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tokio::sync::RwLock;

use dashcore::network::message_filter::GetCFilters;
use dashcore::BlockHash;

use crate::error::SyncResult;
use crate::network::ledger::RequestRoute;
use crate::network::RequestKey;
use crate::storage::BlockHeaderStorage;
use crate::sync::filters::batch::FiltersBatch;
use crate::sync::filters::batch_tracker::BatchTracker;
use crate::sync::requests::ManagerRequests;

/// Batch size for filter requests.
const FILTER_BATCH_SIZE: u32 = 1000;

/// Times a dropped batch is asked for again before it waits for the next filter headers.
const MAX_REASKS: u32 = 3;

/// Pipeline for downloading compact block filters.
#[derive(Debug)]
pub(super) struct FiltersPipeline {
    /// Tracks individual filter receipts per wanted batch (start_height -> tracker).
    batch_trackers: BTreeMap<u32, BatchTracker>,
    /// Cached stop hash per wanted batch, so re-declaring each tick doesn't re-read storage.
    batch_stops: HashMap<u32, BlockHash>,
    /// The height of each block whose filter a wanted batch asks for, read with the batch's
    /// headers in one store call, so a `CFilter` needs no store lookup (SB13 D37). An entry
    /// leaves when its filter arrives; [`init`](Self::init) clears the rest.
    requested: HashMap<BlockHash, u32>,
    /// Completed filter batches.
    completed_batches: BTreeSet<FiltersBatch>,
    /// Target height for sync.
    target_height: u32,
    /// Total filters received.
    filters_received: u32,
    /// Highest filter height received.
    highest_received: u32,
    /// Times each batch start was asked for again since the last filter headers.
    reasks: HashMap<u32, u32>,
    /// Dropped batches out of re-asks (start -> end), wanted again by [`unpark`](Self::unpark).
    parked: BTreeMap<u32, u32>,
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
            requested: HashMap::new(),
            completed_batches: BTreeSet::new(),
            target_height: 0,
            filters_received: 0,
            highest_received: 0,
            reasks: HashMap::new(),
            parked: BTreeMap::new(),
        }
    }

    /// Returns true if the pipeline has no work left.
    pub(super) fn is_idle(&self) -> bool {
        self.batch_trackers.is_empty() && self.parked.is_empty()
    }

    /// The height of `hash` if a wanted batch asked for its filter and has not buffered it.
    pub(super) fn requested_height(&self, hash: &BlockHash) -> Option<u32> {
        self.requested.get(hash).copied()
    }

    /// Take completed batches with their buffered filter data for processing.
    pub(super) fn take_completed_batches(&mut self) -> BTreeSet<FiltersBatch> {
        std::mem::take(&mut self.completed_batches)
    }

    /// Initialize the pipeline for a sync range.
    pub(super) fn init(&mut self, start_height: u32, target_height: u32) {
        self.batch_trackers.clear();
        self.batch_stops.clear();
        self.requested.clear();
        self.completed_batches.clear();
        self.reasks.clear();
        self.parked.clear();
        self.target_height = target_height;
        self.highest_received = start_height.saturating_sub(1);
        self.filters_received = 0;

        let mut current = start_height;
        while current <= target_height {
            let batch_end = (current + FILTER_BATCH_SIZE - 1).min(target_height);
            self.batch_trackers.insert(current, BatchTracker::new(batch_end));
            current = batch_end + 1;
        }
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
            self.batch_trackers.insert(current, BatchTracker::new(batch_end));
            current = batch_end + 1;
        }
    }

    /// Declare every wanted batch to the network manager. Batches whose stop header
    /// isn't stored yet are skipped and retried next tick.
    pub(super) async fn send_pending(
        &mut self,
        requests: &mut ManagerRequests,
        storage: &RwLock<impl BlockHeaderStorage>,
    ) -> SyncResult<usize> {
        if self.batch_trackers.is_empty() {
            return Ok(0);
        }

        let uncached: Vec<(u32, u32)> = self
            .batch_trackers
            .iter()
            .filter(|(start, _)| !self.batch_stops.contains_key(start))
            .map(|(&start, tracker)| (start, tracker.end_height()))
            .collect();
        for (start, batch_end) in uncached {
            let storage = storage.read().await;
            if storage.get_tip_height().await.is_none_or(|tip| tip < batch_end) {
                tracing::debug!(
                    "Header at height {} not yet available, deferring filter batch {}",
                    batch_end,
                    start
                );
                continue;
            }
            // The batch's headers, in one store call: the last one's hash is the stop hash,
            // and each maps its `CFilter` to its height.
            let raw = storage.load_raw(start..batch_end + 1).await;
            drop(storage);
            let loaded = match raw {
                Ok(raw) => raw.check().await,
                Err(e) => Err(e),
            };
            match loaded {
                Ok(headers) if headers.len() as u32 == batch_end - start + 1 => {
                    for (height, header) in (start..).zip(&headers) {
                        self.requested.insert(*header.hash(), height);
                    }
                    self.batch_stops
                        .insert(start, *headers.last().expect("a batch is not empty").hash());
                }
                Ok(headers) => {
                    tracing::warn!(
                        "{} headers for filter batch {}-{}, deferring it",
                        headers.len(),
                        start,
                        batch_end
                    );
                }
                Err(e) => {
                    tracing::warn!("Error reading header at height {}: {}", batch_end, e);
                }
            }
        }

        let mut ready: Vec<(u32, BlockHash, u32)> = self
            .batch_stops
            .iter()
            .filter_map(|(&start, &stop)| {
                let tracker = self.batch_trackers.get(&start)?;
                Some((start, stop, tracker.end_height() - start + 1))
            })
            .collect();
        ready.sort_unstable_by_key(|(start, _, _)| *start);

        let mut n = 0;
        for (start_height, stop_hash, filters) in ready {
            let key = RequestKey::CFilters(start_height);
            if requests.id(&key).is_some() || requests.delayed(&key, RequestRoute::Any) {
                continue;
            }
            let request = GetCFilters {
                filter_type: 0u8,
                start_height,
                stop_hash,
            };
            if requests.request_filters(request, filters)?.is_none() {
                break;
            }
            n += 1;
        }

        Ok(n)
    }

    /// Handle a received CFilter message with filter data.
    ///
    /// Buffers the filter data for batch verification and wallet matching.
    /// Returns `Some(batch_start)` (the `GetCFilters` request key) when a batch
    /// completes, `None` otherwise.
    pub(super) fn receive_with_data(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        filter_data: &[u8],
    ) -> Option<u32> {
        self.requested.remove(&block_hash);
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
            return None;
        }

        let end_height = tracker.end_height();
        // Take the filters before removing the tracker
        let filters =
            self.batch_trackers.get_mut(&batch_start).map(|t| t.take_filters()).unwrap_or_default();

        self.batch_trackers.remove(&batch_start);
        self.batch_stops.remove(&batch_start);

        tracing::info!(
            "Filter batch {}-{} complete ({} filters)",
            batch_start,
            end_height,
            filters.len()
        );
        let batch = FiltersBatch::new(batch_start, end_height, filters);
        self.completed_batches.insert(batch);

        Some(batch_start)
    }

    /// Wants `start..=end` again after its completed batch was dropped unstored. A range asked
    /// for [`MAX_REASKS`] times since the last filter headers is parked instead. The range's
    /// leftover `requested` hashes go, so a late filter of the old ask can't join the new one.
    pub(super) fn redeclare(&mut self, start: u32, end: u32) {
        self.requested.retain(|_, height| !(start..=end).contains(height));
        let reasks = self.reasks.entry(start).or_default();
        if *reasks < MAX_REASKS {
            *reasks += 1;
            self.batch_trackers.insert(start, BatchTracker::new(end));
        } else {
            self.parked.insert(start, end);
        }
    }

    /// New filter headers: wants every parked range again, each with its re-asks restored.
    pub(super) fn unpark(&mut self) {
        self.reasks.clear();
        for (start, end) in std::mem::take(&mut self.parked) {
            self.batch_trackers.insert(start, BatchTracker::new(end));
        }
    }

    pub(super) fn is_stop(&self, key: &RequestKey, hash: BlockHash) -> bool {
        matches!(key, RequestKey::CFilters(start) if self.batch_stops.get(start) == Some(&hash))
    }

    /// Returns the start height of the wanted batch that contains `height`.
    pub(super) fn find_batch_for_height(&self, height: u32) -> Option<u32> {
        let (&start, tracker) = self.batch_trackers.range(..=height).next_back()?;
        (height <= tracker.end_height()).then_some(start)
    }
}

#[cfg(test)]
mod tests {
    use crate::network::{MessageType, NetworkManager, SubCap};
    use std::ops::Range;
    use std::sync::Arc;

    use tokio::sync::Mutex;

    use super::*;
    use crate::error::StorageResult;
    use crate::storage::{BlockHeaderTip, PersistentBlockHeaderStorage, RawPairs};
    use crate::test_utils::MockNetworkManager;
    use crate::types::HashedBlockHeader;
    use dashcore::block::Header;
    use dashcore::network::message::NetworkMessage;
    use key_wallet_manager::FilterMatchKey;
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
    fn test_receive_batch_completion_returns_batch_start() {
        let mut pipeline = FiltersPipeline::new();
        pipeline.target_height = 2;
        pipeline.batch_trackers.insert(0, BatchTracker::new(2));

        let mut completed_at = None;
        for h in 0..=2 {
            let hash = Header::dummy(h).block_hash();
            if let Some(start) = pipeline.receive_with_data(h, hash, &dummy_filter_data(h)) {
                completed_at = Some(start);
            }
        }

        assert_eq!(completed_at, Some(0));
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
    async fn test_send_pending_declares_each_batch_size() {
        let headers = Header::dummy_batch(0..1500);
        let tmp_dir = TempDir::new().unwrap();
        let mut storage = PersistentBlockHeaderStorage::open(tmp_dir.path()).unwrap();
        storage
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();

        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 1499);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut requests = ManagerRequests::default();
        let _sub = requests
            .subscribe(&network, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter))
            .await;

        let storage = RwLock::new(storage);
        assert_eq!(pipeline.send_pending(&mut requests, &storage).await.unwrap(), 2);
        assert_eq!([0, 1000].map(|start| mock.filter_entry(start).unwrap().1), [1000, 500]);
    }

    #[tokio::test]
    async fn test_full_batch_lifecycle() {
        let headers = Header::dummy_batch(0..100);
        let tmp_dir = TempDir::new().unwrap();
        let mut storage = PersistentBlockHeaderStorage::open(tmp_dir.path()).unwrap();
        storage
            .store_headers(&headers.iter().map(HashedBlockHeader::from).collect::<Vec<_>>())
            .await
            .unwrap();

        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 99);
        assert!(!pipeline.is_idle());

        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut requests = ManagerRequests::default();
        let _sub = requests
            .subscribe(&network, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter))
            .await;

        let storage = RwLock::new(storage);
        let declared = pipeline.send_pending(&mut requests, &storage).await.unwrap();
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

    struct Logged {
        inner: PersistentBlockHeaderStorage,
        log: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl BlockHeaderStorage for Logged {
        async fn store_headers(&mut self, headers: &[HashedBlockHeader]) -> StorageResult<()> {
            self.log.lock().await.push("write".into());
            self.inner.store_headers(headers).await
        }

        async fn store_headers_at_height(
            &mut self,
            headers: &[HashedBlockHeader],
            height: u32,
        ) -> StorageResult<()> {
            self.inner.store_headers_at_height(headers, height).await
        }

        async fn load_raw(&self, range: Range<u32>) -> StorageResult<RawPairs> {
            self.log.lock().await.push(format!("load {}", range.start));
            tokio::task::yield_now().await;
            self.inner.load_raw(range).await
        }

        async fn get_tip_height(&self) -> Option<u32> {
            self.inner.get_tip_height().await
        }

        async fn get_tip(&self) -> Option<BlockHeaderTip> {
            self.inner.get_tip().await
        }

        async fn get_start_height(&self) -> Option<u32> {
            self.inner.get_start_height().await
        }

        async fn get_header_height_by_hash(&self, hash: &BlockHash) -> StorageResult<Option<u32>> {
            self.inner.get_header_height_by_hash(hash).await
        }

        async fn truncate_above(&mut self, height: u32) -> StorageResult<()> {
            self.inner.truncate_above(height).await
        }
    }

    #[tokio::test]
    async fn a_waiting_header_write_runs_between_filter_batches() {
        let headers: Vec<HashedBlockHeader> =
            Header::dummy_batch(0..3001).iter().map(HashedBlockHeader::from).collect();
        let tmp_dir = TempDir::new().unwrap();
        let mut inner = PersistentBlockHeaderStorage::open(tmp_dir.path()).unwrap();
        inner.store_headers(&headers[..3000]).await.unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let storage = Arc::new(RwLock::new(Logged {
            inner,
            log: Arc::clone(&log),
        }));

        let mut pipeline = FiltersPipeline::new();
        pipeline.init(0, 2999);
        let mock = Arc::new(MockNetworkManager::new());
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut requests = ManagerRequests::default();
        let _sub = requests
            .subscribe(&network, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter))
            .await;

        let writer = tokio::spawn({
            let (storage, next) = (Arc::clone(&storage), headers[3000].clone());
            async move { storage.write().await.store_headers(&[next]).await.unwrap() }
        });
        assert_eq!(pipeline.send_pending(&mut requests, &storage).await.unwrap(), 3);
        writer.await.unwrap();
        assert_eq!(*log.lock().await, ["load 0", "write", "load 1000", "load 2000"]);
        assert_eq!([0, 1000, 2000].map(|start| mock.filter_entry(start).unwrap().1), [1000; 3]);
    }
}
