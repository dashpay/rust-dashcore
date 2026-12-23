use dashcore::bip158::BlockFilter;
use dashcore::BlockHash;
use key_wallet_manager::FilterMatchKey;
use std::collections::{HashMap, HashSet};

/// Tracks individual filters within a batch.
///
/// CFilter are requested in batches and requests result in one response per filter.
/// This struct tracks which heights of batch have been received and buffers the filter data for batch processing.
#[derive(Debug)]
pub(super) struct BatchTracker {
    /// Ending height of this batch (inclusive).
    end_height: u32,
    /// Heights within this batch that have been received.
    received: HashSet<u32>,
    /// Buffered filters of this batch.
    filters: HashMap<FilterMatchKey, BlockFilter>,
    /// Hash of the block at `end_height`, known from the first filter on.
    stop: Option<BlockHash>,
}

impl BatchTracker {
    /// Create a new batch tracker.
    pub(super) fn new(end_height: u32) -> Self {
        Self {
            end_height,
            received: HashSet::new(),
            filters: HashMap::new(),
            stop: None,
        }
    }

    pub(super) fn set_stop(&mut self, stop: BlockHash) {
        self.stop = Some(stop);
    }

    pub(super) fn stop(&self) -> Option<BlockHash> {
        self.stop
    }

    /// Insert a filter with its data.
    pub(super) fn insert_filter(&mut self, height: u32, block_hash: BlockHash, filter_data: &[u8]) {
        self.received.insert(height);
        let key = FilterMatchKey::new(height, block_hash);
        let filter = BlockFilter::new(filter_data);
        self.filters.insert(key, filter);
    }

    /// Take the buffered filters.
    pub(super) fn take_filters(&mut self) -> HashMap<FilterMatchKey, BlockFilter> {
        std::mem::take(&mut self.filters)
    }

    /// Check if all filters in this batch have been received.
    pub(super) fn is_complete(&self, start_height: u32) -> bool {
        if start_height > self.end_height {
            return false;
        }
        // Counting first keeps the check cheap while the batch is incomplete.
        // The scan still rejects heights outside the batch.
        self.received.len() as u32 > self.end_height - start_height
            && (start_height..=self.end_height).all(|h| self.received.contains(&h))
    }
    /// Ending height of this batch (inclusive).
    pub(super) fn end_height(&self) -> u32 {
        self.end_height
    }
    /// Number of filters received in this batch.
    pub(super) fn received(&self) -> u32 {
        self.received.len() as u32
    }
}

#[cfg(test)]
mod tests {
    use crate::sync::filters::batch_tracker::BatchTracker;
    use dashcore::Header;

    /// Generate dummy filter data for testing.
    fn dummy_filter_data(height: u32) -> Vec<u8> {
        vec![height as u8, (height >> 8) as u8, 0x01, 0x02]
    }

    #[test]
    fn test_batch_tracker_new() {
        let tracker = BatchTracker::new(999);
        assert_eq!(tracker.end_height(), 999);
        assert_eq!(tracker.received(), 0);
        assert!(tracker.filters.is_empty());
    }

    #[test]
    fn test_batch_tracker_insert_filter() {
        let mut tracker = BatchTracker::new(10);
        let hash = Header::dummy(5).block_hash();
        let data = dummy_filter_data(5);

        tracker.insert_filter(5, hash, &data);

        assert_eq!(tracker.received(), 1);
        assert!(tracker.received.contains(&5));
        assert_eq!(tracker.filters.len(), 1);
    }

    #[test]
    fn test_batch_tracker_is_complete() {
        let mut tracker = BatchTracker::new(2);
        let start_height = 0;

        // Not complete initially
        assert!(!tracker.is_complete(start_height));

        // Add filters
        for h in 0..=2 {
            let hash = Header::dummy(h).block_hash();
            tracker.insert_filter(h, hash, &dummy_filter_data(h));
        }

        // Now complete (3 filters: 0, 1, 2)
        assert!(tracker.is_complete(start_height));
    }

    #[test]
    fn test_batch_tracker_is_complete_inverted_range() {
        let tracker = BatchTracker::new(5);
        // start_height > end_height should return false, not underflow
        assert!(!tracker.is_complete(10));
    }

    #[test]
    fn test_batch_tracker_is_complete_out_of_range_entries() {
        let mut tracker = BatchTracker::new(2);
        // Insert filters outside the expected range
        for h in [10, 20, 30] {
            tracker.insert_filter(h, Header::dummy(h).block_hash(), &dummy_filter_data(h));
        }
        // Has 3 entries in received, which would pass the old count-based check
        // for start_height=0..=2 (expected 3), but none are in range
        assert!(!tracker.is_complete(0));

        // Out-of-range entries do not block completion once every in-range height arrived.
        for h in 0..=2 {
            tracker.insert_filter(h, Header::dummy(h).block_hash(), &dummy_filter_data(h));
        }
        assert!(tracker.is_complete(0));
    }

    #[test]
    fn test_batch_tracker_is_complete_boundary() {
        let mut tracker = BatchTracker::new(5);
        // Insert all but the last height
        for h in 3..=4 {
            tracker.insert_filter(h, Header::dummy(h).block_hash(), &dummy_filter_data(h));
        }
        assert!(!tracker.is_complete(3));

        // Insert the final height
        tracker.insert_filter(5, Header::dummy(5).block_hash(), &dummy_filter_data(5));
        assert!(tracker.is_complete(3));
    }

    #[test]
    fn test_batch_tracker_is_complete_single_height() {
        let mut tracker = BatchTracker::new(7);
        assert!(!tracker.is_complete(7));

        tracker.insert_filter(7, Header::dummy(7).block_hash(), &dummy_filter_data(7));
        assert!(tracker.is_complete(7));
    }

    #[test]
    fn test_batch_tracker_take_filters() {
        let mut tracker = BatchTracker::new(1);

        tracker.insert_filter(0, Header::dummy(0).block_hash(), &dummy_filter_data(0));
        tracker.insert_filter(1, Header::dummy(1).block_hash(), &dummy_filter_data(1));

        assert_eq!(tracker.filters.len(), 2);

        let taken = tracker.take_filters();
        assert_eq!(taken.len(), 2);
        assert!(tracker.filters.is_empty());
    }
}
