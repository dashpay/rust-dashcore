use dashcore::bip158::BlockFilter;
use dashcore::BlockHash;
use key_wallet_manager::FilterMatchKey;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;

use crate::validation::BlockElements;

/// How many useless replies it takes to stop asking for filters the client can build itself.
const MAX_USELESS_REPLIES: u32 = 3;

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
    /// Who sent the filter at each height.
    senders: HashMap<u32, SocketAddr>,
    /// Heights whose filter the client built from the block, and what the block shows.
    own: BTreeMap<u32, BlockElements>,
    /// Heights for which these peers sent another filter than their filter header stands for. The
    /// batch waits for the filter built from the block.
    disputed: BTreeMap<u32, Vec<(SocketAddr, BlockFilter)>>,
    /// How many replies for this batch were no use.
    useless: u32,
}

/// What it costs to keep `filter` until its block comes.
pub(super) fn claim_size(filter: &BlockFilter) -> usize {
    size_of::<(SocketAddr, BlockFilter)>() + filter.content.len()
}

impl BatchTracker {
    /// Create a new batch tracker.
    pub(super) fn new(end_height: u32) -> Self {
        Self {
            end_height,
            received: HashSet::new(),
            filters: HashMap::new(),
            senders: HashMap::new(),
            own: BTreeMap::new(),
            disputed: BTreeMap::new(),
            useless: 0,
        }
    }

    pub(super) fn count_useless_reply(&mut self) {
        self.useless += 1;
    }

    /// Insert a filter with its data.
    pub(super) fn insert_filter(&mut self, height: u32, block_hash: BlockHash, filter_data: &[u8]) {
        // Nobody's filter replaces one built from the block.
        if self.own.contains_key(&height) {
            return;
        }
        self.received.insert(height);
        let key = FilterMatchKey::new(height, block_hash);
        let filter = BlockFilter::new(filter_data);
        self.filters.insert(key, filter);
    }

    /// Insert the filter the client built from the block at `height`, which ends its dispute.
    pub(super) fn insert_own(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        filter: &BlockFilter,
        elements: BlockElements,
    ) {
        self.disputed.remove(&height);
        self.insert_filter(height, block_hash, &filter.content);
        self.own.insert(height, elements);
    }

    /// What the block at `height` shows, if the client built its filter.
    pub(super) fn elements(&self, height: u32) -> Option<&BlockElements> {
        self.own.get(&height)
    }

    /// Holds the batch until the filter at `height` is built from the block.
    pub(super) fn dispute(&mut self, height: u32) {
        self.own.remove(&height);
        self.disputed.entry(height).or_default();
    }

    /// Notes the other filter `peer` has at the disputed `height`, unless it has one there already
    /// or is larger than `room`. Returns the bytes that are kept now.
    pub(super) fn claim(
        &mut self,
        height: u32,
        peer: SocketAddr,
        filter: BlockFilter,
        room: usize,
    ) -> usize {
        let claims = self.disputed.entry(height).or_default();
        let size = claim_size(&filter);
        if size > room || claims.iter().any(|(other, _)| *other == peer) {
            return 0;
        }
        claims.push((peer, filter));
        size
    }

    /// The other filters peers have at `height`.
    pub(super) fn claims(&self, height: u32) -> &[(SocketAddr, BlockFilter)] {
        self.disputed.get(&height).map_or(&[], Vec::as_slice)
    }

    pub(super) fn is_disputed(&self, height: u32) -> bool {
        self.disputed.contains_key(&height)
    }

    pub(super) fn disputed(&self) -> impl Iterator<Item = u32> + '_ {
        self.disputed.keys().copied()
    }

    /// The filter some peer has for the filter header at `height`.
    pub(super) fn filter(&self, height: u32, block_hash: BlockHash) -> Option<&BlockFilter> {
        self.filters.get(&FilterMatchKey::new(height, block_hash))
    }

    /// Notes that `peer` sent the filter at `height`.
    pub(super) fn note_sender(&mut self, height: u32, peer: SocketAddr) {
        self.senders.insert(height, peer);
    }

    /// Who sent the filter at `height`.
    pub(super) fn sender(&self, height: u32) -> Option<SocketAddr> {
        self.senders.get(&height).copied()
    }

    /// Take the heights whose filter the client built from the block.
    pub(super) fn take_own(&mut self) -> BTreeSet<u32> {
        mem::take(&mut self.own).into_keys().collect()
    }

    /// Take the buffered filters.
    pub(super) fn take_filters(&mut self) -> HashMap<FilterMatchKey, BlockFilter> {
        mem::take(&mut self.filters)
    }

    /// Check if all filters in this batch have been received and none is disputed.
    pub(super) fn is_complete(&self, start_height: u32) -> bool {
        self.disputed.is_empty() && self.is_received(start_height)
    }

    /// Check if no peer needs to send another filter for this batch: all have been received. A
    /// disputed one that no peer sent for its filter header after some replies does not count.
    pub(super) fn is_received(&self, start_height: u32) -> bool {
        if start_height > self.end_height {
            return false;
        }
        // Counting first keeps the check cheap while the batch is incomplete.
        // The scan still rejects heights outside the batch.
        let given_up = self.useless >= MAX_USELESS_REPLIES;
        (self.received.len() + self.disputed.len()) as u32 > self.end_height - start_height
            && (start_height..=self.end_height)
                .all(|h| self.received.contains(&h) || (given_up && self.is_disputed(h)))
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
