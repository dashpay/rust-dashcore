use std::ops::Range;

use crate::BlockHash;
use crate::hash_types::FilterHeader;
use crate::network::message_filter::CFHeaders;

impl CFHeaders {
    /// Returns a `cfheaders` without filter hashes up to the block `BlockHash::dummy(stop)`.
    pub fn dummy(stop: u32) -> Self {
        Self {
            filter_type: 0,
            stop_hash: BlockHash::dummy(stop),
            previous_filter_header: FilterHeader::all_zeros(),
            filter_hashes: Vec::new(),
        }
    }
}

impl FilterHeader {
    pub fn dummy(height: u32) -> Self {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes[1..5].copy_from_slice(&height.to_le_bytes());
        FilterHeader::from_raw_hash(dashcore_hashes::sha256d::Hash::from_byte_array(bytes))
    }

    pub fn dummy_batch(heights: Range<u32>) -> Vec<Self> {
        heights.map(Self::dummy).collect()
    }
}
