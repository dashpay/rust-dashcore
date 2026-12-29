//! Blocks pipeline implementation.

use crate::network::ledger::RequestRoute;
use crate::sync::requests::ManagerRequests;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::error::SyncResult;
use crate::network::{BlockRequest, Priority, Request, RequestKey};
use crate::types::HashedBlock;
use dashcore::BlockHash;
use key_wallet_manager::{FilterMatchKey, WalletId};

/// The most blocks declared and not yet taken in, as many as the pipeline kept in flight
/// before #902 (`MAX_CONCURRENT_BLOCK_DOWNLOADS`, 832e99bf2 `sync/blocks/pipeline.rs:17`).
/// Without a bound the broker fetches every wanted block at once, and they wait,
/// unprocessed, in this manager's inbound channel.
pub(super) const MAX_DECLARED_AHEAD: usize = 20;

/// Pipeline for downloading blocks with height-ordered processing.
pub(super) struct BlocksPipeline {
    /// (Height, hash) pairs for wanted blocks that have yet to be downloaded.
    pending_blocks: BTreeSet<(u32, BlockHash)>,
    /// Downloaded blocks ready to process, by height and hash: two branches' blocks at one
    /// height both wait, and the apply-time chain check drops the one off the chain.
    downloaded: BTreeMap<(u32, BlockHash), HashedBlock>,
    /// Wanted blocks (hash -> height); a block leaves this map once downloaded.
    hash_to_height: HashMap<BlockHash, u32>,
    pub(super) requests: ManagerRequests,
    /// Per-block interested wallets, populated when the block is queued.
    /// Only those wallets get the block processed, for the newest scan that asked.
    hash_to_wallets: HashMap<BlockHash, (u64, BTreeSet<WalletId>)>,
}

impl std::fmt::Debug for BlocksPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlocksPipeline")
            .field("pending_blocks", &self.pending_blocks.len())
            .field("downloaded", &self.downloaded.len())
            .field("wanted", &self.hash_to_height.len())
            .field("declared", &self.requests.len())
            .finish()
    }
}

impl Default for BlocksPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl BlocksPipeline {
    /// Create a new blocks pipeline.
    pub(super) fn new() -> Self {
        Self {
            pending_blocks: BTreeSet::new(),
            downloaded: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            requests: ManagerRequests::default(),
            hash_to_wallets: HashMap::new(),
        }
    }

    /// Queue blocks with their heights and per-block interested wallet sets.
    ///
    /// Returns how many were not already tracked, so progress counts each block once.
    pub(super) fn queue(
        &mut self,
        blocks: impl IntoIterator<Item = (FilterMatchKey, BTreeSet<WalletId>)>,
        scan: u64,
    ) -> usize {
        let mut newly_tracked = 0;
        for (key, wallets) in blocks {
            let hash = *key.hash();
            if !self.tracks(&hash) {
                self.pending_blocks.insert((key.height(), hash));
                self.hash_to_height.insert(hash, key.height());
                newly_tracked += 1;
            }
            let entry = self.hash_to_wallets.entry(hash).or_default();
            entry.0 = entry.0.max(scan);
            entry.1.extend(wallets);
        }
        newly_tracked
    }

    /// Whether `hash` is wanted, or downloaded and not yet taken.
    pub(super) fn tracks(&self, hash: &BlockHash) -> bool {
        self.hash_to_height.contains_key(hash) || self.hash_to_wallets.contains_key(hash)
    }

    /// Whether `hash` is still to be downloaded.
    pub(super) fn wants(&self, hash: &BlockHash) -> bool {
        self.hash_to_height.contains_key(hash)
    }

    /// Check if the pipeline has completed all work.
    pub(super) fn is_complete(&self) -> bool {
        self.hash_to_height.is_empty()
            && self.downloaded.is_empty()
            && self.pending_blocks.is_empty()
    }

    #[cfg(test)]
    pub(super) fn has_pending_requests(&self) -> bool {
        !self.hash_to_height.is_empty()
    }

    /// Keep the lowest ready blocks in the download window.
    pub(super) fn send_pending(&mut self) -> SyncResult<()> {
        for &(height, hash) in &self.pending_blocks {
            if self.requests.len() >= MAX_DECLARED_AHEAD {
                break;
            }
            let key = RequestKey::Block(hash);
            if self.requests.id(&key).is_some() || self.requests.delayed(&key, RequestRoute::Any) {
                continue;
            }
            let msg = BlockRequest {
                height,
                hash,
            }
            .into_message();
            if self.requests.send(key, height, msg, Priority::Blocks, RequestRoute::Any)?.is_none()
            {
                break;
            }
        }
        Ok(())
    }

    /// Handle a received block using internal height mapping.
    ///
    /// Returns `true` if this was a wanted block, `false` if unrequested.
    pub(super) fn receive_block(&mut self, block: &HashedBlock) -> bool {
        let hash = *block.hash();
        let Some(height) = self.hash_to_height.remove(&hash) else {
            tracing::debug!("Ignoring unrequested block: {}", hash);
            return false;
        };
        self.requests.cancel(&RequestKey::Block(hash));
        self.pending_blocks.remove(&(height, hash));
        self.downloaded.insert((height, hash), block.clone());
        true
    }

    /// Take the next block that's safe to process in height order, along with
    /// the wallet set whose filters matched this block and the newest scan that asked.
    ///
    /// Returns None if:
    /// - No downloaded blocks available, or
    /// - Waiting for a lower-height block still pending
    pub(super) fn take_next_ordered_block(
        &mut self,
    ) -> Option<(HashedBlock, u32, BTreeSet<WalletId>, u64)> {
        let (lowest_downloaded, _) = *self.downloaded.keys().next()?;

        // Check if any pending blocks have lower heights
        if let Some(&(min_pending, _)) = self.pending_blocks.first() {
            if min_pending < lowest_downloaded {
                return None; // Wait for lower block
            }
        }

        let (_, block) = self.downloaded.pop_first()?;
        let (scan, wallets) = self.hash_to_wallets.remove(block.hash()).unwrap_or_default();
        Some((block, lowest_downloaded, wallets, scan))
    }

    /// Every block queued or downloaded.
    pub(super) fn hashes(&self) -> Vec<BlockHash> {
        let downloaded = self.downloaded.values().map(|b| *b.hash());
        self.hash_to_height.keys().copied().chain(downloaded).collect()
    }

    /// Drop queued and downloaded blocks from the old branch.
    pub(super) fn drop_blocks(&mut self, gone: &HashSet<BlockHash>) {
        self.hash_to_height.retain(|hash, _| !gone.contains(hash));
        self.hash_to_wallets.retain(|hash, _| !gone.contains(hash));
        self.downloaded.retain(|_, block| !gone.contains(block.hash()));
        self.pending_blocks.retain(|(_, hash)| !gone.contains(hash));
        for hash in gone {
            self.requests.cancel(&RequestKey::Block(*hash));
        }
    }

    /// Add a block that was loaded from storage (skip download).
    ///
    /// Used when blocks are already persisted from a previous sync.
    pub(super) fn add_from_storage(
        &mut self,
        block: HashedBlock,
        height: u32,
        wallets: BTreeSet<WalletId>,
        scan: u64,
    ) {
        let hash = *block.hash();
        if let Some(pending) = self.hash_to_height.remove(&hash) {
            self.requests.cancel(&RequestKey::Block(hash));
            self.pending_blocks.remove(&(pending, hash));
        }
        let entry = self.hash_to_wallets.entry(hash).or_default();
        entry.0 = entry.0.max(scan);
        entry.1.extend(wallets);
        self.downloaded.insert((height, hash), block);
    }
}

#[cfg(test)]
mod tests {
    use dashcore::blockdata::block::Block;

    use super::*;

    fn make_test_block(n: u8) -> Block {
        use dashcore::blockdata::block::Header;
        let header = Header {
            version: dashcore::blockdata::block::Version::from_consensus(1),
            prev_blockhash: BlockHash::from_byte_array([n; 32]),
            merkle_root: dashcore::TxMerkleNode::all_zeros(),
            time: n as u32,
            bits: dashcore::CompactTarget::from_consensus(0),
            nonce: n as u32,
        };
        Block {
            header,
            txdata: vec![],
        }
    }

    #[test]
    fn test_blocks_pipeline_new() {
        let pipeline = BlocksPipeline::new();
        assert!(pipeline.hash_to_height.is_empty());
        assert!(pipeline.is_complete());
    }

    #[test]
    fn test_queue_block() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        pipeline.queue([(FilterMatchKey::new(100, block.block_hash()), BTreeSet::new())], 0);

        assert_eq!(pipeline.hash_to_height.len(), 1);
        assert!(!pipeline.is_complete());
        assert!(pipeline.has_pending_requests());
    }

    #[test]
    fn test_queue_multiple() {
        let mut pipeline = BlocksPipeline::new();
        let block1 = make_test_block(1);
        let block2 = make_test_block(2);
        let block3 = make_test_block(3);
        pipeline.queue(
            [
                (FilterMatchKey::new(100, block1.block_hash()), BTreeSet::new()),
                (FilterMatchKey::new(101, block2.block_hash()), BTreeSet::new()),
                (FilterMatchKey::new(102, block3.block_hash()), BTreeSet::new()),
            ],
            0,
        );

        assert_eq!(pipeline.hash_to_height.len(), 3);
        assert_eq!(pipeline.pending_blocks.len(), 3);
        assert!(pipeline.pending_blocks.contains(&(100, block1.block_hash())));
        assert!(pipeline.pending_blocks.contains(&(101, block2.block_hash())));
        assert!(pipeline.pending_blocks.contains(&(102, block3.block_hash())));
    }

    #[test]
    fn test_receive_block_with_height() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let hash = block.block_hash();

        pipeline.queue([(FilterMatchKey::new(100, block.block_hash()), BTreeSet::new())], 0);

        assert!(pipeline.receive_block(&HashedBlock::from(&block)));
        assert!(pipeline.hash_to_height.is_empty());
        assert_eq!(pipeline.downloaded.len(), 1);
        assert!(pipeline.pending_blocks.is_empty());
        assert_eq!(*pipeline.downloaded.get(&(100, hash)).unwrap().hash(), hash);
    }

    #[test]
    fn test_receive_block_unrequested() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);

        assert!(!pipeline.receive_block(&HashedBlock::from(&block)));
        assert!(pipeline.downloaded.is_empty());
    }

    #[test]
    fn test_take_next_ordered_block_in_order() {
        let mut pipeline = BlocksPipeline::new();
        let block1 = make_test_block(1);
        let block2 = make_test_block(2);
        let hash1 = block1.block_hash();
        let hash2 = block2.block_hash();

        pipeline.add_from_storage(HashedBlock::from(&block2), 101, BTreeSet::new(), 0);
        pipeline.pending_blocks.insert((100, BlockHash::all_zeros()));

        // Cannot take block 2 yet - waiting for block at height 100
        assert!(pipeline.take_next_ordered_block().is_none());

        pipeline.pending_blocks.remove(&(100, BlockHash::all_zeros()));
        pipeline.add_from_storage(HashedBlock::from(&block1), 100, BTreeSet::new(), 0);

        let (block, height, _, _) = pipeline.take_next_ordered_block().unwrap();
        assert_eq!(height, 100);
        assert_eq!(*block.hash(), hash1);

        let (block, height, _, _) = pipeline.take_next_ordered_block().unwrap();
        assert_eq!(height, 101);
        assert_eq!(*block.hash(), hash2);

        assert!(pipeline.take_next_ordered_block().is_none());
    }

    #[test]
    fn test_take_next_ordered_block_waits_for_pending() {
        let mut pipeline = BlocksPipeline::new();
        let block2 = make_test_block(2);

        pipeline.pending_blocks.insert((100, BlockHash::all_zeros()));
        pipeline.add_from_storage(HashedBlock::from(&block2), 101, BTreeSet::new(), 0);

        assert!(pipeline.take_next_ordered_block().is_none());

        pipeline.pending_blocks.remove(&(100, BlockHash::all_zeros()));

        let (_, height, _, _) = pipeline.take_next_ordered_block().unwrap();
        assert_eq!(height, 101);
    }

    #[test]
    fn test_add_from_storage() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let hash = block.block_hash();

        pipeline.add_from_storage(HashedBlock::from(&block), 100, BTreeSet::new(), 0);
        assert_eq!(pipeline.downloaded.len(), 1);

        let (taken_block, height, _, _) = pipeline.take_next_ordered_block().unwrap();
        assert_eq!(height, 100);
        assert_eq!(*taken_block.hash(), hash);
    }

    #[test]
    fn test_is_complete() {
        let mut pipeline = BlocksPipeline::new();
        assert!(pipeline.is_complete());

        let block = make_test_block(1);
        pipeline.add_from_storage(HashedBlock::from(&block), 100, BTreeSet::new(), 0);
        assert!(!pipeline.is_complete());

        pipeline.take_next_ordered_block();
        assert!(pipeline.is_complete());
    }

    #[test]
    fn test_is_complete_with_pending_heights() {
        let mut pipeline = BlocksPipeline::new();
        assert!(pipeline.is_complete());

        pipeline.pending_blocks.insert((100, BlockHash::all_zeros()));
        assert!(!pipeline.is_complete());

        pipeline.pending_blocks.remove(&(100, BlockHash::all_zeros()));
        assert!(pipeline.is_complete());
    }

    #[test]
    fn test_queue_propagates_wallet_set_through_take_next() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let hash = block.block_hash();
        let wallets: BTreeSet<WalletId> = BTreeSet::from([[1u8; 32], [2u8; 32]]);

        pipeline.queue([(FilterMatchKey::new(100, hash), wallets.clone())], 0);
        assert!(pipeline.receive_block(&HashedBlock::from(&block)));

        let (taken_block, height, taken_wallets, _) = pipeline.take_next_ordered_block().unwrap();
        assert_eq!(*taken_block.hash(), hash);
        assert_eq!(height, 100);
        assert_eq!(taken_wallets, wallets);
    }

    #[test]
    fn test_queue_merges_wallet_sets_for_repeat_hashes() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let hash = block.block_hash();
        let wallets_a: BTreeSet<WalletId> = BTreeSet::from([[1u8; 32]]);
        let wallets_b: BTreeSet<WalletId> = BTreeSet::from([[2u8; 32], [3u8; 32]]);

        pipeline.queue([(FilterMatchKey::new(100, hash), wallets_a.clone())], 0);
        assert_eq!(pipeline.hash_to_height.len(), 1);
        pipeline.queue([(FilterMatchKey::new(100, hash), wallets_b.clone())], 0);
        assert_eq!(pipeline.hash_to_height.len(), 1);

        assert!(pipeline.receive_block(&HashedBlock::from(&block)));

        let (_, _, taken_wallets, _) = pipeline.take_next_ordered_block().unwrap();
        let mut expected = wallets_a;
        expected.extend(wallets_b);
        assert_eq!(taken_wallets, expected);
    }

    #[test]
    fn test_queue_does_not_re_enqueue_downloaded_hash() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let hash = block.block_hash();
        let wallets_a: BTreeSet<WalletId> = BTreeSet::from([[1u8; 32]]);
        let wallets_b: BTreeSet<WalletId> = BTreeSet::from([[2u8; 32]]);

        pipeline.queue([(FilterMatchKey::new(100, hash), wallets_a.clone())], 0);
        assert!(pipeline.receive_block(&HashedBlock::from(&block)));
        assert_eq!(pipeline.downloaded.len(), 1);
        assert!(pipeline.hash_to_height.is_empty());

        // Late-arriving match for the same hash must not re-enqueue.
        pipeline.queue([(FilterMatchKey::new(100, hash), wallets_b.clone())], 0);
        assert!(pipeline.hash_to_height.is_empty());
        assert_eq!(pipeline.downloaded.len(), 1);

        let (_, _, taken_wallets, _) = pipeline.take_next_ordered_block().unwrap();
        let mut expected = wallets_a;
        expected.extend(wallets_b);
        assert_eq!(taken_wallets, expected);
    }

    #[test]
    fn test_add_from_storage_merges_wallet_sets() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);
        let wallets_a: BTreeSet<WalletId> = BTreeSet::from([[1u8; 32]]);
        let wallets_b: BTreeSet<WalletId> = BTreeSet::from([[2u8; 32]]);

        pipeline.add_from_storage(HashedBlock::from(&block), 100, wallets_a.clone(), 0);
        pipeline.add_from_storage(HashedBlock::from(&block), 100, wallets_b.clone(), 0);

        let (_, _, taken_wallets, _) = pipeline.take_next_ordered_block().unwrap();
        let mut expected = wallets_a;
        expected.extend(wallets_b);
        assert_eq!(taken_wallets, expected);
    }

    /// BL-1212: a block added from storage twice keeps the newest scan, in either order.
    #[test]
    fn add_from_storage_keeps_the_newest_scan() {
        for scans in [[2, 1], [1, 2]] {
            let mut pipeline = BlocksPipeline::new();
            let block = make_test_block(1);
            for scan in scans {
                pipeline.add_from_storage(HashedBlock::from(&block), 100, BTreeSet::new(), scan);
            }
            let (_, _, _, scan) = pipeline.take_next_ordered_block().unwrap();
            assert_eq!(scan, 2, "added with {scans:?}");
        }
    }

    #[test]
    fn test_receive_block_duplicate() {
        let mut pipeline = BlocksPipeline::new();
        let block = make_test_block(1);

        pipeline.queue([(FilterMatchKey::new(100, block.block_hash()), BTreeSet::new())], 0);

        assert!(pipeline.receive_block(&HashedBlock::from(&block)));
        assert_eq!(pipeline.downloaded.len(), 1);

        assert!(!pipeline.receive_block(&HashedBlock::from(&block)));
        assert_eq!(pipeline.downloaded.len(), 1);
    }
}
