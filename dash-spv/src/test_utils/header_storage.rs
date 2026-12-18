use std::collections::HashMap;
use std::future;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use dashcore::block::Header as BlockHeader;
use dashcore::{BlockHash, TxMerkleNode};

use crate::error::{StorageError, StorageResult};
use crate::storage::{
    BlockHeaderStorage, BlockHeaderTip, PersistentBlockHeaderStorage, PersistentStorage,
};
use crate::test_utils::corrupt_file;
use crate::types::HashedBlockHeader;

/// Stores headers 0 to 20000 in `storage`, persisted in `dir`, then corrupts the tip segment
/// and evicts it from the cache, so reading the tip fails with `StorageError::Corruption`.
pub async fn corrupt_header_tip(storage: &mut PersistentBlockHeaderStorage, dir: &Path) {
    let headers: Vec<_> =
        BlockHeader::dummy_batch(0..20_001).iter().map(HashedBlockHeader::from).collect();
    storage.store_headers(&headers).await.unwrap();
    storage.persist(dir).await.unwrap();
    corrupt_file(&dir.join("block_headers/segment_000002.dat"));
    // Reading the two lower segments evicts the tip segment from the cache.
    storage.load_headers(0..20_000).await.unwrap();
}

/// A [`BlockHeaderStorage`] that answers hash and height lookups from a map
/// and nothing else. A header it returns carries the mapped hash on a dummy
/// header, with its mapped merkle root if any. Everything else is inert.
#[derive(Default)]
pub struct MockHeaderStorage {
    pub heights: HashMap<BlockHash, u32>,
    pub merkle_roots: HashMap<BlockHash, TxMerkleNode>,
}

impl MockHeaderStorage {
    pub fn new(heights: HashMap<BlockHash, u32>) -> Self {
        Self {
            heights,
            merkle_roots: HashMap::new(),
        }
    }
}

#[async_trait]
impl BlockHeaderStorage for MockHeaderStorage {
    async fn store_headers(&mut self, _: &[HashedBlockHeader]) -> StorageResult<()> {
        Ok(())
    }
    async fn store_headers_at_height(
        &mut self,
        _: &[HashedBlockHeader],
        _: u32,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn load_headers(&self, _: Range<u32>) -> StorageResult<Vec<HashedBlockHeader>> {
        Ok(vec![])
    }
    async fn get_tip_height(&self) -> Option<u32> {
        None
    }
    async fn get_tip(&self) -> StorageResult<Option<BlockHeaderTip>> {
        Ok(None)
    }
    async fn get_start_height(&self) -> Option<u32> {
        None
    }
    async fn get_header(&self, height: u32) -> StorageResult<Option<HashedBlockHeader>> {
        Ok(self.heights.iter().find(|(_, h)| **h == height).map(|(hash, _)| {
            let mut header = BlockHeader::dummy(height);
            if let Some(merkle_root) = self.merkle_roots.get(hash) {
                header.merkle_root = *merkle_root;
            }
            HashedBlockHeader::with_trusted_hash(header, *hash)
        }))
    }
    async fn get_header_height_by_hash(&self, hash: &BlockHash) -> StorageResult<Option<u32>> {
        Ok(self.heights.get(hash).copied())
    }
    async fn truncate_above(&mut self, target_height: u32) -> StorageResult<()> {
        self.heights.retain(|_, h| *h <= target_height);
        Ok(())
    }
}

/// Header storage answering from `inner`, except that reading the block
/// `unreadable` fails once it has been read `readable` times, as it does
/// when its header segment stops reading partway through. When `hangs`,
/// that read never completes instead.
pub struct FailingFrom {
    pub inner: MockHeaderStorage,
    pub unreadable: BlockHash,
    pub readable: usize,
    pub reads: AtomicUsize,
    pub hangs: bool,
}

impl FailingFrom {
    async fn read<T>(&self, block_hash: &BlockHash, read: StorageResult<T>) -> StorageResult<T> {
        if *block_hash == self.unreadable
            && self.reads.fetch_add(1, Ordering::Relaxed) >= self.readable
        {
            if self.hangs {
                future::pending::<()>().await;
            }
            return Err(StorageError::ReadFailed("the header segment is unreadable".into()));
        }
        read
    }
}

#[async_trait]
impl BlockHeaderStorage for FailingFrom {
    async fn store_headers(&mut self, headers: &[HashedBlockHeader]) -> StorageResult<()> {
        self.inner.store_headers(headers).await
    }
    async fn store_headers_at_height(
        &mut self,
        headers: &[HashedBlockHeader],
        height: u32,
    ) -> StorageResult<()> {
        self.inner.store_headers_at_height(headers, height).await
    }
    async fn load_headers(&self, range: Range<u32>) -> StorageResult<Vec<HashedBlockHeader>> {
        self.inner.load_headers(range).await
    }
    async fn get_header(&self, height: u32) -> StorageResult<Option<HashedBlockHeader>> {
        let header = self.inner.get_header(height).await;
        match header.as_ref().ok().and_then(|header| header.as_ref()).map(|header| *header.hash()) {
            Some(block_hash) => self.read(&block_hash, header).await,
            None => header,
        }
    }
    async fn get_tip_height(&self) -> Option<u32> {
        self.inner.get_tip_height().await
    }
    async fn get_tip(&self) -> StorageResult<Option<BlockHeaderTip>> {
        self.inner.get_tip().await
    }
    async fn get_start_height(&self) -> Option<u32> {
        self.inner.get_start_height().await
    }
    async fn get_header_height_by_hash(&self, hash: &BlockHash) -> StorageResult<Option<u32>> {
        self.read(hash, self.inner.get_header_height_by_hash(hash).await).await
    }
    async fn truncate_above(&mut self, target_height: u32) -> StorageResult<()> {
        self.inner.truncate_above(target_height).await
    }
}
