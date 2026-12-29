// SPDX-License-Identifier: MIT

//! The timestamp index's reader: Core's `GetBlockHashes` over the keyed rows, through the
//! driver's [`KeyedView`] or over the DB alone.

use std::sync::Arc;

use dashd_chainstate::subscriber::KeyedView;
use dashd_store::{KvEngine, KvRead};

use super::TIMESTAMP;
use super::codec::{KEY_LEN, TimestampKey, iterator_key};
use crate::{BlockHash, IndexError, IndexStatus, IndexSummary, TimestampIndexReader};

type Range = dyn Fn(&[u8], &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, IndexError> + Send + Sync;

/// The timestamp index's reads, with progress from `status`.
pub struct StoredTimestampIndex {
    range: Box<Range>,
    status: Arc<dyn IndexStatus>,
}

impl StoredTimestampIndex {
    /// Reads through the driver's view, so a block's row is readable once the index's
    /// `best_block()` reports it (Core's `WritesEagerly`).
    pub fn keyed<E: KvEngine + Send + Sync + 'static>(
        view: KeyedView<E>,
        status: Arc<dyn IndexStatus>,
    ) -> Self {
        let range = move |from: &[u8], until: &[u8]| {
            view.iter_range(TIMESTAMP, &[], from, Some(until))
                .map_err(|err| IndexError::Io(format!("timestampindex read: {err}")))
        };
        Self {
            range: Box::new(range),
            status,
        }
    }

    /// Reads the DB alone: the read-only DB before the host opens the index.
    pub fn read_only<R: KvRead + Send + Sync + 'static>(
        db: Arc<R>,
        status: Arc<dyn IndexStatus>,
    ) -> Self {
        let range = move |from: &[u8], until: &[u8]| {
            db.iter_prefix_from(TIMESTAMP, &[], from)
                .take_while(|r| r.as_ref().map_or(true, |(k, _)| k.as_slice() <= until))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| IndexError::Io(format!("timestampindex read: {err}")))
        };
        Self {
            range: Box::new(range),
            status,
        }
    }
}

impl IndexStatus for StoredTimestampIndex {
    fn summary(&self) -> IndexSummary {
        self.status.summary()
    }

    fn block_until_synced(&self) -> bool {
        self.status.block_until_synced()
    }
}

impl TimestampIndexReader for StoredTimestampIndex {
    /// Seeks to `low`'s prefix and stops after the last key at `high`, as Core's loop stops at
    /// the first key above it.
    // Core: v24.0.2 src/index/timestampindex.cpp:25-42, :90-93
    fn block_hashes(&self, high: u32, low: u32) -> Result<Vec<BlockHash>, IndexError> {
        if low > high {
            return Ok(Vec::new());
        }
        let mut until = [0xff; KEY_LEN];
        until[..4].copy_from_slice(&iterator_key(high));
        (self.range)(&iterator_key(low), &until)?
            .iter()
            .map(|(k, _)| TimestampKey::decode(k).map(|key| key.hash))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use dashd_store::{Commit, KvBatch, MemoryEngine};

    use super::*;
    use crate::timestampindex::TIMESTAMPINDEX_DB;

    struct Status;

    impl IndexStatus for Status {
        fn summary(&self) -> IndexSummary {
            IndexSummary {
                name: "timestampindex",
                synced: true,
                best_block_height: 0,
            }
        }

        fn block_until_synced(&self) -> bool {
            true
        }
    }

    fn put(db: &MemoryEngine, keys: &[&[u8]]) {
        let mut b = db.batch();
        for k in keys {
            b.put(TIMESTAMP, k, &[1]);
        }
        db.write(b, Commit::Durable).unwrap();
    }

    fn key(time: u32, b: u8) -> TimestampKey {
        TimestampKey {
            time,
            hash: BlockHash::from([b; 32]),
        }
    }

    fn hashes(keys: &[TimestampKey]) -> Vec<BlockHash> {
        keys.iter().map(|k| k.hash).collect()
    }

    #[test]
    fn the_db_reader_scans_low_through_high() {
        let db = Arc::new(MemoryEngine::new(&TIMESTAMPINDEX_DB));
        let keys = [key(9, 1), key(10, 2), key(10, 3), key(20, 1), key(21, 0), key(u32::MAX, 5)];
        put(&db, &keys.map(|k| k.encode()).iter().map(|k| &k[..]).collect::<Vec<_>>());
        let r = StoredTimestampIndex::read_only(db, Arc::new(Status));
        assert_eq!(r.block_hashes(20, 10).unwrap(), hashes(&keys[1..4]));
        assert_eq!(r.block_hashes(10, 10).unwrap(), hashes(&keys[1..3]));
        assert_eq!(r.block_hashes(u32::MAX, 0).unwrap(), hashes(&keys));
        assert_eq!(r.block_hashes(9, 10).unwrap(), []);
        assert_eq!(r.block_hashes(19, 11).unwrap(), []);
    }

    #[test]
    fn timestamp_decoder_and_scan_refuse_trailing_and_short_keys() {
        let key = key(5, 1).encode();
        for bad in [[key.as_slice(), &[0]].concat(), key[..key.len() - 1].to_vec()] {
            let err = TimestampKey::decode(&bad).unwrap_err();
            assert!(matches!(err, IndexError::Corrupt(_)));
            let db = Arc::new(MemoryEngine::new(&TIMESTAMPINDEX_DB));
            put(&db, &[&bad]);
            let r = StoredTimestampIndex::read_only(db, Arc::new(Status));
            assert_eq!(r.block_hashes(5, 5), Err(err));
            assert_eq!(r.block_hashes(4, 0).unwrap(), []);
        }
    }

    #[test]
    fn block_hashes_excludes_trailing_byte_after_high_all_ff_hash() {
        let last = key(5, 0xff);
        let bytes = last.encode();
        let db = Arc::new(MemoryEngine::new(&TIMESTAMPINDEX_DB));
        put(&db, &[&bytes, &[bytes.as_slice(), &[0]].concat()]);
        let r = StoredTimestampIndex::read_only(db, Arc::new(Status));
        assert_eq!(r.block_hashes(5, 5).unwrap(), [last.hash]);
        assert!(matches!(r.block_hashes(6, 5), Err(IndexError::Corrupt(_))));
    }
}
