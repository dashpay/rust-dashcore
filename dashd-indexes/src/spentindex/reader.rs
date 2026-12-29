// SPDX-License-Identifier: MIT

//! The spent index's reader: Core's `GetSpentInfo`, a point read through the driver's
//! [`KeyedView`] or over the DB alone.

use std::sync::Arc;

use dashd_chainstate::subscriber::{KeyedView, SubscriberError};
use dashd_store::{KvEngine, KvRead};

use super::SPENT;
use crate::{
    IndexError, IndexStatus, IndexSummary, SpentIndexKey, SpentIndexReader, SpentIndexValue,
};

/// How often a keyed read is made before it fails. The view makes many attempts in each, so only
/// commits that never pause reach the end.
const ROUNDS: u32 = 64;

type Get = dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, IndexError> + Send + Sync;

/// The spent index's reads, with progress from `status`.
pub struct StoredSpentIndex {
    get: Box<Get>,
    status: Arc<dyn IndexStatus>,
}

impl StoredSpentIndex {
    /// Reads through the driver's view, so a block's rows are readable once the index's
    /// `best_block()` reports it (Core's `WritesEagerly`). A keyed point read returns
    /// `Data` when all its attempts overlap writes; it is made at most `ROUNDS` times.
    pub fn keyed<E: KvEngine + Send + Sync + 'static>(
        view: KeyedView<E>,
        status: Arc<dyn IndexStatus>,
    ) -> Self {
        let get = move |key: &[u8]| stable(|| view.read(SPENT, key));
        Self {
            get: Box::new(get),
            status,
        }
    }

    /// Reads the DB alone: the read-only DB before the host opens the index.
    pub fn read_only<R: KvRead + Send + Sync + 'static>(
        db: Arc<R>,
        status: Arc<dyn IndexStatus>,
    ) -> Self {
        let get =
            move |key: &[u8]| db.get(SPENT, key).map_err(|err| IndexError::Store(err.to_string()));
        Self {
            get: Box::new(get),
            status,
        }
    }
}

fn stable<T>(read: impl Fn() -> Result<T, SubscriberError>) -> Result<T, IndexError> {
    let mut round = 1;
    loop {
        match read() {
            Ok(row) => return Ok(row),
            Err(SubscriberError::Data(_)) if round < ROUNDS => {
                round += 1;
                std::thread::yield_now();
            }
            Err(SubscriberError::Refused(fatal) | SubscriberError::Fatal(fatal)) => {
                return Err(IndexError::Store(fatal.0.message));
            }
            Err(err) => return Err(IndexError::Io(format!("spentindex read: {err}"))),
        }
    }
}

impl IndexStatus for StoredSpentIndex {
    fn summary(&self) -> IndexSummary {
        self.status.summary()
    }

    fn block_until_synced(&self) -> bool {
        self.status.block_until_synced()
    }
}

impl SpentIndexReader for StoredSpentIndex {
    // Core: v24.0.2 src/index/spentindex.cpp:41-44, :160-163
    fn spent_info(&self, key: &SpentIndexKey) -> Result<Option<SpentIndexValue>, IndexError> {
        (self.get)(&key.encode())?.map(|v| SpentIndexValue::decode(&v)).transpose()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use dashd_store::{Commit, KvBatch, MemoryEngine};

    use super::*;
    use crate::Txid;
    use crate::addressindex::{AddressHash, AddressType};
    use crate::spentindex::SPENTINDEX_DB;

    struct Status;

    impl IndexStatus for Status {
        fn summary(&self) -> IndexSummary {
            IndexSummary {
                name: "spentindex",
                synced: true,
                best_block_height: 0,
            }
        }

        fn block_until_synced(&self) -> bool {
            true
        }
    }

    fn key(b: u8, index: u32) -> SpentIndexKey {
        SpentIndexKey {
            txid: Txid::from([b; 32]),
            index,
        }
    }

    #[test]
    fn a_keyed_read_that_never_settles_ends_in_an_error() {
        let reads = Cell::new(0);
        let read = |settles_at: u32| {
            reads.set(0);
            stable(|| {
                reads.set(reads.get() + 1);
                if reads.get() == settles_at {
                    Ok(settles_at)
                } else {
                    Err(SubscriberError::Data("a commit on each attempt".into()))
                }
            })
        };
        assert_eq!(read(ROUNDS), Ok(ROUNDS), "the last round's row is still the answer");
        assert!(matches!(read(ROUNDS + 1), Err(IndexError::Io(_))));
        assert_eq!(reads.get(), ROUNDS);
    }

    #[test]
    fn the_db_reader_answers_one_key_and_reports_a_bad_value() {
        let db = Arc::new(MemoryEngine::new(&SPENTINDEX_DB));
        let value = SpentIndexValue {
            txid: Txid::from([3; 32]),
            input_index: 4,
            height: 5,
            amount: 6,
            address_type: AddressType::P2sh,
            address_hash: AddressHash::new([7; 20]),
        };
        let mut b = db.batch();
        b.put(SPENT, &key(1, 2).encode(), &value.encode());
        b.put(SPENT, &key(9, 0).encode(), &[1]);
        db.write(b, Commit::Durable).unwrap();
        let r = StoredSpentIndex::read_only(db, Arc::new(Status));
        assert_eq!(r.spent_info(&key(1, 2)).unwrap(), Some(value));
        assert_eq!(r.spent_info(&key(1, 3)).unwrap(), None);
        assert_eq!(r.spent_info(&key(2, 2)).unwrap(), None);
        assert!(matches!(r.spent_info(&key(9, 0)), Err(IndexError::Corrupt(_))));
        assert_eq!(r.summary().name, "spentindex");
    }
}
