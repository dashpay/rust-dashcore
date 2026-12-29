// SPDX-License-Identifier: MIT

//! The address index's reader: Core's `GetAddressIndex` and `GetAddressUnspentIndex`, scans
//! bounded to one address, through the driver's [`KeyedView`] or over the DB alone.

use std::ops::ControlFlow;
use std::sync::Arc;

use dashd_chainstate::subscriber::KeyedView;
use dashd_store::{Cf, KvEngine, KvRead};

use super::{HISTORY, UNSPENT, decode_history_value};
use crate::addressindex::{
    AddressHash, AddressIndexIteratorHeightKey, AddressIndexIteratorKey, AddressIndexKey,
    AddressType, AddressUnspentKey, AddressUnspentValue,
};
use crate::{AddressIndexReader, IndexError, IndexStatus, IndexSummary};

/// Lends the rows of a column family with a prefix, from a key on and through an optional last key.
type Range = dyn Fn(Cf, &[u8], &[u8], Option<&[u8]>, &mut dyn FnMut(&[u8], &[u8])) -> Result<(), IndexError>
    + Send
    + Sync;

/// The address index's reads, with progress from `status`.
pub struct StoredAddressIndex {
    range: Box<Range>,
    status: Arc<dyn IndexStatus>,
}

impl StoredAddressIndex {
    /// Reads through the driver's view, so a block's rows are readable once the index's
    /// `best_block()` reports it (Core's `WritesEagerly`).
    pub fn keyed<E: KvEngine + Send + Sync + 'static>(
        view: KeyedView<E>,
        status: Arc<dyn IndexStatus>,
    ) -> Self {
        let range = move |cf: Cf,
                          prefix: &[u8],
                          from: &[u8],
                          until: Option<&[u8]>,
                          visit: &mut dyn FnMut(&[u8], &[u8])| {
            view.visit_range(cf, prefix, from, until, visit)
                .map_err(|err| IndexError::Io(format!("addressindex read: {err}")))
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
        let range = move |cf: Cf,
                          prefix: &[u8],
                          from: &[u8],
                          until: Option<&[u8]>,
                          visit: &mut dyn FnMut(&[u8], &[u8])| {
            db.visit_prefix_from(cf, prefix, from, &mut |k, v| {
                if until.is_some_and(|until| k > until) {
                    return ControlFlow::Break(());
                }
                visit(k, v);
                ControlFlow::Continue(())
            })
            .map_err(|err| IndexError::Io(format!("addressindex read: {err}")))
        };
        Self {
            range: Box::new(range),
            status,
        }
    }

    fn rows<T>(
        &self,
        cf: Cf,
        prefix: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
        decode: impl Fn(&[u8], &[u8]) -> Result<T, IndexError>,
    ) -> Result<Vec<T>, IndexError> {
        let mut rows = Vec::new();
        let mut failed = None;
        (self.range)(cf, prefix, from, until, &mut |k, v| match decode(k, v) {
            Ok(row) => rows.push(row),
            Err(e) => _ = failed.get_or_insert(e),
        })?;
        failed.map_or(Ok(rows), Err)
    }
}

impl IndexStatus for StoredAddressIndex {
    fn summary(&self) -> IndexSummary {
        self.status.summary()
    }

    fn block_until_synced(&self) -> bool {
        self.status.block_until_synced()
    }
}

fn prefix(address_type: AddressType, address_bytes: AddressHash) -> [u8; 21] {
    AddressIndexIteratorKey {
        address_type,
        address_bytes,
    }
    .encode()
}

impl AddressIndexReader for StoredAddressIndex {
    /// Seeks to `start` only when both `start` and `end` are positive, as Core does, and stops
    /// after the last key at `end` when `end` is positive.
    ///
    /// The scan covers one address's rows in that range: a long-lived address with a long history
    /// is a long scan (BL-1048).
    // Core: v24.0.2 src/index/addressindex.cpp:49-82, :397-402
    fn address_index(
        &self,
        address_type: AddressType,
        address_bytes: AddressHash,
        start: i32,
        end: i32,
    ) -> Result<Vec<(AddressIndexKey, i64)>, IndexError> {
        let prefix = prefix(address_type, address_bytes);
        let from = if start > 0 && end > 0 {
            let at = AddressIndexIteratorHeightKey {
                address_type,
                address_bytes,
                block_height: start,
            };
            at.encode().to_vec()
        } else {
            prefix.to_vec()
        };
        let until = (end > 0).then(|| {
            let mut until = [0xff; AddressIndexKey::LEN];
            until[..prefix.len()].copy_from_slice(&prefix);
            until[prefix.len()..AddressIndexIteratorHeightKey::LEN]
                .copy_from_slice(&end.to_be_bytes());
            until
        });
        self.rows(HISTORY, &prefix, &from, until.as_ref().map(|u| &u[..]), |k, v| {
            Ok((AddressIndexKey::decode(k)?, decode_history_value(v)?))
        })
    }

    // Core: v24.0.2 src/index/addressindex.cpp:83-116, :404-408
    fn address_unspent(
        &self,
        address_type: AddressType,
        address_bytes: AddressHash,
    ) -> Result<Vec<(AddressUnspentKey, AddressUnspentValue)>, IndexError> {
        let prefix = prefix(address_type, address_bytes);
        self.rows(UNSPENT, &prefix, &prefix, None, |k, v| {
            Ok((AddressUnspentKey::decode(k)?, AddressUnspentValue::decode(v)?))
        })
    }
}

#[cfg(test)]
mod tests {
    use dashd_store::{Commit, KvBatch, MemoryEngine};

    use super::*;
    use crate::Txid;
    use crate::addressindex_db::{ADDRESSINDEX_DB, encode_history_value};

    struct Status;

    impl IndexStatus for Status {
        fn summary(&self) -> IndexSummary {
            IndexSummary {
                name: "addressindex",
                synced: true,
                best_block_height: 0,
            }
        }

        fn block_until_synced(&self) -> bool {
            true
        }
    }

    const PKH: AddressType = AddressType::P2pkOrP2pkh;
    const SH: AddressType = AddressType::P2sh;
    const BYTES: AddressHash = AddressHash::new([7; 20]);

    fn history(address_type: AddressType, height: i32, pos: u32, spent: bool) -> AddressIndexKey {
        AddressIndexKey {
            address_type,
            address_bytes: BYTES,
            block_height: height,
            block_tx_pos: pos,
            tx_hash: Txid::from([height as u8; 32]),
            tx_index: pos,
            tx_spent: spent,
        }
    }

    fn outpoint(address_type: AddressType, txid: u8, index: u32) -> AddressUnspentKey {
        AddressUnspentKey {
            address_type,
            address_bytes: BYTES,
            tx_hash: Txid::from([txid; 32]),
            tx_index: index,
        }
    }

    fn value(block_height: i32) -> AddressUnspentValue {
        AddressUnspentValue {
            amount: 10 + i64::from(block_height),
            tx_script: vec![0x51; block_height as usize],
            block_height,
        }
    }

    fn reader(rows: &[(Cf, Vec<u8>, Vec<u8>)]) -> StoredAddressIndex {
        let db = Arc::new(MemoryEngine::new(&ADDRESSINDEX_DB));
        let mut b = db.batch();
        for (cf, k, v) in rows {
            b.put(*cf, k, v);
        }
        db.write(b, Commit::Durable).unwrap();
        StoredAddressIndex::read_only(db, Arc::new(Status))
    }

    fn history_rows(keys: &[AddressIndexKey]) -> Vec<(Cf, Vec<u8>, Vec<u8>)> {
        let amount = |k: &AddressIndexKey| {
            i64::from(k.block_height)
                * if k.tx_spent {
                    -1
                } else {
                    1
                }
        };
        keys.iter()
            .map(|k| (HISTORY, k.encode().to_vec(), encode_history_value(amount(k)).to_vec()))
            .collect()
    }

    fn unspent_rows(
        rows: &[(AddressUnspentKey, AddressUnspentValue)],
    ) -> Vec<(Cf, Vec<u8>, Vec<u8>)> {
        rows.iter().map(|(k, v)| (UNSPENT, k.encode().to_vec(), v.encode())).collect()
    }

    #[test]
    fn the_iterator_prefix_is_a_prefix_of_both_key_kinds() {
        for address_type in [AddressType::Unknown, PKH, SH] {
            let p = prefix(address_type, BYTES);
            assert!(history(address_type, 3, 1, true).encode().starts_with(&p));
            assert!(outpoint(address_type, 3, 1).encode().starts_with(&p));
            let at = AddressIndexIteratorHeightKey {
                address_type,
                address_bytes: BYTES,
                block_height: 3,
            };
            assert!(history(address_type, 3, 0, false).encode().starts_with(&at.encode()));
        }
    }

    #[test]
    fn history_reads_cores_ranges_for_one_address() {
        let keys = [
            history(PKH, 1, 0, false),
            history(PKH, 2, 1, true),
            history(PKH, 2, 2, false),
            history(PKH, 3, 0, false),
            history(PKH, 5, 1, true),
            history(PKH, 0x100, 1, false),
        ];
        let others = [history(SH, 2, 1, false), history(AddressType::Unknown, 3, 0, false)];
        let mut other_bytes = history(PKH, 2, 0, false);
        other_bytes.address_bytes = AddressHash::new([8; 20]);
        let rows = [history_rows(&keys), history_rows(&others), history_rows(&[other_bytes])];
        let r = reader(&rows.concat());
        let read = |start, end| {
            let got = r.address_index(PKH, BYTES, start, end).unwrap();
            for (k, v) in &got {
                assert_eq!(
                    *v,
                    i64::from(k.block_height)
                        * if k.tx_spent {
                            -1
                        } else {
                            1
                        }
                );
            }
            got.into_iter().map(|(k, _)| k).collect::<Vec<_>>()
        };
        assert_eq!(read(0, 0), keys);
        assert_eq!(read(2, 3), keys[1..4]);
        assert_eq!(read(2, 0), keys, "a start with no end is ignored");
        assert_eq!(read(-4, 3), keys[..4], "a start of 0 or less is ignored");
        assert_eq!(read(0, 2), keys[..3], "the end is inclusive");
        assert_eq!(read(3, 3), keys[3..4]);
        assert_eq!(read(4, 4), []);
        assert_eq!(read(5, 2), []);
        assert_eq!(read(2, 0xff), keys[1..5]);
        assert_eq!(read(6, i32::MAX), keys[5..]);
        assert_eq!(r.address_index(SH, BYTES, 0, 0).unwrap(), [(others[0], 2)]);
        let empty = AddressHash::new([9; 20]);
        assert_eq!(r.address_index(PKH, empty, 0, 0).unwrap(), []);
        assert_eq!(r.address_unspent(PKH, BYTES).unwrap(), []);
    }

    #[test]
    fn addresses_differing_only_in_type_read_apart() {
        let pkh = (outpoint(PKH, 1, 0), value(4));
        let sh = (outpoint(SH, 1, 0), value(5));
        let unknown = (outpoint(AddressType::Unknown, 1, 0), value(6));
        let mut rows = unspent_rows(&[pkh.clone(), sh.clone(), unknown.clone()]);
        rows.extend(history_rows(&[history(PKH, 4, 0, false), history(SH, 5, 0, false)]));
        let r = reader(&rows);
        assert_eq!(r.address_unspent(PKH, BYTES).unwrap(), [pkh]);
        assert_eq!(r.address_unspent(SH, BYTES).unwrap(), [sh]);
        assert_eq!(r.address_unspent(AddressType::Unknown, BYTES).unwrap(), [unknown]);
        assert_eq!(r.address_index(PKH, BYTES, 0, 0).unwrap(), [(history(PKH, 4, 0, false), 4)]);
        assert_eq!(r.address_index(SH, BYTES, 0, 9).unwrap(), [(history(SH, 5, 0, false), 5)]);
    }

    #[test]
    fn unspent_rows_read_in_key_order() {
        let rows = [
            (outpoint(PKH, 1, 0), value(9)),
            (outpoint(PKH, 1, 1), value(3)),
            (outpoint(PKH, 2, 0), value(9)),
            (outpoint(PKH, 3, 7), value(3)),
            (outpoint(PKH, 4, 0), value(1)),
            (outpoint(PKH, 5, 0), value(9)),
        ];
        let r = reader(&unspent_rows(&rows));
        assert_eq!(r.address_unspent(PKH, BYTES).unwrap(), rows);
    }

    #[test]
    fn history_decoder_and_scan_refuse_trailing_and_short_keys() {
        let key = history(PKH, 2, 0, false).encode();
        for bad in [[key.as_slice(), &[0]].concat(), key[..key.len() - 1].to_vec()] {
            let err = AddressIndexKey::decode(&bad).unwrap_err();
            assert!(matches!(err, IndexError::Corrupt(_)));
            let r = reader(&[(HISTORY, bad, encode_history_value(1).to_vec())]);
            assert_eq!(r.address_index(PKH, BYTES, 1, 3), Err(err));
        }
    }

    #[test]
    fn unspent_decoder_and_scan_refuse_trailing_and_short_keys() {
        let key = outpoint(PKH, 2, 0).encode();
        for bad in [[key.as_slice(), &[0]].concat(), key[..key.len() - 1].to_vec()] {
            let err = AddressUnspentKey::decode(&bad).unwrap_err();
            assert!(matches!(err, IndexError::Corrupt(_)));
            let r = reader(&[(UNSPENT, bad, value(1).encode())]);
            assert_eq!(r.address_unspent(PKH, BYTES), Err(err));
        }
    }

    #[test]
    fn history_and_unspent_decoders_refuse_type_above_two() {
        let mut history = history(PKH, 2, 0, false).encode();
        history[0] = 3;
        assert_eq!(
            AddressIndexKey::decode(&history),
            Err(IndexError::Corrupt("AddressIndexKey: bad type byte".into()))
        );
        let mut unspent = outpoint(PKH, 2, 0).encode();
        unspent[0] = 3;
        assert_eq!(
            AddressUnspentKey::decode(&unspent),
            Err(IndexError::Corrupt("AddressUnspentKey: bad type byte".into()))
        );
    }

    #[test]
    fn a_bad_row_under_the_prefix_is_corrupt() {
        let good = history_rows(&[history(PKH, 1, 0, false)]);
        let short_value = (HISTORY, history(PKH, 2, 0, false).encode().to_vec(), vec![1; 7]);
        let r = reader(&[good.clone(), vec![short_value]].concat());
        assert!(matches!(r.address_index(PKH, BYTES, 0, 0), Err(IndexError::Corrupt(_))));
        assert_eq!(r.address_index(PKH, BYTES, 0, 1).unwrap().len(), 1);
        let short_key = (HISTORY, prefix(PKH, BYTES).to_vec(), encode_history_value(1).to_vec());
        let r = reader(&[good, vec![short_key]].concat());
        assert!(matches!(r.address_index(PKH, BYTES, 0, 0), Err(IndexError::Corrupt(_))));
        let bad_value = (UNSPENT, outpoint(PKH, 1, 0).encode().to_vec(), vec![0; 3]);
        let r = reader(&[bad_value]);
        assert!(matches!(r.address_unspent(PKH, BYTES), Err(IndexError::Corrupt(_))));
        assert_eq!(r.summary().name, "addressindex");
    }
}
