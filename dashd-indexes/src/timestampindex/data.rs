// SPDX-License-Identifier: MIT

//! The timestamp index's data object: one keyed row per block above genesis, deleted when the
//! block is rewound.

use std::marker::PhantomData;

use dash_chain::{BlockRef, Needs};
use dash_consensus::Block;
use dashd_chainstate::subscriber::{
    BlockRows, CfRange, ConnectedBlock, DisconnectedBlock, DurableBelow, Row, RowSchema, StateRead,
    SubscriberData, SubscriberError,
};
use dashd_store::KvEngine;

use super::codec::{KEY_LEN, TimestampKey, VALUE};
use super::{TIMESTAMP, TIMESTAMPINDEX_ROWS};

/// Core's `TimestampIndex` as a subscriber's data object. It keeps no state beyond its rows.
pub struct TimestampIndexData<E> {
    engine: PhantomData<fn() -> E>,
}

impl<E> TimestampIndexData<E> {
    pub fn new() -> Self {
        Self {
            engine: PhantomData,
        }
    }
}

impl<E> Default for TimestampIndexData<E> {
    fn default() -> Self {
        Self::new()
    }
}

/// The block's key, from the time in its header; `None` for genesis.
fn key(b: &BlockRef, data: Option<&Block>) -> Result<Option<Vec<u8>>, SubscriberError> {
    if b.height == 0 {
        return Ok(None);
    }
    let block = data.ok_or_else(|| {
        SubscriberError::Data(format!("timestampindex: no block data for {}", b.hash))
    })?;
    let key = TimestampKey {
        time: block.header().time(),
        hash: b.hash,
    };
    Ok(Some(key.encode().to_vec()))
}

// Core: v24.0.2 src/index/timestampindex.cpp:57-67
fn append_rows(b: &BlockRef, data: Option<&Block>) -> Result<Vec<Row>, SubscriberError> {
    Ok(key(b, data)?.map(|k| Row::Put(TIMESTAMP, k, VALUE.to_vec())).into_iter().collect())
}

// Core: v24.0.2 src/index/timestampindex.cpp:76-82
fn rewind_rows(b: &BlockRef, data: Option<&Block>) -> Result<Vec<Row>, SubscriberError> {
    Ok(key(b, data)?.map(|k| Row::Delete(TIMESTAMP, k)).into_iter().collect())
}

impl<E: KvEngine + 'static> SubscriberData for TimestampIndexData<E> {
    type E = E;
    type State = ();

    fn name(&self) -> &'static str {
        "timestampindex"
    }

    fn needs(&self) -> Needs {
        Needs {
            block: true,
            undo: false,
        }
    }

    fn start_height(&self) -> u32 {
        0
    }

    fn schema(&self) -> &'static RowSchema {
        &TIMESTAMPINDEX_ROWS
    }

    fn initial_state(&self) {}

    fn connect(&self, b: &ConnectedBlock<'_>, _: &()) -> Result<(BlockRows, ()), SubscriberError> {
        let rows = append_rows(&b.block, b.data)?;
        Ok((
            BlockRows {
                rows,
                file: None,
            },
            (),
        ))
    }

    // Core: v24.0.2 src/index/timestampindex.cpp:69-86
    fn stage_disconnected(
        &self,
        b: &DisconnectedBlock<'_>,
        _: &(),
        _: &DurableBelow<'_, E>,
    ) -> Result<(Vec<Row>, ()), SubscriberError> {
        Ok((rewind_rows(&b.block, b.data)?, ()))
    }

    fn archive(&self, _: &[Row]) -> Vec<Row> {
        Vec::new()
    }

    fn encode_state(&self, _: &()) -> Vec<Row> {
        Vec::new()
    }

    fn decode_state(
        &self,
        _: &[StateRead],
        _: &DurableBelow<'_, E>,
    ) -> Result<(), SubscriberError> {
        Ok(())
    }

    fn height_ranges(&self, _: u32, _: u32) -> Vec<CfRange> {
        Vec::new()
    }

    fn max_entry_bytes(&self) -> u64 {
        (KEY_LEN + VALUE.len() + size_of::<Row>()) as u64
    }
}

#[cfg(test)]
mod tests {
    use dash_consensus::{BlockId, Header};
    use dash_primitives::{BlockHash, BlockHeader};
    use dashd_store::MemoryEngine;

    use super::*;

    fn block(time: u32) -> Block {
        let base = BlockHeader::default();
        let header =
            BlockHeader::new(0x2000_0000, base.prev_hash(), base.merkle_root(), time, 0, 0);
        Block::new(Header::new(header), Vec::new())
    }

    fn at(height: u32) -> BlockRef {
        BlockRef {
            id: BlockId(height),
            hash: BlockHash::from([height as u8 + 0x40; 32]),
            height,
        }
    }

    fn data() -> TimestampIndexData<MemoryEngine> {
        TimestampIndexData::new()
    }

    fn rows(b: BlockRef, data: Option<&Block>) -> (Vec<Row>, Vec<Row>) {
        let connected = ConnectedBlock {
            block: b,
            data,
            undo: None,
        };
        let (put, ()) = self::data().connect(&connected, &()).unwrap();
        assert_eq!(put.file, None);
        (put.rows, rewind_rows(&b, data).unwrap())
    }

    #[test]
    fn a_block_puts_its_key_and_its_rewind_deletes_it() {
        let b = at(7);
        let data = block(0x6000_0001);
        let key = TimestampKey {
            time: 0x6000_0001,
            hash: b.hash,
        }
        .encode()
        .to_vec();
        let (put, delete) = rows(b, Some(&data));
        assert_eq!(put, [Row::Put(TIMESTAMP, key.clone(), vec![1])]);
        assert_eq!(delete, [Row::Delete(TIMESTAMP, key)]);
    }

    #[test]
    fn genesis_has_no_rows() {
        let data = block(1);
        assert_eq!(rows(at(0), Some(&data)), (Vec::new(), Vec::new()));
    }

    #[test]
    fn a_block_without_its_data_is_refused() {
        let d = data();
        let b = ConnectedBlock {
            block: at(3),
            data: None,
            undo: None,
        };
        assert!(matches!(d.connect(&b, &()), Err(SubscriberError::Data(_))));
        assert!(matches!(rewind_rows(&at(3), None), Err(SubscriberError::Data(_))));
    }

    #[test]
    fn the_schema_is_one_keyed_column_family_with_no_state() {
        let d = data();
        assert_eq!(d.schema().keyed_cfs, [TIMESTAMP]);
        assert!(d.schema().state_keys.is_empty() && !d.schema().inexact_only());
        assert!(d.encode_state(&()).is_empty());
        assert!(d.height_ranges(0, 10).is_empty());
        assert!(d.archive(&[]).is_empty());
        assert!(d.max_entry_bytes() >= Row::Put(TIMESTAMP, vec![0; KEY_LEN], vec![1]).bytes());
        assert_eq!((d.name(), d.start_height()), ("timestampindex", 0));
        assert_eq!(
            d.needs(),
            Needs {
                block: true,
                undo: false
            }
        );
    }
}
