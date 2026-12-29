// SPDX-License-Identifier: MIT

//! The spent index's data object: one keyed row per input of a non-coinbase transaction, from the
//! block's undo data, deleted when the block is rewound.

use std::marker::PhantomData;

use dash_chain::{BlockRef, Needs};
use dash_consensus::Block;
use dash_consensus::coins::BlockUndoRef;
use dash_consensus::coins::compress::MAX_SPECIAL_SCRIPT_LEN;
use dash_primitives::TxIn;
use dashd_chainstate::subscriber::{
    BlockRows, CfRange, ConnectedBlock, DisconnectedBlock, DurableBelow, Row, RowSchema, StateRead,
    SubscriberData, SubscriberError,
};
use dashd_store::KvEngine;

use super::codec::{KEY_LEN, VALUE_LEN};
use super::{SPENT, SPENTINDEX_ROWS};
use crate::addressindex::{AddressHash, AddressType, address_bytes_from_script};
use crate::{SpentIndexKey, SpentIndexValue};

/// Core's `SpentIndex` as a subscriber's data object. It keeps no state beyond its rows.
pub struct SpentIndexData<E> {
    engine: PhantomData<fn() -> E>,
}

impl<E> SpentIndexData<E> {
    pub fn new() -> Self {
        Self {
            engine: PhantomData,
        }
    }
}

impl<E> Default for SpentIndexData<E> {
    fn default() -> Self {
        Self::new()
    }
}

fn data_err(message: String) -> SubscriberError {
    SubscriberError::Data(format!("spentindex: {message}"))
}

fn block<'a>(b: &BlockRef, data: Option<&'a Block>) -> Result<&'a Block, SubscriberError> {
    data.ok_or_else(|| data_err(format!("no block data for {}", b.hash)))
}

fn spent_key(input: &TxIn) -> SpentIndexKey {
    SpentIndexKey {
        txid: input.prevout().txid(),
        index: input.prevout().index(),
    }
}

// Core: v24.0.2 src/index/spentindex.cpp:61-119
fn append_rows(b: &ConnectedBlock<'_>) -> Result<Vec<Row>, SubscriberError> {
    let (at, height) = (&b.block, b.block.height);
    if height == 0 {
        return Ok(Vec::new());
    }
    let data = block(at, b.data)?;
    let mut bytes = b.undo.ok_or_else(|| data_err(format!("no undo data for {}", at.hash)))?;
    let undo = BlockUndoRef::decode(&mut bytes)
        .map_err(|err| data_err(format!("undo for {}: {err}", at.hash)))?;
    let txs = data.txs();
    if txs.len().checked_sub(1) != Some(undo.txs.len()) {
        return Err(data_err(format!(
            "undo data size mismatch for block {} (expected {}, got {})",
            at.hash,
            txs.len().wrapping_sub(1),
            undo.txs.len()
        )));
    }
    let mut rows = Vec::new();
    let mut buf = [0; MAX_SPECIAL_SCRIPT_LEN];
    for (tx, tx_undo) in txs[1..].iter().zip(&undo.txs) {
        let txid = tx.txid();
        if tx.inputs().len() != tx_undo.coins.len() {
            return Err(data_err(format!("undo data mismatch for tx {txid} in block {}", at.hash)));
        }
        for (j, (input, coin)) in tx.inputs().iter().zip(&tx_undo.coins).enumerate() {
            let (address_type, bytes) =
                address_bytes_from_script(coin.script_pubkey().expand(&mut buf))
                    .unwrap_or((AddressType::Unknown, [0; AddressHash::LEN]));
            let value = SpentIndexValue {
                txid,
                input_index: j as u32,
                height: height as i32,
                amount: coin.value(),
                address_type,
                address_hash: AddressHash::new(bytes),
            };
            rows.push(Row::Put(SPENT, spent_key(input).encode().to_vec(), value.encode().to_vec()));
        }
    }
    Ok(rows)
}

// Core: v24.0.2 src/index/spentindex.cpp:128-154
fn rewind_rows(b: &BlockRef, data: Option<&Block>) -> Result<Vec<Row>, SubscriberError> {
    if b.height == 0 {
        return Ok(Vec::new());
    }
    let inputs = block(b, data)?.txs().iter().skip(1).flat_map(|tx| tx.inputs());
    Ok(inputs.map(|input| Row::Delete(SPENT, spent_key(input).encode().to_vec())).collect())
}

impl<E: KvEngine + 'static> SubscriberData for SpentIndexData<E> {
    type E = E;
    type State = ();

    fn name(&self) -> &'static str {
        "spentindex"
    }

    fn needs(&self) -> Needs {
        Needs {
            block: true,
            undo: true,
        }
    }

    fn start_height(&self) -> u32 {
        0
    }

    fn schema(&self) -> &'static RowSchema {
        &SPENTINDEX_ROWS
    }

    fn initial_state(&self) {}

    fn connect(&self, b: &ConnectedBlock<'_>, _: &()) -> Result<(BlockRows, ()), SubscriberError> {
        let rows = append_rows(b)?;
        Ok((
            BlockRows {
                rows,
                file: None,
            },
            (),
        ))
    }

    // Core: v24.0.2 src/index/spentindex.cpp:121-156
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
        (KEY_LEN + VALUE_LEN + size_of::<Row>()) as u64
    }
}

#[cfg(test)]
mod tests {
    use dash_consensus::BlockId;
    use dash_consensus::coins::Coin;
    use dash_primitives::BlockHash;
    use dashd_store::MemoryEngine;

    use super::*;
    use crate::Txid;
    use crate::spentindex::fixture::{self, P2PKH, P2SH};

    fn at(height: u32) -> BlockRef {
        BlockRef {
            id: BlockId(height),
            hash: BlockHash::from([height as u8 + 0x40; 32]),
            height,
        }
    }

    fn data() -> SpentIndexData<MemoryEngine> {
        SpentIndexData::new()
    }

    fn connect(
        b: BlockRef,
        block: Option<&Block>,
        undo: Option<&[u8]>,
    ) -> Result<Vec<Row>, SubscriberError> {
        let b = ConnectedBlock {
            block: b,
            data: block,
            undo,
        };
        data().connect(&b, &()).map(|(rows, ())| {
            assert_eq!(rows.file, None);
            rows.rows
        })
    }

    fn prevout(b: u8, index: u32) -> SpentIndexKey {
        SpentIndexKey {
            txid: Txid::from([b; 32]),
            index,
        }
    }

    fn put(key: SpentIndexKey, value: SpentIndexValue) -> Row {
        Row::Put(SPENT, key.encode().to_vec(), value.encode().to_vec())
    }

    #[test]
    fn genesis_has_no_rows_and_reads_nothing() {
        assert_eq!(connect(at(0), None, None).unwrap(), []);
        assert_eq!(rewind_rows(&at(0), None).unwrap(), []);
    }

    #[test]
    fn a_coinbase_only_block_has_no_rows() {
        let block = fixture::block(vec![fixture::coinbase(1)]);
        let undo = fixture::undo(vec![]);
        assert_eq!(connect(at(3), Some(&block), Some(&undo)).unwrap(), []);
        assert_eq!(rewind_rows(&at(3), Some(&block)).unwrap(), []);
    }

    #[test]
    fn each_input_puts_its_spender_and_the_rewind_deletes_exactly_those_keys() {
        let (k0, k1, k2) = (prevout(1, 0), prevout(2, 5), prevout(3, 1));
        let tx1 = fixture::spend(&[k0, k1], 1);
        let tx2 = fixture::spend(&[k2], 2);
        let block = fixture::block(vec![fixture::coinbase(7), tx1.clone(), tx2.clone()]);
        let nonstandard = [0x51];
        let undo = fixture::undo(vec![
            vec![Coin::new(1_000, &P2PKH, 2, false), Coin::new(2_000, &P2SH, 3, true)],
            vec![Coin::new(3_000, &nonstandard, 4, false)],
        ]);
        let value = |tx: &dash_consensus::TxRef, j, amount, address_type, bytes| SpentIndexValue {
            txid: tx.txid(),
            input_index: j,
            height: 7,
            amount,
            address_type,
            address_hash: AddressHash::new(bytes),
        };
        let rows = connect(at(7), Some(&block), Some(&undo)).unwrap();
        let p2pkh = P2PKH[3..23].try_into().unwrap();
        let p2sh = P2SH[2..22].try_into().unwrap();
        assert_eq!(
            rows,
            [
                put(k0, value(&tx1, 0, 1_000, AddressType::P2pkOrP2pkh, p2pkh)),
                put(k1, value(&tx1, 1, 2_000, AddressType::P2sh, p2sh)),
                put(k2, value(&tx2, 0, 3_000, AddressType::Unknown, [0; 20])),
            ]
        );
        let deletes: Vec<_> =
            [k0, k1, k2].iter().map(|k| Row::Delete(SPENT, k.encode().to_vec())).collect();
        let b = DisconnectedBlock {
            block: at(7),
            data: Some(&block),
            undo: None,
        };
        assert_eq!(rewind_rows(&b.block, b.data).unwrap(), deletes);
    }

    #[test]
    fn undo_count_mismatches_are_refused_with_no_rows() {
        let tx1 = fixture::spend(&[prevout(1, 0), prevout(1, 1)], 1);
        let tx2 = fixture::spend(&[prevout(2, 0)], 2);
        let block = fixture::block(vec![fixture::coinbase(1), tx1, tx2]);
        let coin = || Coin::new(1, &P2SH, 1, false);
        for coins in [
            vec![vec![coin(), coin()]],
            vec![vec![coin(), coin()], vec![coin()], vec![]],
            vec![vec![coin()], vec![coin()]],
            vec![vec![coin(), coin()], vec![coin(), coin()]],
        ] {
            let undo = fixture::undo(coins);
            let err = connect(at(4), Some(&block), Some(&undo));
            assert!(matches!(err, Err(SubscriberError::Data(_))), "{err:?}");
        }
        let empty = fixture::block(vec![]);
        let err = connect(at(4), Some(&empty), Some(&fixture::undo(vec![])));
        assert!(matches!(err, Err(SubscriberError::Data(_))));
    }

    #[test]
    fn missing_or_bad_inputs_are_refused() {
        let block = fixture::block(vec![fixture::coinbase(1)]);
        let undo = fixture::undo(vec![]);
        for (data, undo) in
            [(None, Some(&undo[..])), (Some(&block), None), (Some(&block), Some(&[0xff][..]))]
        {
            assert!(matches!(connect(at(2), data, undo), Err(SubscriberError::Data(_))));
        }
        assert!(matches!(rewind_rows(&at(2), None), Err(SubscriberError::Data(_))));
    }

    #[test]
    fn the_schema_is_one_keyed_column_family_with_no_state() {
        let d = data();
        assert_eq!(d.schema().keyed_cfs, [SPENT]);
        assert!(d.schema().state_keys.is_empty() && !d.schema().inexact_only());
        assert!(d.encode_state(&()).is_empty());
        assert!(d.height_ranges(0, 10).is_empty());
        assert!(d.archive(&[]).is_empty());
        let row = Row::Put(SPENT, vec![0; KEY_LEN], vec![0; VALUE_LEN]);
        assert!(d.max_entry_bytes() >= row.bytes());
        assert_eq!((d.name(), d.start_height()), ("spentindex", 0));
        assert_eq!(
            d.needs(),
            Needs {
                block: true,
                undo: true
            }
        );
    }
}
