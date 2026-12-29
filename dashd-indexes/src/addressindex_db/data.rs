// SPDX-License-Identifier: MIT

//! The address index's data object: on append, a history row per receive and spend and the
//! unspent set's puts and deletes; on rewind, the same rows deleted and the spent outputs
//! restored, in Core's reverse order.

use std::marker::PhantomData;

use dash_chain::{BlockRef, Needs};
use dash_consensus::coins::compress::MAX_SPECIAL_SCRIPT_LEN;
use dash_consensus::coins::{BlockUndoRef, CoinRef};
use dash_consensus::{Block, TxRef};
use dash_primitives::{TxIn, TxOut};
use dashd_chainstate::subscriber::{
    BlockRows, CfRange, ConnectedBlock, DisconnectedBlock, DurableBelow, Row, RowSchema, StateRead,
    SubscriberData, SubscriberError,
};
use dashd_store::KvEngine;

use super::{ADDRESSINDEX_ROWS, HISTORY, HISTORY_VALUE_LEN, UNSPENT, encode_history_value};
use crate::Txid;
use crate::addressindex::{
    AddressHash, AddressIndexKey, AddressType, AddressUnspentKey, AddressUnspentValue,
    address_bytes_from_script,
};

/// The longest script with an address: an uncompressed P2PK.
const MAX_ADDRESS_SCRIPT_LEN: usize = 67;

/// Core's `AddressIndex` as a subscriber's data object. It keeps no state beyond its rows.
pub struct AddressIndexData<E> {
    engine: PhantomData<fn() -> E>,
}

impl<E> AddressIndexData<E> {
    pub fn new() -> Self {
        Self {
            engine: PhantomData,
        }
    }
}

impl<E> Default for AddressIndexData<E> {
    fn default() -> Self {
        Self::new()
    }
}

fn data_err(message: String) -> SubscriberError {
    SubscriberError::Data(format!("addressindex: {message}"))
}

fn address(script: &[u8]) -> Option<Address> {
    address_bytes_from_script(script).map(|(t, bytes)| (t, AddressHash::new(bytes)))
}

/// The block and its spent coins, after Core's block-level count check. Undo is not read at
/// height 0.
// Core: v24.0.2 src/index/addressindex.cpp:179-196, :285-310
fn inputs<'a>(
    b: &BlockRef,
    data: Option<&'a Block>,
    undo: Option<&'a [u8]>,
) -> Result<(&'a [TxRef], BlockUndoRef<'a>), SubscriberError> {
    let txs = data.ok_or_else(|| data_err(format!("no block data for {}", b.hash)))?.txs();
    let undo = if b.height == 0 {
        BlockUndoRef {
            txs: Vec::new(),
        }
    } else {
        let mut bytes = undo.ok_or_else(|| data_err(format!("no undo data for {}", b.hash)))?;
        BlockUndoRef::decode(&mut bytes)
            .map_err(|err| data_err(format!("undo for {}: {err}", b.hash)))?
    };
    if txs.len().checked_sub(1) != Some(undo.txs.len()) {
        return Err(data_err(format!(
            "undo data size mismatch for block {} (expected {}, got {})",
            b.hash,
            txs.len().wrapping_sub(1),
            undo.txs.len()
        )));
    }
    for (tx, tx_undo) in txs[1..].iter().zip(&undo.txs) {
        if tx.inputs().len() != tx_undo.coins.len() {
            return Err(data_err(format!(
                "undo data mismatch for tx {} in block {}",
                tx.txid(),
                b.hash
            )));
        }
    }
    Ok((txs, undo))
}

type Address = (AddressType, AddressHash);

/// A block's rows as Core's two entry lists: history first, then unspent, as Core's batch writes
/// them.
struct Rows {
    height: i32,
    rewind: bool,
    history: Vec<Row>,
    unspent: Vec<Row>,
}

impl Rows {
    fn new(height: u32, rewind: bool) -> Self {
        Self {
            height: height as i32,
            rewind,
            history: Vec::new(),
            unspent: Vec::new(),
        }
    }

    fn history(&mut self, a: Address, pos: usize, txid: Txid, index: usize, spent: bool, v: i64) {
        let key = AddressIndexKey {
            address_type: a.0,
            address_bytes: a.1,
            block_height: self.height,
            block_tx_pos: pos as u32,
            tx_hash: txid,
            tx_index: index as u32,
            tx_spent: spent,
        };
        let key = key.encode().to_vec();
        self.history.push(if self.rewind {
            Row::Delete(HISTORY, key)
        } else {
            Row::Put(HISTORY, key, encode_history_value(v).to_vec())
        });
    }

    /// A put of `value`, or a delete without one.
    fn unspent(&mut self, a: Address, txid: Txid, index: u32, value: Option<AddressUnspentValue>) {
        let key = AddressUnspentKey {
            address_type: a.0,
            address_bytes: a.1,
            tx_hash: txid,
            tx_index: index,
        };
        let key = key.encode().to_vec();
        self.unspent.push(match value {
            Some(v) => {
                let mut v = v.encode();
                v.shrink_to_fit();
                Row::Put(UNSPENT, key, v)
            }
            None => Row::Delete(UNSPENT, key),
        });
    }

    /// Receives: a history row and an unspent put on append; both deleted on rewind.
    // Core: v24.0.2 src/index/addressindex.cpp:232-249, :317-335
    fn outputs(&mut self, pos: usize, txid: Txid, outputs: &[TxOut]) {
        for (k, out) in outputs.iter().enumerate() {
            let script = out.script_pubkey().as_bytes();
            let Some(a) = address(script) else {
                continue;
            };
            self.history(a, pos, txid, k, false, out.value());
            let value = AddressUnspentValue {
                amount: out.value(),
                tx_script: script.to_vec(),
                block_height: self.height,
            };
            self.unspent(a, txid, k as u32, (!self.rewind).then_some(value));
        }
    }

    /// Spends: a history row and an unspent delete on append; on rewind the history row's delete
    /// and the spent output restored at its own height from undo.
    // Core: v24.0.2 src/index/addressindex.cpp:209-230, :337-362
    fn inputs(&mut self, pos: usize, txid: Txid, inputs: &[TxIn], coins: &[CoinRef<'_>]) {
        let mut buf = [0; MAX_SPECIAL_SCRIPT_LEN];
        for (j, (input, coin)) in inputs.iter().zip(coins).enumerate() {
            let compressed = coin.script_pubkey();
            let script = compressed.expand(&mut buf);
            let Some(a) = address(script) else {
                continue;
            };
            self.history(a, pos, txid, j, true, coin.value().wrapping_neg());
            let restored = AddressUnspentValue {
                amount: coin.value(),
                tx_script: script.to_vec(),
                block_height: coin.height() as i32,
            };
            let prevout = input.prevout();
            self.unspent(a, prevout.txid(), prevout.index(), self.rewind.then_some(restored));
        }
    }

    fn into_rows(mut self) -> Vec<Row> {
        self.history.append(&mut self.unspent);
        self.history
    }
}

/// Each transaction after the coinbase in block order, its inputs then its outputs, then the
/// coinbase's outputs at position 0. Genesis has no rows.
// Core: v24.0.2 src/index/addressindex.cpp:168-274
fn append_rows(b: &ConnectedBlock<'_>) -> Result<Vec<Row>, SubscriberError> {
    if b.block.height == 0 {
        return Ok(Vec::new());
    }
    let (txs, undo) = inputs(&b.block, b.data, b.undo)?;
    let mut rows = Rows::new(b.block.height, false);
    for (i, (tx, tx_undo)) in txs[1..].iter().zip(&undo.txs).enumerate() {
        rows.inputs(i + 1, tx.txid(), tx.inputs(), &tx_undo.coins);
        rows.outputs(i + 1, tx.txid(), tx.outputs());
    }
    rows.outputs(0, txs[0].txid(), txs[0].outputs());
    Ok(rows.into_rows())
}

/// Each transaction after the coinbase in reverse block order, its outputs then its inputs, then
/// the coinbase's outputs. An output created and spent in one block is restored by its spender's
/// rewind, then deleted by its creator's.
// Core: v24.0.2 src/index/addressindex.cpp:284-391
fn rewind_rows(b: &DisconnectedBlock<'_>) -> Result<Vec<Row>, SubscriberError> {
    let (txs, undo) = inputs(&b.block, b.data, b.undo)?;
    let mut rows = Rows::new(b.block.height, true);
    for (i, (tx, tx_undo)) in txs[1..].iter().zip(&undo.txs).enumerate().rev() {
        rows.outputs(i + 1, tx.txid(), tx.outputs());
        rows.inputs(i + 1, tx.txid(), tx.inputs(), &tx_undo.coins);
    }
    rows.outputs(0, txs[0].txid(), txs[0].outputs());
    Ok(rows.into_rows())
}

impl<E: KvEngine + 'static> SubscriberData for AddressIndexData<E> {
    type E = E;
    type State = ();

    fn name(&self) -> &'static str {
        "addressindex"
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
        &ADDRESSINDEX_ROWS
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

    // Core: v24.0.2 src/index/addressindex.cpp:276-393
    fn stage_disconnected(
        &self,
        b: &DisconnectedBlock<'_>,
        _: &(),
        _: &DurableBelow<'_, E>,
    ) -> Result<(Vec<Row>, ()), SubscriberError> {
        Ok((rewind_rows(b)?, ()))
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

    /// The larger row: an unspent row with the longest script that has an address.
    fn max_entry_bytes(&self) -> u64 {
        let history = AddressIndexKey::LEN + HISTORY_VALUE_LEN;
        let unspent = AddressUnspentKey::LEN + 8 + 1 + MAX_ADDRESS_SCRIPT_LEN + 4;
        (history.max(unspent) + size_of::<Row>()) as u64
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use dash_consensus::BlockId;
    use dash_consensus::coins::Coin;
    use dash_primitives::BlockHash;
    use dashd_store::{Cf, MemoryEngine};

    use super::*;
    use crate::addressindex_db::fixture::{p2pkh, p2sh, tx};
    use crate::spentindex::fixture::{block, undo};

    const H: u32 = 7;
    const NONSTANDARD: [u8; 1] = [0x51];

    fn at(height: u32) -> BlockRef {
        BlockRef {
            id: BlockId(height),
            hash: BlockHash::from([height as u8 + 0x40; 32]),
            height,
        }
    }

    /// Core's block with a coinbase paying `a`, `t1` spending an earlier P2PKH output, `t2` paying
    /// a P2SH address and a non-standard script, and `t3` spending `t2`'s P2SH output.
    struct Sample {
        block: Block,
        undo: Vec<u8>,
        txids: [Txid; 4],
        a: Vec<u8>,
        b: Vec<u8>,
        c: Vec<u8>,
        d: Vec<u8>,
        earlier: (Txid, u32),
    }

    fn sample() -> Sample {
        let (a, b, c, d) = (p2pkh(0xa1), p2sh(0xb1), p2pkh(0xc1), p2pkh(0xd1));
        let earlier = (Txid::from([0xe1; 32]), 3);
        let odd = (Txid::from([0xe2; 32]), 0);
        let cb = tx(&[], &[(5_000, &a), (0, &[0x6a, 0x01, 0x00])], H);
        let t1 = tx(&[earlier], &[(990, &d)], 1);
        let t2 = tx(&[odd], &[(700, &b), (10, &NONSTANDARD)], 2);
        let t3 = tx(&[(t2.txid(), 0)], &[(650, &c)], 3);
        let undo = undo(vec![
            vec![Coin::new(1_000, &a, 2, false)],
            vec![Coin::new(40, &NONSTANDARD, 3, false)],
            vec![Coin::new(700, &b, H, false)],
        ]);
        Sample {
            txids: [cb.txid(), t1.txid(), t2.txid(), t3.txid()],
            block: block(vec![cb, t1, t2, t3]),
            undo,
            a,
            b,
            c,
            d,
            earlier,
        }
    }

    fn connect(
        b: BlockRef,
        data: Option<&Block>,
        undo: Option<&[u8]>,
    ) -> Result<Vec<Row>, SubscriberError> {
        let b = ConnectedBlock {
            block: b,
            data,
            undo,
        };
        let d = AddressIndexData::<MemoryEngine>::new();
        d.connect(&b, &()).map(|(rows, ())| {
            assert_eq!(rows.file, None);
            rows.rows
        })
    }

    fn rewind(
        b: BlockRef,
        data: Option<&Block>,
        undo: Option<&[u8]>,
    ) -> Result<Vec<Row>, SubscriberError> {
        rewind_rows(&DisconnectedBlock {
            block: b,
            data,
            undo,
        })
    }

    fn hist(
        script: &[u8],
        pos: u32,
        txid: Txid,
        index: u32,
        spent: bool,
        amount: Option<i64>,
    ) -> Row {
        let (address_type, address_bytes) = address(script).unwrap();
        let key = AddressIndexKey {
            address_type,
            address_bytes,
            block_height: H as i32,
            block_tx_pos: pos,
            tx_hash: txid,
            tx_index: index,
            tx_spent: spent,
        };
        let key = key.encode().to_vec();
        match amount {
            Some(v) => Row::Put(HISTORY, key, v.to_le_bytes().to_vec()),
            None => Row::Delete(HISTORY, key),
        }
    }

    fn unspent(script: &[u8], (txid, index): (Txid, u32), value: Option<(i64, i32)>) -> Row {
        let (address_type, address_bytes) = address(script).unwrap();
        let key = AddressUnspentKey {
            address_type,
            address_bytes,
            tx_hash: txid,
            tx_index: index,
        };
        let key = key.encode().to_vec();
        match value {
            Some((amount, block_height)) => {
                let value = AddressUnspentValue {
                    amount,
                    tx_script: script.to_vec(),
                    block_height,
                };
                Row::Put(UNSPENT, key, value.encode())
            }
            None => Row::Delete(UNSPENT, key),
        }
    }

    #[test]
    fn append_rows_are_cores_in_block_order_inputs_before_outputs() {
        let s = sample();
        let [cb, t1, t2, t3] = s.txids;
        let h = H as i32;
        let rows = connect(at(H), Some(&s.block), Some(&s.undo)).unwrap();
        assert_eq!(
            rows,
            [
                hist(&s.a, 1, t1, 0, true, Some(-1_000)),
                hist(&s.d, 1, t1, 0, false, Some(990)),
                hist(&s.b, 2, t2, 0, false, Some(700)),
                hist(&s.b, 3, t3, 0, true, Some(-700)),
                hist(&s.c, 3, t3, 0, false, Some(650)),
                hist(&s.a, 0, cb, 0, false, Some(5_000)),
                unspent(&s.a, s.earlier, None),
                unspent(&s.d, (t1, 0), Some((990, h))),
                unspent(&s.b, (t2, 0), Some((700, h))),
                unspent(&s.b, (t2, 0), None),
                unspent(&s.c, (t3, 0), Some((650, h))),
                unspent(&s.a, (cb, 0), Some((5_000, h))),
            ]
        );
    }

    #[test]
    fn rewind_rows_are_cores_in_reverse_order_outputs_before_inputs() {
        let s = sample();
        let [cb, t1, t2, t3] = s.txids;
        let rows = rewind(at(H), Some(&s.block), Some(&s.undo)).unwrap();
        assert_eq!(
            rows,
            [
                hist(&s.c, 3, t3, 0, false, None),
                hist(&s.b, 3, t3, 0, true, None),
                hist(&s.b, 2, t2, 0, false, None),
                hist(&s.d, 1, t1, 0, false, None),
                hist(&s.a, 1, t1, 0, true, None),
                hist(&s.a, 0, cb, 0, false, None),
                unspent(&s.c, (t3, 0), None),
                unspent(&s.b, (t2, 0), Some((700, H as i32))),
                unspent(&s.b, (t2, 0), None),
                unspent(&s.d, (t1, 0), None),
                unspent(&s.a, s.earlier, Some((1_000, 2))),
                unspent(&s.a, (cb, 0), None),
            ],
            "the earlier output comes back at its own height 2, not {H}"
        );
    }

    fn apply(state: &mut BTreeMap<(Cf, Vec<u8>), Vec<u8>>, rows: &[Row]) {
        for row in rows {
            let k = (row.cf(), row.key().to_vec());
            match row {
                Row::Put(_, _, v) => state.insert(k, v.clone()),
                Row::Delete(..) => state.remove(&k),
            };
        }
    }

    #[test]
    fn a_rewound_block_leaves_the_rows_as_they_were() {
        let s = sample();
        let mut state = BTreeMap::new();
        apply(&mut state, &[unspent(&s.a, s.earlier, Some((1_000, 2)))]);
        let before = state.clone();
        apply(&mut state, &connect(at(H), Some(&s.block), Some(&s.undo)).unwrap());
        assert_eq!(state.len(), 6 + 3, "six history rows, three unspent outputs");
        apply(&mut state, &rewind(at(H), Some(&s.block), Some(&s.undo)).unwrap());
        assert_eq!(state, before);
    }

    #[test]
    fn genesis_appends_nothing_and_its_rewind_needs_no_undo() {
        let s = sample();
        let genesis = block(vec![tx(&[], &[(5_000, &s.a)], 0)]);
        assert_eq!(connect(at(0), None, None).unwrap(), []);
        assert_eq!(connect(at(0), Some(&genesis), None).unwrap(), []);
        let cb = genesis.txs()[0].txid();
        let deletes = [
            Row::Delete(HISTORY, {
                let (address_type, address_bytes) = address(&s.a).unwrap();
                AddressIndexKey {
                    address_type,
                    address_bytes,
                    tx_hash: cb,
                    ..Default::default()
                }
                .encode()
                .to_vec()
            }),
            {
                let Row::Delete(_, key) = unspent(&s.a, (cb, 0), None) else {
                    unreachable!()
                };
                Row::Delete(UNSPENT, key)
            },
        ];
        assert_eq!(rewind(at(0), Some(&genesis), None).unwrap(), deletes);
    }

    #[test]
    fn count_mismatches_fail_with_no_rows() {
        let s = sample();
        let coin = || Coin::new(1, &s.b, 1, false);
        for coins in [
            vec![vec![coin()], vec![coin()]],
            vec![vec![coin()], vec![coin()], vec![coin()], vec![coin()]],
            vec![vec![coin()], vec![coin()], vec![]],
            vec![vec![coin()], vec![coin(), coin()], vec![coin()]],
        ] {
            let undo = undo(coins);
            for got in [
                connect(at(H), Some(&s.block), Some(&undo)),
                rewind(at(H), Some(&s.block), Some(&undo)),
            ] {
                assert!(matches!(got, Err(SubscriberError::Data(_))), "{got:?}");
            }
        }
        let empty = block(vec![]);
        for b in [at(H), at(0)] {
            let got = rewind(b, Some(&empty), Some(&undo(vec![])));
            assert!(matches!(got, Err(SubscriberError::Data(_))), "{got:?}");
        }
    }

    #[test]
    fn missing_or_bad_inputs_are_refused() {
        let s = sample();
        for (data, undo) in
            [(None, Some(&s.undo[..])), (Some(&s.block), None), (Some(&s.block), Some(&[0xff][..]))]
        {
            for got in [connect(at(H), data, undo), rewind(at(H), data, undo)] {
                assert!(matches!(got, Err(SubscriberError::Data(_))), "{got:?}");
            }
        }
    }

    #[test]
    fn the_schema_is_two_keyed_column_families_with_no_state() {
        let d = AddressIndexData::<MemoryEngine>::new();
        assert_eq!(d.schema().keyed_cfs, [HISTORY, UNSPENT]);
        assert!(d.schema().state_keys.is_empty() && !d.schema().inexact_only());
        assert!(d.encode_state(&()).is_empty());
        assert!(d.height_ranges(0, 10).is_empty());
        assert!(d.archive(&[]).is_empty());
        let p2pk = [&[0x41][..], &[4; 65], &[0xac]].concat();
        assert_eq!(p2pk.len(), MAX_ADDRESS_SCRIPT_LEN);
        let s = sample();
        let txs = [&[tx(&[], &[(5_000, &p2pk)], H)], &s.block.txs()[1..]].concat();
        let rows = connect(at(H), Some(&block(txs)), Some(&s.undo)).unwrap();
        assert!(rows.iter().all(|r| r.bytes() <= d.max_entry_bytes()), "{rows:?}");
        assert!(rows.iter().any(|r| r.bytes() == d.max_entry_bytes()), "the P2PK unspent row");
        assert_eq!((d.name(), d.start_height()), ("addressindex", 0));
        assert_eq!(
            d.needs(),
            Needs {
                block: true,
                undo: true
            }
        );
    }
}
