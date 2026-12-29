//! IX2-4b: the mempool spent index (`txmempool.cpp:554-605` at v24.0.2).

use std::sync::Arc;

use dash_consensus::coins::Coin;
use dash_consensus::script::AddressType;
use dash_consensus::{Tx, TxRef};
use dash_dml::MnList;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use super::{MempoolSpentValue, SpentIndex};
use crate::accept::view::InputView;
use crate::api::MempoolRead;
use crate::options::MemPoolOptions;
use crate::pool::{EntryMetadata, Mempool, PoolState};
use crate::types::MemPoolRemovalReason;

pub(crate) fn p2pkh(byte: u8) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend([byte; 20]);
    script.extend([0x88, 0xac]);
    script
}

pub(crate) fn p2sh(byte: u8) -> Vec<u8> {
    let mut script = vec![0xa9, 0x14];
    script.extend([byte; 20]);
    script.push(0x87);
    script
}

pub(crate) fn tx(n: u32, inputs: &[OutPoint]) -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        2,
        TxType::new(0),
        inputs.iter().map(|p| TxIn::new(*p, vec![].into(), u32::MAX)).collect(),
        vec![TxOut::from_duffs(1, vec![0x51].into())],
        n,
        vec![],
    )))
}

pub(crate) fn external(n: u8) -> OutPoint {
    OutPoint::new(TxHash::from([n; 32]), u32::from(n))
}

/// A view holding a P2PKH coin of `1_000 * n` for each input, `n` its external byte.
pub(crate) fn p2pkh_view(tx: &Tx) -> InputView {
    tx.inputs()
        .iter()
        .map(|input| {
            let n = input.prevout().txid().as_bytes()[0];
            (input.prevout(), Coin::new(1_000 * i64::from(n), &p2pkh(n), 100, false))
        })
        .collect()
}

pub(crate) fn enabled() -> MemPoolOptions {
    MemPoolOptions {
        spent_index_enabled: true,
        ..MemPoolOptions::default()
    }
}

/// `add_unchecked` then `addSpentIndex`, as `Finalize` does.
pub(crate) fn admit(pool: &mut PoolState, tx: &TxRef, view: &InputView, fee: i64, time: i64) {
    let metadata = EntryMetadata {
        fee,
        time,
        ..EntryMetadata::default()
    };
    let entry = pool.new_entry(tx.clone(), metadata);
    pool.add_unchecked(entry, &MnList::default_pre_dip3());
    pool.add_spent_index(tx, view);
}

fn row(txid: TxHash, input_index: u32, amount: i64, ty: AddressType, b: u8) -> MempoolSpentValue {
    MempoolSpentValue {
        txid,
        input_index,
        height: -1,
        amount,
        address_type: ty,
        address_bytes: [b; 20],
    }
}

fn mixed() -> (TxRef, InputView) {
    let inputs = [external(1), external(2), external(3), external(4), external(5)];
    let tx = tx(1, &inputs);
    let view = [
        (external(1), Coin::new(11, &p2pkh(0xa1), 7, false)),
        (external(2), Coin::new(22, &p2sh(0xb2), 7, false)),
        (external(3), Coin::new(33, &[0x51], 7, false)),
        (external(5), Coin::new(55, &p2sh(0xc5), 7, false)),
    ]
    .into_iter()
    .collect();
    (tx, view)
}

/// `addSpentIndex` (`tm:554-584`): a P2PKH and two P2SH inputs get rows with their input index,
/// amount, height `-1`, type and bytes; the non-standard input and the one whose coin the view
/// lacks are skipped, and the inserted list is exactly the rows' keys.
#[test]
fn add_indexes_classified_inputs_and_skips_the_rest() {
    let mut pool = PoolState::new(enabled());
    let (tx, view) = mixed();
    admit(&mut pool, &tx, &view, 1_000, 0);
    let id = tx.txid();
    assert_eq!(pool.spent_info(&external(1)), Some(row(id, 0, 11, AddressType::P2pkOrP2pkh, 0xa1)));
    assert_eq!(pool.spent_info(&external(2)), Some(row(id, 1, 22, AddressType::P2sh, 0xb2)));
    assert_eq!(pool.spent_info(&external(3)), None);
    assert_eq!(pool.spent_info(&external(4)), None);
    assert_eq!(pool.spent_info(&external(5)), Some(row(id, 4, 55, AddressType::P2sh, 0xc5)));
    assert_eq!(pool.spent_inserted(&id), Some(&[external(1), external(2), external(5)][..]));
    let mut off = PoolState::default();
    admit(&mut off, &tx, &view, 1_000, 0);
    assert_eq!(pool.dynamic_memory_usage(), off.dynamic_memory_usage(), "not in the usage");
}

/// `m_spent_index_enabled` false (`tm:556`): nothing is stored.
#[test]
fn a_disabled_index_stores_nothing() {
    let mut pool = PoolState::default();
    let (tx, view) = mixed();
    admit(&mut pool, &tx, &view, 1_000, 0);
    assert_eq!(pool.spent_info(&external(1)), None);
    assert_eq!(pool.spent_inserted(&tx.txid()), None);
    assert_eq!(MempoolRead::spent_info(&pool, &external(2)), None);
}

/// `getSpentIndex` through the trait on the state and through the locked handle.
#[test]
fn spent_info_reads_through_the_state_and_the_handle() {
    let mempool = Mempool::new(enabled());
    let tx = tx(1, &[external(7)]);
    admit(&mut mempool.write(), &tx, &p2pkh_view(&tx), 1_000, 0);
    let want = Some(row(tx.txid(), 0, 7_000, AddressType::P2pkOrP2pkh, 7));
    assert_eq!(MempoolRead::spent_info(&*mempool.read(), &external(7)), want);
    assert_eq!(MempoolRead::spent_info(&mempool, &external(7)), want);
    assert_eq!(MempoolRead::spent_info(&mempool, &external(8)), None);
}

/// `removeSpentIndex` from `removeUnchecked` (`tm:746`): the rows and the list go.
#[test]
fn removal_drops_the_rows_and_the_list() {
    let mut pool = PoolState::new(enabled());
    let (tx, view) = mixed();
    admit(&mut pool, &tx, &view, 1_000, 0);
    pool.remove_recursive(&tx, MemPoolRemovalReason::Manual);
    assert_eq!(pool.spent_info(&external(1)), None);
    assert_eq!(pool.spent_info(&external(5)), None);
    assert_eq!(pool.spent_inserted(&tx.txid()), None);
}

/// Core's `std::map::insert` (`tm:577-581`): a second add for a key keeps the first row but still
/// lists the key for the second transaction, whose removal then erases the row. A second list for
/// the same txid is not kept.
#[test]
fn a_repeated_key_keeps_the_first_row_and_is_listed_twice() {
    let mut index = SpentIndex::default();
    let first = tx(1, &[external(1)]);
    let second = tx(2, &[external(1), external(2)]);
    index.add(first.txid(), &first, &p2pkh_view(&first));
    index.add(second.txid(), &second, &p2pkh_view(&second));
    let kept = row(first.txid(), 0, 1_000, AddressType::P2pkOrP2pkh, 1);
    assert_eq!(index.spent.get(&external(1)), Some(&kept));
    assert_eq!(index.inserted[&second.txid()], vec![external(1), external(2)]);

    index.add(second.txid(), &first, &p2pkh_view(&first));
    assert_eq!(index.inserted[&second.txid()], vec![external(1), external(2)]);

    index.remove(&second.txid());
    assert!(index.spent.is_empty());
    assert_eq!(index.inserted[&first.txid()], vec![external(1)]);
    index.remove(&first.txid());
    assert!(index.inserted.is_empty());
    index.remove(&first.txid());
}
