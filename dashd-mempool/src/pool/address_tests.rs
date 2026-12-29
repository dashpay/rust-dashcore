//! IX2-9: the mempool address index (`txmempool.cpp:484-552` at v24.0.2).

use std::sync::Arc;

use dash_consensus::coins::Coin;
use dash_consensus::script::AddressType;
use dash_consensus::{Tx, TxRef};
use dash_dml::MnList;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use super::{AddressIndex, MempoolAddressDelta, MempoolAddressKey};
use crate::accept::view::InputView;
use crate::api::MempoolRead;
use crate::options::MemPoolOptions;
use crate::pool::spent::tests::{external, p2pkh, p2sh};
use crate::pool::{EntryMetadata, Mempool, PoolState};
use crate::types::MemPoolRemovalReason;

const P2PKH: AddressType = AddressType::P2pkOrP2pkh;
const P2SH: AddressType = AddressType::P2sh;

fn enabled() -> MemPoolOptions {
    MemPoolOptions {
        address_index_enabled: true,
        ..MemPoolOptions::default()
    }
}

fn tx(n: u32, inputs: &[OutPoint], outputs: &[(i64, Vec<u8>)]) -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        2,
        TxType::new(0),
        inputs.iter().map(|p| TxIn::new(*p, vec![].into(), u32::MAX)).collect(),
        outputs.iter().map(|(v, s)| TxOut::from_duffs(*v, s.clone().into())).collect(),
        n,
        vec![],
    )))
}

/// `add_unchecked` then `addAddressIndex` with the entry's time, as `Finalize` does.
fn admit(pool: &mut PoolState, tx: &TxRef, view: &InputView, time: i64) {
    let metadata = EntryMetadata {
        fee: 1_000,
        time,
        ..EntryMetadata::default()
    };
    let entry = pool.new_entry(tx.clone(), metadata);
    pool.add_unchecked(entry, &MnList::default_pre_dip3());
    let time = pool.get_iter(&tx.txid()).unwrap().metadata().time;
    pool.add_address_index(tx, time, view);
}

fn key(t: AddressType, b: u8, txid: TxHash, index: u32, spent: bool) -> MempoolAddressKey {
    MempoolAddressKey {
        address_type: t,
        address_bytes: [b; 20],
        txid,
        index,
        spent,
    }
}

fn receive(time: i64, amount: i64) -> MempoolAddressDelta {
    MempoolAddressDelta {
        time,
        amount,
        prev_txid: TxHash::from([0; 32]),
        prev_out: 0,
    }
}

fn spend(time: i64, amount: i64, prevout: OutPoint) -> MempoolAddressDelta {
    MempoolAddressDelta {
        time,
        amount: -amount,
        prev_txid: prevout.txid(),
        prev_out: prevout.index(),
    }
}

/// Inputs: a P2PKH coin, a non-standard coin and one the view lacks; outputs: P2PKH, P2SH and
/// a non-standard script.
fn mixed() -> (TxRef, InputView) {
    let tx = tx(
        1,
        &[external(1), external(2), external(3)],
        &[(40, p2pkh(0xa1)), (50, p2sh(0xb2)), (60, vec![0x51])],
    );
    let view = [
        (external(1), Coin::new(11, &p2pkh(0xa1), 7, false)),
        (external(2), Coin::new(22, &[0x51], 7, false)),
    ]
    .into_iter()
    .collect();
    (tx, view)
}

/// `addAddressIndex` (`tm:484-527`): the P2PKH input is a spend row with the negated value and
/// its prevout, the P2PKH and P2SH outputs are receive rows; the non-standard input and output
/// and the coin the view lacks are skipped. The inserted list is inputs first, then outputs.
#[test]
fn add_indexes_classified_inputs_and_outputs() {
    let mut pool = PoolState::new(enabled());
    let (tx, view) = mixed();
    admit(&mut pool, &tx, &view, 1_700);
    let id = tx.txid();
    let rows = pool.address_deltas(&[(P2PKH, [0xa1; 20]), (P2SH, [0xb2; 20])]);
    assert_eq!(
        rows,
        vec![
            (key(P2PKH, 0xa1, id, 0, false), receive(1_700, 40)),
            (key(P2PKH, 0xa1, id, 0, true), spend(1_700, 11, external(1))),
            (key(P2SH, 0xb2, id, 1, false), receive(1_700, 50)),
        ]
    );
    assert_eq!(
        pool.address_inserted(&id),
        Some(
            &[
                key(P2PKH, 0xa1, id, 0, true),
                key(P2PKH, 0xa1, id, 0, false),
                key(P2SH, 0xb2, id, 1, false),
            ][..]
        )
    );
    assert!(pool.address_deltas(&[(P2SH, [0xa1; 20]), (P2PKH, [0x51; 20])]).is_empty());
}

/// `m_address_index_enabled` false (`tm:486`): nothing is stored.
#[test]
fn a_disabled_index_stores_nothing() {
    let mut pool = PoolState::default();
    let (tx, view) = mixed();
    admit(&mut pool, &tx, &view, 1_700);
    assert!(pool.address_deltas(&[(P2PKH, [0xa1; 20])]).is_empty());
    assert_eq!(pool.address_inserted(&tx.txid()), None);
}

/// The maps stay outside `DynamicMemoryUsage` (`txmempool.h:413-414`).
#[test]
fn the_maps_are_outside_the_usage() {
    let (tx, view) = mixed();
    let (mut on, mut off) = (PoolState::new(enabled()), PoolState::default());
    admit(&mut on, &tx, &view, 1_700);
    admit(&mut off, &tx, &view, 1_700);
    assert_eq!(on.dynamic_memory_usage(), off.dynamic_memory_usage());
}

/// `getAddressIndex` (`tm:529-541`): each requested address in request order, its rows in key
/// order, and a repeated address's rows again.
#[test]
fn the_read_follows_the_request_and_repeats() {
    let mut pool = PoolState::new(enabled());
    let a = tx(1, &[external(9)], &[(1, p2pkh(0x02)), (2, p2pkh(0x01))]);
    admit(&mut pool, &a, &InputView::default(), 5);
    let id = a.txid();
    let one = (key(P2PKH, 1, id, 1, false), receive(5, 2));
    let two = (key(P2PKH, 2, id, 0, false), receive(5, 1));
    assert_eq!(pool.address_deltas(&[(P2PKH, [2; 20]), (P2PKH, [1; 20])]), vec![two, one]);
    assert_eq!(
        pool.address_deltas(&[(P2PKH, [1; 20]), (P2PKH, [2; 20]), (P2PKH, [1; 20])]),
        vec![one, two, one]
    );
    assert!(pool.address_deltas(&[]).is_empty());
}

/// `CMempoolAddressDeltaKeyCompare`: type, then bytes and txid by their raw bytes (not the
/// reversed hex), then index, then spent.
#[test]
fn keys_order_by_raw_bytes() {
    let mut low = [0u8; 32];
    low[0] = 1;
    low[31] = 2;
    let mut high = [0u8; 32];
    high[0] = 2;
    high[31] = 1;
    let (low, high) = (TxHash::from(low), TxHash::from(high));
    assert!(low.to_string() > high.to_string());
    assert!(key(P2PKH, 1, low, 0, false) < key(P2PKH, 1, high, 0, false));
    let mut bytes = [0u8; 20];
    bytes[19] = 0xff;
    let first = MempoolAddressKey {
        address_bytes: bytes,
        ..key(P2PKH, 0, high, 0, false)
    };
    assert!(first < key(P2PKH, 1, low, 0, false));
    assert!(key(P2PKH, 9, high, 9, true) < key(P2SH, 0, low, 0, false));
    assert!(key(P2PKH, 1, low, 1, true) < key(P2PKH, 1, low, 2, false));
    assert!(key(P2PKH, 1, low, 1, false) < key(P2PKH, 1, low, 1, true));

    let mut pool = PoolState::new(enabled());
    let txs: Vec<TxRef> =
        (0..8).map(|n| tx(n, &[external(10 + n as u8)], &[(1, p2pkh(3))])).collect();
    for t in &txs {
        admit(&mut pool, t, &InputView::default(), 5);
    }
    let mut ids: Vec<TxHash> = txs.iter().map(|t| t.txid()).collect();
    ids.sort_by_key(|id| id.as_bytes().to_vec());
    let read: Vec<TxHash> =
        pool.address_deltas(&[(P2PKH, [3; 20])]).iter().map(|(k, _)| k.txid).collect();
    assert_eq!(read, ids);
}

/// `removeAddressIndex` from `removeUnchecked` (`tm:745`) on each removal path: a size-limit
/// eviction, a block's confirmation and a conflict. The rows and the list go; another
/// transaction's rows for the same address stay.
#[test]
fn removal_drops_the_rows_and_the_list() {
    let address = [(P2PKH, [0xa1; 20])];
    let (spender, view) = mixed();
    let other = tx(2, &[external(4)], &[(7, p2pkh(0xa1))]);
    let rival = tx(3, &[external(1)], &[(8, vec![0x51])]);
    let kept = vec![(key(P2PKH, 0xa1, other.txid(), 0, false), receive(9, 7))];
    let removals: [&dyn Fn(&mut PoolState); 4] = [
        &|p| {
            p.trim_to_size(0);
        },
        &|p| p.remove_for_block(std::slice::from_ref(&spender), 1, &MnList::default_pre_dip3()),
        &|p| p.remove_conflicts(&rival),
        &|p| p.remove_recursive(&spender, MemPoolRemovalReason::Manual),
    ];
    for (n, remove) in removals.iter().enumerate() {
        let mut pool = PoolState::new(enabled());
        admit(&mut pool, &spender, &view, 1_700);
        admit(&mut pool, &other, &InputView::default(), 9);
        remove(&mut pool);
        assert!(!pool.exists(&spender.txid()), "path {n}");
        assert_eq!(pool.address_inserted(&spender.txid()), None, "path {n}");
        let want = if pool.exists(&other.txid()) {
            kept.clone()
        } else {
            vec![]
        };
        assert_eq!(pool.address_deltas(&address), want, "path {n}");
        assert!(pool.address_deltas(&[(P2SH, [0xb2; 20])]).is_empty(), "path {n}");
    }
}

/// Core's `std::map::insert` (`tm:507`, `:522`, `:526`): a second add of one transaction keeps
/// the first rows and the first list.
#[test]
fn a_repeated_add_keeps_the_first_rows() {
    let mut index = AddressIndex::default();
    let (tx, view) = mixed();
    index.add(tx.txid(), &tx, 1, &view);
    index.add(tx.txid(), &tx, 2, &InputView::default());
    assert!(index.deltas.values().all(|d| d.time == 1));
    assert_eq!(index.deltas.len(), 3);
    assert_eq!(index.inserted[&tx.txid()].len(), 3);
    index.remove(&tx.txid());
    assert!(index.deltas.is_empty() && index.inserted.is_empty());
    index.remove(&tx.txid());
}

/// `getAddressIndex` through the trait on the state and through the locked handle.
#[test]
fn the_read_goes_through_the_state_and_the_handle() {
    let mempool = Mempool::new(enabled());
    let (tx, view) = mixed();
    admit(&mut mempool.write(), &tx, &view, 1_700);
    let address = [(P2SH, [0xb2; 20])];
    let want = vec![(key(P2SH, 0xb2, tx.txid(), 1, false), receive(1_700, 50))];
    assert_eq!(MempoolRead::address_deltas(&*mempool.read(), &address), want);
    assert_eq!(MempoolRead::address_deltas(&mempool, &address), want);
}
