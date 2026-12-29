//! The pool's remove and block hooks feed the estimator (DEC-2678 QH); the accept hook's test is
//! `accept::package_tests::accepted_entries_reach_the_estimator`.

use std::sync::Arc;

use dash_consensus::{Tx, TxRef};
use dash_dml::MnList;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use super::{EstimatorTx, FeeEstimator};
use crate::Mempool;
use crate::pool::EntryMetadata;
use crate::types::MemPoolRemovalReason;

const HEIGHT: u32 = 10;

fn tx(n: u8) -> TxRef {
    let input = TxIn::new(OutPoint::new(TxHash::from([n; 32]), 0), vec![].into(), u32::MAX);
    Arc::new(Tx::new(Transaction::new(
        2,
        TxType::new(0),
        vec![input],
        vec![TxOut::from_duffs(1, vec![0x51].into())],
        0,
        vec![],
    )))
}

/// A pool feeding a fresh estimator at `HEIGHT`, holding `txs`, each tracked as valid.
fn pool_with(txs: &[&TxRef]) -> (Mempool, Arc<FeeEstimator>) {
    let estimator = Arc::new(FeeEstimator::default());
    estimator.process_block(HEIGHT, &[]);
    let pool = Mempool::default();
    pool.set_fee_estimator(Some(Arc::clone(&estimator)));
    {
        let mut state = pool.write();
        for tx in txs {
            let metadata = EntryMetadata {
                fee: 10_000,
                height: HEIGHT,
                ..Default::default()
            };
            let entry = state.new_entry((*tx).clone(), metadata);
            estimator.process_transaction(&EstimatorTx::from(&entry), true);
            state.add_unchecked(entry, &MnList::default_pre_dip3());
        }
    }
    (pool, estimator)
}

fn confirmed(estimator: &FeeEstimator) -> f64 {
    estimator.export(0).horizons[0].tx_ct_avg.iter().sum()
}

/// `removeUnchecked` calls `removeTx(hash, false)` for a reason other than a block: the entry is
/// no longer tracked and nothing is recorded as confirmed.
#[test]
fn a_removal_stops_tracking_the_entry() {
    let (a, b) = (tx(1), tx(2));
    let (pool, estimator) = pool_with(&[&a, &b]);
    pool.write().remove_recursive(&a, MemPoolRemovalReason::Conflict);
    assert!(!estimator.remove_tx(&a.txid(), false), "the hook dropped it");
    assert!(estimator.remove_tx(&b.txid(), false), "b is still tracked");
    assert_eq!(confirmed(&estimator), 0.0);
}

/// `removeForBlock` gives `processBlock` the block's transactions still in the pool, before any
/// leaves: the mined entry is recorded as confirmed, and one the block does not hold stays
/// tracked.
#[test]
fn a_connected_block_records_its_pool_transactions() {
    let (mined, other, absent) = (tx(1), tx(2), tx(3));
    let (pool, estimator) = pool_with(&[&mined, &other]);
    pool.write().remove_for_block(
        &[mined.clone(), absent],
        HEIGHT + 1,
        &MnList::default_pre_dip3(),
    );
    assert!(!pool.read().exists(&mined.txid()));
    assert_eq!(confirmed(&estimator), 1.0);
    assert_eq!(estimator.export(0).best_seen_height, HEIGHT + 1);
    assert!(!estimator.remove_tx(&mined.txid(), false));
    assert!(estimator.remove_tx(&other.txid(), false));
}

/// Without an estimator the hooks do nothing and the pool behaves as before.
#[test]
fn a_pool_without_an_estimator_feeds_none() {
    let a = tx(1);
    let pool = Mempool::default();
    let mut state = pool.write();
    let entry = state.new_entry(a.clone(), EntryMetadata::default());
    state.add_unchecked(entry, &MnList::default_pre_dip3());
    assert!(state.fee_estimator().is_none());
    state.remove_for_block(std::slice::from_ref(&a), 1, &MnList::default_pre_dip3());
    assert!(!state.exists(&a.txid()));
}
