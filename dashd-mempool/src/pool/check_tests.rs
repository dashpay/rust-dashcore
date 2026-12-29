//! BL-1074: `PoolState::check` derives each entry's children from `next_tx`
//! (`txmempool.cpp:1455-1467` at v24.0.2) and still catches a wrong children set.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use dash_consensus::{Tx, TxRef};
use dash_dml::MnList;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use crate::options::MemPoolOptions;
use crate::pool::{EntryMetadata, PoolState};

fn tx(n: u32, inputs: &[OutPoint]) -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        2,
        TxType::new(0),
        inputs.iter().map(|p| TxIn::new(*p, vec![].into(), u32::MAX)).collect(),
        vec![TxOut::from_duffs(1, vec![0x51].into()); 2],
        n,
        vec![],
    )))
}

fn add(pool: &mut PoolState, tx: &TxRef) {
    let entry = pool.new_entry(
        tx.clone(),
        EntryMetadata {
            fee: 1_000,
            time: 1_700_000_000,
            ..Default::default()
        },
    );
    pool.add_unchecked(entry, &MnList::default_pre_dip3());
}

/// A parent with two children spending its outputs 0 and 1, and an unrelated transaction.
fn family() -> (PoolState, TxHash, TxHash, TxHash) {
    let mut pool = PoolState::new(MemPoolOptions::default());
    let parent = tx(1, &[OutPoint::new(TxHash::from([7; 32]), 0)]);
    let first = tx(2, &[OutPoint::new(parent.txid(), 0)]);
    let second = tx(3, &[OutPoint::new(parent.txid(), 1)]);
    let stranger = tx(4, &[OutPoint::new(TxHash::from([8; 32]), 0)]);
    for tx in [&parent, &first, &second, &stranger] {
        add(&mut pool, tx);
    }
    pool.check();
    (pool, parent.txid(), first.txid(), stranger.txid())
}

fn check_fails(pool: &PoolState) -> bool {
    catch_unwind(AssertUnwindSafe(|| pool.check())).is_err()
}

/// Swaps the parent's first child for the stranger. Both are the same size with the same
/// fee, so the descendant stats, the score indexes and the memory usage still agree, and
/// only the children comparison can see it.
#[test]
fn check_catches_a_swapped_child() {
    let (mut pool, parent, first, stranger) = family();
    assert_eq!(pool.entries[&first].vsize, pool.entries[&stranger].vsize);
    let children = &mut pool.entries.get_mut(&parent).unwrap().children;
    assert!(children.remove(&first) && children.insert(stranger));
    assert!(check_fails(&pool));
}

/// `perf stat -e instructions:u` harness: about 2500 entries (1250 parents, each with one
/// child), then `BL1074_CHECKS` checks (default 0), so one check costs the difference.
#[test]
#[ignore = "perf harness"]
fn check_cost_at_2500_entries() {
    let mut pool = PoolState::new(MemPoolOptions::default());
    for n in 0..1250u32 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&n.to_le_bytes());
        let parent = tx(n, &[OutPoint::new(TxHash::from(seed), 0)]);
        let child = tx(n, &[OutPoint::new(parent.txid(), 0)]);
        add(&mut pool, &parent);
        add(&mut pool, &child);
    }
    assert_eq!(pool.entries.len(), 2500);
    let checks: u32 = std::env::var("BL1074_CHECKS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    for _ in 0..checks {
        pool.check();
    }
}
