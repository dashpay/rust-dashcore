//! The reads of the InstantSend signer's lock fee gate: the mempool's floor and whether a
//! transaction pays it, and the IS manager's non-locked transactions.
//!
//! Threads: every read is taken on the signer thread, which holds no leaf mutex then, so the lock
//! order stays V, pool, IS manager. A pool read is one read lock.

use std::sync::Arc;

use dash_consensus::primitives::TxHash;
use dash_consensus::{MAX_MONEY, TxRef};
use dashd_mempool::api::{MempoolHandle, RelayRead};
use dashd_mempool::options::MemPoolOptions;

use super::manager::IsManager;

/// `CFeeRate{MAX_MONEY}.GetFeePerK()`: the floor recorded when nothing more is locked.
// Core: v24.0.5 src/instantsend/signing.cpp:397, :408, :470
pub const NO_LOCK_FEE: i64 = MAX_MONEY;

/// The mempool as the lock fee gate reads it.
pub trait IsSignerPool: Send + Sync {
    /// `GetLockFeeFloor().GetFeePerK()`, `None` while locked transactions take up half of the
    /// mempool.
    // Core: v24.0.5 src/instantsend/signing.cpp:360-370 GetLockFeeFloor
    fn lock_fee_floor(&self) -> Option<i64>;
    /// `m_mempool.exists(txid)`.
    // Core: v24.0.5 src/instantsend/signing.cpp:462
    fn contains(&self, txid: &TxHash) -> bool;
    /// For each of `txids`, under one read: `None` when it is not in the mempool, else whether
    /// it pays `floor` (`MeetsLockFee`).
    // Core: v24.0.5 src/instantsend/signing.cpp:372-377, :413-423
    fn meets_lock_fee(&self, txids: &[TxHash], floor: i64) -> Vec<Option<bool>>;
}

/// The IS manager's non-locked transactions as the lock fee gate reads them.
pub trait IsSignerTracked: Send + Sync {
    // Core: v24.0.5 src/instantsend/instantsend.cpp:274-279 IsMinedNonLocked
    fn is_mined_non_locked(&self, txid: &TxHash) -> bool;
    // Core: v24.0.5 src/instantsend/instantsend.cpp:281-284 RemovePendingRetry
    fn remove_pending_retry(&self, txid: &TxHash);
    // Core: v24.0.5 src/instantsend/instantsend.cpp:264-272 GetUnminedNonLockedTxs
    fn unmined_non_locked_txs(&self) -> Vec<TxRef>;
}

impl IsSignerTracked for IsManager {
    fn is_mined_non_locked(&self, txid: &TxHash) -> bool {
        IsManager::is_mined_non_locked(self, txid)
    }

    fn remove_pending_retry(&self, txid: &TxHash) {
        IsManager::remove_pending_retry(self, txid);
    }

    fn unmined_non_locked_txs(&self) -> Vec<TxRef> {
        IsManager::unmined_non_locked_txs(self)
    }
}

/// `CFeeRate{fee, num_bytes}.GetFeePerK()`: integer duffs per 1000 bytes, 0 for no bytes.
// Core: v24.0.5 src/policy/feerate.cpp:12-21
pub fn fee_rate_per_k(fee: i64, num_bytes: u32) -> i64 {
    match i64::from(num_bytes) {
        0 => 0,
        size => fee.saturating_mul(1000) / size,
    }
}

/// `GetLockFeeFloor` over one pool read. A `-maxmempool` above the default does not raise the
/// stop: the other nodes have to hold these transactions too.
// Core: v24.0.5 src/instantsend/signing.cpp:360-370
pub fn lock_fee_floor(pool: &dyn RelayRead) -> Option<i64> {
    let max = pool.max_size_bytes().min(MemPoolOptions::default().max_size_bytes);
    let max_pinned_usage = max as u64 / 2;
    (pool.pinned_usage() <= max_pinned_usage).then(|| pool.instant_send_min_fee())
}

/// `MeetsLockFee` for the pool's entry of `txid`: a platform transfer pays, as
/// Platform sets its fee, else `CFeeRate{fee + nFeeDelta, vsize} >= floor`. `None` when it is not
/// in the pool.
// Core: v24.0.5 src/instantsend/signing.cpp:372-377, :413-425
pub fn meets_lock_fee(pool: &dyn RelayRead, txid: &TxHash, floor: i64) -> Option<bool> {
    let entry = pool.mining_entry(txid)?;
    Some(
        entry.tx.is_platform_transfer()
            || fee_rate_per_k(entry.modified_fee, entry.tx_size as u32) >= floor,
    )
}

/// The node's mempool as [`IsSignerPool`]. Without one (tests, and a node whose mempool has not
/// started), every transaction is in the pool and pays a zero floor, so no transaction is held
/// back.
#[derive(Clone, Default)]
pub struct MempoolLockFee(pub Option<Arc<dyn MempoolHandle>>);

impl IsSignerPool for MempoolLockFee {
    fn lock_fee_floor(&self) -> Option<i64> {
        match &self.0 {
            Some(pool) => pool.read(lock_fee_floor),
            None => Some(0),
        }
    }

    fn contains(&self, txid: &TxHash) -> bool {
        self.0.as_ref().is_none_or(|pool| pool.read(|r| r.exists(txid)))
    }

    fn meets_lock_fee(&self, txids: &[TxHash], floor: i64) -> Vec<Option<bool>> {
        match &self.0 {
            Some(pool) => {
                pool.read(|r| txids.iter().map(|txid| meets_lock_fee(r, txid, floor)).collect())
            }
            None => vec![Some(true); txids.len()],
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "lock_fee_tests.rs"]
mod tests;
