//! NetInstantSend's mempool half (PLAN-LK1b §6 S5) over MP1a-0's surface in `dashd_mempool::is`:
//! the accept-time answers ATMP asks under the pool lock, and `RemoveMempoolConflictsForLock`.
//! The listener's `TransactionAddedToMempool` and `TransactionRemovedFromMempool` halves are in
//! [`super::listener`].
//!
//! Lock order (MP1a §3): V turn, then the pool lock, then the manager's mutexes and the store's.
//! [`IsAcceptView`] runs under the pool lock and calls neither the pool nor V. Every
//! [`IsMempool`] call here is made with no manager, store or [`super::process::ResolvingLocks`]
//! mutex held: each manager call returns before it, and `ClearConflicting` runs after the pool
//! call returns, as Core releases `m_mempool.cs` before `ClearConflicting`
//! (`instantsend/net_instantsend.cpp:479-505`).

use std::sync::Arc;

use dash_consensus::Tx;
use dash_consensus::connect::{has_lock_inputs, lock_inputs};
use dash_consensus::primitives::TxHash;
use dash_kv::StoreError;
use dash_num::Hash256;
use dash_params::LlmqType;
use dashd_mempool::is::{IsAcceptHooks, IsMempool, IsReadFault};
use dashd_mempool::types::IsConflict;

use super::listener::{IsFaults, input_lock_request_id};
use super::manager::IsManager;
use super::process::clear_conflicting;
use super::seams::{IsSignerSeam, RecoveredSigs};
use super::{IsLockHash, LockedTx};

/// The store site a failed accept-time read names.
const ACCEPT: &str = "InstantSend AcceptToMemoryPool";

/// A failed read as Core's `CDBWrapper` throws it: logged, kept for the report of a throw no
/// caller catches, and answered as the `dbwrapper_error`'s `what`.
// Core: v24.0.6 src/dbwrapper.h:292-297
pub type ThrownRead = Arc<dyn Fn(StoreError) -> String + Send + Sync>;

/// The mempool's [`IsAcceptHooks`]: `CChainstateHelper`'s InstantSend reads over the manager and
/// recovered-signature store. A lock-store failure goes to [`IsFaults`] once and answers "no
/// lock", or under [`IsReadFault::Throw`] leaves through `thrown`.
/// Core: `v24.0.5 src/evo/chainhelper.cpp:79-109`.
pub struct IsAcceptView {
    pub manager: Arc<IsManager>,
    pub faults: Arc<dyn IsFaults>,
    pub thrown: ThrownRead,
    pub recsigs: Arc<dyn RecoveredSigs>,
    pub is_llmq: LlmqType,
}

impl IsAcceptView {
    fn read<T>(
        &self,
        read: Result<T, StoreError>,
        fault: IsReadFault,
        answer: T,
    ) -> Result<T, String> {
        read.or_else(|e| match fault {
            IsReadFault::Report => {
                self.faults.failed(ACCEPT, &e);
                Ok(answer)
            }
            IsReadFault::Throw => Err((self.thrown)(e)),
        })
    }
}

impl IsAcceptHooks for IsAcceptView {
    // Core: evo/chainhelper.cpp:87; instantsend/instantsend.cpp:513-516
    fn is_enabled(&self) -> bool {
        self.manager.is_instant_send_enabled()
    }

    /// `ConflictingISLockIfAny`, which ATMP rejects as `tx-txlock-conflict`
    /// (`validation.cpp:902-911`).
    // Core: evo/chainhelper.cpp:79-85; instantsend/instantsend.cpp:428-445
    fn conflicting_lock(&self, tx: &Tx, fault: IsReadFault) -> Result<Option<IsConflict>, String> {
        let found = self.read(self.manager.get_conflicting_lock(tx), fault, None)?;
        Ok(found.map(|(hash, lock)| IsConflict {
            lock_hash: Hash256::from(hash),
            txid: lock.txid(),
        }))
    }

    // Core: evo/chainhelper.cpp:91; instantsend/instantsend.cpp:409-426
    fn is_waiting_for_tx(&self, txid: &TxHash) -> bool {
        self.manager.is_waiting_for_tx(txid)
    }

    // Core: evo/chainhelper.cpp:89; instantsend/instantsend.cpp:400-407
    fn is_locked(&self, txid: &TxHash, fault: IsReadFault) -> Result<bool, String> {
        self.read(self.manager.is_locked(txid), fault, false)
    }

    /// A store fault goes as `fault` says; a reported recovered-signature fault is the
    /// [`RecoveredSigs`] implementation's own report.
    // Core: v24.0.5 src/evo/chainhelper.cpp:99-109
    fn has_instant_send_evidence(&self, tx: &Tx, fault: IsReadFault) -> Result<bool, String> {
        if !self.is_enabled() {
            return Ok(false);
        }
        let txid = tx.txid();
        if self.read(self.manager.is_locked(&txid), fault, false)? || self.is_waiting_for_tx(&txid)
        {
            return Ok(true);
        }
        if self.is_llmq == LlmqType::LlmqNone || !has_lock_inputs(tx) {
            return Ok(false);
        }
        let msg_hash = txid.as_bytes();
        for outpoint in lock_inputs(tx) {
            let id = input_lock_request_id(&outpoint);
            let sig = match fault {
                IsReadFault::Report => self.recsigs.get_recovered_sig(self.is_llmq, &id, msg_hash),
                IsReadFault::Throw => self
                    .recsigs
                    .try_get_recovered_sig(self.is_llmq, &id, msg_hash)
                    .map_err(|e| (self.thrown)(e))?,
            };
            if sig.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// `RemoveMempoolConflictsForLock(hash, islock)`: the pool's spenders of the lock's inputs that
/// are not its transaction, removed with their descendants (and the locked asset unlock's other
/// instances), then the spenders' tracking cleared.
// Core: instantsend/net_instantsend.cpp:479-505
pub(super) fn remove_mempool_conflicts_for_lock(
    mempool: &dyn IsMempool,
    manager: &IsManager,
    signer: Option<&Arc<dyn IsSignerSeam>>,
    hash: &IsLockHash,
    islock: &LockedTx,
) {
    let removed = mempool.remove_conflicts_for_lock(&islock.txid(), islock.inputs());
    for input in islock.inputs() {
        let spends = |tx: &&Arc<Tx>| tx.inputs().iter().any(|i| i.prevout() == *input);
        if let Some(tx) = removed.iter().find(spends) {
            tracing::info!(
                "RemoveMempoolConflictsForLock -- txid={}, mempool TX {} with input {}-{} \
                 conflicts with islock={}",
                islock.txid(),
                tx.txid(),
                input.txid(),
                input.index(),
                Hash256::from(*hash),
            );
        }
    }
    clear_conflicting(manager, signer, removed.iter());
}

#[cfg(test)]
#[path = "mempool_tests.rs"]
pub(super) mod tests;
