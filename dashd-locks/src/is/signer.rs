//! Core's `InstantSendSigner` (`instantsend/signing.{h,cpp}`): the lock checks, `ProcessTx`, the
//! input-lock votes, islock creation, the recovered-signature routing and the retry.
//!
//! Threads: `async_sign_if_member`, `select_quorum_for_signing` (SG1a) and an asset unlock's check
//! may wait on V, so they are never called on a thread with the no-wait mark. The signals-thread
//! hooks post [`IsSigner::process_tx`] to the listener's signer queue; the recovered-signature
//! listener runs on `recsigs` and on `sigsh-work` tasks.
//!
//! Deviations from Core:
//! - The parent's mined height is read from the block index on every check; Core's IS block-height
//!   cache is phase H.
//! - A store fault goes to `faults` and a signing fault to `abort`, once, and ends the call, where
//!   Core throws; on a `sigsh-work` task either is logged instead. [`SigningFault::Stopped`] ends
//!   it silently.
//! - One [`TxSource`] read stands in for Core's mempool lookup and `GetTransaction`
//!   (`signing.cpp:275-293`); a parent that enters the mempool between them gets the mempool
//!   line, not the mined-block one.
//! - `IsInstantSendMempoolSigningEnabled` is one adapter read, [`IsReads::mempool_signing_enabled`].
//! - A selected quorum whose base block has no ancestor at the cycle height creates no islock,
//!   where Core dereferences the missing ancestor.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use dash_consensus::primitives::{OutPoint, TxHash, TxType};
use dash_consensus::{Tx, TxRef};
use dash_evo::locks::wire::RecoveredSig;
use dash_evo::locks::{isdlock_hash, islock_request_id};
use dash_kv::StoreError;
use dash_llmq::signing::api::{
    QuorumSigning, RecoveredSigListener, RecoveredSigResult, SelectedQuorum, SignRequest,
    SigningFault,
};
use dash_num::Hash256;
use dash_params::{ChainSetup, LlmqType};
use dash_primitives::BlockHash;
use dashd_chainstate::chain::no_wait_marked;
use dashd_mempool::pool::fee_rate_to_string;
use parking_lot::Mutex;

use super::listener::{IsFaults, input_lock_request_id};
use super::lock_fee::{IsSignerPool, IsSignerTracked, NO_LOCK_FEE};
use super::seams::{IsStore, SignRequestId};
use super::unlock_check::{IsUnlockCheck, UnlockFault, UnlockLock};
use super::{IsLockHash, IsTipCache, LockedTx, lock_inputs};
use crate::signing::{IsLockView, TxSource};

/// [`TxSource`] with the transaction body: Core's `node::GetTransaction(nullptr, &mempool, ..)`.
pub trait IsTxSource: TxSource {
    /// The transaction and the block it was mined in, `None` for the mempool. Never waits on V,
    /// the signals queue or txindex catch-up; the same ordering rule as [`TxSource`].
    fn get_tx(&self, txid: &TxHash) -> dash_kv::Result<Option<(TxRef, Option<BlockHash>)>>;
    /// Waits until the transaction index has caught up with the active chain. Called only from
    /// the recovered-signature listener, never on the signals thread.
    // Core: v24.0.2 src/instantsend/signing.cpp:127-129 g_txindex->BlockUntilSyncedToCurrentChain
    fn wait_synced(&self);
}

/// The node state the IS signer reads besides the IS store and [`IsLockView`]. Every method
/// returns promptly and never waits on V or the signals queue; the listener hooks read
/// `blockchain_synced` and `has_chain_lock` on the signals thread.
pub trait IsReads: Send + Sync {
    // Core: v24.0.2 src/masternode/sync.h:79 IsBlockchainSynced
    fn blockchain_synced(&self) -> bool;
    /// `!LoadingBlocks() && GetSporkValue(SPORK_2_INSTANTSEND_ENABLED) == 0`.
    // Core: v24.0.2 src/instantsend/signing.cpp:120-123 IsInstantSendMempoolSigningEnabled
    fn mempool_signing_enabled(&self) -> bool;
    /// `LookupBlockIndex(hash)->nHeight` for any block in the index, active or not.
    fn block_height(&self, hash: &BlockHash) -> Option<i32>;
    /// `false` while ChainLocks are disabled; `true` when `hash` at `height` is the best
    /// ChainLock's block or its ancestor.
    // Core: v24.0.2 src/chainlock/chainlock.cpp:49-71 Chainlocks::HasChainLock
    fn has_chain_lock(&self, height: i32, hash: &BlockHash) -> bool;
    /// `LookupBlockIndex(hash)->GetAncestor(height)->GetBlockHash()`.
    fn ancestor_hash(&self, hash: &BlockHash, height: i32) -> Option<BlockHash>;
}

/// LK1b's pending-lock queue, for the islocks this signer completes.
pub trait IsLockSink: Send + Sync {
    /// Queues `lock` under `hash` from no peer (`id = -1`), unless the store already knows
    /// `hash` or the queue already holds it.
    // Core: v24.0.2 src/instantsend/instantsend.cpp:294-302 TryEmplacePendingLock
    fn try_emplace_pending(&self, hash: IsLockHash, lock: LockedTx) -> dash_kv::Result<()>;
}

/// What [`IsSigner`] is built from.
pub struct IsSignerParts {
    pub view: Arc<dyn IsLockView>,
    pub store: Arc<dyn IsStore>,
    pub signing: Arc<dyn QuorumSigning>,
    pub txs: Arc<dyn IsTxSource>,
    pub reads: Arc<dyn IsReads>,
    pub sink: Arc<dyn IsLockSink>,
    pub tip: IsTipCache,
    /// A store fault's report: Core's `dbwrapper_error` out of `ProcessTx` or the retry, on the
    /// scheduler or `isman`, or out of `HandleNewRecoveredSig` on `recsigs`, each a `TraceThread`
    /// that rethrows (BL-1025). On a `sigsh-work` task the listener's faults are logged instead.
    // Core: v24.0.6 src/llmq/net_signing.cpp:159, :198-205, :348-350, :459; src/ctpl_stl.h `push`
    pub faults: Arc<dyn IsFaults>,
    /// A signing fault's report: Core's signing-runtime throws on these threads are uncaught
    /// (`HasRecoveredSig`, src/instantsend/signing.cpp:463).
    pub abort: Arc<dyn Fn(&str) + Send + Sync>,
    /// Whether this thread runs a `sigsh-work` task, whose listener faults are logged.
    pub on_task: fn() -> bool,
    /// The mempool reads of the lock fee gate.
    pub pool: Arc<dyn IsSignerPool>,
    /// The IS manager's non-locked transactions, for the lock fee gate.
    pub tracked: Arc<dyn IsSignerTracked>,
    /// Whether an asset unlock may be locked, which asks V.
    pub unlocks: Arc<dyn IsUnlockCheck>,
}

/// The site a signer fault names.
const SIGNER: &str = "InstantSend signer";

/// Core's `creatingInstantSendLocks` and `txToCreatingInstantSendLocks`, under `cs_creating`.
#[derive(Default)]
struct Creating {
    by_id: HashMap<SignRequestId, LockedTx>,
    by_txid: HashMap<TxHash, SignRequestId>,
}

/// A fault under a signer call: Core's throw.
enum Fault {
    Store(StoreError),
    Signing(SigningFault),
    Unlock(String),
}

impl From<StoreError> for Fault {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<SigningFault> for Fault {
    fn from(e: SigningFault) -> Self {
        Self::Signing(e)
    }
}

impl From<UnlockFault> for Fault {
    fn from(e: UnlockFault) -> Self {
        match e {
            UnlockFault::Stopped => Self::Signing(SigningFault::Stopped),
            UnlockFault::Uncaught(e) => Self::Unlock(e),
        }
    }
}

/// Core's `InstantSendSigner`. No leaf mutex is held across a store, [`QuorumSigning`] or
/// [`TxSource`] call.
// Core: v24.0.2 src/instantsend/signing.h:34-114 InstantSendSigner
pub struct IsSigner {
    pub(super) parts: IsSignerParts,
    /// `llmqTypeDIP0024InstantSend`.
    llmq: LlmqType,
    /// The InstantSend quorum type's `dkgInterval`; `None` for `LLMQ_NONE`.
    dkg_interval: Option<i32>,
    /// `nInstantSendConfirmationsRequired`.
    confirmations: i32,
    /// `inputRequestIds` under `cs_input_requests`.
    input_request_ids: Mutex<HashSet<SignRequestId>>,
    creating: Mutex<Creating>,
    /// `m_skipped_lock_fee`: the highest floor a transaction was left out at since the last
    /// [`IsSigner::lock_fee_floor_fell`], 0 for none.
    // Core: v24.0.5 src/instantsend/signing.h:73
    skipped_lock_fee: AtomicI64,
}

// Core: v24.0.2 src/instantsend/signing.cpp:37-52 IsProviderTx
fn is_provider_tx(tx: &Tx) -> bool {
    tx.is_special_tx_version()
        && matches!(
            tx.tx_type(),
            TxType::ProviderRegister
                | TxType::ProviderUpdateService
                | TxType::ProviderUpdateRegistrar
                | TxType::ProviderUpdateRevoke
                | TxType::ProviderDissolve
                | TxType::ProviderUpdateShare
                | TxType::ProviderUpdateSharedRegistrar
        )
}

/// Core's `COutPoint::ToStringShort`.
fn short(outpoint: &OutPoint) -> String {
    format!("{}-{}", outpoint.txid(), outpoint.index())
}

impl IsSigner {
    /// The signer for the chain `params`.
    pub fn new(params: &ChainSetup, parts: IsSignerParts) -> Self {
        let consensus = &params.consensus;
        let llmq = consensus.llmq_type_dip0024_instant_send;
        Self {
            parts,
            llmq,
            dkg_interval: consensus.llmq(llmq).map(|p| i32::from(p.dkg_interval)),
            confirmations: consensus.instant_send_confirmations_required,
            input_request_ids: Mutex::default(),
            creating: Mutex::default(),
            skipped_lock_fee: AtomicI64::new(0),
        }
    }

    /// On a `sigsh-work` task a fault is logged and the task goes on (BL-1189).
    // Core: v24.0.6 src/llmq/net_signing.cpp:348-350, :459; src/ctpl_stl.h `push`
    fn report(&self, fault: Fault) {
        let on_task = (self.parts.on_task)();
        match fault {
            Fault::Signing(SigningFault::Stopped) => {}
            Fault::Signing(e) if on_task => tracing::error!("{SIGNER}: {e}"),
            Fault::Store(e) if on_task => tracing::error!("{SIGNER}: {e}"),
            Fault::Unlock(e) if on_task => tracing::error!("{SIGNER}: {e}"),
            Fault::Signing(e) => (self.parts.abort)(&format!("{SIGNER}: {e}")),
            Fault::Unlock(e) => (self.parts.abort)(&format!("{SIGNER}: {e}")),
            Fault::Store(e) => self.parts.faults.failed(SIGNER, &e),
        }
    }

    /// Core's `ProcessTx`: vote on the inputs of a lockable transaction, then attempt its islock.
    // Core: v24.0.5 src/instantsend/signing.cpp:431-490 ProcessTx
    pub fn process_tx(&self, tx: &Tx, retroactive: bool) {
        if let Err(fault) = self.try_process_tx(tx, retroactive) {
            self.report(fault);
        }
    }

    fn try_process_tx(&self, tx: &Tx, retroactive: bool) -> Result<(), Fault> {
        if !self.parts.view.is_enabled() || !self.parts.reads.blockchain_synced() {
            return Ok(());
        }
        if self.llmq == LlmqType::LlmqNone {
            return Ok(());
        }
        if !self.check_can_lock(tx, true)? {
            tracing::debug!(
                target: "instantsend",
                "ProcessTx -- txid={}: CheckCanLock returned false",
                tx.txid()
            );
            return Ok(());
        }
        if let Some((hash, lock)) = self.conflicting_lock(tx)? {
            tracing::info!(
                target: "instantsend",
                "ProcessTx -- txid={}: conflicts with islock {}, txid={}",
                tx.txid(),
                Hash256::from(hash),
                lock.txid()
            );
            return Ok(());
        }
        if !self.parts.reads.mempool_signing_enabled() && !retroactive {
            return Ok(());
        }
        // A mined transaction takes up none of the mempool and is always locked.
        // Core: v24.0.5 src/instantsend/signing.cpp:460-481
        let txid = tx.txid();
        let mined =
            !self.parts.pool.contains(&txid) && self.parts.tracked.is_mined_non_locked(&txid);
        if !retroactive && !mined {
            // A transaction left out here is offered again once the floor falls (see
            // `lock_fee_floor_fell`), so its pending retry goes.
            let Some(floor) = self.parts.pool.lock_fee_floor() else {
                tracing::debug!(
                    target: "instantsend",
                    "ProcessTx -- txid={txid}: not signing, locked transactions take up half of the \
                     mempool"
                );
                self.record_skipped_lock_fee(NO_LOCK_FEE);
                self.parts.tracked.remove_pending_retry(&txid);
                return Ok(());
            };
            if !self.pays_lock_fee(&txid, floor) {
                tracing::debug!(
                    target: "instantsend",
                    "ProcessTx -- txid={txid}: not signing, pays less than {}",
                    fee_rate_to_string(floor)
                );
                self.record_skipped_lock_fee(floor);
                self.parts.tracked.remove_pending_retry(&txid);
                return Ok(());
            }
        }
        if !self.try_sign_input_locks(tx, retroactive)? {
            return Ok(());
        }
        self.try_sign_islock(tx)
    }

    /// `PaysLockFee`: a transaction in the mempool pays when its feerate reaches `floor`; one that
    /// is not pays only when it is mined, so one that left the mempool unmined is not locked back
    /// into it.
    // Core: v24.0.5 src/instantsend/signing.cpp:379-386
    fn pays_lock_fee(&self, txid: &TxHash, floor: i64) -> bool {
        match self.parts.pool.meets_lock_fee(std::slice::from_ref(txid), floor).first() {
            Some(Some(meets)) => *meets,
            _ => self.parts.tracked.is_mined_non_locked(txid),
        }
    }

    /// `RecordSkippedLockFee`: raise the skipped floor to `floor`.
    // Core: v24.0.5 src/instantsend/signing.cpp:388-393
    fn record_skipped_lock_fee(&self, floor: i64) {
        self.skipped_lock_fee.fetch_max(floor, Ordering::SeqCst);
    }

    /// `LockFeeFloorFell`: whether the floor is now below the one a transaction was left out at.
    /// The skipped floor is taken; when the floor has not fallen it is put back.
    // Core: v24.0.5 src/instantsend/signing.cpp:395-402
    pub fn lock_fee_floor_fell(&self) -> bool {
        let floor = self.parts.pool.lock_fee_floor().unwrap_or(NO_LOCK_FEE);
        let skipped = self.skipped_lock_fee.swap(0, Ordering::SeqCst);
        if floor < skipped {
            return true;
        }
        self.record_skipped_lock_fee(skipped);
        false
    }

    /// `RetryTxsPayingLockFee`: offer again those of `txs` that are in the mempool and pay the
    /// floor, read in one pool read; when any is left out the floor is recorded again.
    // Core: v24.0.5 src/instantsend/signing.cpp:404-429
    pub fn retry_txs_paying_lock_fee(&self, txs: &[TxRef]) {
        let Some(floor) = self.parts.pool.lock_fee_floor() else {
            self.record_skipped_lock_fee(NO_LOCK_FEE);
            return;
        };
        let txids: Vec<TxHash> = txs.iter().map(|tx| tx.txid()).collect();
        let meets = self.parts.pool.meets_lock_fee(&txids, floor);
        let (paying, left_out): (Vec<_>, Vec<_>) =
            txs.iter().zip(meets).partition(|(_, meets)| *meets == Some(true));
        if !left_out.is_empty() {
            self.record_skipped_lock_fee(floor);
        }
        for (tx, _) in paying {
            self.process_tx(tx, false);
        }
    }

    /// The block-connected retry: once the floor has fallen, the unmined non-locked transactions
    /// that pay it are offered again.
    // Core: v24.0.5 src/instantsend/net_instantsend.cpp:575-578
    pub fn retry_if_lock_fee_floor_fell(&self) {
        if self.lock_fee_floor_fell() {
            self.retry_txs_paying_lock_fee(&self.parts.tracked.unmined_non_locked_txs());
        }
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:451-502 TrySignInstantSendLock
    fn try_sign_islock(&self, tx: &Tx) -> Result<(), Fault> {
        if is_provider_tx(tx) {
            return Ok(());
        }
        let txid = tx.txid();
        let msg_hash = *txid.as_bytes();
        let inputs = lock_inputs(tx);
        for input in &inputs {
            let id = input_lock_request_id(input);
            if !self.parts.signing.has_recovered_sig(self.llmq, &id, &msg_hash)? {
                return Ok(());
            }
        }
        tracing::debug!(
            target: "instantsend",
            "TrySignInstantSendLock -- txid={txid}: got all recovered sigs, creating \
             InstantSendLock"
        );
        let id = islock_request_id(&inputs);
        if self.parts.signing.has_recovered_sig_for_id(self.llmq, &id)? {
            return Ok(());
        }
        let Some(interval) = self.dkg_interval else {
            return Ok(());
        };
        let Some(quorum) = self.select_quorum(&id)? else {
            tracing::debug!(
                target: "instantsend",
                "TrySignInstantSendLock -- failed to select quorum. islock id={}, txid={txid}",
                Hash256::from(id)
            );
            return Ok(());
        };
        let base = BlockHash::from(<[u8; 32]>::from(quorum.quorum_hash));
        let cycle_height = quorum.base_height - quorum.base_height % interval;
        let Some(cycle_hash) = self.parts.reads.ancestor_hash(&base, cycle_height) else {
            return Ok(());
        };
        {
            let mut creating = self.creating.lock();
            if creating.by_id.contains_key(&id) {
                return Ok(());
            }
            let lock = LockedTx::new(1, inputs, txid, cycle_hash, [0; 96].into());
            creating.by_id.insert(id, lock);
            creating.by_txid.entry(txid).or_insert(id);
        }
        self.sign(&SignRequest {
            llmq_type: self.llmq,
            id,
            msg_hash,
            quorum_hash: Some(quorum.quorum_hash),
            allow_resign: false,
            allow_diff_msg: false,
        })?;
        Ok(())
    }

    fn sign(&self, request: &SignRequest) -> Result<bool, SigningFault> {
        debug_assert!(!no_wait_marked(), "async_sign_if_member may wait on V");
        self.parts.signing.async_sign_if_member(request)
    }

    fn select_quorum(&self, id: &SignRequestId) -> Result<Option<SelectedQuorum>, SigningFault> {
        debug_assert!(!no_wait_marked(), "select_quorum_for_signing may wait on V");
        self.parts.signing.select_quorum_for_signing(self.llmq, id)
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:83-89 ClearInputsFromQueue
    pub fn clear_inputs(&self, ids: &[SignRequestId]) {
        let mut requests = self.input_request_ids.lock();
        for id in ids {
            requests.remove(id);
        }
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:91-96 ClearLockFromQueue
    pub fn clear_lock(&self, lock: &LockedTx) {
        let mut creating = self.creating.lock();
        creating.by_id.remove(&islock_request_id(lock.inputs()));
        creating.by_txid.remove(&lock.txid());
    }

    /// Core's `ProcessPendingRetryLockTxs`, for LK1b's pending worker.
    // Core: v24.0.2 src/instantsend/signing.cpp:150-188 ProcessPendingRetryLockTxs
    pub fn process_pending_retry(&self, txs: &[TxRef]) {
        if let Err(fault) = self.try_process_pending_retry(txs) {
            self.report(fault);
        }
    }

    fn try_process_pending_retry(&self, txs: &[TxRef]) -> Result<(), Fault> {
        if !self.parts.view.is_enabled() {
            return Ok(());
        }
        let mut retried = 0;
        for tx in txs {
            let txid = tx.txid();
            if self.creating.lock().by_txid.contains_key(&txid) {
                continue;
            }
            if self.parts.view.is_locked(&txid)? || self.conflicting_lock(tx)?.is_some() {
                continue;
            }
            if tracing::event_enabled!(target: "instantsend", tracing::Level::DEBUG) {
                if !self.check_can_lock(tx, false)? {
                    continue;
                }
                tracing::debug!(
                    target: "instantsend",
                    "ProcessPendingRetryLockTxs -- txid={txid}: retrying to lock"
                );
            }
            self.try_process_tx(tx, false)?;
            retried += 1;
        }
        if retried != 0 {
            tracing::debug!(
                target: "instantsend",
                "ProcessPendingRetryLockTxs -- retried {retried} TXs."
            );
        }
        Ok(())
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:125-148 HandleNewInputLockRecoveredSig
    fn handle_input_lock_sig(&self, sig: &RecoveredSig, txid: TxHash) -> Result<(), Fault> {
        debug_assert!(!no_wait_marked(), "wait_synced waits on the validation queue");
        self.parts.txs.wait_synced();
        let Some((tx, _)) = self.parts.txs.get_tx(&txid)? else {
            return Ok(());
        };
        if tracing::event_enabled!(target: "instantsend", tracing::Level::DEBUG)
            && let Some(input) =
                lock_inputs(&tx).iter().find(|i| input_lock_request_id(i) == sig.id)
        {
            tracing::debug!(
                target: "instantsend",
                "HandleNewInputLockRecoveredSig -- txid={txid}: got recovered sig for input {}",
                short(input)
            );
        }
        self.try_sign_islock(&tx)
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:334-358 HandleNewInstantSendLockRecoveredSig
    fn handle_islock_sig(&self, sig: &RecoveredSig) -> Result<(), Fault> {
        let lock = {
            let mut creating = self.creating.lock();
            let Some(lock) = creating.by_id.remove(&sig.id) else {
                return Ok(());
            };
            creating.by_txid.remove(&lock.txid());
            lock
        };
        if *lock.txid().as_bytes() != sig.msg_hash {
            tracing::info!(
                target: "instantsend",
                "HandleNewInstantSendLockRecoveredSig -- txid={}: islock conflicts with {}, \
                 dropping own version",
                lock.txid(),
                Hash256::from(sig.msg_hash)
            );
            return Ok(());
        }
        let lock = LockedTx::new(
            lock.version(),
            lock.inputs().clone(),
            lock.txid(),
            lock.cycle_hash(),
            sig.sig.into(),
        );
        Ok(self.parts.sink.try_emplace_pending(isdlock_hash(&lock), lock)?)
    }

    /// Core's `GetConflictingLock`: the committed store, behind `IsInstantSendEnabled`.
    // Core: v24.0.2 src/instantsend/instantsend.cpp:428-445 GetConflictingLock
    fn conflicting_lock(&self, tx: &Tx) -> Result<Option<(IsLockHash, LockedTx)>, Fault> {
        if !self.parts.view.is_enabled() {
            return Ok(None);
        }
        Ok(self.parts.store.conflicting_lock(tx)?)
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:190-210 CheckCanLock
    fn check_can_lock(&self, tx: &Tx, print_debug: bool) -> Result<bool, Fault> {
        if tx.is_platform_transfer() {
            return self.check_can_lock_asset_unlock(tx, print_debug);
        }
        if is_provider_tx(tx) {
            if print_debug {
                tracing::debug!(
                    target: "instantsend",
                    "CheckCanLock -- txid={}: provider txs are not locked",
                    tx.txid()
                );
            }
            return Ok(false);
        }
        if tx.inputs().is_empty() {
            return Ok(false);
        }
        let txid = tx.txid();
        for input in tx.inputs() {
            if !self.check_can_lock_outpoint(&input.prevout(), print_debug, &txid)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Core: v24.0.7 src/instantsend/signing.cpp:212-263 CheckCanLockAssetUnlock
    fn check_can_lock_asset_unlock(&self, tx: &Tx, print_debug: bool) -> Result<bool, Fault> {
        debug_assert!(!no_wait_marked(), "an asset unlock's check waits on V");
        match self.parts.unlocks.check(tx)? {
            UnlockLock::Lockable => return Ok(true),
            // Core's `log_refusal` is a lambda, so its `__func__` is `operator()`.
            UnlockLock::Refused(reason) if print_debug => tracing::debug!(
                target: "instantsend",
                "operator() -- txid={}: asset unlock not lockable: {reason}",
                tx.txid()
            ),
            UnlockLock::Refused(_) => {}
            UnlockLock::NoCreditPool(e) => tracing::info!(
                "CheckCanLockAssetUnlock -- txid={}: GetCreditPool failed: {e}",
                tx.txid()
            ),
        }
        Ok(false)
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:265-332 CheckCanLock
    fn check_can_lock_outpoint(
        &self,
        outpoint: &OutPoint,
        print_debug: bool,
        txid: &TxHash,
    ) -> Result<bool, Fault> {
        let parent = outpoint.txid();
        if self.parts.view.is_locked(&parent)? {
            return Ok(true);
        }
        let block = match self.parts.txs.get_transaction(&parent)? {
            Some(Some(block)) => block,
            Some(None) => {
                if print_debug {
                    tracing::debug!(
                        target: "instantsend",
                        "CheckCanLock -- txid={txid}: parent mempool TX {parent} is not locked"
                    );
                }
                return Ok(false);
            }
            None => {
                if print_debug {
                    tracing::debug!(
                        target: "instantsend",
                        "CheckCanLock -- txid={txid}: failed to find parent TX {parent} in mined \
                         block"
                    );
                }
                return Ok(false);
            }
        };
        let Some(block_height) = self.parts.reads.block_height(&block) else {
            if print_debug {
                tracing::debug!(
                    target: "instantsend",
                    "CheckCanLock -- txid={txid}: failed to determine mined height for parent TX \
                     {parent}"
                );
            }
            return Ok(false);
        };
        let tip_height = self.parts.tip.get();
        if tip_height < block_height {
            if print_debug {
                tracing::debug!(
                    target: "instantsend",
                    "CheckCanLock -- txid={txid}: cached tip height {tip_height} is below block \
                     height {block_height} for parent TX {parent}"
                );
            }
            return Ok(false);
        }
        let age = tip_height - block_height + 1;
        if age < self.confirmations && !self.parts.reads.has_chain_lock(block_height, &block) {
            if print_debug {
                tracing::debug!(
                    target: "instantsend",
                    "CheckCanLock -- txid={txid}: outpoint {} too new and not ChainLocked. \
                     nTxAge={age}, nInstantSendConfirmationsRequired={}",
                    short(outpoint),
                    self.confirmations
                );
            }
            return Ok(false);
        }
        Ok(true)
    }

    // Core: v24.0.2 src/instantsend/signing.cpp:398-449 TrySignInputLocks
    fn try_sign_input_locks(&self, tx: &Tx, retroactive: bool) -> Result<bool, Fault> {
        let txid = tx.txid();
        let msg_hash = *txid.as_bytes();
        let inputs = lock_inputs(tx);
        let ids: Vec<SignRequestId> = inputs.iter().map(input_lock_request_id).collect();
        let mut already_voted = 0;
        for (outpoint, id) in inputs.iter().zip(&ids) {
            if let Some(other) = self.parts.signing.get_vote_for_id(self.llmq, id)? {
                if other != msg_hash {
                    tracing::info!(
                        target: "instantsend",
                        "TrySignInputLocks -- txid={txid}: input {} is conflicting with previous \
                         vote for tx {}",
                        short(outpoint),
                        TxHash::from(other)
                    );
                    return Ok(false);
                }
                already_voted += 1;
            }
            if self.parts.signing.is_conflicting(self.llmq, id, &msg_hash)? {
                tracing::info!(
                    target: "instantsend",
                    "TrySignInputLocks -- txid={txid}: m_sigman.IsConflicting returned true. id={}",
                    Hash256::from(*id)
                );
                return Ok(false);
            }
        }
        if !retroactive && already_voted == ids.len() {
            tracing::debug!(
                target: "instantsend",
                "TrySignInputLocks -- txid={txid}: already voted on all inputs, bailing out"
            );
            return Ok(true);
        }
        tracing::debug!(
            target: "instantsend",
            "TrySignInputLocks -- txid={txid}: trying to vote on {} inputs",
            inputs.len()
        );
        for (outpoint, id) in inputs.iter().zip(&ids) {
            self.input_request_ids.lock().insert(*id);
            tracing::debug!(
                target: "instantsend",
                "TrySignInputLocks -- txid={txid}: trying to vote on input {} with id {}. \
                 fRetroactive={}",
                short(outpoint),
                Hash256::from(*id),
                u8::from(retroactive)
            );
            let request = SignRequest {
                llmq_type: self.llmq,
                id: *id,
                msg_hash,
                quorum_hash: None,
                allow_resign: retroactive,
                allow_diff_msg: false,
            };
            if self.sign(&request)? {
                tracing::debug!(
                    target: "instantsend",
                    "TrySignInputLocks -- txid={txid}: voted on input {} with id {}",
                    short(outpoint),
                    Hash256::from(*id)
                );
            }
        }
        Ok(true)
    }
}

/// Every result is `Nothing`: the completed islock goes to LK1b's pending queue.
// Core: v24.0.2 src/instantsend/signing.cpp:98-118 HandleNewRecoveredSig
impl RecoveredSigListener for IsSigner {
    fn handle_new_recovered_sig(&self, sig: &RecoveredSig) -> RecoveredSigResult {
        if !self.parts.view.is_enabled() || self.llmq == LlmqType::LlmqNone {
            return RecoveredSigResult::Nothing;
        }
        let input_txid = self
            .input_request_ids
            .lock()
            .contains(&sig.id)
            .then_some(sig.msg_hash)
            .filter(|txid| *txid != [0; 32]);
        let result = if let Some(txid) = input_txid {
            self.handle_input_lock_sig(sig, TxHash::from(txid))
        } else if self.creating.lock().by_id.contains_key(&sig.id) {
            self.handle_islock_sig(sig)
        } else {
            Ok(())
        };
        if let Err(fault) = result {
            self.report(fault);
        }
        RecoveredSigResult::Nothing
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "signer_tests.rs"]
pub(crate) mod tests;
