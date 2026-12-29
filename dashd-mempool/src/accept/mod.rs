//! AcceptToMemoryPool: the consensus binding (MP1a-5) and `MemPoolAccept`'s stage B (MP1a-6).
//! Each function runs under V's turn or hold, with the pool lock held by the caller, as Core runs
//! them under `cs_main` and `m_pool.cs` (`validation.cpp:735-775` at v24.0.0).
//!
//! Stage B reaches V and the pool's owner through three narrow seams: [`AcceptChain`] (V's facts
//! in the class-M turn, on `MempoolTurn`), [`AcceptSignals`] (the validation queue, under the pool
//! write guard) and [`AcceptPool`] (that guard, on the `Mempool`).

pub mod chain;
pub mod consensus;
pub mod finalize;
pub mod package;
pub mod prechecks;
pub mod refresh;
pub mod reorg_filter;
pub mod single;
pub mod special;
mod turn;
pub mod unlock_lock;
pub mod view;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(all(test, feature = "test-support"))]
pub(crate) mod stage_b_tests;

#[cfg(all(test, feature = "test-support"))]
mod package_tests;

use std::sync::Arc;

use dash_consensus::ctx::Deployment;
use dash_consensus::script::ScriptFlags;
use dash_consensus::{Amount, TxRef};
use dash_dml::MnList;
use dash_dml::creditpool::PoolState as CreditPoolState;
use dash_params::ChainSetup;
use dashd_chainstate::chain::seams::{AtmpCoins, AtmpCoinsCall};
use dashd_chainstate::chain::{AdmissionFault, Fatal, Queued};
use dashd_chainstate::connect::SpecialTxRules;

use crate::is::IsReadFault;
use crate::pool::{PendingEvent, PoolState};

pub use consensus::ScriptResources;
pub use package::process_new_package;
pub use prechecks::StatelessRecord;
pub use single::accept_to_memory_pool;
pub use special::SpecialTxChain;

/// Core's `ATMPArgs` (`validation.cpp:586-680` at v24.0.2), built only through its four
/// factories. `package_submission` leaves the trim and fee-estimator tracking out of `Finalize`
/// (`SubmitPackage` trims once at the end); `package_feerates` checks the pool's minimum against
/// the package feerate instead of each transaction's. `bypass_limits` is only the reorg re-add's:
/// no fee floors and no size limiting. `verified`: the pool's signature cache should hold the
/// transaction's signatures, so that its script checks aren't worth the check queue's threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptArgs {
    accept_time: i64,
    bypass_limits: bool,
    test_accept: bool,
    package_submission: bool,
    package_feerates: bool,
    is_reads: IsReadFault,
    max_tx_fee: Option<Amount>,
    verified: bool,
}

impl AcceptArgs {
    /// `ATMPArgs::SingleAccept`.
    // Core: validation.cpp:610-621 at v24.0.2
    pub const fn single_accept(accept_time: i64, bypass_limits: bool, test_accept: bool) -> Self {
        AcceptArgs {
            accept_time,
            bypass_limits,
            test_accept,
            package_submission: false,
            package_feerates: false,
            is_reads: IsReadFault::Report,
            max_tx_fee: None,
            verified: false,
        }
    }

    /// These args as `BroadcastTransaction`'s test accept, its fee check and its accept in one.
    pub const fn with_max_tx_fee(self, max_tx_fee: Option<Amount>) -> Self {
        AcceptArgs {
            max_tx_fee,
            ..self
        }
    }

    /// These args for a transaction whose signatures the caller verified with the pool's cache.
    pub const fn with_verified(self, verified: bool) -> Self {
        AcceptArgs {
            verified,
            ..self
        }
    }

    /// These args with `is_reads` for the accept-time InstantSend reads.
    pub const fn with_is_reads(self, is_reads: IsReadFault) -> Self {
        AcceptArgs {
            is_reads,
            ..self
        }
    }

    /// `ATMPArgs::PackageTestAccept`.
    // Core: validation.cpp:624-635 at v24.0.2
    pub const fn package_test_accept(accept_time: i64) -> Self {
        AcceptArgs::single_accept(accept_time, false, true)
    }

    /// `ATMPArgs::PackageChildWithParents`.
    // Core: validation.cpp:637-648 at v24.0.2
    pub const fn package_child_with_parents(accept_time: i64) -> Self {
        AcceptArgs {
            package_submission: true,
            package_feerates: true,
            ..AcceptArgs::single_accept(accept_time, false, false)
        }
    }

    /// `ATMPArgs::SingleInPackageAccept`.
    // Core: validation.cpp:650-660 at v24.0.2
    pub const fn single_in_package_accept(&self) -> Self {
        AcceptArgs::single_accept(self.accept_time, false, self.test_accept)
            .with_is_reads(self.is_reads)
    }
}

/// What stage B reads of V in its class-M turn. Every method answers for the active tip of this
/// turn; MP1a-8 implements it for `MempoolTurn` (with [`SpecialTxChain`]).
pub trait AcceptChain: SpecialTxChain {
    /// `chainparams` (`Params()`).
    fn params(&self) -> &ChainSetup;
    /// `DeploymentActiveAfter(m_chain.Tip(), deployment)`.
    ///
    /// # Errors
    ///
    /// A deployment-state fault (EHF); a missing MNHF row is [`AdmissionFault::Unavailable`].
    fn deployment_active_after(&self, deployment: Deployment) -> Result<bool, AdmissionFault>;
    /// `GetSpecialTxRules(m_chain.Tip(), chainman)` (`validation.cpp:6817-6824`).
    ///
    /// # Errors
    ///
    /// A deployment-state fault (EHF); a missing MNHF row is [`AdmissionFault::Unavailable`].
    fn special_tx_rules(&self) -> Result<SpecialTxRules, AdmissionFault>;
    /// `GetBlockScriptFlags(m_chain.Tip())`; `None` without a tip.
    fn block_script_flags(&self) -> Option<ScriptFlags>;
    /// `GetListAtChainTip()`, V's DMN tip.
    fn mn_list(&self) -> &Arc<MnList>;
    /// `GetCreditPool(m_chain.Tip())`, V's `ChainView.credit_pool`; `None` without V20.
    fn credit_pool(&self) -> Option<&Arc<CreditPoolState>>;
    /// The process script caches (signature and script execution) and the check queue.
    fn script_resources(&self) -> ScriptResources;
    /// `IsCurrentForFeeEstimation` (`validation.cpp:412-423`), through
    /// [`finalize::is_current_for_fee_estimation`].
    fn is_current_for_fee_estimation(&self) -> bool;
    /// Caching access to `CoinsTip()`; `Ok(None)` when the connector has no coins.
    ///
    /// # Errors
    ///
    /// The coins cell's or `f`'s fault.
    fn with_atmp_coins(&mut self, f: &mut AtmpCoinsCall<'_>) -> Result<Option<()>, Fatal>;
    /// `AcceptToMemoryPool`'s closing `FlushStateToDisk(PERIODIC)` for an admission inside V's
    /// hold (the reorg re-add), with `mempool_usage` read from the held pool and the flush's
    /// signals handed to `emit` in order.
    ///
    /// # Errors
    ///
    /// The flush's fault.
    // Core: validation.cpp:1757-1759 at v24.0.2
    fn flush_periodic_in_hold(
        &mut self,
        mempool_usage: u64,
        emit: &mut dyn FnMut(Queued),
    ) -> Result<(), Fatal>;
}

/// The validation-queue events stage B raises. Core queues each into `GetMainSignals()` under
/// `m_pool.cs` when it occurs; MP1a-8 enqueues them under the pool write guard.
pub trait AcceptSignals {
    /// `TransactionRemovedFromMempool`, raised by `removeUnchecked` (`txmempool.cpp:710-717`).
    fn removed(&mut self, event: PendingEvent);
    /// `TransactionAddedToMempool(ptx, accept_time, sequence)` (`validation.cpp:1423, :1455`).
    fn added(&mut self, tx: TxRef, accept_time: i64, sequence: u64);
    /// `NotifyInstantSendDoubleSpendAttempt(ptx, txConflict)` (`validation.cpp:902-907`).
    fn double_spend_attempt(&mut self, tx: TxRef, conflict: TxRef);
    /// A signal the hold's flush released (`ChainStateFlushed`), in its place in the stream.
    fn flushed(&mut self, event: Queued);
}

/// The pool's write guard for one admission (`LOCK(m_pool.cs)`, `validation.cpp:1432`). MP1a-8
/// implements it for its `Mempool` wrapper.
pub trait AcceptPool {
    /// Runs `f` once under the pool write guard, with the signals it enqueues before releasing
    /// the guard.
    fn with_write(&self, f: &mut dyn FnMut(&mut PoolState, &mut dyn AcceptSignals));
}

/// Forwards the pool's pending removals, in the order they occurred, to `signals`.
pub(crate) fn announce_removals(state: &mut PoolState, signals: &mut dyn AcceptSignals) {
    for event in state.take_pending_events() {
        signals.removed(event);
    }
}

/// `f` over `CoinsTip()` through [`AcceptChain::with_atmp_coins`].
///
/// # Errors
///
/// `f`'s or the coins cell's fault; a connector without coins (a wiring error).
pub(crate) fn with_coins<R>(
    chain: &mut dyn AcceptChain,
    f: impl FnOnce(&mut dyn AtmpCoins) -> Result<R, Fatal>,
) -> Result<R, Fatal> {
    let mut f = Some(f);
    let mut out = None;
    let ran = chain.with_atmp_coins(&mut |coins| {
        let f = f.take().ok_or_else(|| Fatal::assert("with_atmp_coins called twice"))?;
        out = Some(f(coins)?);
        Ok(())
    })?;
    ran.ok_or_else(|| Fatal::assert("AcceptToMemoryPool without CoinsTip"))?;
    out.ok_or_else(|| Fatal::assert("with_atmp_coins did not run its call"))
}
