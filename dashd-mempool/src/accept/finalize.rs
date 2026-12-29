//! `MemPoolAccept::Finalize` (`validation.cpp:1237-1287` at v24.0.0), `LimitMempoolSize`, and
//! the fee estimator's seam.

use std::sync::Arc;

use dash_consensus::validation::{TxValidationError, TxValidationResult};
use dash_primitives::OutPoint;
use dashd_chainstate::chain::Fatal;
use dashd_chainstate::chain::seams::AtmpCoins;

use super::prechecks::Workspace;
use super::{AcceptArgs, AcceptChain, with_coins};
use crate::fee::FeeEstimator;
use crate::pool::{PoolEntry, PoolState};

/// Core's `MAX_FEE_ESTIMATION_TIP_AGE` (`validation.cpp:108`): three hours.
pub const MAX_FEE_ESTIMATION_TIP_AGE_SECS: i64 = 3 * 60 * 60;

/// `IsCurrentForFeeEstimation`: out of IBD, a tip at most three hours older than `now`, and at
/// most one block behind the best header.
// Core: validation.cpp:412-423 at v24.0.0
pub fn is_current_for_fee_estimation(
    ibd: bool,
    tip_time: i64,
    now: i64,
    tip_height: u32,
    best_header_height: u32,
) -> bool {
    !ibd && tip_time >= now - MAX_FEE_ESTIMATION_TIP_AGE_SECS
        && i64::from(tip_height) >= i64::from(best_header_height) - 1
}

#[cfg(test)]
thread_local! {
    /// Each [`process_for_fee_estimation`] call on this thread: the txid and `validFeeEstimate`.
    pub(crate) static FEE_ESTIMATION_CALLS: std::cell::RefCell<Vec<(dash_primitives::TxHash, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The fee estimator's `processTransaction(entry, validFeeEstimate)` from `addUnchecked`
/// (`txmempool.cpp:478-480`), when the pool has an estimator.
fn process_for_fee_estimation(
    estimator: Option<&Arc<FeeEstimator>>,
    entry: &PoolEntry,
    valid_for_fee_estimation: bool,
) {
    #[cfg(test)]
    FEE_ESTIMATION_CALLS
        .with_borrow_mut(|calls| calls.push((entry.tx().txid(), valid_for_fee_estimation)));
    if let Some(estimator) = estimator {
        estimator.process_transaction(&entry.into(), valid_for_fee_estimation);
    }
}

/// `LimitMempoolSize(pool, coins_cache)`: [`PoolState::limit_size`], then each of its
/// `vNoSpendsRemaining` uncached through `uncache`, the caller's route to `CoinsTip()`.
///
/// # Errors
///
/// `uncache`'s coins fault.
// Core: validation.cpp:396-410 at v24.0.2
pub(crate) fn limit_mempool_size(
    state: &mut PoolState,
    uncache: impl FnOnce(&[OutPoint]) -> Result<(), Fatal>,
) -> Result<(), Fatal> {
    let no_spends_remaining = state.limit_size();
    if no_spends_remaining.is_empty() {
        return Ok(());
    }
    uncache(&no_spends_remaining)
}

/// `coins_cache.Uncache(removed)` for each of `outpoints`, in order.
pub(crate) fn uncache_all(coins: &mut dyn AtmpCoins, outpoints: &[OutPoint]) {
    for outpoint in outpoints {
        coins.uncache(outpoint);
    }
}

/// `Finalize`: the fresher asset unlock evicts the other claimants of its index, the entry goes
/// in with `ancestors`, and `LimitMempoolSize` runs over `CoinsTip()` (`mempool full` if it
/// evicted the entry) unless limits are bypassed or this is a package submission, which also
/// leaves the entry out of fee estimation.
///
/// # Errors
///
/// The outer error is the uncache's coins fault; the inner one the verdict.
// Core: validation.cpp:1237-1287 at v24.0.2
pub fn finalize(
    state: &mut PoolState,
    chain: &mut dyn AcceptChain,
    ws: Workspace,
    args: &AcceptArgs,
) -> Result<Result<(), TxValidationError>, Fatal> {
    let Workspace {
        entry,
        ancestors,
        view,
        base_fees,
        modified_fees,
        ..
    } = ws;
    let tx = entry.tx().clone();
    let hash = tx.txid();
    let valid_for_fee_estimation = modified_fees != 0
        && !args.bypass_limits
        && !args.package_submission
        && chain.is_current_for_fee_estimation()
        && state.has_no_inputs_of(&tx);

    state.remove_asset_unlock_conflicts(&tx);
    let (size, sigops) = (entry.vsize(), entry.metadata().sigops);
    state.add_unchecked_with_ancestors(entry, &ancestors, chain.mn_list());
    // Core: v24.0.7 src/validation.cpp:1271-1278
    if tracing::event_enabled!(target: "stats", tracing::Level::TRACE) {
        let out = tx.value_out();
        tracing::trace!(target: "stats", count = size, "transactions.sizeBytes");
        tracing::trace!(target: "stats", count = modified_fees, "transactions.fees");
        tracing::trace!(target: "stats", count = out + base_fees, "transactions.inputValue");
        tracing::trace!(target: "stats", count = out, "transactions.outputValue");
        tracing::trace!(target: "stats", count = sigops, "transactions.sigOps");
    }
    if let Some(entry) = state.get_iter(&hash) {
        process_for_fee_estimation(state.fee_estimator(), entry, valid_for_fee_estimation);
        let time = entry.metadata().time;
        // Core: v24.0.2 src/validation.cpp:1272-1277
        state.add_address_index(&tx, time, &view);
        state.add_spent_index(&tx, &view);
    }

    if !args.package_submission && !args.bypass_limits {
        limit_mempool_size(state, |outpoints| {
            with_coins(chain, |coins| {
                uncache_all(coins, outpoints);
                Ok(())
            })
        })?;
        if !state.exists(&hash) {
            return Ok(Err(TxValidationError::new(
                TxValidationResult::MempoolPolicy,
                "mempool full",
            )));
        }
    }
    Ok(Ok(()))
}
