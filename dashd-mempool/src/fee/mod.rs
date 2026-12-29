//! The block policy fee estimator: Core's `CBlockPolicyEstimator` and `TxConfirmStats`.
//!
//! Every function here does float arithmetic, in Core's order of operations. The lock order is
//! the pool lock, then the estimator's own mutex; `Mempool`'s lock accessors check it in debug.

macro_rules! log_estimatefee {
    ($($arg:tt)*) => { tracing::debug!(target: "estimatefee", $($arg)*) };
}

#[cfg(test)]
mod hook_tests;
mod stats;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors_tests;

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::time::Instant;

use dash_consensus::Amount;
use dash_primitives::TxHash;
use parking_lot::{Mutex, MutexGuard};

use FeeEstimateHorizon::{LongHalflife, MedHalflife, ShortHalflife};
use stats::TxConfirmStats;

const SHORT_BLOCK_PERIODS: u32 = 12;
const SHORT_SCALE: u32 = 1;
const MED_BLOCK_PERIODS: u32 = 24;
const MED_SCALE: u32 = 2;
const LONG_BLOCK_PERIODS: u32 = 42;
const LONG_SCALE: u32 = 24;
const OLDEST_ESTIMATE_HISTORY: u32 = 6 * 1008;
const SHORT_DECAY: f64 = 0.962;
const MED_DECAY: f64 = 0.9952;
const LONG_DECAY: f64 = 0.99931;
const HALF_SUCCESS_PCT: f64 = 0.6;
const SUCCESS_PCT: f64 = 0.85;
const DOUBLE_SUCCESS_PCT: f64 = 0.95;
const SUFFICIENT_FEETXS: f64 = 0.1;
const SUFFICIENT_TXS_SHORT: f64 = 0.5;
const MIN_BUCKET_FEERATE: f64 = 1000.0;
const MAX_BUCKET_FEERATE: f64 = 1e7;
const FEE_SPACING: f64 = 1.05;
const INF_FEERATE: f64 = 1e99;
const VERSION_REQUIRED: i32 = 140100;

/// One of the three tracked horizons (`FeeEstimateHorizon`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeEstimateHorizon {
    ShortHalflife,
    MedHalflife,
    LongHalflife,
}

/// The horizons in Core's order (`ALL_FEE_ESTIMATE_HORIZONS`).
pub const ALL_FEE_ESTIMATE_HORIZONS: [FeeEstimateHorizon; 3] = [
    FeeEstimateHorizon::ShortHalflife,
    FeeEstimateHorizon::MedHalflife,
    FeeEstimateHorizon::LongHalflife,
];

impl FeeEstimateHorizon {
    /// `StringForFeeEstimateHorizon`.
    // Core: policy/fees.cpp:37-45 at v24.0.2
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShortHalflife => "short",
            Self::MedHalflife => "medium",
            Self::LongHalflife => "long",
        }
    }
}

/// Why an estimate has its value (`FeeReason`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FeeReason {
    #[default]
    None,
    HalfEstimate,
    FullEstimate,
    DoubleEstimate,
    Conservative,
    MempoolMin,
    PayTxFee,
    Fallback,
    Required,
}

impl FeeReason {
    /// `StringForFeeReason`.
    // Core: util/fees.cpp:17-35 at v24.0.2
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::HalfEstimate => "Half Target 60% Threshold",
            Self::FullEstimate => "Target 85% Threshold",
            Self::DoubleEstimate => "Double Target 95% Threshold",
            Self::Conservative => "Conservative Double Target longer horizon",
            Self::MempoolMin => "Mempool Min Fee",
            Self::PayTxFee => "PayTxFee set",
            Self::Fallback => "Fallback fee",
            Self::Required => "Minimum Required Fee",
        }
    }
}

/// A feerate bucket range and its counts (`EstimatorBucket`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EstimatorBucket {
    pub start: f64,
    pub end: f64,
    pub within_target: f64,
    pub total_confirmed: f64,
    pub in_mempool: f64,
    pub left_mempool: f64,
}

impl Default for EstimatorBucket {
    fn default() -> Self {
        Self {
            start: -1.0,
            end: -1.0,
            within_target: 0.0,
            total_confirmed: 0.0,
            in_mempool: 0.0,
            left_mempool: 0.0,
        }
    }
}

/// The passing and failing ranges of one estimate (`EstimationResult`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct EstimationResult {
    pub pass: EstimatorBucket,
    pub fail: EstimatorBucket,
    pub decay: f64,
    pub scale: u32,
}

/// How a smart estimate was reached (`FeeCalculation`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FeeCalculation {
    pub est: EstimationResult,
    pub reason: FeeReason,
    pub desired_target: i32,
    pub returned_target: i32,
}

/// An entry's txid, height, unmodified `GetFee()` and `GetTxSize()` (Dash's sigop-adjusted size).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EstimatorTx {
    pub txid: TxHash,
    pub height: u32,
    pub fee: Amount,
    pub size: u32,
}

/// One horizon's persisted averages, as `TxConfirmStats::Write` writes them.
#[derive(Clone, Debug, PartialEq)]
pub struct PersistedHorizon {
    pub decay: f64,
    pub scale: u32,
    pub feerate_avg: Vec<f64>,
    pub tx_ct_avg: Vec<f64>,
    pub conf_avg: Vec<Vec<f64>>,
    pub fail_avg: Vec<Vec<f64>>,
}

/// The estimator's persisted state, the fields of `CBlockPolicyEstimator::Write` in its order.
#[derive(Clone, Debug, PartialEq)]
pub struct PersistedEstimates {
    pub version_required: i32,
    pub version_that_wrote: i32,
    pub best_seen_height: u32,
    pub historical_first: u32,
    pub historical_best: u32,
    pub buckets: Vec<f64>,
    /// The medium, short and long horizons, in the file's order.
    pub horizons: [PersistedHorizon; 3],
}

/// Why `Read` refused persisted state: Core's exception text after "Corrupt estimates file. ".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptEstimates(pub &'static str);

impl fmt::Display for CorruptEstimates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Corrupt estimates file. {}", self.0)
    }
}

impl Error for CorruptEstimates {}

thread_local! {
    static ESTIMATOR_LOCKED: Cell<u32> = const { Cell::new(0) };
}

pub(crate) fn estimator_locked() -> bool {
    ESTIMATOR_LOCKED.get() > 0
}

struct BucketMap(Vec<(f64, usize)>);

impl BucketMap {
    // Core: policy/fees.cpp:1010-1013 at v24.0.2
    fn new(buckets: &[f64]) -> Self {
        let mut map: Vec<(f64, usize)> = Vec::with_capacity(buckets.len());
        for (i, &bound) in buckets.iter().enumerate() {
            let pos = map.partition_point(|(key, _)| *key < bound);
            match map.get_mut(pos) {
                Some(slot) if bound.partial_cmp(&slot.0) != Some(Ordering::Less) => slot.1 = i,
                _ => map.insert(pos, (bound, i)),
            }
        }
        Self(map)
    }

    /// Above every bound, where Core reads past the map's end, the last bound's index.
    fn lower_bound(&self, val: f64) -> usize {
        let pos = self.0.partition_point(|(key, _)| *key < val);
        self.0.get(pos).or(self.0.last()).map_or(0, |entry| entry.1)
    }
}

struct TxStatsInfo {
    block_height: u32,
    bucket_index: usize,
}

struct Estimator {
    best_seen_height: u32,
    first_recorded_height: u32,
    historical_first: u32,
    historical_best: u32,
    map_mempool_txs: BTreeMap<TxHash, TxStatsInfo>,
    fee_stats: TxConfirmStats,
    short_stats: TxConfirmStats,
    long_stats: TxConfirmStats,
    tracked_txs: u32,
    untracked_txs: u32,
    buckets: Vec<f64>,
    bucket_map: BucketMap,
}

/// The fee estimator (`CBlockPolicyEstimator`) without its file: the caller feeds it accepted
/// transactions, connected blocks and removals, and reads its estimates. The default has
/// Core's buckets and empty horizons.
#[derive(Default)]
pub struct FeeEstimator {
    inner: Mutex<Estimator>,
}

struct LockFlag;

impl Drop for LockFlag {
    fn drop(&mut self) {
        ESTIMATOR_LOCKED.set(ESTIMATOR_LOCKED.get() - 1);
    }
}

impl FeeEstimator {
    fn lock(&self) -> (MutexGuard<'_, Estimator>, LockFlag) {
        let guard = self.inner.lock();
        ESTIMATOR_LOCKED.set(ESTIMATOR_LOCKED.get() + 1);
        (guard, LockFlag)
    }

    /// `processTransaction`: tracks a transaction accepted at the estimator's best height.
    // Core: policy/fees.cpp:584-620 at v24.0.2
    pub fn process_transaction(&self, tx: &EstimatorTx, valid_fee_estimate: bool) {
        let (mut guard, _flag) = self.lock();
        let est = &mut *guard;
        if est.map_mempool_txs.contains_key(&tx.txid) {
            log_estimatefee!("Blockpolicy error mempool tx {} already being tracked", tx.txid);
            return;
        }
        if tx.height != est.best_seen_height {
            return;
        }
        if !valid_fee_estimate {
            est.untracked_txs = est.untracked_txs.wrapping_add(1);
            return;
        }
        est.tracked_txs = est.tracked_txs.wrapping_add(1);
        let fee_rate = fee_per_k(tx.fee, tx.size) as f64;
        let bucket_index = est.fee_stats.new_tx(tx.height, fee_rate, &est.bucket_map);
        let bucket_index2 = est.short_stats.new_tx(tx.height, fee_rate, &est.bucket_map);
        debug_assert_eq!(bucket_index, bucket_index2);
        let bucket_index3 = est.long_stats.new_tx(tx.height, fee_rate, &est.bucket_map);
        debug_assert_eq!(bucket_index, bucket_index3);
        let info = TxStatsInfo {
            block_height: tx.height,
            bucket_index,
        };
        est.map_mempool_txs.insert(tx.txid, info);
    }

    /// `processBlock`: rolls the horizons to `block_height` and records the confirmations of
    /// `entries`, the block's transactions still in the pool, in block order.
    // Core: policy/fees.cpp:650-697 at v24.0.2
    pub fn process_block(&self, block_height: u32, entries: &[EstimatorTx]) {
        let (mut guard, _flag) = self.lock();
        let est = &mut *guard;
        if block_height <= est.best_seen_height {
            return;
        }
        est.best_seen_height = block_height;
        est.fee_stats.clear_current(block_height);
        est.short_stats.clear_current(block_height);
        est.long_stats.clear_current(block_height);
        est.fee_stats.update_moving_averages();
        est.short_stats.update_moving_averages();
        est.long_stats.update_moving_averages();
        let mut counted_txs: u32 = 0;
        for entry in entries {
            if est.process_block_tx(block_height, entry) {
                counted_txs += 1;
            }
        }
        if est.first_recorded_height == 0 && counted_txs > 0 {
            est.first_recorded_height = est.best_seen_height;
            log_estimatefee!("Blockpolicy first recorded height {}", est.first_recorded_height);
        }
        log_estimatefee!(
            "Blockpolicy estimates updated by {} of {} block txs, since last block {} of {} tracked, mempool map size {}, max target {} from {}",
            counted_txs,
            entries.len(),
            est.tracked_txs,
            est.tracked_txs.wrapping_add(est.untracked_txs),
            est.map_mempool_txs.len(),
            est.max_usable_estimate(),
            ["current", "historical"][usize::from(est.historical_block_span() > est.block_span())],
        );
        est.tracked_txs = 0;
        est.untracked_txs = 0;
    }

    /// `removeTx`: stops tracking `txid`; whether it was tracked.
    // Core: policy/fees.cpp:523-527 at v24.0.2
    pub fn remove_tx(&self, txid: &TxHash, in_block: bool) -> bool {
        self.lock().0.remove_tx(txid, in_block)
    }

    /// `estimateFee`: the medium horizon's 95% estimate, in duffs per kB, or 0.
    // Core: policy/fees.cpp:699-706 at v24.0.2
    pub fn estimate_fee(&self, conf_target: i32) -> Amount {
        if conf_target <= 1 {
            return 0;
        }
        self.estimate_raw_fee(conf_target, DOUBLE_SUCCESS_PCT, MedHalflife, None)
    }

    /// `estimateRawFee`: one horizon's estimate at `success_threshold`, in duffs per kB, or 0.
    // Core: policy/fees.cpp:708-742 at v24.0.2
    pub fn estimate_raw_fee(
        &self,
        conf_target: i32,
        success_threshold: f64,
        horizon: FeeEstimateHorizon,
        result: Option<&mut EstimationResult>,
    ) -> Amount {
        let (est, _flag) = self.lock();
        if conf_target <= 0 || conf_target as u32 > est.stats(horizon).max_confirms() {
            return 0;
        }
        if success_threshold > 1.0 {
            return 0;
        }
        let median = est.median(horizon, conf_target as u32, success_threshold, result);
        if median < 0.0 {
            return 0;
        }
        median.round() as Amount
    }

    /// `HighestTargetTracked`: the largest target `horizon` tracks.
    // Core: policy/fees.cpp:744-759 at v24.0.2
    pub fn highest_target_tracked(&self, horizon: FeeEstimateHorizon) -> u32 {
        self.lock().0.stats(horizon).max_confirms()
    }

    /// `estimateSmartFee`: the largest of the 60% estimate at half the target, the 85% one at
    /// the target and the 95% one at twice it (and over longer horizons when `conservative`),
    /// in duffs per kB, or 0.
    // Core: policy/fees.cpp:852-928 at v24.0.2
    pub fn estimate_smart_fee(
        &self,
        mut conf_target: i32,
        mut fee_calc: Option<&mut FeeCalculation>,
        conservative: bool,
    ) -> Amount {
        let (est, _flag) = self.lock();
        if let Some(fc) = fee_calc.as_deref_mut() {
            fc.desired_target = conf_target;
            fc.returned_target = conf_target;
        }
        let mut temp_result = EstimationResult::default();
        if conf_target <= 0 || conf_target as u32 > est.long_stats.max_confirms() {
            return 0;
        }
        if conf_target == 1 {
            conf_target = 2;
        }
        let max_usable_estimate = est.max_usable_estimate();
        if conf_target as u32 > max_usable_estimate {
            conf_target = max_usable_estimate as i32;
        }
        if let Some(fc) = fee_calc.as_deref_mut() {
            fc.returned_target = conf_target;
        }
        if conf_target <= 1 {
            return 0;
        }
        let target = conf_target as u32;
        let half_est =
            est.estimate_combined_fee(target / 2, HALF_SUCCESS_PCT, true, &mut temp_result);
        note(&mut fee_calc, temp_result, FeeReason::HalfEstimate);
        let mut median = half_est;
        let actual_est = est.estimate_combined_fee(target, SUCCESS_PCT, true, &mut temp_result);
        if actual_est > median {
            median = actual_est;
            note(&mut fee_calc, temp_result, FeeReason::FullEstimate);
        }
        let double_est = est.estimate_combined_fee(
            2 * target,
            DOUBLE_SUCCESS_PCT,
            !conservative,
            &mut temp_result,
        );
        if double_est > median {
            median = double_est;
            note(&mut fee_calc, temp_result, FeeReason::DoubleEstimate);
        }
        if conservative || median == -1.0 {
            let cons_est = est.estimate_conservative_fee(2 * target, &mut temp_result);
            if cons_est > median {
                median = cons_est;
                note(&mut fee_calc, temp_result, FeeReason::Conservative);
            }
        }
        if median < 0.0 {
            return 0;
        }
        median.round() as Amount
    }

    /// `FlushUnconfirmed`: records every tracked transaction as having left unconfirmed.
    // Core: policy/fees.cpp:1032-1044 at v24.0.2
    pub fn flush_unconfirmed(&self) {
        let start_clear = Instant::now();
        let (mut est, _flag) = self.lock();
        let num_entries = est.map_mempool_txs.len();
        while let Some((&txid, _)) = est.map_mempool_txs.first_key_value() {
            est.remove_tx(&txid, false);
        }
        let seconds = start_clear.elapsed().as_secs_f64();
        log_estimatefee!(
            "Recorded {num_entries} unconfirmed txs from mempool in {}s",
            fmt_g(seconds)
        );
    }

    /// The state `Write` persists, with `version_that_wrote` as its writer word.
    // Core: policy/fees.cpp:945-968 at v24.0.2
    pub fn export(&self, version_that_wrote: i32) -> PersistedEstimates {
        let (est, _flag) = self.lock();
        let (historical_first, historical_best) =
            if est.block_span() > est.historical_block_span() / 2 {
                (est.first_recorded_height, est.best_seen_height)
            } else {
                (est.historical_first, est.historical_best)
            };
        PersistedEstimates {
            version_required: VERSION_REQUIRED,
            version_that_wrote,
            best_seen_height: est.best_seen_height,
            historical_first,
            historical_best,
            buckets: est.buckets.clone(),
            horizons: [est.fee_stats.export(), est.short_stats.export(), est.long_stats.export()],
        }
    }

    /// A fresh estimator that `Read` (from 0.14.1 on, after the caller's up-version check) fills
    /// from `state`, as Core's constructor does; older state leaves Core's defaults.
    ///
    /// # Errors
    ///
    /// The first check that fails; the caller then falls back to the default, as Core does.
    // Core: policy/fees.cpp:983-1030 at v24.0.2
    pub fn from_persisted(state: &PersistedEstimates) -> Result<Self, CorruptEstimates> {
        let mut est = Estimator::default();
        est.read(state)?;
        Ok(Self {
            inner: Mutex::new(est),
        })
    }
}

impl Default for Estimator {
    // Core: policy/fees.cpp:544-560 at v24.0.2
    fn default() -> Self {
        let mut buckets = Vec::new();
        let mut bucket_boundary = MIN_BUCKET_FEERATE;
        while bucket_boundary <= MAX_BUCKET_FEERATE {
            buckets.push(bucket_boundary);
            bucket_boundary *= FEE_SPACING;
        }
        buckets.push(INF_FEERATE);
        let n = buckets.len();
        Self {
            best_seen_height: 0,
            first_recorded_height: 0,
            historical_first: 0,
            historical_best: 0,
            map_mempool_txs: BTreeMap::new(),
            fee_stats: TxConfirmStats::new(n, MED_BLOCK_PERIODS, MED_DECAY, MED_SCALE),
            short_stats: TxConfirmStats::new(n, SHORT_BLOCK_PERIODS, SHORT_DECAY, SHORT_SCALE),
            long_stats: TxConfirmStats::new(n, LONG_BLOCK_PERIODS, LONG_DECAY, LONG_SCALE),
            tracked_txs: 0,
            untracked_txs: 0,
            bucket_map: BucketMap::new(&buckets),
            buckets,
        }
    }
}

impl Estimator {
    fn stats(&self, horizon: FeeEstimateHorizon) -> &TxConfirmStats {
        [&self.short_stats, &self.fee_stats, &self.long_stats][horizon as usize]
    }

    // Core: policy/fees.cpp:529-542 at v24.0.2
    fn remove_tx(&mut self, txid: &TxHash, in_block: bool) -> bool {
        let Some(info) = self.map_mempool_txs.remove(txid) else {
            return false;
        };
        let best = self.best_seen_height;
        self.fee_stats.remove_tx(info.block_height, best, info.bucket_index, in_block);
        self.short_stats.remove_tx(info.block_height, best, info.bucket_index, in_block);
        self.long_stats.remove_tx(info.block_height, best, info.bucket_index, in_block);
        true
    }

    // Core: policy/fees.cpp:622-648 at v24.0.2
    fn process_block_tx(&mut self, block_height: u32, entry: &EstimatorTx) -> bool {
        if !self.remove_tx(&entry.txid, true) {
            return false;
        }
        let blocks_to_confirm = block_height.wrapping_sub(entry.height) as i32;
        if blocks_to_confirm <= 0 {
            log_estimatefee!("Blockpolicy error Transaction had negative blocksToConfirm");
            return false;
        }
        let fee_rate = fee_per_k(entry.fee, entry.size) as f64;
        self.fee_stats.record(blocks_to_confirm, fee_rate, &self.bucket_map);
        self.short_stats.record(blocks_to_confirm, fee_rate, &self.bucket_map);
        self.long_stats.record(blocks_to_confirm, fee_rate, &self.bucket_map);
        true
    }

    // Core: policy/fees.cpp:761-767 at v24.0.2
    fn block_span(&self) -> u32 {
        if self.first_recorded_height == 0 {
            return 0;
        }
        debug_assert!(self.best_seen_height >= self.first_recorded_height);
        self.best_seen_height.wrapping_sub(self.first_recorded_height)
    }

    // Core: policy/fees.cpp:769-777 at v24.0.2
    fn historical_block_span(&self) -> u32 {
        if self.historical_first == 0 {
            return 0;
        }
        debug_assert!(self.historical_best >= self.historical_first);
        if self.best_seen_height.wrapping_sub(self.historical_best) > OLDEST_ESTIMATE_HISTORY {
            return 0;
        }
        self.historical_best.wrapping_sub(self.historical_first)
    }

    // Core: policy/fees.cpp:779-783 at v24.0.2
    fn max_usable_estimate(&self) -> u32 {
        self.long_stats.max_confirms().min(self.block_span().max(self.historical_block_span()) / 2)
    }

    fn median(
        &self,
        horizon: FeeEstimateHorizon,
        target: u32,
        threshold: f64,
        result: Option<&mut EstimationResult>,
    ) -> f64 {
        let sufficient = if horizon == ShortHalflife {
            SUFFICIENT_TXS_SHORT
        } else {
            SUFFICIENT_FEETXS
        };
        let (height, buckets) = (self.best_seen_height, &self.buckets);
        self.stats(horizon).estimate_median_val(
            target as i32,
            sufficient,
            threshold,
            height,
            buckets,
            result,
        )
    }

    // Core: policy/fees.cpp:789-823 at v24.0.2
    fn estimate_combined_fee(
        &self,
        conf_target: u32,
        success_threshold: f64,
        check_shorter_horizon: bool,
        result: &mut EstimationResult,
    ) -> f64 {
        let mut estimate = -1.0;
        let (short_max, fee_max) = (self.short_stats.max_confirms(), self.fee_stats.max_confirms());
        if conf_target >= 1 && conf_target <= self.long_stats.max_confirms() {
            let horizon = if conf_target <= short_max {
                ShortHalflife
            } else if conf_target <= fee_max {
                MedHalflife
            } else {
                LongHalflife
            };
            estimate = self.median(horizon, conf_target, success_threshold, Some(&mut *result));
            if check_shorter_horizon {
                let mut temp_result = EstimationResult::default();
                if conf_target > fee_max {
                    let med_max = self.median(
                        MedHalflife,
                        fee_max,
                        success_threshold,
                        Some(&mut temp_result),
                    );
                    if med_max > 0.0 && (estimate == -1.0 || med_max < estimate) {
                        estimate = med_max;
                        *result = temp_result;
                    }
                }
                if conf_target > short_max {
                    let short_est = self.median(
                        ShortHalflife,
                        short_max,
                        success_threshold,
                        Some(&mut temp_result),
                    );
                    if short_est > 0.0 && (estimate == -1.0 || short_est < estimate) {
                        estimate = short_est;
                        *result = temp_result;
                    }
                }
            }
        }
        estimate
    }

    /// Each median is bounded by its own horizon as well: imported state can hold horizons of any
    /// length up to a week.
    // Core: policy/fees.cpp:828-843 at v24.0.2
    fn estimate_conservative_fee(&self, double_target: u32, result: &mut EstimationResult) -> f64 {
        let mut estimate = -1.0;
        let mut temp_result = EstimationResult::default();
        let (short_max, fee_max) = (self.short_stats.max_confirms(), self.fee_stats.max_confirms());
        if double_target <= short_max.min(fee_max) {
            estimate =
                self.median(MedHalflife, double_target, DOUBLE_SUCCESS_PCT, Some(&mut *result));
        }
        if double_target <= fee_max.min(self.long_stats.max_confirms()) {
            let long_estimate = self.median(
                LongHalflife,
                double_target,
                DOUBLE_SUCCESS_PCT,
                Some(&mut temp_result),
            );
            if long_estimate > estimate {
                estimate = long_estimate;
                *result = temp_result;
            }
        }
        estimate
    }

    // Core: policy/fees.cpp:983-1023 at v24.0.2
    fn read(&mut self, state: &PersistedEstimates) -> Result<(), CorruptEstimates> {
        if state.version_required < VERSION_REQUIRED {
            tracing::info!(
                "Read: incompatible old fee estimation data (non-fatal). Version: {}",
                state.version_required
            );
            return Ok(());
        }
        if state.historical_first > state.historical_best
            || state.historical_best > state.best_seen_height
        {
            return Err(CorruptEstimates("Historical block range for estimates is invalid"));
        }
        let num_buckets = state.buckets.len();
        if num_buckets <= 1 || num_buckets > 1000 {
            return Err(CorruptEstimates("Must have between 2 and 1000 feerate buckets"));
        }
        let [fee, short, long] = &state.horizons;
        let fee_stats = TxConfirmStats::import(fee, num_buckets)?;
        let short_stats = TxConfirmStats::import(short, num_buckets)?;
        let long_stats = TxConfirmStats::import(long, num_buckets)?;
        self.buckets = state.buckets.clone();
        self.bucket_map = BucketMap::new(&self.buckets);
        self.fee_stats = fee_stats;
        self.short_stats = short_stats;
        self.long_stats = long_stats;
        self.best_seen_height = state.best_seen_height;
        self.historical_first = state.historical_first;
        self.historical_best = state.historical_best;
        Ok(())
    }
}

fn note(fee_calc: &mut Option<&mut FeeCalculation>, est: EstimationResult, reason: FeeReason) {
    if let Some(fc) = fee_calc {
        fc.est = est;
        fc.reason = reason;
    }
}

// Core: policy/feerate.cpp:12-21 at v24.0.2
fn fee_per_k(fee: Amount, size: u32) -> Amount {
    fee.wrapping_mul(1000).checked_div(Amount::from(size)).unwrap_or(0)
}

/// `printf("%g", v)`.
pub fn fmt_g(v: f64) -> String {
    let sci = format!("{v:.5e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        return trim_fraction(&format!("{:.*}", (5 - exp) as usize, v)).to_string();
    }
    format!("{}e{exp:+03}", trim_fraction(mantissa))
}

fn trim_fraction(s: &str) -> &str {
    s.split_once('.').map_or(s, |_| s.trim_end_matches('0').trim_end_matches('.'))
}
