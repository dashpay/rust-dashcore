//! `TxConfirmStats`: one horizon's confirmation history and its unconfirmed counters.

use super::{
    BucketMap, CorruptEstimates, EstimationResult, EstimatorBucket, PersistedHorizon, fmt_g,
};

pub(super) struct TxConfirmStats {
    avg: PersistedHorizon,
    unconf_txs: Vec<Vec<i32>>,
    old_unconf_txs: Vec<i32>,
    /// Whether every average is zero, so that a decay changes nothing.
    all_zero: bool,
}

fn is_all_zero(avg: &PersistedHorizon) -> bool {
    let rows = avg.conf_avg.iter().chain(&avg.fail_avg).chain([&avg.feerate_avg, &avg.tx_ct_avg]);
    rows.flatten().all(|v| *v == 0.0)
}

impl TxConfirmStats {
    // Core: policy/fees.cpp:175-192 at v24.0.2
    pub(super) fn new(num_buckets: usize, max_periods: u32, decay: f64, scale: u32) -> Self {
        let periods = max_periods as usize;
        let avg = PersistedHorizon {
            decay,
            scale,
            feerate_avg: vec![0.0; num_buckets],
            tx_ct_avg: vec![0.0; num_buckets],
            conf_avg: vec![vec![0.0; num_buckets]; periods],
            fail_avg: vec![vec![0.0; num_buckets]; periods],
        };
        Self::with_averages(avg, num_buckets)
    }

    // Core: policy/fees.cpp:194-201 at v24.0.2
    fn with_averages(avg: PersistedHorizon, num_buckets: usize) -> Self {
        let max_confirms = avg.scale as usize * avg.conf_avg.len();
        Self {
            all_zero: avg.decay < 1.0 && is_all_zero(&avg),
            avg,
            unconf_txs: vec![vec![0; num_buckets]; max_confirms],
            old_unconf_txs: vec![0; num_buckets],
        }
    }

    // Core: policy/fees.cpp:162 at v24.0.2
    pub(super) fn max_confirms(&self) -> u32 {
        self.avg.scale.wrapping_mul(self.avg.conf_avg.len() as u32)
    }

    // Core: policy/fees.cpp:204-210 at v24.0.2
    pub(super) fn clear_current(&mut self, block_height: u32) {
        let row = block_height as usize % self.unconf_txs.len();
        for j in 0..self.old_unconf_txs.len() {
            self.old_unconf_txs[j] += self.unconf_txs[row][j];
            self.unconf_txs[row][j] = 0;
        }
    }

    // Core: policy/fees.cpp:213-225 at v24.0.2
    pub(super) fn record(&mut self, blocks_to_confirm: i32, feerate: f64, bucket_map: &BucketMap) {
        if blocks_to_confirm < 1 {
            return;
        }
        self.all_zero = false;
        let periods_to_confirm = (blocks_to_confirm as u32).div_ceil(self.avg.scale);
        let bucket = bucket_map.lower_bound(feerate);
        for i in periods_to_confirm as usize..=self.avg.conf_avg.len() {
            self.avg.conf_avg[i - 1][bucket] += 1.0;
        }
        self.avg.tx_ct_avg[bucket] += 1.0;
        self.avg.feerate_avg[bucket] += feerate;
    }

    /// Core decays the zeros of a node that is still in its first sync too.
    // Core: policy/fees.cpp:227-238 at v24.0.2
    pub(super) fn update_moving_averages(&mut self) {
        if self.all_zero {
            return;
        }
        for j in 0..self.avg.tx_ct_avg.len() {
            for i in 0..self.avg.conf_avg.len() {
                self.avg.conf_avg[i][j] *= self.avg.decay;
                self.avg.fail_avg[i][j] *= self.avg.decay;
            }
            self.avg.feerate_avg[j] *= self.avg.decay;
            self.avg.tx_ct_avg[j] *= self.avg.decay;
        }
    }

    // Core: policy/fees.cpp:241-405 at v24.0.2
    pub(super) fn estimate_median_val(
        &self,
        conf_target: i32,
        sufficient_tx_val: f64,
        success_break_point: f64,
        block_height: u32,
        buckets: &[f64],
        result: Option<&mut EstimationResult>,
    ) -> f64 {
        let (mut n_conf, mut total_num, mut fail_num) = (0.0, 0.0, 0.0);
        let mut extra_num: i32 = 0;
        let period_target = (conf_target as u32).div_ceil(self.avg.scale) as usize;
        let max_bucket_index = buckets.len() - 1;
        let (mut cur_near_bucket, mut best_near_bucket) = (max_bucket_index, max_bucket_index);
        let (mut cur_far_bucket, mut best_far_bucket) = (max_bucket_index, max_bucket_index);
        let mut partial_num = 0.0;
        let mut found_answer = false;
        let bins = self.unconf_txs.len();
        let (mut new_bucket_range, mut passing) = (true, true);
        let (mut pass_bucket, mut fail_bucket) =
            (EstimatorBucket::default(), EstimatorBucket::default());
        for bucket in (0..=max_bucket_index).rev() {
            if new_bucket_range {
                cur_near_bucket = bucket;
                new_bucket_range = false;
            }
            cur_far_bucket = bucket;
            n_conf += self.avg.conf_avg[period_target - 1][bucket];
            partial_num += self.avg.tx_ct_avg[bucket];
            total_num += self.avg.tx_ct_avg[bucket];
            fail_num += self.avg.fail_avg[period_target - 1][bucket];
            for confct in conf_target as u32..self.max_confirms() {
                extra_num +=
                    self.unconf_txs[block_height.wrapping_sub(confct) as usize % bins][bucket];
            }
            extra_num += self.old_unconf_txs[bucket];
            if partial_num < sufficient_tx_val / (1.0 - self.avg.decay) {
                continue;
            }
            partial_num = 0.0;
            let cur_pct = n_conf / (total_num + fail_num + f64::from(extra_num));
            if cur_pct < success_break_point {
                if passing {
                    let counts = [n_conf, total_num, f64::from(extra_num), fail_num];
                    fail_bucket = range_bucket(buckets, cur_near_bucket, cur_far_bucket, counts);
                    passing = false;
                }
                continue;
            }
            fail_bucket = EstimatorBucket::default();
            found_answer = true;
            passing = true;
            pass_bucket.within_target = n_conf;
            n_conf = 0.0;
            pass_bucket.total_confirmed = total_num;
            total_num = 0.0;
            pass_bucket.in_mempool = f64::from(extra_num);
            pass_bucket.left_mempool = fail_num;
            fail_num = 0.0;
            extra_num = 0;
            best_near_bucket = cur_near_bucket;
            best_far_bucket = cur_far_bucket;
            new_bucket_range = true;
        }

        let mut median = -1.0;
        let mut tx_sum = 0.0;
        let min_bucket = best_near_bucket.min(best_far_bucket);
        let max_bucket = best_near_bucket.max(best_far_bucket);
        for j in min_bucket..=max_bucket {
            tx_sum += self.avg.tx_ct_avg[j];
        }
        if found_answer && tx_sum != 0.0 {
            tx_sum /= 2.0;
            for j in min_bucket..=max_bucket {
                if self.avg.tx_ct_avg[j] < tx_sum {
                    tx_sum -= self.avg.tx_ct_avg[j];
                } else {
                    median = self.avg.feerate_avg[j] / self.avg.tx_ct_avg[j];
                    break;
                }
            }
            pass_bucket.start = range_start(buckets, min_bucket);
            pass_bucket.end = buckets[max_bucket];
        }
        if passing && !new_bucket_range {
            let counts = [n_conf, total_num, f64::from(extra_num), fail_num];
            fail_bucket = range_bucket(buckets, cur_near_bucket, cur_far_bucket, counts);
        }

        log_estimatefee!(
            "FeeEst: {} > {:.0}% decay {:.5}: feerate: {} from {} Fail: {}",
            conf_target,
            100.0 * success_break_point,
            self.avg.decay,
            fmt_g(median),
            bucket_log(&pass_bucket),
            bucket_log(&fail_bucket),
        );

        if let Some(result) = result {
            result.pass = pass_bucket;
            result.fail = fail_bucket;
            result.decay = self.avg.decay;
            result.scale = self.avg.scale;
        }
        median
    }

    /// Decays the averages from now on whether they are zero or not, as Core does.
    #[cfg(test)]
    pub(super) fn always_decay(&mut self) {
        self.all_zero = false;
    }

    #[cfg(test)]
    pub(super) fn skips_decay(&self) -> bool {
        self.all_zero
    }

    pub(super) fn export(&self) -> PersistedHorizon {
        self.avg.clone()
    }

    // Core: policy/fees.cpp:417-471 at v24.0.2
    pub(super) fn import(
        h: &PersistedHorizon,
        num_buckets: usize,
    ) -> Result<Self, CorruptEstimates> {
        let max_periods = h.conf_avg.len();
        let max_confirms = (h.scale as usize).saturating_mul(max_periods);
        let bad_rows = |rows: &[Vec<f64>]| rows.iter().any(|row| row.len() != num_buckets);
        let checks = [
            (h.decay <= 0.0 || h.decay >= 1.0, "Decay must be between 0 and 1 (non-inclusive)"),
            (h.scale == 0, "Scale must be non-zero"),
            (h.feerate_avg.len() != num_buckets, "Mismatch in feerate average bucket count"),
            (h.tx_ct_avg.len() != num_buckets, "Mismatch in tx count bucket count"),
            (
                max_confirms == 0 || max_confirms > 6 * 24 * 7,
                " Must maintain estimates for between 1 and 1008 (one week) confirms",
            ),
            (bad_rows(&h.conf_avg), "Mismatch in feerate conf average bucket count"),
            (h.fail_avg.len() != max_periods, "Mismatch in confirms tracked for failures"),
            (bad_rows(&h.fail_avg), "Mismatch in one of failure average bucket counts"),
        ];
        if let Some(&(_, message)) = checks.iter().find(|check| check.0) {
            return Err(CorruptEstimates(message));
        }
        log_estimatefee!(
            "Reading estimates: {num_buckets} buckets counting confirms up to {max_confirms} blocks"
        );
        Ok(Self::with_averages(h.clone(), num_buckets))
    }

    // Core: policy/fees.cpp:473-479 at v24.0.2
    pub(super) fn new_tx(&mut self, block_height: u32, val: f64, bucket_map: &BucketMap) -> usize {
        let bucket = bucket_map.lower_bound(val);
        let block_index = block_height as usize % self.unconf_txs.len();
        self.unconf_txs[block_index][bucket] += 1;
        bucket
    }

    // Core: policy/fees.cpp:481-516 at v24.0.2
    pub(super) fn remove_tx(
        &mut self,
        entry_height: u32,
        best_seen_height: u32,
        bucket: usize,
        in_block: bool,
    ) {
        let mut blocks_ago = best_seen_height.wrapping_sub(entry_height) as i32;
        if best_seen_height == 0 {
            blocks_ago = 0;
        }
        if blocks_ago < 0 {
            log_estimatefee!("Blockpolicy error, blocks ago is negative for mempool tx");
            return;
        }
        if blocks_ago >= self.unconf_txs.len() as i32 {
            if self.old_unconf_txs[bucket] > 0 {
                self.old_unconf_txs[bucket] -= 1;
            } else {
                log_estimatefee!(
                    "Blockpolicy error, mempool tx removed from >25 blocks,bucketIndex={bucket} already"
                );
            }
        } else {
            let block_index = entry_height as usize % self.unconf_txs.len();
            if self.unconf_txs[block_index][bucket] > 0 {
                self.unconf_txs[block_index][bucket] -= 1;
            } else {
                log_estimatefee!(
                    "Blockpolicy error, mempool tx removed from blockIndex={block_index},bucketIndex={bucket} already"
                );
            }
        }
        if !in_block && blocks_ago as u32 >= self.avg.scale {
            self.all_zero = false;
            let periods_ago = (blocks_ago as u32 / self.avg.scale) as usize;
            for row in self.avg.fail_avg.iter_mut().take(periods_ago) {
                row[bucket] += 1.0;
            }
        }
    }
}

fn range_bucket(buckets: &[f64], near: usize, far: usize, counts: [f64; 4]) -> EstimatorBucket {
    EstimatorBucket {
        start: range_start(buckets, near.min(far)),
        end: buckets[near.max(far)],
        within_target: counts[0],
        total_confirmed: counts[1],
        in_mempool: counts[2],
        left_mempool: counts[3],
    }
}

fn range_start(buckets: &[f64], min: usize) -> f64 {
    min.checked_sub(1).map_or(0.0, |i| buckets[i])
}

fn bucket_log(b: &EstimatorBucket) -> String {
    let total = b.total_confirmed + b.in_mempool + b.left_mempool;
    let perc = if total != 0.0 {
        (100.0 * b.within_target / total) as f32
    } else {
        0.0
    };
    format!(
        "({} - {}) {perc:.2}% {:.1}/({:.1} {} mem {:.1} out)",
        fmt_g(b.start),
        fmt_g(b.end),
        b.within_target,
        b.total_confirmed,
        fmt_g(b.in_mempool),
        b.left_mempool
    )
}
