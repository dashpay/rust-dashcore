use std::collections::BTreeMap;

use dash_consensus::Amount;
use dash_primitives::TxHash;

use super::{
    CorruptEstimates, EstimatorTx, FeeEstimateHorizon, FeeEstimator, FeeReason, PersistedEstimates,
    estimator_locked, fmt_g,
};
use crate::Mempool;
use crate::options::MemPoolOptions;

/// The serialized size of the template transaction in Core's test: one input with a 128-byte
/// scriptSig, one empty output.
const TEMPLATE_SIZE: u32 = 188;

fn txid(n: u64) -> TxHash {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    TxHash::from(bytes)
}

/// The mempool calls Core's test makes: `addUnchecked` and `removeForBlock`.
struct TestPool {
    fee_est: FeeEstimator,
    txs: BTreeMap<TxHash, EstimatorTx>,
}

impl TestPool {
    fn add(&mut self, n: u64, fee: Amount, height: u32) -> TxHash {
        let tx = EstimatorTx {
            txid: txid(n),
            height,
            fee,
            size: TEMPLATE_SIZE,
        };
        self.fee_est.process_transaction(&tx, true);
        self.txs.insert(tx.txid, tx);
        tx.txid
    }

    fn get(&self, hash: &TxHash) -> Option<TxHash> {
        self.txs.contains_key(hash).then_some(*hash)
    }

    fn remove_for_block(&mut self, block: &[TxHash], height: u32) {
        let entries: Vec<EstimatorTx> =
            block.iter().filter_map(|h| self.txs.get(h).copied()).collect();
        self.fee_est.process_block(height, &entries);
        for hash in block {
            if self.txs.remove(hash).is_some() {
                self.fee_est.remove_tx(hash, false);
            }
        }
    }
}

/// Core's `BlockPolicyEstimates`.
// Core: test/policyestimator_tests.cpp:18-197 at v24.0.2
#[test]
fn block_policy_estimates() {
    let mut mpool = TestPool {
        fee_est: FeeEstimator::default(),
        txs: BTreeMap::new(),
    };
    let basefee: Amount = 2000;
    let delta_fee: Amount = 100;
    let fee_v: Vec<Amount> = (0..10).map(|j| basefee * (j + 1)).collect();
    let mut tx_hashes: Vec<Vec<TxHash>> = vec![Vec::new(); 10];
    let base_rate = basefee * 1000 / Amount::from(TEMPLATE_SIZE);
    let mut block: Vec<TxHash> = Vec::new();
    let mut blocknum: u32 = 0;

    while blocknum < 200 {
        for (j, &fee) in fee_v.iter().enumerate() {
            for k in 0..4 {
                let n = 10000 * u64::from(blocknum) + 100 * j as u64 + k;
                tx_hashes[j].push(mpool.add(n, fee, blocknum));
            }
        }
        for h in 0..=(blocknum % 10) as usize {
            while let Some(hash) = tx_hashes[9 - h].pop() {
                block.extend(mpool.get(&hash));
            }
        }
        blocknum += 1;
        mpool.remove_for_block(&block, blocknum);
        block.clear();
        if blocknum == 3 {
            let est = &mpool.fee_est;
            assert_eq!(est.estimate_fee(1), 0);
            assert!(est.estimate_fee(2) < 9 * base_rate + delta_fee);
            assert!(est.estimate_fee(2) > 9 * base_rate - delta_fee);
        }
    }

    let mut orig_fee_est: Vec<Amount> = Vec::new();
    for i in 1..10 {
        orig_fee_est.push(mpool.fee_est.estimate_fee(i));
        let i = i as usize;
        if i > 2 {
            assert!(orig_fee_est[i - 1] <= orig_fee_est[i - 2]);
        }
        let mult = 11 - i as Amount;
        if i.is_multiple_of(2) {
            assert!(orig_fee_est[i - 1] < mult * base_rate + delta_fee);
            assert!(orig_fee_est[i - 1] > mult * base_rate - delta_fee);
        }
    }
    for i in 10..=48 {
        orig_fee_est.push(mpool.fee_est.estimate_fee(i));
    }

    while blocknum < 250 {
        blocknum += 1;
        mpool.remove_for_block(&block, blocknum);
    }
    assert_eq!(mpool.fee_est.estimate_fee(1), 0);
    for i in 2..10 {
        let est = mpool.fee_est.estimate_fee(i);
        assert!(est < orig_fee_est[i as usize - 1] + delta_fee);
        assert!(est > orig_fee_est[i as usize - 1] - delta_fee);
    }

    while blocknum < 265 {
        for (j, &fee) in fee_v.iter().enumerate() {
            for k in 0..4 {
                let n = 10000 * u64::from(blocknum) + 100 * j as u64 + k;
                tx_hashes[j].push(mpool.add(n, fee, blocknum));
            }
        }
        blocknum += 1;
        mpool.remove_for_block(&block, blocknum);
    }
    for i in 1..10 {
        let est = mpool.fee_est.estimate_fee(i);
        assert!(est == 0 || est > orig_fee_est[i as usize - 1] - delta_fee);
    }

    for hashes in &mut tx_hashes {
        while let Some(hash) = hashes.pop() {
            block.extend(mpool.get(&hash));
        }
    }
    mpool.remove_for_block(&block, 266);
    block.clear();
    assert_eq!(mpool.fee_est.estimate_fee(1), 0);
    for i in 2..10 {
        let est = mpool.fee_est.estimate_fee(i);
        assert!(est == 0 || est > orig_fee_est[i as usize - 1] - delta_fee);
    }

    while blocknum < 665 {
        for (j, &fee) in fee_v.iter().enumerate() {
            for k in 0..4 {
                let n = 10000 * u64::from(blocknum) + 100 * j as u64 + k;
                let hash = mpool.add(n, fee, blocknum);
                block.extend(mpool.get(&hash));
            }
        }
        blocknum += 1;
        mpool.remove_for_block(&block, blocknum);
        block.clear();
    }
    assert_eq!(mpool.fee_est.estimate_fee(1), 0);
    for i in 2..9 {
        assert!(mpool.fee_est.estimate_fee(i) < orig_fee_est[i as usize - 1] - delta_fee);
    }
}

fn exercised() -> FeeEstimator {
    let est = FeeEstimator::default();
    for height in 0..120 {
        for k in 0..6 {
            let tx = EstimatorTx {
                txid: txid(1000 * u64::from(height) + k),
                height,
                fee: 2000 * (k as Amount + 1),
                size: 250,
            };
            est.process_transaction(&tx, true);
        }
        let mined: Vec<EstimatorTx> = (3..6)
            .map(|k| EstimatorTx {
                txid: txid(1000 * u64::from(height) + k),
                height,
                fee: 2000 * (k as Amount + 1),
                size: 250,
            })
            .collect();
        est.process_block(height + 1, &mined);
    }
    est
}

#[test]
fn horizons_reasons_and_targets_tracked() {
    let est = FeeEstimator::default();
    let names: Vec<&str> = super::ALL_FEE_ESTIMATE_HORIZONS.iter().map(|h| h.as_str()).collect();
    assert_eq!(names, ["short", "medium", "long"]);
    let tracked: Vec<u32> =
        super::ALL_FEE_ESTIMATE_HORIZONS.iter().map(|&h| est.highest_target_tracked(h)).collect();
    assert_eq!(tracked, [12, 48, 1008]);
    assert_eq!(FeeReason::Conservative.as_str(), "Conservative Double Target longer horizon");
    assert_eq!(FeeReason::default().as_str(), "None");
}

#[test]
fn export_import_round_trip() {
    let est = exercised();
    let state = est.export(240002);
    assert_eq!((state.version_required, state.version_that_wrote), (140100, 240002));
    assert_eq!(
        (state.historical_first, state.historical_best, state.best_seen_height),
        (1, 120, 120)
    );
    let fresh = FeeEstimator::from_persisted(&state).ok().unwrap();
    assert_eq!(fresh.export(240002), state);
    let mut fc = super::FeeCalculation::default();
    let fee = fresh.estimate_smart_fee(6, Some(&mut fc), false);
    assert_eq!(fee, est.estimate_smart_fee(6, None, false));
    assert!(fee > 0);
    assert_eq!((fc.desired_target, fc.returned_target), (6, 6));
}

/// The same estimator twice; the second decays its averages while they are zero, as Core does.
fn with_twin(new: impl Fn() -> FeeEstimator) -> [FeeEstimator; 2] {
    let twin = new();
    {
        let mut est = twin.lock().0;
        est.fee_stats.always_decay();
        est.short_stats.always_decay();
        est.long_stats.always_decay();
    }
    [new(), twin]
}

fn skips_decay(est: &FeeEstimator) -> [bool; 3] {
    let est = est.lock().0;
    [&est.fee_stats, &est.short_stats, &est.long_stats].map(|stats| stats.skips_decay())
}

/// `Debug` tells every finite `f64`, both zeros and the infinities apart.
fn state(est: &FeeEstimator) -> String {
    format!("{:?}", est.export(240007))
}

fn state_and_estimates(est: &FeeEstimator) -> String {
    let mut out = state(est);
    for target in (1..=48).chain((49..=1008).step_by(137)) {
        for conservative in [false, true] {
            let mut fc = super::FeeCalculation::default();
            let fee = est.estimate_smart_fee(target, Some(&mut fc), conservative);
            out += &format!("{fee} {fc:?}");
        }
    }
    out
}

fn empty_blocks(est: &FeeEstimator, heights: std::ops::RangeInclusive<u32>) {
    for height in heights {
        est.process_block(height, &[]);
    }
}

fn small_tx(n: u64, height: u32) -> EstimatorTx {
    EstimatorTx {
        txid: txid(n),
        height,
        fee: 2000 * (n as Amount % 10 + 1),
        size: 250,
    }
}

#[test]
fn skipping_the_decay_of_zeros_changes_nothing() {
    let pair = with_twin(FeeEstimator::default);
    for est in &pair {
        empty_blocks(est, 1..=100);
    }
    assert_eq!((skips_decay(&pair[0]), skips_decay(&pair[1])), ([true; 3], [false; 3]));
    assert_eq!(state_and_estimates(&pair[0]), state_and_estimates(&pair[1]));
    for est in &pair {
        for height in 100..200 {
            let txs: Vec<EstimatorTx> =
                (0..6).map(|k| small_tx(10 * u64::from(height) + k, height)).collect();
            for tx in &txs {
                est.process_transaction(tx, true);
            }
            est.process_block(height + 1, &txs[2..]);
        }
        empty_blocks(est, 201..=250);
        est.flush_unconfirmed();
        empty_blocks(est, 251..=260);
    }
    assert_eq!(skips_decay(&pair[0]), [false; 3]);
    assert!(pair[0].estimate_smart_fee(6, None, false) > 0);
    assert_eq!(state_and_estimates(&pair[0]), state_and_estimates(&pair[1]));
}

#[test]
fn the_first_value_starts_the_decay() {
    for (blocks, mined) in
        [(1, false), (2, false), (23, false), (24, false), (13, true), (49, true)]
    {
        let pair = with_twin(FeeEstimator::default);
        for est in &pair {
            empty_blocks(est, 1..=100);
            let tx = small_tx(1, 100);
            est.process_transaction(&tx, true);
            empty_blocks(est, 101..=99 + blocks);
            est.process_block(
                100 + blocks,
                if mined {
                    std::slice::from_ref(&tx)
                } else {
                    &[]
                },
            );
            assert_eq!(est.remove_tx(&tx.txid, false), !mined);
            empty_blocks(est, 101 + blocks..=110 + blocks);
        }
        assert_eq!(state(&pair[0]), state(&pair[1]), "{blocks} {mined}");
        let medium_short_long = [2, 1, 24].map(|scale| !mined && blocks < scale);
        assert_eq!(skips_decay(&pair[0]), medium_short_long, "{blocks} {mined}");
    }
}

#[test]
fn a_loaded_state_decays_from_its_first_block() {
    let check = |loaded: &PersistedEstimates, skips: bool| {
        let pair = with_twin(|| FeeEstimator::from_persisted(loaded).ok().unwrap());
        assert_eq!(skips_decay(&pair[0]), [skips; 3]);
        for est in &pair {
            empty_blocks(est, 121..=140);
        }
        assert_eq!(state(&pair[0]), state(&pair[1]));
    };
    check(&exercised().export(240007), false);
    let empty = FeeEstimator::default().export(240007);
    check(&empty, true);
    for (value, skips) in
        [(1.5, false), (-1.5, false), (5e-324, false), (f64::INFINITY, false), (-0.0, true)]
    {
        for table in 0..4 {
            let mut loaded = empty.clone();
            for h in &mut loaded.horizons {
                let row = match table {
                    0 => &mut h.feerate_avg,
                    1 => &mut h.tx_ct_avg,
                    2 => h.conf_avg.last_mut().unwrap(),
                    _ => h.fail_avg.last_mut().unwrap(),
                };
                *row.last_mut().unwrap() = value;
            }
            check(&loaded, skips);
        }
    }
}

fn import_err(state: &PersistedEstimates) -> &'static str {
    FeeEstimator::from_persisted(state).err().unwrap().0
}

#[test]
fn import_applies_cores_read_rules() {
    let good = exercised().export(240002);
    let empty = FeeEstimator::default().export(240002);
    let mut old = good.clone();
    old.version_required = 140099;
    assert_eq!(FeeEstimator::from_persisted(&old).ok().unwrap().export(240002), empty);

    let mut s = good.clone();
    s.historical_first = s.historical_best + 1;
    assert_eq!(import_err(&s), "Historical block range for estimates is invalid");
    let mut s = good.clone();
    s.historical_best = s.best_seen_height + 1;
    assert_eq!(import_err(&s), "Historical block range for estimates is invalid");
    for len in [1, 1001] {
        let mut s = good.clone();
        s.buckets.resize(len, 1e99);
        assert_eq!(import_err(&s), "Must have between 2 and 1000 feerate buckets");
    }

    type Edit = fn(&mut super::PersistedHorizon);
    let cases: [(Edit, &str); 10] = [
        (|h| h.decay = 0.0, "Decay must be between 0 and 1 (non-inclusive)"),
        (|h| h.decay = 1.0, "Decay must be between 0 and 1 (non-inclusive)"),
        (|h| h.scale = 0, "Scale must be non-zero"),
        (
            |h| h.feerate_avg.truncate(h.feerate_avg.len() - 1),
            "Mismatch in feerate average bucket count",
        ),
        (|h| h.tx_ct_avg.truncate(h.tx_ct_avg.len() - 1), "Mismatch in tx count bucket count"),
        (
            |h| h.conf_avg.clear(),
            " Must maintain estimates for between 1 and 1008 (one week) confirms",
        ),
        (|h| h.scale = 1009, " Must maintain estimates for between 1 and 1008 (one week) confirms"),
        (|h| h.conf_avg[0].truncate(1), "Mismatch in feerate conf average bucket count"),
        (
            |h| h.fail_avg.truncate(h.fail_avg.len() - 1),
            "Mismatch in confirms tracked for failures",
        ),
        (|h| h.fail_avg[1].truncate(1), "Mismatch in one of failure average bucket counts"),
    ];
    for (edit, message) in cases {
        for horizon in 0..3 {
            let mut s = good.clone();
            edit(&mut s.horizons[horizon]);
            assert_eq!(import_err(&s), message, "horizon {horizon}");
        }
    }

    let mut s = good.clone();
    s.buckets.truncate(2);
    for h in &mut s.horizons {
        for row in [&mut h.feerate_avg, &mut h.tx_ct_avg]
            .into_iter()
            .chain(&mut h.conf_avg)
            .chain(&mut h.fail_avg)
        {
            row.truncate(2);
        }
    }
    let est = FeeEstimator::from_persisted(&s).ok().unwrap();
    assert_eq!(est.export(240002).buckets, s.buckets);
    assert_eq!(CorruptEstimates(" x").to_string(), "Corrupt estimates file.  x");
}

/// The three tables in every order, so that each horizon is once longer than the next.
#[test]
fn imported_horizons_of_any_length_estimate() {
    let mut state = exercised().export(240002);
    (state.historical_first, state.historical_best, state.best_seen_height) = (1, 3000, 3000);
    let tables = state.horizons.clone();
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        state.horizons = order.map(|n| tables[n].clone());
        let est = FeeEstimator::from_persisted(&state).ok().unwrap();
        for target in [1, 2, 3, 6, 7, 12, 13, 24, 25, 48, 49, 504, 505, 1008] {
            for conservative in [false, true] {
                let mut fc = super::FeeCalculation::default();
                est.estimate_smart_fee(target, Some(&mut fc), conservative);
                assert_eq!(fc.desired_target, target, "{order:?}");
            }
        }
    }
}

/// The conservative estimate up to the target both of a median's conditions allow, and no
/// further: with the medium and long tables shorter than the ones they are checked against, each
/// one's own length is the bound.
#[test]
fn a_conservative_estimate_ends_with_its_own_table() {
    let mut state = exercised().export(240002);
    (state.historical_first, state.historical_best, state.best_seen_height) = (1, 3000, 3000);
    let [medium, short, long] = state.horizons.clone();
    let at = |[fee, short, long]: [&super::PersistedHorizon; 3], target| {
        let mut state = state.clone();
        state.horizons = [fee.clone(), short.clone(), long.clone()];
        let est = FeeEstimator::from_persisted(&state).ok().unwrap();
        let (est, _flag) = est.lock();
        est.estimate_conservative_fee(target, &mut super::EstimationResult::default())
    };
    // A medium table of 12 under a short one of 1008, before a long one of 48.
    let order = [&short, &long, &medium];
    assert!(at(order, 12) > 0.0);
    assert_eq!(at(order, 13), -1.0);
    // A long table of 12 after a medium one of 1008: the medium median alone answers past it.
    let order = [&long, &medium, &short];
    assert!(at(order, 13) > 0.0);
    assert!(at(order, 48) > 0.0);
    assert_eq!(at(order, 49), -1.0);
    // The usual order: the short table bounds the medium median, the medium one the long's.
    let order = [&medium, &short, &long];
    assert!(at(order, 48) > 0.0);
    assert_eq!(at(order, 49), -1.0);
}

#[test]
fn tracking_rules() {
    let est = FeeEstimator::default();
    let tx = EstimatorTx {
        txid: txid(1),
        height: 0,
        fee: 1000,
        size: 0,
    };
    est.process_transaction(&tx, true);
    est.process_transaction(&tx, true);
    assert!(est.remove_tx(&tx.txid, false));
    assert!(!est.remove_tx(&tx.txid, false));
    est.process_transaction(
        &EstimatorTx {
            height: 1,
            ..tx
        },
        true,
    );
    assert!(!est.remove_tx(&tx.txid, false));
    est.process_transaction(&tx, false);
    assert!(!est.remove_tx(&tx.txid, false));
    est.process_transaction(&tx, true);
    est.process_block(
        1,
        &[EstimatorTx {
            height: 1,
            ..tx
        }],
    );
    assert!(!est.remove_tx(&tx.txid, false));
    est.process_transaction(
        &EstimatorTx {
            height: 1,
            ..tx
        },
        true,
    );
    est.process_block(1, &[]);
    est.flush_unconfirmed();
    assert!(!est.remove_tx(&tx.txid, false));
    assert_eq!(est.export(0).best_seen_height, 1);
}

#[test]
fn fmt_g_matches_printf() {
    let cases = [
        (0.0, "0"),
        (-0.0, "-0"),
        (-1.0, "-1"),
        (1e99, "1e+99"),
        (1000.0, "1000"),
        (1234567.0, "1.23457e+06"),
        (0.0001, "0.0001"),
        (0.00001234, "1.234e-05"),
        (10638.29787, "10638.3"),
        (999999.5, "1e+06"),
        (123456.5, "123456"),
        (1102.5, "1102.5"),
        (2.5e-7, "2.5e-07"),
        (f64::INFINITY, "inf"),
    ];
    for (v, s) in cases {
        assert_eq!(fmt_g(v), s, "{v}");
    }
}

#[test]
fn pool_then_estimator_lock_order_is_accepted() {
    let pool = Mempool::new(MemPoolOptions::default());
    let fee_est = FeeEstimator::default();
    {
        let _state = pool.write();
        let _est = fee_est.lock();
        assert!(estimator_locked());
    }
    assert!(!estimator_locked());
    let other = FeeEstimator::default();
    {
        let _outer = fee_est.lock();
        drop(other.lock());
        assert!(estimator_locked());
    }
    assert!(!estimator_locked());
    drop(pool.read());
    let _ = pool.state_lock();
    assert_eq!(fee_est.highest_target_tracked(FeeEstimateHorizon::LongHalflife), 1008);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock order: the pool lock under the fee estimator's")]
fn pool_lock_under_estimator_lock_panics() {
    let pool = Mempool::new(MemPoolOptions::default());
    let fee_est = FeeEstimator::default();
    let _est = fee_est.lock();
    drop(pool.read());
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock order: the pool lock under the fee estimator's")]
fn pool_lock_under_outer_estimator_lock_panics() {
    let pool = Mempool::new(MemPoolOptions::default());
    let (outer, inner) = (FeeEstimator::default(), FeeEstimator::default());
    let _outer = outer.lock();
    drop(inner.lock());
    drop(pool.write());
}
