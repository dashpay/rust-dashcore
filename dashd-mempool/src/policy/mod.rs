//! Dash Core v24.0.0 relay and mining policy.

pub mod consts;
pub mod dust;
pub mod solver;
pub mod special;
pub mod standard;
pub mod vsize;

use consts::MEMPOOL_LOCK_FEE_MAX_DOUBLINGS;

pub use dust::{get_dust_threshold, is_dust};
pub use solver::{TxoutType, solver};
pub use special::is_standard_special_tx;
pub use standard::{are_inputs_standard, is_standard, is_standard_tx};
pub use vsize::{get_virtual_transaction_size, get_virtual_transaction_size_for_tx};

/// The multiple of the minimum relay fee a transaction must pay to be InstantSend-locked
/// while locked transactions take up `pinned_usage` bytes: 1 below `start_bytes`, then
/// doubling at `start_bytes` and every `step_bytes` after it, at most
/// [`consts::MEMPOOL_LOCK_FEE_MAX_DOUBLINGS`] times. A zero `step_bytes` is the cap once usage has
/// reached the start.
// Core: v24.0.5 src/policy/policy.cpp:207-212, src/policy/policy.h:126-129
pub fn get_lock_fee_multiplier(pinned_usage: u64, start_bytes: u64, step_bytes: u64) -> u64 {
    if pinned_usage < start_bytes {
        return 1;
    }
    // A zero step is the cap (`checked_div` is `None`), as Core's `step_bytes > 0` branch is.
    let steps = (pinned_usage - start_bytes)
        .checked_div(step_bytes)
        .unwrap_or(MEMPOOL_LOCK_FEE_MAX_DOUBLINGS);
    1u64 << ((1 + steps.min(MEMPOOL_LOCK_FEE_MAX_DOUBLINGS - 1)) as u32)
}

#[cfg(test)]
mod tests {
    use super::consts::{MEMPOOL_LOCK_FEE_START_BYTES, MEMPOOL_LOCK_FEE_STEP_BYTES};
    use super::*;
    use crate::options::MemPoolOptions;
    use crate::pool::PoolState;

    /// Core's `LockFeeMultiplierTest`: below the start, at it, each 24 MB step, and the cap.
    // Core: v24.0.5 src/test/mempool_tests.cpp:626-671
    #[test]
    fn lock_fee_multiplier_matches_core() {
        let cases = [
            (0, 1u64),
            (23_999_999, 1),
            (24_000_000, 2),
            (24_000_001, 2),
            (47_999_999, 2),
            (48_000_000, 4),
            (48_000_001, 4),
            (71_999_999, 4),
            (72_000_000, 8),
            (72_000_001, 8),
            (95_999_999, 8),
            (96_000_000, 16),
            (96_000_001, 16),
            (119_999_999, 16),
            (120_000_000, 32),
            (120_000_001, 32),
            (143_999_999, 32),
            (144_000_000, 64),
            (144_000_001, 64),
            (167_999_999, 64),
            (168_000_000, 128),
            (168_000_001, 128),
            (191_999_999, 128),
            (192_000_000, 256),
            (192_000_001, 256),
            (215_999_999, 256),
            (216_000_000, 512),
            (216_000_001, 512),
            (239_999_999, 512),
            (240_000_000, 1024),
            (240_000_001, 1024),
            (500_000_000, 1024),
            (u64::MAX, 1024),
        ];
        for (pinned, multiplier) in cases {
            assert_eq!(
                get_lock_fee_multiplier(
                    pinned,
                    MEMPOOL_LOCK_FEE_START_BYTES,
                    MEMPOOL_LOCK_FEE_STEP_BYTES
                ),
                multiplier,
                "{pinned}"
            );
        }
        assert_eq!(get_lock_fee_multiplier(u64::MAX, 0, 1), 1024);
        assert_eq!(
            get_lock_fee_multiplier(MEMPOOL_LOCK_FEE_START_BYTES, MEMPOOL_LOCK_FEE_START_BYTES, 0),
            1024
        );
        assert_eq!(get_lock_fee_multiplier(0, 1, 0), 1);
    }

    /// `GetInstantSendMinFee` is the minimum relay feerate times the multiplier of pinned usage.
    /// Pinned usage is 0 until that port lands, so a default pool asks the minimum relay fee,
    /// and a start of 0 (regtest) still doubles from the first byte.
    // Core: v24.0.5 src/txmempool.cpp:2032-2037
    #[test]
    fn instant_send_min_fee_is_min_relay_times_the_multiplier() {
        let pool = PoolState::default();
        assert_eq!(pool.pinned_usage(), 0);
        assert_eq!(pool.instant_send_min_fee(), pool.options().min_relay_feerate);

        let doubled = MemPoolOptions {
            min_relay_feerate: 1_000,
            lock_fee_start_bytes: 0,
            lock_fee_step_bytes: 1,
            ..MemPoolOptions::default()
        };
        assert_eq!(PoolState::new(doubled).instant_send_min_fee(), 2_000);
        let capped = MemPoolOptions {
            lock_fee_step_bytes: 0,
            ..doubled
        };
        assert_eq!(PoolState::new(capped).instant_send_min_fee(), 1_024_000);
    }
}
