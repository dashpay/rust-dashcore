//! `wallet/fees.cpp`, and the fee arithmetic it uses. Rates are duffs per kB.

use dash_consensus::coins::is_unspendable;
use dash_consensus::primitives::compact_size_len;
use dashd_wallet_api::{Amount, CoinControl, FeeEstimateMode, FeeReason, WalletChain};

use super::Settings;

/// `CFeeRate::GetFee`. A product past `i64`, undefined in Core, is the largest fee, which no
/// payment can have.
// Core: policy/feerate.cpp:23-37
#[allow(clippy::float_arithmetic, reason = "Core rounds a binary64 quotient up")]
pub fn fee_at(rate: Amount, size: usize) -> Amount {
    let size = size as i64;
    let fee = (rate.saturating_mul(size) as f64 / 1000.0).ceil() as Amount;
    if fee == 0 && size != 0 {
        rate.signum()
    } else {
        fee
    }
}

/// `GetDustThreshold`.
// Core: policy/policy.cpp:29-46
pub fn dust_threshold(script: &[u8], rate: Amount) -> Amount {
    if is_unspendable(script) {
        0
    } else {
        fee_at(rate, output_size(script) + 148)
    }
}

/// The serialized size of an output that pays `script`.
pub(super) fn output_size(script: &[u8]) -> usize {
    8 + compact_size_len(script.len() as u64) + script.len()
}

/// `CFeeRate::ToString(FeeEstimateMode::DUFF_B)`.
// Core: policy/feerate.cpp:39-45
pub(super) fn rate_text(rate: Amount) -> String {
    format!("{}.{:03} duff/B", rate / 1000, rate % 1000)
}

/// `GetRequiredFeeRate`.
// Core: wallet/fees.cpp:22
pub fn required_fee_rate(settings: &Settings, chain: &dyn WalletChain) -> Amount {
    settings.min_fee.max(chain.relay_min_fee())
}

/// `GetMinimumFeeRate`, and where the rate comes from.
// Core: wallet/fees.cpp:27-80
pub fn minimum_fee_rate(
    settings: &Settings,
    chain: &dyn WalletChain,
    control: &CoinControl,
) -> (Amount, FeeReason) {
    let (mut rate, mut reason);
    if let Some(wanted) = control.fee_rate {
        (rate, reason) = (wanted, FeeReason::PayTxFee);
        if control.override_fee_rate {
            return (rate, reason);
        }
    } else if control.confirm_target.is_none() && settings.pay_tx_fee != 0 {
        (rate, reason) = (settings.pay_tx_fee, FeeReason::PayTxFee);
    } else {
        let target = control.confirm_target.unwrap_or(settings.confirm_target);
        let conservative = control.fee_mode != FeeEstimateMode::Economical;
        let estimate = chain.estimate_smart_fee(target, conservative);
        (rate, reason) = (estimate.rate_per_kb, estimate.reason);
        if rate == 0 {
            (rate, reason) = (settings.fallback_fee, FeeReason::Fallback);
            if rate == 0 {
                return (rate, reason);
            }
        }
        let mempool_min = chain.mempool_min_fee();
        if rate < mempool_min {
            (rate, reason) = (mempool_min, FeeReason::MempoolMin);
        }
    }
    let required = required_fee_rate(settings, chain);
    if required > rate {
        (rate, reason) = (required, FeeReason::Required);
    }
    (rate, reason)
}

/// `GetDiscardRate`.
// Core: wallet/fees.cpp:82-92
pub fn discard_rate(settings: &Settings, chain: &dyn WalletChain) -> Amount {
    let estimate = chain.estimate_smart_fee(chain.estimate_max_blocks(), false).rate_per_kb;
    let rate = if estimate == 0 {
        settings.discard_rate
    } else {
        estimate.min(settings.discard_rate)
    };
    rate.max(chain.relay_dust_fee())
}
