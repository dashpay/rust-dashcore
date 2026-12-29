//! Building transactions: `wallet/spend.cpp`, `wallet/coinselection.cpp` and `wallet/fees.cpp`,
//! over a wallet's [`WalletOps`](dashd_wallet_api::WalletOps).

mod create;
mod fee;
mod fund;
mod select;
mod sign;
mod size;

#[cfg(test)]
mod tests;

pub use create::create_transaction;
pub use fee::{discard_rate, dust_threshold, fee_at, minimum_fee_rate, required_fee_rate};
pub use fund::fund_transaction;
pub use sign::signing_provider;
pub use size::max_signed_size;

use dashd_wallet_api::Amount;

/// What `CWallet` holds from its options and `settxfee`. Rates are duffs per kB.
// Core: wallet/wallet.h:884-911
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `m_pay_tx_fee`: `settxfee`, or 0.
    pub pay_tx_fee: Amount,
    /// `-txconfirmtarget`.
    pub confirm_target: u32,
    /// `-spendzeroconfchange`.
    pub spend_zero_conf_change: bool,
    /// `-walletrejectlongchains`.
    pub reject_long_chains: bool,
    /// `-mintxfee`.
    pub min_fee: Amount,
    /// `-fallbackfee`; 0 turns it off.
    pub fallback_fee: Amount,
    /// `-discardfee`.
    pub discard_rate: Amount,
    /// `-consolidatefeerate`.
    pub consolidate_rate: Amount,
    /// `-maxapsfee`, in duffs; -1 turns the second try off.
    pub max_aps_fee: Amount,
    /// `-maxtxfee`, in duffs.
    pub max_tx_fee: Amount,
}

impl Default for Settings {
    // Core: wallet/wallet.h:91-124
    fn default() -> Self {
        Settings {
            pay_tx_fee: 0,
            confirm_target: 6,
            spend_zero_conf_change: true,
            reject_long_chains: true,
            min_fee: 1000,
            fallback_fee: 1000,
            discard_rate: 10_000,
            consolidate_rate: 1000,
            max_aps_fee: 0,
            max_tx_fee: 10_000_000,
        }
    }
}
