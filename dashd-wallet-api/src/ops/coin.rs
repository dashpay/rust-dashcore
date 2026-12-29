use dash_consensus::primitives::OutPoint;
use dash_consensus::{MAX_MONEY, TxRef};

use crate::error::WalletError;
use crate::ops::CoinControl;
use crate::{Amount, Script};

pub trait CoinOps {
    /// `GetBalance`; `add_locked` counts a transaction with an InstantSend lock as if it had
    /// `min_depth`.
    // Core: wallet/receive.cpp:295
    fn balances(&self, min_depth: i32, avoid_reuse: bool, add_locked: bool) -> Balances;

    /// `AvailableCoins`.
    // Core: wallet/spend.cpp:203
    fn available_coins(&self, filter: &CoinFilter) -> Vec<Coin>;

    /// An output of the wallet's, spent or not. Its `input_bytes` is for a signature of the
    /// wallet's own; that of another signer can be a byte longer.
    fn txo(&self, outpoint: &OutPoint) -> Option<Coin>;

    /// `IsSpent`.
    // Core: wallet/wallet.cpp:791
    fn is_spent(&self, outpoint: &OutPoint) -> bool;

    /// `setWalletUTXO`: every owned output that is not spent, locked and immature ones too.
    // Core: wallet/wallet.h:365
    fn unspent_outpoints(&self, f: &mut dyn FnMut(&TxRef, u32));

    /// `LockCoin`, for any outpoint, owned or not: false when it was locked already. `persist`
    /// keeps the lock over a restart.
    // Core: wallet/wallet.cpp:2873
    fn lock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool, WalletError>;

    /// `UnlockCoin`: false when it was not locked. `persist` also erases the stored lock, which
    /// otherwise is back after a restart.
    // Core: wallet/wallet.cpp:2886
    fn unlock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool, WalletError>;

    /// `UnlockAllCoins`.
    // Core: wallet/wallet.cpp:2900
    fn unlock_all_coins(&mut self) -> Result<(), WalletError>;

    /// `ListLockedCoins`, ascending.
    // Core: wallet/wallet.cpp:2921
    fn locked_coins(&self) -> Vec<OutPoint>;

    /// `IsLockedCoin`.
    // Core: wallet/wallet.cpp:2915
    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool;
}

/// Core's `Balance`.
// Core: wallet/receive.h:51
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub trusted: Amount,
    pub untrusted_pending: Amount,
    pub immature: Amount,
    /// Core's `m_anonymized`: the fully mixed coins.
    pub coinjoin: Amount,
    pub watchonly_trusted: Amount,
    pub watchonly_untrusted_pending: Amount,
    pub watchonly_immature: Amount,
    /// The part of `trusted` that [`CoinOps::lock_coin`] locked.
    pub trusted_locked: Amount,
    /// The same of `watchonly_trusted`.
    pub watchonly_trusted_locked: Amount,
    pub denominated_trusted: Amount,
    pub denominated_untrusted_pending: Amount,
}

/// Core's `COutput`.
// Core: wallet/coinselection.h:39
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub value: Amount,
    pub script: Script,
    pub depth: i32,
    pub spendable: bool,
    pub solvable: bool,
    pub safe: bool,
    pub from_me: bool,
    pub coinbase: bool,
    /// `nTimeSmart`.
    pub time: i64,
    /// `IsSpentKey`: its address was spent from before. Always false in a wallet that does not
    /// avoid reuse.
    pub reused: bool,
    pub coinjoin_rounds: i32,
    /// The size of a signed input that spends it; Core's -1 is `None`.
    pub input_bytes: Option<u32>,
}

/// Core's `CoinFilterParams` and what `AvailableCoins` reads of `CCoinControl`; the default is
/// Core's.
// Core: wallet/spend.h:65
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinFilter {
    pub coin_type: CoinType,
    pub min_depth: i32,
    pub max_depth: i32,
    pub only_safe: bool,
    pub min_amount: Amount,
    pub max_amount: Amount,
    /// Stop once this sum is reached.
    pub min_sum: Amount,
    /// 0 is no limit.
    pub max_count: u64,
    /// Leave out coins the wallet cannot sign for.
    pub only_spendable: bool,
    pub include_immature_coinbase: bool,
    pub include_locked: bool,
    pub include_watch_only: bool,
    /// Leave out coins of an address that was spent from before.
    pub avoid_reuse: bool,
    /// Only coins of these addresses, each given by its script. As in `listunspent`, the coins of
    /// other addresses count for `min_sum` and `max_count`.
    pub scripts: Option<Vec<Script>>,
}

impl Default for CoinFilter {
    fn default() -> Self {
        let control = CoinControl::default();
        CoinFilter {
            coin_type: control.coin_type,
            min_depth: control.min_depth,
            max_depth: control.max_depth,
            only_safe: !control.include_unsafe_inputs,
            min_amount: 1,
            max_amount: MAX_MONEY,
            min_sum: MAX_MONEY,
            max_count: 0,
            only_spendable: true,
            include_immature_coinbase: false,
            include_locked: false,
            include_watch_only: control.allow_watch_only,
            avoid_reuse: control.avoid_address_reuse,
            scripts: None,
        }
    }
}

/// Core's `CoinType`.
// Core: wallet/coinselection.h:25
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoinType {
    #[default]
    All,
    OnlyFullyMixed,
    OnlyReadyToMix,
    OnlyNonDenominated,
    /// Locked coins included.
    OnlyMasternodeCollateral,
    OnlyCoinJoinCollateral,
}
