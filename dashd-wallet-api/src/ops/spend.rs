use std::collections::{BTreeMap, BTreeSet};

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, TxHash, TxOut};

use crate::chain::FeeReason;
use crate::error::WalletError;
use crate::keys::{KeyUse, SolvingData};
use crate::ops::CoinType;
use crate::{Amount, Script};

pub trait SpendOps {
    /// `CreateTransaction`: selects coins and builds. Its change key is used up. With a `sign` it
    /// also signs, and fails like [`KeyOps::require`](crate::KeyOps::require) when the lock state
    /// does not allow that use: a payment is `General`, a CoinJoin client's transaction `CoinJoin`.
    // Core: wallet/spend.cpp:1175
    fn create_transaction(
        &mut self,
        recipients: &[Recipient],
        control: &CoinControl,
        sign: Option<KeyUse>,
    ) -> Result<Created, WalletError>;

    /// `FundTransaction`: adds inputs and change to `template`, whose payload stays. Without a
    /// `change_pos` it first sorts the inputs and outputs (BIP69). The outputs in `subtract_fee` pay
    /// the fee; the set has their positions after that sort, as in Core.
    // Core: wallet/spend.cpp:1224
    fn fund_transaction(
        &mut self,
        template: TxRef,
        change_pos: Option<u32>,
        subtract_fee: &BTreeSet<u32>,
        control: &CoinControl,
        lock_unspents: bool,
    ) -> Result<Created, WalletError>;

    /// `CommitTransaction`: adds `tx` as inactive. It is broadcast once this
    /// [`with`](crate::Wallet::with) has committed or by [`submit_now`](Self::submit_now), and not
    /// at all when that rolls back.
    // Core: wallet/wallet.cpp:2497
    fn commit_transaction(
        &mut self,
        tx: TxRef,
        values: BTreeMap<String, String>,
        order_form: Vec<(String, String)>,
    ) -> Result<TxHash, WalletError>;

    /// Commits what this [`with`](crate::Wallet::with) has written so far and broadcasts its
    /// transactions, as Core does at once: one that the mempool takes is in it from here on, so its
    /// change can be spent. An error of the closure undoes only what it writes after this. The
    /// steps of a scan that wait for a commit are committed too.
    // Core: wallet/wallet.cpp:2202-2222, :2531-2540
    fn submit_now(&mut self) -> Result<(), WalletError>;

    /// `GetMinimumFeeRate`, in duffs per kB. Never below `GetRequiredFeeRate`.
    // Core: wallet/fees.cpp:27
    fn minimum_fee_rate(&self, control: &CoinControl) -> (Amount, FeeReason);

    /// `CalculateMaximumSignedTxSize`; Core's -1 is `None`.
    // Core: wallet/spend.cpp:63
    fn max_signed_size(&self, tx: &TxRef) -> Option<u32>;

    fn fee_limits(&self) -> FeeLimits;
}

/// Core's `CRecipient`.
// Core: wallet/wallet.h:285
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub script: Script,
    pub amount: Amount,
    pub subtract_fee: bool,
    /// `fPlatformTransfer`.
    pub platform: bool,
}

/// Core's `CreatedTransactionResult`.
// Core: wallet/spend.h:196
#[derive(Clone)]
pub struct Created {
    pub tx: TxRef,
    pub fee: Amount,
    pub change_pos: Option<u32>,
    pub fee_reason: FeeReason,
}

// Core: wallet/wallet.h:889-911
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeLimits {
    /// `-mintxfee`, in duffs per kB.
    pub wallet_min_fee: Amount,
    /// `-maxtxfee`.
    pub max_tx_fee: Amount,
    /// False with `-fallbackfee=0`.
    pub fallback_allowed: bool,
    /// `GetDiscardRate`, in duffs per kB.
    // Core: wallet/fees.cpp:82
    pub discard_rate: Amount,
}

/// Core's `CCoinControl`; the default is Core's. Fee rates are duffs per kB.
// Core: wallet/coincontrol.h
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinControl {
    /// `destChange`: a new change address when `None`.
    pub change_script: Option<Script>,
    pub include_unsafe_inputs: bool,
    /// Whether the wallet may add inputs to the selected ones.
    pub allow_other_inputs: bool,
    pub allow_watch_only: bool,
    /// Skip the fee rate's bounds; `fee_rate` is then set.
    pub override_fee_rate: bool,
    pub fee_rate: Option<Amount>,
    pub discard_fee_rate: Option<Amount>,
    pub confirm_target: Option<u32>,
    pub avoid_partial_spends: bool,
    pub avoid_address_reuse: bool,
    pub fee_mode: FeeEstimateMode,
    pub min_depth: i32,
    pub max_depth: i32,
    /// `m_external_provider`: solves the external inputs, to estimate their size.
    pub external_provider: SolvingData,
    pub coin_type: CoinType,
    pub selected_inputs: BTreeSet<OutPoint>,
    /// `m_external_txouts`: the outputs of the selected inputs that are not the wallet's.
    pub external_txouts: BTreeMap<OutPoint, TxOut>,
    pub input_weights: BTreeMap<OutPoint, i64>,
}

impl Default for CoinControl {
    fn default() -> Self {
        CoinControl {
            change_script: None,
            include_unsafe_inputs: false,
            allow_other_inputs: true,
            allow_watch_only: false,
            override_fee_rate: false,
            fee_rate: None,
            discard_fee_rate: None,
            confirm_target: None,
            avoid_partial_spends: false,
            avoid_address_reuse: false,
            fee_mode: FeeEstimateMode::Unset,
            min_depth: 0,
            max_depth: 9_999_999,
            external_provider: SolvingData::default(),
            coin_type: CoinType::All,
            selected_inputs: BTreeSet::new(),
            external_txouts: BTreeMap::new(),
            input_weights: BTreeMap::new(),
        }
    }
}

/// Core's `FeeEstimateMode`.
// Core: policy/feerate.h:21
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeEstimateMode {
    Unset,
    Economical,
    Conservative,
    DashKb,
    DuffB,
}
