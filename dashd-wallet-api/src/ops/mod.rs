//! [`WalletOps`]: what can be done to a wallet under its lock, by area.

mod address;
mod coin;
mod coinjoin;
mod ext;
mod info;
mod ledger;
mod spend;

pub use address::{
    AddressBookEntry, AddressInfo, AddressOps, AddressPurpose, IsMine, Pool, Reserved,
};
pub use coin::{Balances, Coin, CoinFilter, CoinOps, CoinType};
pub use coinjoin::{AutoBackup, CoinJoinOps};
pub use ext::{ExtStore, ExtTable};
pub use info::{InfoOps, WalletInfo, flags};
pub use ledger::{LedgerOps, OutputEntry, TxAmounts, TxState, WalletTx};
pub use spend::{CoinControl, Created, FeeEstimateMode, FeeLimits, Recipient, SpendOps};

use crate::keys::KeyOps;

/// What [`Wallet::with`](crate::Wallet::with) lends its closure. A write that returns Err leaves
/// nothing behind.
pub trait WalletOps:
    InfoOps + KeyOps + AddressOps + LedgerOps + CoinOps + SpendOps + CoinJoinOps + ExtStore
{
}

impl<T> WalletOps for T where
    T: InfoOps + KeyOps + AddressOps + LedgerOps + CoinOps + SpendOps + CoinJoinOps + ExtStore
{
}
