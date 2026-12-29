//! What can be done to a wallet under its lock, a file for each area.
//!
//! The wallet has no transactions yet. What reads them answers as an empty wallet does, and what
//! writes them says which slice of WL2a adds it.

mod address;
mod coin;
mod coinjoin;
mod events;
mod ext;
mod info;
mod keys;
mod ledger;
mod spend;

use crate::state::WalletState;
use crate::wallet::LoadedWallet;

/// The wallet under its lock.
pub(crate) struct Ops<'a> {
    pub wallet: &'a LoadedWallet,
    pub state: &'a mut WalletState,
}
