//! The wallet's coins: which of its outputs can be spent, and what they are worth.
//!
//! - `locks`: coins that are not to be spent, by the user's word or automatically.
//! - `trust`: which unconfirmed transactions count, and the addresses that were spent from.
//! - `list`: Core's `AvailableCoins`.
//! - `balance`: the sums, and what one transaction moved.
//! - `mixing`: CoinJoin rounds, the salt and what can still be mixed.
//! - `groups`: addresses by what was spent together, and by balance.
//! - `size`: how long the input that spends a coin gets.
//!
//! Nothing here is cached from one call to the next, as Core does for each transaction: the sums
//! also depend on InstantSend locks and on the number of rounds, which change without an event.

mod balance;
mod groups;
mod list;
pub(crate) mod locks;
pub(crate) mod mixing;
pub(crate) mod size;
mod trust;

pub(crate) use trust::Trust;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;

use dash_consensus::primitives::OutPoint;
use dash_consensus::tx::COINBASE_MATURITY;
use dash_signing::key_io::extract_destination;
use dashd_wallet_api::{Amount, IsMine, Script, TxState, WalletTx};
use rusqlite::Connection;

use crate::ledger::Entry;
use crate::state::WalletState;

/// `ISMINE_ALL`.
const ANY: IsMine = IsMine::WATCH_ONLY.union(IsMine::SPENDABLE);

/// The options that decide about coins.
#[derive(Clone)]
pub(crate) struct CoinRules {
    pub spend_zero_conf_change: bool,
    pub dust_protection_threshold: Amount,
    pub coinjoin_enabled: bool,
    /// Each call reads it once.
    pub coinjoin_rounds: Arc<AtomicI32>,
}

pub(crate) struct Coins {
    pub rules: CoinRules,
    /// `setLockedCoins`, and whether the lock is known to be stored.
    // Core: wallet/wallet.h:602
    locked: BTreeMap<OutPoint, bool>,
    /// `nCoinJoinSalt`, once the wallet has one.
    salt: Option<[u8; 32]>,
    /// Scripts that the wallet has no keys of, and how to spend them if it knows.
    #[cfg(test)]
    pub watched: BTreeMap<Script, Option<dashd_wallet_api::SolvingData>>,
}

/// The inverse of one change.
pub(crate) enum Undo {
    Lock(OutPoint, Option<bool>),
    Salt(Option<[u8; 32]>),
}

impl Coins {
    pub fn read(conn: &Connection, rules: CoinRules) -> rusqlite::Result<Coins> {
        Ok(Coins {
            rules,
            locked: locks::read(conn)?,
            salt: mixing::read_salt(conn)?,
            #[cfg(test)]
            watched: BTreeMap::new(),
        })
    }

    pub fn undo(&mut self, change: Undo) {
        match change {
            Undo::Lock(outpoint, was) => self.set_lock(outpoint, was),
            Undo::Salt(was) => self.salt = was,
        }
    }
}

/// `nTimeSmart`, or the time of arrival when there is none.
// Core: wallet/transaction.cpp:23 GetTxTime
pub(crate) fn time_of(tx: &WalletTx) -> u32 {
    match tx.time_smart {
        0 => tx.time_received,
        smart => smart,
    }
}

/// The script of the address that `script` pays to.
pub(crate) fn address_script(script: &[u8]) -> Option<Script> {
    extract_destination(script).map(|destination| destination.script())
}

impl WalletState {
    /// `GetSpendableTXs`: the transactions with an outpoint in the set of unspent outputs. Each
    /// output of them has to be tested again.
    // Core: wallet/wallet.cpp:2330
    fn unspent_txs(&self) -> impl Iterator<Item = &Entry> {
        let mut last = None;
        self.ledger().utxos().iter().filter_map(move |outpoint| {
            let txid = outpoint.txid();
            if last.replace(txid) == Some(txid) {
                return None;
            }
            self.ledger().get(&txid)
        })
    }

    /// `IsTxImmatureCoinBase`.
    // Core: wallet/wallet.cpp:4171-4188
    fn is_immature(&self, tx: &WalletTx) -> bool {
        tx.tx.is_coinbase() && self.depth(&tx.state) <= COINBASE_MATURITY as i32
    }

    /// `IsWalletUTXOSpendable`: confirmed, or in the mempool.
    // Core: wallet/wallet.cpp:808
    fn can_confirm(&self, tx: &WalletTx) -> bool {
        let depth = self.depth(&tx.state);
        depth > 0 || (depth == 0 && tx.state == TxState::InMempool)
    }
}
