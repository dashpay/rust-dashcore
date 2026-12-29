use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use dash_coinjoin::denom::{
    COLLATERAL_AMOUNT, SMALLEST_DENOMINATION, is_collateral_amount, is_denominated_amount,
};
use dash_coinjoin::rounds::{COINJOIN_RANDOM_ROUNDS, RoundsCache, RoundsOptions, RoundsWallet};
use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn};
use dashd_random::get_rand_hash;
use dashd_wallet_api::{Amount, IsMine};
use rusqlite::{Connection, OptionalExtension as _};

use super::trust::Trust;
use super::{Undo, address_script};
use crate::Result;
use crate::state::WalletState;
use crate::stored::put_ext;

/// The salt's row in `ext_kv`: owner and key.
pub(crate) const SALT: &str = "cj_salt";

/// The first 32 bytes of the row, as Core reads its own.
pub(super) fn read_salt(conn: &Connection) -> rusqlite::Result<Option<[u8; 32]>> {
    let stored = conn
        .query_row(
            "SELECT value FROM ext_kv WHERE owner = ?1 AND key = ?2",
            (SALT, SALT.as_bytes()),
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    Ok(stored.and_then(|salt| salt.first_chunk().copied()))
}

pub(crate) fn put_salt(conn: &Connection, salt: &[u8; 32]) -> rusqlite::Result<()> {
    put_ext(conn, SALT, SALT.as_bytes(), salt)
}

/// Gives a new wallet its salt.
// Core: wallet/wallet.cpp:2579
pub(crate) fn create_salt(conn: &Connection) -> rusqlite::Result<()> {
    put_salt(conn, &get_rand_hash())
}

/// The rounds of the wallet's coins, for the length of one call: what a transaction adds would
/// change them.
pub(super) struct Mixing<'a> {
    state: &'a WalletState,
    options: RoundsOptions,
    salt: [u8; 32],
    cache: RoundsCache,
}

impl Mixing<'_> {
    /// `GetRealOutpointCoinJoinRounds`.
    pub fn rounds(&mut self, outpoint: &OutPoint) -> i32 {
        self.cache.real_rounds(self.state, self.options, outpoint)
    }

    /// `IsFullyMixed`.
    pub fn is_fully_mixed(&mut self, outpoint: &OutPoint) -> bool {
        self.cache.is_fully_mixed(self.state, self.options, &self.salt, outpoint)
    }
}

impl RoundsWallet for WalletState {
    fn wallet_tx(&self, txid: &TxHash) -> Option<&Transaction> {
        self.ledger().get(txid).map(|entry| entry.tx.tx.raw())
    }

    fn input_is_mine(&self, txin: &TxIn) -> bool {
        !WalletState::input_is_mine(self, txin).is_empty()
    }

    fn debit_equals_credit(&self, txid: &TxHash) -> bool {
        self.ledger().get(txid).is_some_and(|entry| {
            self.debit(&entry.tx.tx, IsMine::SPENDABLE) == self.credit(&entry.tx, IsMine::SPENDABLE)
        })
    }
}

impl WalletState {
    pub(super) fn mixing(&self) -> Mixing<'_> {
        Mixing {
            state: self,
            options: RoundsOptions {
                rounds: self.coins().rules.coinjoin_rounds.load(Ordering::Relaxed),
                random_rounds: COINJOIN_RANDOM_ROUNDS,
            },
            salt: self.coinjoin_salt(),
            cache: RoundsCache::default(),
        }
    }

    pub fn coinjoin_salt(&self) -> [u8; 32] {
        self.coins().salt.unwrap_or_default()
    }

    pub fn set_coinjoin_salt(&mut self, salt: [u8; 32]) -> Result<()> {
        self.change(|conn| put_salt(conn, &salt))?;
        self.change_coins(|coins| Undo::Salt(coins.salt.replace(salt)));
        Ok(())
    }

    /// Gives a wallet without a salt one.
    // Core: wallet/wallet.cpp:2579
    pub fn salt_at_load(&mut self) -> Result<()> {
        if self.coinjoin_salt() == [0; 32] {
            self.set_coinjoin_salt(get_rand_hash())?;
        }
        Ok(())
    }

    pub fn coinjoin_rounds(&self, outpoint: &OutPoint) -> i32 {
        self.mixing().rounds(outpoint)
    }

    pub fn is_fully_mixed(&self, outpoint: &OutPoint) -> bool {
        self.mixing().is_fully_mixed(outpoint)
    }

    /// `GetAnonymizableBalance` over `SelectCoinsGroupedByAddresses`.
    // Core: wallet/coinjoin.cpp:522, :123
    pub fn anonymizable_balance(&self, skip_denominated: bool, skip_unconfirmed: bool) -> Amount {
        if !self.coins().rules.coinjoin_enabled {
            return 0;
        }
        let mut by_address = BTreeMap::<_, Amount>::new();
        let mut trust = Trust::default();
        let mut mixing = self.mixing();
        for entry in self.unspent_txs() {
            let tx = &entry.tx;
            if self.is_immature(tx)
                || (skip_unconfirmed && !self.is_trusted(tx, &mut trust))
                || !self.can_confirm(tx)
            {
                continue;
            }
            for (n, output) in (0..).zip(tx.tx.outputs()) {
                let (value, outpoint) = (output.value(), OutPoint::new(tx.tx.txid(), n));
                let Some(address) = address_script(output.script_pubkey().as_bytes()) else {
                    continue;
                };
                if self.is_mine(&address).contains(IsMine::SPENDABLE)
                    && !self.is_spent(&outpoint)
                    && !self.coins().is_locked(&outpoint)
                    && !(skip_denominated && is_denominated_amount(value))
                    && !is_collateral_amount(value)
                    // Less would only raise the fee.
                    && value > SMALLEST_DENOMINATION / 10
                    && !mixing.is_fully_mixed(&outpoint)
                {
                    *by_address.entry(address).or_default() += value;
                }
            }
        }
        let worth_mixing = |sum: &Amount| match is_denominated_amount(*sum) {
            true => !skip_denominated,
            // Making denominations may cost a collateral.
            false => *sum >= SMALLEST_DENOMINATION + COLLATERAL_AMOUNT,
        };
        by_address.into_values().filter(worth_mixing).sum()
    }
}
