use std::collections::BTreeMap;

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, TxHash, TxType};
use dashd_wallet_api::WalletTx;
use rusqlite::Connection;

use super::{Coins, Undo};
use crate::Result;
use crate::state::WalletState;

pub(super) fn read(conn: &Connection) -> rusqlite::Result<BTreeMap<OutPoint, bool>> {
    let mut statement = conn.prepare("SELECT txid, vout FROM locked_coins")?;
    let rows = statement.query_map((), |row| {
        let txid: [u8; 32] = row.get(0)?;
        Ok((OutPoint::new(TxHash::from(txid), row.get(1)?), true))
    })?;
    rows.collect()
}

/// Writes the lock of a coin.
pub(crate) fn put_lock(conn: &Connection, outpoint: &OutPoint) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO locked_coins (txid, vout) VALUES (?1, ?2)")?
        .execute((outpoint.txid().as_bytes(), outpoint.index()))
        .map(drop)
}

impl Coins {
    pub fn locked(&self) -> impl Iterator<Item = &OutPoint> {
        self.locked.keys()
    }

    /// Those that a load finds again.
    pub fn stored_locks(&self) -> impl Iterator<Item = &OutPoint> {
        self.locked.iter().filter(|(_, stored)| **stored).map(|(outpoint, _)| outpoint)
    }

    pub fn is_locked(&self, outpoint: &OutPoint) -> bool {
        self.locked.contains_key(outpoint)
    }

    pub(super) fn set_lock(&mut self, outpoint: OutPoint, lock: Option<bool>) {
        match lock {
            Some(stored) => self.locked.insert(outpoint, stored),
            None => self.locked.remove(&outpoint),
        };
    }
}

impl WalletState {
    fn set_lock(&mut self, outpoint: &OutPoint, lock: Option<bool>) {
        let was = self.coins().locked.get(outpoint).copied();
        if was != lock {
            self.change_coins(|coins| {
                coins.set_lock(*outpoint, lock);
                Undo::Lock(*outpoint, was)
            });
        }
        if was.is_none() != lock.is_none() {
            self.notify(|wallet, l| l.locked_coins_changed(wallet));
        }
    }

    /// False when it was locked already.
    // Core: wallet/wallet.cpp:2873
    pub fn lock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool> {
        let was = self.coins().locked.get(outpoint).copied();
        let stored = was == Some(true);
        if persist && !stored {
            self.change(|conn| put_lock(conn, outpoint))?;
        }
        self.set_lock(outpoint, Some(persist || stored));
        Ok(was.is_none())
    }

    /// False when it was not locked. Without `persist` a stored lock is back after a load.
    // Core: wallet/wallet.cpp:2886
    pub fn unlock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool> {
        if !self.coins().is_locked(outpoint) {
            return Ok(false);
        }
        if persist {
            self.erase_lock(outpoint)?;
        }
        self.set_lock(outpoint, None);
        Ok(true)
    }

    fn erase_lock(&mut self, outpoint: &OutPoint) -> Result<()> {
        self.change(|conn| {
            conn.prepare_cached("DELETE FROM locked_coins WHERE txid = ?1 AND vout = ?2")?
                .execute((outpoint.txid().as_bytes(), outpoint.index()))
        })
        .map(drop)
    }

    // Core: wallet/wallet.cpp:2900
    pub fn unlock_all_coins(&mut self) -> Result<()> {
        let locked: Vec<_> = self.coins().locked().copied().collect();
        locked.iter().try_for_each(|outpoint| self.unlock_coin(outpoint, true).map(drop))
    }

    /// A coin that is spent is no longer locked. A lock that only the file has goes too: Core reads
    /// the spend after it at the next load, which erases it then. Here it is gone at once, so it does
    /// not come back when the spender is removed before that load (AD-WL2-3).
    // Core: wallet/wallet.cpp:816-826, wallet/sqlite.cpp:151, :320, :556
    pub fn unlock_spent(&mut self, outpoint: &OutPoint) -> Result<()> {
        self.erase_lock(outpoint)?;
        self.set_lock(outpoint, None);
        Ok(())
    }

    /// Locks those of the wallet's outputs that are a masternode's collateral.
    // Core: wallet/wallet.cpp:2927-2951
    pub fn lock_collaterals(&mut self, outputs: &[OutPoint]) -> Result<()> {
        let output = |outpoint: &OutPoint| {
            let entry = self.ledger().get(&outpoint.txid())?;
            Some((entry.tx.tx.clone(), outpoint.index()))
        };
        let candidates: Vec<(TxRef, u32)> = outputs.iter().filter_map(output).collect();
        if candidates.is_empty() {
            return Ok(());
        }
        let collaterals = self.chain().list_mn_collaterals(&candidates)?;
        collaterals.iter().try_for_each(|outpoint| self.lock_coin(outpoint, true).map(drop))
    }

    /// `IsDustProtectionTarget`: a tiny payment from outside.
    // Core: wallet/wallet.cpp:2953
    fn is_dust(&self, tx: &WalletTx, index: u32) -> bool {
        let threshold = self.coins().rules.dust_protection_threshold;
        if threshold <= 0 || tx.tx.is_coinbase() || tx.tx.tx_type() != TxType::Spend {
            return false;
        }
        let Some(output) = tx.tx.outputs().get(index as usize) else {
            return false;
        };
        (1..=threshold).contains(&output.value())
            && !self.is_mine(output.script_pubkey().as_bytes()).is_empty()
            && tx.tx.inputs().iter().all(|input| self.input_is_mine(input).is_empty())
    }

    fn lock_dust(&mut self, outputs: &[OutPoint]) -> Result<()> {
        for outpoint in outputs {
            let entry = self.ledger().get(&outpoint.txid());
            if entry.is_some_and(|entry| self.is_dust(&entry.tx, outpoint.index())) {
                self.lock_coin(outpoint, true)?;
            }
        }
        Ok(())
    }

    /// Locks the outputs of a new transaction that are under the dust threshold.
    // Core: wallet/wallet.cpp:2976
    pub fn lock_dust_of(&mut self, txid: &TxHash) -> Result<()> {
        if self.coins().rules.dust_protection_threshold <= 0 {
            return Ok(());
        }
        let outputs = self.ledger().get(txid).map_or(0, |entry| entry.tx.tx.outputs().len());
        let outputs: Vec<_> = (0..).take(outputs).map(|n| OutPoint::new(*txid, n)).collect();
        self.lock_dust(&outputs)
    }

    /// Locks again, as a load does, what a transaction no longer spends.
    // Core: wallet/wallet.cpp:1268-1278
    pub fn lock_restored(&mut self, outputs: &[OutPoint]) -> Result<()> {
        self.lock_collaterals(outputs)?;
        self.lock_dust(outputs)
    }

    /// The locks that a load adds: dust, and a masternode's collateral, whose registration may have
    /// come while the wallet was not loaded.
    // Core: wallet/wallet.cpp:3559 LockExistingDustOutputs, :134 and :2589
    // AutoLockMasternodeCollaterals
    pub fn lock_at_load(&mut self) -> Result<()> {
        self.lock_existing_dust()?;
        // The load may have given the wallet keys that transactions it had before pay to.
        self.find_utxos();
        let coins: Vec<_> = self.ledger().utxos().iter().copied().collect();
        self.lock_collaterals(&coins)
    }

    // Core: wallet/wallet.cpp:2993
    fn lock_existing_dust(&mut self) -> Result<()> {
        if self.coins().rules.dust_protection_threshold <= 0 {
            return Ok(());
        }
        let mut outputs = Vec::new();
        for entry in self.unspent_txs() {
            if !self.is_immature(&entry.tx) && self.can_confirm(&entry.tx) {
                outputs.extend(self.unspent_outputs(&entry.tx).map(|output| output.outpoint));
            }
        }
        self.lock_dust(&outputs)
    }
}
