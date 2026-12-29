use dash_consensus::TxRef;
use dash_consensus::primitives::OutPoint;
use dashd_wallet_api::{Balances, Coin, CoinFilter, CoinOps};

use crate::Result;
use crate::ops::Ops;

impl CoinOps for Ops<'_> {
    fn balances(&self, min_depth: i32, avoid_reuse: bool, add_locked: bool) -> Balances {
        self.state.balances(min_depth, avoid_reuse, add_locked)
    }

    fn available_coins(&self, filter: &CoinFilter) -> Vec<Coin> {
        self.state.available_coins(filter)
    }

    fn txo(&self, outpoint: &OutPoint) -> Option<Coin> {
        self.state.txo(outpoint)
    }

    fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.state.is_spent(outpoint)
    }

    fn unspent_outpoints(&self, f: &mut dyn FnMut(&TxRef, u32)) {
        let ledger = self.state.ledger();
        for outpoint in ledger.utxos() {
            if let Some(entry) = ledger.get(&outpoint.txid()) {
                f(&entry.tx.tx, outpoint.index());
            }
        }
    }

    fn lock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool> {
        self.state.write(|state| state.lock_coin(outpoint, persist))
    }

    fn unlock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> Result<bool> {
        self.state.write(|state| state.unlock_coin(outpoint, persist))
    }

    fn unlock_all_coins(&mut self) -> Result<()> {
        self.state.write(|state| state.unlock_all_coins())
    }

    fn locked_coins(&self) -> Vec<OutPoint> {
        self.state.coins().locked().copied().collect()
    }

    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool {
        self.state.coins().is_locked(outpoint)
    }
}
