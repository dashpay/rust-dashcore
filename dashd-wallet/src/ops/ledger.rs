use dash_consensus::TxRef;
use dash_consensus::primitives::TxHash;
use dash_consensus::tx::COINBASE_MATURITY;
use dashd_wallet_api::{Amount, BlockKey, IsMine, LedgerOps, TxAmounts, WalletTx};

use crate::Result;
use crate::coins::Trust;
use crate::ops::Ops;

impl LedgerOps for Ops<'_> {
    fn tx(&self, txid: &TxHash) -> Option<WalletTx> {
        self.state.ledger().get(txid).map(|entry| entry.tx.clone())
    }

    fn txs_ordered(&self, f: &mut dyn FnMut(&WalletTx) -> bool) {
        self.state.ledger().ordered().all(|entry| f(&entry.tx));
    }

    fn txs_newest_first(&self, f: &mut dyn FnMut(&WalletTx) -> bool) {
        self.state.ledger().ordered().rev().all(|entry| f(&entry.tx));
    }

    fn txs_unordered(&self, f: &mut dyn FnMut(&WalletTx) -> bool) {
        self.state.ledger().unordered().all(|entry| f(&entry.tx));
    }

    fn tx_count(&self) -> usize {
        self.state.ledger().len()
    }

    fn depth(&self, tx: &WalletTx) -> i32 {
        self.state.depth(&tx.state)
    }

    fn blocks_to_maturity(&self, tx: &WalletTx) -> i32 {
        match tx.tx.is_coinbase() {
            true => (COINBASE_MATURITY as i32 + 1 - self.state.depth(&tx.state)).max(0),
            false => 0,
        }
    }

    fn conflicts(&self, txid: &TxHash) -> Vec<TxHash> {
        self.state.ledger().conflicts(txid).into_iter().collect()
    }

    fn amounts(&self, tx: &WalletTx, filter: IsMine, include_change: bool) -> TxAmounts {
        self.state.amounts(tx, filter, include_change)
    }

    fn is_trusted(&self, tx: &WalletTx) -> bool {
        self.state.is_trusted(tx, &mut Trust::default())
    }

    fn credit(&self, tx: &WalletTx, filter: IsMine) -> Amount {
        self.state.credit(tx, filter)
    }

    fn debit(&self, tx: &WalletTx, filter: IsMine) -> Amount {
        self.state.debit(&tx.tx, filter)
    }

    fn is_from_me(&self, tx: &WalletTx, filter: IsMine) -> bool {
        self.debit(tx, filter) > 0
    }

    fn can_abandon(&self, txid: &TxHash) -> bool {
        self.state.can_abandon(txid)
    }

    fn abandon(&mut self, txid: &TxHash) -> Result<()> {
        self.state.abandon(txid)
    }

    fn set_tx_value(&mut self, txid: &TxHash, key: &str, value: &str) -> Result<()> {
        self.state.set_tx_value(txid, key, value)
    }

    fn import_pruned_funds(&mut self, tx: TxRef, block: BlockKey, pos: u32) -> Result<()> {
        self.state.import(&tx, block, pos)
    }

    fn remove_txs(&mut self, txids: &[TxHash]) -> Result<Vec<TxHash>> {
        self.state.remove(txids)
    }

    fn resubmit(&mut self, relay: bool, force: bool) -> Vec<TxHash> {
        self.state.resubmit(relay, force)
    }
}
