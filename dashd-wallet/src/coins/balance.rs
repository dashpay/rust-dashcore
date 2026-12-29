use dash_coinjoin::denom::is_denominated_amount;
use dash_consensus::coins::compress::is_unspendable;
use dashd_wallet_api::{Amount, Balances, IsMine, OutputEntry, TxAmounts, TxState, WalletTx};

use super::address_script;
use super::trust::Trust;
use crate::state::WalletState;

/// A sum of outputs, apart for what the wallet can sign for and what it watches.
#[derive(Default)]
struct Sums {
    spendable: Amount,
    watched: Amount,
}

impl Sums {
    fn add(&mut self, value: Amount, mine: IsMine) {
        if mine.contains(IsMine::SPENDABLE) {
            self.spendable += value;
        }
        if mine.contains(IsMine::WATCH_ONLY) {
            self.watched += value;
        }
    }
}

impl WalletState {
    /// `GetBalance`.
    // Core: wallet/receive.cpp:295
    pub fn balances(&self, min_depth: i32, avoid_reuse: bool, add_locked: bool) -> Balances {
        let mut sums = Balances::default();
        let mut trust = Trust::default();
        let mut mixing = self.coins().rules.coinjoin_enabled.then(|| self.mixing());
        let deep_enough = |tx: &WalletTx| {
            self.depth(&tx.state) >= min_depth
                || (add_locked && self.is_instant_locked(&tx.tx.txid()))
        };
        for entry in self.unspent_txs() {
            let tx = &entry.tx;
            let depth = self.depth(&tx.state);
            if self.is_immature(tx) {
                // Core: wallet/receive.cpp:147: all of it, since none can be spent.
                if depth > 0 {
                    let mut all = Sums::default();
                    self.outputs_of(tx).for_each(|output| all.add(output.value, output.mine));
                    sums.immature += all.spendable;
                    sums.watchonly_immature += all.watched;
                }
                continue;
            }
            let trusted = self.is_trusted(tx, &mut trust);
            let mut available = Sums::default();
            let (mut denominated, mut mixed) = (0, 0);
            for coin in self.unspent_outputs(tx) {
                if !self.is_avoided(coin.script, avoid_reuse) {
                    available.add(coin.value, coin.mine);
                }
                if let Some(mixing) = &mut mixing
                    && coin.mine.contains(IsMine::SPENDABLE)
                    && is_denominated_amount(coin.value)
                    && self.can_confirm(tx)
                {
                    denominated += coin.value;
                    if mixing.is_fully_mixed(&coin.outpoint) {
                        mixed += coin.value;
                    }
                }
            }
            if trusted && deep_enough(tx) {
                sums.trusted += available.spendable;
                sums.watchonly_trusted += available.watched;
            }
            if !trusted && tx.state == TxState::InMempool {
                sums.untrusted_pending += available.spendable;
                sums.watchonly_untrusted_pending += available.watched;
            }
            sums.coinjoin += mixed;
            // Core: wallet/coinjoin.cpp:638: "unconfirmed" is only what it trusts.
            if trusted && depth == 0 {
                sums.denominated_untrusted_pending += denominated;
            } else {
                sums.denominated_trusted += denominated;
            }
        }
        for outpoint in self.coins().locked() {
            let Some(tx) = self.ledger().get(&outpoint.txid()).map(|entry| &entry.tx) else {
                continue;
            };
            let Some(output) = tx.tx.outputs().get(outpoint.index() as usize) else {
                continue;
            };
            let script = output.script_pubkey().as_bytes();
            if self.is_immature(tx)
                || self.is_spent(outpoint)
                || !self.is_trusted(tx, &mut trust)
                || !deep_enough(tx)
                || self.is_avoided(script, avoid_reuse)
            {
                continue;
            }
            let mut locked = Sums::default();
            locked.add(output.value(), self.is_mine(script));
            sums.trusted_locked += locked.spendable;
            sums.watchonly_trusted_locked += locked.watched;
        }
        sums
    }

    /// `CachedTxGetCredit`.
    // Core: wallet/receive.cpp:110
    pub fn credit(&self, tx: &WalletTx, filter: IsMine) -> Amount {
        if self.is_immature(tx) {
            return 0;
        }
        let own = self.outputs_of(tx).filter(|output| output.mine.intersects(filter));
        own.map(|output| output.value).sum()
    }

    /// `ScriptIsChange`: the wallet's, and not in the address book.
    // Core: wallet/receive.cpp:51
    pub(super) fn is_change(&self, script: &[u8]) -> bool {
        if self.is_mine(script).is_empty() {
            return false;
        }
        let entry = address_script(script).and_then(|address| self.address_book().get(&address));
        entry.is_none_or(|entry| entry.is_change())
    }

    /// `CachedTxGetAmounts`.
    // Core: wallet/receive.cpp:195
    pub fn amounts(&self, tx: &WalletTx, filter: IsMine, include_change: bool) -> TxAmounts {
        let mut amounts = TxAmounts::default();
        let debit = self.debit(&tx.tx, filter);
        if debit > 0 {
            let out: Amount = tx.tx.outputs().iter().map(|output| output.value()).sum();
            amounts.fee = debit - out;
        }
        for (vout, output) in (0..).zip(tx.tx.outputs()) {
            let script = output.script_pubkey().as_bytes();
            let received = self.is_mine(script).intersects(filter);
            let sent = debit > 0;
            if (sent && !include_change && self.is_change(script)) || !(sent || received) {
                continue;
            }
            if address_script(script).is_none() && !is_unspendable(script) {
                tracing::info!(
                    "{} CWalletTx::GetAmounts: Unknown transaction type found, txid {}",
                    self.tag(),
                    tx.tx.txid()
                );
            }
            let entry = OutputEntry {
                script: script.to_vec(),
                amount: output.value(),
                vout,
            };
            if received {
                amounts.received.push(entry.clone());
            }
            if sent {
                amounts.sent.push(entry);
            }
        }
        amounts
    }
}
