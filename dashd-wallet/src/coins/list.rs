use dash_coinjoin::denom::{is_collateral_amount, is_denominated_amount};
use dash_consensus::MAX_MONEY;
use dash_consensus::primitives::OutPoint;
use dash_consensus::subsidy::COIN;
use dash_signing::key_io::hash160;
use dash_signing::script::{TxoutType, solver};
use dashd_wallet_api::{
    Amount, Coin, CoinFilter, CoinType, IsMine, SolvingData, TxState, WalletTx,
};

use super::mixing::Mixing;
use super::size::max_signed_input_size;
use super::trust::{Output, Trust};
use super::{ANY, address_script, time_of};
use crate::state::WalletState;

/// `dmn_types::IsCollateralAmount`.
// Core: evo/dmn_types.h:50
fn is_mn_collateral_amount(value: Amount) -> bool {
    [1_000 * COIN, 4_000 * COIN].contains(&value)
}

/// Whether Core's `CoinsResult` has the coin with those of an address. The rest come after them.
// Core: wallet/spend.cpp:134 GetOutputType, :335-350
fn has_address_type(script: &[u8], solving: Option<&SolvingData>) -> bool {
    match (solver(script), solving) {
        (TxoutType::ScriptHash, Some(solving)) => {
            let redeem = solving.redeem_scripts.iter().find(|s| script[2..22] == hash160(s));
            redeem.is_some_and(|script| {
                matches!(solver(script), TxoutType::ScriptHash | TxoutType::PubkeyHash)
            })
        }
        (kind, _) => matches!(kind, TxoutType::ScriptHash | TxoutType::PubkeyHash),
    }
}

/// What one call finds out about coins.
struct Look<'a> {
    state: &'a WalletState,
    trust: Trust,
    mixing: Mixing<'a>,
    /// Sizes are for signatures of the greatest length, and a watched coin that can be solved is
    /// spendable.
    watch_only: bool,
}

impl<'a> Look<'a> {
    fn new(state: &'a WalletState, watch_only: bool) -> Look<'a> {
        Look {
            state,
            trust: Trust::default(),
            mixing: state.mixing(),
            watch_only,
        }
    }

    fn of_tx(&mut self, tx: &WalletTx) -> (bool, bool) {
        (self.state.is_trusted(tx, &mut self.trust), self.state.debit(&tx.tx, ANY) > 0)
    }

    fn has_type(&mut self, coin_type: CoinType, coin: &Output<'_>) -> bool {
        let value = coin.value;
        match coin_type {
            CoinType::All => true,
            CoinType::OnlyFullyMixed => {
                is_denominated_amount(value) && self.mixing.is_fully_mixed(&coin.outpoint)
            }
            CoinType::OnlyReadyToMix => {
                is_denominated_amount(value) && !self.mixing.is_fully_mixed(&coin.outpoint)
            }
            CoinType::OnlyNonDenominated => {
                !is_collateral_amount(value) && !is_denominated_amount(value)
            }
            CoinType::OnlyMasternodeCollateral => is_mn_collateral_amount(value),
            CoinType::OnlyCoinJoinCollateral => is_collateral_amount(value),
        }
    }

    /// `safe` and `from_me` are the transaction's.
    fn coin(
        &mut self,
        tx: &WalletTx,
        (safe, from_me): (bool, bool),
        unspent: &Output<'_>,
        solving: Option<&SolvingData>,
    ) -> Coin {
        let state = self.state;
        let input_bytes = solving
            .and_then(|solving| max_signed_input_size(unspent.script, solving, self.watch_only));
        let solvable = input_bytes.is_some();
        let spendable = unspent.mine.contains(IsMine::SPENDABLE)
            || (unspent.mine.contains(IsMine::WATCH_ONLY) && self.watch_only && solvable);
        Coin {
            outpoint: unspent.outpoint,
            value: unspent.value,
            script: unspent.script.to_vec(),
            depth: state.depth(&tx.state),
            spendable,
            solvable,
            safe,
            from_me,
            coinbase: tx.tx.is_coinbase(),
            time: time_of(tx).into(),
            reused: state.is_avoided(unspent.script, true),
            coinjoin_rounds: self.mixing.rounds(&unspent.outpoint),
            input_bytes: input_bytes.and_then(|bytes| u32::try_from(bytes).ok()),
        }
    }
}

impl WalletState {
    /// `AvailableCoins`, in ascending order of outpoints within Core's two groups.
    // Core: wallet/spend.cpp:203
    pub fn available_coins(&self, filter: &CoinFilter) -> Vec<Coin> {
        let mut look = Look::new(self, filter.include_watch_only);
        let (mut coins, mut others) = (Vec::new(), Vec::new());
        let mut sum: Amount = 0;
        'all: for entry in self.unspent_txs() {
            let tx = &entry.tx;
            let depth = self.depth(&tx.state);
            if (self.is_immature(tx) && !filter.include_immature_coinbase)
                || (depth == 0 && tx.state != TxState::InMempool)
                || !(filter.min_depth..=filter.max_depth).contains(&depth)
            {
                continue;
            }
            let of_tx = look.of_tx(tx);
            if filter.only_safe && !of_tx.0 {
                continue;
            }
            for unspent in self.unspent_outputs(tx) {
                let locked = self.coins().is_locked(&unspent.outpoint);
                if !(filter.min_amount..=filter.max_amount).contains(&unspent.value)
                    || (locked
                        && !filter.include_locked
                        && filter.coin_type != CoinType::OnlyMasternodeCollateral)
                    || self.is_avoided(unspent.script, filter.avoid_reuse)
                    || !look.has_type(filter.coin_type, &unspent)
                {
                    continue;
                }
                let solving = self.solving_data(unspent.script);
                let coin = look.coin(tx, of_tx, &unspent, solving.as_ref());
                if !coin.spendable && filter.only_spendable {
                    continue;
                }
                sum += coin.value;
                match has_address_type(unspent.script, solving.as_ref().filter(|_| coin.solvable)) {
                    true => coins.push(coin),
                    false => others.push(coin),
                }
                let count = coins.len() + others.len();
                if (filter.min_sum != MAX_MONEY && sum >= filter.min_sum)
                    || (filter.max_count > 0 && count as u64 >= filter.max_count)
                {
                    break 'all;
                }
            }
        }
        coins.append(&mut others);
        // Core: wallet/rpc/coins.cpp:718. The limits count the coins of other addresses too.
        if let Some(scripts) = &filter.scripts {
            coins.retain(|coin| {
                address_script(&coin.script).is_some_and(|address| scripts.contains(&address))
            });
        }
        coins
    }

    /// An output of the wallet's, spent or not. Its size is for signatures of the wallet's own.
    pub fn txo(&self, outpoint: &OutPoint) -> Option<Coin> {
        let tx = &self.ledger().get(&outpoint.txid())?.tx;
        let output = tx.tx.outputs().get(outpoint.index() as usize)?;
        let script = output.script_pubkey().as_bytes();
        let output = Output {
            outpoint: *outpoint,
            value: output.value(),
            script,
            mine: self.is_mine(script),
        };
        if output.mine.is_empty() {
            return None;
        }
        let solving = self.solving_data(script);
        let mut look = Look::new(self, false);
        let of_tx = look.of_tx(tx);
        Some(look.coin(tx, of_tx, &output, solving.as_ref()))
    }
}
