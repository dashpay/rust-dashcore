//! What the model's coins are worth and which of them can be spent, asked of Core's rules anew each
//! time. The design keeps no amounts (WL2 §15.1, dirty marks) and no InstantSend flag (§15.2), so this
//! is what Core answers just after a load. Until then Core can answer from what it kept:
//!
//! - an InstantSend lock leaves the anonymizable amounts as they were (wallet/wallet.cpp:3907-3915);
//! - a key that a top-up adds leaves debit, credit and rounds of older transactions
//!   (wallet/wallet.cpp:5377-5381, wallet/coinjoin.cpp:272-277);
//! - a transaction once seen in a ChainLocked block is no longer locked by InstantSend
//!   (wallet/wallet.cpp:4146-4155).
//!
//! Core lines are `wallet/receive.cpp` at v24.0.7 unless they name another file.

use std::collections::{BTreeMap, BTreeSet};

use dash_consensus::hash::sha256;
use dash_consensus::primitives::{OutPoint, TxHash};
use dashd_wallet_api::{Amount, Balances, Script, TxState, WalletChain};

use super::wallet::{Entry, Model};
use super::{BALANCES, CoinPicture, DENOMINATIONS, Money, ROUNDS, SALT};

/// `GetSmallestDenomination`.
const SMALLEST: Amount = DENOMINATIONS[4];
/// `GetCollateralAmount`.
const COLLATERAL: Amount = SMALLEST / 10;
/// `COINJOIN_RANDOM_ROUNDS`.
const RANDOM_ROUNDS: i32 = 3;
/// `MAX_COINJOIN_ROUNDS` with [`RANDOM_ROUNDS`].
const MOST_ROUNDS: i32 = 16 + RANDOM_ROUNDS;

fn is_denominated(value: Amount) -> bool {
    DENOMINATIONS.contains(&value)
}

// Core: coinjoin/common.h IsCollateralAmount
fn is_collateral(value: Amount) -> bool {
    (COLLATERAL..=4 * COLLATERAL).contains(&value)
}

impl Model {
    /// The value of an output of the wallet's, 0 for any other.
    fn credit(&self, outpoint: &OutPoint) -> Amount {
        let output = self.txs.get(&outpoint.txid()).and_then(|entry| {
            let output = entry.tx.outputs().get(outpoint.index() as usize)?;
            self.is_mine(output).then_some(output.value())
        });
        output.unwrap_or(0)
    }

    fn outpoints<'a>(&self, entry: &'a Entry) -> impl Iterator<Item = OutPoint> + use<'a> {
        let txid = entry.tx.txid();
        (0..entry.tx.outputs().len() as u32).map(move |n| OutPoint::new(txid, n))
    }

    fn script(&self, outpoint: &OutPoint) -> Script {
        let output = &self.txs[&outpoint.txid()].tx.outputs()[outpoint.index() as usize];
        output.script_pubkey().as_bytes().to_vec()
    }

    fn debit(&self, entry: &Entry) -> Amount {
        entry.tx.inputs().iter().map(|input| self.credit(&input.prevout())).sum()
    }

    /// `GetSpendableTXs`.
    // Core: wallet/wallet.cpp:2330-2350
    fn spendable_txs(&self) -> Vec<&Entry> {
        let txids: BTreeSet<TxHash> = self.utxos.iter().map(OutPoint::txid).collect();
        txids.iter().filter_map(|txid| self.txs.get(txid)).collect()
    }

    /// `IsTxImmatureCoinBase`.
    // Core: wallet/wallet.cpp:4171-4188
    fn is_immature(&self, entry: &Entry) -> bool {
        entry.tx.is_coinbase() && self.depth(entry) <= 100
    }

    fn is_locked_by_instant_send(&self, entry: &Entry) -> bool {
        self.chain.is_instant_send_locked(&entry.tx.txid())
    }

    /// `CachedTxIsTrusted`, with `m_spend_zero_conf_change`.
    // Core: :257-287
    fn is_trusted(&self, entry: &Entry, trusted: &mut BTreeSet<TxHash>) -> bool {
        let depth = self.depth(entry);
        if depth != 0 || self.is_locked_by_instant_send(entry) {
            return depth >= 0;
        }
        if self.debit(entry) == 0 || entry.state != TxState::InMempool {
            return false;
        }
        for input in entry.tx.inputs() {
            let parent = input.prevout().txid();
            let Some(parent_entry) = self.txs.get(&parent) else {
                return false;
            };
            let output = &parent_entry.tx.outputs()[input.prevout().index() as usize];
            if !self.is_mine(output) {
                return false;
            }
            if !trusted.contains(&parent) {
                if !self.is_trusted(parent_entry, trusted) {
                    return false;
                }
                trusted.insert(parent);
            }
        }
        true
    }

    /// `IsWalletUTXOSpendable`.
    // Core: wallet/wallet.cpp:808-814
    fn can_confirm(&self, entry: &Entry) -> bool {
        self.depth(entry) > 0 || entry.state == TxState::InMempool
    }

    // Core: :295-347
    fn balances(&self, (min_depth, avoid_reuse, add_locked): (i32, bool, bool)) -> Balances {
        let mut sums = Balances::default();
        let mut trusted = BTreeSet::new();
        let deep_enough = |entry: &Entry| {
            self.depth(entry) >= min_depth || (add_locked && self.is_locked_by_instant_send(entry))
        };
        let is_avoided =
            |outpoint: &OutPoint| avoid_reuse && self.reused.contains(&self.script(outpoint));
        for entry in self.spendable_txs() {
            if self.is_immature(entry) {
                // Core: :147-156
                if self.depth(entry) > 0 {
                    let all = self.outpoints(entry).map(|outpoint| self.credit(&outpoint));
                    sums.immature += all.sum::<Amount>();
                }
                continue;
            }
            let is_trusted = self.is_trusted(entry, &mut trusted);
            let unspent: Vec<OutPoint> =
                self.outpoints(entry).filter(|outpoint| !self.is_spent(*outpoint)).collect();
            let available = unspent.iter().filter(|outpoint| !is_avoided(outpoint));
            let available: Amount = available.map(|outpoint| self.credit(outpoint)).sum();
            if is_trusted && deep_enough(entry) {
                sums.trusted += available;
            }
            if !is_trusted && entry.state == TxState::InMempool {
                sums.untrusted_pending += available;
            }
            // Core: wallet/coinjoin.cpp:626-684
            if self.can_confirm(entry) {
                let unconfirmed = is_trusted && self.depth(entry) == 0;
                for outpoint in &unspent {
                    let value = self.credit(outpoint);
                    if is_denominated(value) {
                        sums.coinjoin += if self.is_fully_mixed(outpoint) {
                            value
                        } else {
                            0
                        };
                        match unconfirmed {
                            true => sums.denominated_untrusted_pending += value,
                            false => sums.denominated_trusted += value,
                        }
                    }
                }
            }
        }
        for outpoint in &self.locked {
            if let Some(entry) = self.txs.get(&outpoint.txid())
                && !self.is_immature(entry)
                && !self.is_spent(*outpoint)
                && self.is_trusted(entry, &mut trusted)
                && deep_enough(entry)
                && !is_avoided(outpoint)
            {
                sums.trusted_locked += self.credit(outpoint);
            }
        }
        sums
    }

    /// `GetRealOutpointCoinJoinRounds`, without its cache: what the wallet learns later counts.
    // Core: wallet/coinjoin.cpp:259-362
    fn rounds(&self, outpoint: &OutPoint, depth: i32) -> i32 {
        if depth >= MOST_ROUNDS {
            return MOST_ROUNDS - 1;
        }
        let entry = &self.txs[&outpoint.txid()];
        let value = entry.tx.outputs()[outpoint.index() as usize].value();
        if is_collateral(value) {
            return -3;
        }
        if !is_denominated(value) {
            return -2;
        }
        let credit: Amount = self.outpoints(entry).map(|outpoint| self.credit(&outpoint)).sum();
        if entry.tx.outputs().iter().any(|output| !is_denominated(output.value()))
            || self.debit(entry) != credit
        {
            return 0;
        }
        let mut shortest = None;
        for input in entry.tx.inputs() {
            let parent = self.txs.get(&input.prevout().txid());
            let output = parent
                .and_then(|parent| parent.tx.outputs().get(input.prevout().index() as usize))
                .filter(|output| self.is_mine(output));
            let Some(output) = output else {
                continue;
            };
            if output.value() != value {
                return 0;
            }
            let rounds = self.rounds(&input.prevout(), depth + 1);
            if rounds >= 0 {
                shortest = Some(shortest.map_or(rounds, |shortest: i32| shortest.min(rounds)));
            }
        }
        shortest.map_or(0, |shortest| (shortest + 1).min(MOST_ROUNDS))
    }

    // Core: wallet/coinjoin.cpp:394-416
    fn is_fully_mixed(&self, outpoint: &OutPoint) -> bool {
        let rounds = self.rounds(outpoint, 0);
        if !(ROUNDS..ROUNDS + RANDOM_ROUNDS).contains(&rounds) {
            return rounds >= ROUNDS;
        }
        let index = outpoint.index().to_le_bytes();
        let data = [&outpoint.txid().as_bytes()[..], &index[..], &SALT[..]].concat();
        // The lowest bit of a number whose first byte is its lowest.
        sha256(&data)[0] % 2 == 1
    }

    /// `AvailableCoins` with every coin that `listunspent` could show, and those among them that a
    /// payment may take that leaves out used addresses.
    // Core: wallet/spend.cpp:203-353
    fn coins(&self) -> (Vec<CoinPicture>, Vec<OutPoint>) {
        let (mut coins, mut to_spend) = (Vec::new(), Vec::new());
        let mut trusted = BTreeSet::new();
        for entry in self.spendable_txs() {
            let depth = self.depth(entry);
            if depth < 0 || (depth == 0 && entry.state != TxState::InMempool) {
                continue;
            }
            let safe = self.is_trusted(entry, &mut trusted);
            for (outpoint, output) in self.outpoints(entry).zip(entry.tx.outputs()) {
                if self.is_spent(outpoint) || !self.is_mine(output) {
                    continue;
                }
                let reused = self.reused.contains(&self.script(&outpoint));
                coins.push(CoinPicture {
                    outpoint,
                    value: output.value(),
                    depth,
                    safe,
                    from_me: self.debit(entry) > 0,
                    coinbase: entry.tx.is_coinbase(),
                    time: match entry.time_smart {
                        0 => entry.time_received.into(),
                        time => time.into(),
                    },
                    reused,
                    rounds: self.rounds(&outpoint, 0),
                    fully_mixed: self.is_fully_mixed(&outpoint),
                });
                if safe
                    && !self.is_immature(entry)
                    && output.value() >= 1
                    && !self.locked.contains(&outpoint)
                    && !reused
                {
                    to_spend.push(outpoint);
                }
            }
        }
        (coins, to_spend)
    }

    /// `GetAnonymizableBalance` over `SelectCoinsGroupedByAddresses`.
    // Core: wallet/coinjoin.cpp:123-229, :524-546
    fn anonymizable(&self, skip_denominated: bool, skip_unconfirmed: bool) -> Amount {
        let mut tally = BTreeMap::<Script, Amount>::new();
        for entry in self.spendable_txs() {
            if self.is_immature(entry)
                || (skip_unconfirmed && !self.is_trusted(entry, &mut BTreeSet::new()))
                || !self.can_confirm(entry)
            {
                continue;
            }
            for (outpoint, output) in self.outpoints(entry).zip(entry.tx.outputs()) {
                let value = output.value();
                if self.is_mine(output)
                    && !self.is_spent(outpoint)
                    && !self.locked.contains(&outpoint)
                    && !(skip_denominated && is_denominated(value))
                    && !is_collateral(value)
                    && value > SMALLEST / 10
                    && !self.is_fully_mixed(&outpoint)
                {
                    *tally.entry(self.script(&outpoint)).or_default() += value;
                }
            }
        }
        let counts = |sum: &Amount| match is_denominated(*sum) {
            true => !skip_denominated,
            false => *sum >= SMALLEST + COLLATERAL,
        };
        tally.into_values().filter(counts).sum()
    }

    /// `GetAddressBalances`.
    // Core: :349-385
    fn address_balances(&self) -> BTreeMap<Script, Amount> {
        let mut balances = BTreeMap::new();
        let mut trusted = BTreeSet::new();
        for entry in self.txs.values() {
            let least = i32::from(self.debit(entry) == 0);
            if !self.is_trusted(entry, &mut trusted)
                || self.is_immature(entry)
                || (self.depth(entry) < least && !self.is_locked_by_instant_send(entry))
            {
                continue;
            }
            for (outpoint, output) in self.outpoints(entry).zip(entry.tx.outputs()) {
                if self.is_mine(output) {
                    *balances.entry(self.script(&outpoint)).or_default() +=
                        match self.is_spent(outpoint) {
                            true => 0,
                            false => output.value(),
                        };
                }
            }
        }
        balances
    }

    pub(super) fn money(&self) -> Money {
        let (coins, to_spend) = self.coins();
        Money {
            balances: BALANCES.map(|asked| self.balances(asked)),
            coins,
            to_spend,
            anonymizable: [(false, false), (false, true), (true, false), (true, true)]
                .map(|(denominated, unconfirmed)| self.anonymizable(denominated, unconfirmed)),
            by_address: self.address_balances(),
            locked: self.locked.iter().copied().collect(),
            pools: self.pools,
        }
    }
}
