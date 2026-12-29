//! Which of the wallet's coins a mixing client uses: the parts of Core's
//! `src/wallet/coinjoin.cpp` that choose among coins. The wallet lists its coins; the caller
//! shuffles where Core does ([`shuffle`]).

use std::collections::{BTreeMap, BTreeSet};

use dash_primitives::{OutPoint, TxOut};

use crate::denom::{
    self, COLLATERAL_AMOUNT, PROMOTION_RATIO_COUNT, SMALLEST_DENOMINATION, STANDARD_DENOMINATIONS,
};
use crate::funding::Tally;

/// The coins `AvailableCoins` returns for a `CoinType`, of the ones mixing asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MixingCoins {
    /// `ONLY_READY_TO_MIX`: denominated, not fully mixed.
    ReadyToMix,
    /// `ONLY_FULLY_MIXED`: denominated and fully mixed.
    FullyMixed,
    /// `ONLY_COINJOIN_COLLATERAL`: collateral amounts.
    Collateral,
}

impl MixingCoins {
    // Core: wallet/spend.cpp:252 AvailableCoins
    /// Whether a coin of `value` is one of these; `fully_mixed` is asked only for a denomination.
    pub fn contains(self, value: i64, fully_mixed: impl FnOnce() -> bool) -> bool {
        match self {
            Self::ReadyToMix => denom::is_denominated_amount(value) && !fully_mixed(),
            Self::FullyMixed => denom::is_denominated_amount(value) && fully_mixed(),
            Self::Collateral => denom::is_collateral_amount(value),
        }
    }
}

/// An unspent coin of the wallet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletCoin {
    /// Where it is.
    pub outpoint: OutPoint,
    /// The output.
    pub out: TxOut,
}

// Core: random.h:271 Shuffle
/// Shuffle `items`; `rand_below(n)` is uniform in `0..n`.
pub fn shuffle<T>(items: &mut [T], mut rand_below: impl FnMut(u32) -> u32) {
    for i in 0..items.len() {
        let left = items.len() - i;
        let n = u32::try_from(left).unwrap_or(u32::MAX);
        let j = usize::try_from(rand_below(n) % n).unwrap_or(0);
        items.swap(i, i + j);
    }
}

// Core: wallet/coinjoin.cpp:49 CWallet::SelectTxDSInsByDenomination
/// The coins of `denom` worth at most `value_max` in total, at most one per transaction, in the
/// order of `coins` (shuffled). Empty when there are none.
pub fn select_by_denomination(
    coins: &[WalletCoin],
    denom: i32,
    value_max: i64,
) -> Vec<&WalletCoin> {
    if !denom::is_valid_denomination(denom) {
        return Vec::new();
    }
    let amount = denom::denomination_to_amount(denom);
    let mut total = 0;
    let mut txids = BTreeSet::new();
    let mut selected = Vec::new();
    for coin in coins {
        if coin.out.value() != amount
            || total + amount > value_max
            || txids.contains(&coin.outpoint.txid())
        {
            continue;
        }
        total += amount;
        txids.insert(coin.outpoint.txid());
        selected.push(coin);
    }
    selected
}

// Core: wallet/coinjoin.cpp:99 CWallet::SelectDenominatedAmounts
/// The denominations found among `values` (the [`MixingCoins::ReadyToMix`] coins) when taking the
/// larger coins first up to `value_max` in total, or `None` when that takes nothing.
pub fn select_denominated_amounts(mut values: Vec<i64>, value_max: i64) -> Option<BTreeSet<i64>> {
    // Core sorts by CalculateAmountPriority, which ranks denominations by size.
    values.sort_unstable_by_key(|v| denom::calculate_amount_priority(*v));
    let mut total = 0;
    let mut amounts = BTreeSet::new();
    for value in values {
        if total + value <= value_max {
            total += value;
            amounts.insert(value);
        }
    }
    (total >= SMALLEST_DENOMINATION).then_some(amounts)
}

// Core: wallet/coinjoin.cpp:457 CWallet::SelectFullyMixedForPromotion
/// The [`denom::PROMOTION_RATIO`] coins of `denom` a promotion spends, from `coins` (the
/// [`MixingCoins::FullyMixed`] coins, shuffled): one per transaction first, then others of the
/// same transactions. `None` when there are too few.
pub fn select_for_promotion(coins: &[WalletCoin], denom: i32) -> Option<Vec<&WalletCoin>> {
    let amount = denom::denomination_to_amount(denom);
    if amount <= 0 {
        return None;
    }
    let mut txids = BTreeSet::new();
    let (mut selected, siblings): (Vec<_>, Vec<_>) = coins
        .iter()
        .filter(|c| c.out.value() == amount)
        .partition(|c| txids.insert(c.outpoint.txid()));
    selected.extend(siblings);
    selected.truncate(PROMOTION_RATIO_COUNT);
    (selected.len() == PROMOTION_RATIO_COUNT).then_some(selected)
}

/// Core's `CoinJoinDenomCounts`, in [`STANDARD_DENOMINATIONS`] order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DenominationCounts {
    /// The wallet's confirmed, unlocked, unspent coins of each denomination.
    pub total: [i32; STANDARD_DENOMINATIONS.len()],
    /// How many of them are fully mixed.
    pub fully_mixed: [i32; STANDARD_DENOMINATIONS.len()],
}

impl DenominationCounts {
    // Core: wallet/coinjoin.cpp:428 CWallet::GetDenominationCounts
    /// Count one confirmed coin; `fully_mixed` is asked only for a denomination.
    pub fn add(&mut self, value: i64, fully_mixed: impl FnOnce() -> bool) {
        let Some(i) = STANDARD_DENOMINATIONS.iter().position(|d| *d == value) else {
            return;
        };
        self.total[i] += 1;
        if fully_mixed() {
            self.fully_mixed[i] += 1;
        }
    }

    /// `(total, fully_mixed)` of `denom`, when it and `other` are adjacent.
    fn adjacent(&self, denom: i32, other: i32) -> Option<(i32, i32)> {
        if !denom::are_adjacent_denominations(denom, other) {
            return None;
        }
        let i = denom::denomination_index(denom)?;
        Some((self.total[i], self.fully_mixed[i]))
    }

    // Core: coinjoin/client.cpp:2493 CCoinJoinClientManager::ShouldPromote
    /// Whether to turn ten coins of `smaller` into one of `larger`, for a `goal` of coins each.
    pub fn should_promote(&self, smaller: i32, larger: i32, goal: i32) -> bool {
        let (Some((small, small_mixed)), Some((large, _))) =
            (self.adjacent(smaller, larger), self.adjacent(larger, smaller))
        else {
            return false;
        };
        denom::should_promote_denoms(small, large, small_mixed, goal)
    }

    // Core: coinjoin/client.cpp:2507 CCoinJoinClientManager::ShouldDemote
    /// Whether to turn one coin of `larger` into ten of `smaller`, for a `goal` of coins each.
    pub fn should_demote(&self, larger: i32, smaller: i32, goal: i32) -> bool {
        let (Some((large, large_mixed)), Some((small, _))) =
            (self.adjacent(larger, smaller), self.adjacent(smaller, larger))
        else {
            return false;
        };
        denom::should_demote_denoms(large, small, large_mixed, goal)
    }
}

/// An unspent, unlocked coin the wallet can sign for, with the address it pays to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressCoin {
    /// Where it is.
    pub outpoint: OutPoint,
    /// Its value.
    pub value: i64,
    /// The address, as its output script (a P2PK output's is the P2PKH script of its key).
    pub destination: Vec<u8>,
}

/// `SelectCoinsGroupedByAddresses`'s arguments the pure part needs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GroupFilter {
    /// `fSkipDenominated`.
    pub skip_denominated: bool,
    /// `fAnonymizable`: leave out collaterals, amounts under a tenth of the smallest
    /// denomination, fully mixed coins, and addresses worth less than the smallest denomination.
    pub anonymizable: bool,
    /// `nMaxOupointsPerAddress`, `None` for no limit.
    pub max_per_address: Option<usize>,
}

// Core: wallet/coinjoin.cpp:124 CWallet::SelectCoinsGroupedByAddresses
/// The `coins` that pass `filter`, tallied by address, in address order. The wallet lists the
/// coins of mature, spendable transactions it can sign for (trusted ones only for
/// `fSkipUnconfirmed`), grouped by transaction in `COutPoint` order; `is_fully_mixed` is its
/// `IsFullyMixed`.
pub fn group_by_address(
    coins: impl IntoIterator<Item = AddressCoin>,
    filter: GroupFilter,
    mut is_fully_mixed: impl FnMut(&OutPoint) -> bool,
) -> Vec<Tally> {
    let mut tallies: BTreeMap<Vec<u8>, Tally> = BTreeMap::new();
    for coin in coins {
        if let (Some(max), Some(tally)) = (filter.max_per_address, tallies.get(&coin.destination))
            && tally.outpoints.len() >= max
        {
            continue;
        }
        if filter.skip_denominated && denom::is_denominated_amount(coin.value) {
            continue;
        }
        if filter.anonymizable
            && (denom::is_collateral_amount(coin.value)
                || coin.value <= SMALLEST_DENOMINATION / 10
                || is_fully_mixed(&coin.outpoint))
        {
            continue;
        }
        let tally = tallies.entry(coin.destination).or_insert_with_key(|destination| Tally {
            destination: destination.clone(),
            ..Tally::default()
        });
        tally.amount += coin.value;
        tally.outpoints.push(coin.outpoint);
    }
    tallies
        .into_values()
        .filter(|t| !filter.anonymizable || t.amount >= SMALLEST_DENOMINATION)
        .collect()
}

// Core: wallet/coinjoin.cpp:522 CWallet::GetAnonymizableBalance
/// The balance mixing can use, from the tallies of [`group_by_address`] with `anonymizable` and
/// no address limit: an address counts when it can pay for the smallest denomination and, unless
/// it is one already, a collateral for the fee.
pub fn anonymizable_balance(tallies: &[Tally], skip_denominated: bool) -> i64 {
    tallies
        .iter()
        .filter(|t| {
            let denominated = denom::is_denominated_amount(t.amount);
            let fee = if denominated {
                0
            } else {
                COLLATERAL_AMOUNT
            };
            !(skip_denominated && denominated) && t.amount >= SMALLEST_DENOMINATION + fee
        })
        .map(|t| t.amount)
        .sum()
}
