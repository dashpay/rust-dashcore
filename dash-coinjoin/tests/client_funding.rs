//! The client's options, funding amounts, coin selection and pending coins on their own. The cases
//! named after a Core test follow `src/wallet/test/coinjoin_tests.cpp` (v24.0.7).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use dash_coinjoin::denom::{
    self, COIN, COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, PROMOTION_RATIO, SMALLEST_DENOMINATION,
    STANDARD_DENOMINATIONS,
};
use dash_coinjoin::funding::{
    CreatedMismatch, DENOM_OUTPUTS_THRESHOLD, FundingBuilder, FundingFees, Tally,
    plan_collateral_amounts, plan_denominations,
};
use dash_coinjoin::options::{ClientArgs, ClientOptions};
use dash_coinjoin::pending::{PendingNotice, PendingObservations, PendingWallet, SavedRecord};
use dash_coinjoin::pool::PENDING_OBSERVATION_TIMEOUT;
use dash_coinjoin::selection::{
    AddressCoin, DenominationCounts, GroupFilter, WalletCoin, anonymizable_balance,
    group_by_address, select_by_denomination, select_denominated_amounts, select_for_promotion,
    shuffle,
};
use dash_primitives::OutPoint;

/// 1 duff a byte, Core's default discard rate and highest fee.
const FEES: FundingFees = FundingFees {
    rate: 1_000,
    discard_rate: 10_000,
    max_tx_fee: COIN / 10,
};
/// A transaction with one compressed-key input and no output.
const ONE_INPUT: u32 = 157;

fn coin(tx: u8, index: u32) -> OutPoint {
    outpoint(u256(tx), index)
}

fn tally(amounts: &[i64]) -> Tally {
    Tally {
        destination: p2pkh(1),
        amount: amounts.iter().sum(),
        outpoints: (0..amounts.len()).map(|i| coin(1, i as u32)).collect(),
    }
}

/// `coinjoin_options_tests` and the clamps of `CCoinJoinClientOptions::Init`.
#[test]
fn options() {
    let defaults = ClientOptions::default();
    assert_eq!(ClientOptions::from_args(&ClientArgs::default()), defaults);
    assert_eq!(
        defaults,
        ClientOptions {
            enabled: false,
            multi_session: false,
            sessions: 4,
            rounds: 4,
            random_rounds: 3,
            amount: 1000,
            denoms_goal: 50,
            denoms_hard_cap: 300,
        }
    );
    let args = |v: i64| ClientArgs {
        multi_session: Some(true),
        sessions: Some(v),
        rounds: Some(v),
        amount: Some(v),
        denoms_goal: Some(v),
        denoms_hard_cap: Some(v),
    };
    let values = |v: i64| {
        let o = ClientOptions::from_args(&args(v));
        assert!(o.multi_session && !o.enabled);
        [o.sessions, o.rounds, o.amount, o.denoms_goal, o.denoms_hard_cap]
    };
    assert_eq!(values(0), [1, 2, 2, 10, 10]);
    assert_eq!(values(9), [9, 9, 9, 10, 10]);
    assert_eq!(values(i64::from(i32::MAX)), [10, 16, 21_000_000, 100_000, 100_000]);
    // Core narrows before it clamps.
    assert_eq!(values(1 << 32), values(0));
    assert_eq!(defaults.target(), 1000 * COIN);
}

/// The amounts of `CTransactionBuilderTest`, whose wallet has uncompressed keys: 179-byte inputs.
#[test]
fn builder_amounts() {
    let mut b = FundingBuilder::new(&tally(&[4999]), 189, FEES);
    assert_eq!((b.outputs().len(), b.amount_initial(), b.amount_left()), (0, 4999, 4810));
    assert!(b.could_add_output(4776));
    assert!(!b.could_add_output(4777));
    assert!(b.could_add_output(0));
    assert!(!b.could_add_output(-1));
    assert!(b.could_add_outputs(&[1000, 1000, 2708]));
    assert!(!b.could_add_outputs(&[1000, 1000, 2709]));
    assert!(!b.could_add_outputs(&[1000, -1]));
    assert!(!b.could_add_outputs(&[i64::MAX]));
    assert!(!b.could_add_outputs(&[i64::MAX, i64::MAX, 2]));
    assert_eq!(b.add_output(4999), None);
    assert_eq!(b.add_output(-1), None);

    let out = b.add_output(0).unwrap();
    assert!(b.update_amount(out, b.amount_left()));
    assert!(b.update_amount(out, 1));
    assert!(b.update_amount(out, 1 + b.amount_left()));
    assert_eq!(b.outputs(), [4776]);
    assert!(!b.update_amount(out, 4777));
    assert!(!b.update_amount(out, 0));
    assert!(!b.update_amount(out, -1));
    assert!(!b.update_amount(1, 1));
    // No remainder, so no change.
    assert_eq!(b.check_created(223, false), Ok(()));
    assert_eq!(b.check_created(223, true), Err(CreatedMismatch::UnexpectedChange));
    assert_eq!(
        b.check_created(224, false),
        Err(CreatedMismatch::Fee {
            paid: 224,
            expected: 223
        })
    );

    let mut b =
        FundingBuilder::new(&tally(&[10_000, 20_000, 30_000, 40_000, 50_000]), 10 + 5 * 179, FEES);
    let first = b.add_output(100).unwrap();
    assert!(b.update_amount(first, 1000));
    while b.outputs().len() < 100 {
        b.add_output(1000 + b.outputs().len() as i64).unwrap();
    }
    let left = b.amount_left();
    assert_eq!(left, 150_000 - b.outputs().iter().sum::<i64>() - (905 + 34 * 100));
    // The remainder is change, whose output costs 34 duffs more.
    assert_eq!(b.check_created(905 + 34 * 101, true), Ok(()));
    assert_eq!(b.check_created(905 + 34 * 100, false), Err(CreatedMismatch::ChangeMissing(left)));
}

/// The output count takes one byte up to 252 outputs and three from 253; the fee rounds up and has
/// a maximum; and dust is relative to the cost of spending.
#[test]
fn builder_sizes_and_fees() {
    let mut b = FundingBuilder::new(&tally(&[COIN]), ONE_INPUT, FEES);
    for _ in 0..252 {
        b.add_output(1).unwrap();
    }
    let left = b.amount_left();
    assert_eq!(left, COIN - 252 - 157 - 252 * 34);
    b.add_output(1).unwrap();
    assert_eq!(b.amount_left(), left - 1 - 34 - 2);

    let fees = FundingFees {
        rate: 1_001,
        max_tx_fee: 200,
        ..FEES
    };
    let mut b = FundingBuilder::new(&tally(&[10_000]), ONE_INPUT, fees);
    assert_eq!(b.amount_left(), 10_000 - 158);
    b.add_output(0).unwrap();
    b.add_output(0).unwrap();
    assert_eq!(b.amount_left(), 10_000 - 200);

    // (34 + 148) bytes at 10 duffs.
    assert!(b.is_dust(1819));
    assert!(!b.is_dust(1820));
}

/// Each case of `MakeCollateralAmounts` at its bounds.
#[test]
fn collateral_amounts() {
    let plan = |amounts: &[i64], try_denominated| {
        plan_collateral_amounts(&tally(amounts), ONE_INPUT, FEES, try_denominated)
            .map(|b| b.outputs().to_vec())
    };
    let two_outputs = 157 + 2 * 34;
    // The largest collateral and the rest.
    let bound = MAX_COLLATERAL_AMOUNT + COLLATERAL_AMOUNT + two_outputs;
    assert_eq!(plan(&[bound], false), Some(vec![MAX_COLLATERAL_AMOUNT, COLLATERAL_AMOUNT]));
    // Two equal ones, an odd duff to the fee.
    assert_eq!(plan(&[bound - 1], false), Some(vec![24_999, 24_999]));
    let bound = 2 * COLLATERAL_AMOUNT + two_outputs;
    let halves = [bound / 2, bound - bound / 2];
    assert_eq!(plan(&halves, false), Some(vec![COLLATERAL_AMOUNT; 2]));
    // One.
    assert_eq!(plan(&[1, bound - 2], false), Some(vec![bound - 1 - 157 - 34]));
    let bound = COLLATERAL_AMOUNT + 157 + 34;
    assert_eq!(plan(&[1, bound - 1], false), Some(vec![COLLATERAL_AMOUNT]));
    assert_eq!(plan(&[1, bound - 2], false), None);
    // A rest that is a denomination gives a duff to the fee.
    let rest = MAX_COLLATERAL_AMOUNT + SMALLEST_DENOMINATION + two_outputs;
    assert_eq!(plan(&[rest], false), Some(vec![MAX_COLLATERAL_AMOUNT, SMALLEST_DENOMINATION - 1]));
    // Single collateral coins stay whole, and single denominated coins do unless asked.
    assert_eq!(plan(&[COLLATERAL_AMOUNT], true), None);
    assert_eq!(plan(&[MAX_COLLATERAL_AMOUNT], false), None);
    assert_eq!(plan(&[SMALLEST_DENOMINATION], false), None);
    assert!(plan(&[SMALLEST_DENOMINATION], true).is_some());
}

/// `CreateDenominated` stops at 500 outputs, at the goal, at the cap and at the balance.
#[test]
fn denomination_plans() {
    let options = |goal, cap| ClientOptions {
        denoms_goal: goal,
        denoms_hard_cap: cap,
        ..ClientOptions::default()
    };
    let plan = |amount, to_denominate, collaterals, counts, options: &ClientOptions| {
        plan_denominations(
            &tally(&[amount]),
            ONE_INPUT,
            FEES,
            to_denominate,
            collaterals,
            counts,
            options,
        )
        .map(|b| {
            let of = |v: i64| b.outputs().iter().filter(|o| **o == v).count();
            (STANDARD_DENOMINATIONS.map(of), of(MAX_COLLATERAL_AMOUNT))
        })
    };
    let none = [0; 5];

    // The goal and then the largest denomination, which has no cap.
    let made = plan(2000 * COIN, 1000 * COIN, true, none, &options(10, 10));
    assert_eq!(made, Some(([99, 10, 10, 10, 10], 1)));
    // Coins the wallet has count towards the goal and the cap.
    let made = plan(2000 * COIN, 1000 * COIN, false, [0, 10, 9, 0, 12], &options(10, 10));
    assert_eq!(made, Some(([100, 0, 1, 10, 0], 0)));
    // The output limit is checked after each round of eleven coins a denomination.
    let made = plan(20_000 * COIN, 20_000 * COIN, true, none, &options(1000, 1000)).unwrap();
    assert_eq!(made.0.iter().sum::<usize>() + made.1, 1 + 10 * 55);
    const { assert!(DENOM_OUTPUTS_THRESHOLD == 500) };
    // A balance under the smallest denomination is still worth one coin of it.
    assert_eq!(plan(COIN, 1, false, none, &options(10, 10)), Some(([0, 0, 0, 0, 1], 0)));
    assert_eq!(plan(COIN, 0, false, none, &options(10, 10)), None);

    // Only what the coins pay for.
    let one = SMALLEST_DENOMINATION + 157 + 34;
    assert_eq!(plan(one, COIN, false, none, &options(10, 10)), Some(([0, 0, 0, 0, 1], 0)));
    assert_eq!(plan(one - 1, COIN, false, none, &options(10, 10)), None);
    // A collateral alone is not worth a transaction.
    assert_eq!(plan(one, COIN, true, none, &options(10, 10)), None);
    assert_eq!(plan(MAX_COLLATERAL_AMOUNT, COIN, true, none, &options(10, 10)), None);
    // Nor is splitting a denomination.
    assert_eq!(plan(STANDARD_DENOMINATIONS[0], COIN, false, none, &options(10, 10)), None);
}

fn wallet_coin(tx: u8, index: u32, denom: i32) -> WalletCoin {
    WalletCoin {
        outpoint: coin(tx, index),
        out: txout(denom::denomination_to_amount(denom), p2pkh(tx)),
    }
}

/// `coinjoin_promotion_prefers_coins_from_distinct_txs_tests`.
#[test]
fn promotion_prefers_distinct_transactions() {
    let denom = 1 << 2;
    let parents = |coins: &[&WalletCoin]| {
        coins.iter().map(|c| c.outpoint.txid()).collect::<BTreeSet<_>>().len()
    };
    let mut coins: Vec<_> = (0..9).map(|i| wallet_coin(1, i, denom)).collect();
    coins.push(wallet_coin(9, 0, denom << 1));
    assert_eq!(select_for_promotion(&coins, denom), None);
    coins.push(wallet_coin(2, 0, denom));
    let selected = select_for_promotion(&coins, denom).unwrap();
    assert_eq!((selected.len(), parents(&selected)), (10, 2));

    coins.extend((3..11).map(|tx| wallet_coin(tx, 1, denom)));
    let selected = select_for_promotion(&coins, denom).unwrap();
    assert_eq!((selected.len(), parents(&selected)), (10, 10));
    assert_eq!(select_for_promotion(&coins, 0), None);
}

/// `SelectTxDSInsByDenomination` and `SelectDenominatedAmounts`.
#[test]
fn selection_by_denomination() {
    let coins = [
        wallet_coin(1, 0, SMALLEST),
        wallet_coin(1, 1, SMALLEST),
        wallet_coin(2, 0, SMALLEST >> 1),
        wallet_coin(3, 0, SMALLEST),
        wallet_coin(4, 0, SMALLEST),
    ];
    let picked = |denom, max| -> Vec<OutPoint> {
        select_by_denomination(&coins, denom, max).iter().map(|c| c.outpoint).collect()
    };
    assert_eq!(picked(SMALLEST, COIN), [coin(1, 0), coin(3, 0), coin(4, 0)]);
    assert_eq!(picked(SMALLEST, 2 * SMALLEST_DENOMINATION), [coin(1, 0), coin(3, 0)]);
    assert!(picked(SMALLEST, SMALLEST_DENOMINATION - 1).is_empty());
    assert!(picked(0, COIN).is_empty());

    let [ten, one, tenth, ..] = STANDARD_DENOMINATIONS;
    let amounts = |max| select_denominated_amounts(vec![tenth, ten, one, tenth], max);
    assert_eq!(amounts(ten + tenth), Some(BTreeSet::from([ten, tenth])));
    assert_eq!(amounts(ten - 1), Some(BTreeSet::from([one, tenth])));
    assert_eq!(amounts(tenth - 1), None);
}

/// `SelectCoinsGroupedByAddresses` and `GetAnonymizableBalance`.
#[test]
fn coins_by_address() {
    let at = |tx, address, value| AddressCoin {
        outpoint: coin(tx, 0),
        value,
        destination: p2pkh(address),
    };
    let coins = vec![
        at(1, 2, COIN),
        at(2, 1, 60_000),
        at(3, 1, 60_000),
        at(4, 1, 60_000),
        at(5, 3, SMALLEST_DENOMINATION),
        at(6, 4, MAX_COLLATERAL_AMOUNT),
        at(7, 5, SMALLEST_DENOMINATION / 10),
        at(8, 6, SMALLEST_DENOMINATION - 1),
        at(9, 7, SMALLEST_DENOMINATION + COLLATERAL_AMOUNT - 1),
    ];
    let group = |filter| {
        group_by_address(coins.clone(), filter, |o| *o == coin(5, 0))
            .into_iter()
            .map(|t| {
                assert_eq!(t.outpoints.is_empty(), t.amount == 0);
                (t.destination[3], t.amount)
            })
            .collect::<Vec<_>>()
    };
    let everything = group(GroupFilter::default());
    assert_eq!(everything.len(), 7);
    assert_eq!(everything[0], (1, 180_000));
    assert!(
        !group(GroupFilter {
            skip_denominated: true,
            ..GroupFilter::default()
        })
        .iter()
        .any(|(address, _)| *address == 3)
    );
    let anonymizable = GroupFilter {
        anonymizable: true,
        ..GroupFilter::default()
    };
    assert_eq!(group(anonymizable), [(1, 180_000), (2, COIN), (7, 110_000)]);
    let limited = GroupFilter {
        max_per_address: Some(2),
        ..anonymizable
    };
    assert_eq!(group(limited)[0], (1, 120_000));

    let tallies = [
        tally(&[SMALLEST_DENOMINATION]),
        tally(&[SMALLEST_DENOMINATION + COLLATERAL_AMOUNT]),
        tally(&[SMALLEST_DENOMINATION + COLLATERAL_AMOUNT - 1]),
    ];
    assert_eq!(
        anonymizable_balance(&tallies, false),
        2 * SMALLEST_DENOMINATION + COLLATERAL_AMOUNT
    );
    assert_eq!(anonymizable_balance(&tallies, true), SMALLEST_DENOMINATION + COLLATERAL_AMOUNT);
}

/// `ShouldPromote` and `ShouldDemote` read the right counts, and only for adjacent denominations.
#[test]
fn rebalance_counts() {
    let (larger, smaller) = (1 << 2, 1 << 3);
    let counts = |large, small| {
        let mut counts = DenominationCounts::default();
        (0..large).for_each(|_| counts.add(denom::denomination_to_amount(larger), || true));
        (0..small).for_each(|_| counts.add(denom::denomination_to_amount(smaller), || true));
        counts.add(COIN, || panic!("not a denomination"));
        counts
    };
    let many_small = counts(0, PROMOTION_RATIO);
    assert!(many_small.should_promote(smaller, larger, 10));
    assert!(!many_small.should_promote(larger, smaller, 10));
    assert!(!many_small.should_promote(smaller, 1 << 1, 10));
    assert!(!many_small.should_demote(larger, smaller, 10));
    let many_large = counts(PROMOTION_RATIO, 0);
    assert!(many_large.should_demote(larger, smaller, 10));
    assert!(!many_large.should_demote(larger, 1 << 4, 10));
    assert!(!many_large.should_promote(smaller, larger, 10));
}

/// Every position can be reached, and an answer out of range cannot panic.
#[test]
fn shuffling() {
    let mut items = [1, 2, 3, 4];
    let mut limits = Vec::new();
    shuffle(&mut items, |n| {
        limits.push(n);
        n - 1
    });
    assert_eq!((items, limits), ([4, 1, 2, 3], vec![4, 3, 2, 1]));
    shuffle(&mut items, |_| u32::MAX);
}

/// The wallet side of the pending coins, with its database.
struct Saved {
    locked: BTreeSet<OutPoint>,
    spent: BTreeSet<OutPoint>,
    spent_on_network: BTreeSet<OutPoint>,
    record: SavedRecord,
    saved_locks: BTreeSet<OutPoint>,
    writable: bool,
}

impl Default for Saved {
    fn default() -> Self {
        Self {
            locked: BTreeSet::new(),
            spent: BTreeSet::new(),
            spent_on_network: BTreeSet::new(),
            record: SavedRecord::Missing,
            saved_locks: BTreeSet::new(),
            writable: true,
        }
    }
}

impl PendingWallet for Saved {
    fn is_locked_coin(&self, outpoint: &OutPoint) -> bool {
        self.locked.contains(outpoint)
    }

    fn lock_coin(&mut self, outpoint: &OutPoint) {
        self.locked.insert(*outpoint);
    }

    fn unlock_saved_coin(&mut self, outpoint: &OutPoint) {
        self.locked.remove(outpoint);
        self.saved_locks.remove(outpoint);
    }

    fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.spent.contains(outpoint)
    }

    fn read_pending(&self) -> SavedRecord {
        self.record.clone()
    }

    fn write_pending(&mut self, record: &BTreeMap<OutPoint, i64>) -> bool {
        if self.writable {
            self.saved_locks.extend(record.keys().filter(|o| self.locked.contains(o)));
            self.record = SavedRecord::Found(record.clone());
        }
        self.writable
    }

    fn is_unspent_on_network(&self, outpoint: &OutPoint) -> bool {
        !self.spent_on_network.contains(outpoint)
    }
}

const TIMEOUT: i64 = PENDING_OBSERVATION_TIMEOUT;

/// `coinjoin_pending_observation_tests`.
#[test]
fn pending_observations() {
    let [user_locked, seen, never_seen, in_mempool] = [0, 1, 2, 3].map(|i| coin(1, i));
    let mut wallet = Saved::default();
    wallet.lock_coin(&user_locked);
    let mut pending = PendingObservations::default();
    // A lock of the user is not ours.
    assert!(pending.check(&mut wallet, false, NOW).is_empty());
    assert!(pending.is_empty());

    assert!(pending.add(&mut wallet, &[seen], NOW).is_empty());
    assert!(pending.contains(&seen) && wallet.is_locked_coin(&seen));
    assert_eq!(wallet.record, SavedRecord::Found([(seen, NOW)].into()));
    assert!(wallet.saved_locks.contains(&seen));
    pending.check(&mut wallet, false, NOW);
    assert_eq!(pending.len(), 1);

    wallet.spent.insert(seen);
    assert!(pending.check(&mut wallet, false, NOW).is_empty());
    assert!(pending.is_empty() && !wallet.is_locked_coin(&seen));
    assert_eq!(wallet.record, SavedRecord::Found(BTreeMap::new()));

    wallet.spent_on_network.insert(in_mempool);
    pending.add(&mut wallet, &[never_seen, in_mempool], NOW);
    // Not while the chain catches up, nor a second early.
    pending.check(&mut wallet, false, NOW + TIMEOUT);
    pending.check(&mut wallet, true, NOW + TIMEOUT - 1);
    assert_eq!(pending.len(), 2);
    assert_eq!(
        pending.check(&mut wallet, true, NOW + TIMEOUT),
        [PendingNotice::NeverSeen(never_seen)]
    );
    assert!(!wallet.is_locked_coin(&never_seen));
    assert!(pending.contains(&in_mempool) && wallet.is_locked_coin(&in_mempool));

    // Asked again only after another hour.
    wallet.spent_on_network.clear();
    assert!(pending.check(&mut wallet, true, NOW + 2 * TIMEOUT - 1).is_empty());
    assert_eq!(pending.len(), 1);

    // Unlocked by the user.
    wallet.unlock_saved_coin(&in_mempool);
    assert!(pending.check(&mut wallet, true, NOW + TIMEOUT).is_empty());
    assert!(pending.is_empty());
    assert!(wallet.is_locked_coin(&user_locked));
}

/// `coinjoin_pending_observation_reload_tests`: the time survives a restart too.
#[test]
fn pending_observations_reload() {
    let mut wallet = Saved::default();
    PendingObservations::default().add(&mut wallet, &[coin(1, 0)], NOW);
    let mut pending = PendingObservations::default();
    assert!(pending.is_empty());
    pending.check(&mut wallet, true, NOW + TIMEOUT - 1);
    assert_eq!(pending.len(), 1);
    pending.check(&mut wallet, true, NOW + TIMEOUT);
    assert!(pending.is_empty() && wallet.locked.is_empty() && wallet.saved_locks.is_empty());
}

/// `coinjoin_pending_observation_unreadable_tests`: a record that cannot be read is never
/// replaced.
#[test]
fn pending_observations_unreadable_record() {
    let (saved, added) = (coin(1, 0), coin(1, 1));
    let mut wallet = Saved::default();
    PendingObservations::default().add(&mut wallet, &[saved], NOW);
    wallet.record = SavedRecord::Unreadable;

    let mut pending = PendingObservations::default();
    assert_eq!(pending.check(&mut wallet, false, NOW), [PendingNotice::Unreadable]);
    assert!(pending.check(&mut wallet, false, NOW).is_empty(), "reported once");
    assert!(pending.is_empty() && wallet.is_locked_coin(&saved));

    assert_eq!(pending.add(&mut wallet, &[added], NOW + 5), [PendingNotice::WriteFailed(1)]);
    assert!(pending.contains(&added) && wallet.is_locked_coin(&added));
    assert_eq!(wallet.record, SavedRecord::Unreadable);
    wallet.unlock_saved_coin(&added);
    pending.check(&mut wallet, false, NOW);
    assert!(pending.is_empty());
    assert_eq!(wallet.record, SavedRecord::Unreadable);

    // Readable again: both are tracked, and the added coin's lock is saved.
    pending.add(&mut wallet, &[added], NOW + 5);
    wallet.record = SavedRecord::Found([(saved, NOW)].into());
    assert!(pending.check(&mut wallet, false, NOW + 6).is_empty());
    assert_eq!(wallet.record, SavedRecord::Found([(saved, NOW), (added, NOW + 5)].into()));
    assert!(wallet.saved_locks.contains(&added));
    assert_eq!(pending.check(&mut wallet, true, NOW + TIMEOUT), [PendingNotice::NeverSeen(saved)]);
}

/// `coinjoin_pending_observation_persist_retry_tests`: a failed write is tried again.
#[test]
fn pending_observations_write_retry() {
    let mut wallet = Saved {
        writable: false,
        ..Saved::default()
    };
    let mut pending = PendingObservations::default();
    pending.check(&mut wallet, false, NOW);
    assert_eq!(pending.add(&mut wallet, &[coin(1, 0)], NOW), [PendingNotice::WriteFailed(1)]);
    assert!(wallet.is_locked_coin(&coin(1, 0)));
    assert!(pending.check(&mut wallet, false, NOW).is_empty(), "reported once");
    assert_eq!(wallet.record, SavedRecord::Missing);
    wallet.writable = true;
    pending.check(&mut wallet, false, NOW);
    assert_eq!(wallet.record, SavedRecord::Found([(coin(1, 0), NOW)].into()));
    assert!(wallet.saved_locks.contains(&coin(1, 0)));
}
