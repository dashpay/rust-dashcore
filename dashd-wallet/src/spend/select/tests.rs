use dash_consensus::primitives::TxHash;
use dash_consensus::subsidy::COIN;
use dash_types::Numeric as _;

use super::*;

const CENT: Amount = 1_000_000;

/// Core's `filter_standard`, `filter_confirmed` and `filter_standard_extra`.
// Core: wallet/test/coinselector_tests.cpp:36-38
const STANDARD: (i32, i32) = (1, 6);
const CONFIRMED: (i32, i32) = (1, 1);
const STANDARD_EXTRA: (i32, i32) = (6, 6);

fn coin(n: usize, value: Amount) -> Utxo {
    let mut txid = [0; 32];
    txid[..8].copy_from_slice(&(n as u64).to_le_bytes());
    Utxo {
        outpoint: OutPoint::new(TxHash::from_lendian(txid), 0),
        value,
        script: Vec::new(),
        depth: 144,
        size: 0,
        from_me: false,
        fee: 0,
        long_term_fee: 0,
        legacy: true,
        ancestors: 0,
        descendants: 0,
        locked: false,
    }
}

fn coins(values: &[Amount]) -> Vec<Utxo> {
    values.iter().enumerate().map(|(n, value)| coin(n, *value)).collect()
}

fn params() -> Params {
    Params {
        min_change_target: CENT,
        min_viable_change: 1,
        change_fee: 0,
        cost_of_change: 1,
        subtract_fee: false,
        avoid_partial_spends: false,
        fully_mixed: false,
        max_input_size: MAX_STANDARD_TX_SIZE,
        max_tx_fee: COIN / 10,
    }
}

fn solve(
    all: &[Utxo],
    (mine, theirs): (i32, i32),
    target: Amount,
    params: &Params,
) -> Result<Selected, Unfunded> {
    let every: Vec<usize> = (0..all.len()).collect();
    let groups = groups(all, &every, params, Filter::new(mine, theirs, 0, 0));
    knapsack(groups, target, params, &mut FastRandom::new())
}

/// The value and the number of coins chosen.
fn found(all: &[Utxo], filter: (i32, i32), target: Amount) -> Option<(Amount, usize)> {
    let selected = solve(all, filter, target, &params()).ok()?;
    Some((selected.value, selected.coins.len()))
}

// Core: wallet/test/coinselector_tests.cpp:424-630
#[test]
fn knapsack_solver_test() {
    const TENTH: Amount = CENT / 10;
    for _ in 0..20 {
        let mut all = Vec::new();
        assert_eq!(found(&all, STANDARD, CENT), None);
        all.push(Utxo {
            depth: 4,
            ..coin(0, CENT)
        });
        assert_eq!(found(&all, STANDARD, CENT), None);
        assert_eq!(found(&all, CONFIRMED, CENT), Some((CENT, 1)));
        all.push(coin(1, 2 * CENT));
        assert_eq!(found(&all, STANDARD, 3 * CENT), None);
        assert_eq!(found(&all, CONFIRMED, 3 * CENT), Some((3 * CENT, 2)));
        all.push(coin(2, 5 * CENT));
        all.push(Utxo {
            depth: 3,
            from_me: true,
            ..coin(3, 10 * CENT)
        });
        all.push(coin(4, 20 * CENT));
        assert_eq!(found(&all, STANDARD, 38 * CENT), None);
        assert_eq!(found(&all, STANDARD_EXTRA, 38 * CENT), None);
        assert_eq!(found(&all, STANDARD, 37 * CENT), Some((37 * CENT, 4)));
        for (target, value, count) in [(38, 38, 5), (34, 35, 3), (7, 7, 2), (8, 8, 3), (9, 10, 1)] {
            let expected = Some((value * CENT, count));
            assert_eq!(found(&all, CONFIRMED, target * CENT), expected, "{target} cents");
        }

        // Coins, then a target and what pays it, all in tenths of a cent.
        type Case<'a> = (&'a [Amount], &'a [(Amount, Option<(Amount, usize)>)]);
        let cases: &[Case<'_>] = &[
            (&[60, 70, 80, 200, 300], &[(710, Some((710, 5))), (720, None), (160, Some((200, 1)))]),
            (&[60, 70, 80, 200, 300, 50], &[(160, Some((180, 3)))]),
            (&[60, 70, 80, 200, 300, 50, 180], &[(160, Some((180, 1))), (110, Some((110, 2)))]),
            (
                &[60, 70, 80, 200, 300, 50, 180, 1000, 2000, 3000, 4000],
                &[(950, Some((1000, 1))), (1950, Some((2000, 1)))],
            ),
            (&[5, 6, 7, 11110], &[(10, Some((11110, 1)))]),
            (&[4, 6, 8, 11110], &[(10, Some((10, 2)))]),
        ];
        for (values, targets) in cases {
            let values: Vec<_> = values.iter().map(|value| value * TENTH).collect();
            for (target, expected) in *targets {
                let expected = expected.map(|(value, count)| (value * TENTH, count));
                assert_eq!(found(&coins(&values), CONFIRMED, target * TENTH), expected);
            }
        }

        // Several exact subsets: only the value is certain.
        for values in [&[1, 2, 3, 4, 5][..], &[1, 2, 3, 4, 5, 11110], &[1, 2, 3, 4, 5, 11110, 6, 7]]
        {
            let values: Vec<_> = values.iter().map(|value| value * TENTH).collect();
            assert_eq!(found(&coins(&values), CONFIRMED, CENT).unwrap().0, CENT);
        }
        let many = coins(&[50_000 * COIN; 20]);
        assert_eq!(found(&many, CONFIRMED, 500_000 * COIN), Some((500_000 * COIN, 10)));

        let small = coins(&[CENT / 20, CENT, 100 * CENT]);
        let all_three = Some((CENT * 10105 / 100, 3));
        assert_eq!(found(&small, CONFIRMED, CENT * 10001 / 100), all_three);
        assert_eq!(found(&small, CONFIRMED, CENT * 9990 / 100), Some((101 * CENT, 2)));
    }
}

// Core: wallet/test/coinselector_tests.cpp:632-662
#[test]
fn knapsack_with_many_inputs() {
    let mut amount = 1500;
    while amount < COIN {
        let all = coins(&[amount; 676]);
        let count = if amount - 2000 < CENT {
            (2000 + CENT - 1) / amount + 1
        } else {
            1
        };
        for _ in 0..5 {
            assert_eq!(found(&all, CONFIRMED, 2000), Some((amount * count, count as usize)));
        }
        amount *= 10;
    }
}

// Core: wallet/test/coinselector_tests.cpp:664-733
#[test]
fn equal_coins_are_picked_at_random() {
    let mut all = coins(&[COIN; 100]);
    let picks = |all: &[Utxo], target| {
        let pick = || {
            let mut coins = solve(all, CONFIRMED, target, &params()).unwrap().coins;
            coins.sort_unstable();
            coins
        };
        (0..10).map(|_| pick()).collect::<std::collections::BTreeSet<_>>().len()
    };
    assert_eq!(picks(&all, 50 * COIN), 10);
    assert!(picks(&all, COIN) > 1);
    all.extend([5, 10, 15, 20, 25].map(|cents| coin(100 + cents as usize, cents * CENT)));
    assert!(picks(&all, 90 * CENT) > 1);
}

// Core: wallet/test/coinselector_tests.cpp:736-757
#[test]
fn approximate_best_subset() {
    let mut all = coins(&[1000 * COIN; 1000]);
    all.push(coin(1000, 3 * COIN));
    assert_eq!(found(&all, STANDARD, 1003 * COIN), Some((1003 * COIN, 2)));
}

const LIMITS: Limits = Limits {
    max_ancestors: 25,
    max_descendants: 25,
    spend_zero_conf_change: true,
    include_unsafe: false,
    reject_long_chains: true,
};

fn chosen(all: &[Utxo], target: Amount, limits: &Limits, params: &Params) -> Option<Amount> {
    select(all, target, limits, params, &mut FastRandom::new()).ok().map(|s| s.value)
}

// Core: wallet/test/coinselector_tests.cpp:759-811
#[test]
fn a_payable_target_is_paid() {
    let mut rng = FastRandom::with_seed([7; 32]);
    for _ in 0..20 {
        let values: Vec<Amount> =
            (0..1000).map(|n| 1 + rng.randrange(2 << (n % 20)) as Amount).collect();
        let balance: Amount = values.iter().sum();
        let target = rng.randrange(balance as u64 - 1000) as Amount + 1000;
        assert!(chosen(&coins(&values), target, &LIMITS, &params()).unwrap() >= target);
    }
}

// Core: wallet/test/coinselector_tests.cpp:813-909
#[test]
fn waste_test() {
    const FEE: Amount = 100;
    let waste_of = |fee, long_term_fee, cost_of_change, target| {
        let mut all = coins(&[COIN, 2 * COIN]);
        for coin in &mut all {
            (coin.fee, coin.long_term_fee) = (fee, long_term_fee);
        }
        let selected = Selected {
            coins: vec![0, 1],
            value: 3 * COIN,
            amount: 3 * COIN - 2 * fee,
            size: 0,
        };
        let params = Params {
            cost_of_change,
            ..params()
        };
        waste(&selected, &all, target, &params)
    };
    let target = 2 * COIN;
    let excess = 3 * COIN - 2 * FEE - target;
    for (fee, long_term, cost_of_change, target, expected) in [
        (FEE, FEE - 40, 125, target, 80 + 125),
        (FEE, FEE - 40, 0, target, 80 + excess),
        (FEE, FEE, 125, target, 125),
        (FEE, FEE, 0, target, excess),
        (2 * FEE, FEE - 40, 125, target, 280 + 125),
        (FEE, FEE + 40, 125, target, -80 + 125),
        (FEE, FEE + 40, 0, target, -80 + excess),
        (FEE, FEE, 0, 3 * COIN - 2 * FEE, 0),
        (FEE, FEE + 40, 80, target, 0),
        (FEE, FEE + 40, 0, 3 * COIN - 2 * FEE - 80, 0),
        (FEE, FEE + 40, 0, 3 * COIN - 2 * FEE, -80),
        (FEE, FEE + 90, 125, target, -180 + 125),
    ] {
        assert_eq!(waste_of(fee, long_term, cost_of_change, target), expected);
    }
}

/// Denominations go last, unless only they may be spent; those leave no change, and no more than
/// the maximum fee above the target.
// Core: wallet/coinselection.cpp:363-376, :405-421
#[test]
fn mixed_coins_are_kept_for_mixed_payments() {
    const DENOM: Amount = 100_001_000;
    let all = coins(&[DENOM, DENOM, 3 * COIN]);
    assert_eq!(found(&all, CONFIRMED, COIN), Some((3 * COIN, 1)));
    assert_eq!(found(&all, CONFIRMED, 4 * COIN), Some((3 * COIN + 2 * DENOM, 3)));

    let mixed = Params {
        fully_mixed: true,
        ..params()
    };
    let mixed = |target| solve(&all[..2], CONFIRMED, target, &mixed).ok().map(|s| s.value);
    assert_eq!(mixed(COIN), Some(DENOM));
    assert_eq!(mixed(COIN / 2), None, "half a coin of fee");
    assert_eq!(mixed(DENOM + COIN), Some(2 * DENOM));
}

/// The groups by address, 100 coins at most, the odd ones only when partial groups may be spent.
// Core: wallet/spend.cpp:410-494
#[test]
fn an_address_is_spent_in_whole_groups() {
    let mut all = coins(&[COIN; 230]);
    all[..210].iter_mut().for_each(|coin| coin.script = vec![2]);
    all[210..].iter_mut().for_each(|coin| coin.script = vec![1]);
    let every: Vec<usize> = (0..all.len()).collect();
    let params = Params {
        avoid_partial_spends: true,
        ..params()
    };
    let sizes = |filter| -> Vec<usize> {
        groups(&all, &every, &params, filter).iter().map(|group| group.coins.len()).collect()
    };
    let filter = Filter::new(1, 6, 0, 0);
    assert_eq!(sizes(filter), [20, 100, 100]);
    assert_eq!(sizes(filter.with_partial_groups()), [20, 10, 100, 100]);
}

/// Unconfirmed change is spent when nothing else pays, up to the mempool's limits; a coin with an
/// InstantSend lock counts as confirmed; others' unconfirmed coins only on request.
// Core: wallet/spend.cpp:641-692
#[test]
fn unsettled_coins_come_last() {
    let change = |ancestors| Utxo {
        depth: 0,
        from_me: true,
        ancestors,
        descendants: ancestors,
        ..coin(1, 2 * COIN)
    };
    let foreign = Utxo {
        from_me: false,
        ..change(1)
    };
    let chosen = |all: &[Utxo], limits: &Limits| chosen(all, COIN, limits, &params());
    let settled = coin(0, 3 * COIN);
    assert_eq!(chosen(&[settled, change(1)], &LIMITS), Some(3 * COIN));
    assert_eq!(chosen(&[change(24)], &LIMITS), Some(2 * COIN));
    assert_eq!(chosen(&[change(25)], &LIMITS), None);
    let long_chains = Limits {
        reject_long_chains: false,
        ..LIMITS
    };
    assert_eq!(chosen(&[change(25)], &long_chains), Some(2 * COIN));
    let settled_only = Limits {
        spend_zero_conf_change: false,
        ..LIMITS
    };
    assert_eq!(chosen(&[change(1)], &settled_only), None);
    let locked = Utxo {
        locked: true,
        ancestors: 0,
        descendants: 0,
        ..foreign.clone()
    };
    assert_eq!(chosen(&[locked], &settled_only), Some(2 * COIN));
    assert_eq!(chosen(std::slice::from_ref(&foreign), &LIMITS), None);
    let unsafe_too = Limits {
        include_unsafe: true,
        ..LIMITS
    };
    assert_eq!(chosen(&[foreign], &unsafe_too), Some(2 * COIN));
}

/// One kind of output pays when it can; both together only when neither can, and not for settled
/// coins at first.
// Core: wallet/spend.cpp:499-524
#[test]
fn output_types_are_mixed_only_when_needed() {
    let mut all = coins(&[2 * COIN, 2 * COIN, 2 * COIN, 2 * COIN]);
    all[2].legacy = false;
    all[3].legacy = false;
    for _ in 0..50 {
        let selected = select(&all, 3 * COIN, &LIMITS, &params(), &mut FastRandom::new()).unwrap();
        let kinds: Vec<bool> = selected.coins.iter().map(|&i| all[i].legacy).collect();
        assert!(kinds == [true, true] || kinds == [false, false]);
    }
    assert_eq!(chosen(&all, 5 * COIN, &LIMITS, &params()), Some(6 * COIN));
}

/// Coins that would make the transaction too large are an error with Core's text, unless one
/// larger coin pays.
// Core: wallet/coinselection.cpp:21, :452-470
#[test]
fn too_many_coins_are_refused() {
    let mut all: Vec<Utxo> = coins(&[COIN; 700]);
    all.iter_mut().for_each(|coin| coin.size = 148);
    let error = select(&all, 690 * COIN, &LIMITS, &params(), &mut FastRandom::new());
    assert_eq!(error, Err(Some(TOO_HEAVY)));
    assert_eq!(chosen(&all, 600 * COIN, &LIMITS, &params()), Some(600 * COIN));
    all.push(coin(700, 1000 * COIN));
    assert_eq!(chosen(&all, 690 * COIN, &LIMITS, &params()), Some(1000 * COIN));
}

// Core: wallet/coinselection.cpp:550-559
#[test]
fn the_change_target_is_random_within_cores_bounds() {
    let mut rng = FastRandom::with_seed([1; 32]);
    assert_eq!(change_target(25_000, 7, &mut rng), 50_007);
    for (payment, below) in [(25_001, 50_002), (100_000, 200_000), (COIN, 1_000_000)] {
        for _ in 0..200 {
            let target = change_target(payment, 7, &mut rng);
            assert!((50_007..below + 7).contains(&target), "{payment}: {target}");
        }
    }
}
