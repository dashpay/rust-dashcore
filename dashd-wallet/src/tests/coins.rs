//! What can be spent, and the sums (WL2 design §15.1 and §15.2).

mod replay;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use dash_coinjoin::denom::{COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, STANDARD_DENOMINATIONS};
use dash_consensus::TxRef;
use dash_consensus::primitives::{
    BlockHash, OutPoint, Transaction, Tx, TxHash, TxIn, TxOut, TxType,
};
use dash_consensus::subsidy::COIN;
use dash_signing::key_io::{Destination, hash160};
use dashd_wallet_api::{
    Amount, Balances, BlockKey, Coin, CoinFilter, CoinType, CreateOptions, ExtTable, IsMine,
    MempoolRemovalReason, Pool, PubKeyInfo, Script, SolvingData, TxState, WalletError,
    WalletLoader as _, WalletOps, flags, with_ops,
};

use super::ledger::{CHANGE, Rig, coinbase, pay, rig, rig_with, spend};
use super::{KEYPOOL, ahead, config, load, state};
use crate::coins::CoinRules;
use crate::ledger::Seen;
use crate::{Options, Result, ServiceConfig, WalletService};

/// Scripts of addresses: two that the wallet gave out, its change, and those of others.
struct Scripts {
    a: Script,
    b: Script,
    change: Script,
    theirs: Script,
}

fn address(n: u8) -> Script {
    Destination::PkHash([n; 20]).script()
}

impl Scripts {
    fn new(rig: &Rig) -> Scripts {
        rig.with(|ops| {
            Ok(Scripts {
                a: ops.new_destination("", None)?,
                b: ops.new_destination("", None)?,
                change: ops.new_change_destination()?,
                theirs: address(9),
            })
        })
    }
}

fn out(tx: &TxRef, n: u32) -> OutPoint {
    OutPoint::new(tx.txid(), n)
}

impl Rig {
    fn rules(&self, f: impl FnOnce(&mut CoinRules)) {
        self.apply(|state| {
            f(&mut state.coins_mut().rules);
            Ok(())
        });
    }

    fn balances(&self) -> Balances {
        self.with(|ops| Ok(ops.balances(0, true, false)))
    }

    /// The outpoints that a filter lets through, as a transaction of `txs` and an index.
    fn list(&self, txs: &[&TxRef], filter: &CoinFilter) -> Vec<(usize, u32)> {
        let coins = self.with(|ops| Ok(ops.available_coins(filter)));
        let place = |coin: &Coin| {
            let tx = txs.iter().position(|tx| tx.txid() == coin.outpoint.txid());
            (tx.expect("a known transaction"), coin.outpoint.index())
        };
        let mut places: Vec<_> = coins.iter().map(place).collect();
        places.sort_unstable();
        places
    }

    fn locked(&self) -> Vec<OutPoint> {
        self.with(|ops| Ok(ops.locked_coins()))
    }

    fn lock(&self, outpoint: OutPoint, persist: bool) -> bool {
        self.with(|ops| ops.lock_coin(&outpoint, persist))
    }

    fn trusted(&self, tx: &TxRef) -> bool {
        let entry = self.entry(tx).expect("is in the wallet");
        self.with(|ops| Ok(ops.is_trusted(&entry)))
    }

    fn mempool(&self, txs: &[&TxRef]) {
        txs.iter().for_each(|tx| self.chain.add_to_mempool((*tx).clone()));
    }

    fn drop_from_mempool(&self, tx: &TxRef) {
        self.chain.remove_from_mempool(&tx.txid(), MempoolRemovalReason::Expiry);
    }

    /// Unloads the wallet and loads it again.
    fn reload(self) -> Rig {
        let Rig {
            chain,
            service,
            wallet,
            heard,
            _subscription,
            dir,
        } = self;
        drop(_subscription);
        service.unload(wallet, None).expect("unloads");
        let wallet = load(&service, "w");
        wallet.sync_with_chain().expect("syncs");
        Rig {
            chain,
            _subscription: wallet.subscribe(heard.clone()),
            service,
            wallet,
            heard,
            dir,
        }
    }
}

fn special(inputs: &[(&TxRef, u32)], outputs: &[(&[u8], i64)]) -> TxRef {
    let plain = spend(inputs, outputs);
    let raw = plain.raw();
    let tx = Transaction::new(
        3,
        TxType::ProviderRegister,
        raw.inputs().to_vec(),
        raw.outputs().to_vec(),
        0,
        vec![1],
    );
    Arc::new(Tx::new(tx))
}

/// A lock in memory, and one that is stored.
// Core: wallet/wallet.cpp:2873-2925
#[test]
fn a_lock_is_kept_when_asked() {
    let mut rig = rig();
    let [here, stored] = [1, 2].map(|n| OutPoint::new(TxHash::from([n; 32]), 7));
    assert!(rig.lock(here, false) && !rig.lock(here, false));
    assert!(rig.lock(stored, true) && !rig.lock(stored, false));
    assert_eq!(rig.locked(), [here, stored]);
    rig = rig.reload();
    assert_eq!(rig.locked(), [stored]);
    // Locked already, and only now stored.
    assert!(rig.lock(here, false) && !rig.lock(here, true));
    rig = rig.reload();
    assert_eq!(rig.locked(), [here, stored]);

    let unlock = |rig: &Rig, persist| rig.with(|ops| ops.unlock_coin(&here, persist));
    assert!(unlock(&rig, false) && !unlock(&rig, true));
    assert_eq!(rig.locked(), [stored]);
    rig = rig.reload();
    assert_eq!(rig.locked(), [here, stored], "the stored lock is back");
    assert!(unlock(&rig, true));
    rig = rig.reload();
    assert_eq!(rig.locked(), [stored]);
    rig.with(|ops| ops.unlock_all_coins());
    rig = rig.reload();
    assert!(rig.locked().is_empty());

    // A call that fails leaves both as they were.
    let failed = dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
        ops.lock_coin(&here, true)?;
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err() && rig.locked().is_empty());
    rig.check_file();
}

#[test]
fn a_spend_unlocks_its_coin() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    rig.lock(out(&paid, 0), true);
    let sent = spend(&[(&paid, 0)], &[(&s.theirs, 90)]);
    rig.mempool(&[&sent]);
    assert!(rig.locked().is_empty());
    rig.check_file();
    rig.drop_from_mempool(&sent);
    rig.with(|ops| ops.abandon(&sent.txid()));
    assert!(rig.locked().is_empty(), "as Core, it stays unlocked");
    assert_eq!(rig.list(&[&paid], &CoinFilter::default()), [(0, 0)]);
}

/// The user unlocked it for this run only, and then it was spent. The stored lock must not come
/// back with the coin.
// Core: wallet/wallet.cpp:816-826, :1224, wallet/walletdb.cpp:830-835
#[test]
fn a_spend_erases_a_lock_that_only_the_file_has() {
    let mut rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let coin = out(&paid, 0);
    rig.lock(coin, true);
    rig.with(|ops| ops.unlock_coin(&coin, false));
    let sent = spend(&[(&paid, 0)], &[(&s.theirs, 90)]);
    rig.mempool(&[&sent]);
    rig.check_file();
    rig = rig.reload();
    assert!(rig.locked().is_empty());
    rig.drop_from_mempool(&sent);
    rig.with(|ops| ops.abandon(&sent.txid()));
    rig = rig.reload();
    assert!(rig.locked().is_empty());
    assert_eq!(rig.list(&[&paid], &CoinFilter::default()), [(0, 0)]);
}

/// Once a coin is spent its lock is gone for good, also when the spender is removed. Core does the
/// same with a lock it has in memory, but keeps one that only the file has (AD-WL2-3).
// Core: wallet/wallet.cpp:816-826, :2601, :2886-2898
#[test]
fn no_lock_comes_back_with_a_removed_spender() {
    for only_in_file in [false, true] {
        let mut rig = rig();
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, 100)]);
        rig.chain.mine(vec![paid.clone()]);
        let coin = out(&paid, 0);
        rig.lock(coin, true);
        if only_in_file {
            rig.with(|ops| ops.unlock_coin(&coin, false));
        }
        let sent = spend(&[(&paid, 0)], &[(&s.theirs, 90)]);
        rig.chain.mine(vec![sent.clone()]);
        assert_eq!(rig.with(|ops| ops.remove_txs(&[sent.txid()])), [sent.txid()]);
        rig = rig.reload();
        assert!(rig.locked().is_empty());
        assert_eq!(rig.list(&[&paid], &CoinFilter::default()), [(0, 0)]);
        rig.check_file();
    }
}

/// A stored lock is kept though a transaction that no longer spends the coin is written after it.
/// Core loses it at the load (AD-WL2-2).
// Core: wallet/sqlite.cpp:556, wallet/walletdb.cpp:911-934, wallet/wallet.cpp:816-826, :1224
#[test]
fn a_lock_outlives_an_old_spender_that_is_written_again() {
    let mut rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 100), (&s.b, 200)]);
    rig.chain.mine(vec![paid.clone()]);
    let old = spend(&[(&paid, 0), (&paid, 1)], &[(&s.theirs, 290)]);
    rig.mempool(&[&old]);
    rig.drop_from_mempool(&old);
    rig.with(|ops| ops.abandon(&old.txid()));
    let coin = out(&paid, 0);
    rig.lock(coin, true);

    rig.chain.mine(vec![spend(&[(&paid, 1)], &[(&s.theirs, 190)])]);
    assert_eq!(rig.brief(&old), "conflicted 2");
    assert_eq!(rig.locked(), [coin]);
    rig = rig.reload();
    assert_eq!(rig.brief(&old), "conflicted 2");
    assert_eq!(rig.locked(), [coin]);
}

const COLLATERALS: [Amount; 2] = [1_000 * COIN, 4_000 * COIN];

/// US-MN-18: the output of a transaction that registers a masternode with it is locked at once,
/// and stays so.
#[test]
fn collateral_is_locked_on_arrival() {
    for amount in COLLATERALS {
        let mut rig = rig();
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, amount + 10)]);
        let registers = special(&[(&paid, 0)], &[(&s.b, amount), (&s.change, 9)]);
        rig.chain.add_mn_collateral(out(&registers, 0));
        rig.mempool(&[&paid, &registers]);
        assert_eq!(rig.locked(), [out(&registers, 0)]);
        rig.check_file();
        rig = rig.reload();
        assert_eq!(rig.locked(), [out(&registers, 0)]);
    }
}

/// US-MN-18: a masternode was registered with the coin while the wallet was not loaded, or by
/// another transaction.
#[test]
fn collateral_is_locked_at_load() {
    for amount in COLLATERALS {
        let mut rig = rig();
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, amount), (&s.b, amount), (&s.theirs, amount)]);
        let spent = pay(2, &[(&s.a, amount)]);
        let sent = spend(&[(&spent, 0)], &[(&s.theirs, amount - 1)]);
        rig.chain.mine(vec![paid.clone(), spent.clone(), sent]);
        assert!(rig.locked().is_empty());
        for outpoint in [out(&paid, 1), out(&paid, 2), out(&spent, 0)] {
            rig.chain.add_mn_collateral(outpoint);
        }
        rig = rig.reload();
        assert_eq!(rig.locked(), [out(&paid, 1)], "neither what is not ours nor what is spent");
        rig.check_file();
    }
}

/// US-MN-18.
#[test]
fn coin_selection_skips_a_locked_collateral() {
    for amount in COLLATERALS {
        let rig = rig();
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, amount), (&s.b, amount)]);
        rig.chain.add_mn_collateral(out(&paid, 0));
        rig.chain.mine(vec![paid.clone()]);
        let list = |filter| rig.list(&[&paid], &filter);
        assert_eq!(list(CoinFilter::default()), [(0, 1)]);
        let include_locked = CoinFilter {
            include_locked: true,
            ..CoinFilter::default()
        };
        assert_eq!(list(include_locked), [(0, 0), (0, 1)]);
        let collaterals = CoinFilter {
            coin_type: CoinType::OnlyMasternodeCollateral,
            ..CoinFilter::default()
        };
        assert_eq!(list(collaterals), [(0, 0), (0, 1)], "locked ones too");
        let balances = rig.balances();
        assert_eq!((balances.trusted, balances.trusted_locked), (2 * amount, amount));
    }
}

/// US-MN-18: until the wallet is loaded again.
#[test]
fn an_unlocked_collateral_can_be_spent() {
    for amount in COLLATERALS {
        let mut rig = rig();
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, amount)]);
        rig.chain.add_mn_collateral(out(&paid, 0));
        rig.chain.mine(vec![paid.clone()]);
        assert!(rig.with(|ops| ops.unlock_coin(&out(&paid, 0), true)));
        assert_eq!(rig.list(&[&paid], &CoinFilter::default()), [(0, 0)]);
        // A block with it does not lock it again.
        rig.chain.reorg(1, vec![vec![paid.clone()]]);
        assert!(rig.locked().is_empty());
        rig = rig.reload();
        assert_eq!(rig.locked(), [out(&paid, 0)]);

        rig.with(|ops| ops.unlock_all_coins());
        let sent = spend(&[(&paid, 0)], &[(&s.theirs, amount - 1)]);
        rig.commit(&sent);
        assert!(rig.with(|ops| Ok(ops.is_spent(&out(&paid, 0)))));
        // It is a masternode's again when the payment never happens.
        rig.drop_from_mempool(&sent);
        rig.with(|ops| ops.abandon(&sent.txid()));
        assert_eq!(rig.locked(), [out(&paid, 0)]);
        rig.check_file();
    }
}

/// A tiny payment from outside is locked, so that no spend links its address to others.
// Core: wallet/wallet.cpp:2953-3020
#[test]
fn dust_from_outside_is_locked() {
    let mut rig = rig();
    let s = Scripts::new(&rig);
    let first = pay(1, &[(&s.a, 1_000)]);
    rig.chain.mine(vec![first.clone()]);
    assert!(rig.locked().is_empty(), "off by default");

    rig.rules(|rules| rules.dust_protection_threshold = 1_000);
    let paid = pay(2, &[(&s.a, 1_000), (&s.a, 1_001), (&s.b, 0), (&s.b, 1), (&s.theirs, 1)]);
    let own = spend(&[(&first, 0)], &[(&s.change, 900)]);
    let provider = special(&[(&pay(3, &[(&s.theirs, 5)]), 0)], &[(&s.a, 5)]);
    rig.mempool(&[&paid, &own, &provider]);
    rig.chain.mine(vec![coinbase(&[(&s.a, 5)])]);
    let expected = [out(&paid, 0), out(&paid, 3)];
    assert_eq!(rig.locked(), expected);
    rig.check_file();

    // An update of a known transaction locks nothing.
    rig.with(|ops| ops.unlock_all_coins());
    rig.chain.mine(vec![paid.clone()]);
    assert!(rig.locked().is_empty());
    // A load does, but not what is neither confirmed nor in the mempool.
    let gone = pay(4, &[(&s.a, 1)]);
    rig.mempool(&[&gone]);
    rig.with(|ops| ops.unlock_all_coins());
    rig.drop_from_mempool(&gone);
    assert_eq!(rig.brief(&gone), "inactive");
    rig.apply(|state| state.lock_at_load());
    assert_eq!(rig.locked(), expected);

    // Unspent again: once more.
    let sent = spend(&[(&paid, 0)], &[(&s.theirs, 1)]);
    rig.mempool(&[&sent]);
    assert_eq!(rig.locked(), [out(&paid, 3)]);
    rig.drop_from_mempool(&sent);
    rig.with(|ops| ops.abandon(&sent.txid()));
    assert_eq!(rig.locked(), expected);
    rig = rig.reload();
    assert_eq!(rig.locked(), expected);
}

/// A payment to a key that the wallet derives only later is no coin until the next load, which
/// looks at every transaction again. The load has locked dust before that.
// Core: wallet/wallet.cpp:134, :1237, :2589-2599, :3559
#[test]
fn a_load_finds_coins_of_later_keys() {
    let rig = rig();
    let pool = KEYPOOL as usize;
    let next = ahead(&*rig.wallet, Pool::External, pool + 1);
    let paid = pay(1, &[(CHANGE, 5), (&next[pool], 7)]);
    let dust = pay(2, &[(CHANGE, 5), (&next[pool], 1)]);
    let sent = spend(&[(&dust, 0)], &[(CHANGE, 4)]);
    rig.chain.mine(vec![paid.clone(), dust.clone(), sent.clone()]);
    let later = pay(3, &[(&next[0], 2)]);
    rig.chain.mine(vec![later.clone()]);
    rig.chain.add_mn_collateral(out(&paid, 1));
    rig.rules(|rules| rules.dust_protection_threshold = 1);
    let txs = [&paid, &dust, &sent, &later];
    assert_eq!(rig.unspent(&txs), [(0, 0), (2, 0), (3, 0)]);
    assert!(rig.locked().is_empty());

    rig.apply(|state| state.lock_at_load());
    assert_eq!(rig.unspent(&txs), [(0, 0), (0, 1), (1, 1), (2, 0), (3, 0)]);
    assert_eq!(rig.locked(), [out(&paid, 1)]);
    rig.apply(|state| state.lock_at_load());
    assert_eq!(BTreeSet::from_iter(rig.locked()), BTreeSet::from([out(&paid, 1), out(&dust, 1)]));
}

/// The same for a real load, with a larger pool than the wallet had.
// Core: wallet/wallet.cpp:134, :3543
#[test]
fn a_load_that_tops_up_finds_the_coins_of_its_new_keys() {
    let rig = rig();
    let pool = KEYPOOL as usize;
    let next = ahead(&*rig.wallet, Pool::External, pool + 1);
    let paid = pay(1, &[(CHANGE, 5), (&next[pool], 7)]);
    rig.chain.mine(vec![paid.clone()]);
    rig.chain.add_mn_collateral(out(&paid, 1));
    assert_eq!(rig.unspent(&[&paid]), [(0, 0)]);
    let Rig {
        chain,
        service,
        wallet,
        dir,
        ..
    } = rig;
    service.unload(wallet, None).unwrap();

    for (keypool, coins) in [(KEYPOOL, 1), (KEYPOOL + 1, 2)] {
        let config = ServiceConfig {
            keypool,
            ..config(dir.path())
        };
        let service = WalletService::new(config, chain.clone());
        let wallet = load(&service, "w");
        let (found, locked) = with_ops(&*wallet, |ops| {
            let mut found = 0;
            ops.unspent_outpoints(&mut |_, _| found += 1);
            Ok((found, ops.locked_coins()))
        })
        .unwrap();
        assert_eq!(found, coins);
        assert_eq!(wallet.monitor_set().outpoints.len(), coins);
        assert_eq!(locked, [out(&paid, 1)][..coins - 1]);
        service.unload(wallet, None).unwrap();
    }
}

/// Which unconfirmed transactions count.
// Core: wallet/receive.cpp:257-290
#[test]
fn own_payments_out_of_trusted_ones_are_trusted() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let watched = address(5);
    rig.apply(|state| {
        state.coins_mut().watched.insert(watched.clone(), None);
        Ok(())
    });
    let paid = pay(1, &[(&s.a, 100), (&s.b, 50), (&watched, 25), (&s.a, 10)]);
    rig.chain.mine(vec![paid.clone()]);
    let outside = pay(2, &[(&s.a, 100)]);
    let sent = spend(&[(&paid, 0)], &[(&s.change, 90)]);
    let next = spend(&[(&sent, 0)], &[(&s.change, 80)]);
    let after_outside = spend(&[(&outside, 0)], &[(&s.change, 80)]);
    let from_watched = spend(&[(&paid, 2)], &[(&s.a, 20)]);
    let unknown = pay(8, &[(&s.theirs, 1)]);
    let shared = spend(&[(&paid, 3), (&unknown, 0)], &[(&s.a, 5)]);
    rig.mempool(&[&outside, &sent, &next, &after_outside, &from_watched, &unknown, &shared]);
    let all = [&paid, &outside, &sent, &next, &after_outside, &from_watched, &shared];
    let trusted = |rig: &Rig| all.map(|tx| rig.trusted(tx));
    assert_eq!(trusted(&rig), [true, false, true, true, false, false, false]);
    // The sums ask in another order, and know what they found.
    assert_eq!(rig.balances().trusted, 50 + 80);

    rig.rules(|rules| rules.spend_zero_conf_change = false);
    assert_eq!(trusted(&rig), [true, false, false, false, false, false, false]);
    rig.rules(|rules| rules.spend_zero_conf_change = true);

    // An InstantSend lock stands in for a block.
    rig.chain.lock_transaction(outside.clone());
    assert_eq!(trusted(&rig), [true, true, true, true, true, false, false]);
    rig.drop_from_mempool(&sent);
    assert_eq!(trusted(&rig), [true, true, false, false, true, false, false]);
    // Spent in a block by somebody else's transaction.
    rig.chain.mine(vec![spend(&[(&paid, 0)], &[(&s.theirs, 1)])]);
    assert!(!rig.trusted(&sent) && !rig.trusted(&next));
}

/// As many as may be in a mempool, and more ways through them than can be walked.
#[test]
fn trust_ends_on_long_and_wide_chains() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 1), (&s.a, 1)]);
    rig.chain.mine(vec![paid.clone()]);
    let mut last = paid;
    let twice: &[(&[u8], i64)] = &[(&s.a, 1), (&s.a, 1)];
    rig.apply(|state| {
        for _ in 0..3_000 {
            last = spend(&[(&last, 0), (&last, 1)], twice);
            state.add(&last, Seen::Mempool, None)?;
        }
        Ok(())
    });
    assert!(rig.trusted(&last));
    assert_eq!(rig.balances().trusted, 2);
}

fn just_trusted(trusted: Amount) -> Balances {
    Balances {
        trusted,
        ..Balances::default()
    }
}

#[test]
fn a_coinbase_counts_once_it_is_mature() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let watched = address(5);
    rig.apply(|state| {
        state.coins_mut().watched.insert(watched.clone(), None);
        Ok(())
    });
    let mined = coinbase(&[(&s.a, 50), (&watched, 7), (&s.theirs, 3)]);
    rig.chain.mine(vec![mined.clone()]);
    let immature = Balances {
        immature: 50,
        watchonly_immature: 7,
        ..Balances::default()
    };
    assert_eq!(rig.balances(), immature);
    let with_immature = CoinFilter {
        include_immature_coinbase: true,
        ..CoinFilter::default()
    };
    assert_eq!(rig.list(&[&mined], &CoinFilter::default()), []);
    assert_eq!(rig.list(&[&mined], &with_immature), [(0, 0)]);
    for _ in 0..99 {
        rig.chain.mine(vec![]);
    }
    assert_eq!(rig.balances(), immature);
    rig.chain.mine(vec![]);
    let mature = Balances {
        trusted: 50,
        watchonly_trusted: 7,
        ..Balances::default()
    };
    assert_eq!(rig.balances(), mature);
    rig.chain.reorg(101, vec![vec![]]);
    assert_eq!(rig.balances(), Balances::default(), "its block is gone");
}

/// The sums while a payment to the wallet and one from it come and go.
#[test]
fn the_sums_follow_the_transactions() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let pending = |amount| Balances {
        untrusted_pending: amount,
        ..Balances::default()
    };
    let paid = pay(1, &[(&s.a, 100), (&s.theirs, 7)]);
    rig.mempool(&[&paid]);
    assert_eq!(rig.balances(), pending(100));
    rig.drop_from_mempool(&paid);
    assert_eq!(rig.balances(), Balances::default());
    rig.chain.mine(vec![paid.clone()]);
    assert_eq!(rig.balances(), just_trusted(100));

    let sent = spend(&[(&paid, 0)], &[(&s.theirs, 60), (&s.change, 39)]);
    rig.mempool(&[&sent]);
    let at_depth =
        |depth, add_locked| rig.with(|ops| Ok(ops.balances(depth, true, add_locked))).trusted;
    assert_eq!((at_depth(0, false), at_depth(1, false), at_depth(1, true)), (39, 0, 0));
    rig.chain.lock_transaction(sent.clone());
    assert_eq!((at_depth(1, false), at_depth(1, true)), (0, 39));
    // It still spends the coin.
    let other = spend(&[(&paid, 0)], &[(&s.theirs, 50), (&s.change, 49)]);
    rig.drop_from_mempool(&sent);
    assert_eq!(rig.balances(), just_trusted(39), "locked, so it will confirm");
    rig.chain.mine(vec![other.clone()]);
    assert_eq!(rig.balances(), just_trusted(49), "the other one is conflicted");
    rig.chain.mine(vec![]);
    assert_eq!((at_depth(2, false), at_depth(3, false)), (49, 0));
    rig.check_file();

    // The coin is spent until both that spend it are gone. A locked one never is.
    rig.chain.reorg(2, vec![vec![]]);
    rig.drop_from_mempool(&other);
    rig.with(|ops| ops.abandon(&other.txid()));
    let refused = dashd_wallet_api::with_ops(&*rig.wallet, |ops| ops.abandon(&sent.txid()));
    assert!(refused.is_err());
    assert_eq!(rig.balances(), just_trusted(39));
}

/// A coin is spent until all that spend it are gone.
#[test]
fn a_coin_with_two_spenders() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let both = [1, 2].map(|fee| spend(&[(&paid, 0)], &[(&s.theirs, 100 - fee)]));
    for sent in &both {
        rig.mempool(&[sent]);
        rig.drop_from_mempool(sent);
    }
    for sent in &both {
        assert_eq!(rig.balances(), Balances::default());
        assert!(rig.with(|ops| Ok(ops.is_spent(&out(&paid, 0)))));
        rig.with(|ops| ops.abandon(&sent.txid()));
    }
    assert_eq!(rig.balances(), just_trusted(100));
    rig.check_file();
}

/// A locked coin is in the balance, and again apart.
// Core: wallet/receive.cpp:303-312
#[test]
fn locked_coins_are_also_counted_apart() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let watched = address(5);
    rig.apply(|state| {
        state.coins_mut().watched.insert(watched.clone(), None);
        Ok(())
    });
    let paid = pay(1, &[(&s.a, 100), (&s.b, 10), (&watched, 5), (&s.theirs, 1), (&s.a, 1_000)]);
    let mined = coinbase(&[(&s.a, 50)]);
    rig.chain.mine(vec![paid.clone(), mined.clone()]);
    let outside = pay(2, &[(&s.a, 7), (&watched, 3)]);
    let sent = spend(&[(&paid, 4)], &[(&s.theirs, 1_000)]);
    rig.mempool(&[&outside, &sent]);
    let unknown = OutPoint::new(TxHash::from([7; 32]), 0);
    let locks =
        [(&paid, 0), (&paid, 2), (&paid, 3), (&paid, 4), (&paid, 9), (&mined, 0), (&outside, 0)];
    for (tx, n) in locks {
        rig.lock(out(tx, n), false);
    }
    rig.lock(unknown, false);
    let balances = rig.balances();
    assert_eq!((balances.trusted, balances.trusted_locked), (110, 100));
    assert_eq!((balances.watchonly_trusted, balances.watchonly_trusted_locked), (5, 5));
    assert_eq!((balances.immature, balances.untrusted_pending), (50, 7));
    assert_eq!(balances.watchonly_untrusted_pending, 3);
    assert_eq!(
        rig.with(|ops| Ok(ops.balances(2, true, false))),
        Balances {
            trusted: 0,
            trusted_locked: 0,
            watchonly_trusted: 0,
            watchonly_trusted_locked: 0,
            ..balances
        }
    );
    // With its InstantSend lock the payment from outside is as good as confirmed, if asked.
    rig.chain.lock_transaction(outside);
    let at_depth_1 = |add_locked| {
        let balances = rig.with(|ops| Ok(ops.balances(1, true, add_locked)));
        (balances.trusted, balances.trusted_locked)
    };
    assert_eq!((at_depth_1(false), at_depth_1(true)), ((110, 100), (117, 107)));
}

/// `avoid_reuse`: an address that was spent from is not used again.
// Core: test/functional/wallet_avoidreuse.py
#[test]
fn a_reused_address_is_left_out() {
    for on in [false, true] {
        let mut rig = rig_with(
            Options::default(),
            CreateOptions {
                avoid_reuse: on,
                ..CreateOptions::default()
            },
        );
        let s = Scripts::new(&rig);
        let paid = pay(1, &[(&s.a, 100), (&s.b, 10)]);
        rig.chain.mine(vec![paid.clone()]);
        let sent = spend(&[(&paid, 0)], &[(&s.theirs, 90)]);
        rig.mempool(&[&sent]);
        let again = pay(2, &[(&s.a, 1_000)]);
        rig.chain.mine(vec![again.clone()]);
        rig = rig.reload();
        let used = |script: &Script| rig.with(|ops| Ok(ops.dest_data(script, "used")));
        assert_eq!((used(&s.a), used(&s.b)), (on.then(|| b"1".to_vec()), None));
        let left_out = if on {
            1_000
        } else {
            0
        };
        assert_eq!(rig.balances(), just_trusted(1_010 - left_out));
        let all = rig.with(|ops| Ok(ops.balances(0, false, false)));
        assert_eq!(all, just_trusted(1_010));
        rig.lock(out(&again, 0), false);
        assert_eq!(rig.balances().trusted_locked, 1_000 - left_out);
        rig.with(|ops| ops.unlock_all_coins());
        let filter = |avoid_reuse| CoinFilter {
            avoid_reuse,
            ..CoinFilter::default()
        };
        let txs = [&paid, &again];
        assert_eq!(rig.list(&txs, &filter(false)), [(0, 1), (1, 0)]);
        assert_eq!(
            rig.list(&txs, &filter(true)).len(),
            if on {
                1
            } else {
                2
            }
        );
        let reused = |tx, n| rig.with(|ops| Ok(ops.txo(&out(tx, n)))).expect("ours").reused;
        assert_eq!((reused(&again, 0), reused(&paid, 1)), (on, false));
        // The flag can go; the marks stay, and count for nothing.
        rig.with(|ops| ops.set_flag(flags::AVOID_REUSE, false));
        assert_eq!(rig.balances(), just_trusted(1_010));
        assert!(!rig.with(|ops| Ok(ops.txo(&out(&again, 0)))).expect("ours").reused);
        rig.check_file();
    }
}

#[test]
fn every_filter_of_the_coin_list() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let (known, unknown) = (vec![2; 33], address(5));
    let watched = Destination::PkHash(hash160(&known)).script();
    let solving = SolvingData {
        redeem_scripts: vec![],
        pubkeys: vec![PubKeyInfo {
            pubkey: known,
            origin: None,
        }],
    };
    rig.apply(|state| {
        state.coins_mut().watched.insert(watched.clone(), Some(solving));
        state.coins_mut().watched.insert(unknown.clone(), None);
        Ok(())
    });
    let old = pay(1, &[(&s.a, 100), (&s.theirs, 5), (&s.b, 200), (&s.a, 0), (&s.a, 300)]);
    rig.chain.mine(vec![old.clone()]);
    let sent = spend(&[(&old, 0)], &[(&s.change, 90)]);
    rig.chain.mine(vec![pay(3, &[(&s.theirs, 1)])]);
    let outside = pay(2, &[(&s.a, 1_000), (&watched, 7), (&unknown, 8)]);
    rig.mempool(&[&sent, &outside]);
    rig.lock(out(&old, 4), false);
    let txs = [&old, &sent, &outside];
    let default = CoinFilter::default();
    let list = |filter: CoinFilter| rig.list(&txs, &filter);
    assert_eq!(list(default.clone()), [(0, 2), (1, 0)]);
    type Case<'a> = (&'a str, CoinFilter, &'a [(usize, u32)]);
    // The coins of other scripts count.
    let of_script = |max_count| CoinFilter {
        min_depth: 2,
        min_amount: 0,
        scripts: Some(vec![s.a.clone()]),
        max_count,
        ..default.clone()
    };
    let cases: [Case<'_>; 15] = [
        (
            "unsafe",
            CoinFilter {
                only_safe: false,
                ..default.clone()
            },
            &[(0, 2), (1, 0), (2, 0)],
        ),
        (
            "depth 1",
            CoinFilter {
                min_depth: 1,
                ..default.clone()
            },
            &[(0, 2)],
        ),
        (
            "depth 2",
            CoinFilter {
                min_depth: 2,
                ..default.clone()
            },
            &[(0, 2)],
        ),
        (
            "depth 3",
            CoinFilter {
                min_depth: 3,
                ..default.clone()
            },
            &[],
        ),
        (
            "at most 1",
            CoinFilter {
                max_depth: 1,
                ..default.clone()
            },
            &[(1, 0)],
        ),
        (
            "from 90",
            CoinFilter {
                min_amount: 90,
                ..default.clone()
            },
            &[(0, 2), (1, 0)],
        ),
        (
            "from 91",
            CoinFilter {
                min_amount: 91,
                ..default.clone()
            },
            &[(0, 2)],
        ),
        (
            "from 0",
            CoinFilter {
                min_amount: 0,
                ..default.clone()
            },
            &[(0, 2), (0, 3), (1, 0)],
        ),
        (
            "to 199",
            CoinFilter {
                max_amount: 199,
                ..default.clone()
            },
            &[(1, 0)],
        ),
        (
            "to 200",
            CoinFilter {
                max_amount: 200,
                ..default.clone()
            },
            &[(0, 2), (1, 0)],
        ),
        (
            "locked",
            CoinFilter {
                include_locked: true,
                ..default.clone()
            },
            &[(0, 2), (0, 4), (1, 0)],
        ),
        (
            "scripts",
            CoinFilter {
                scripts: Some(vec![s.b.clone(), s.theirs.clone()]),
                ..default.clone()
            },
            &[(0, 2)],
        ),
        (
            "no script",
            CoinFilter {
                scripts: Some(vec![]),
                ..default.clone()
            },
            &[],
        ),
        ("a script and at most 1 coin", of_script(1), &[]),
        ("a script and at most 2 coins", of_script(2), &[(0, 3)]),
    ];
    for (name, filter, expected) in cases {
        assert_eq!(list(filter), expected, "{name}");
    }

    // Only a script that is known can be made spendable by somebody else.
    let watching = CoinFilter {
        only_safe: false,
        min_amount: 2,
        max_amount: 8,
        include_watch_only: true,
        ..default.clone()
    };
    assert_eq!(list(watching.clone()), [(2, 1)]);
    let all = CoinFilter {
        only_spendable: false,
        include_watch_only: false,
        ..watching
    };
    let coins = rig.with(|ops| Ok(ops.available_coins(&all)));
    let brief = |coin: &Coin| (coin.value, coin.spendable, coin.solvable, coin.input_bytes);
    let both = [(7, false, true, Some(147)), (8, false, false, None)];
    assert_eq!(coins.iter().map(brief).collect::<Vec<_>>(), both);

    // Both stop as soon as they have enough.
    let count = |filter: CoinFilter| rig.with(|ops| Ok(ops.available_coins(&filter).len()));
    let sum = |min_sum| CoinFilter {
        min_sum,
        ..default.clone()
    };
    assert_eq!((count(sum(1)), count(sum(290)), count(sum(1_000))), (1, 2, 2));
    let most = |max_count| CoinFilter {
        max_count,
        ..default.clone()
    };
    assert_eq!((count(most(0)), count(most(1)), count(most(2))), (2, 1, 2));
}

/// The sizes of inputs with a signature of 71 bytes, and with one of 72 as other signers make.
/// The coins of addresses are listed first.
// Core: wallet/spend.cpp:37, :134, script/sign.cpp DummySignatureCreator
#[test]
fn how_large_an_input_gets() {
    let rig = rig();
    let key = |first, len| {
        let mut key = vec![first; len];
        key[1] = 7;
        key
    };
    let (short, long) = (key(2, 33), key(4, 65));
    let push = |key: &[u8]| [&[key.len() as u8], key].concat();
    let multisig = |needed: u8, keys: &[&[u8]]| {
        let pushed = keys.iter().flat_map(|key| push(key));
        [0x50 + needed].into_iter().chain(pushed).chain([0x50 + keys.len() as u8, 0xae]).collect()
    };
    let redeem: Script = multisig(2, &[&short, &key(3, 33), &key(2, 33)]);
    let nested = Destination::PkHash(hash160(&short)).script();
    let scripts: [(Script, Option<[u32; 2]>); 8] = [
        ([push(&short), vec![0xac]].concat(), Some([113, 114])),
        (Destination::PkHash(hash160(&short)).script(), Some([147, 148])),
        // The script's length takes three bytes from 253 on.
        (Destination::ScriptHash(hash160(&redeem)).script(), Some([293, 297])),
        (Destination::ScriptHash([5; 20]).script(), None),
        (multisig(1, &[&short, &key(3, 33)]), Some([114, 115])),
        (Destination::PkHash(hash160(&long)).script(), Some([179, 180])),
        (Destination::ScriptHash(hash160(&nested)).script(), Some([173, 174])),
        (vec![0x51], None),
    ];
    let public = |pubkey: &Vec<u8>| PubKeyInfo {
        pubkey: pubkey.clone(),
        origin: None,
    };
    let solving = SolvingData {
        redeem_scripts: vec![redeem, nested],
        pubkeys: vec![public(&short), public(&long)],
    };
    rig.apply(|state| {
        for (script, _) in &scripts {
            state.coins_mut().watched.insert(script.clone(), Some(solving.clone()));
        }
        Ok(())
    });
    let outputs: Vec<(&[u8], i64)> = scripts.iter().map(|(script, _)| (&script[..], 1)).collect();
    let paid = pay(1, &outputs);
    rig.chain.mine(vec![paid.clone()]);
    for (at, include_watch_only) in [false, true].into_iter().enumerate() {
        let list = |of: Option<Script>| {
            let filter = CoinFilter {
                only_spendable: false,
                include_watch_only,
                scripts: of.map(|script| vec![script]),
                ..CoinFilter::default()
            };
            let coins = rig.with(|ops| Ok(ops.available_coins(&filter)));
            coins.iter().map(|coin| (coin.outpoint.index(), coin.input_bytes)).collect::<Vec<_>>()
        };
        let expected = [1, 3, 5, 6, 0, 2, 4, 7].map(|n: u32| {
            let sizes = scripts[n as usize].1;
            (n, sizes.map(|sizes| sizes[at]))
        });
        assert_eq!(list(None), expected);
        // An address stands for its key's own script too.
        assert_eq!(list(Some(scripts[1].0.clone())), [expected[0], expected[4]]);
    }
    let own = |n| rig.with(|ops| Ok(ops.txo(&out(&paid, n)))).and_then(|coin| coin.input_bytes);
    assert_eq!((own(2), own(3)), (Some(293), None));
}

#[test]
fn every_type_of_coin() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let [large, .., small] = STANDARD_DENOMINATIONS;
    let (least, most) = (COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT);
    let values = [large, small, least - 1, least, most, most + 1, 1_000 * COIN, 4_000 * COIN];
    let outputs = values.map(|value| (&s.a[..], value));
    let paid = pay(1, &outputs);
    rig.chain.mine(vec![paid.clone()]);
    let of = |coin_type| {
        let filter = CoinFilter {
            coin_type,
            ..CoinFilter::default()
        };
        let coins = rig.list(&[&paid], &filter);
        coins.into_iter().map(|(_, n)| values[n as usize]).collect::<Vec<_>>()
    };
    assert_eq!(of(CoinType::All), values);
    assert!(of(CoinType::OnlyFullyMixed).is_empty());
    assert_eq!(of(CoinType::OnlyReadyToMix), [large, small]);
    assert_eq!(of(CoinType::OnlyNonDenominated), [least - 1, most + 1, 1_000 * COIN, 4_000 * COIN]);
    assert_eq!(of(CoinType::OnlyMasternodeCollateral), [1_000 * COIN, 4_000 * COIN]);
    assert_eq!(of(CoinType::OnlyCoinJoinCollateral), [least, most]);
}

#[test]
fn what_a_coin_says_of_itself() {
    let rig = rig_with(Options::default(), CreateOptions::default());
    let script = rig.with(|ops| ops.new_destination("", None));
    rig.chain.set_time(5_000);
    let paid = pay(1, &[(&address(9), 1), (&script, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let sent = spend(&[(&paid, 1)], &[(&script, 90)]);
    rig.chain.set_time(6_000);
    rig.mempool(&[&sent]);
    let coin = |tx: &TxRef, n| rig.with(|ops| Ok(ops.txo(&out(tx, n))));
    let expected = Coin {
        outpoint: out(&sent, 0),
        value: 90,
        script,
        depth: 0,
        spendable: true,
        solvable: true,
        safe: true,
        from_me: true,
        coinbase: false,
        time: 6_000,
        reused: false,
        coinjoin_rounds: -2,
        // 40 for the outpoint and the sequence, a length, then a signature of 71 bytes and a key
        // of 33 with a length each.
        input_bytes: Some(147),
    };
    assert_eq!(coin(&sent, 0), Some(expected.clone()));
    let listed = rig.with(|ops| Ok(ops.available_coins(&CoinFilter::default())));
    assert_eq!(listed, [expected]);
    // A spent one, one of somebody else, one that is not there, and an unknown transaction.
    let spent = coin(&paid, 1).expect("ours");
    assert_eq!((spent.value, spent.depth, spent.from_me, spent.time), (100, 1, false, 5_000));
    assert_eq!((coin(&paid, 0), coin(&paid, 2), coin(&pay(7, &[]), 0)), (None, None, None));
}

/// What `gettransaction` and `listtransactions` say of a transaction.
// Core: wallet/receive.cpp:195-255
#[test]
fn the_amounts_of_a_transaction() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let amounts = |tx: &TxRef, include_change| {
        let entry = rig.entry(tx).expect("is in the wallet");
        let all = IsMine::SPENDABLE | IsMine::WATCH_ONLY;
        let amounts = rig.with(|ops| Ok(ops.amounts(&entry, all, include_change)));
        let brief = |entries: Vec<dashd_wallet_api::OutputEntry>| {
            entries.into_iter().map(|entry| (entry.vout, entry.amount)).collect::<Vec<_>>()
        };
        (brief(amounts.received), brief(amounts.sent), amounts.fee)
    };
    let paid = pay(1, &[(&s.theirs, 1), (&s.a, 100), (&s.b, 50)]);
    rig.mempool(&[&paid]);
    assert_eq!(amounts(&paid, false), (vec![(1, 100), (2, 50)], vec![], 0));
    let data = [0x6a, 1, 1];
    let bare = [0x51];
    let sent = spend(&[(&paid, 1)], &[(&s.theirs, 60), (&s.change, 30), (&data, 0), (&bare, 1)]);
    rig.mempool(&[&sent]);
    let out = vec![(0, 60), (2, 0), (3, 1)];
    assert_eq!(amounts(&sent, false), (vec![], out, 9));
    let out = vec![(0, 60), (1, 30), (2, 0), (3, 1)];
    assert_eq!(amounts(&sent, true), (vec![(1, 30)], out, 9));
    let to_self = spend(&[(&sent, 1)], &[(&s.b, 29)]);
    rig.mempool(&[&to_self]);
    assert_eq!(amounts(&to_self, false), (vec![(0, 29)], vec![(0, 29)], 1));
    // With inputs of others, Core's fee is not one.
    let shared = spend(&[(&paid, 2), (&pay(7, &[]), 0)], &[(&s.theirs, 500)]);
    rig.mempool(&[&shared]);
    assert_eq!(amounts(&shared, false), (vec![], vec![(0, 500)], -450));
}

/// Addresses that were spent together, or with change, are one group.
// Core: wallet/receive.cpp:349-480
#[test]
fn addresses_group_by_what_was_spent_together() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let more =
        rig.with(|ops| (0..4).map(|_| ops.new_destination("", None)).collect::<Result<Vec<_>>>());
    let [c, d, e, f] = &more[..] else {
        unreachable!()
    };
    let groups = || {
        let groups = rig.with(|ops| Ok(ops.address_groupings()));
        assert!(groups.is_sorted() && groups.iter().all(|group| group.is_sorted()));
        groups.into_iter().map(BTreeSet::from_iter).collect::<BTreeSet<_>>()
    };
    let group = |scripts: &[&Script]| {
        scripts.iter().map(|script| (*script).clone()).collect::<BTreeSet<_>>()
    };
    assert!(groups().is_empty());

    let paid = pay(1, &[(&s.a, 1), (&s.b, 2), (c, 4), (d, 8), (e, 16), (&s.theirs, 32)]);
    rig.chain.mine(vec![paid.clone()]);
    let single = [&s.a, &s.b, c, d, e];
    assert_eq!(groups(), BTreeSet::from(single.map(|script| group(&[script]))));
    let first = spend(&[(&paid, 0), (&paid, 1)], &[(&s.change, 1), (&s.theirs, 1), (e, 1)]);
    rig.mempool(&[&first]);
    assert_eq!(
        groups(),
        BTreeSet::from([group(&[&s.a, &s.b, &s.change]), group(&[c]), group(&[d]), group(&[e])])
    );
    let second = spend(&[(&paid, 2), (&paid, 3)], &[(&s.theirs, 1)]);
    rig.mempool(&[&second]);
    let joined = group(&[&s.a, &s.b, &s.change]);
    assert_eq!(groups(), BTreeSet::from([joined, group(&[c, d]), group(&[e])]));
    let third = spend(&[(&first, 0), (&paid, 4)], &[(f, 1)]);
    let fourth = spend(&[(&first, 2), (&pay(7, &[(c, 1)]), 0)], &[(&s.theirs, 1)]);
    rig.mempool(&[&third, &fourth]);
    let joined = group(&[&s.a, &s.b, &s.change, e]);
    assert_eq!(groups(), BTreeSet::from([joined, group(&[c, d]), group(&[f])]));

    // One that was emptied is there with nothing, and a payment from outside waits for a block.
    let outside = pay(2, &[(c, 1_000)]);
    rig.mempool(&[&outside]);
    let balances = rig.with(|ops| Ok(ops.address_balances()));
    let expected = [(&s.a, 0), (&s.b, 0), (&s.change, 0), (c, 0), (d, 0), (e, 0), (f, 1)];
    assert!(balances.is_sorted());
    let balances: BTreeMap<_, _> = balances.into_iter().collect();
    assert_eq!(balances, expected.map(|(script, value)| (script.clone(), value)).into());
}

/// How often a coin was mixed, and what is left to mix.
// Core: wallet/coinjoin.cpp:362-470, :522
#[test]
fn mixed_coins() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let [.., small] = STANDARD_DENOMINATIONS;
    let rounds = |tx: &TxRef, n| rig.with(|ops| Ok(ops.coinjoin_rounds(&out(tx, n))));
    // Below Core's greatest number of rounds with the random ones.
    const MOST: i32 = 16 + 3;
    let paid = pay(1, &[(&s.a, COIN), (&s.b, COLLATERAL_AMOUNT)]);
    rig.chain.mine(vec![paid.clone()]);
    assert_eq!((rounds(&pay(7, &[]), 0), rounds(&paid, 0), rounds(&paid, 1)), (-1, -2, -3));
    assert_eq!(rounds(&paid, 2), -4);
    // Denominations are made, then each is mixed with those of others.
    let made = spend(&[(&paid, 0)], &[(&s.a, small), (&s.b, small), (&s.change, COIN / 2)]);
    rig.chain.mine(vec![made.clone()]);
    assert_eq!((rounds(&made, 0), rounds(&made, 2)), (0, -2));
    let mut mixed = vec![made.clone()];
    for n in 0..25 {
        let last = mixed.last().expect("the first");
        let others = pay(100 + n, &[(&s.theirs, small)]);
        let outputs: &[(&[u8], i64)] = &[(&s.a, small), (&s.theirs, small)];
        mixed.push(spend(&[(last, 0), (&others, 0)], outputs));
        rig.chain.mine(vec![mixed.last().expect("this one").clone()]);
    }
    for (n, tx) in mixed.iter().enumerate() {
        assert_eq!(rounds(tx, 0), (n as i32).min(MOST), "after {n} rounds");
    }

    let last = mixed.last().expect("the last");
    let fully = |tx| rig.with(|ops| Ok(ops.is_fully_mixed(&out(tx, 0))));
    assert!(fully(last) && !fully(&mixed[3]));
    // Between the two limits the salt decides.
    let with_salt = |salt| {
        rig.with(|ops| ops.set_coinjoin_salt([salt; 32]));
        assert_eq!(rig.with(|ops| Ok(ops.coinjoin_salt())), [salt; 32]);
        fully(&mixed[5])
    };
    let decided: Vec<bool> = (1..20).map(with_salt).collect();
    assert!(decided.contains(&true) && decided.contains(&false));

    let state = |rig: &Rig| {
        let balances = rig.balances();
        (balances.coinjoin, balances.denominated_trusted)
    };
    assert_eq!(state(&rig), (small, 2 * small));
    let of = |coin_type| CoinFilter {
        coin_type,
        ..CoinFilter::default()
    };
    let txs = [&made, last];
    assert_eq!(rig.list(&txs, &of(CoinType::OnlyFullyMixed)), [(1, 0)]);
    assert_eq!(rig.list(&txs, &of(CoinType::OnlyReadyToMix)), [(0, 1)]);
    let mixable = |a, b| rig.with(|ops| Ok(ops.anonymizable_balance(a, b)));
    // One denominated coin of its address, and the change, but not the collateral.
    assert_eq!((mixable(false, false), mixable(true, false)), (small + COIN / 2, COIN / 2));

    // More rounds from one call to the next, as `setcoinjoinrounds` does.
    rig.rules(|rules| rules.coinjoin_rounds.store(15, Ordering::Relaxed));
    assert_eq!((rounds(last, 0), fully(last)), (MOST, true));
    rig.rules(|rules| rules.coinjoin_rounds.store(MOST + 1, Ordering::Relaxed));
    assert_eq!((rounds(last, 0), fully(last), state(&rig)), (MOST, false, (0, 2 * small)));
    rig.rules(|rules| rules.coinjoin_enabled = false);
    assert_eq!((state(&rig), mixable(false, false)), ((0, 0), 0));
}

/// As in Core, "pending" are only the ones that are trusted before a block has them.
// Core: wallet/coinjoin.cpp:626-680
#[test]
fn denominated_sums_by_state() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let [.., small] = STANDARD_DENOMINATIONS;
    let sums = || {
        let balances = rig.balances();
        (balances.denominated_trusted, balances.denominated_untrusted_pending)
    };
    let mixable = || rig.with(|ops| Ok(ops.anonymizable_balance(false, false)));
    let outside = pay(1, &[(&s.a, small)]);
    rig.mempool(&[&outside]);
    assert_eq!((rig.trusted(&outside), sums(), mixable()), (false, (small, 0), small));
    let paid = pay(2, &[(&s.b, COLLATERAL_AMOUNT)]);
    rig.chain.mine(vec![paid.clone()]);
    let made = spend(&[(&paid, 0)], &[(&s.change, small)]);
    rig.mempool(&[&made]);
    assert_eq!((sums(), mixable()), ((small, small), 2 * small));
    rig.drop_from_mempool(&outside);
    assert_eq!((sums(), mixable()), ((0, small), small), "it may never confirm");
    rig.chain.mine(vec![made]);
    assert_eq!(sums(), (small, 0));
}

/// Which coins `anonymizable_balance` counts, by address.
#[test]
fn what_is_left_to_mix() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let c = rig.with(|ops| ops.new_destination("", None));
    let [.., small] = STANDARD_DENOMINATIONS;
    let least = small + COLLATERAL_AMOUNT;
    let mixable = |a, b| rig.with(|ops| Ok(ops.anonymizable_balance(a, b)));
    // Together they are enough, alone they are not. A tiny one does not count at all.
    let paid = pay(1, &[(&s.a, least - 50_000), (&s.a, 50_000), (&s.b, least - 1), (&c, small)]);
    rig.mempool(&[&paid]);
    assert_eq!((mixable(false, false), mixable(false, true)), (least + small, 0));
    rig.chain.mine(vec![paid.clone()]);
    assert_eq!((mixable(false, true), mixable(true, true)), (least + small, least));
    rig.lock(out(&paid, 1), false);
    assert_eq!(mixable(false, true), small);
    rig.with(|ops| ops.unlock_all_coins());
    let tiny = pay(2, &[(&s.b, 1)]);
    rig.chain.mine(vec![tiny]);
    assert_eq!(mixable(true, true), least);
    let sent = spend(&[(&paid, 0)], &[(&s.theirs, 1)]);
    rig.mempool(&[&sent]);
    assert_eq!(mixable(true, true), 0);
}

/// Every wallet has a salt, a new one for each, and a load makes the one that is missing.
// Core: wallet/wallet.cpp:2579-2587
#[test]
fn a_wallet_keeps_its_salt() {
    let mut rig = rig();
    let salt = |rig: &Rig| rig.with(|ops| Ok(ops.coinjoin_salt()));
    let first = salt(&rig);
    assert_ne!(first, [0; 32]);
    let other = super::create_keyed(&rig.service, "other");
    assert_ne!(dashd_wallet_api::with_ops(&*other, |ops| Ok(ops.coinjoin_salt())), Ok(first));
    rig = rig.reload();
    assert_eq!(salt(&rig), first);
    // It has one way in, and a call that fails takes it back.
    let table = ExtTable("cj_salt");
    let failed = dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
        assert_eq!(ops.ext_get(table, table.0.as_bytes()), Ok(Some(first.to_vec())));
        assert!(ops.ext_put(table, table.0.as_bytes(), &[1]).is_err());
        assert!(ops.ext_delete(table, table.0.as_bytes()).is_err());
        ops.set_coinjoin_salt([1; 32])?;
        assert_eq!(ops.coinjoin_salt(), [1; 32]);
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err());
    assert_eq!(salt(&rig), first);
    rig.with(|ops| ops.set_coinjoin_salt([0; 32]));
    rig = rig.reload();
    let made = salt(&rig);
    assert!(made != [0; 32] && made != first);
    rig.check_file();
}

/// `importprunedfunds`.
// Core: wallet/rpc/backup.cpp:306-373
#[test]
fn pruned_funds_can_be_imported() {
    let rig = rig();
    let s = Scripts::new(&rig);
    let block = rig.chain.mine(vec![]);
    rig.chain.mine(vec![]);
    let paid = pay(1, &[(&s.a, 100)]);
    let import = |tx: &TxRef, block: BlockKey| -> Result<()> {
        rig.wallet.sync_with_chain().expect("syncs");
        dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
            ops.import_pruned_funds(tx.clone(), block, 3)
        })
    };
    let refused = |tx, block, text: &str| {
        let error = import(tx, block).expect_err("is refused");
        assert_eq!(error, WalletError::InvalidAddressOrKey(text.into()));
    };
    let theirs = pay(2, &[(&s.theirs, 1)]);
    refused(&theirs, block, "No addresses in wallet correspond to included transaction");
    let stale = rig.chain.mine(vec![]);
    rig.chain.reorg(1, vec![vec![]]);
    let unknown = BlockKey {
        hash: BlockHash::from([7; 32]),
        ..block
    };
    for tx in [&paid, &theirs] {
        refused(tx, stale, "Block not found in chain");
        refused(tx, unknown, "Block not found in chain");
    }
    // The chain has a block that the wallet has not seen.
    let ahead = dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
        ops.import_pruned_funds(paid.clone(), rig.chain.mine(vec![]), 3)
    });
    assert_eq!(ahead, Err(WalletError::InvalidAddressOrKey("Block not found in chain".into())));
    rig.chain.reorg(1, vec![]);
    let before = {
        rig.wallet.sync_with_chain().expect("syncs");
        state(&*rig.wallet)
    };
    let failed = dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
        ops.import_pruned_funds(paid.clone(), block, 3)?;
        assert_eq!(ops.tx_count(), 1);
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err());
    assert_eq!((state(&*rig.wallet), rig.balances()), (before, Balances::default()));
    rig.mempool(&[&paid]);
    assert_eq!(rig.balances().untrusted_pending, 100);
    rig.drop_from_mempool(&paid);
    // The chain knows the height better.
    let elsewhere = BlockKey {
        height: block.height + 5,
        ..block
    };
    for block in [elsewhere, block] {
        import(&paid, block).expect("imports");
        assert_eq!((rig.balances(), rig.depth(&paid)), (just_trusted(100), 3));
    }
    let state = rig.entry(&paid).expect("is in the wallet").state;
    let expected = TxState::Confirmed {
        block: block.hash,
        height: block.height,
        pos: 3,
    };
    assert_eq!((state, rig.with(|ops| Ok(ops.tx_count()))), (expected, 1));
    rig.check_file();
}

/// `removeprunedfunds`.
// Core: wallet/wallet.cpp:2601
#[test]
fn transactions_can_be_removed() {
    let mut rig = rig();
    let s = Scripts::new(&rig);
    let paid = pay(1, &[(&s.a, 100)]);
    let other = pay(2, &[(&s.b, 10)]);
    rig.chain.mine(vec![paid.clone(), other.clone()]);
    let sent = spend(&[(&paid, 0)], &[(&s.change, 90)]);
    rig.chain.mine(vec![sent.clone()]);
    drop(rig.heard(&sent));
    let before = state(&*rig.wallet);
    let failed = dashd_wallet_api::with_ops(&*rig.wallet, |ops| {
        ops.remove_txs(&[sent.txid(), paid.txid()])?;
        Err::<(), _>(WalletError::Misc("the closure's own error".into()))
    });
    assert!(failed.is_err());
    assert_eq!(state(&*rig.wallet), before);

    let unknown = TxHash::from([7; 32]);
    let remove = |rig: &Rig, txids: &[TxHash]| rig.with(|ops| ops.remove_txs(txids));
    assert_eq!(remove(&rig, &[unknown]), []);
    assert_eq!(remove(&rig, &[sent.txid(), unknown, sent.txid()]), [sent.txid()]);
    assert_eq!(rig.heard(&sent), ["deleted confirmed 2/0"]);
    assert!(!rig.with(|ops| Ok(ops.is_spent(&out(&paid, 0)))));
    // As in Core, the coin is not in the set of unspent outputs before the next load.
    assert_eq!(rig.balances(), just_trusted(10));
    rig = rig.reload();
    assert_eq!(rig.balances(), just_trusted(110));
    rig.check_file();
    let mut both = [paid.txid(), other.txid()];
    both.sort_unstable();
    assert_eq!(remove(&rig, &both), both);
    assert_eq!(rig.balances(), Balances::default());
    rig.check_file();
    // The positions go on from what was there.
    rig.chain.mine(vec![pay(3, &[(&s.a, 1)])]);
    rig.with(|ops: &mut dyn WalletOps| {
        ops.txs_ordered(&mut |tx| {
            assert_eq!(tx.order_pos, 3);
            true
        });
        Ok(())
    });
}

/// How long the sums and the list take. `COINS_CALLS` names the ones that run, so that
/// `perf stat -e instructions:u` can tell them apart from the wallet's making.
#[test]
#[ignore = "a measurement"]
fn a_hundred_thousand_coins() {
    let rig = rig_with(Options::default(), CreateOptions::default());
    let scripts: Vec<Script> =
        (0..3).map(|_| rig.with(|ops| ops.new_destination("", None))).collect();
    let mut last = None;
    rig.apply(|state| {
        for n in 0..50_000_u32 {
            let from = OutPoint::new(TxHash::from([7; 32]), n);
            let script = &scripts[n as usize % 3];
            let inputs = vec![TxIn::new(from, Vec::new().into(), u32::MAX)];
            let outputs = [n, n + 1].map(|v| TxOut::from_duffs(v.into(), script.clone().into()));
            let tx = Transaction::new(2, TxType::Spend, inputs, outputs.to_vec(), 0, vec![]);
            let tx = Arc::new(Tx::new(tx));
            state.add(&tx, Seen::Mempool, None)?;
            last = Some(tx);
        }
        Ok(())
    });
    let block = rig.chain.mine(vec![last.expect("the last")]);
    let calls = std::env::var("COINS_CALLS").ok();
    let clock = |name: &str, f: &dyn Fn(&dyn WalletOps) -> usize| {
        if calls.as_ref().is_some_and(|calls| calls != name) {
            return;
        }
        let start = std::time::Instant::now();
        let n = rig.with(|ops| Ok(f(ops)));
        println!("{name}: {n} in {:?}", start.elapsed());
    };
    let every = CoinFilter {
        only_safe: false,
        min_amount: 0,
        ..CoinFilter::default()
    };
    println!("at {}", block.height);
    for _ in 0..2 {
        clock("balances", &|ops| ops.balances(0, true, false).untrusted_pending as usize);
        clock("anonymizable", &|ops| ops.anonymizable_balance(false, false) as usize);
        clock("coins", &|ops| ops.available_coins(&every).len());
        clock("balances of addresses", &|ops| ops.address_balances().len());
        clock("groups", &|ops| ops.address_groupings().len());
    }
}
