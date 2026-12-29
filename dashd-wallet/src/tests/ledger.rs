//! The wallet's transactions through the chain's events (WL2 design §15.1), and what Core does on
//! purpose (§16.2).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, Transaction, Tx, TxHash, TxIn, TxOut, TxType};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressPurpose, BlockInfo, BlockKey, ChangeType, CoinFilter, CreateOptions, IsMine,
    MEMPOOL_EXPIRY, MempoolRemovalReason, Pool, Script, Subscription, TxNotice, TxState, Wallet,
    WalletChain, WalletError, WalletListener, WalletLoader as _, WalletOps, WalletTx, with_ops,
};
use tempfile::TempDir;

use super::{KEYPOOL, ahead, create_keyed, load, service_with, state, with_options};
use crate::ledger::Seen;
use crate::{Options, Result, WalletService, lock};

/// The first receive and change addresses of a wallet with the seed of [`hd`](super::hd), from
/// `contrib/node/wl2a-keystore/dashd.json`, and one of somebody else.
pub(super) const OURS: &[u8] = b"\x76\xa9\x14\x07\x44\xc9\x8e\x75\xb3\x77\xb1\xcd\
    \x8d\xf7\xff\xfd\x0e\x64\xda\x68\x21\xd3\xa7\x88\xac";
pub(super) const CHANGE: &[u8] = b"\x76\xa9\x14\x49\x50\xf3\x14\xe5\x65\x31\xf4\xab\
    \x03\x2e\x29\x1d\xc9\x41\x7c\x9a\x43\xf0\x2a\x88\xac";
pub(super) const THEIRS: &[u8] = b"theirs";

const INACTIVE: TxState = TxState::Inactive {
    abandoned: false,
};
const ABANDONED: TxState = TxState::Inactive {
    abandoned: true,
};

pub(super) fn tx(inputs: Vec<TxIn>, outputs: &[(&[u8], i64)]) -> TxRef {
    let outputs =
        outputs.iter().map(|(script, value)| TxOut::from_duffs(*value, script.to_vec().into()));
    let tx = Transaction::new(2, TxType::Spend, inputs, outputs.collect(), 0, vec![]);
    Arc::new(Tx::new(tx))
}

/// Spends outputs of other transactions.
pub(super) fn spend(inputs: &[(&TxRef, u32)], outputs: &[(&[u8], i64)]) -> TxRef {
    signed(inputs, b"", outputs)
}

fn signed(inputs: &[(&TxRef, u32)], sig: &[u8], outputs: &[(&[u8], i64)]) -> TxRef {
    let input = |(tx, n): &(&TxRef, u32)| {
        TxIn::new(OutPoint::new(tx.txid(), *n), sig.to_vec().into(), 0xffff_ffff)
    };
    tx(inputs.iter().map(input).collect(), outputs)
}

/// Pays from outside of the wallet; `n` tells apart two that pay the same.
pub(super) fn pay(n: u8, outputs: &[(&[u8], i64)]) -> TxRef {
    let outside = OutPoint::new(TxHash::from([n; 32]), 0);
    tx(vec![TxIn::new(outside, Vec::new().into(), 0xffff_ffff)], outputs)
}

pub(super) fn coinbase(outputs: &[(&[u8], i64)]) -> TxRef {
    let null = OutPoint::new(TxHash::default(), u32::MAX);
    tx(vec![TxIn::new(null, vec![1, 1].into(), 0xffff_ffff)], outputs)
}

/// What the chain tells of a block.
pub(super) fn info(chain: &FakeChain, hash: &dash_consensus::primitives::BlockHash) -> BlockInfo {
    let meta = chain.find_block(hash).expect("a block");
    let data = chain.read_block(hash).expect("reads").expect("a block");
    let prev = chain.find_ancestor_by_height(hash, meta.key.height - 1).expect("a parent");
    BlockInfo {
        key: meta.key,
        prev: prev.hash,
        time: meta.time,
        max_time: meta.max_time,
        data,
    }
}

/// The notices about transactions, and the labels.
#[derive(Default)]
pub(super) struct Heard(Mutex<Vec<(TxHash, String)>>);

impl Heard {
    fn note(&self, txid: &TxHash, text: String) {
        lock(&self.0).push((*txid, text));
    }
}

pub(super) fn brief(state: &TxState) -> String {
    match *state {
        TxState::Confirmed {
            height,
            pos,
            ..
        } => format!("confirmed {height}/{pos}"),
        TxState::InMempool => "mempool".into(),
        TxState::Conflicted {
            height,
            ..
        } => format!("conflicted {height}"),
        INACTIVE => "inactive".into(),
        ABANDONED => "abandoned".into(),
    }
}

impl WalletListener for Heard {
    fn transaction_changed(&self, _: &str, notice: &TxNotice) {
        let change = match notice.change {
            ChangeType::New => "new",
            ChangeType::Updated => "updated",
            ChangeType::Deleted => "deleted",
        };
        self.note(&notice.txid, format!("{change} {}", brief(&notice.state)));
    }

    fn transaction_added(&self, _: &str, txid: &TxHash, block: Option<&BlockKey>) {
        self.note(txid, format!("added {:?}", block.map(|block| block.height)));
    }

    fn instant_lock_received(&self, _: &str, txid: &TxHash) {
        self.note(txid, "locked".into());
    }
}

pub(super) struct Rig {
    pub(super) chain: Arc<FakeChain>,
    pub(super) service: Arc<WalletService>,
    pub(super) wallet: Arc<dyn Wallet>,
    pub(super) heard: Arc<Heard>,
    pub(super) _subscription: Subscription,
    pub(super) dir: TempDir,
}

pub(super) fn rig() -> Rig {
    rig_with(Options::default(), CreateOptions::default())
}

pub(super) fn rig_with(options: Options, create: CreateOptions) -> Rig {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let service = WalletService::new(with_options(dir.path(), options), chain.clone());
    let wallet = service.create("w", create).expect("creates").wallet;
    let heard = Arc::new(Heard::default());
    Rig {
        chain,
        _subscription: wallet.subscribe(heard.clone()),
        service,
        wallet,
        heard,
        dir,
    }
}

impl Rig {
    pub(super) fn with<T>(&self, f: impl FnOnce(&mut dyn WalletOps) -> Result<T>) -> T {
        self.wallet.sync_with_chain().expect("syncs");
        with_ops(&*self.wallet, f).expect("works")
    }

    /// Applies something as an event does.
    pub(super) fn apply<T>(
        &self,
        f: impl FnOnce(&mut crate::state::WalletState) -> Result<T>,
    ) -> T {
        self.service.loaded("w").locked(|ops| ops.state.write(f)).expect("writes")
    }

    pub(super) fn entry(&self, tx: &TxRef) -> Option<WalletTx> {
        self.with(|ops| Ok(ops.tx(&tx.txid())))
    }

    pub(super) fn state(&self, tx: &TxRef) -> TxState {
        self.entry(tx).expect("is in the wallet").state
    }

    pub(super) fn brief(&self, tx: &TxRef) -> String {
        brief(&self.state(tx))
    }

    pub(super) fn depth(&self, tx: &TxRef) -> i32 {
        let entry = self.entry(tx).expect("is in the wallet");
        self.with(|ops| Ok(ops.depth(&entry)))
    }

    /// The outputs that the wallet can spend, as a transaction of `txs` and an index.
    pub(super) fn unspent(&self, txs: &[&TxRef]) -> Vec<(usize, u32)> {
        let mut unspent = Vec::new();
        self.with(|ops| {
            ops.unspent_outpoints(&mut |tx, n| {
                let at = txs.iter().position(|other| other.txid() == tx.txid());
                unspent.push((at.expect("a known transaction"), n));
            });
            Ok(())
        });
        unspent.sort_unstable();
        unspent
    }

    /// What was said of `tx` since the last call, and forgets the rest.
    pub(super) fn heard(&self, tx: &TxRef) -> Vec<String> {
        self.wallet.sync_with_chain().expect("syncs");
        let heard = std::mem::take(&mut *lock(&self.heard.0)).into_iter();
        heard.filter(|(txid, _)| *txid == tx.txid()).map(|(_, text)| text).collect()
    }

    pub(super) fn commit(&self, tx: &TxRef) {
        let txid = self.with(|ops| ops.commit_transaction(tx.clone(), BTreeMap::new(), vec![]));
        assert_eq!(txid, tx.txid());
    }

    /// Another service finds in a copy of the file what the wallet has in memory.
    pub(super) fn check_file(&self) {
        let events = self.service.notifications_for("w").expect("is loaded");
        events.chain_state_flushed(&[]);
        self.wallet.sync_with_chain().expect("syncs");
        let copy = tempfile::tempdir().expect("a directory under TMPDIR");
        fs::create_dir(copy.path().join("w")).expect("creates");
        fs::copy(self.dir.path().join("w/wallet.dat"), copy.path().join("w/wallet.dat"))
            .expect("copies");
        self.chain.refuse_broadcasts(Some("not from the copy"));
        let service = service_with(copy.path(), self.chain.clone());
        let (loaded, live) = (state(&*load(&service, "w")), state(&*self.wallet));
        let keys = loaded.keys().chain(live.keys());
        let differs: Vec<_> = keys
            .filter(|key| loaded.get(*key) != live.get(*key))
            .map(|key| (key, loaded.get(key), live.get(key)))
            .collect();
        assert!(differs.is_empty(), "loaded and live: {differs:#?}");
        self.chain.refuse_broadcasts(None);
    }
}

/// A payment to the wallet and one from it, from the mempool to a block and back.
#[test]
fn a_payment_comes_and_goes() {
    let rig = rig();
    let others = pay(9, &[(THEIRS, 1)]);
    let paid = pay(1, &[(THEIRS, 5), (OURS, 100)]);
    let sent = spend(&[(&paid, 1)], &[(THEIRS, 60), (CHANGE, 39)]);
    let all = [&paid, &sent];
    rig.chain.add_to_mempool(others.clone());
    rig.chain.add_to_mempool(paid.clone());
    assert!(rig.entry(&others).is_none());
    assert_eq!(rig.heard(&paid), ["new mempool", "added None"]);
    assert_eq!((rig.depth(&paid), rig.unspent(&all)), (0, vec![(0, 1)]));
    rig.check_file();

    rig.chain.mine(vec![others.clone(), paid.clone()]);
    assert_eq!(rig.heard(&paid), ["updated confirmed 1/1", "added Some(1)"]);
    rig.chain.add_to_mempool(sent.clone());
    assert_eq!(rig.heard(&sent), ["new mempool", "added None"]);
    assert_eq!(rig.unspent(&all), [(1, 1)]);
    rig.check_file();
    let (ours, all_mine) = (IsMine::SPENDABLE, IsMine::SPENDABLE | IsMine::WATCH_ONLY);
    let (paid_entry, sent_entry) = (rig.entry(&paid).unwrap(), rig.entry(&sent).unwrap());
    rig.with(|ops| {
        assert_eq!((ops.debit(&paid_entry, ours), ops.credit(&paid_entry, ours)), (0, 100));
        assert_eq!((ops.debit(&sent_entry, ours), ops.credit(&sent_entry, all_mine)), (100, 39));
        assert_eq!((ops.debit(&sent_entry, IsMine::WATCH_ONLY), ops.tx_count()), (0, 2));
        assert!(ops.is_from_me(&sent_entry, ours) && !ops.is_from_me(&paid_entry, ours));
        assert!(ops.is_spent(&OutPoint::new(paid.txid(), 1)));
        assert!(!ops.is_spent(&OutPoint::new(sent.txid(), 1)));
        Ok(())
    });

    rig.chain.mine(vec![sent.clone()]);
    rig.chain.mine(vec![]);
    assert_eq!((rig.depth(&paid), rig.depth(&sent)), (3, 2));
    rig.check_file();
    // Both go back to the mempool.
    rig.chain.reorg(3, vec![vec![]]);
    assert_eq!((rig.brief(&paid), rig.brief(&sent)), ("mempool".into(), "mempool".into()));
    assert_eq!(rig.unspent(&all), [(1, 1)]);
    rig.chain.remove_from_mempool(&sent.txid(), MempoolRemovalReason::Expiry);
    // It still spends what it did.
    assert_eq!((rig.brief(&sent), rig.unspent(&all)), ("inactive".into(), vec![(1, 1)]));
    rig.check_file();
}

/// Core's immature coinbase counts for nothing, and spends nothing.
#[test]
fn a_coinbase_matures() {
    let rig = rig();
    let mined = coinbase(&[(OURS, 50)]);
    rig.chain.mine(vec![mined.clone()]);
    let other = coinbase(&[(OURS, 51)]);
    rig.chain.mine(vec![other.clone()]);
    assert_eq!((rig.depth(&mined), rig.depth(&other)), (2, 1), "they are no conflict");
    let entry = rig.entry(&mined).unwrap();
    let left = || {
        rig.with(|ops| Ok((ops.blocks_to_maturity(&entry), ops.credit(&entry, IsMine::SPENDABLE))))
    };
    assert_eq!(left(), (99, 0));
    for _ in 0..98 {
        rig.chain.mine(vec![]);
    }
    assert_eq!(left(), (1, 0));
    rig.chain.mine(vec![]);
    assert_eq!(left(), (0, 50));
}

/// A block that has another spender of an input makes the wallet's own, and all that it led to,
/// conflicted, until the block is gone.
// Core: wallet/wallet.cpp:1287-1298, :1424-1498, :1612-1634
#[test]
fn a_conflict_lasts_as_long_as_its_block() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let first = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    let second = spend(&[(&first, 0)], &[(CHANGE, 80)]);
    let double = spend(&[(&paid, 0)], &[(THEIRS, 95)]);
    let all = [&paid, &first, &second, &double];
    rig.chain.add_to_mempool(first.clone());
    rig.chain.add_to_mempool(second.clone());
    assert_eq!(rig.unspent(&all), [(2, 0)]);
    drop(rig.heard(&paid));

    rig.chain.mine(vec![double.clone()]);
    assert_eq!(rig.brief(&first), "conflicted 2");
    assert_eq!(rig.brief(&second), "conflicted 2");
    assert_eq!((rig.depth(&first), rig.depth(&double)), (-1, 1));
    // Only the mempool's removal is told, which stores it as inactive.
    assert_eq!(rig.heard(&first), ["updated inactive", "added None"]);
    let conflicts = |tx: &TxRef| rig.with(|ops| Ok(ops.conflicts(&tx.txid())));
    assert_eq!(conflicts(&first), [double.txid()]);
    assert_eq!(conflicts(&double), [first.txid()]);
    assert!(conflicts(&second).is_empty());
    // As in Core, the outputs of a conflicted transaction stay in the set.
    assert_eq!(rig.unspent(&all), [(1, 0), (2, 0)]);
    rig.check_file();

    rig.chain.mine(vec![]);
    assert_eq!(rig.depth(&second), -2);
    rig.chain.reorg(2, vec![vec![]]);
    // The other spender is in the mempool again.
    assert_eq!(rig.brief(&double), "mempool");
    assert_eq!((rig.brief(&first), rig.brief(&second)), ("inactive".into(), "inactive".into()));
    assert_eq!(rig.unspent(&all), [(2, 0)]);
    rig.check_file();
}

/// §16.2 (1): a notice for every `add`, changed or not.
#[test]
fn a_notice_for_every_add() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    let tip = rig.chain.mine(vec![paid.clone()]);
    let told = ["updated confirmed 1/0", "added Some(1)"];
    assert_eq!(rig.heard(&paid)[1..], told[1..]);
    let block = info(&rig.chain, &tip.hash);
    let before = state(&*rig.wallet);
    rig.service.notifications_for("w").expect("is loaded").block_connected(&block);
    assert_eq!(rig.heard(&paid), told);
    assert_eq!(state(&*rig.wallet), before);
}

/// §16.2 (2): a disconnect makes an abandoned transaction a plain inactive one.
#[test]
fn a_disconnect_forgets_that_it_was_abandoned() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    let tip = rig.chain.mine(vec![paid.clone()]);
    let sent = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    rig.chain.refuse_broadcasts(Some("no"));
    rig.commit(&sent);
    rig.with(|ops| ops.abandon(&sent.txid()));
    assert_eq!(rig.state(&sent), ABANDONED);
    rig.chain.mine(vec![sent.clone()]);
    assert_eq!(rig.brief(&sent), "confirmed 2/0");
    rig.chain.reorg(1, vec![vec![]]);
    rig.chain.remove_from_mempool(&sent.txid(), MempoolRemovalReason::Expiry);
    assert_eq!(rig.state(&sent), INACTIVE);

    // Also a block that the wallet did not see come.
    rig.with(|ops| ops.abandon(&sent.txid()));
    let mut block = info(&rig.chain, &tip.hash);
    block.data = Arc::new(dash_consensus::Block::new(*block.data.header(), vec![sent.clone()]));
    rig.service.notifications_for("w").expect("is loaded").block_disconnected(&block);
    assert_eq!(rig.state(&sent), INACTIVE);
}

/// §16.2 (3): what the mempool removes for a conflict is stored as inactive.
#[test]
fn a_mempool_conflict_is_only_inactive() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.add_to_mempool(paid.clone());
    drop(rig.heard(&paid));
    rig.chain.remove_from_mempool(&paid.txid(), MempoolRemovalReason::Conflict);
    assert_eq!(rig.heard(&paid), ["updated inactive", "added None"]);
    rig.chain.add_to_mempool(paid.clone());
    drop(rig.heard(&paid));
    rig.chain.remove_from_mempool(&paid.txid(), MempoolRemovalReason::Expiry);
    assert_eq!((rig.brief(&paid), rig.heard(&paid)), ("inactive".into(), vec![]));
}

/// §16.2 (4), and Core's `ComputeTimeSmart`.
// Core: wallet/test/wallet_tests.cpp:408
#[test]
fn the_smart_time_is_computed_once() {
    let rig = rig();
    let tip = rig.chain.mine(vec![]);
    let add = |n: u8, clock: i64, block: i64| {
        rig.chain.set_time(clock);
        let tx = pay(n, &[(OURS, 1)]);
        let seen = BlockInfo {
            time: block,
            ..info(&rig.chain, &tip.hash)
        };
        let seen = Seen::block(&seen, 0, false);
        let seen = match block {
            0 => Seen::Nowhere,
            _ => seen,
        };
        rig.apply(|state| state.add(&tx, seen, None));
        rig.entry(&tx).unwrap().time_smart
    };
    // New transaction should use clock time if lower than block time.
    assert_eq!(add(1, 100, 120), 100);
    // Updating an existing transaction does not change its smart time.
    assert_eq!(add(1, 200, 220), 100);
    // The clock time without a block time.
    assert_eq!(add(2, 300, 0), 300);
    // The block time if lower than the clock time.
    assert_eq!(add(3, 420, 400), 400);
    // The latest entry's time if higher than both.
    assert_eq!(add(4, 500, 390), 400);
    // Of future entries, the newest that is no more than 300 seconds ahead of the clock.
    assert_eq!(add(5, 50, 600), 300);

    // A scan takes the block's `max_time`.
    let (old, waited) = (pay(6, &[(OURS, 1)]), pay(7, &[(OURS, 1)]));
    let block = info(&rig.chain, &tip.hash);
    let seen = Seen::block(&block, 0, true);
    rig.apply(|state| state.sync(&old, seen, false));
    assert_eq!(i64::from(rig.entry(&old).unwrap().time_smart), block.max_time);
    rig.chain.set_time(block.max_time);
    rig.chain.add_to_mempool(waited.clone());
    rig.wallet.sync_with_chain().expect("syncs");
    rig.chain.set_time(block.max_time + 1000);
    rig.chain.mine(vec![waited.clone()]);
    assert_eq!(i64::from(rig.entry(&waited).unwrap().time_smart), block.max_time);
}

/// §16.2 (5): a position is given once.
#[test]
fn positions_are_kept() {
    let rig = rig();
    let txs = [1, 2, 3, 4].map(|n| pay(n, &[(OURS, n.into())]));
    let positions = |rig: &Rig| {
        let mut all = Vec::new();
        rig.with(|ops| {
            ops.txs_ordered(&mut |tx| {
                let at = txs.iter().position(|other| other.txid() == tx.tx.txid());
                all.push((tx.order_pos, at.expect("a known transaction")));
                true
            });
            Ok(())
        });
        all
    };
    rig.chain.add_to_mempool(txs[0].clone());
    rig.chain.mine(vec![txs[2].clone(), txs[1].clone()]);
    assert_eq!(positions(&rig), [(0, 0), (1, 2), (2, 1)]);
    rig.chain.reorg(1, vec![vec![txs[1].clone()], vec![txs[0].clone(), txs[2].clone()]]);
    assert_eq!(positions(&rig), [(0, 0), (1, 2), (2, 1)]);
    rig.check_file();
    rig.chain.add_to_mempool(txs[3].clone());
    assert_eq!(positions(&rig), [(0, 0), (1, 2), (2, 1), (3, 3)]);
    let (mut newest, mut all) = (Vec::new(), BTreeSet::new());
    rig.with(|ops| {
        ops.txs_unordered(&mut |tx| all.insert(tx.order_pos));
        ops.txs_newest_first(&mut |tx| {
            newest.push(tx.order_pos);
            newest.len() < 2
        });
        Ok(())
    });
    assert_eq!(newest, [3, 2]);
    assert!(all.into_iter().eq(0..=3));
}

/// §16.2 (6): a wallet that does not know the tip marks no conflicts.
#[test]
fn no_conflicts_without_a_last_block() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = WalletService::offline(super::config(dir.path()));
    drop(create_keyed(&service, "w"));
    let chain = FakeChain::new();
    let paid = pay(1, &[(OURS, 100)]);
    let (sent, double) = (spend(&[(&paid, 0)], &[(OURS, 9)]), spend(&[(&paid, 0)], &[(OURS, 8)]));
    let block = info(&chain, &chain.mine(vec![double.clone()]).hash);
    let states = service.loaded("w").locked(|ops| {
        ops.state.write(|state| {
            state.add(&paid, Seen::Nowhere, None)?;
            state.add(&sent, Seen::Nowhere, None)?;
            let seen = Seen::block(&block, 0, true);
            state.sync(&double, seen, true)?;
            Ok([&sent, &double].map(|tx| state.ledger().get(&tx.txid()).unwrap().tx.state))
        })
    });
    assert_eq!(states.expect("writes").map(|state| brief(&state)), ["inactive", "confirmed 1/0"]);
}

/// §16.2 (7): an abandon tells of each transaction it changes.
#[test]
fn abandon_takes_the_descendants_along() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let first = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    let second = spend(&[(&first, 0)], &[(CHANGE, 80)]);
    let all = [&paid, &first, &second];
    let abandon = |rig: &Rig, tx: &TxRef| with_ops(&*rig.wallet, |ops| ops.abandon(&tx.txid()));
    let can = |rig: &Rig, tx: &TxRef| rig.with(|ops| Ok(ops.can_abandon(&tx.txid())));
    rig.commit(&first);
    rig.commit(&second);
    assert_eq!(rig.brief(&second), "mempool");
    let refused = "Transaction not eligible for abandonment";
    for tx in [&paid, &first, &pay(8, &[])] {
        assert!(!can(&rig, tx));
        assert_eq!(abandon(&rig, tx), Err(WalletError::InvalidAddressOrKey(refused.into())));
    }
    for tx in [&second, &first] {
        rig.chain.remove_from_mempool(&tx.txid(), MempoolRemovalReason::Expiry);
    }
    assert!(can(&rig, &first));
    rig.chain.lock_transaction(first.clone());
    assert_eq!(rig.heard(&first).last().map(String::as_str), Some("locked"));
    assert!(abandon(&rig, &first).is_err(), "it has an InstantSend lock");

    // As in Core, the output of an abandoned transaction stays in the set.
    abandon(&rig, &second).expect("abandons");
    assert_eq!(rig.heard(&second), ["updated abandoned"]);
    assert_eq!((rig.state(&first), rig.unspent(&all)), (INACTIVE, vec![(1, 0), (2, 0)]));
    rig.check_file();
}

#[test]
fn an_abandoned_payment_gives_its_coins_back() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let first = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    let second = spend(&[(&first, 0)], &[(CHANGE, 80)]);
    let all = [&paid, &first, &second];
    rig.chain.refuse_broadcasts(Some("no"));
    rig.commit(&first);
    rig.commit(&second);
    drop(rig.heard(&first));
    rig.with(|ops| ops.abandon(&first.txid()));
    assert_eq!(rig.heard(&second), ["updated abandoned"]);
    assert_eq!(rig.unspent(&all), [(0, 0), (1, 0), (2, 0)]);
    rig.check_file();
    // It may still be mined.
    rig.chain.mine(vec![first.clone()]);
    assert_eq!((rig.brief(&first), rig.state(&second)), ("confirmed 2/0".into(), ABANDONED));
    assert_eq!(rig.unspent(&all), [(1, 0), (2, 0)]);
}

/// §16.2 (9): an address that is paid without having been given out shows in the address book.
#[test]
fn a_used_address_gets_an_empty_label() {
    let rig = rig();
    let entry = |script| rig.with(|ops| Ok(ops.address_book_entry(script)));
    rig.chain.add_to_mempool(pay(1, &[(CHANGE, 1), (THEIRS, 1)]));
    assert_eq!((entry(CHANGE), entry(THEIRS), entry(OURS)), (None, None, None));
    rig.chain.add_to_mempool(pay(2, &[(OURS, 1)]));
    let entry = entry(OURS).expect("an entry");
    assert_eq!(entry.label.as_deref(), Some(""));
    assert_eq!(entry.purpose, Some(AddressPurpose::Receive));
    rig.with(|ops| ops.set_address_book(OURS, "mine", None));
    rig.chain.add_to_mempool(pay(3, &[(OURS, 1)]));
    assert_eq!(super::label(&*rig.wallet, OURS).as_deref(), Some("mine"));
}

/// A block pays two addresses that the wallet has not given out. It has the second only since the
/// first was used.
// Core: wallet/wallet.cpp:1306-1330
#[test]
fn a_block_moves_the_pool_that_it_pays() {
    let rig = rig();
    let pool = KEYPOOL as usize;
    let next = ahead(&*rig.wallet, Pool::External, 2 * pool + 1);
    let (paid, later) = (pay(1, &[(&next[pool - 1], 7)]), pay(2, &[(&next[2 * pool - 1], 8)]));
    let is_mine = |script: &[u8]| rig.with(|ops| Ok(!ops.is_mine(script).is_empty()));
    assert!(is_mine(&next[pool - 1]) && !is_mine(&next[pool]));
    rig.chain.mine(vec![paid.clone(), later.clone()]);
    assert_eq!(
        (rig.brief(&paid), rig.brief(&later)),
        ("confirmed 1/0".into(), "confirmed 1/1".into())
    );
    assert_eq!(rig.unspent(&[&paid, &later]), [(0, 0), (1, 0)]);
    let entry = |script: &[u8]| {
        let entry = rig.with(|ops| Ok(ops.address_book_entry(script)))?;
        Some((entry.label, entry.purpose))
    };
    for script in &next[..2 * pool] {
        assert_eq!(entry(script), Some((Some(String::new()), Some(AddressPurpose::Receive))));
    }
    assert_eq!(entry(&next[2 * pool]), None);
    assert_eq!(ahead(&*rig.wallet, Pool::External, 1), next[2 * pool..]);
    assert_eq!(ahead(&*rig.wallet, Pool::Internal, 1), [CHANGE]);
    assert_eq!(rig.with(|ops| Ok(ops.key_pool_size())), 2 * KEYPOOL);
    rig.check_file();
}

/// An output moves the pool before the next one is looked at, and all count once the last has.
#[test]
fn a_payment_reaches_scripts_that_it_adds() {
    let pool = KEYPOOL as usize;
    for (order, passed) in [([pool - 1, 2 * pool - 1], 2 * pool), ([2 * pool - 1, pool - 1], pool)]
    {
        let rig = rig();
        let next = ahead(&*rig.wallet, Pool::External, 2 * pool + 1);
        let paid = pay(1, &order.map(|n| (next[n].as_slice(), 7)));
        rig.chain.mine(vec![paid.clone()]);
        assert_eq!(rig.unspent(&[&paid]), [(0, 0), (0, 1)], "{order:?}");
        let entries = next.iter().map(|script| rig.with(|ops| Ok(ops.address_book_entry(script))));
        assert_eq!(entries.take_while(Option::is_some).count(), passed, "{order:?}");
        assert_eq!(ahead(&*rig.wallet, Pool::External, 1), next[passed..=passed], "{order:?}");
        rig.check_file();
    }
}

/// The kinds of the notices, with what they are about.
#[derive(Default)]
struct Order(Mutex<Vec<(&'static str, Vec<u8>)>>);

impl WalletListener for Order {
    fn scripts_added(&self, _: &str, scripts: &[Script], _generation: u64) {
        let added = scripts.iter().map(|script| ("script", script.clone()));
        lock(&self.0).extend(added);
    }

    fn address_book_changed(&self, _: &str, script: &[u8], _change: ChangeType) {
        lock(&self.0).push(("address", script.to_vec()));
    }

    fn transaction_changed(&self, _: &str, notice: &TxNotice) {
        lock(&self.0).push(("transaction", notice.txid.as_bytes().to_vec()));
    }
}

/// For each transaction of a block: the scripts that its pool gained, the addresses that the pool
/// passed, then the transaction.
#[test]
fn the_notices_of_a_payment_are_in_order() {
    let rig = rig();
    let pool = KEYPOOL as usize;
    let next = ahead(&*rig.wallet, Pool::External, 3 * pool);
    let order = Arc::new(Order::default());
    let _subscription = rig.wallet.subscribe(order.clone());
    let paid = [1, 2].map(|n| pay(n, &[(&next[usize::from(n) * pool - 1], 1)]));
    rig.chain.mine(paid.to_vec());
    rig.wallet.sync_with_chain().expect("syncs");
    let mut expected = Vec::new();
    for (tx, start) in paid.iter().zip([0, pool]) {
        let (passed, gained) = next[start..start + 2 * pool].split_at(pool);
        expected.extend(gained.iter().map(|script| ("script", script.clone())));
        expected.extend(passed.iter().map(|script| ("address", script.clone())));
        expected.push(("transaction", tx.txid().as_bytes().to_vec()));
    }
    assert_eq!(*lock(&order.0), expected);
}

/// §16.2 (11, 15): what is stored of a state.
#[test]
fn a_load_doubts_what_the_chain_does_not_have() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    let stored = |service: &WalletService| {
        let read = |conn: &rusqlite::Connection| {
            conn.query_row("SELECT state, height FROM txs", (), |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i32>>(1)?))
            })
        };
        service.loaded("w").locked(|ops| ops.state.sql(read)).expect("reads")
    };
    rig.chain.add_to_mempool(paid.clone());
    assert_eq!((rig.brief(&paid), stored(&rig.service)), ("mempool".into(), (0, None)));
    rig.chain.mine(vec![paid.clone()]);
    assert_eq!((rig.brief(&paid), stored(&rig.service)), ("confirmed 1/0".into(), (2, Some(1))));
    let Rig {
        service,
        wallet,
        dir,
        ..
    } = rig;
    service.unload(wallet, None).expect("unloads");
    let other = FakeChain::new();
    other.refuse_broadcasts(Some("no"));
    let service = service_with(dir.path(), other);
    let wallet = load(&service, "w");
    let entry = with_ops(&*wallet, |ops| Ok(ops.tx(&paid.txid()))).expect("reads");
    assert_eq!(entry.expect("is there").state, INACTIVE);
    assert_eq!(stored(&service), (2, Some(1)), "nothing is written");
}

/// The other signatures of one payment have what the user wrote on it.
// Core: wallet/wallet.cpp:748
#[test]
fn copies_of_a_payment_share_its_comment() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let sent = signed(&[(&paid, 0)], b"one", &[(THEIRS, 90)]);
    let again = signed(&[(&paid, 0)], b"two", &[(THEIRS, 90)]);
    let other = signed(&[(&paid, 0)], b"one", &[(THEIRS, 80)]);
    let values = BTreeMap::from([("comment".to_owned(), "rent".to_owned())]);
    let form = vec![("a".to_owned(), "b".to_owned())];
    rig.with(|ops| ops.commit_transaction(sent.clone(), values.clone(), form.clone()));
    rig.chain.mine(vec![again.clone()]);
    rig.chain.reorg(1, vec![vec![other.clone()]]);
    let again = rig.entry(&again).unwrap();
    assert_eq!((again.values, again.order_form, again.from_me), (values, form, true));
    let other = rig.entry(&other).unwrap();
    assert!(other.values.is_empty() && other.order_form.is_empty() && !other.from_me);
    rig.check_file();
    let both = [sent.txid(), again.tx.txid()];
    let comments = |wallet: &dyn Wallet| {
        let comment = |txid| {
            with_ops(wallet, |ops| Ok(ops.tx(&txid).unwrap().values["comment"].clone())).unwrap()
        };
        both.map(comment)
    };
    rig.with(|ops| ops.set_tx_value(&sent.txid(), "comment", "gift"));
    assert_eq!(comments(&*rig.wallet), ["gift", "rent"]);
    let unknown = with_ops(&*rig.wallet, |ops| ops.set_tx_value(&TxHash::default(), "a", "b"));
    assert!(matches!(unknown, Err(WalletError::InvalidAddressOrKey(_))));
    let Rig {
        service,
        wallet,
        dir: _dir,
        ..
    } = rig;
    service.unload(wallet, None).expect("unloads");
    assert_eq!(comments(&*load(&service, "w")), ["gift", "gift"], "a load copies again");
}

/// A payment of our own is in the mempool once the closure is done, and stays in the wallet when
/// the mempool refuses it.
// Core: wallet/wallet.cpp:2497
#[test]
fn a_commit_is_broadcast_after_it_is_stored() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100), (OURS, 50)]);
    rig.chain.mine(vec![paid.clone()]);
    let sent = spend(&[(&paid, 0), (&paid, 1)], &[(CHANGE, 90)]);
    let txid = sent.txid();
    drop(rig.heard(&paid));
    let before = state(&*rig.wallet);
    let failed: Result<()> = with_ops(&*rig.wallet, |ops| {
        ops.commit_transaction(sent.clone(), BTreeMap::new(), vec![])?;
        assert_eq!(ops.tx(&txid).map(|tx| tx.state), Some(INACTIVE));
        Err(WalletError::Misc("the closure's own error".into()))
    });
    failed.expect_err("its error");
    assert_eq!((state(&*rig.wallet), rig.chain.broadcasts().len()), (before, 0));
    assert_eq!(rig.heard(&paid), [""; 0]);

    rig.commit(&sent);
    assert_eq!(rig.chain.broadcasts().len(), 1);
    assert_eq!(rig.state(&sent), TxState::InMempool);
    let entry = rig.entry(&sent).unwrap();
    assert!(entry.from_me);
    let told = std::mem::take(&mut *lock(&rig.heard.0));
    let ours: Vec<_> = told.iter().filter(|(id, _)| *id == txid).map(|(_, t)| &**t).collect();
    assert_eq!(ours[..2], ["new inactive", "added None"]);
    let parents = told.iter().filter(|(id, _)| *id == paid.txid());
    assert_eq!(parents.map(|(_, text)| &**text).collect::<Vec<_>>(), ["updated confirmed 1/0"]);

    let refused = spend(&[(&sent, 0)], &[(THEIRS, 1)]);
    rig.chain.refuse_broadcasts(Some("too poor"));
    rig.commit(&refused);
    assert_eq!(rig.state(&refused), INACTIVE);

    let values = || BTreeMap::from([("to".to_owned(), "x".to_owned())]);
    let last = pay(3, &[(OURS, 1)]);
    let commit =
        || with_ops(&*rig.wallet, |ops| ops.commit_transaction(last.clone(), values(), vec![]));
    commit().expect("commits");
    commit().expect_err("it was sent");
}

/// What was submitted inside a closure is in the mempool from there on, with change that can be
/// spent, and an error undoes only what came after it.
// Core: wallet/wallet.cpp:2202-2222
#[test]
fn a_submitted_payment_outlives_an_error() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    let sent = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    let next = spend(&[(&sent, 0)], &[(CHANGE, 80)]);
    let undone = spend(&[(&next, 0)], &[(CHANGE, 70)]);
    let commit = |ops: &mut dyn WalletOps, tx: &TxRef| {
        ops.commit_transaction(tx.clone(), BTreeMap::new(), vec![])
    };
    drop(rig.heard(&paid));
    let failed: Result<()> = with_ops(&*rig.wallet, |ops| {
        let coins = |ops: &dyn WalletOps| {
            let coins = ops.available_coins(&CoinFilter::default());
            coins.iter().map(|coin| (coin.outpoint.txid(), coin.safe)).collect::<Vec<_>>()
        };
        commit(ops, &sent)?;
        assert_eq!(coins(ops), []);
        ops.submit_now()?;
        assert_eq!(ops.tx(&sent.txid()).map(|tx| tx.state), Some(TxState::InMempool));
        assert_eq!(coins(ops), [(sent.txid(), true)]);
        commit(ops, &next)?;
        ops.submit_now()?;
        assert_eq!(rig.chain.broadcasts().len(), 2);
        assert!(lock(&rig.heard.0).is_empty(), "the lock is not released yet");
        commit(ops, &undone)?;
        Err(WalletError::Misc("the closure's own error".into()))
    });
    failed.expect_err("its error");
    let told = std::mem::take(&mut *lock(&rig.heard.0));
    let new: Vec<_> = told.iter().filter(|(_, t)| t == "new inactive").map(|(id, _)| *id).collect();
    assert_eq!(new, [sent.txid(), next.txid()]);
    assert_eq!(rig.chain.broadcasts().len(), 2);
    assert!(rig.entry(&undone).is_none());
    assert_eq!(rig.unspent(&[&paid, &sent, &next]), [(2, 0)]);
    rig.check_file();

    rig.chain.refuse_broadcasts(Some("too poor"));
    rig.with(|ops| {
        commit(ops, &undone)?;
        ops.submit_now()
    });
    assert_eq!(rig.state(&undone), INACTIVE);
}

/// §16.2 (12) without the timer: what is submitted again, and in which order.
#[test]
fn a_resend_waits_five_minutes() {
    let rig = rig();
    let start = rig.chain.now();
    rig.chain.refuse_broadcasts(Some("no"));
    let txs = [1, 2, 3].map(|n| pay(n, &[(OURS, 1)]));
    for (tx, time) in txs.iter().zip([0, 0, 1]) {
        rig.chain.set_time(start + time);
        rig.commit(tx);
    }
    rig.chain.refuse_broadcasts(None);
    let before = rig.chain.broadcasts().len();
    let resubmit = |force| rig.with(|ops| Ok(ops.resubmit(true, force)));
    assert!(resubmit(false).is_empty(), "there was no block since");
    rig.chain.set_time(start + 300);
    rig.chain.mine(vec![]);
    assert_eq!(resubmit(false), [txs[0].txid(), txs[1].txid()]);
    assert_eq!(rig.chain.broadcasts().len(), before + 2);
    assert_eq!((rig.state(&txs[1]), rig.state(&txs[2])), (TxState::InMempool, INACTIVE));
    rig.chain.lock_transaction(txs[2].clone());
    assert_eq!(resubmit(true).len(), 3);
    assert_eq!(rig.state(&txs[2]), INACTIVE, "as it is locked, it is known");
}

/// The resend by the clock: in one to three hours after the load and after each one.
// Core: wallet/wallet.cpp:2234, :2315
#[test]
fn the_wallet_resends_after_hours() {
    const HOUR: i64 = 60 * 60;
    let rig = rig();
    let start = rig.chain.now();
    rig.commit(&pay(1, &[(OURS, 1)]));
    rig.chain.set_time(start + 300);
    rig.chain.mine(vec![]);
    let broadcasts_at = |time| {
        rig.chain.set_time(start + time);
        rig.service.mock_forward(Duration::from_secs(60));
        rig.service.drain().expect("drains");
        rig.chain.broadcasts().len()
    };
    assert_eq!(broadcasts_at(HOUR - 1), 1);
    assert_eq!(broadcasts_at(3 * HOUR), 2);
    assert_eq!(broadcasts_at(4 * HOUR - 1), 2);
    assert_eq!(broadcasts_at(6 * HOUR), 3);
}

/// A light client cannot check a payment that a peer hands it, so it sends only the wallet's own
/// again. The others are in its own mempool after a load, until they expire (BL-1440).
#[test]
fn a_light_client_sends_only_its_own_again() {
    const HOUR: i64 = 60 * 60;
    let rig = rig();
    rig.chain.set_scans_for_wallets(true);
    let start = rig.chain.now();
    let (own, theirs) = (pay(1, &[(OURS, 1)]), pay(2, &[(OURS, 1)]));
    rig.commit(&own);
    rig.chain.add_to_mempool(theirs.clone());
    assert_eq!(rig.state(&theirs), TxState::InMempool);
    rig.chain.set_time(start + 300);
    rig.chain.mine(vec![]);
    rig.chain.take_offered();
    for hours in [3, 6] {
        rig.chain.set_time(start + hours * HOUR);
        rig.service.mock_forward(Duration::from_secs(60));
        rig.service.drain().expect("drains");
        assert_eq!(rig.chain.take_offered(), [(own.txid(), true)], "after {hours} hours");
    }

    let resubmit = |relay| rig.with(|ops| Ok(ops.resubmit(relay, true)));
    assert_eq!(resubmit(true), [own.txid()]);
    assert_eq!(resubmit(false), [own.txid(), theirs.txid()]);
    rig.chain.set_time(start + MEMPOOL_EXPIRY + 1);
    assert_eq!(resubmit(false), [own.txid()]);
    rig.chain.set_scans_for_wallets(false);
    assert_eq!(resubmit(true), [own.txid(), theirs.txid()], "a full node checks them");
}

/// `-walletbroadcast=0`: no payment leaves the wallet, whatever asks for it.
#[test]
fn a_wallet_that_does_not_broadcast() {
    let rig = rig_with(
        Options {
            broadcast: false,
            ..Options::default()
        },
        CreateOptions::default(),
    );
    let sent = pay(1, &[(OURS, 1)]);
    rig.commit(&sent);
    assert!(rig.with(|ops| Ok(ops.resubmit(true, true))).is_empty());
    assert_eq!((rig.state(&sent), rig.chain.broadcasts().len()), (INACTIVE, 0));
}

/// A load gives the mempool what it lacks, and takes what the wallet lacks. At the program's start
/// that waits until the node takes transactions.
// Core: wallet/wallet.cpp:3730, wallet/load.cpp:147
#[test]
fn a_load_meets_the_mempool() {
    for at_start in [false, true] {
        let rig = rig();
        let (sent, missed) = (pay(1, &[(OURS, 1)]), pay(2, &[(OURS, 2)]));
        rig.chain.refuse_broadcasts(Some("no"));
        rig.commit(&sent);
        let Rig {
            chain,
            service,
            wallet,
            dir: _dir,
            ..
        } = rig;
        service.unload(wallet, None).expect("unloads");
        chain.refuse_broadcasts(None);
        chain.add_to_mempool(missed.clone());
        let count = chain.broadcasts().len();
        if at_start {
            assert_eq!(service.load_named(&["w".into()]).expect("loads"), ["w"]);
            assert_eq!(chain.broadcasts().len(), count);
            service.start_wallets();
        } else {
            load(&service, "w");
        }
        assert_eq!(chain.broadcasts().len(), count + 1);
        let wallet = service.get("w").expect("is loaded");
        for tx in [&sent, &missed] {
            let entry = with_ops(&*wallet, |ops| Ok(ops.tx(&tx.txid()))).expect("reads");
            assert_eq!(entry.expect("is there").state, TxState::InMempool);
        }
    }
}

/// The events that a stopped chain never told may be of blocks that have these transactions.
#[test]
fn a_load_after_a_failed_wait_leaves_the_mempool() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 1)]);
    rig.service.unload(rig.wallet, None).expect("unloads");
    rig.chain.add_to_mempool(paid.clone());
    rig.chain.stop();
    let wallet = load(&rig.service, "w");
    let entry = with_ops(&*wallet, |ops| Ok(ops.tx(&paid.txid()))).expect("reads");
    assert!(entry.is_none());
}

/// A light client's chain goes back without the blocks.
#[test]
fn a_rewind_undoes_what_was_above() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    let base = rig.chain.mine(vec![paid.clone()]);
    let sent = spend(&[(&paid, 0)], &[(CHANGE, 90)]);
    let double = spend(&[(&paid, 0)], &[(THEIRS, 95)]);
    rig.commit(&sent);
    rig.chain.mine(vec![double.clone()]);
    assert_eq!(
        (rig.brief(&sent), rig.brief(&double)),
        ("conflicted 2".into(), "confirmed 2/0".into())
    );
    let events = rig.service.notifications_for("w").expect("is loaded");
    events.rewound(&base);
    assert_eq!((rig.brief(&sent), rig.brief(&double)), ("inactive".into(), "inactive".into()));
    assert_eq!((rig.brief(&paid), rig.depth(&paid)), ("confirmed 1/0".into(), 1));
}

/// The events of blocks and transactions that are not the wallet's write nothing.
#[test]
fn what_is_not_ours_costs_no_write() {
    let rig = rig();
    let paid = pay(1, &[(OURS, 100)]);
    rig.chain.mine(vec![paid.clone()]);
    rig.wallet.sync_with_chain().expect("syncs");
    let changes = || {
        let count = |conn: &rusqlite::Connection| {
            conn.query_row("SELECT total_changes()", (), |row| row.get::<_, i64>(0))
        };
        rig.service.loaded("w").locked(|ops| ops.state.sql(count)).expect("reads")
    };
    let before = changes();
    let other = pay(2, &[(THEIRS, 1)]);
    rig.chain.add_to_mempool(other.clone());
    rig.chain.remove_from_mempool(&other.txid(), MempoolRemovalReason::Conflict);
    rig.chain.mine(vec![other]);
    rig.chain.reorg(1, vec![vec![]]);
    rig.wallet.sync_with_chain().expect("syncs");
    assert_eq!(changes(), before);
}
