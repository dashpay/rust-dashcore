//! Each picture is written out from the lines or the functional test that its case names.

use std::collections::BTreeMap;
use std::mem;
use std::sync::Arc;

use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};
use dash_consensus::{Tx, TxRef};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    BlockKey, ChangeType, MempoolRemovalReason, TxNotice, TxState, WalletChain,
};

use super::super::ledger::{OURS, THEIRS};
use super::wallet::Model;
use super::{Money, Notice, Picture, Step, Subject, TxPicture, UnderTest};

/// The time of the chain's first blocks.
const T0: u32 = 1_700_000_000;

const INACTIVE: TxState = TxState::Inactive {
    abandoned: false,
};
const ABANDONED: TxState = TxState::Inactive {
    abandoned: true,
};
const IN_MEMPOOL: TxState = TxState::InMempool;

fn confirmed(block: BlockKey, pos: u32) -> TxState {
    TxState::Confirmed {
        block: block.hash,
        height: block.height,
        pos,
    }
}

fn conflicted(block: BlockKey) -> TxState {
    TxState::Conflicted {
        block: block.hash,
        height: block.height,
    }
}

/// `number` tells it from the others.
fn tx(number: u32, inputs: &[OutPoint], outputs: &[&[u8]]) -> TxRef {
    signed(number, inputs, outputs, &[])
}

fn signed(number: u32, inputs: &[OutPoint], outputs: &[&[u8]], script: &[u8]) -> TxRef {
    let inputs = inputs.iter().map(|input| TxIn::new(*input, script.to_vec().into(), 0)).collect();
    let outputs =
        outputs.iter().map(|script| TxOut::from_duffs(1000, script.to_vec().into())).collect();
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, inputs, outputs, number, vec![])))
}

/// A coin from elsewhere.
fn coin(byte: u8) -> OutPoint {
    OutPoint::new(TxHash::from([byte; 32]), 0)
}

fn out(tx: &TxRef, n: u32) -> OutPoint {
    OutPoint::new(tx.txid(), n)
}

/// An entry with its order position, received at `time` and with no output spent.
fn at(order_pos: i64, state: TxState, time: u32) -> TxPicture {
    TxPicture {
        state,
        order_pos,
        time_received: time,
        time_smart: time,
        spent: Vec::new(),
    }
}

impl TxPicture {
    fn spent(mut self, outputs: &[u32]) -> TxPicture {
        self.spent = outputs.to_vec();
        self
    }

    fn smart(mut self, time: u32) -> TxPicture {
        self.time_smart = time;
        self
    }
}

/// `NotifyTransactionChanged` alone.
fn told(tx: &TxRef, state: TxState) -> Vec<Notice> {
    vec![Notice::Changed(TxNotice {
        txid: tx.txid(),
        change: ChangeType::Updated,
        state,
    })]
}

/// What `AddToWallet` sends for a transaction the wallet has.
fn updated(tx: &TxRef, state: TxState) -> Vec<Notice> {
    let block = match state {
        TxState::Confirmed {
            block,
            height,
            ..
        } => Some(BlockKey {
            hash: block,
            height,
        }),
        _ => None,
    };
    let added = Notice::Added {
        txid: tx.txid(),
        block,
    };
    [told(tx, state), vec![added]].concat()
}

/// What `AddToWallet` sends for a new transaction.
fn new(tx: &TxRef, state: TxState) -> Vec<Notice> {
    let mut notices = updated(tx, state);
    notices[0] = Notice::Changed(TxNotice {
        txid: tx.txid(),
        change: ChangeType::New,
        state,
    });
    notices
}

struct Case {
    wallet: UnderTest,
    /// Takes the same blocks, to know their hashes.
    chain: Arc<FakeChain>,
    /// What the wallet should have offered since the last picture.
    offered: Vec<(TxHash, bool)>,
}

impl Case {
    fn new() -> Case {
        Case {
            wallet: UnderTest::new(),
            chain: FakeChain::new(),
            offered: Vec::new(),
        }
    }

    fn does(&mut self, step: Step) {
        assert!(self.wallet.apply(&step), "{step}");
    }

    fn time(&mut self, time: u32) {
        self.chain.set_time(time.into());
        self.does(Step::Time(time.into()));
    }

    fn mine(&mut self, txs: &[&TxRef]) -> BlockKey {
        let txs: Vec<TxRef> = txs.iter().copied().cloned().collect();
        self.does(Step::Mine(txs.clone()));
        self.chain.mine(txs)
    }

    /// Disconnects `depth` blocks and connects as many empty ones as `blocks` says.
    fn reorg(&mut self, depth: u32, blocks: usize) -> BlockKey {
        let blocks = vec![Vec::new(); blocks];
        self.chain.reorg(depth, blocks.clone());
        self.does(Step::Reorg {
            depth,
            blocks,
        });
        self.chain.tip().unwrap()
    }

    fn mempool_add(&mut self, tx: &TxRef) {
        self.does(Step::MempoolAdd(tx.clone()));
    }

    fn mempool_remove(&mut self, tx: &TxRef, reason: MempoolRemovalReason) {
        self.does(Step::MempoolRemove(tx.clone(), reason));
    }

    fn send(&mut self, tx: &TxRef, accepted: bool) {
        self.does(Step::Send {
            tx: tx.clone(),
            accepted,
        });
        self.offered.push((tx.txid(), true));
    }

    fn abandon(&mut self, tx: &TxRef) -> bool {
        self.wallet.apply(&Step::Abandon(tx.clone()))
    }

    fn unload(&mut self) {
        self.does(Step::Unload);
        assert_eq!(self.wallet.picture(), None);
    }

    /// The wallet offers `again` to the mempool, in this order and without relaying it.
    fn load(&mut self, accepted: bool, again: &[&TxRef]) {
        self.does(Step::Load {
            accepted,
        });
        self.offered.extend(again.iter().map(|tx| (tx.txid(), false)));
    }

    /// Leaves out the coins, which have cases of their own.
    #[track_caller]
    fn expect(
        &mut self,
        last_block: BlockKey,
        txs: &[(&TxRef, TxPicture)],
        notices: &[Vec<Notice>],
    ) {
        let expected = Picture {
            last_block,
            txs: txs.iter().map(|(tx, picture)| (tx.txid(), picture.clone())).collect(),
            money: Money::default(),
            notices: notices.concat(),
            offered: mem::take(&mut self.offered),
        };
        let picture = self.wallet.picture().map(|picture| Picture {
            money: Money::default(),
            ..picture
        });
        pretty_eq(picture, Some(expected));
    }

    fn skip_notices(&mut self) {
        self.wallet.picture();
        self.offered.clear();
    }
}

#[track_caller]
fn pretty_eq(got: Option<Picture>, expected: Option<Picture>) {
    assert!(got == expected, "expected {expected:#?}\ngot {got:#?}");
}

// Core: wallet.cpp:1611, 1518
#[test]
fn reorg_confirmed_becomes_inactive() {
    let mut case = Case::new();
    let null = OutPoint::new(TxHash::from([0; 32]), u32::MAX);
    let coinbase = tx(1, &[null], &[OURS]);
    let payment = tx(2, &[coin(1)], &[THEIRS, OURS]);
    let block = case.mine(&[&coinbase, &payment]);
    case.expect(
        block,
        &[(&coinbase, at(0, confirmed(block, 0), T0)), (&payment, at(1, confirmed(block, 1), T0))],
        &[new(&coinbase, confirmed(block, 0)), new(&payment, confirmed(block, 1))],
    );

    // The payment goes back to the mempool, which a coinbase cannot.
    let block = case.reorg(1, 1);
    case.expect(
        block,
        &[(&coinbase, at(0, INACTIVE, T0)), (&payment, at(1, IN_MEMPOOL, T0))],
        &[updated(&coinbase, INACTIVE), updated(&payment, INACTIVE), updated(&payment, IN_MEMPOOL)],
    );

    case.mempool_remove(&payment, MempoolRemovalReason::Reorg);
    case.expect(block, &[(&coinbase, at(0, INACTIVE, T0)), (&payment, at(1, INACTIVE, T0))], &[]);
}

// Core: test/functional/wallet_conflicts.py, wallet.cpp:1440, 1627
#[test]
fn reorg_conflict_is_undone() {
    let mut case = Case::new();
    let parent = tx(1, &[coin(1), coin(2)], &[OURS]);
    let child = tx(2, &[out(&parent, 0)], &[OURS]);
    let spends_first = tx(3, &[coin(1)], &[OURS]);
    let spends_second = tx(4, &[coin(2)], &[THEIRS]);
    case.mempool_add(&parent);
    case.mempool_add(&child);
    case.skip_notices();

    // Core: wallet.cpp:1541-1568
    case.mempool_remove(&child, MempoolRemovalReason::Conflict);
    let first = case.mine(&[&spends_first]);
    case.expect(
        first,
        &[
            (&parent, at(0, conflicted(first), T0)),
            (&child, at(1, conflicted(first), T0)),
            (&spends_first, at(2, confirmed(first, 0), T0)),
        ],
        &[
            updated(&child, INACTIVE),
            updated(&parent, INACTIVE),
            new(&spends_first, confirmed(first, 0)),
        ],
    );

    // A second conflict is not as deep as the first one.
    let second = case.mine(&[&spends_second]);
    let deepest = [
        (&parent, at(0, conflicted(first), T0)),
        (&child, at(1, conflicted(first), T0)),
        (&spends_first, at(2, confirmed(first, 0), T0)),
    ];
    case.expect(second, &deepest, &[]);
    case.reorg(1, 0);
    case.expect(first, &deepest, &[]);

    let block = case.reorg(1, 1);
    case.expect(
        block,
        &[
            (&parent, at(0, INACTIVE, T0).spent(&[0])),
            (&child, at(1, INACTIVE, T0)),
            (&spends_first, at(2, IN_MEMPOOL, T0)),
        ],
        &[updated(&spends_first, INACTIVE), updated(&spends_first, IN_MEMPOOL)],
    );
}

// Core: wallet.cpp:1378-1410, 1603-1606
#[test]
fn reorg_unabandons() {
    let mut case = Case::new();
    let funds = tx(1, &[coin(1)], &[OURS]);
    let sent = tx(2, &[out(&funds, 0)], &[OURS]);
    let child = tx(3, &[out(&sent, 0)], &[OURS]);
    let first = case.mine(&[&funds]);
    case.send(&sent, false);
    case.send(&child, false);
    case.expect(
        first,
        &[
            (&funds, at(0, confirmed(first, 0), T0).spent(&[0])),
            (&sent, at(1, INACTIVE, T0).spent(&[0])),
            (&child, at(2, INACTIVE, T0)),
        ],
        &[
            new(&funds, confirmed(first, 0)),
            new(&sent, INACTIVE),
            told(&funds, confirmed(first, 0)),
            new(&child, INACTIVE),
            told(&sent, INACTIVE),
        ],
    );

    assert!(case.abandon(&sent));
    let abandoned = [
        (&funds, at(0, confirmed(first, 0), T0)),
        (&sent, at(1, ABANDONED, T0)),
        (&child, at(2, ABANDONED, T0)),
    ];
    case.expect(first, &abandoned, &[told(&sent, ABANDONED), told(&child, ABANDONED)]);
    assert!(case.abandon(&sent));
    case.expect(first, &abandoned, &[]);

    let second = case.mine(&[&sent]);
    case.expect(
        second,
        &[
            (&funds, at(0, confirmed(first, 0), T0).spent(&[0])),
            (&sent, at(1, confirmed(second, 0), T0)),
            (&child, at(2, ABANDONED, T0)),
        ],
        &[updated(&sent, confirmed(second, 0))],
    );

    case.reorg(1, 0);
    case.mempool_remove(&sent, MempoolRemovalReason::Expiry);
    case.expect(
        first,
        &[
            (&funds, at(0, confirmed(first, 0), T0).spent(&[0])),
            (&sent, at(1, INACTIVE, T0)),
            (&child, at(2, ABANDONED, T0)),
        ],
        &[updated(&sent, INACTIVE), updated(&sent, IN_MEMPOOL)],
    );
}

/// The descendants of a transaction are reached in the order of their hashes, which Core compares
/// as the bytes that it stores.
// Core: uint256.h:55, wallet.cpp:1458
#[test]
fn an_abandon_goes_by_the_stored_bytes() {
    let mut case = Case::new();
    let parent = tx(1, &[coin(1)], &[OURS, OURS]);
    let bytes = |tx: &TxRef| *tx.txid().as_bytes();
    let shown = |tx: &TxRef| tx.txid().to_string();
    let first = tx(2, &[out(&parent, 1)], &[OURS]);
    // It is sent before the first, shown before it, and spends an earlier output.
    let mut others = (3..).map(|n| tx(n, &[out(&parent, 0)], &[OURS]));
    let second = others.find(|tx| bytes(&first) < bytes(tx) && shown(tx) < shown(&first));
    let second = second.expect("endless");
    for tx in [&parent, &second, &first] {
        case.send(tx, false);
    }
    case.skip_notices();
    assert!(case.abandon(&parent));
    let genesis = case.chain.tip().unwrap();
    case.expect(
        genesis,
        &[
            (&parent, at(0, ABANDONED, T0)),
            (&second, at(1, ABANDONED, T0)),
            (&first, at(2, ABANDONED, T0)),
        ],
        &[told(&parent, ABANDONED), told(&first, ABANDONED), told(&second, ABANDONED)],
    );
}

// Core: test/functional/wallet_abandonconflict.py
#[test]
fn a_conflict_reaches_a_chain_of_descendants() {
    let mut case = Case::new();
    let [a, b, c] = [1, 2, 3].map(|n| tx(n, &[coin(n as u8)], &[OURS]));
    let ab1 = tx(4, &[out(&a, 0), out(&b, 0)], &[OURS, THEIRS]);
    let abc2 = tx(5, &[out(&ab1, 0), out(&c, 0)], &[OURS]);
    let last = tx(6, &[out(&abc2, 0)], &[OURS]);
    let first = case.mine(&[&a, &b, &c]);
    let funds = |spent: [&[u32]; 3]| {
        let mut pos = 0;
        spent.map(|spent| {
            pos += 1;
            at(pos - 1, confirmed(first, pos as u32 - 1), T0).spent(spent)
        })
    };
    let chain = [&ab1, &abc2, &last];
    for tx in chain {
        case.mempool_add(tx);
    }
    for tx in chain.into_iter().rev() {
        case.mempool_remove(tx, MempoolRemovalReason::SizeLimit);
    }
    case.skip_notices();

    assert!(case.abandon(&ab1));
    let [fa, fb, fc] = funds([&[], &[], &[]]);
    case.expect(
        first,
        &[
            (&a, fa),
            (&b, fb),
            (&c, fc),
            (&ab1, at(3, ABANDONED, T0)),
            (&abc2, at(4, ABANDONED, T0)),
            (&last, at(5, ABANDONED, T0)),
        ],
        &[told(&ab1, ABANDONED), told(&abc2, ABANDONED), told(&last, ABANDONED)],
    );

    // "if it is received again then it is unabandoned", "its child tx remains abandoned"
    case.mempool_add(&ab1);
    let [fa, fb, fc] = funds([&[0], &[0], &[]]);
    case.expect(
        first,
        &[
            (&a, fa),
            (&b, fb),
            (&c, fc),
            (&ab1, at(3, IN_MEMPOOL, T0)),
            (&abc2, at(4, ABANDONED, T0)),
            (&last, at(5, ABANDONED, T0)),
        ],
        &[updated(&ab1, IN_MEMPOOL)],
    );
    case.mempool_add(&abc2);
    case.mempool_remove(&abc2, MempoolRemovalReason::SizeLimit);
    case.mempool_remove(&ab1, MempoolRemovalReason::SizeLimit);
    case.skip_notices();

    let double_spend = tx(7, &[out(&a, 0)], &[THEIRS]);
    let second = case.mine(&[&double_spend]);
    let [fa, fb, fc] = funds([&[0], &[], &[]]);
    case.expect(
        second,
        &[
            (&a, fa),
            (&b, fb),
            (&c, fc),
            (&ab1, at(3, conflicted(second), T0)),
            (&abc2, at(4, conflicted(second), T0)),
            (&last, at(5, conflicted(second), T0)),
            (&double_spend, at(6, confirmed(second, 0), T0)),
        ],
        &[new(&double_spend, confirmed(second, 0))],
    );

    case.reorg(1, 0);
    let [fa, fb, fc] = funds([&[0], &[0], &[0]]);
    case.expect(
        first,
        &[
            (&a, fa),
            (&b, fb),
            (&c, fc),
            (&ab1, at(3, INACTIVE, T0).spent(&[0])),
            (&abc2, at(4, INACTIVE, T0).spent(&[0])),
            (&last, at(5, INACTIVE, T0)),
            (&double_spend, at(6, IN_MEMPOOL, T0)),
        ],
        &[updated(&double_spend, INACTIVE), updated(&double_spend, IN_MEMPOOL)],
    );
}

/// The scan of a load starts with the block at the fork, which the wallet has seen, and asks for
/// the mempool, as the load itself does again.
// Core: wallet.cpp:1131-1134, 1157, 2169, 3681, 3737
#[test]
fn an_event_applied_again_changes_nothing() {
    let mut case = Case::new();
    let mined = tx(1, &[coin(1)], &[OURS]);
    let pending = tx(2, &[out(&mined, 0)], &[OURS]);
    let first = case.mine(&[&mined]);
    case.mempool_add(&pending);
    case.skip_notices();

    case.unload();
    case.time(T0 + 1000);
    let second = case.mine(&[]);
    case.load(false, &[&pending]);
    case.expect(
        second,
        &[(&mined, at(0, confirmed(first, 0), T0).spent(&[0])), (&pending, at(1, IN_MEMPOOL, T0))],
        &[
            updated(&mined, confirmed(first, 0)),
            updated(&pending, IN_MEMPOOL),
            updated(&pending, IN_MEMPOOL),
        ],
    );
}

// Core: wallet.cpp:1386, wallet/rpc/transactions.cpp:848
#[test]
fn an_abandon_is_refused() {
    let mut case = Case::new();
    let funds = tx(1, &[coin(1)], &[OURS]);
    let loser = tx(2, &[coin(2)], &[OURS]);
    let winner = tx(3, &[coin(2)], &[THEIRS]);
    let pending = tx(4, &[coin(3)], &[OURS]);
    let locked = tx(5, &[out(&funds, 0)], &[OURS]);
    let first = case.mine(&[&funds]);
    case.mempool_add(&loser);
    case.mempool_add(&pending);
    let second = case.mine(&[&winner]);
    case.send(&locked, false);
    case.skip_notices();
    case.does(Step::InstantLock(locked.clone()));
    let txs = [
        (&funds, at(0, confirmed(first, 0), T0).spent(&[0])),
        (&loser, at(1, conflicted(second), T0)),
        (&pending, at(2, IN_MEMPOOL, T0)),
        (&locked, at(3, INACTIVE, T0)),
    ];
    // Core: wallet.cpp:3914
    let heard = [told(&locked, INACTIVE), vec![Notice::Locked(locked.txid())]];
    case.expect(second, &txs, &heard);

    for tx in [&funds, &loser, &pending, &locked, &winner] {
        assert!(!case.abandon(tx));
        case.expect(second, &txs, &[]);
    }
}

// Core: wallet.cpp:2497-2541
#[test]
fn a_send_tells_of_each_parent_once() {
    let mut case = Case::new();
    let funds = tx(1, &[coin(1)], &[OURS, OURS]);
    let more = tx(2, &[coin(2)], &[OURS]);
    let sent = tx(3, &[out(&more, 0), out(&funds, 0), out(&funds, 1)], &[THEIRS, OURS]);
    let block = case.mine(&[&funds, &more]);
    case.skip_notices();
    case.send(&sent, true);
    case.expect(
        block,
        &[
            (&funds, at(0, confirmed(block, 0), T0).spent(&[0, 1])),
            (&more, at(1, confirmed(block, 1), T0).spent(&[0])),
            (&sent, at(2, IN_MEMPOOL, T0)),
        ],
        &[
            new(&sent, INACTIVE),
            told(&more, confirmed(block, 1)),
            told(&funds, confirmed(block, 0)),
            updated(&sent, IN_MEMPOOL),
        ],
    );
}

// Core: wallet.cpp:1204-1219
#[test]
fn a_load_after_a_reorg_forgets_the_blocks_that_are_gone() {
    let mut case = Case::new();
    let null = OutPoint::new(TxHash::from([0; 32]), u32::MAX);
    let coinbase = tx(1, &[null], &[OURS]);
    let loser = tx(2, &[coin(1)], &[OURS]);
    let winner = tx(3, &[coin(1)], &[THEIRS]);
    case.mempool_add(&loser);
    case.mine(&[&coinbase, &winner]);
    case.skip_notices();

    case.unload();
    let block = case.reorg(1, 1);
    case.load(false, &[&loser]);
    case.expect(block, &[(&loser, at(0, INACTIVE, T0)), (&coinbase, at(1, INACTIVE, T0))], &[]);
}

/// A load gives the mempool what is not in a block, a parent before its child, and relays nothing.
// Core: wallet.cpp:2278-2311, 3734
#[test]
fn a_load_offers_a_parent_before_its_child() {
    let mut case = Case::new();
    let funds = tx(1, &[coin(1)], &[OURS]);
    let parent = tx(2, &[out(&funds, 0)], &[OURS]);
    // The order of the hashes would put the child first.
    let mut children = (3..).map(|n| tx(n, &[out(&parent, 0)], &[OURS]));
    let child = children.find(|child| child.txid() < parent.txid()).expect("endless");
    let block = case.mine(&[&funds]);
    case.send(&parent, false);
    case.send(&child, false);
    case.unload();
    case.load(true, &[&parent, &child]);
    // The mempool's events and the load's own look at it come in any order.
    let mut picture = case.wallet.picture().unwrap();
    picture.notices.clear();
    picture.money = Money::default();
    let expected = Picture {
        last_block: block,
        txs: BTreeMap::from([
            (funds.txid(), at(0, confirmed(block, 0), T0).spent(&[0])),
            (parent.txid(), at(1, IN_MEMPOOL, T0).spent(&[0])),
            (child.txid(), at(2, IN_MEMPOOL, T0)),
        ]),
        money: Money::default(),
        notices: Vec::new(),
        offered: mem::take(&mut case.offered),
    };
    pretty_eq(Some(picture), Some(expected));
}

/// A load does not mark the child of a conflicted transaction: the wallet has no last block yet.
// Core: wallet.cpp:1229-1231, 1432, 2547, 2567, wallet.h:482
#[test]
fn a_load_marks_no_conflicts() {
    let mut case = Case::new();
    let loser = tx(1, &[coin(1)], &[OURS]);
    let winner = tx(2, &[coin(1)], &[THEIRS]);
    let child = tx(3, &[out(&loser, 0)], &[OURS]);
    case.mempool_add(&loser);
    let block = case.mine(&[&winner]);
    case.send(&child, false);
    let txs = [(&loser, at(0, conflicted(block), T0).spent(&[0])), (&child, at(1, INACTIVE, T0))];
    case.expect(
        block,
        &txs,
        &[
            new(&loser, IN_MEMPOOL),
            updated(&loser, INACTIVE),
            new(&child, INACTIVE),
            told(&loser, conflicted(block)),
        ],
    );
    case.unload();
    case.load(false, &[&child]);
    case.expect(block, &txs, &[]);

    // The scan meets the winner again, which is no deeper a conflict than before.
    // Core: wallet.cpp:1440
    case.unload();
    let tip = case.mine(&[]);
    case.load(false, &[&child]);
    case.expect(tip, &txs, &[]);
}

// Core: wallet.cpp:3120
#[test]
fn a_scan_takes_the_latest_block_time() {
    let mut case = Case::new();
    let payment = tx(1, &[coin(1)], &[OURS]);
    case.unload();
    case.time(T0 + 800);
    case.mine(&[]);
    case.time(T0 + 400);
    let block = case.mine(&[&payment]);
    case.time(T0 + 2000);
    case.load(false, &[]);
    case.expect(
        block,
        &[(&payment, at(0, confirmed(block, 0), T0 + 2000).smart(T0 + 800))],
        &[new(&payment, confirmed(block, 0))],
    );
}

// Core: test/functional/wallet_txn_clone.py, wallet.cpp:748-785
#[test]
fn a_clone_takes_the_smart_time() {
    let mut case = Case::new();
    let original = signed(1, &[coin(1)], &[OURS], &[1]);
    let clone = signed(1, &[coin(1)], &[OURS], &[2]);
    case.mempool_add(&original);
    case.skip_notices();
    case.time(T0 + 3000);
    let block = case.mine(&[&clone]);
    case.expect(
        block,
        &[
            (&original, at(0, conflicted(block), T0)),
            (&clone, at(1, confirmed(block, 0), T0 + 3000).smart(T0)),
        ],
        &[updated(&original, INACTIVE), new(&clone, confirmed(block, 0))],
    );
}

/// Core's own test, without its second row: that confirms a transaction in a second block, which
/// `AddToWallet` allows only there. The block times differ from the clock's, which a `Step` cannot
/// say, so it drives the model.
// Core: wallet/test/wallet_tests.cpp:568-589
#[test]
fn compute_time_smart() {
    let mut model = Model::new();
    let base = i64::from(T0);
    // The clock, the time of the block if there is one, and the smart time.
    let rows = [
        (100, Some(120), 100),
        (300, None, 300),
        (420, Some(400), 400),
        (500, Some(390), 400),
        (50, Some(600), 300),
    ];
    for ((clock, block, smart), n) in rows.into_iter().zip(1..) {
        let tx = tx(n, &[coin(n as u8)], &[OURS]);
        if let Some(time) = block {
            model.chain().set_time(base + time);
            model.chain().mine(vec![tx.clone()]);
        } else {
            model.chain().add_to_mempool(tx.clone());
        }
        model.chain().set_time(base + clock);
        model.handle_events();
        let picture = model.picture().unwrap();
        assert_eq!(picture.txs[&tx.txid()].time_smart, T0 + smart, "row {n}");
    }
}
