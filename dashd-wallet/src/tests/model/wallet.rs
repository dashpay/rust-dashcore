use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem;
use std::sync::{Arc, Mutex};

use dash_consensus::TxRef;
use dash_consensus::primitives::{BlockHash, OutPoint, Transaction, TxHash, TxIn, TxOut};
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    BlockInfo, BlockKey, ChainNotifications, ChangeType, Handler, MempoolRemovalReason, Script,
    TxNotice, TxState, WalletChain,
};

use super::real::scripts;
use super::{Notice, Picture, Pools, Step, Subject, TxPicture};
use crate::lock;
use crate::tests::KEYPOOL;

const INACTIVE: TxState = TxState::Inactive {
    abandoned: false,
};

/// The model: one `CWallet`, as far as its transactions and coins go. What the coins are worth is in
/// [`super::coins`].
pub(super) struct Model {
    pub chain: Arc<FakeChain>,
    inbox: Arc<Inbox>,
    /// The registration with the chain, while the wallet is loaded.
    handler: Option<Box<dyn Handler>>,
    /// Where each script of [`scripts`] stands: its pool and its index there.
    places: BTreeMap<Script, (usize, usize)>,
    /// What `IsMine` answers from.
    pub pools: Pools,
    /// `mapWallet`. `mapTxSpends` is every input of these, coinbases left out (:834).
    pub txs: BTreeMap<TxHash, Entry>,
    /// `setWalletUTXO`. It is state and not a cache: what is missing in it is no coin.
    pub utxos: BTreeSet<OutPoint>,
    /// `setLockedCoins`.
    pub locked: BTreeSet<OutPoint>,
    /// The locks in the file.
    stored_locks: BTreeSet<OutPoint>,
    /// The addresses that `IsAddressPreviouslySpent` is true for.
    pub reused: BTreeSet<Script>,
    order_pos_next: i64,
    last_block: BlockKey,
    /// The stored locator.
    best_block: Vec<BlockHash>,
    notices: Vec<Notice>,
}

pub(super) struct Entry {
    pub tx: TxRef,
    pub state: TxState,
    order_pos: i64,
    pub time_received: u32,
    pub time_smart: u32,
}

enum Event {
    Added(TxRef),
    Removed(TxRef, MempoolRemovalReason),
    Connected(BlockInfo),
    Disconnected(BlockInfo),
    InstantLock(TxRef),
    ChainLock(i32),
}

/// Keeps the chain's events until the step that made them is over.
#[derive(Default)]
struct Inbox(Mutex<VecDeque<Event>>);

impl Inbox {
    fn push(&self, event: Event) {
        lock(&self.0).push_back(event);
    }

    fn pop(&self) -> Option<Event> {
        lock(&self.0).pop_front()
    }
}

impl ChainNotifications for Inbox {
    fn transaction_added_to_mempool(&self, tx: &TxRef, _accept_time: i64, _sequence: u64) {
        self.push(Event::Added(tx.clone()));
    }
    fn transaction_removed_from_mempool(
        &self,
        tx: &TxRef,
        reason: MempoolRemovalReason,
        _sequence: u64,
    ) {
        self.push(Event::Removed(tx.clone(), reason));
    }
    fn block_connected(&self, block: &BlockInfo) {
        self.push(Event::Connected(block.clone()));
    }
    fn block_disconnected(&self, block: &BlockInfo) {
        self.push(Event::Disconnected(block.clone()));
    }
    fn updated_block_tip(&self) {}
    fn chain_state_flushed(&self, _locator: &[BlockHash]) {}
    fn notify_chain_lock(&self, block: &BlockKey) {
        self.push(Event::ChainLock(block.height));
    }
    fn notify_transaction_lock(&self, tx: &TxRef) {
        self.push(Event::InstantLock(tx.clone()));
    }
    fn advanced(&self, _to: &BlockKey) {}
    fn rewound(&self, _to: &BlockKey) {}
}

/// `CWalletTx::IsEquivalentTo`: only the input scripts differ.
// Core: wallet/transaction.cpp:8-15
fn is_equivalent(a: &TxRef, b: &TxRef) -> bool {
    let bare = |tx: &TxRef| {
        let inputs = tx.inputs().iter();
        Transaction::new(
            tx.raw().version(),
            tx.tx_type(),
            inputs
                .map(|input| TxIn::new(input.prevout(), vec![].into(), input.sequence()))
                .collect(),
            tx.outputs().to_vec(),
            tx.lock_time(),
            tx.extra_payload().to_vec(),
        )
    };
    bare(a) == bare(b)
}

/// The block hash and index that Core stores for a state, as a state.
// Core: wallet/transaction.h:80-116
fn stored(state: TxState) -> TxState {
    match state {
        TxState::InMempool => INACTIVE,
        TxState::Confirmed {
            block,
            pos,
            ..
        } => TxState::Confirmed {
            block,
            height: -1,
            pos,
        },
        TxState::Conflicted {
            block,
            ..
        } => TxState::Conflicted {
            block,
            height: -1,
        },
        TxState::Inactive {
            ..
        } => state,
    }
}

impl Model {
    pub fn chain(&self) -> &Arc<FakeChain> {
        &self.chain
    }

    /// Handles the events that are waiting.
    pub fn handle_events(&mut self) {
        while let Some(event) = self.inbox.pop() {
            self.handle(event);
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Added(tx) => self.added_to_mempool(&tx),
            Event::Removed(tx, reason) => self.removed_from_mempool(&tx, reason),
            Event::Connected(block) => self.block_connected(&block),
            Event::Disconnected(block) => self.block_disconnected(&block),
            Event::InstantLock(tx) => self.transaction_locked(&tx),
            Event::ChainLock(height) => self.notices.push(Notice::ChainLock(height)),
        }
    }

    // Core: :1680
    pub fn is_mine(&self, output: &TxOut) -> bool {
        self.place(output).is_some()
    }

    /// The pool and the index of an output's script, if it is the wallet's so far.
    fn place(&self, output: &TxOut) -> Option<(usize, usize)> {
        let (pool, index) = *self.places.get(output.script_pubkey().as_bytes())?;
        (index < self.pools[pool].1).then_some((pool, index))
    }

    /// `TopUp`.
    // Core: wallet/scriptpubkeyman.cpp:2379
    fn top_up(&mut self, pool: usize) {
        let (next, end) = &mut self.pools[pool];
        *end = (*next + KEYPOOL as usize).max(*end);
    }

    /// `MarkUnusedAddresses`.
    // Core: wallet/scriptpubkeyman.cpp:2447-2477
    fn mark_used(&mut self, output: &TxOut) {
        if let Some((pool, index)) = self.place(output) {
            self.pools[pool].0 = self.pools[pool].0.max(index + 1);
            self.top_up(pool);
        }
    }

    /// `GetNewDestination` of the pool's descriptor.
    // Core: wallet/scriptpubkeyman.cpp:2206-2237
    fn hand_out(&mut self, pool: usize) {
        self.top_up(pool);
        self.notices.push(Notice::HandedOut(scripts()[pool][self.pools[pool].0].clone()));
        self.pools[pool].0 += 1;
    }

    // Core: :1664, :1735-1750
    fn is_from_me(&self, tx: &TxRef) -> bool {
        let debit = |input: &TxIn| {
            let parent = self.txs.get(&input.prevout().txid())?;
            let output = parent.tx.outputs().get(input.prevout().index() as usize)?;
            self.is_mine(output).then_some(output.value())
        };
        tx.inputs().iter().filter_map(debit).sum::<i64>() > 0
    }

    // Core: :4134-4144
    pub fn depth(&self, entry: &Entry) -> i32 {
        match entry.state {
            TxState::Confirmed {
                height,
                ..
            } => self.last_block.height - height + 1,
            TxState::Conflicted {
                height,
                ..
            } => -(self.last_block.height - height + 1),
            TxState::InMempool
            | TxState::Inactive {
                ..
            } => 0,
        }
    }

    /// `mapTxSpends.equal_range`.
    fn spenders(&self, outpoint: OutPoint) -> Vec<TxHash> {
        let spends =
            |entry: &Entry| entry.tx.inputs().iter().any(|input| input.prevout() == outpoint);
        let entries = self.txs.iter().filter(|(_, entry)| !entry.tx.is_coinbase());
        entries.filter(|(_, entry)| spends(entry)).map(|(txid, _)| *txid).collect()
    }

    // Core: :791-806
    pub fn is_spent(&self, outpoint: OutPoint) -> bool {
        self.spenders(outpoint).iter().any(|spender| {
            let entry = &self.txs[spender];
            let depth = self.depth(entry);
            let abandoned = entry.state
                == TxState::Inactive {
                    abandoned: true,
                };
            depth > 0 || (depth == 0 && !abandoned)
        })
    }

    /// `NotifyTransactionChanged`.
    fn notify(&mut self, txid: TxHash, change: ChangeType) {
        let state = self.txs[&txid].state;
        self.notices.push(Notice::Changed(TxNotice {
            txid,
            change,
            state,
        }));
    }

    /// `LockCoin` with a batch when `persist`. False when it was locked already.
    // Core: :2873-2884
    fn lock_coin(&mut self, outpoint: OutPoint, persist: bool) -> bool {
        if persist {
            self.stored_locks.insert(outpoint);
        }
        self.locked.insert(outpoint)
    }

    /// `UnlockCoin`. A lock that only the file has stays there.
    // Core: :2886-2898
    fn unlock_coin(&mut self, outpoint: &OutPoint, persist: bool) -> bool {
        let was_locked = self.locked.remove(outpoint);
        if was_locked && persist {
            self.stored_locks.remove(outpoint);
        }
        was_locked
    }

    /// The `UnlockCoin` of a spend. A load reads the records in the order in which they were last
    /// written (sqlite.cpp:151, :320, :556), so it meets a lock that only the file has before the
    /// spend, which erases it (:1224). In two cases the model follows the wallet and not Core: a
    /// lock outlives an old spender that is written again (AD-WL2-2), and one that only the file had
    /// stays erased when the spender is removed (AD-WL2-3), which no sequence does.
    // Core: :816-826
    fn unlock_spent(&mut self, outpoint: &OutPoint) {
        self.locked.remove(outpoint);
        self.stored_locks.remove(outpoint);
    }

    /// `LockProTxCoins`.
    // Core: :2945-2951
    fn lock_collaterals(&mut self, outpoints: BTreeSet<OutPoint>) {
        let outputs: Vec<(TxRef, u32)> = outpoints
            .iter()
            .map(|outpoint| (self.txs[&outpoint.txid()].tx.clone(), outpoint.index()))
            .collect();
        for outpoint in self.chain.list_mn_collaterals(&outputs).expect("answers") {
            self.lock_coin(outpoint, true);
        }
    }

    /// `AddWalletUTXOs`: what it added, or with `all` every output that belongs in the set.
    // Core: :1237-1251
    fn add_utxos(&mut self, tx: &TxRef, all: bool) -> BTreeSet<OutPoint> {
        let mut added = BTreeSet::new();
        for (output, n) in tx.outputs().iter().zip(0..) {
            let outpoint = OutPoint::new(tx.txid(), n);
            if self.is_mine(output)
                && !self.is_spent(outpoint)
                && (self.utxos.insert(outpoint) || all)
            {
                added.insert(outpoint);
            }
        }
        added
    }

    /// `ReconcileWalletUTXOs`.
    // Core: :1253-1279
    fn reconcile(&mut self, tx: &TxRef) {
        let mut restored = BTreeSet::new();
        for input in tx.inputs() {
            let outpoint = input.prevout();
            let parent = self.txs.get(&outpoint.txid());
            let output = parent.and_then(|p| p.tx.outputs().get(outpoint.index() as usize));
            if !output.is_some_and(|output| self.is_mine(output)) {
                continue;
            }
            if self.is_spent(outpoint) {
                self.utxos.remove(&outpoint);
                self.unlock_spent(&outpoint);
            } else if self.utxos.insert(outpoint) {
                restored.insert(outpoint);
            }
        }
        self.lock_collaterals(restored);
    }

    // Core: :1086-1191
    fn add_to_wallet(&mut self, tx: &TxRef, state: TxState, rescanning_old_block: bool) {
        // Core: :1045-1061. The model's wallet avoids reuse.
        for input in tx.inputs() {
            let parent = self.txs.get(&input.prevout().txid());
            let output = parent.map(|p| &p.tx.outputs()[input.prevout().index() as usize]);
            if let Some(output) = output.filter(|output| self.is_mine(output)) {
                self.reused.insert(output.script_pubkey().as_bytes().to_vec());
            }
        }
        let txid = tx.txid();
        let inserted = !self.txs.contains_key(&txid);
        let candidates = if inserted {
            let time_received = u32::try_from(self.chain.now()).expect("a time Core can store");
            let entry = Entry {
                tx: tx.clone(),
                state,
                order_pos: self.order_pos_next,
                time_received,
                time_smart: self.time_smart(state, time_received, rescanning_old_block),
            };
            self.order_pos_next += 1;
            self.txs.insert(txid, entry);
            // Core: :816-841
            if !tx.is_coinbase() {
                for input in tx.inputs() {
                    self.utxos.remove(&input.prevout());
                    self.unlock_spent(&input.prevout());
                }
            }
            self.sync_meta_data(txid);
            self.add_utxos(tx, true)
        } else {
            let entry = self.txs.get_mut(&txid).expect("found");
            if mem::discriminant(&entry.state) != mem::discriminant(&state) {
                entry.state = state;
                self.reconcile(tx);
            } else {
                assert_eq!(stored(entry.state), stored(state), "Core: :1132-1133");
            }
            self.add_utxos(tx, false)
        };
        self.lock_collaterals(candidates);
        let change = if inserted {
            ChangeType::New
        } else {
            ChangeType::Updated
        };
        self.notify(txid, change);
        // Core: :1166-1173
        let block = match self.txs[&txid].state {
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
        self.notices.push(Notice::Added {
            txid,
            block,
        });
    }

    /// `ComputeTimeSmart`, before the new entry is in the map.
    // Core: :3105-3154
    fn time_smart(&self, state: TxState, time_received: u32, rescanning_old_block: bool) -> u32 {
        let (TxState::Confirmed {
            block,
            ..
        }
        | TxState::Conflicted {
            block,
            ..
        }) = state
        else {
            return time_received;
        };
        let Some(block) = self.chain.find_block(&block) else {
            return time_received;
        };
        let time = if rescanning_old_block {
            block.max_time
        } else {
            let mut latest_now = i64::from(time_received);
            let mut latest_entry = 0;
            let latest_tolerated = latest_now + 300;
            let mut newest_first: Vec<&Entry> = self.txs.values().collect();
            newest_first.sort_by_key(|entry| -entry.order_pos);
            for entry in newest_first {
                let time = match entry.time_smart {
                    0 => entry.time_received,
                    time => time,
                };
                if i64::from(time) <= latest_tolerated {
                    latest_entry = i64::from(time);
                    latest_now = latest_now.max(latest_entry);
                    break;
                }
            }
            latest_entry.max(block.time.min(latest_now))
        };
        u32::try_from(time).expect("a time Core can store")
    }

    /// `AddToSpends` of a new entry with `SyncMetaData`: it takes the smart time of the oldest
    /// transaction with the same input, when only the input scripts differ.
    // Core: :748-785, :816-841
    fn sync_meta_data(&mut self, txid: TxHash) {
        let tx = self.txs[&txid].tx.clone();
        for input in tx.inputs() {
            let spenders = self.spenders(input.prevout());
            let oldest = spenders.iter().min_by_key(|spender| self.txs[spender].order_pos);
            let Some(oldest) = oldest.map(|spender| &self.txs[spender]) else {
                continue;
            };
            if is_equivalent(&oldest.tx, &tx) {
                let time_smart = oldest.time_smart;
                self.txs.get_mut(&txid).expect("just added").time_smart = time_smart;
            }
        }
    }

    /// `SyncTransaction` with `AddToWalletIfInvolvingMe`. Every caller here updates what the wallet
    /// has.
    // Core: :1281-1352, :1500-1513
    fn sync_transaction(&mut self, tx: &TxRef, state: TxState, rescanning_old_block: bool) {
        if let TxState::Confirmed {
            block,
            height,
            ..
        } = state
        {
            for input in tx.inputs() {
                for spender in self.spenders(input.prevout()) {
                    if spender != tx.txid() {
                        self.mark_conflicted(block, height, spender);
                    }
                }
            }
        }
        if self.txs.contains_key(&tx.txid())
            || tx.outputs().iter().any(|output| self.is_mine(output))
            || self.is_from_me(tx)
        {
            // Core: :1316-1337
            tx.outputs().iter().for_each(|output| self.mark_used(output));
            self.add_to_wallet(tx, state, rescanning_old_block);
        }
    }

    // Core: :1424-1452
    fn mark_conflicted(&mut self, block: BlockHash, height: i32, txid: TxHash) {
        let conflict_confirms = -(self.last_block.height - height + 1);
        if conflict_confirms >= 0 {
            return;
        }
        let conflicted = TxState::Conflicted {
            block,
            height,
        };
        self.update_recursively(txid, false, |model, entry| {
            (conflict_confirms < model.depth(entry)).then_some(conflicted)
        });
    }

    /// `RecursiveUpdateTxState`: `update` gives the new state, if there is one.
    // Core: :1454-1498
    fn update_recursively(
        &mut self,
        txid: TxHash,
        notify: bool,
        update: impl Fn(&Model, &Entry) -> Option<TxState>,
    ) {
        let mut todo = BTreeSet::from([txid]);
        let mut done = BTreeSet::new();
        while let Some(now) = todo.pop_first() {
            done.insert(now);
            let Some(state) = update(self, &self.txs[&now]) else {
                continue;
            };
            let entry = self.txs.get_mut(&now).expect("a wallet transaction");
            entry.state = state;
            let tx = entry.tx.clone();
            let outputs = tx.outputs().len();
            for spender in (0..outputs).flat_map(|n| self.spenders(OutPoint::new(now, n as u32))) {
                if !done.contains(&spender) {
                    todo.insert(spender);
                }
            }
            if notify {
                self.notify(now, ChangeType::Updated);
            }
            self.reconcile(&tx);
        }
    }

    /// `RefreshMempoolStatus`.
    // Core: :115-122
    fn refresh_mempool_status(&mut self, txid: &TxHash) {
        let Some(entry) = self.txs.get_mut(txid) else {
            return;
        };
        if self.chain.is_in_mempool(txid) {
            entry.state = TxState::InMempool;
        } else if entry.state == TxState::InMempool {
            entry.state = INACTIVE;
        }
    }

    // Core: :1515-1524
    fn added_to_mempool(&mut self, tx: &TxRef) {
        self.sync_transaction(tx, TxState::InMempool, false);
        self.refresh_mempool_status(&tx.txid());
    }

    // Core: :1526-1570
    fn removed_from_mempool(&mut self, tx: &TxRef, reason: MempoolRemovalReason) {
        if reason == MempoolRemovalReason::Conflict {
            self.sync_transaction(tx, INACTIVE, false);
        } else {
            self.refresh_mempool_status(&tx.txid());
        }
    }

    // Core: :1572-1596
    fn block_connected(&mut self, block: &BlockInfo) {
        self.last_block = block.key;
        for (tx, pos) in block.data.txs().iter().zip(0..) {
            let state = TxState::Confirmed {
                block: block.key.hash,
                height: block.key.height,
                pos,
            };
            self.sync_transaction(tx, state, false);
            self.removed_from_mempool(tx, MempoolRemovalReason::Block);
        }
    }

    // Core: :1598-1645
    fn block_disconnected(&mut self, block: &BlockInfo) {
        for tx in block.data.txs() {
            self.sync_transaction(tx, INACTIVE, false);
            for input in tx.inputs() {
                for spender in self.spenders(input.prevout()) {
                    self.update_recursively(spender, false, |_, entry| match entry.state {
                        TxState::Conflicted {
                            height,
                            ..
                        } if height >= block.key.height => Some(INACTIVE),
                        _ => None,
                    });
                }
            }
        }
        self.last_block = BlockKey {
            hash: block.prev,
            height: block.key.height - 1,
        };
    }

    // Core: :3907-3915
    fn transaction_locked(&mut self, tx: &TxRef) {
        if self.txs.contains_key(&tx.txid()) {
            self.notify(tx.txid(), ChangeType::Updated);
            self.notices.push(Notice::Locked(tx.txid()));
        }
    }

    /// `AbandonTransaction`, and false too for a transaction that is not in the wallet.
    // Core: :1378-1410, wallet/rpc/transactions.cpp:848-853
    fn abandon(&mut self, txid: &TxHash) -> bool {
        let Some(entry) = self.txs.get(txid) else {
            return false;
        };
        if self.depth(entry) != 0
            || entry.state == TxState::InMempool
            || self.chain.is_instant_send_locked(txid)
        {
            return false;
        }
        self.update_recursively(*txid, true, |_, entry| match entry.state {
            TxState::Conflicted {
                ..
            }
            | TxState::Inactive {
                abandoned: true,
            } => None,
            TxState::Inactive {
                abandoned: false,
            } => Some(TxState::Inactive {
                abandoned: true,
            }),
            state => panic!("Core: :1392-1393: {state:?}"),
        });
        true
    }

    // Core: :2497-2541
    fn commit(&mut self, tx: &TxRef) {
        self.add_to_wallet(tx, INACTIVE, false);
        let mut told = BTreeSet::new();
        for input in tx.inputs() {
            let parent = input.prevout().txid();
            if told.insert(parent) {
                self.notify(parent, ChangeType::Updated);
            }
        }
        self.submit(&tx.txid(), true);
    }

    /// `SubmitTxMemoryPoolAndRelay` with `CanTxBeResent`.
    // Core: :2184-2222
    fn submit(&mut self, txid: &TxHash, relay: bool) {
        let entry = &self.txs[txid];
        let abandoned = TxState::Inactive {
            abandoned: true,
        };
        if entry.state != abandoned
            && !entry.tx.is_coinbase()
            && self.depth(entry) == 0
            && !self.chain.is_instant_send_locked(txid)
            && self.chain.broadcast_transaction(&entry.tx, 0, relay).is_ok()
        {
            self.txs.get_mut(txid).expect("found").state = TxState::InMempool;
        }
    }

    // Core: :148-151, :5355-5368
    fn unload(&mut self) {
        self.best_block = self.chain.active_chain_locator(&self.last_block.hash);
        self.handler = None;
    }

    /// What `LoadWallet` and `TopUpKeyPool` do to the coins and pools.
    // Core: :2563-2574, :3543
    fn load_coins(&mut self) {
        self.locked.clone_from(&self.stored_locks);
        self.utxos.clear();
        self.add_all_utxos();
        // The CoinJoin descriptor is not an active one (:4458).
        self.top_up(0);
        self.top_up(1);
    }

    fn add_all_utxos(&mut self) -> BTreeSet<OutPoint> {
        let txs: Vec<TxRef> = self.txs.values().map(|entry| entry.tx.clone()).collect();
        txs.iter().flat_map(|tx| self.add_utxos(tx, true)).collect()
    }

    fn load(&mut self) {
        // `AddToSpends` can also copy the smart time of another clone here (:1224, :816-831). That
        // depends on the order in which SQLite returns the rows, so it is left out.
        // Core: :1193-1220. MarkConflicted at :1230 does nothing yet: the last height is still -1
        // (wallet.h:482, :1432, :2567).
        for entry in self.txs.values_mut() {
            entry.state = stored(entry.state);
            if let TxState::Confirmed {
                block,
                height,
                ..
            }
            | TxState::Conflicted {
                block,
                height,
            } = &mut entry.state
            {
                match self.chain.find_block(block).filter(|found| found.in_active_chain) {
                    Some(found) => *height = found.key.height,
                    None => entry.state = INACTIVE,
                }
            }
        }

        // Core: :2563
        self.last_block = self.chain.tip().expect("a genesis block");
        self.load_coins();

        // Core: :3599-3690. The keys are as old as the chain, so nothing is too old to scan.
        self.handler = Some(self.chain.handle_notifications(self.inbox.clone()));
        let fork = self.chain.find_locator_fork(&self.best_block).unwrap_or(0);
        if self.last_block.height != fork {
            for height in fork..=self.last_block.height {
                self.scan_block(height);
            }
            self.request_mempool_transactions();
        }
        // Core: :134, :294-295, :2589-2599
        let coins = self.add_all_utxos();
        self.lock_collaterals(coins);

        // Core: :2278-2311, :3730-3738
        let mut unconfirmed: Vec<(i64, TxHash)> = self
            .txs
            .iter()
            .filter(|(_, entry)| matches!(entry.state, INACTIVE | TxState::InMempool))
            .map(|(txid, entry)| (entry.order_pos, *txid))
            .collect();
        unconfirmed.sort_unstable();
        for (_, txid) in unconfirmed {
            self.submit(&txid, false);
        }
        self.request_mempool_transactions();
    }

    // Core: :2107-2123
    fn scan_block(&mut self, height: i32) {
        let hash = self.chain.block_hash(height).expect("on the active chain");
        let block = self.chain.read_block(&hash).expect("reads").expect("has data");
        for (tx, pos) in block.txs().iter().zip(0..) {
            let state = TxState::Confirmed {
                block: hash,
                height,
                pos,
            };
            self.sync_transaction(tx, state, true);
        }
    }

    fn request_mempool_transactions(&mut self) {
        let mempool = Inbox::default();
        self.chain.request_mempool_transactions(&mempool);
        while let Some(event) = mempool.pop() {
            self.handle(event);
        }
    }
}

impl Subject for Model {
    fn new() -> Model {
        let chain = FakeChain::new();
        let inbox = Arc::<Inbox>::default();
        let places = scripts()
            .iter()
            .zip(0..)
            .flat_map(|(pool, n)| pool.iter().cloned().zip((0..).map(move |index| (n, index))));
        Model {
            handler: Some(chain.handle_notifications(inbox.clone())),
            inbox,
            places: places.collect(),
            pools: [(0, KEYPOOL as usize); 3],
            txs: BTreeMap::new(),
            utxos: BTreeSet::new(),
            locked: BTreeSet::new(),
            stored_locks: BTreeSet::new(),
            reused: BTreeSet::new(),
            order_pos_next: 0,
            last_block: chain.tip().expect("a genesis block"),
            best_block: Vec::new(),
            notices: Vec::new(),
            chain,
        }
    }

    fn apply(&mut self, step: &Step) -> bool {
        step.drive(&self.chain);
        let mut done = true;
        match step {
            Step::Send {
                tx,
                ..
            } => self.commit(tx),
            Step::Abandon(tx) => done = self.abandon(&tx.txid()),
            Step::Lock {
                outpoint,
                persist,
            } => done = self.lock_coin(*outpoint, *persist),
            Step::Unlock {
                outpoint,
                persist,
            } => done = self.unlock_coin(outpoint, *persist),
            Step::HandOut(pool) => self.hand_out(*pool),
            Step::Unload => self.unload(),
            Step::Load {
                ..
            } => self.load(),
            _ => {}
        }
        self.handle_events();
        done
    }

    fn picture(&mut self) -> Option<Picture> {
        self.handler.as_ref()?;
        let picture = |(txid, entry): (&TxHash, &Entry)| {
            let outputs = 0..entry.tx.outputs().len() as u32;
            let picture = TxPicture {
                state: entry.state,
                order_pos: entry.order_pos,
                time_received: entry.time_received,
                time_smart: entry.time_smart,
                spent: outputs.filter(|n| self.is_spent(OutPoint::new(*txid, *n))).collect(),
            };
            (*txid, picture)
        };
        Some(Picture {
            last_block: self.last_block,
            txs: self.txs.iter().map(picture).collect(),
            money: self.money(),
            notices: mem::take(&mut self.notices),
            offered: self.chain.take_offered(),
        })
    }
}
