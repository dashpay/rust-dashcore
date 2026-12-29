use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, ThreadId};

use dash_consensus::primitives::{BlockHash, BlockHeader, OutPoint, TxHash};
use dash_consensus::{Block, Header, TxRef};

use super::{Listeners, lock};
use crate::chain::*;
use crate::events::Subscription;
use crate::no_chain::NoChain;
use crate::{Amount, Script};

type Event = Box<dyn Fn(&dyn ChainNotifications) + Send>;

/// A chain that starts with its genesis block and grows when a test says so. Each change reaches
/// the sinks, in order, before the call that made it returns; a change a sink makes itself
/// follows once that sink returns. Fees and limits are [`NoChain`]'s.
pub struct FakeChain {
    state: Mutex<State>,
    sinks: Listeners<dyn ChainNotifications>,
    events: Mutex<VecDeque<Event>>,
    /// The thread that is delivering `events`.
    deliverer: Mutex<Option<ThreadId>>,
    delivered: Condvar,
    on_read: Mutex<Option<OnRead>>,
    on_filter: Mutex<Option<OnRead>>,
}

struct State {
    blocks: BTreeMap<BlockHash, BlockInfo>,
    /// The active chain by height.
    active: Vec<BlockHash>,
    mempool: Vec<TxRef>,
    sequence: u64,
    time: i64,
    timers: BTreeMap<String, Timer>,
    broadcasts: Vec<TxRef>,
    offered: Vec<(TxHash, bool)>,
    broadcast_error: Option<String>,
    instant_locked: BTreeSet<TxHash>,
    chain_lock: Option<BlockKey>,
    mn_collaterals: BTreeSet<OutPoint>,
    settings: BTreeMap<String, String>,
    settings_read_only: bool,
    init_warnings: Vec<String>,
    misc_warning: String,
    scans_for_wallets: bool,
    scan_requests: Vec<(String, i32)>,
    older_scan_requests: Vec<(String, i64)>,
    /// The height of the first block it knows.
    start: i32,
    /// The blocks whose data is gone.
    pruned: BTreeSet<BlockHash>,
    /// With a block filter index, the blocks that it lacks.
    unfiltered: Option<BTreeSet<BlockHash>>,
    shutdown_requested: bool,
    stopped: bool,
}

type OnRead = Arc<dyn Fn(BlockKey) + Send + Sync>;

struct Timer {
    due: i64,
    run: Box<dyn FnOnce() + Send>,
}

struct FakeHandler(#[expect(dead_code, reason = "its drop unsubscribes")] Subscription);

impl Handler for FakeHandler {
    fn disconnect(self: Box<Self>) {}
}

fn spends(tx: &TxRef) -> impl Iterator<Item = OutPoint> {
    tx.raw().inputs().iter().map(|input| input.prevout())
}

impl State {
    fn tip(&self) -> BlockKey {
        self.blocks[&self.active[self.active.len() - 1]].key
    }

    fn at(&self, height: i32) -> Option<&BlockInfo> {
        self.blocks.get(self.active.get(usize::try_from(height).ok()?)?)
    }

    fn is_active(&self, key: &BlockKey) -> bool {
        self.at(key.height).is_some_and(|block| block.key == *key)
    }

    /// `hash` and its ancestors, down to the genesis block.
    fn ancestors(&self, hash: &BlockHash) -> impl Iterator<Item = &BlockInfo> {
        std::iter::successors(self.blocks.get(hash), move |block| self.blocks.get(&block.prev))
    }

    fn active_txs(&self) -> impl Iterator<Item = (i32, &TxRef)> {
        self.active.iter().zip(0..).flat_map(move |(hash, height)| {
            self.blocks[hash].data.txs().iter().map(move |tx| (height, tx))
        })
    }

    /// What a basic filter is made of: the scripts of the block's outputs, without those that start
    /// with OP_RETURN, and of the outputs it spends.
    // Core: blockfilter.cpp:187 BasicFilterElements
    fn filter_scripts<'a>(&'a self, block: &'a BlockInfo) -> BTreeSet<&'a [u8]> {
        let txs = || self.blocks.values().flat_map(|block| block.data.txs());
        let mut scripts = BTreeSet::new();
        for tx in block.data.txs() {
            let made = tx.raw().outputs().iter().map(|out| out.script_pubkey().as_bytes());
            scripts.extend(made.filter(|script| script.first() != Some(&0x6a)));
            for spent in spends(tx) {
                let from = txs().find(|tx| tx.txid() == spent.txid());
                let out = from.and_then(|tx| tx.raw().outputs().get(spent.index() as usize));
                scripts.extend(out.map(|out| out.script_pubkey().as_bytes()));
            }
        }
        scripts.remove(&[][..]);
        scripts
    }

    fn is_spent(&self, outpoint: &OutPoint) -> bool {
        self.active_txs().any(|(_, tx)| spends(tx).any(|spent| spent == *outpoint))
    }

    /// The caller tells of the block.
    fn connect(&mut self, txs: Vec<TxRef>, events: &mut VecDeque<Event>) -> BlockInfo {
        let prev = self.active.last().copied().unwrap_or_default();
        let merkle_root = Block::new(Header::new(BlockHeader::default()), txs.clone()).merkle().0;
        // The nonce tells apart two blocks with one parent and the same transactions.
        let nonce = u32::try_from(self.blocks.len()).expect("a small chain");
        let time = u32::try_from(self.time).expect("a time a block can carry");
        let raw = BlockHeader::new(0x2000_0000, prev, merkle_root, time, 0x207f_ffff, nonce);
        let data = Arc::new(Block::new(Header::new(raw), txs));
        let key = BlockKey {
            hash: data.hash(),
            height: i32::try_from(self.active.len()).expect("a small chain"),
        };
        let max_time =
            self.blocks.get(&prev).map_or(self.time, |prev| prev.max_time.max(self.time));
        let block = BlockInfo {
            key,
            prev,
            time: self.time,
            max_time,
            data,
        };
        self.blocks.insert(key.hash, block.clone());
        self.connect_block(&block, events);
        block
    }

    /// Whether the mempool takes back a transaction of a block that is gone. A parent that no block
    /// ever had is taken to be there.
    fn takes_back(&self, tx: &TxRef) -> bool {
        let is_there = |parent: TxHash| {
            let is_parent = |tx: &TxRef| tx.txid() == parent;
            self.active_txs().any(|(_, tx)| is_parent(tx))
                || self.mempool.iter().any(is_parent)
                || !self.blocks.values().any(|block| block.data.txs().iter().any(is_parent))
        };
        let is_spent = |input: OutPoint| {
            self.is_spent(&input)
                || self.mempool.iter().any(|tx| spends(tx).any(|other| other == input))
        };
        !tx.is_coinbase() && spends(tx).all(|input| !is_spent(input) && is_there(input.txid()))
    }

    /// The caller tells of the block.
    fn connect_block(&mut self, block: &BlockInfo, events: &mut VecDeque<Event>) {
        // Core: txmempool.cpp removeForBlock, removeConflicts
        for tx in block.data.txs() {
            self.mempool.retain(|other| other.txid() != tx.txid());
            for input in spends(tx) {
                let rival = self.mempool.iter().find(|tx| spends(tx).any(|other| other == input));
                if let Some(rival) = rival.map(|tx| tx.txid()) {
                    self.remove_family(rival, MempoolRemovalReason::Conflict, events);
                }
            }
        }
        self.active.push(block.key.hash);
    }

    /// Disconnects the blocks from `height` on, and connects those of `connect`. A disconnected
    /// transaction goes back to the mempool when the new chain allows it.
    fn replace(
        &mut self,
        height: usize,
        events: &mut VecDeque<Event>,
        connect: impl FnOnce(&mut State, &mut VecDeque<Event>) -> Vec<BlockInfo>,
    ) {
        assert!(height > 0, "the genesis block stays");
        let gone = self.active.split_off(height);
        let gone: Vec<BlockInfo> = gone.iter().map(|hash| self.blocks[hash].clone()).collect();
        let txs_back: Vec<TxRef> =
            gone.iter().flat_map(|block| block.data.txs()).cloned().collect();
        for block in gone.into_iter().rev() {
            events.push_back(Box::new(move |sink| sink.block_disconnected(&block)));
        }
        let new = connect(self, events);
        for tx in txs_back {
            if self.active_txs().any(|(_, other)| other.txid() == tx.txid()) {
                continue;
            }
            if self.takes_back(&tx) {
                self.add(tx, events);
            } else {
                self.remove_family(tx.txid(), MempoolRemovalReason::Reorg, events);
            }
        }
        for block in new {
            events.push_back(Box::new(move |sink| sink.block_connected(&block)));
        }
        events.push_back(Box::new(|sink| sink.updated_block_tip()));
    }

    fn add(&mut self, tx: TxRef, events: &mut VecDeque<Event>) {
        if self.mempool.iter().any(|other| other.txid() == tx.txid()) {
            return;
        }
        self.mempool.push(tx.clone());
        self.sequence += 1;
        let (time, sequence) = (self.time, self.sequence);
        events.push_back(Box::new(move |sink| {
            sink.transaction_added_to_mempool(&tx, time, sequence);
        }));
    }

    /// `removeRecursive`: `root`, if it is there, and its descendants, in the order of their hashes.
    // Core: txmempool.cpp:913
    fn remove_family(
        &mut self,
        root: TxHash,
        reason: MempoolRemovalReason,
        events: &mut VecDeque<Event>,
    ) {
        let mut family = BTreeSet::from([root]);
        loop {
            let children = self.mempool.iter().filter(|tx| {
                !family.contains(&tx.txid()) && spends(tx).any(|i| family.contains(&i.txid()))
            });
            let children: Vec<TxHash> = children.map(|tx| tx.txid()).collect();
            if children.is_empty() {
                break;
            }
            family.extend(children);
        }
        for txid in family {
            self.remove(events, reason, |tx| tx.txid() == txid);
        }
    }

    fn remove(
        &mut self,
        events: &mut VecDeque<Event>,
        reason: MempoolRemovalReason,
        which: impl Fn(&TxRef) -> bool,
    ) {
        let (gone, kept): (Vec<TxRef>, _) =
            std::mem::take(&mut self.mempool).into_iter().partition(|tx| which(tx));
        self.mempool = kept;
        for tx in gone {
            self.sequence += 1;
            let sequence = self.sequence;
            events.push_back(Box::new(move |sink| {
                sink.transaction_removed_from_mempool(&tx, reason, sequence);
            }));
        }
    }
}

/// Ends a delivery, also when a sink panics.
struct EndOfDelivery<'a>(&'a FakeChain);

impl Drop for EndOfDelivery<'_> {
    fn drop(&mut self) {
        *lock(&self.0.deliverer) = None;
        self.0.delivered.notify_all();
    }
}

impl FakeChain {
    pub fn new() -> Arc<FakeChain> {
        Self::from_time(1_700_000_000)
    }

    /// A chain whose genesis block has another time, and so another hash.
    pub fn from_time(time: i64) -> Arc<FakeChain> {
        let mut state = State {
            blocks: BTreeMap::new(),
            active: Vec::new(),
            mempool: Vec::new(),
            sequence: 0,
            time,
            timers: BTreeMap::new(),
            broadcasts: Vec::new(),
            offered: Vec::new(),
            broadcast_error: None,
            instant_locked: BTreeSet::new(),
            chain_lock: None,
            mn_collaterals: BTreeSet::new(),
            settings: BTreeMap::new(),
            settings_read_only: false,
            init_warnings: Vec::new(),
            misc_warning: String::new(),
            scans_for_wallets: false,
            scan_requests: Vec::new(),
            older_scan_requests: Vec::new(),
            start: 0,
            pruned: BTreeSet::new(),
            unfiltered: None,
            shutdown_requested: false,
            stopped: false,
        };
        state.connect(Vec::new(), &mut VecDeque::new());
        Arc::new(FakeChain {
            state: Mutex::new(state),
            sinks: Listeners::new(),
            events: Mutex::default(),
            deliverer: Mutex::new(None),
            delivered: Condvar::new(),
            on_read: Mutex::default(),
            on_filter: Mutex::default(),
        })
    }

    /// Connects a block of exactly `txs` at the current time. Its transactions leave the mempool
    /// without an event, as in Core, and what conflicts with them leaves it with one.
    pub fn mine(&self, txs: Vec<TxRef>) -> BlockKey {
        self.change(|state, events| {
            let block = state.connect(txs, events);
            let key = block.key;
            events.push_back(Box::new(move |sink| sink.block_connected(&block)));
            events.push_back(Box::new(|sink| sink.updated_block_tip()));
            key
        })
    }

    /// Disconnects `depth` blocks, then connects one block for each entry of `txs`, all in one step.
    /// A disconnected transaction goes back to the mempool when the new chain allows it. When not,
    /// its descendants leave the mempool. What becomes of the mempool is told before the new blocks.
    // Core: validation.cpp ActivateBestChainStep, MaybeUpdateMempoolForReorg
    pub fn reorg(&self, depth: u32, txs: Vec<Vec<TxRef>>) {
        self.change(|state, events| {
            let height = state.active.len() - depth as usize;
            state.replace(height, events, |state, events| {
                txs.into_iter().map(|txs| state.connect(txs, events)).collect()
            });
        });
    }

    /// Makes `tip`, a block that has left the chain, its tip again. It is told as one step of Core,
    /// as a [`reorg`](Self::reorg) is, also where Core needs more than one.
    pub fn return_to(&self, tip: &BlockHash) {
        self.change(|state, events| {
            let left = state.ancestors(tip).take_while(|block| !state.is_active(&block.key));
            let mut back: Vec<BlockInfo> = left.cloned().collect();
            back.reverse();
            let first = back.first().expect("a block that is not active").key.height;
            let height = usize::try_from(first).expect("a height");
            state.replace(height, events, |state, events| {
                for block in &back {
                    state.connect_block(block, events);
                }
                back
            });
        });
    }

    pub fn add_to_mempool(&self, tx: TxRef) {
        self.change(|state, events| state.add(tx, events));
    }

    pub fn remove_from_mempool(&self, txid: &TxHash, reason: MempoolRemovalReason) {
        self.change(|state, events| state.remove(events, reason, |tx| tx.txid() == *txid));
    }

    /// `setmocktime`: what [`WalletChain::now`] returns and the next block carries.
    pub fn set_time(&self, time: i64) {
        lock(&self.state).time = time;
    }

    /// Runs the timers that are due, on this thread.
    pub fn fire_timers(&self) {
        let due: Vec<Timer> = {
            let mut state = lock(&self.state);
            let now = state.time;
            let timers = std::mem::take(&mut state.timers).into_iter();
            let (due, later): (BTreeMap<_, _>, _) = timers.partition(|(_, timer)| timer.due <= now);
            state.timers = later;
            due.into_values().collect()
        };
        for timer in due {
            (timer.run)();
        }
    }

    /// Gives `tx` an InstantSend lock.
    pub fn lock_transaction(&self, tx: TxRef) {
        self.change(|state, events| {
            state.instant_locked.insert(tx.txid());
            events.push_back(Box::new(move |sink| sink.notify_transaction_lock(&tx)));
        });
    }

    /// Gives the tip a ChainLock.
    pub fn lock_tip(&self) {
        self.change(|state, events| {
            let tip = state.tip();
            state.chain_lock = Some(tip);
            events.push_back(Box::new(move |sink| sink.notify_chain_lock(&tip)));
        });
    }

    /// Makes `outpoint` a masternode's collateral.
    pub fn add_mn_collateral(&self, outpoint: OutPoint) {
        lock(&self.state).mn_collaterals.insert(outpoint);
    }

    /// Every transaction that was broadcast, in order.
    pub fn broadcasts(&self) -> Vec<TxRef> {
        lock(&self.state).broadcasts.clone()
    }

    /// What [`WalletChain::broadcast_transaction`] was asked for since the last call of this, in
    /// order: the transaction and whether to relay it. Refused ones are there too.
    pub fn take_offered(&self) -> Vec<(TxHash, bool)> {
        std::mem::take(&mut lock(&self.state).offered)
    }

    pub(super) fn refuses_broadcasts(&self) -> bool {
        lock(&self.state).broadcast_error.is_some()
    }

    /// Refuses every broadcast with `error` until it is `None` again.
    pub fn refuse_broadcasts(&self, error: Option<&str>) {
        lock(&self.state).broadcast_error = error.map(str::to_owned);
    }

    /// Makes [`WalletChain::update_rw_setting`] fail.
    pub fn set_settings_read_only(&self, read_only: bool) {
        lock(&self.state).settings_read_only = read_only;
    }

    /// What [`WalletChain::init_warning`] was told so far.
    pub fn init_warnings(&self) -> Vec<String> {
        lock(&self.state).init_warnings.clone()
    }

    /// What [`WalletChain::set_misc_warning`] was told last; empty before.
    pub fn misc_warning(&self) -> String {
        lock(&self.state).misc_warning.clone()
    }

    /// Makes it a light client's chain: see [`WalletChain::scans_for_wallets`].
    pub fn set_scans_for_wallets(&self, scans: bool) {
        lock(&self.state).scans_for_wallets = scans;
    }

    /// Takes what [`WalletChain::request_scan`] was asked.
    pub fn take_scan_requests(&self) -> Vec<(String, i32)> {
        std::mem::take(&mut lock(&self.state).scan_requests)
    }

    /// Takes what [`WalletChain::request_older_scan`] was asked.
    pub fn take_older_scan_requests(&self) -> Vec<(String, i64)> {
        std::mem::take(&mut lock(&self.state).older_scan_requests)
    }

    /// Makes it a chain that starts at a checkpoint: it knows none of the blocks below `height`,
    /// and has no tip before it gets there.
    pub fn start_at(&self, height: i32) {
        lock(&self.state).start = height;
    }

    /// Drops the data of the active chain's blocks in `heights`.
    pub fn prune(&self, heights: RangeInclusive<i32>) {
        let mut state = lock(&self.state);
        let gone: Vec<_> = heights.filter_map(|h| Some(state.at(h)?.key.hash)).collect();
        state.pruned.extend(gone);
    }

    /// Gives every pruned block its data again.
    pub fn unprune(&self) {
        lock(&self.state).pruned.clear();
    }

    /// Gives the node a block filter index, which lacks the active blocks at `without`.
    pub fn index_filters(&self, without: &[i32]) {
        let mut state = lock(&self.state);
        let lacks = without.iter().filter_map(|&height| Some(state.at(height)?.key.hash)).collect();
        state.unfiltered = Some(lacks);
    }

    /// What [`WalletChain::shutdown_requested`] returns.
    pub fn request_shutdown(&self, requested: bool) {
        lock(&self.state).shutdown_requested = requested;
    }

    /// Calls `f` with each block that is read, before its data is returned. It may change the
    /// chain.
    pub fn on_read(&self, f: impl Fn(BlockKey) + Send + Sync + 'static) {
        *lock(&self.on_read) = Some(Arc::new(f));
    }

    /// From here on [`WalletChain::sync_notifications`] says that the chain has stopped.
    pub fn stop(&self) {
        lock(&self.state).stopped = true;
    }

    /// Calls `f` with each block that has a filter when it was asked, before the answer is returned.
    /// It may change the chain.
    pub fn on_filter(&self, f: impl Fn(BlockKey) + Send + Sync + 'static) {
        *lock(&self.on_filter) = Some(Arc::new(f));
    }

    /// Applies `f` and delivers its events.
    fn change<T>(&self, f: impl FnOnce(&mut State, &mut VecDeque<Event>) -> T) -> T {
        let out = f(&mut lock(&self.state), &mut lock(&self.events));
        self.deliver();
        out
    }

    /// Delivers what is queued, after another thread's delivery. False when this thread is in one
    /// already: that one delivers it.
    fn deliver(&self) -> bool {
        let me = thread::current().id();
        let mut deliverer = lock(&self.deliverer);
        while let Some(thread) = *deliverer {
            if thread == me {
                return false;
            }
            deliverer = self.delivered.wait(deliverer).unwrap_or_else(PoisonError::into_inner);
        }
        *deliverer = Some(me);
        drop(deliverer);
        let _end = EndOfDelivery(self);
        loop {
            let event = lock(&self.events).pop_front();
            let Some(event) = event else {
                return true;
            };
            self.sinks.each(|sink| event(sink));
        }
    }
}

impl WalletChain for FakeChain {
    fn tip(&self) -> Option<BlockKey> {
        let state = lock(&self.state);
        Some(state.tip()).filter(|tip| tip.height >= state.start)
    }
    fn block_hash(&self, height: i32) -> Option<BlockHash> {
        let state = lock(&self.state);
        // The genesis block is known also when the chain starts later.
        let is_known = height == 0 || height >= state.start;
        state.at(height).filter(|_| is_known).map(|block| block.key.hash)
    }
    fn find_block(&self, hash: &BlockHash) -> Option<BlockMeta> {
        let state = lock(&self.state);
        let block = state.blocks.get(hash)?;
        let mut times: Vec<i64> = state.ancestors(hash).take(11).map(|block| block.time).collect();
        times.sort_unstable();
        let in_active_chain = state.is_active(&block.key);
        Some(BlockMeta {
            key: block.key,
            time: block.time,
            max_time: block.max_time,
            mtp: times[times.len() / 2],
            in_active_chain,
            next: state
                .at(block.key.height + 1)
                .filter(|_| in_active_chain)
                .map(|next| next.key.hash),
            has_data: !state.pruned.contains(hash),
        })
    }
    fn read_block(&self, hash: &BlockHash) -> Result<Option<Arc<Block>>, ChainError> {
        let (key, data) = {
            let state = lock(&self.state);
            let Some(block) = state.blocks.get(hash) else {
                return Ok(None);
            };
            (block.key, (!state.pruned.contains(hash)).then(|| block.data.clone()))
        };
        let on_read = lock(&self.on_read).clone();
        if let Some(on_read) = on_read {
            on_read(key);
        }
        Ok(data)
    }
    fn have_block_on_disk(&self, height: i32) -> bool {
        let state = lock(&self.state);
        state.at(height).is_some_and(|block| !state.pruned.contains(&block.key.hash))
    }
    fn has_blocks(&self, hash: &BlockHash, min_height: i32, max_height: Option<i32>) -> bool {
        let state = lock(&self.state);
        let wanted = min_height..=max_height.unwrap_or(i32::MAX);
        state.blocks.contains_key(hash)
            && (state.start == 0 || min_height > state.start)
            && state
                .ancestors(hash)
                .filter(|block| wanted.contains(&block.key.height))
                .all(|block| !state.pruned.contains(&block.key.hash))
    }
    fn have_pruned(&self) -> bool {
        let state = lock(&self.state);
        !state.pruned.is_empty() || state.start > 0
    }
    fn tip_locator(&self) -> Vec<BlockHash> {
        self.tip().map_or_else(Vec::new, |tip| self.active_chain_locator(&tip.hash))
    }
    /// Every block, where Core's leaves gaps.
    fn active_chain_locator(&self, hash: &BlockHash) -> Vec<BlockHash> {
        let state = lock(&self.state);
        let is_known = |key: &BlockKey| key.height == 0 || key.height >= state.start;
        state.ancestors(hash).map(|block| block.key).filter(is_known).map(|key| key.hash).collect()
    }
    fn find_locator_fork(&self, locator: &[BlockHash]) -> Option<i32> {
        let state = lock(&self.state);
        let mut known = locator.iter().filter_map(|hash| state.blocks.get(hash));
        let known = known.find(|block| state.is_active(&block.key)).map(|block| block.key.height);
        match state.start {
            0 => Some(known.unwrap_or(0)),
            start => known.filter(|height| *height >= start),
        }
    }
    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Option<BlockKey> {
        let state = lock(&self.state);
        let mut active = state.active.iter().map(|hash| &state.blocks[hash]);
        active
            .find(|block| {
                block.max_time >= min_time && block.key.height >= min_height.max(state.start)
            })
            .map(|block| block.key)
    }
    fn find_ancestor_by_height(&self, hash: &BlockHash, height: i32) -> Option<BlockKey> {
        let state = lock(&self.state);
        state.ancestors(hash).map(|block| block.key).find(|key| key.height == height)
    }
    fn is_ancestor(&self, hash: &BlockHash, ancestor: &BlockHash) -> bool {
        lock(&self.state).ancestors(hash).any(|block| block.key.hash == *ancestor)
    }
    fn find_common_ancestor(&self, a: &BlockHash, b: &BlockHash) -> Option<BlockKey> {
        let state = lock(&self.state);
        let of_a: BTreeSet<BlockHash> = state.ancestors(a).map(|block| block.key.hash).collect();
        state.ancestors(b).map(|block| block.key).find(|key| of_a.contains(&key.hash))
    }
    /// The block's share of the active chain's height.
    fn guess_verification_progress(&self, hash: &BlockHash) -> f64 {
        let state = lock(&self.state);
        let height = state.blocks.get(hash).map_or(0, |block| block.key.height);
        f64::from(height) / f64::from(state.tip().height.max(1))
    }
    fn is_initial_block_download(&self) -> bool {
        false
    }
    fn is_ready_to_broadcast(&self) -> bool {
        true
    }
    fn is_v24_active(&self) -> bool {
        NoChain.is_v24_active()
    }
    fn has_block_filter_index(&self) -> bool {
        lock(&self.state).unfiltered.is_some()
    }
    fn block_filter_matches_any(&self, hash: &BlockHash, elements: &[Script]) -> Option<bool> {
        let (key, matches) = {
            let state = lock(&self.state);
            if state.unfiltered.as_ref()?.contains(hash) {
                return None;
            }
            let block = state.blocks.get(hash)?;
            let scripts = state.filter_scripts(block);
            (block.key, elements.iter().any(|element| scripts.contains(element.as_slice())))
        };
        let on_filter = lock(&self.on_filter).clone();
        if let Some(on_filter) = on_filter {
            on_filter(key);
        }
        Some(matches)
    }
    fn find_coins(&self, coins: &mut BTreeMap<OutPoint, Option<ChainCoin>>) {
        // Core: txmempool.h MEMPOOL_HEIGHT
        const MEMPOOL_HEIGHT: i32 = 0x7fff_ffff;
        let state = lock(&self.state);
        for (outpoint, coin) in coins {
            let mut txs =
                state.active_txs().chain(state.mempool.iter().map(|tx| (MEMPOOL_HEIGHT, tx)));
            *coin = txs
                .find(|(_, tx)| tx.txid() == outpoint.txid())
                .filter(|_| !state.is_spent(outpoint))
                .and_then(|(height, tx)| {
                    let output = tx.raw().outputs().get(outpoint.index() as usize)?;
                    Some(ChainCoin {
                        value: output.value(),
                        script: output.script_pubkey().as_bytes().to_vec(),
                        height,
                        coinbase: tx.is_coinbase(),
                    })
                });
        }
    }
    fn is_in_mempool(&self, txid: &TxHash) -> bool {
        lock(&self.state).mempool.iter().any(|tx| tx.txid() == *txid)
    }
    fn has_descendants_in_mempool(&self, txid: &TxHash) -> bool {
        let state = lock(&self.state);
        state.mempool.iter().any(|tx| spends(tx).any(|input| input.txid() == *txid))
    }
    fn transaction_ancestry(&self, txid: &TxHash) -> Ancestry {
        NoChain.transaction_ancestry(txid)
    }
    fn package_limits(&self) -> (u32, u32) {
        NoChain.package_limits()
    }
    fn check_chain_limits(&self, tx: &TxRef) -> Result<(), String> {
        NoChain.check_chain_limits(tx)
    }
    fn broadcast_transaction(
        &self,
        tx: &TxRef,
        _max_tx_fee: Amount,
        relay: bool,
    ) -> Result<(), String> {
        self.change(|state, events| {
            state.offered.push((tx.txid(), relay));
            if let Some(error) = &state.broadcast_error {
                return Err(error.clone());
            }
            state.broadcasts.push(tx.clone());
            state.add(tx.clone(), events);
            Ok(())
        })
    }
    fn is_non_standard_special_tx(&self, tx: &TxRef) -> Option<String> {
        NoChain.is_non_standard_special_tx(tx)
    }
    fn estimate_smart_fee(&self, blocks: u32, conservative: bool) -> FeeEstimate {
        NoChain.estimate_smart_fee(blocks, conservative)
    }
    fn estimate_max_blocks(&self) -> u32 {
        NoChain.estimate_max_blocks()
    }
    fn mempool_min_fee(&self) -> Amount {
        NoChain.mempool_min_fee()
    }
    fn relay_min_fee(&self) -> Amount {
        NoChain.relay_min_fee()
    }
    fn relay_incremental_fee(&self) -> Amount {
        NoChain.relay_incremental_fee()
    }
    fn relay_dust_fee(&self) -> Amount {
        NoChain.relay_dust_fee()
    }
    fn is_instant_send_locked(&self, txid: &TxHash) -> bool {
        lock(&self.state).instant_locked.contains(txid)
    }
    fn has_chain_lock(&self, height: i32, hash: &BlockHash) -> bool {
        let state = lock(&self.state);
        let key = BlockKey {
            hash: *hash,
            height,
        };
        state.is_active(&key) && state.chain_lock.is_some_and(|locked| locked.height >= height)
    }
    fn list_mn_collaterals(&self, outputs: &[(TxRef, u32)]) -> Result<Vec<OutPoint>, ChainError> {
        let state = lock(&self.state);
        let outpoints = outputs.iter().map(|(tx, index)| OutPoint::new(tx.txid(), *index));
        Ok(outpoints.filter(|outpoint| state.mn_collaterals.contains(outpoint)).collect())
    }
    fn handle_notifications(&self, sink: Arc<dyn ChainNotifications>) -> Box<dyn Handler> {
        Box::new(FakeHandler(self.sinks.add(sink)))
    }
    fn sync_notifications(&self) -> Result<(), ChainError> {
        if lock(&self.state).stopped {
            return Err(ChainError::Stopped);
        }
        self.deliver().then_some(()).ok_or(ChainError::NoWait)
    }
    fn request_mempool_transactions(&self, sink: &dyn ChainNotifications) {
        let (mempool, time, sequence) = {
            let state = lock(&self.state);
            (state.mempool.clone(), state.time, state.sequence)
        };
        for tx in &mempool {
            sink.transaction_added_to_mempool(tx, time, sequence);
        }
    }
    fn scans_for_wallets(&self) -> bool {
        lock(&self.state).scans_for_wallets
    }
    fn request_scan(&self, wallet: &str, from: i32) {
        lock(&self.state).scan_requests.push((wallet.to_owned(), from));
    }
    fn request_older_scan(&self, wallet: &str, time: i64) {
        lock(&self.state).older_scan_requests.push((wallet.to_owned(), time));
    }
    fn shutdown_requested(&self) -> bool {
        lock(&self.state).shutdown_requested
    }
    fn init_message(&self, _message: &str) {}
    fn init_warning(&self, message: &str) {
        lock(&self.state).init_warnings.push(message.to_owned());
    }
    fn set_misc_warning(&self, warning: &str) {
        lock(&self.state).misc_warning = warning.to_owned();
    }
    fn init_error(&self, _message: &str) {}
    fn show_progress(&self, _title: &str, _progress: i32, _resume_possible: bool) {}
    fn settings_list(&self, name: &str) -> Vec<String> {
        NoChain.settings_list(name)
    }
    fn rw_setting(&self, name: &str) -> Option<String> {
        lock(&self.state).settings.get(name).cloned()
    }
    fn update_rw_setting(&self, name: &str, value: Option<String>, _write: bool) -> bool {
        let mut state = lock(&self.state);
        if !state.settings_read_only {
            match value {
                Some(value) => state.settings.insert(name.to_owned(), value),
                None => state.settings.remove(name),
            };
        }
        !state.settings_read_only
    }
    fn run_later(&self, name: &str, delay_secs: i64, run: Box<dyn FnOnce() + Send>) {
        let mut state = lock(&self.state);
        let due = state.time.saturating_add(delay_secs);
        state.timers.insert(
            name.to_owned(),
            Timer {
                due,
                run,
            },
        );
    }
    fn now(&self) -> i64 {
        lock(&self.state).time
    }
}
