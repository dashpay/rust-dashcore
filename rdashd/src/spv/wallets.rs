//! The wallet service as the client's wallets. dash-spv asks what to look for and up to where each
//! wallet has looked, and brings the blocks and transactions; the wallets apply them on their own
//! thread. What dash-spv asks for comes from a copy, so that no wallet lock is waited for on the
//! client's runtime, but where a block or a transaction has to be applied before the call returns.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use async_trait::async_trait;
use dash_consensus::primitives::{BlockHash as Hash, TxHash, decode_block, decode_tx_exact};
use dash_consensus::{Block, CoreSerialize as _, Tx, TxRef};
use dash_spv::chain::CheckpointManager;
use dashcore::consensus::{deserialize, encode, serialize};
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hashes::sha256;
use dashcore::{Address, BlockHash, Network, OutPoint, ScriptBuf, Transaction, Txid};
use dashd_wallet_api::{
    BlockKey, ChainNotifications, ChangeType, LoaderListener, Script, Subscription, TxNotice,
    TxState, Wallet, WalletChain as _, WalletListener, WalletLoader, with_ops,
};
use key_wallet_manager::{
    BlockProcessingResult, MempoolTransactionResult, RewindKind, WalletError, WalletEvent,
    WalletId, WalletInterface,
};
use tokio::sync::broadcast;

use super::chain::{Scans, SpvChain};
use super::rpc::WalletSyncSnapshot;

/// Core's `TIMESTAMP_WINDOW`: a block may be this much older than its time says.
const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;
const EVENTS: usize = 256;

/// What dash-spv watches for one wallet.
#[derive(Default)]
struct Watched {
    imports: u64,
    scripts: Vec<ScriptBuf>,
    addresses: Vec<Address>,
    /// Those of `scripts` that no address has.
    extra: Vec<ScriptBuf>,
    outpoints: Vec<OutPoint>,
}

/// One loaded wallet.
struct Tracked {
    name: String,
    wallet: Weak<dyn Wallet>,
    /// Its queue, once the service lists it: until then dash-spv does not hear of the wallet.
    sink: Option<Arc<dyn ChainNotifications>>,
    watched: Watched,
    /// `watched` is older than the wallet.
    stale: bool,
    /// The last read of the wallet for `watched`, of [`State::reads`].
    read: u64,
    /// The first block that can have something for the wallet.
    birth: u32,
    /// The same when the chain starts again, and no longer has the blocks that the wallet has
    /// looked at.
    first_birth: u32,
    /// Every block up to here has been looked at.
    synced: u32,
    locator: Vec<Hash>,
    /// The highest block that the wallet has applied.
    applied: u32,
    /// The blocks above `synced` that have a transaction of the wallet.
    records: BTreeSet<(u32, Hash)>,
    /// No reorg undoes a block up to here: a ChainLock has it.
    floor: u32,
    /// The wallet was loaded before there was a chain, or the chain starts too late for it. It has
    /// yet to take its place.
    is_unplaced: bool,
    /// How often a request has lowered `synced`. dash-spv takes it for part of the generation, and
    /// so drops a range that it began to look at before.
    requests: u64,
    /// `requests` when dash-spv last read the generation. A request may come after that and before
    /// the end of the same commit.
    seen_requests: u64,
    /// How often a request or a rewind has come.
    moves: u64,
    _notices: Option<Subscription>,
}

#[derive(Default)]
struct State {
    wallets: BTreeMap<WalletId, Tracked>,
    removals: BTreeMap<WalletId, u64>,
    reads: u64,
    /// While a block or a transaction is applied, its notices are collected here.
    applying: Option<Notices>,
}

#[derive(Default)]
struct Notices {
    new: BTreeSet<TxHash>,
    known: BTreeSet<TxHash>,
    scripts: BTreeMap<WalletId, Vec<ScriptBuf>>,
}

/// The state, with what reads the wallets into it.
pub struct Tracker {
    chain: Arc<SpvChain>,
    network: Network,
    loader: Option<Weak<dyn WalletLoader>>,
    state: Mutex<State>,
    this: Weak<Tracker>,
}

/// The [`WalletInterface`] over a [`WalletLoader`], or without a wallet.
pub struct SpvWallets {
    loader: Option<Arc<dyn WalletLoader>>,
    tracker: Arc<Tracker>,
    events: broadcast::Sender<WalletEvent>,
    _loads: Option<Subscription>,
}

pub(super) fn id_of(name: &str) -> WalletId {
    sha256::Hash::hash(name.as_bytes()).to_byte_array()
}

pub(super) fn core_hash(hash: &Hash) -> BlockHash {
    BlockHash::from_byte_array(*hash.as_bytes())
}

fn hash(core: &BlockHash) -> Hash {
    Hash::from(core.to_byte_array())
}

fn core_txid(txid: &TxHash) -> Txid {
    Txid::from_byte_array(*txid.as_bytes())
}

fn unsigned(height: i32) -> u32 {
    u32::try_from(height).unwrap_or(0)
}

/// `None` for one that the node's own decoder refuses.
fn to_tx(tx: &Transaction) -> Option<TxRef> {
    let raw = serialize(tx);
    let decoded = decode_tx_exact(&raw);
    decoded
        .inspect_err(|e| tracing::warn!("the wallets cannot read transaction {}: {e}", tx.txid()))
        .map(|tx| Arc::new(tx.into_value()))
        .ok()
}

pub fn to_dashcore(tx: &Tx) -> Result<Transaction, encode::Error> {
    deserialize(&tx.core_serialize())
}

/// The height after the last checkpoint that is older than keys made at `time`. Never 0, which
/// dash-spv takes for a birth that nobody knows.
pub fn birth_height(network: Network, time: i64) -> u32 {
    let manager = CheckpointManager::for_network(network);
    let before = manager
        .checkpoints()
        .filter(|point| i64::from(point.header().header().time) + TIMESTAMP_WINDOW < time);
    before.map(|point| point.height()).max().unwrap_or(0) + 1
}

impl Watched {
    fn new(scripts: Vec<Script>, network: Network) -> Watched {
        let scripts: Vec<_> = scripts.into_iter().map(ScriptBuf::from_bytes).collect();
        let mut watched = Watched::default();
        for script in &scripts {
            match Address::from_script(script, network) {
                Ok(address) => watched.addresses.push(address),
                Err(_) => watched.extra.push(script.clone()),
            }
        }
        watched.scripts = scripts;
        watched
    }
}

impl Tracker {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state with each wallet that the service lists by now.
    fn listed(&self) -> MutexGuard<'_, State> {
        let mut state = self.state();
        if state.wallets.values().any(|one| one.sink.is_none())
            && let Some(loader) = self.loader.as_ref().and_then(Weak::upgrade)
        {
            for one in state.wallets.values_mut().filter(|one| one.sink.is_none()) {
                one.sink = loader.notifications_for(&one.name);
            }
        }
        state
    }

    /// The birth height for keys made at `time` when the chain starts too late for them.
    fn older_birth(&self, time: i64) -> Option<u32> {
        let start = self.chain.start().filter(|start| *start > 0)?;
        let time_then = time.saturating_sub(TIMESTAMP_WINDOW);
        let first = self.chain.find_first_block_with_time_and_height(time_then, 0)?;
        (unsigned(first.height) <= start).then(|| birth_height(self.network, time))
    }

    /// Reads where the wallet is on the chain.
    fn read(&self, wallet: &Arc<dyn Wallet>) -> Tracked {
        let mut records = BTreeSet::new();
        let read = with_ops(&**wallet, |ops| {
            ops.txs_unordered(&mut |tx| {
                if let TxState::Confirmed {
                    block,
                    height,
                    ..
                } = tx.state
                    && let Ok(height) = u32::try_from(height)
                {
                    records.insert((height, block));
                }
                true
            });
            Ok((ops.best_block_locator(), ops.last_block(), ops.birth_time(), ops.scan_owed()))
        });
        let (mut locator, last, birth_time, owed) = read.unwrap_or_else(|e| {
            tracing::error!("the wallet \"{}\" does not read: {e}", wallet.name());
            Default::default()
        });
        let place = |hash: &Hash| self.chain.header(hash).map(|info| info.height);
        let best = locator.first().and_then(place);
        let best = best.or_else(|| self.chain.find_locator_fork(&locator).map(unsigned));
        let tip = self.chain.tip().map(|tip| unsigned(tip.height));
        let older = birth_time.and_then(|time| self.older_birth(time));
        // A wallet that has its place has looked at all before it, unless it owes a scan of that.
        let owes_older = owed.is_some_and(|time| self.older_birth(time).is_some());
        let best = best.filter(|_| !owes_older);
        let is_unplaced = best.is_none();
        let first_block = |time: i64, tip: u32| {
            let time = time.saturating_sub(TIMESTAMP_WINDOW);
            let first = self.chain.find_first_block_with_time_and_height(time, 0);
            first.map_or(tip + 1, |first| unsigned(first.height))
        };
        let birth = match (birth_time, tip) {
            (Some(time), Some(tip)) => first_block(time, tip),
            (Some(time), None) => birth_height(self.network, time),
            // Without a key there is nothing to look for.
            (None, tip) => tip.map_or(u32::MAX, |tip| tip + 1),
        };
        let missing = older.filter(|_| is_unplaced);
        let birth = missing.unwrap_or(birth);
        let best = best.map(|best| match owed.zip(tip) {
            Some((time, tip)) => best.min(first_block(time, tip).saturating_sub(1)),
            None => best,
        });
        // The scan goes on from the wallet's place: a rescan of older blocks may have ended early.
        let birth = best.map_or(birth, |best| birth.min(best + 1));
        let synced = best.unwrap_or(match birth {
            u32::MAX => 0,
            birth => birth.saturating_sub(1),
        });
        records.retain(|(height, _)| *height > synced);
        if missing.is_some() {
            locator.clear();
        }
        Tracked {
            name: wallet.name().to_owned(),
            wallet: Arc::downgrade(wallet),
            sink: None,
            watched: Watched::default(),
            stale: true,
            read: 0,
            birth: birth.max(1),
            first_birth: older.unwrap_or(birth).min(birth).max(1),
            synced,
            applied: last.map_or(synced, |last| unsigned(last.height)).max(synced),
            locator,
            records,
            floor: 0,
            is_unplaced,
            requests: 0,
            seen_requests: 0,
            moves: 0,
            _notices: None,
        }
    }

    /// Reads what the wallet watches, until nothing has changed meanwhile.
    fn refresh(&self, id: &WalletId) {
        loop {
            let (wallet, read) = {
                let mut state = self.state();
                state.reads += 1;
                let read = state.reads;
                let Some(one) = state.wallets.get_mut(id).filter(|one| one.stale) else {
                    return;
                };
                one.stale = false;
                one.read = read;
                (one.wallet.upgrade(), read)
            };
            let Some(wallet) = wallet else {
                return;
            };
            let set = wallet.monitor_set();
            drop(wallet);
            let mut watched = Watched::new(set.scripts, self.network);
            watched.imports = set.import_generation;
            let outpoint = |out: &dash_consensus::primitives::OutPoint| {
                OutPoint::new(core_txid(&out.txid()), out.index())
            };
            watched.outpoints = set.outpoints.iter().map(outpoint).collect();
            let mut state = self.state();
            // A later read has a newer set.
            if let Some(one) = state.wallets.get_mut(id).filter(|one| one.read == read) {
                one.watched = watched;
            }
        }
    }

    /// Notes that the wallet has changed. While something is applied, whoever applies it reads the
    /// wallet once at the end.
    fn changed(&self, name: &str, note: impl FnOnce(WalletId, &mut Notices)) {
        let id = id_of(name);
        {
            let mut state = self.state();
            if let Some(one) = state.wallets.get_mut(&id) {
                one.stale = true;
            }
            if let Some(notices) = &mut state.applying {
                return note(id, notices);
            }
        }
        self.refresh(&id);
    }

    /// The end of what [`State::applying`] stands for.
    fn applied(&self) -> Notices {
        let (notices, stale) = {
            let mut state = self.state();
            let notices = state.applying.take().unwrap_or_default();
            let stale = state.wallets.iter().filter(|(_, one)| one.stale).map(|(id, _)| *id);
            (notices, stale.collect::<Vec<_>>())
        };
        stale.iter().for_each(|id| self.refresh(id));
        notices
    }

    /// Lowers the wallet's position to `height`, and tells it so. One that waits for an earlier
    /// start of the chain stays below it.
    fn go_back(&self, one: &mut Tracked, height: u32) {
        let start = self.chain.start().unwrap_or(0);
        if one.synced < start {
            return;
        }
        let height = height.max(start);
        let Some(key) = self.chain.key_at(height) else {
            return;
        };
        one.synced = height;
        one.locator = self.chain.active_chain_locator(&key.hash);
        if let Some(sink) = &one.sink {
            sink.chain_state_flushed(&one.locator);
        }
    }
}

impl Tracker {
    /// The client's chain has gone back to an earlier start, and gets its blocks after that again.
    /// Each wallet takes its place among those that are there, and looks at every block after it
    /// again. While the chain has no block at all, the wallets hear nothing and this has to come
    /// again.
    pub fn chain_starts_again(&self) {
        let wallets: Vec<_> = {
            let state = self.state();
            let wallets = state.wallets.iter();
            wallets.filter_map(|(id, one)| Some((*id, one.wallet.upgrade()?))).collect()
        };
        for (id, wallet) in wallets {
            self.start_again(&id, &wallet);
        }
    }

    fn start_again(&self, id: &WalletId, wallet: &Arc<dyn Wallet>) {
        loop {
            let moves = self.state().wallets.get(id).map(|one| one.moves);
            if let Some(Err(e)) = self.loader.as_ref().and_then(Weak::upgrade).map(|l| l.drain()) {
                tracing::error!("the wallets did not take what came before the restart: {e}");
            }
            let read = self.read(wallet);
            let mut state = self.listed();
            let Some(one) = state.wallets.get_mut(id) else {
                return;
            };
            // What came during the read may not be in it.
            if moves != Some(one.moves) {
                continue;
            }
            *one = Tracked {
                sink: one.sink.take(),
                watched: std::mem::take(&mut one.watched),
                stale: one.stale,
                read: one.read,
                requests: one.requests + 1,
                seen_requests: one.seen_requests,
                moves: one.moves,
                _notices: one._notices.take(),
                ..read
            };
            if let Some(tip) = self.chain.tip() {
                let at = one.synced.min(unsigned(tip.height));
                self.go_back(one, at);
                one.is_unplaced = one.synced < self.chain.start().unwrap_or(0);
            }
            return;
        }
    }
}

impl LoaderListener for Tracker {
    fn loaded(&self, wallet: &Arc<dyn Wallet>) {
        let mut one = self.read(wallet);
        let id = id_of(wallet.name());
        if let Some(this) = self.this.upgrade() {
            one._notices = Some(wallet.subscribe(this));
        }
        let old = self.state().wallets.insert(id, one);
        drop(old);
        self.refresh(&id);
    }

    fn unloading(&self, name: &str) {
        let id = id_of(name);
        let old = {
            let mut state = self.state();
            *state.removals.entry(id).or_default() += 1;
            state.wallets.remove(&id)
        };
        drop(old);
    }
}

impl WalletListener for Tracker {
    fn transaction_changed(&self, wallet: &str, notice: &TxNotice) {
        self.changed(wallet, |_, notices| match notice.change {
            ChangeType::New => drop(notices.new.insert(notice.txid)),
            ChangeType::Updated => drop(notices.known.insert(notice.txid)),
            ChangeType::Deleted => {}
        });
    }

    fn scripts_added(&self, wallet: &str, scripts: &[Script], _generation: u64) {
        self.changed(wallet, |id, notices| {
            let scripts = scripts.iter().cloned().map(ScriptBuf::from_bytes);
            notices.scripts.entry(id).or_default().extend(scripts);
        });
    }
}

impl Scans for Tracker {
    /// Lowers the wallet's position, which is all that dash-spv needs to look at the blocks again.
    /// The wallet hears where it is also when it was not after `from`.
    fn request_scan(&self, wallet: &str, from: u32) {
        let mut state = self.listed();
        if let Some(one) = state.wallets.get_mut(&id_of(wallet)) {
            one.birth = one.birth.min(from.max(1));
            let before = one.synced.min(from.saturating_sub(1));
            one.requests += u64::from(before < one.synced);
            one.moves += 1;
            self.go_back(one, before);
        }
    }

    /// Lowers the wallet's birth to below the chain's start, for which the client lowers the start.
    fn request_older_scan(&self, wallet: &str, time: i64) {
        let Some(birth) = self.older_birth(time) else {
            // The chain has gone back since the wallet looked.
            let time = time.saturating_sub(TIMESTAMP_WINDOW);
            let first = self.chain.find_first_block_with_time_and_height(time, 0);
            let first = first.or_else(|| self.chain.tip());
            return self.request_scan(wallet, first.map_or(1, |first| unsigned(first.height)));
        };
        let mut state = self.listed();
        if let Some(one) = state.wallets.get_mut(&id_of(wallet)) {
            one.birth = one.birth.min(birth);
            one.first_birth = one.first_birth.min(birth);
            one.synced = one.synced.min(birth - 1);
            one.locator.clear();
            one.is_unplaced = true;
            one.requests += 1;
            one.moves += 1;
        }
    }
}

impl SpvWallets {
    /// Follows the wallets that `loader` loads from here on; `chain` brings their requests here.
    pub fn new(
        loader: Option<Arc<dyn WalletLoader>>,
        chain: Arc<SpvChain>,
        network: Network,
    ) -> SpvWallets {
        let tracker = Arc::new_cyclic(|this| Tracker {
            chain,
            network,
            loader: loader.as_ref().map(Arc::downgrade),
            state: Mutex::default(),
            this: this.clone(),
        });
        let scans: Weak<Tracker> = Arc::downgrade(&tracker);
        tracker.chain.scan_with(scans);
        SpvWallets {
            _loads: loader.as_ref().map(|loader| loader.subscribe(Arc::clone(&tracker) as _)),
            loader,
            tracker,
            events: broadcast::channel(EVENTS).0,
        }
    }

    pub fn tracker(&self) -> &Arc<Tracker> {
        &self.tracker
    }

    fn chain(&self) -> &SpvChain {
        &self.tracker.chain
    }

    /// Runs `f`, which queues events for the wallets, and waits until they are applied.
    fn apply(&self, f: impl FnOnce()) -> Notices {
        tokio::task::block_in_place(|| {
            self.tracker.state().applying = Some(Notices::default());
            f();
            if let Some(Err(e)) = self.loader.as_ref().map(|loader| loader.drain()) {
                tracing::error!("the wallets did not take what the peers sent: {e}");
            }
            self.tracker.applied()
        })
    }

    /// Where the wallets are; `None` without one.
    pub fn place(&self) -> Option<WalletSyncSnapshot> {
        let state = self.tracker.listed();
        let listed = || state.wallets.values().filter(|one| one.sink.is_some());
        Some(WalletSyncSnapshot {
            synced_height: listed().map(|one| one.synced).min()?,
            locators: listed()
                .map(|one| (one.birth, one.locator.iter().map(core_hash).collect()))
                .collect(),
        })
    }

    fn heights(&self, f: impl Fn(&Tracked) -> u32) -> Vec<u32> {
        let state = self.tracker.listed();
        state.wallets.values().filter(|one| one.sink.is_some()).map(f).collect()
    }

    fn one<T>(&self, id: &WalletId, f: impl FnOnce(&Tracked) -> T) -> Option<T> {
        let state = self.tracker.listed();
        state.wallets.get(id).filter(|one| one.sink.is_some()).map(f)
    }

    fn all<T>(&self, f: impl Fn(&Tracked) -> &Vec<T>) -> Vec<T>
    where
        T: Clone,
    {
        let state = self.tracker.listed();
        let listed = state.wallets.values().filter(|one| one.sink.is_some());
        listed.flat_map(|one| f(one).iter().cloned()).collect()
    }

    fn rewind(&self, one: &mut Tracked, height: u32) {
        let height = height.max(self.chain().start().unwrap_or(0));
        let Some(key) = self.chain().key_at(height) else {
            return;
        };
        one.moves += 1;
        one.synced = one.synced.min(height);
        one.birth = one.birth.min(one.synced + 1);
        one.applied = one.applied.min(height);
        one.records.retain(|(at, _)| *at <= height);
        if let Some(sink) = &one.sink {
            sink.rewound(&key);
        }
    }

    /// Whether a wallet knows from a block that the transaction is in the chain or cannot be. A full
    /// node's mempool refuses such a one, so a wallet takes what it hears of for unconfirmed.
    fn is_settled(&self, txid: &TxHash) -> bool {
        let is_settled = |wallet: &Arc<dyn Wallet>| {
            let state = with_ops(&**wallet, |ops| Ok(ops.tx(txid).map(|tx| tx.state)));
            matches!(state, Ok(Some(TxState::Confirmed { .. } | TxState::Conflicted { .. })))
        };
        tokio::task::block_in_place(|| {
            self.loader.as_ref().is_some_and(|loader| {
                // A rewind may have taken the block away. A wallet that fails says so in `apply`.
                let _ = loader.drain();
                loader.wallets().iter().any(is_settled)
            })
        })
    }

    /// The transaction, when a wallet has it.
    fn wallet_tx(&self, txid: &TxHash) -> Option<TxRef> {
        tokio::task::block_in_place(|| {
            self.loader.as_ref()?.wallets().iter().find_map(|wallet| {
                with_ops(&**wallet, |ops| Ok(ops.tx(txid).map(|tx| tx.tx))).ok().flatten()
            })
        })
    }
}

#[async_trait]
impl WalletInterface for SpvWallets {
    async fn process_block_for_wallets(
        &mut self,
        block: &dashcore::Block,
        block_hash: BlockHash,
        height: u32,
        wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult {
        let raw = serialize(block);
        // The headers and the merkle root vouch for its bytes. If they do not decode after all, the
        // panic stops the node before a wallet's position moves past the block.
        let block: Arc<Block> = Arc::new(
            decode_block(&mut raw.as_slice())
                .expect("a block decodes as it was encoded")
                .into_value(),
        );
        let key = BlockKey {
            hash: hash(&block_hash),
            height: i32::try_from(height).expect("a height fits"),
        };
        let info = self.chain().block_info(&block, key);
        let notices = self.apply(|| {
            for tx in block.txs() {
                self.chain().forget(&tx.txid());
            }
            let mut state = self.tracker.listed();
            for id in wallets {
                if let Some(one) = state.wallets.get_mut(id)
                    && let Some(sink) = &one.sink
                {
                    sink.block_connected(&info);
                    one.applied = one.applied.max(height);
                }
            }
        });
        let of_block: HashSet<TxHash> = block.txs().iter().map(|tx| tx.txid()).collect();
        let ours = |txid: &&TxHash| of_block.contains(*txid);
        if notices.new.iter().chain(&notices.known).any(|txid| of_block.contains(txid)) {
            let mut state = self.tracker.state();
            for id in wallets {
                if let Some(one) = state.wallets.get_mut(id).filter(|one| height > one.synced) {
                    one.records.insert((height, key.hash));
                }
            }
        }
        BlockProcessingResult {
            new_txids: notices.new.iter().filter(ours).map(core_txid).collect(),
            existing_txids: notices
                .known
                .difference(&notices.new)
                .filter(ours)
                .map(core_txid)
                .collect(),
            new_scripts: notices.scripts,
            reapply_heights: BTreeMap::new(),
        }
    }

    async fn process_mempool_transaction(
        &mut self,
        tx: &Transaction,
        instant_lock: Option<InstantLock>,
    ) -> MempoolTransactionResult {
        let Some(tx) = to_tx(tx) else {
            return MempoolTransactionResult::default();
        };
        let txid = tx.txid();
        if self.is_settled(&txid) {
            if instant_lock.is_some() {
                self.chain().instant_lock(&tx);
            }
            return MempoolTransactionResult::default();
        }
        self.apply(|| self.chain().add_to_mempool(&tx));
        let is_relevant = self.wallet_tx(&txid).is_some();
        if !is_relevant {
            self.chain().forget(&txid);
        } else if instant_lock.is_some() {
            self.chain().instant_lock(&tx);
        }
        MempoolTransactionResult {
            is_relevant,
            ..MempoolTransactionResult::default()
        }
    }

    fn monitored_addresses(&self) -> Vec<Address> {
        self.all(|one| &one.watched.addresses)
    }

    fn monitored_extra_scripts(&self) -> Vec<ScriptBuf> {
        self.all(|one| &one.watched.extra)
    }

    fn monitored_script_pubkeys_for(&self, wallet_id: &WalletId) -> Vec<ScriptBuf> {
        self.one(wallet_id, |one| one.watched.scripts.clone()).unwrap_or_default()
    }

    fn watched_outpoints(&self) -> Vec<OutPoint> {
        self.all(|one| &one.watched.outpoints)
    }

    async fn earliest_required_height(&self) -> u32 {
        let earliest = |birth: fn(&Tracked) -> u32| self.heights(birth).into_iter().min();
        let start = self.chain().start().unwrap_or(0);
        // Before the chain goes back for one wallet, what it needs then for the others counts too.
        let min = match earliest(|one| one.birth) {
            Some(min) if min < start => earliest(|one| one.first_birth),
            min => min,
        };
        min.filter(|min| *min != u32::MAX).unwrap_or(0)
    }

    fn last_processed_height(&self) -> u32 {
        self.heights(|one| one.applied).into_iter().max().unwrap_or(0)
    }

    fn synced_height(&self) -> u32 {
        self.heights(|one| one.synced).into_iter().min().unwrap_or(0)
    }

    fn wallets_behind(&self, height: u32) -> BTreeSet<WalletId> {
        let state = self.tracker.listed();
        let behind = |one: &Tracked| one.sink.is_some() && one.synced < height;
        state.wallets.iter().filter(|(_, one)| behind(one)).map(|(id, _)| *id).collect()
    }

    fn wallet_birth_height(&self, wallet_id: &WalletId) -> Option<u32> {
        self.one(wallet_id, |one| one.birth).filter(|birth| *birth != u32::MAX)
    }

    fn wallet_synced_height(&self, wallet_id: &WalletId) -> u32 {
        self.one(wallet_id, |one| one.synced).unwrap_or(0)
    }

    fn wallet_synced_locator(&self, wallet_id: &WalletId) -> Option<Vec<BlockHash>> {
        self.one(wallet_id, |one| one.locator.iter().map(core_hash).collect())
    }

    fn wallet_applied_blocks(&self, wallet_id: &WalletId) -> bool {
        self.one(wallet_id, |one| one.applied >= one.birth || !one.records.is_empty())
            .unwrap_or(true)
    }

    fn wallet_applied_height(&self, wallet_id: &WalletId) -> u32 {
        self.one(wallet_id, |one| one.applied.max(one.synced)).unwrap_or(u32::MAX)
    }

    fn wallet_block_records(&self, wallet_id: &WalletId) -> BTreeSet<(u32, BlockHash)> {
        let records = self.one(wallet_id, |one| {
            one.records.iter().map(|(height, hash)| (*height, core_hash(hash))).collect()
        });
        records.unwrap_or_default()
    }

    fn wallet_account_generation(&self, wallet_id: &WalletId) -> u64 {
        let mut state = self.tracker.listed();
        let one = state.wallets.get_mut(wallet_id).filter(|one| one.sink.is_some());
        one.map_or(0, |one| {
            one.seen_requests = one.requests;
            one.watched.imports + one.requests
        })
    }

    fn wallet_removals(&self, wallet_id: &WalletId) -> u64 {
        self.tracker.state().removals.get(wallet_id).copied().unwrap_or(0)
    }

    fn update_wallet_synced_height(&mut self, wallet_id: &WalletId, height: u32) {
        let locator = self.chain().key_at(height).map(|key| {
            let locator = self.chain().active_chain_locator(&key.hash);
            locator.iter().map(core_hash).collect()
        });
        self.update_wallet_synced_checkpoint(wallet_id, height, locator.unwrap_or_default());
    }

    fn update_wallet_synced_checkpoint(
        &mut self,
        wallet_id: &WalletId,
        height: u32,
        locator: Vec<BlockHash>,
    ) {
        {
            let mut state = self.tracker.listed();
            let one = state.wallets.get_mut(wallet_id);
            let one = one.filter(|one| height > one.synced && one.requests == one.seen_requests);
            let Some(one) = one else {
                return;
            };
            let Some(sink) = one.sink.clone() else {
                return;
            };
            one.synced = height;
            one.applied = one.applied.max(height);
            one.records.retain(|(at, _)| *at > height);
            one.locator = self.chain().to_genesis(locator.iter().map(hash).collect());
            if std::mem::take(&mut one.is_unplaced) {
                sink.updated_block_tip();
            }
            if let Some(first) = one.locator.first() {
                sink.advanced(&BlockKey {
                    hash: *first,
                    height: i32::try_from(height).expect("a height fits"),
                });
                sink.chain_state_flushed(&one.locator);
            }
        }
        let _ = self.events.send(WalletEvent::SyncHeightAdvanced {
            wallet_id: *wallet_id,
            height,
            locator,
        });
    }

    fn truncate_above(&mut self, height: u32) -> Result<(), WalletError> {
        self.rewind_wallets_above(Some(height), &BTreeMap::new())
    }

    fn rewind_wallets_above(
        &mut self,
        all_above: Option<u32>,
        owed: &BTreeMap<WalletId, u32>,
    ) -> Result<(), WalletError> {
        let mut state = self.tracker.listed();
        let mut heights = BTreeMap::new();
        for (id, one) in &state.wallets {
            let Some(height) = owed.get(id).copied().into_iter().chain(all_above).min() else {
                continue;
            };
            if one.applied.max(one.synced) <= height {
                continue;
            }
            if height < one.floor {
                return Err(WalletError::TruncateBelowChainLock {
                    wallet_id: *id,
                    height,
                    chain_locked: one.floor,
                });
            }
            heights.insert(*id, height);
        }
        for (id, height) in heights {
            self.rewind(state.wallets.get_mut(&id).expect("found above"), height);
        }
        Ok(())
    }

    fn rewind_wallet_above(
        &mut self,
        wallet_id: &WalletId,
        height: u32,
        kind: RewindKind,
    ) -> Result<(), WalletError> {
        let mut state = self.tracker.listed();
        let one =
            state.wallets.get_mut(wallet_id).ok_or(WalletError::WalletNotFound(*wallet_id))?;
        if one.applied.max(one.synced) <= height {
            return Ok(());
        }
        let height = match (height < one.floor, kind) {
            (false, _) => height,
            (true, RewindKind::Live) => {
                return Err(WalletError::TruncateBelowChainLock {
                    wallet_id: *wallet_id,
                    height,
                    chain_locked: one.floor,
                });
            }
            (true, RewindKind::Open) => {
                one.floor = 0;
                height.min(one.birth.saturating_sub(1))
            }
        };
        self.rewind(one, height);
        Ok(())
    }

    fn update_wallet_last_processed_height(&mut self, wallet_id: &WalletId, height: u32) {
        let mut state = self.tracker.listed();
        let one = state.wallets.get_mut(wallet_id);
        if let Some(one) =
            one.filter(|one| height > one.applied && one.requests == one.seen_requests)
            && let (Some(sink), Some(key)) = (&one.sink, self.chain().key_at(height))
        {
            sink.advanced(&key);
            one.applied = height;
        }
    }

    fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.events.subscribe()
    }

    fn process_instant_send_lock(&mut self, instant_lock: InstantLock) {
        let txid = TxHash::from(instant_lock.txid.to_byte_array());
        let tx = self.chain().mempool_tx(&txid).or_else(|| self.wallet_tx(&txid));
        if let Some(tx) = tx {
            self.chain().instant_lock(&tx);
        }
    }

    async fn process_mempool_instant_send_lock(
        &mut self,
        tx: &Transaction,
        _instant_lock: InstantLock,
    ) {
        if let Some(tx) = to_tx(tx) {
            self.chain().instant_lock(&tx);
        }
    }

    fn apply_chain_lock(&mut self, chain_lock: ChainLock) {
        self.note_chain_lock_height(chain_lock.block_height);
        self.chain().set_chain_lock(BlockKey {
            hash: hash(&chain_lock.block_hash),
            height: i32::try_from(chain_lock.block_height).unwrap_or(i32::MAX),
        });
    }

    fn note_chain_lock_height(&mut self, height: u32) {
        for one in self.tracker.listed().wallets.values_mut() {
            one.floor = one.floor.max(height.min(one.applied.max(one.synced)));
        }
    }

    async fn describe(&self) -> String {
        format!("{} loaded wallets", self.tracker.state().wallets.len())
    }
}
