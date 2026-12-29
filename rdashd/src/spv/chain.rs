//! What the wallets see of the chain under `-spv`: Core's `interfaces::Chain` over the headers the
//! client has stored. There are no blocks, coins or fee estimates here, and the mempool is the
//! wallets' own transactions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use dash_consensus::primitives::{BlockHash, OutPoint, TxHash};
use dash_consensus::{Block, TxRef};
use dash_spv::{HeaderInfo, HeaderReader, StorageError};
use dashd_node::rpc::wallet::is_own_collateral;
use dashd_node::wallet::WalletHost;
use dashd_wallet_api::{
    Amount, Ancestry, BlockInfo, BlockKey, BlockMeta, ChainCoin, ChainError, ChainNotifications,
    FeeEstimate, FeeReason, Handler, MEMPOOL_EXPIRY, MempoolRemovalReason, Script, WalletChain,
};

/// Core's `DEFAULT_MAX_TIP_AGE`: with an older tip the chain is still being downloaded.
const MAX_TIP_AGE: i64 = 6 * 60 * 60;
/// Core's `-minrelaytxfee`, `-incrementalrelayfee` and `-dustrelayfee`.
const RELAY_FEE: Amount = 1_000;
const DUST_RELAY_FEE: Amount = 3_000;
/// Core's `-limitancestorcount` and `-limitdescendantcount`.
const PACKAGE_LIMITS: (u32, u32) = (25, 25);
/// How many blocks' times a median time past can hide: those of about four hours.
const TIME_WINDOW: u32 = 100;
/// The blocks whose times decide a block's median time past.
const MEDIAN_SPAN: u32 = 11;

/// The stored headers. An `Err` is a store that has closed or fails.
pub trait Headers: Send + Sync {
    fn tip(&self) -> Result<Option<(u32, BlockHash)>, StorageError>;
    /// The height of the first block.
    fn start(&self) -> Result<Option<u32>, StorageError>;
    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, StorageError>;
    fn find(&self, hash: &BlockHash) -> Result<Option<HeaderInfo>, StorageError>;
}

impl Headers for HeaderReader {
    fn tip(&self) -> Result<Option<(u32, BlockHash)>, StorageError> {
        HeaderReader::tip(self)
    }

    fn start(&self) -> Result<Option<u32>, StorageError> {
        HeaderReader::start(self)
    }

    fn hash_at(&self, height: u32) -> Result<Option<BlockHash>, StorageError> {
        HeaderReader::hash_at(self, height)
    }

    fn find(&self, hash: &BlockHash) -> Result<Option<HeaderInfo>, StorageError> {
        HeaderReader::find(self, hash)
    }
}

/// Where the chain sends a transaction for the peers. It returns at once.
pub trait Relay: Send + Sync {
    fn relay(&self, tx: &TxRef);
    /// Whether there is a peer to send to.
    fn has_peers(&self) -> bool;
}

/// Takes a wallet's request for a new scan. It returns at once.
pub trait Scans: Send + Sync {
    fn request_scan(&self, wallet: &str, from: u32);
    /// A scan for keys made at `time`, from before the chain's first block on.
    fn request_older_scan(&self, wallet: &str, time: i64);
}

/// The client's side, from the start of the client until its shutdown.
#[derive(Clone)]
pub struct Client {
    pub headers: Arc<dyn Headers>,
    pub relay: Arc<dyn Relay>,
}

/// The wallets' transactions that are in no block.
#[derive(Default)]
struct Mempool {
    /// With the time each was added.
    txs: HashMap<TxHash, (TxRef, i64)>,
    locked: HashSet<TxHash>,
}

type Sinks = Mutex<BTreeMap<u64, Arc<dyn ChainNotifications>>>;

/// The light client's [`WalletChain`], one for all its wallets.
pub struct SpvChain {
    host: WalletHost,
    /// Known also when the headers start later.
    genesis: BlockHash,
    client: Mutex<Option<Client>>,
    scans: Mutex<Option<Weak<dyn Scans>>>,
    sinks: Arc<Sinks>,
    next_sink: AtomicU64,
    mempool: Mutex<Mempool>,
    /// The block of the best ChainLock.
    chain_lock: Mutex<Option<BlockKey>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn signed(height: u32) -> i32 {
    i32::try_from(height).expect("a height fits")
}

/// A read of the headers; a store that fails has stopped the client itself.
fn read<T>(read: Result<Option<T>, StorageError>) -> Option<T> {
    read.unwrap_or_else(|e| {
        if !matches!(e, StorageError::ShuttingDown) {
            tracing::error!("the wallets cannot read the headers: {e}");
        }
        None
    })
}

impl SpvChain {
    pub fn new(host: WalletHost, genesis: BlockHash) -> SpvChain {
        SpvChain {
            host,
            genesis,
            client: Mutex::default(),
            scans: Mutex::default(),
            sinks: Arc::default(),
            next_sink: AtomicU64::new(0),
            mempool: Mutex::default(),
            chain_lock: Mutex::default(),
        }
    }

    pub fn host(&self) -> &WalletHost {
        &self.host
    }

    pub fn attach(&self, client: Client) {
        *lock(&self.client) = Some(client);
    }

    /// From here the chain has no blocks and no peers.
    pub fn detach(&self) {
        lock(&self.client).take();
    }

    pub fn scan_with(&self, scans: Weak<dyn Scans>) {
        *lock(&self.scans) = Some(scans);
    }

    fn headers(&self) -> Option<Arc<dyn Headers>> {
        lock(&self.client).as_ref().map(|client| Arc::clone(&client.headers))
    }

    fn relay(&self) -> Option<Arc<dyn Relay>> {
        lock(&self.client).as_ref().map(|client| Arc::clone(&client.relay))
    }

    /// The height of the first block; the chain before it is not known unless it is 0.
    pub fn start(&self) -> Option<u32> {
        read(self.headers()?.start())
    }

    pub fn header(&self, hash: &BlockHash) -> Option<HeaderInfo> {
        read(self.headers()?.find(hash))
    }

    /// The active chain's block at `height`.
    pub fn key_at(&self, height: u32) -> Option<BlockKey> {
        Some(BlockKey {
            hash: read(self.headers()?.hash_at(height))?,
            height: signed(height),
        })
    }

    /// The block at `height` of the branch that ends in `info`.
    fn ancestor(&self, info: HeaderInfo, height: u32) -> Option<HeaderInfo> {
        let headers = self.headers()?;
        let mut info = info;
        while info.height > height {
            if info.is_active {
                return read(headers.find(&read(headers.hash_at(height))?));
            }
            info = read(headers.find(&info.header.prev_hash()))?;
        }
        (info.height == height).then_some(info)
    }

    // Core: chain.cpp LocatorEntries
    fn locator(&self, info: HeaderInfo) -> Vec<BlockHash> {
        let start = self.start().unwrap_or(0);
        let (mut locator, mut step, mut at) = (Vec::new(), 1, Some(info));
        while let Some(info) = at {
            locator.push(info.hash);
            if info.height <= start {
                break;
            }
            let height = info.height.saturating_sub(step).max(start);
            at = self.ancestor(info, height);
            if locator.len() > 10 {
                step *= 2;
            }
        }
        self.to_genesis(locator)
    }

    /// Ends `locator` as a full node does, which tells by the genesis block whether a wallet is of
    /// its chain.
    pub fn to_genesis(&self, mut locator: Vec<BlockHash>) -> Vec<BlockHash> {
        if locator.last().is_some_and(|last| *last != self.genesis) {
            locator.push(self.genesis);
        }
        locator
    }

    /// The latest time among the block and those that its median time past knows.
    fn max_time(&self, info: &HeaderInfo) -> i64 {
        let mut latest = i64::from(info.header.time());
        let Some(headers) = self.headers() else {
            return latest;
        };
        let mut prev = info.header.prev_hash();
        for _ in 1..MEDIAN_SPAN {
            let Some(info) = read(headers.find(&prev)) else {
                break;
            };
            latest = latest.max(info.header.time().into());
            prev = info.header.prev_hash();
        }
        latest
    }

    /// What a wallet hears of a block that the client has downloaded for it.
    pub fn block_info(&self, block: &Arc<Block>, key: BlockKey) -> BlockInfo {
        let time = i64::from(block.header().time());
        BlockInfo {
            key,
            prev: block.header().prev_hash(),
            time,
            max_time: self.header(&key.hash).map_or(time, |info| self.max_time(&info)),
            data: Arc::clone(block),
        }
    }

    /// Tells every wallet. A sink only queues the event.
    pub fn tell(&self, f: impl Fn(&dyn ChainNotifications)) {
        let sinks: Vec<_> = lock(&self.sinks).values().cloned().collect();
        sinks.iter().for_each(|sink| f(&**sink));
    }

    /// Adds `tx` to the mempool and tells the wallets, unless it is there: then it keeps its time.
    /// They also hear of the ones that expired.
    pub fn add_to_mempool(&self, tx: &TxRef) {
        let now = self.now();
        let (expired, is_new) = {
            let mut mempool = lock(&self.mempool);
            let old = |_: &TxHash, (_, added): &mut (TxRef, i64)| *added < now - MEMPOOL_EXPIRY;
            let expired: Vec<TxRef> = mempool.txs.extract_if(old).map(|(_, (tx, _))| tx).collect();
            for tx in &expired {
                mempool.locked.remove(&tx.txid());
            }
            let is_new = !mempool.txs.contains_key(&tx.txid());
            if is_new {
                mempool.txs.insert(tx.txid(), (Arc::clone(tx), now));
            }
            (expired, is_new)
        };
        for tx in &expired {
            self.tell(|sink| {
                sink.transaction_removed_from_mempool(tx, MempoolRemovalReason::Expiry, 0);
            });
        }
        if is_new {
            self.tell(|sink| sink.transaction_added_to_mempool(tx, now, 0));
        }
    }

    /// A transaction that is no wallet's, or that a block has.
    pub fn forget(&self, txid: &TxHash) {
        lock(&self.mempool).txs.remove(txid);
    }

    pub fn mempool_tx(&self, txid: &TxHash) -> Option<TxRef> {
        lock(&self.mempool).txs.get(txid).map(|(tx, _)| Arc::clone(tx))
    }

    /// An InstantSend lock of a wallet's transaction.
    pub fn instant_lock(&self, tx: &TxRef) {
        if lock(&self.mempool).locked.insert(tx.txid()) {
            self.tell(|sink| sink.notify_transaction_lock(tx));
        }
    }

    pub fn set_chain_lock(&self, key: BlockKey) {
        {
            let mut best = lock(&self.chain_lock);
            if best.is_some_and(|best| best.height >= key.height) {
                return;
            }
            *best = Some(key);
        }
        self.tell(|sink| sink.notify_chain_lock(&key));
    }
}

// Core: node/interfaces.cpp ChainImpl
impl WalletChain for SpvChain {
    fn tip(&self) -> Option<BlockKey> {
        let (height, hash) = read(self.headers()?.tip())?;
        Some(BlockKey {
            hash,
            height: signed(height),
        })
    }

    fn block_hash(&self, height: i32) -> Option<BlockHash> {
        match u32::try_from(height).ok()? {
            0 => Some(self.genesis),
            height => self.key_at(height).map(|key| key.hash),
        }
    }

    fn find_block(&self, hash: &BlockHash) -> Option<BlockMeta> {
        let info = self.header(hash)?;
        Some(BlockMeta {
            key: BlockKey {
                hash: info.hash,
                height: signed(info.height),
            },
            time: info.header.time().into(),
            max_time: self.max_time(&info),
            mtp: info.median_time_past,
            in_active_chain: info.is_active,
            next: info.next,
            has_data: false,
        })
    }

    fn read_block(&self, _hash: &BlockHash) -> Result<Option<Arc<Block>>, ChainError> {
        Ok(None)
    }

    /// Whether the client can look at the block for a wallet: the first block, a checkpoint's, is
    /// itself out of its reach.
    fn have_block_on_disk(&self, height: i32) -> bool {
        let (Some(start), Ok(height)) = (self.start(), u32::try_from(height)) else {
            return false;
        };
        (start == 0 || height > start) && self.key_at(height).is_some()
    }

    fn has_blocks(&self, hash: &BlockHash, min_height: i32, _max_height: Option<i32>) -> bool {
        let start = self.start().map(signed);
        self.header(hash).is_some() && start.is_some_and(|start| start == 0 || min_height > start)
    }

    fn have_pruned(&self) -> bool {
        self.start().is_some_and(|start| start > 0)
    }

    fn tip_locator(&self) -> Vec<BlockHash> {
        self.tip().map_or_else(Vec::new, |tip| self.active_chain_locator(&tip.hash))
    }

    fn active_chain_locator(&self, hash: &BlockHash) -> Vec<BlockHash> {
        self.header(hash).map_or_else(Vec::new, |info| self.locator(info))
    }

    /// `None` for a locator that has nothing on this chain, which begins later than block 0 when it
    /// starts at a checkpoint.
    fn find_locator_fork(&self, locator: &[BlockHash]) -> Option<i32> {
        let mut known = locator.iter().filter_map(|hash| self.header(hash));
        known.find(|info| info.is_active).map(|info| signed(info.height))
    }

    fn find_first_block_with_time_and_height(
        &self,
        min_time: i64,
        min_height: i32,
    ) -> Option<BlockKey> {
        let headers = self.headers()?;
        let (tip, _) = read(headers.tip())?;
        let start = read(headers.start())?.max(u32::try_from(min_height).unwrap_or(0));
        let info = |height| read(headers.find(&read(headers.hash_at(height))?));
        let (mut low, mut high) = (start, tip.checked_add(1)?);
        while low < high {
            let middle = low + (high - low) / 2;
            if info(middle)?.median_time_past < min_time {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        // The first of them may have come before the median time past got there.
        let mut found =
            (low.saturating_sub(TIME_WINDOW).max(start)..=low.min(tip)).filter_map(info);
        let first = found.find(|info| i64::from(info.header.time()) >= min_time)?;
        Some(BlockKey {
            hash: first.hash,
            height: signed(first.height),
        })
    }

    fn find_ancestor_by_height(&self, hash: &BlockHash, height: i32) -> Option<BlockKey> {
        let ancestor = self.ancestor(self.header(hash)?, u32::try_from(height).ok()?)?;
        Some(BlockKey {
            hash: ancestor.hash,
            height,
        })
    }

    fn is_ancestor(&self, hash: &BlockHash, ancestor: &BlockHash) -> bool {
        let height = self.header(ancestor).map(|info| signed(info.height));
        let found = height.and_then(|height| self.find_ancestor_by_height(hash, height));
        found.is_some_and(|found| found.hash == *ancestor)
    }

    fn find_common_ancestor(&self, a: &BlockHash, b: &BlockHash) -> Option<BlockKey> {
        let (a, b) = (self.header(a)?, self.header(b)?);
        let height = a.height.min(b.height);
        let (mut a, mut b) = (self.ancestor(a, height)?, self.ancestor(b, height)?);
        while a.hash != b.hash {
            a = self.header(&a.header.prev_hash())?;
            b = self.header(&b.header.prev_hash())?;
        }
        Some(BlockKey {
            hash: a.hash,
            height: signed(a.height),
        })
    }

    /// Of a wallet's scan, which the client does itself.
    fn guess_verification_progress(&self, _hash: &BlockHash) -> f64 {
        1.0
    }

    fn is_initial_block_download(&self) -> bool {
        let time = self.tip().and_then(|tip| self.header(&tip.hash)).map(|tip| tip.header.time());
        time.is_none_or(|time| i64::from(time) < self.now() - MAX_TIP_AGE)
    }

    fn is_ready_to_broadcast(&self) -> bool {
        self.relay().is_some_and(|relay| relay.has_peers()) && !self.is_initial_block_download()
    }

    /// The headers do not tell.
    fn is_v24_active(&self) -> bool {
        false
    }

    fn has_block_filter_index(&self) -> bool {
        false
    }

    fn block_filter_matches_any(&self, _hash: &BlockHash, _elements: &[Script]) -> Option<bool> {
        None
    }

    fn find_coins(&self, coins: &mut BTreeMap<OutPoint, Option<ChainCoin>>) {
        coins.values_mut().for_each(|coin| *coin = None);
    }

    fn is_in_mempool(&self, txid: &TxHash) -> bool {
        lock(&self.mempool).txs.contains_key(txid)
    }

    fn has_descendants_in_mempool(&self, txid: &TxHash) -> bool {
        let mempool = lock(&self.mempool);
        mempool
            .txs
            .values()
            .any(|(tx, _)| tx.inputs().iter().any(|input| input.prevout().txid() == *txid))
    }

    fn transaction_ancestry(&self, _txid: &TxHash) -> Ancestry {
        Ancestry::default()
    }

    fn package_limits(&self) -> (u32, u32) {
        PACKAGE_LIMITS
    }

    fn check_chain_limits(&self, _tx: &TxRef) -> Result<(), String> {
        Ok(())
    }

    /// It does not wait for the peers, which do not tell of a refusal either. The fee is not
    /// checked against `max_tx_fee`: only the wallet knows the coins.
    fn broadcast_transaction(
        &self,
        tx: &TxRef,
        _max_tx_fee: Amount,
        relay: bool,
    ) -> Result<(), String> {
        self.add_to_mempool(tx);
        if let Some(peers) = self.relay().filter(|_| relay) {
            peers.relay(tx);
        }
        Ok(())
    }

    fn is_non_standard_special_tx(&self, _tx: &TxRef) -> Option<String> {
        None
    }

    /// None, so that a wallet pays `-fallbackfee`.
    fn estimate_smart_fee(&self, blocks: u32, _conservative: bool) -> FeeEstimate {
        FeeEstimate {
            rate_per_kb: 0,
            returned_target: blocks,
            reason: FeeReason::None,
        }
    }

    fn estimate_max_blocks(&self) -> u32 {
        0
    }

    fn mempool_min_fee(&self) -> Amount {
        RELAY_FEE
    }

    fn relay_min_fee(&self) -> Amount {
        RELAY_FEE
    }

    fn relay_incremental_fee(&self) -> Amount {
        RELAY_FEE
    }

    fn relay_dust_fee(&self) -> Amount {
        DUST_RELAY_FEE
    }

    fn is_instant_send_locked(&self, txid: &TxHash) -> bool {
        lock(&self.mempool).locked.contains(txid)
    }

    fn has_chain_lock(&self, height: i32, hash: &BlockHash) -> bool {
        let best = *lock(&self.chain_lock);
        best.is_some_and(|best| height <= best.height && self.is_ancestor(&best.hash, hash))
    }

    /// Only the collaterals of the wallet's own ProRegTxs: the client's masternode list does not
    /// name them.
    fn list_mn_collaterals(&self, outputs: &[(TxRef, u32)]) -> Result<Vec<OutPoint>, ChainError> {
        let own = outputs.iter().filter(|(tx, n)| is_own_collateral(tx, *n));
        Ok(own.map(|(tx, n)| OutPoint::new(tx.txid(), *n)).collect())
    }

    fn handle_notifications(&self, sink: Arc<dyn ChainNotifications>) -> Box<dyn Handler> {
        let id = self.next_sink.fetch_add(1, Ordering::Relaxed);
        lock(&self.sinks).insert(id, sink);
        Box::new(Registration(Arc::clone(&self.sinks), id))
    }

    /// Every event is in the wallets' queues when the call that brings it returns.
    fn sync_notifications(&self) -> Result<(), ChainError> {
        Ok(())
    }

    fn request_mempool_transactions(&self, sink: &dyn ChainNotifications) {
        let txs: Vec<TxRef> = lock(&self.mempool).txs.values().map(|(tx, _)| tx.clone()).collect();
        txs.iter().for_each(|tx| sink.transaction_added_to_mempool(tx, 0, 0));
    }

    fn scans_for_wallets(&self) -> bool {
        true
    }

    fn request_scan(&self, wallet: &str, from: i32) {
        let scans = lock(&self.scans).as_ref().and_then(Weak::upgrade);
        if let Some(scans) = scans {
            scans.request_scan(wallet, u32::try_from(from).unwrap_or(0));
        }
    }

    fn request_older_scan(&self, wallet: &str, time: i64) {
        let scans = lock(&self.scans).as_ref().and_then(Weak::upgrade);
        if let Some(scans) = scans {
            scans.request_older_scan(wallet, time);
        }
    }

    fn shutdown_requested(&self) -> bool {
        self.host.shutdown_requested()
    }

    fn init_message(&self, message: &str) {
        self.host.init_message(message);
    }

    fn init_warning(&self, message: &str) {
        self.host.init_warning(message);
    }

    fn set_misc_warning(&self, warning: &str) {
        self.host.set_misc_warning(warning);
    }

    fn init_error(&self, message: &str) {
        self.host.init_error(message);
    }

    /// Core's node without a window shows nothing.
    fn show_progress(&self, _title: &str, _progress: i32, _resume_possible: bool) {}

    fn settings_list(&self, name: &str) -> Vec<String> {
        self.host.settings_list(name)
    }

    fn rw_setting(&self, name: &str) -> Option<String> {
        self.host.rw_setting(name)
    }

    fn update_rw_setting(&self, name: &str, value: Option<String>, write: bool) -> bool {
        self.host.update_rw_setting(name, value, write)
    }

    fn run_later(&self, name: &str, delay_secs: i64, f: Box<dyn FnOnce() + Send>) {
        self.host.run_later(name, delay_secs, f);
    }

    fn now(&self) -> i64 {
        self.host.now()
    }
}

/// Ends when dropped.
struct Registration(Arc<Sinks>, u64);

impl Handler for Registration {
    fn disconnect(self: Box<Self>) {}
}

impl Drop for Registration {
    fn drop(&mut self) {
        let sink = lock(&self.0).remove(&self.1);
        drop(sink);
    }
}
