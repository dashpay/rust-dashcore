//! A client on the mock network whose one peer answers every request from the blocks it holds:
//! headers, filter headers, filters and blocks (DEC-2419). The client runs as in production, on a
//! regtest chain the test mines, with a wallet that records every call the client makes.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dash_clock::MockClock;
use dashcore::bip158::BlockFilter;
use dashcore::blockdata::constants::genesis_block;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::{FilterHash, FilterHeader};
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_filter::{CFHeaders, CFilter, GetCFilters};
use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Transaction, TxOut};
use dashcore_hashes::sha256d;
use key_wallet_manager::{
    BlockProcessingResult, MempoolTransactionResult, RewindKind, WalletError, WalletEvent,
    WalletId, WalletInterface,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::{broadcast, watch, RwLock};

use crate::client::chain_mode::ChainMode;
use crate::client::{ClientConfig, DashSpvClient, FailStopCause, FailStopSource};
use crate::error::{NetworkResult, SpvError};
use crate::network::{
    MessageType, Misbehaviour, NetworkEvent, NetworkManager, PeerRef, RequestId, SubCap,
    Subscription,
};
use crate::sync::SyncEvent;
use crate::test_utils::{test_socket_address, MockNetworkManager};

/// The one wallet's id.
pub(crate) const WALLET: WalletId = [7; 32];
/// Regtest's `bits`: its powLimit, which every mined header meets.
const BITS: u32 = 0x207f_ffff;
const SPACING: u32 = 601;
const WAIT: Duration = Duration::from_secs(60);
/// How often requests that wait are sent again, as the network's timer does.
const ROUTE_TICK: Duration = Duration::from_secs(1);

pub(crate) fn peer() -> SocketAddr {
    test_socket_address(1)
}

/// The mock network, which also hands every request the client sends to the peer.
pub(crate) struct Served {
    mock: Arc<MockNetworkManager>,
    requests: UnboundedSender<NetworkMessage>,
    released: Arc<watch::Sender<Vec<RequestId>>>,
}

impl Served {
    /// The mock network, and every request the client sends on it.
    pub(crate) fn new(
        mock: Arc<MockNetworkManager>,
    ) -> (Served, UnboundedReceiver<NetworkMessage>) {
        let (requests, asked) = unbounded_channel();
        let released = Arc::new(watch::Sender::new(Vec::new()));
        (
            Served {
                mock,
                requests,
                released,
            },
            asked,
        )
    }
}

#[async_trait]
impl NetworkManager for Served {
    async fn start(&self) {}
    async fn stop(&self) {}
    fn enqueue(&self, msg: NetworkMessage) -> bool {
        let queued = self.mock.enqueue(msg.clone());
        if queued {
            let _ = self.requests.send(msg);
        }
        queued
    }
    async fn send_to(&self, peer: &PeerRef, msg: NetworkMessage) -> bool {
        let sent = self.mock.send_to(peer, msg.clone()).await;
        if sent {
            let _ = self.requests.send(msg);
        }
        sent
    }
    fn connection_open(&self, peer: &PeerRef) -> bool {
        self.mock.connection_open(peer)
    }
    async fn broadcast(&self, msg: NetworkMessage) -> NetworkResult<()> {
        self.mock.broadcast(msg).await
    }
    fn dispatch_local(&self, msg: NetworkMessage) -> bool {
        self.mock.dispatch_local(msg)
    }
    async fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
        let tx = self.requests.clone();
        self.mock.capped_route(kinds, cap, move |msg| {
            let _ = tx.send(msg.clone());
        })
    }
    fn request_answered(&self, id: RequestId) {
        self.mock.request_answered(id);
        self.released.send_modify(|ids| ids.push(id));
    }
    fn cancel(&self, id: RequestId) {
        self.mock.cancel(id)
    }
    fn events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.mock.events()
    }
    fn tip(&self) -> u32 {
        self.mock.tip()
    }
    async fn connected_count(&self) -> u32 {
        self.mock.connected_count().await
    }
    fn disconnects(&self) -> u64 {
        self.mock.disconnects()
    }
    async fn connected_peers(&self) -> Vec<SocketAddr> {
        self.mock.connected_peers().await
    }
    async fn connected_peer_refs(&self) -> Vec<PeerRef> {
        self.mock.connected_peer_refs().await
    }

    fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
        self.mock.misbehaving(peer, why)
    }
}

/// A block the peer keeps, with its height and filter header on its own branch.
struct Kept {
    height: u32,
    block: Block,
    filter: BlockFilter,
    filter_header: FilterHeader,
}

/// What the peer holds and serves.
pub(crate) struct Chains {
    blocks: HashMap<BlockHash, Kept>,
    /// The tip the peer's headers lead to.
    tip: BlockHash,
    /// Blocks whose `getdata` waits until released.
    pub(crate) held_blocks: BTreeSet<BlockHash>,
    /// Whether `getcfilters` waits until released.
    pub(crate) hold_filters: bool,
    /// How many filters the next reply of more than that many sends twice.
    pub(crate) repeat_filters: usize,
    /// The `getcfilters` and `getdata` waiting.
    waiting: Vec<NetworkMessage>,
    /// How many requests have waited.
    parked: watch::Sender<usize>,
    /// When the rig opened, and each request, its answers and the test's peer steps since.
    born: Instant,
    log: Vec<String>,
}

impl Chains {
    fn new() -> Chains {
        let genesis = genesis_block(dashcore::Network::Regtest);
        let mut chains = Chains {
            blocks: HashMap::new(),
            tip: genesis.block_hash(),
            held_blocks: BTreeSet::new(),
            hold_filters: false,
            repeat_filters: 0,
            waiting: Vec::new(),
            parked: watch::Sender::new(0),
            born: Instant::now(),
            log: Vec::new(),
        };
        chains.add(genesis);
        chains
    }

    fn add(&mut self, block: Block) {
        let filter = BlockFilter::new_script_filter(&block, |_| -> Result<ScriptBuf, _> {
            Err(dashcore::bip158::Error::UtxoMissing(OutPoint::null()))
        })
        .expect("no block spends");
        let (height, prev) = match self.blocks.get(&block.header.prev_blockhash) {
            Some(parent) => (parent.height + 1, parent.filter_header),
            None => (0, FilterHeader::all_zeros()),
        };
        let filter_header = filter.filter_header(&prev);
        self.blocks.insert(
            block.block_hash(),
            Kept {
                height,
                block,
                filter,
                filter_header,
            },
        );
    }

    /// The branch to `tip`, from genesis.
    fn branch(&self, tip: &BlockHash) -> Vec<&Kept> {
        let mut out = Vec::new();
        let mut at = self.blocks.get(tip);
        while let Some(kept) = at {
            out.push(kept);
            at = self.blocks.get(&kept.block.header.prev_blockhash);
        }
        out.reverse();
        out
    }

    /// The blocks `start..=` the block `stop`, on `stop`'s branch.
    fn range(&self, start: u32, stop: &BlockHash) -> Vec<&Kept> {
        let branch = self.branch(stop);
        branch.into_iter().filter(|kept| kept.height >= start).collect()
    }

    /// The header of the block `hash`.
    pub(crate) fn header(&self, hash: &BlockHash) -> dashcore::block::Header {
        self.blocks[hash].block.header
    }

    fn note(&mut self, what: String) {
        self.log.push(format!("{:8.3}s {what}", self.born.elapsed().as_secs_f64()));
    }

    /// `msg` by its blocks' heights and hash prefixes on the peer's chains.
    fn describe(&self, msg: &NetworkMessage) -> String {
        let hashes: Vec<_> = match msg {
            NetworkMessage::GetHeaders(get) => get.locator_hashes.iter().take(1).copied().collect(),
            NetworkMessage::Headers(headers) => headers.iter().map(|h| h.block_hash()).collect(),
            other => return other.cmd().to_string(),
        };
        let blocks: Vec<_> = hashes
            .iter()
            .map(|hash| {
                let height = self.blocks.get(hash).map_or(-1, |kept| i64::from(kept.height));
                format!("{height}:{}", &hash.to_string()[..8])
            })
            .collect();
        format!("{} [{}]", msg.cmd(), blocks.join(" "))
    }

    fn park(&mut self, msg: NetworkMessage) {
        self.waiting.push(msg);
        self.parked.send_modify(|n| *n += 1);
    }

    /// The answers to `msg`, and whether it waits instead.
    fn answer(&mut self, msg: NetworkMessage) -> Vec<NetworkMessage> {
        match msg {
            NetworkMessage::GetHeaders(get) => {
                let branch = self.branch(&self.tip);
                let from = get
                    .locator_hashes
                    .iter()
                    .find_map(|hash| branch.iter().position(|h| h.block.block_hash() == *hash))
                    .unwrap_or(0);
                let headers = branch[from + 1..].iter().take(2000).map(|h| h.block.header);
                vec![NetworkMessage::Headers(headers.collect())]
            }
            NetworkMessage::GetCFHeaders(get) => {
                let range = self.range(get.start_height, &get.stop_hash);
                let previous_filter_header = match get.start_height {
                    0 => FilterHeader::all_zeros(),
                    start => self.range(start - 1, &get.stop_hash)[0].filter_header,
                };
                let filter_hashes = range
                    .iter()
                    .map(|h| FilterHash::from_raw_hash(sha256d::Hash::hash(&h.filter.content)))
                    .collect();
                vec![NetworkMessage::CFHeaders(CFHeaders {
                    filter_type: 0,
                    stop_hash: get.stop_hash,
                    previous_filter_header,
                    filter_hashes,
                })]
            }
            NetworkMessage::GetCFilters(get) if self.hold_filters => {
                self.park(NetworkMessage::GetCFilters(get));
                vec![]
            }
            NetworkMessage::GetCFilters(GetCFilters {
                start_height,
                stop_hash,
                ..
            }) => {
                let range = self.range(start_height, &stop_hash);
                let twice = Some(self.repeat_filters).filter(|n| *n < range.len()).unwrap_or(0);
                let filters: Vec<_> = range[..twice]
                    .iter()
                    .chain(&range)
                    .map(|h| {
                        NetworkMessage::CFilter(CFilter {
                            filter_type: 0,
                            block_hash: h.block.block_hash(),
                            filter: h.filter.content.clone(),
                        })
                    })
                    .collect();
                if twice > 0 {
                    self.repeat_filters = 0;
                }
                filters
            }
            NetworkMessage::GetData(inv) => {
                let mut out = Vec::new();
                for item in inv {
                    let Inventory::Block(hash) = item else {
                        continue;
                    };
                    if self.held_blocks.contains(&hash) {
                        self.park(NetworkMessage::GetData(vec![item]));
                        continue;
                    }
                    if let Some(kept) = self.blocks.get(&hash) {
                        out.push(NetworkMessage::Block(kept.block.clone()));
                    }
                }
                out
            }
            _ => vec![],
        }
    }
}

/// The peer: its chains, and the task answering the client's requests in order.
pub(crate) struct Peer {
    pub(crate) chains: Arc<parking_lot::Mutex<Chains>>,
    mock: Arc<MockNetworkManager>,
    answers: UnboundedSender<NetworkMessage>,
}

impl Peer {
    /// Mines `n` blocks on `prev`, each with one output to `payee` when it is in `paid`
    /// (indexes from 0), told apart from other branches by `salt`. They are withheld, not served.
    pub(crate) fn mine(
        &self,
        prev: BlockHash,
        n: u32,
        salt: u8,
        payee: &ScriptBuf,
        paid: &[u32],
    ) -> Vec<BlockHash> {
        let mut chains = self.chains.lock();
        let (mut prev, mut time, height) = {
            let parent = &chains.blocks[&prev];
            (prev, parent.block.header.time, parent.height)
        };
        let miner = Address::dummy(dashcore::Network::Regtest, usize::from(u8::MAX));
        let mut out = Vec::new();
        for i in 0..n {
            time += SPACING;
            let script = match paid.contains(&i) {
                true => payee.clone(),
                false => ScriptBuf::from_bytes(vec![0x51, salt, (height + i) as u8]),
            };
            let tx = Transaction {
                version: 1,
                lock_time: height + i + 1,
                input: Vec::new(),
                output: vec![TxOut {
                    value: 1_000 + u64::from(salt),
                    script_pubkey: script,
                }],
                special_transaction_payload: None,
            };
            let coinbase = Transaction::dummy_coinbase(&miner, u64::from(height + i + 1));
            let mut block = Block {
                header: dashcore::block::Header {
                    version: dashcore::block::Version::from_consensus(0x2000_0000),
                    prev_blockhash: prev,
                    merkle_root: dashcore::TxMerkleNode::all_zeros(),
                    time,
                    bits: CompactTarget::from_consensus(BITS),
                    nonce: 0,
                },
                txdata: vec![coinbase, tx],
            };
            block.header.merkle_root = block.compute_merkle_root().unwrap();
            let target = block.header.target();
            while !target.is_met_by(block.header.block_hash()) {
                block.header.nonce += 1;
            }
            prev = block.block_hash();
            out.push(prev);
            chains.add(block);
        }
        out
    }

    /// Serves the branch to `tip` from now on.
    pub(crate) fn serve(&self, tip: BlockHash) {
        self.chains.lock().tip = tip;
    }

    /// Sends the served branch's headers above `height`, unasked, as a peer announces a reorg.
    pub(crate) async fn announce(&self, above: u32) {
        let headers = {
            let mut chains = self.chains.lock();
            let tip = chains.tip.to_string();
            chains.note(format!("announce above {above} to the tip {}", &tip[..8]));
            let branch = chains.branch(&chains.tip);
            branch[above as usize + 1..].iter().map(|h| h.block.header).collect()
        };
        self.mock.inject(peer(), NetworkMessage::Headers(headers)).await;
    }

    /// Waits until a request waits.
    pub(crate) async fn wait_held(&self) {
        let mut parked = self.chains.lock().parked.subscribe();
        tokio::time::timeout(WAIT, parked.wait_for(|n| *n > 0))
            .await
            .expect("a parked request")
            .unwrap();
    }

    /// Answers every request that waits: filters and blocks no longer withheld.
    pub(crate) fn release(&self) {
        let waiting = {
            let mut chains = self.chains.lock();
            chains.hold_filters = false;
            chains.held_blocks.clear();
            std::mem::take(&mut chains.waiting)
        };
        for msg in waiting {
            let _ = self.answers.send(msg);
        }
    }
}

/// What the wallet holds, as the test reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Book {
    pub(crate) synced: u32,
    pub(crate) locator: Option<Vec<BlockHash>>,
    pub(crate) truncates: Vec<u32>,
    pub(crate) open_rewinds: Vec<u32>,
    /// The height of each commit by locator; `None` for a commit by height alone.
    pub(crate) commits: Vec<(u32, Option<BlockHash>)>,
    pub(crate) blocks: Vec<(u32, BlockHash)>,
    pub(crate) lock: u32,
    /// The last processed height.
    pub(crate) processed: u32,
}

/// One wallet watching `script`. It keeps its synced locator across a truncate, as key-wallet's
/// `ManagedWalletInfo` does (BL-1109), and refuses a truncate below its applied ChainLock.
pub(crate) struct Recording {
    script: ScriptBuf,
    book: watch::Sender<Book>,
    events: broadcast::Sender<WalletEvent>,
    /// Called on each `wallets_behind`, the open check's first read.
    probe: Option<Box<dyn Fn() + Send + Sync>>,
    /// Called before a truncate below the lock is refused.
    refusing: Option<Box<dyn Fn() + Send + Sync>>,
    /// The wallet's birth height.
    pub(crate) birth: CoreBlockHeight,
}

impl Recording {
    pub(crate) fn new(script: ScriptBuf) -> Recording {
        Recording {
            script,
            book: watch::Sender::new(Book::default()),
            events: broadcast::channel(64).0,
            probe: None,
            refusing: None,
            birth: 0,
        }
    }

    /// The wallet, born at `height`.
    pub(crate) fn born_at(self, height: CoreBlockHeight) -> Recording {
        Recording {
            birth: height,
            ..self
        }
    }

    pub(crate) fn probe(&mut self, probe: Box<dyn Fn() + Send + Sync>) {
        self.probe = Some(probe);
    }

    pub(crate) fn refusing(&mut self, refusing: Box<dyn Fn() + Send + Sync>) {
        self.refusing = Some(refusing);
    }

    pub(crate) fn book(&self) -> watch::Receiver<Book> {
        self.book.subscribe()
    }

    fn read(&self) -> Book {
        self.book.borrow().clone()
    }
}

#[async_trait]
impl WalletInterface for Recording {
    async fn process_block_for_wallets(
        &mut self,
        block: &Block,
        block_hash: BlockHash,
        height: CoreBlockHeight,
        _wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult {
        let _ = block;
        self.book.send_modify(|b| {
            b.blocks.push((height, block_hash));
            b.processed = b.processed.max(height);
        });
        BlockProcessingResult::default()
    }
    async fn process_mempool_transaction(
        &mut self,
        _tx: &Transaction,
        _instant_lock: Option<InstantLock>,
    ) -> MempoolTransactionResult {
        MempoolTransactionResult::default()
    }
    async fn earliest_required_height(&self) -> CoreBlockHeight {
        self.birth
    }
    fn monitored_addresses(&self) -> Vec<Address> {
        Vec::new()
    }
    fn monitored_script_pubkeys_for(&self, _wallet_id: &WalletId) -> Vec<ScriptBuf> {
        vec![self.script.clone()]
    }
    fn watched_outpoints(&self) -> Vec<OutPoint> {
        Vec::new()
    }
    fn last_processed_height(&self) -> CoreBlockHeight {
        self.read().synced
    }
    fn synced_height(&self) -> CoreBlockHeight {
        self.read().synced
    }
    fn wallets_behind(&self, height: CoreBlockHeight) -> BTreeSet<WalletId> {
        if let Some(probe) = &self.probe {
            probe();
        }
        match self.read().synced < height {
            true => BTreeSet::from([WALLET]),
            false => BTreeSet::new(),
        }
    }
    fn wallet_synced_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
        self.read().synced
    }
    fn wallet_synced_locator(&self, _wallet_id: &WalletId) -> Option<Vec<BlockHash>> {
        self.read().locator
    }
    fn wallet_applied_blocks(&self, _wallet_id: &WalletId) -> bool {
        let book = self.read();
        book.synced.max(book.processed) >= self.birth
    }
    fn wallet_applied_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
        let book = self.read();
        book.synced.max(book.processed)
    }
    fn update_wallet_synced_height(&mut self, _wallet_id: &WalletId, height: CoreBlockHeight) {
        self.book.send_modify(|b| {
            b.synced = height;
            b.locator = None;
            b.commits.push((height, None));
        });
    }
    fn update_wallet_synced_checkpoint(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
        locator: Vec<BlockHash>,
    ) {
        self.book.send_modify(|b| {
            b.synced = height;
            b.commits.push((height, locator.first().copied()));
            b.locator = Some(locator);
        });
    }
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<(), WalletError> {
        let lock = self.read().lock;
        self.book.send_modify(|b| b.truncates.push(height));
        if height < lock {
            if let Some(refusing) = &self.refusing {
                refusing();
            }
            return Err(WalletError::TruncateBelowChainLock {
                wallet_id: WALLET,
                height,
                chain_locked: lock,
            });
        }
        self.book.send_modify(|b| {
            b.synced = b.synced.min(height);
            b.processed = b.processed.min(height);
        });
        Ok(())
    }
    fn rewind_wallet_above(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
        kind: RewindKind,
    ) -> Result<(), WalletError> {
        match kind {
            RewindKind::Live => self.truncate_above(height),
            RewindKind::Open => {
                self.book.send_modify(|b| {
                    b.open_rewinds.push(height);
                    b.synced = b.synced.min(height);
                    b.processed = b.processed.min(height);
                });
                Ok(())
            }
        }
    }
    fn update_wallet_last_processed_height(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
    ) {
        self.book.send_modify(|b| b.processed = b.processed.max(height));
    }
    fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.events.subscribe()
    }
    fn apply_chain_lock(&mut self, chain_lock: ChainLock) {
        self.book.send_modify(|b| b.lock = b.lock.max(chain_lock.block_height));
    }
}

/// Masternodes on, SPORK_19 at `chainlocks`.
pub(crate) fn mn_config(chainlocks: bool) -> impl FnOnce(&mut ClientConfig) {
    move |config| {
        config.enable_masternodes = true;
        config.chainlocks_enabled = Some(chainlocks);
    }
}

/// What a client reported through `on_error`, and through `on_fail_stop`.
#[derive(Default)]
pub(crate) struct Errors(
    pub(crate) parking_lot::Mutex<Vec<String>>,
    pub(crate) parking_lot::Mutex<Vec<FailStopCause>>,
);

impl crate::EventHandler for Errors {
    fn on_error(&self, error: &str) {
        self.0.lock().push(error.to_string());
    }
    fn on_fail_stop(&self, cause: &FailStopCause) {
        self.1.lock().push(cause.clone());
    }
}

/// A running client, its peer and its wallet's book.
pub(crate) struct ClientRig {
    pub(crate) client: DashSpvClient<Recording, Served>,
    pub(crate) peer: Peer,
    pub(crate) mock: Arc<MockNetworkManager>,
    pub(crate) wallet: Arc<RwLock<Recording>>,
    pub(crate) book: watch::Receiver<Book>,
    pub(crate) script: ScriptBuf,
    pub(crate) genesis: BlockHash,
    pub(crate) events: broadcast::Receiver<SyncEvent>,
    pub(crate) errors: Arc<Errors>,
    released: Arc<watch::Sender<Vec<RequestId>>>,
    _dir: tempfile::TempDir,
}

impl ClientRig {
    /// A regtest client with filters, no masternodes, its clock after any header the test
    /// mines; not running.
    pub(crate) async fn new() -> ClientRig {
        let chains = Arc::new(parking_lot::Mutex::new(Chains::new()));
        Self::open(tempfile::tempdir().unwrap(), chains, |_| {}).await
    }

    /// [`Self::new`] with masternodes on and SPORK_19 at `chainlocks`.
    pub(crate) async fn masternodes(chainlocks: bool) -> ClientRig {
        let chains = Arc::new(parking_lot::Mutex::new(Chains::new()));
        Self::open(tempfile::tempdir().unwrap(), chains, mn_config(chainlocks)).await
    }

    /// A new client on this stopped rig's storage and peer, configured by `f`.
    pub(crate) async fn reopen(self, f: impl FnOnce(&mut ClientConfig)) -> ClientRig {
        let chains = Arc::clone(&self.peer.chains);
        let dir = self.into_dir();
        Self::open(dir, chains, f).await
    }

    async fn open(
        dir: tempfile::TempDir,
        chains: Arc<parking_lot::Mutex<Chains>>,
        f: impl FnOnce(&mut ClientConfig),
    ) -> ClientRig {
        let mut config =
            ClientConfig::regtest().without_masternodes().with_storage_path(dir.path());
        config.enable_mempool_tracking = false;
        let genesis = genesis_block(dashcore::Network::Regtest);
        config.clock = Arc::new(MockClock::at(i64::from(genesis.header.time) + 10_000_000));
        f(&mut config);
        let mock = Arc::new(MockNetworkManager::new());
        let (requests, mut asked) = unbounded_channel::<NetworkMessage>();
        let (answers, mut waiting) = unbounded_channel::<NetworkMessage>();
        {
            let (chains, mock) = (Arc::clone(&chains), Arc::clone(&mock));
            tokio::spawn(async move {
                loop {
                    let msg = tokio::select! {
                        Some(msg) = asked.recv() => msg,
                        msg = waiting.recv() => match msg {
                            Some(msg) => msg,
                            None => return,
                        },
                        () = tokio::time::sleep(ROUTE_TICK), if mock.capped_requests_in_play() > 0 => {
                            mock.route();
                            continue;
                        }
                    };
                    let replies = {
                        let mut c = chains.lock();
                        let (asked, replies) = (c.describe(&msg), c.answer(msg));
                        let answers: Vec<_> = replies.iter().map(|r| c.describe(r)).collect();
                        c.note(format!("{asked} -> {}", answers.join(", ")));
                        replies
                    };
                    for reply in replies {
                        mock.inject(peer(), reply).await;
                    }
                }
            });
        }
        let script = ScriptBuf::from_bytes(vec![0x51, 0xaa, 0xbb]);
        let wallet = Recording::new(script.clone());
        let book = wallet.book();
        let wallet = Arc::new(RwLock::new(wallet));
        let released = Arc::new(watch::Sender::new(Vec::new()));
        let served = Served {
            mock: Arc::clone(&mock),
            requests,
            released: Arc::clone(&released),
        };
        let errors = Arc::new(Errors::default());
        let handlers: Vec<Arc<dyn crate::EventHandler>> = vec![errors.clone()];
        let client =
            DashSpvClient::new(config, served, Arc::clone(&wallet), handlers).await.unwrap();
        let events = client.subscribe_sync_events().await;
        ClientRig {
            client,
            peer: Peer {
                chains,
                mock: Arc::clone(&mock),
                answers,
            },
            mock,
            wallet,
            book,
            script,
            genesis: genesis.block_hash(),
            events,
            errors,
            released,
            _dir: dir,
        }
    }

    /// Drops the client and its peer, keeping their storage directory.
    pub(crate) fn into_dir(self) -> tempfile::TempDir {
        self._dir
    }

    /// Waits until the client has stopped itself for a fail-stop from `source` whose message has
    /// `what`, and checks that `on_fail_stop` alone reported it, once. A later stop finds nothing
    /// left to stop.
    pub(crate) async fn stopped_itself_once(&self, source: FailStopSource, what: &str) {
        tokio::time::timeout(WAIT, async {
            while self.client.sync_loop.lock().await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the client stops itself");
        assert!(!self.client.is_running());
        let cause = self.client.fail_stop.cause().expect("tripped");
        assert_eq!(cause.source, source, "{cause}");
        assert!(cause.message.contains(what), "{cause}");
        assert_eq!(*self.errors.1.lock(), std::slice::from_ref(&cause));
        self.client.try_stop().await.unwrap();
        self.runs_fail_reported_once(cause).await;
    }

    /// Runs the client again, twice, from clones: both fail with `cause` and start nothing, and
    /// `on_fail_stop` alone has reported it, once.
    pub(crate) async fn runs_fail_reported_once(&self, cause: FailStopCause) {
        for client in [self.client.clone(), self.client.clone()] {
            let out = client.run().await;
            assert!(matches!(&out, Err(SpvError::FailStopped(c)) if *c == cause), "{out:?}");
        }
        assert!(self.client.sync_loop.lock().await.is_none());
        assert_eq!(*self.errors.1.lock(), [cause]);
        assert!(self.errors.0.lock().is_empty(), "{:?}", self.errors.0.lock());
    }

    /// Runs the client, and connects its peer at `best`.
    pub(crate) async fn run(&self, best: u32) {
        self.client.run().await.unwrap();
        self.connect(best).await;
    }

    pub(crate) async fn connect(&self, best: u32) {
        self.mock.set_connected(1);
        self.mock.set_tip(best);
        self.mock.emit_event(NetworkEvent::PeerConnected(peer())).await;
        self.mock
            .emit_event(NetworkEvent::PeersUpdated {
                addresses: vec![peer()],
                best_height: best,
            })
            .await;
    }

    /// Every peer is lost: the broker re-queues the requests in play.
    pub(crate) async fn disconnect(&self) {
        self.mock.set_connected(0);
        self.mock.emit_event(NetworkEvent::PeerDisconnected(peer())).await;
        self.mock
            .emit_event(NetworkEvent::PeersUpdated {
                addresses: vec![],
                best_height: 0,
            })
            .await;
    }

    /// The request IDs the client has answered, in order.
    pub(crate) fn served_releases(&self) -> watch::Receiver<Vec<RequestId>> {
        self.released.subscribe()
    }

    /// The wallet's book once `f` holds; past the bound, the caller's line and [`Self::state`].
    #[track_caller]
    pub(crate) fn when<'a>(
        &'a mut self,
        f: impl FnMut(&Book) -> bool + 'a,
    ) -> impl std::future::Future<Output = Book> + 'a {
        let at = std::panic::Location::caller();
        async move {
            if let Ok(found) = tokio::time::timeout(WAIT, self.book.wait_for(f)).await {
                return found.expect("the wallet lives").clone();
            }
            panic!("within the test's bound: the wait at {at}\n{}", self.state().await)
        }
    }

    /// The wallet synced to the block `hash` at `height` by its locator.
    #[track_caller]
    pub(crate) fn synced_to(
        &mut self,
        height: u32,
        hash: BlockHash,
    ) -> impl std::future::Future<Output = Book> + '_ {
        self.when(move |b| b.synced == height && b.locator.as_ref().map(|l| l[0]) == Some(hash))
    }

    /// The wallet's book, the client's progress and chain, and the peer's log.
    async fn state(&self) -> String {
        let progress = tokio::time::timeout(Duration::from_secs(5), self.client.progress()).await;
        let connected = (self.mock.connected_count().await, self.mock.capped_requests_in_play());
        let sync_loop = self.client.sync_loop.try_lock();
        let chain = match sync_loop.as_deref().map(|l| l.as_ref().map(|l| &l.chain)) {
            Ok(Some(ChainMode::Chain(run))) => {
                let pin = run.host.pinned().map(|p| (p.gen, p.snap.tip.tip_height));
                format!("pin {pin:?}, subs started {:?}", run.host.subs.started())
            }
            _ => "no running chain".into(),
        };
        let b = self.book.borrow().clone();
        let commits: Vec<_> = b.commits.iter().map(|c| c.0).collect();
        let tip = b.locator.as_ref().and_then(|l| l.first()).map(|h| h.to_string()[..8].to_owned());
        let book = (b.synced, tip, b.truncates, b.open_rewinds, commits, b.processed);
        let chains = self.peer.chains.lock();
        let (waiting, born, log) = (chains.waiting.len(), chains.born, chains.log.join("\n"));
        format!(
            "book (synced, locator tip, truncates, open rewinds, commit heights, processed) {book:?}\n\
             progress {progress:?}\n{chain}, (connected, requests in play) {connected:?}, \
             waiting at the peer {waiting}\npeer log from {born:?}:\n{log}"
        )
    }

    /// The next sync event that `f` picks.
    pub(crate) async fn event<T>(&mut self, mut f: impl FnMut(&SyncEvent) -> Option<T>) -> T {
        let found = tokio::time::timeout(WAIT, async {
            loop {
                match self.events.recv().await {
                    Ok(event) => {
                        if let Some(out) = f(&event) {
                            return out;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(e) => panic!("{e}"),
                }
            }
        });
        found.await.expect("within the test's bound")
    }
}
