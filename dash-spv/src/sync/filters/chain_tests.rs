//! The filters manager as a chain subscriber (PLAN-r0 §2.5, PLAN-r1 §2.5, §2.6 and §4.3, Q4):
//! the wallets' rewind once per reorg, from the frontier it committed, and a refusal's
//! fail-stop, against a chain host on its store.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dash_chain::FailStop;
use dash_consensus::Header;
use dashcore::bip158::BlockFilter;
use dashcore::blockdata::transaction::{OutPoint, Transaction};
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::FilterHeader;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_filter::CFilter;
use dashcore::prelude::CoreBlockHeight;
use dashcore::{Address, Block, BlockHash, Network, ScriptBuf};
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet_manager::{
    BlockProcessingResult, MempoolTransactionResult, RewindKind, WalletError, WalletEvent,
    WalletId, WalletInterface,
};
use parking_lot::Mutex;
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio_util::sync::CancellationToken;

use super::FiltersManager;
use crate::bridge::headers::header_from_base;
use crate::client::chain::tests::host::{core_hash, item, mined_dgw, moved, resync, Host};
use crate::client::chain::{ChainNotice, ChainSub, ResyncWhy, SubError, SubItem, SubKind};
use crate::error::{StorageError, StorageResult, SyncError, SyncResult};
use crate::network::{NetworkEvent, NetworkManager, PeerRef};
use crate::storage::store::Point;
use crate::storage::{
    BlockHeaderStorage, FilterHeaderStorage, FilterStorage, PersistentBlockHeaderStorage,
    PersistentFilterHeaderStorage, PersistentFilterStorage, StorageManager,
};
use crate::sync::blocks::chain_tests::apply_txs_for_filters;
use crate::sync::sync_manager::on_chain_item;
use crate::sync::{SyncEvent, SyncManager, SyncManagerProgress, SyncManagerTaskContext};
use crate::test_utils::{test_socket_address, MockNetworkManager};

/// A wallet that records each `truncate_above`, and refuses every one when `refuse`.
struct ReorgWallet {
    synced: u32,
    truncates: Arc<Mutex<Vec<u32>>>,
    refuse: bool,
    lock_height: u32,
    locator: Option<Vec<BlockHash>>,
    /// A script the wallet [`PAYEE`] watches; with none, no wallet is ever behind.
    paid: Option<ScriptBuf>,
    /// Each checkpoint advance: its height, and its locator unless by height alone.
    checkpoints: Vec<(u32, Option<Vec<BlockHash>>)>,
    /// The last `update_wallet_last_processed_height`, if any.
    last_processed: Option<u32>,
    /// The wallets' earliest birth.
    birth: u32,
    /// Answers the trait's default `MAX` for its applied height.
    max_applied: bool,
}

const PAYEE: WalletId = [7; 32];

#[async_trait]
impl WalletInterface for ReorgWallet {
    async fn process_block_for_wallets(
        &mut self,
        _block: &Block,
        _block_hash: BlockHash,
        _height: CoreBlockHeight,
        _wallets: &BTreeSet<WalletId>,
    ) -> BlockProcessingResult {
        BlockProcessingResult::default()
    }
    async fn process_mempool_transaction(
        &mut self,
        _tx: &Transaction,
        _instant_lock: Option<InstantLock>,
    ) -> MempoolTransactionResult {
        MempoolTransactionResult::default()
    }
    fn monitored_addresses(&self) -> Vec<Address> {
        Vec::new()
    }
    fn monitored_script_pubkeys_for(&self, _wallet_id: &WalletId) -> Vec<ScriptBuf> {
        self.paid.iter().cloned().collect()
    }
    fn watched_outpoints(&self) -> Vec<OutPoint> {
        Vec::new()
    }
    async fn earliest_required_height(&self) -> CoreBlockHeight {
        self.birth
    }
    fn last_processed_height(&self) -> CoreBlockHeight {
        self.synced
    }
    fn synced_height(&self) -> CoreBlockHeight {
        self.synced
    }
    fn wallets_behind(&self, height: CoreBlockHeight) -> BTreeSet<WalletId> {
        match self.paid {
            Some(_) if self.synced < height => BTreeSet::from([PAYEE]),
            // With no script it scans nothing, but the manager has it: listed for `u32::MAX`.
            None if height == u32::MAX => BTreeSet::from([PAYEE]),
            _ => BTreeSet::new(),
        }
    }
    fn wallet_birth_height(&self, _wallet_id: &WalletId) -> Option<CoreBlockHeight> {
        Some(self.birth)
    }
    fn wallet_synced_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
        self.synced
    }
    fn wallet_applied_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
        match self.max_applied {
            true => CoreBlockHeight::MAX,
            false => self.synced.max(self.last_processed.unwrap_or(0)),
        }
    }
    fn wallet_synced_locator(&self, _wallet_id: &WalletId) -> Option<Vec<BlockHash>> {
        self.locator.clone()
    }
    fn update_wallet_synced_height(&mut self, _wallet_id: &WalletId, height: CoreBlockHeight) {
        self.synced = height;
        self.locator = None;
        self.checkpoints.push((height, None));
    }
    fn update_wallet_synced_checkpoint(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
        locator: Vec<BlockHash>,
    ) {
        self.synced = height;
        self.locator = Some(locator.clone());
        self.checkpoints.push((height, Some(locator)));
    }
    fn truncate_above(&mut self, height: CoreBlockHeight) -> Result<(), WalletError> {
        self.truncates.lock().push(height);
        if self.refuse || height < self.lock_height {
            return Err(WalletError::TruncateBelowChainLock {
                wallet_id: [7; 32],
                height,
                chain_locked: self.lock_height.max(height + 1),
            });
        }
        self.synced = self.synced.min(height);
        self.last_processed = self.last_processed.map(|processed| processed.min(height));
        Ok(())
    }
    /// As a real wallet's, with its synced height as its processed one: an open rewind below
    /// `lock_height` resets it to its birth, recorded as a truncate there.
    fn rewind_wallet_above(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
        kind: RewindKind,
    ) -> Result<(), WalletError> {
        if self.synced <= height {
            return Ok(());
        }
        if kind == RewindKind::Open && height < self.lock_height {
            let birth = self.birth.saturating_sub(1);
            self.truncates.lock().push(birth);
            (self.synced, self.locator, self.lock_height) = (birth, None, 0);
            self.last_processed = self.last_processed.map(|processed| processed.min(birth));
            return Ok(());
        }
        self.truncate_above(height)
    }
    fn update_wallet_last_processed_height(
        &mut self,
        _wallet_id: &WalletId,
        height: CoreBlockHeight,
    ) {
        self.last_processed = Some(height);
    }
    fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        broadcast::channel(1).1
    }
    fn apply_chain_lock(&mut self, _chain_lock: ChainLock) {}
}

/// The store's filters, whose `truncate_above` fails while `fail` is set, and whose
/// `store_filters` fails for a start at or above `fail_store_at`.
struct Faulty {
    inner: PersistentFilterStorage,
    fail: AtomicBool,
    fail_tip: AtomicBool,
    fail_store_at: AtomicU32,
}

#[async_trait]
impl FilterStorage for Faulty {
    async fn store_filter(&mut self, height: u32, filter: &[u8]) -> StorageResult<()> {
        self.inner.store_filter(height, filter).await
    }
    async fn store_filters(&mut self, start: u32, filters: Vec<Vec<u8>>) -> StorageResult<()> {
        if start >= self.fail_store_at.load(Ordering::Relaxed) {
            return Err(StorageError::WriteFailed("injected store error".to_string()));
        }
        self.inner.store_filters(start, filters).await
    }
    async fn load_filters(&self, range: Range<u32>) -> StorageResult<Vec<Vec<u8>>> {
        self.inner.load_filters(range).await
    }
    async fn filter_tip_height(&self) -> StorageResult<u32> {
        if self.fail_tip.swap(false, Ordering::Relaxed) {
            return Err(StorageError::ReadFailed("injected restart error".to_owned()));
        }
        self.inner.filter_tip_height().await
    }
    async fn filter_start_height(&self) -> Option<u32> {
        self.inner.filter_start_height().await
    }
    async fn clear_filters(&mut self) -> StorageResult<()> {
        self.inner.clear_filters().await
    }
    async fn truncate_above(&mut self, target_height: u32) -> StorageResult<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(StorageError::WriteFailed("injected".to_string()));
        }
        self.inner.truncate_above(target_height).await
    }
    async fn locator(&self) -> StorageResult<Option<(BlockHash, u32)>> {
        self.inner.locator().await
    }
}

type Manager = FiltersManager<
    PersistentBlockHeaderStorage,
    PersistentFilterHeaderStorage,
    Faulty,
    ReorgWallet,
>;

/// A filters manager on a host's store, following a subscriber of its chain.
struct Run {
    host: Host,
    manager: Manager,
    sub: ChainSub,
    mock: Arc<MockNetworkManager>,
    capped: crate::network::Subscription,
    wallet: Arc<RwLock<ReorgWallet>>,
    truncates: Arc<Mutex<Vec<u32>>>,
}

impl Run {
    /// The manager has taken its first `Resync`.
    async fn new(refuse: bool) -> Run {
        Self::on(Host::new().await, refuse, 0).await
    }

    async fn on(host: Host, refuse: bool, synced: u32) -> Run {
        let mut run = Self::unstarted(host, refuse, synced).await;
        let start = resync(&mut run.sub, ResyncWhy::Start).await;
        run.handle(start).await;
        run
    }

    /// [`Self::on`] before its first `Resync`: the subscriber has not attached.
    async fn unstarted(host: Host, refuse: bool, synced: u32) -> Run {
        let (wallet, truncates) = wallet(refuse);
        wallet.write().await.synced = synced;
        let mut manager = manager(&host, &wallet).await;
        let sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let capped = manager.subscription(&network).await.unwrap();
        Run {
            host,
            manager,
            sub,
            mock,
            capped,
            wallet,
            truncates,
        }
    }

    async fn handle(&mut self, item: SubItem) {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.handle_chain_item(item, &network).await.unwrap();
    }

    /// Ten headers on the anchor, their filters stored and committed to the wallets: the
    /// frontier a commit at the tenth leaves.
    async fn on_a(&mut self) -> Vec<Header> {
        let a = self.host.chain(10, 1).await;
        let advanced = moved(&mut self.sub, &a[9], None).await;
        self.handle(advanced).await;
        store_filters(&self.host).await;
        self.committed(&a[9], 10).await;
        a
    }

    /// The wallets and the frontier as committing the filter of `at`, `n` above the anchor,
    /// leaves them: the wallets' locator starts with `at`, the only entry the manager reads.
    async fn committed(&mut self, at: &Header, n: u32) {
        let mut wallet = self.wallet.write().await;
        (wallet.synced, wallet.locator) = (Host::anchor_height() + n, Some(vec![core_hash(at)]));
        self.manager.frontier = Some(core_hash(at));
    }

    /// Ten headers on the anchor with their filter headers, no filter stored, the wallets
    /// synced to the second, and the manager `Syncing`: it has asked for the filters above.
    async fn syncing(refuse: bool) -> (Run, Vec<Header>) {
        let anchor = Host::anchor_height();
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        store_filter_headers(&host, anchor + 1, anchor + 10).await;
        let mut run = Self::on(host, refuse, anchor + 2).await;
        let network: Arc<dyn NetworkManager> = run.mock.clone();
        run.manager.start_download(&network).await.unwrap();
        assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
        (run, a)
    }

    /// Starts the download, and tells the manager of the filter headers stored up to `tip`.
    async fn download(&mut self, tip: u32) {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.start_download(&network).await.unwrap();
        self.event(SyncEvent::FilterHeadersStored {
            start_height: tip,
            end_height: tip,
            tip_height: tip,
        })
        .await;
    }

    /// One peer's answers: the filter of each of `headers`, then a tick.
    async fn serve(&mut self, headers: &[Header], filters: &[Vec<u8>]) -> Vec<SyncEvent> {
        let mut events = self.receive_filters(headers, filters).await;
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        events.extend(self.manager.tick(&network).await.unwrap());
        events
    }

    async fn receive_filters(&mut self, headers: &[Header], filters: &[Vec<u8>]) -> Vec<SyncEvent> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        let peer = crate::test_utils::test_socket_address(1);
        let mut events = Vec::new();
        for (header, filter) in headers.iter().zip(filters) {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: filter.clone(),
            });
            events.extend(
                self.manager
                    .answer(crate::network::PeerRef::mock(peer, 1), msg, &network)
                    .await
                    .unwrap(),
            );
        }
        events
    }

    async fn event(&mut self, event: SyncEvent) {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.handle_sync_event(&event, &network).await.unwrap();
    }

    /// The `GetCFilters` sent since the last call, as `(start, stop height)`.
    async fn requests(&self) -> Vec<(u32, u32)> {
        let headers = self.host.storage.block_headers();
        let mut out = Vec::new();
        for msg in self.mock.sent_messages().await {
            if let NetworkMessage::GetCFilters(get) = msg {
                let stop = headers.read().await.get_header_height_by_hash(&get.stop_hash).await;
                out.push((get.start_height, stop.unwrap().expect("a stop on the chain")));
            }
        }
        self.mock.clear_sent().await;
        out
    }

    /// The stored filters: the lowest and highest height, and every row.
    async fn filters(&self) -> (Option<u32>, u32, Vec<Vec<u8>>) {
        let stored = self.host.storage.filters();
        let stored = stored.read().await;
        let (lo, hi) = (stored.filter_start_height().await, stored.filter_tip_height().await);
        let hi = hi.unwrap();
        let rows = match lo {
            Some(lo) => stored.load_filters(lo..hi + 1).await.unwrap(),
            None => Vec::new(),
        };
        (lo, hi, rows)
    }

    fn truncates(&self) -> Vec<u32> {
        self.truncates.lock().clone()
    }

    async fn apply_block(&self, header: &Header, height: u32) -> SyncEvent {
        crate::sync::blocks::chain_tests::apply_for_filters(
            &self.host,
            self.wallet.clone(),
            self.manager.applied.clone(),
            header,
            height,
            PAYEE,
        )
        .await
    }

    /// No item is waiting on the subscriber.
    async fn quiet(&mut self) {
        let next = tokio::time::timeout(Duration::from_millis(200), self.sub.next()).await;
        assert!(next.is_err(), "{next:?}");
    }
}

fn wallet(refuse: bool) -> (Arc<RwLock<ReorgWallet>>, Arc<Mutex<Vec<u32>>>) {
    let truncates = Arc::default();
    let wallet = ReorgWallet {
        synced: 0,
        truncates: Arc::clone(&truncates),
        refuse,
        lock_height: 0,
        locator: None,
        paid: None,
        checkpoints: Vec::new(),
        last_processed: None,
        birth: 0,
        max_applied: false,
    };
    (Arc::new(RwLock::new(wallet)), truncates)
}

/// A filters manager on `host`'s store, scanning from its lowest header.
async fn manager(host: &Host, wallet: &Arc<RwLock<ReorgWallet>>) -> Manager {
    let mut manager = unchained(host, wallet).await.with_chain(Some((
        host.subscribe(SubKind::Filters),
        host.fail(),
        host.reanchor(),
    )));
    manager.open_check = Some(host.opened());
    manager
}

/// [`manager`] without a chain subscriber, as in production until the chain is wired.
async fn unchained<W: WalletInterface>(
    host: &Host,
    wallet: &Arc<RwLock<W>>,
) -> FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, W> {
    let filters = Faulty {
        inner: PersistentFilterStorage::new(host.storage.store().clone()),
        fail: AtomicBool::new(false),
        fail_tip: AtomicBool::new(false),
        fail_store_at: AtomicU32::new(u32::MAX),
    };
    FiltersManager::new(
        Arc::clone(wallet),
        host.storage.block_headers(),
        host.storage.filter_headers(),
        Arc::new(RwLock::new(filters)),
    )
    .await
    .unwrap()
}

/// A filter for each of the ten headers above the anchor.
async fn store_filters(host: &Host) {
    let rows = (1..=10u8).map(|i| vec![i; 8]).collect();
    let filters = host.storage.filters();
    filters.write().await.store_filters(Host::anchor_height() + 1, rows).await.unwrap();
}

/// What every filter the syncing runs serve holds: an empty filter.
const FILTER: [u8; 1] = [0];

/// Filter headers for `from..=to` over [`FILTER`], chaining from the stored one below `from`,
/// or from zeros stored there.
async fn store_filter_headers(host: &Host, from: u32, to: u32) {
    let filters = vec![FILTER.to_vec(); (to + 1 - from) as usize];
    store_filter_headers_of(host, from, &filters).await;
}

/// Filter headers over `filters`, the first at `from`, as [`store_filter_headers`] chains them.
async fn store_filter_headers_of(host: &Host, from: u32, filters: &[Vec<u8>]) {
    let storage = host.storage.filter_headers();
    let mut storage = storage.write().await;
    let mut prev = match storage.get_filter_header(from - 1).await.unwrap() {
        Some(prev) => prev,
        None => {
            let zeros = FilterHeader::all_zeros();
            storage.store_filter_headers_at_height(&[zeros], from - 1).await.unwrap();
            zeros
        }
    };
    let rows: Vec<_> = filters
        .iter()
        .map(|filter| {
            prev = BlockFilter::new(filter).filter_header(&prev);
            prev
        })
        .collect();
    storage.store_filter_headers_at_height(&rows, from).await.unwrap();
}

/// `h`'s filter, with one transaction paying `to`.
fn paying(h: &Header, to: &Address) -> Vec<u8> {
    let block = Block {
        header: header_from_base(h.raw()),
        txdata: vec![Transaction::dummy(to, 0..0, &[1])],
    };
    BlockFilter::dummy(&block).content
}

/// The heights of the blocks `events` need.
fn needed(events: &[SyncEvent]) -> Vec<u32> {
    let mut heights = Vec::new();
    for event in events {
        if let SyncEvent::BlocksNeeded {
            blocks,
            ..
        } = event
        {
            heights.extend(blocks.keys().map(|k| k.height()));
        }
    }
    heights.sort();
    heights
}

/// Waits for the manager's progress to name `tip` as the filter headers' tip.
async fn header_tip(progress: &mut watch::Receiver<SyncManagerProgress>, tip: u32) {
    let at = |p: &SyncManagerProgress| matches!(p, SyncManagerProgress::Filters(f) if f.filter_header_tip_height() == tip);
    tokio::time::timeout(Duration::from_secs(20), progress.wait_for(at)).await.unwrap().unwrap();
}

/// Counts the events of a level from a module.
struct Diagnostics(Arc<AtomicUsize>, tracing::Level, &'static str);

impl Diagnostics {
    fn of_the_fail_stop(count: Arc<AtomicUsize>) -> Self {
        Self(count, tracing::Level::ERROR, "dash_spv::client::fail_stop")
    }
}

impl tracing::Subscriber for Diagnostics {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        if *meta.level() == self.1 && meta.module_path() == Some(self.2) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// PLAN-r1 §4.3: a subscriber whose feed is closed across a reorg gets one `Resync` at the
/// latest tip, rewinds the wallets and its filters at its locator's fork, and ends where a
/// straight run ends.
#[tokio::test]
async fn lagging_filters_resyncs_once_and_matches_a_straight_run() {
    let anchor = Host::anchor_height();
    let mut runs = Vec::new();
    for lag in [false, true] {
        let mut run = Run::new(false).await;
        let a = run.on_a().await;
        if lag {
            run.host.lag(SubKind::Filters);
        }
        let b = run.host.branch(&a, 4, 8, 2).await;
        let next = match lag {
            true => resync(&mut run.sub, ResyncWhy::Lag).await,
            false => moved(&mut run.sub, &b[7], Some(anchor + 4)).await,
        };
        run.handle(next).await;
        run.quiet().await;
        let filters = run.filters().await;
        assert_eq!(filters.1, anchor + 4, "lagged: {lag}");
        runs.push((filters, run.truncates(), run.manager.progress.committed_height()));
    }
    assert_eq!(runs[0].1, [anchor + 4]);
    assert_eq!(runs[0], runs[1]);
}

/// PLAN-r1 §2.5, Q4: the wallets are rewound once per reorg, with its fork; not by an
/// advance, nor by a loss of every peer, nor by anything else the manager handles.
#[tokio::test]
async fn wallet_truncated_once_per_reorg() {
    let anchor = Host::anchor_height();
    let mut run = Run::new(false).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let a = run.on_a().await;
    let longer = run.host.branch(&a, 10, 2, 1).await;
    let advanced = moved(&mut run.sub, &longer[1], None).await;
    run.handle(advanced).await;
    run.manager.stop_sync();
    let lost = NetworkEvent::PeersUpdated {
        addresses: Vec::new(),
        best_height: 0,
    };
    run.manager.handle_network_event(&lost, &network).await.unwrap();
    run.manager.tick(&network).await.unwrap();
    assert!(run.truncates().is_empty(), "{:?}", run.truncates());

    let b = run.host.branch(&a, 4, 10, 2).await;
    let reorg = moved(&mut run.sub, &b[9], Some(anchor + 4)).await;
    run.handle(reorg).await;
    assert_eq!(run.truncates(), [anchor + 4]);

    run.manager.stop_sync();
    run.manager.handle_network_event(&lost, &network).await.unwrap();
    run.manager.tick(&network).await.unwrap();
    let on_b = [&a[..4], &b[..]].concat();
    let c = run.host.branch(&on_b, 6, 10, 3).await;
    let reorg = moved(&mut run.sub, &c[9], Some(anchor + 6)).await;
    run.handle(reorg).await;
    run.quiet().await;
    assert_eq!(run.truncates(), [anchor + 4, anchor + 6], "one rewind per reorg");
}

/// PLAN-r1 §2.5: a live reorg the wallets refuse trips the client's fail-stop once; the
/// manager's task runs on, and the rewind is not tried again. The manager was `Syncing` with a
/// batch in flight: after the trip, neither its answers nor a further reorg send or settle a
/// request.
#[tokio::test]
async fn live_reorg_wallet_refusal_trips_fail_stop_once() {
    let _second = tracing::Dispatch::new(Diagnostics::of_the_fail_stop(Arc::default()));
    crate::client::SpvFailStop::default().trip("registers the callsite");
    let diagnostics = Arc::new(AtomicUsize::new(0));
    let _counting =
        tracing::subscriber::set_default(Diagnostics::of_the_fail_stop(Arc::clone(&diagnostics)));
    tracing::callsite::rebuild_interest_cache();
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let (wallet, truncates) = wallet(true);
    wallet.write().await.synced = anchor + 10;
    let mut manager = manager(&host, &wallet).await;
    let a = host.chain(14, 1).await;
    store_filters(&host).await;
    store_filter_headers(&host, anchor + 1, anchor + 14).await;
    let before = {
        let filters = host.storage.filters();
        let filters = filters.read().await;
        filters.load_filters(anchor + 1..anchor + 11).await.unwrap()
    };

    let (_messages, message_receiver) = mpsc::unbounded_channel();
    let events = broadcast::Sender::<SyncEvent>::new(100);
    let network_events = broadcast::Sender::<NetworkEvent>::new(100);
    let shutdown = CancellationToken::new();
    let (progress_sender, mut progress) = watch::channel(manager.progress());
    let mock = Arc::new(MockNetworkManager::new());
    let network: Arc<dyn NetworkManager> = mock.clone();
    let context = SyncManagerTaskContext {
        capped: manager.subscription(&network).await,
        message_receiver,
        sync_event_sender: events.clone(),
        network_event_receiver: network_events.subscribe(),
        network: mock.clone(),
        shutdown: shutdown.clone(),
        progress_sender,
    };
    let task = tokio::spawn(manager.run(context));
    // The `Start` rewind reads the filter headers' tip. The manager then waits for events, so
    // the peers only set its target.
    header_tip(&mut progress, anchor + 14).await;
    let peer = crate::test_utils::test_socket_address(1);
    network_events
        .send(NetworkEvent::PeersUpdated {
            addresses: vec![peer],
            best_height: anchor + 14,
        })
        .unwrap();
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 11,
        end_height: anchor + 14,
        tip_height: anchor + 14,
    };
    events.send(stored).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while mock.filter_entry(anchor + 11).is_none() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let entry = mock.filter_entry(anchor + 11);
    assert_eq!(entry.map(|(_, count, _)| count), Some(4));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let asks = mock
        .sent_messages()
        .await
        .into_iter()
        .filter(|m| matches!(m, NetworkMessage::GetCFilters(g) if g.start_height == anchor + 11))
        .count();
    assert_eq!(asks, 1, "the batch is requested once");
    assert_eq!(mock.capped_requests_in_play(), 1, "one request in play");

    mock.clear_sent().await;

    let b = host.branch(&a, 4, 12, 2).await;
    let fail = host.fail();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !fail.is_tripped() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(fail.is_tripped(), "the refusal trips the fail-stop");
    let reason = fail.reason().unwrap();
    assert!(reason.contains("refused the reorg"), "{reason}");
    for header in &a[10..] {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        mock.inject(peer, msg).await;
    }
    let on_b = [&a[..4], &b[..]].concat();
    host.branch(&on_b, 6, 12, 3).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(*truncates.lock(), [anchor + 4], "tried once, never again");
    assert_eq!(fail.reason().unwrap(), reason);
    assert_eq!(diagnostics.load(Ordering::Relaxed), 1, "one diagnostic");
    assert!(mock.sent_messages().await.is_empty(), "no message after the trip");
    assert_eq!(mock.capped_requests_in_play(), 0, "the stop returned the credit");
    // The store's lowering removed the rows above the fork before the notice (SB14 §3.7).
    let after = {
        let filters = host.storage.filters();
        let filters = filters.read().await;
        assert_eq!(filters.filter_tip_height().await.unwrap(), anchor + 4);
        filters.load_filters(anchor + 1..anchor + 5).await.unwrap()
    };
    assert_eq!(after, before[..4]);
    assert!(!task.is_finished());
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

/// F1 case A: a reorg above the last notice the manager handled arrives folded into
/// `Advanced`. The frontier of the filters the manager stored past that notice, on the old
/// branch, where the wallets committed, still rewinds them once, at the fork, and leaves no
/// filter above it.
#[tokio::test]
async fn a_reorg_folded_into_advanced_rewinds_the_wallets_once() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    let mut run = Run::on(host, false, anchor).await;
    let more = run.host.branch(&a, 4, 4, 1).await;
    let x = [&a[..], &more[..]].concat();
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    run.download(anchor + 8).await;
    run.serve(&x, &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.manager.progress.committed_height(), anchor + 8);
    run.committed(&x[7], 8).await;
    let b = run.host.branch(&x, 6, 8, 2).await;
    let folded = moved(&mut run.sub, &b[7], None).await;
    run.handle(folded).await;
    run.quiet().await;
    assert_eq!(run.truncates(), [anchor + 6]);
    assert_eq!(run.filters().await.1, anchor + 6);
    assert!(run.manager.progress.committed_height() <= anchor + 6);
}

/// F1 case B: during a lag the chain reorgs away from the frontier and back past it. The
/// frontier the manager and the wallets committed on the branch between still rewinds the
/// wallets once, at the first fork.
#[tokio::test]
async fn a_reorg_away_and_back_during_a_lag_rewinds_the_wallets_at_the_first_fork() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    let mut run = Run::on(host, false, anchor).await;
    run.host.lag(SubKind::Filters);
    let y = run.host.branch(&a, 4, 4, 2).await;
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    run.download(anchor + 8).await;
    run.serve(&[&a[..], &y[..]].concat(), &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.manager.progress.committed_height(), anchor + 8);
    run.committed(&y[3], 8).await;
    run.host.branch(&a, 4, 6, 1).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await;
    run.quiet().await;
    assert_eq!(run.truncates(), [anchor + 4]);
}

/// G1: a reorg folded into `Advanced` after a matched block of the old branch reached the
/// wallets, its batch not committed: the frontier of the stored batch rewinds the wallets once,
/// at the fork, and clears the batch, and the filters go on along the new branch.
#[tokio::test]
async fn a_folded_reorg_after_a_matched_block_was_applied_rewinds_the_wallets_once() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 4).await;
    let mut run = Run::on(host, false, anchor + 4).await;
    let paid = Address::dummy(Network::Regtest, 0);
    run.wallet.write().await.paid = Some(paid.script_pubkey());
    let x = run.host.branch(&a, 4, 3, 1).await;
    let filters = [paying(&x[0], &paid), paying(&x[1], &paid), FILTER.to_vec()];
    store_filter_headers_of(&run.host, anchor + 5, &filters).await;
    run.download(anchor + 7).await;
    assert_eq!(run.requests().await, [(anchor + 5, anchor + 7)]);
    let events = run.serve(&x, &filters).await;
    assert_eq!(needed(&events), [anchor + 5, anchor + 6]);
    let processed = run.apply_block(&x[0], anchor + 5).await;
    run.event(processed).await;
    assert_eq!(run.manager.progress.committed_height(), anchor + 4, "x[1] is in flight");

    let y = run.host.branch(&a, 4, 6, 2).await;
    let folded = moved(&mut run.sub, &y[5], None).await;
    run.handle(folded).await;
    assert_eq!(run.truncates(), [anchor + 4]);
    assert!(run.manager.active_batches.is_empty());
    store_filter_headers(&run.host, anchor + 5, anchor + 10).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    })
    .await;
    assert_eq!(run.requests().await, [(anchor + 5, anchor + 10)]);
    let events = run.serve(&y, &vec![FILTER.to_vec(); 6]).await;
    assert!(needed(&events).is_empty());
    assert_eq!(run.manager.progress.committed_height(), anchor + 10, "no wedge");
    assert_eq!(run.truncates(), [anchor + 4]);
}

/// G3: once the latch has tripped with a batch in flight, a reconnect after the loss of every
/// peer, whose requests the broker forgot, asks for no filter.
#[tokio::test]
async fn after_the_trip_a_reconnect_asks_for_no_filter() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(true).await;
    let b = run.host.branch(&a, 6, 6, 2).await;
    let reorg = moved(&mut run.sub, &b[5], Some(anchor + 6)).await;
    run.handle(reorg).await;
    assert!(run.host.fail().is_tripped());
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let lost = NetworkEvent::PeersUpdated {
        addresses: Vec::new(),
        best_height: 0,
    };
    run.manager.handle_network_event(&lost, &network).await.unwrap();

    let asked = run.mock.sent_messages().await.len();
    let peers = NetworkEvent::PeersUpdated {
        addresses: vec![crate::test_utils::test_socket_address(1)],
        best_height: anchor + 12,
    };
    run.manager.handle_network_event(&peers, &network).await.unwrap();
    assert_eq!(run.mock.sent_messages().await.len(), asked, "no GetCFilters");
}

/// A `Resync` with no frontier, or one whose block the store does not hold, starts again from
/// the filters' locator, with no wallet call: the batch in flight is released, and the download
/// resumes above the stored filters.
#[tokio::test]
async fn a_resync_with_no_frontier_restarts_from_the_locator() {
    let anchor = Host::anchor_height();
    for frontier in [None, Some(BlockHash::from_byte_array([9; 32]))] {
        let (mut run, a) = Run::syncing(false).await;
        let rows = vec![FILTER.to_vec(); 3];
        run.host.storage.filters().write().await.store_filters(anchor + 3, rows).await.unwrap();
        run.manager.frontier = frontier;
        run.host.lag(SubKind::Filters);
        run.host.branch(&a, 10, 2, 1).await;
        let next = resync(&mut run.sub, ResyncWhy::Lag).await;
        run.handle(next).await;
        assert!(run.truncates().is_empty(), "{frontier:?}: {:?}", run.truncates());
        assert!(run.mock.filter_entry(anchor + 3).is_none());
        assert_eq!(run.requests().await, [(anchor + 6, anchor + 10)]);
    }
}

/// F3: a `Generation` resync whose chain does not reach the wallets rewinds none: the frontier
/// names a block of the replaced store, and the wallets wait for a pin whose tip reaches them
/// before the open rule places them. Nothing trips.
#[tokio::test]
async fn a_generation_resync_below_the_wallets_rewinds_none() {
    let mut run = Run::on(Host::replaceable().await, false, 0).await;
    let a = run.on_a().await;
    assert_eq!(run.manager.frontier, Some(core_hash(&a[9])));
    run.host.replace().await;
    let next = resync(&mut run.sub, ResyncWhy::Generation).await;
    run.handle(next).await;
    assert!(run.truncates().is_empty(), "{:?}", run.truncates());
    assert!(!run.host.fail().is_tripped());
}

/// G5: a replacement that holds the frontier's block again, off its chain. Its tip reaches the
/// wallets, so the `Generation` resync places them by the open rule: their locator, A10 alone,
/// has no entry on the chain, and they rewind to its anchor. Nothing trips.
#[tokio::test]
async fn a_generation_resync_over_the_frontier_block_places_the_wallets() {
    let mut run = Run::on(Host::replaceable().await, false, 0).await;
    let a = run.on_a().await;
    run.host.replace_at(Host::anchor_height()).await;
    assert_eq!(core_hash(&run.host.chain(10, 1).await[9]), core_hash(&a[9]));
    run.host.branch(&a, 4, 8, 2).await;
    let next = resync(&mut run.sub, ResyncWhy::Generation).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [Host::anchor_height()]);
    assert!(!run.host.fail().is_tripped());
}

/// G5's replacement, whose chain leaves the wallets' locator A10 at 4, then grows: the
/// `Advanced` on it keeps the filters. The `Generation` resync placed the wallets by the open
/// rule, to the anchor, or to their birth under a ChainLock floor at 8, also when A was on the
/// chain at the first notice, so that no notice kept the filters before the replacement. The
/// keeping notice owes them nothing more, and nothing trips.
#[tokio::test]
async fn a_keeping_notice_after_a_generation_resync_owes_nothing_more() {
    let anchor = Host::anchor_height();
    for (floor, a_first) in [(false, false), (true, false), (false, true)] {
        let case = format!("floor {floor}, A at the first notice {a_first}");
        let host = Host::replaceable().await;
        let first = match a_first {
            true => Some(host.chain(10, 1).await),
            false => None,
        };
        let mut run = Run::on(host, false, 0).await;
        let a = match first {
            Some(a) => {
                store_filters(&run.host).await;
                run.committed(&a[9], 10).await;
                a
            }
            None => run.on_a().await,
        };
        if floor {
            run.wallet.write().await.lock_height = anchor + 8;
        }
        run.host.replace_at(anchor).await;
        assert_eq!(core_hash(&run.host.chain(10, 1).await[9]), core_hash(&a[9]), "{case}");
        let y = run.host.branch(&a, 4, 8, 2).await;
        let next = resync(&mut run.sub, ResyncWhy::Generation).await;
        run.handle(next).await;
        let on_y = [&a[..4], &y[..]].concat();
        let grown = run.host.branch(&on_y, 12, 2, 3).await;
        let next = moved(&mut run.sub, &grown[1], None).await;
        run.handle(next).await;
        let placed = if floor {
            0
        } else {
            anchor
        };
        assert_eq!(run.truncates(), [placed], "{case}");
        assert!(!run.host.fail().is_tripped(), "{case}");
    }
}

/// (C), m-A: the open check placed the wallets' locator A10 in the store's generation, and a
/// replacement lands before the subscriber's first attach, as a startup Reanchor can. The first
/// notice, the `Start`, is in the replacement's generation, whose chain leaves A10 at 4 and whose
/// tip reaches the wallets: the open rule places them there, as after a `Generation` resync, to
/// the anchor (the locator holds A10 alone), or to their birth under a ChainLock floor at 8. The
/// next notice grows the chain and owes nothing more, and nothing trips.
#[tokio::test]
async fn a_replacement_before_the_first_notice_leaves_the_wallets_to_the_open_rule() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for floor in [false, true] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        store_filters(&host).await;
        let mut run = Run::unstarted(host, false, anchor + 10).await;
        {
            let mut wallet = run.wallet.write().await;
            wallet.locator = Some(vec![core_hash(&a[9])]);
            wallet.lock_height = if floor {
                anchor + 8
            } else {
                0
            };
        }
        run.host.replace_at(anchor).await;
        assert_eq!(core_hash(&run.host.chain(10, 1).await[9]), core_hash(&a[9]));
        let y = run.host.branch(&a, 4, 8, 2).await;
        let start = resync(&mut run.sub, ResyncWhy::Start).await;
        run.handle(start).await;
        let at_start = run.truncates();
        let on_y = [&a[..4], &y[..]].concat();
        let grown = run.host.branch(&on_y, 12, 2, 3).await;
        let next = moved(&mut run.sub, &grown[1], None).await;
        run.handle(next).await;
        outcomes.push((floor, at_start, run.truncates(), run.host.fail().is_tripped()));
    }
    let ends = [(false, vec![anchor], vec![anchor], false), (true, vec![0], vec![0], false)];
    assert_eq!(outcomes, ends);
}

/// H1: filters of the new branch stored above those of the old one before the manager takes
/// the reorg, folded into `Advanced` or met by a `Resync{Lag}`. The frontier stays on the old
/// branch, whose block matched above the fork reached the wallets: they are rewound once, at
/// the fork, the new branch is scanned from the fork up, and the stored filters keep no gap.
async fn new_branch_filters_stored_before_the_notice(lag: bool) {
    let anchor = Host::anchor_height();
    let fork = anchor + 4;
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    store_filter_headers(&host, anchor + 1, fork).await;
    let rows = vec![FILTER.to_vec(); 4];
    host.storage.filters().write().await.store_filters(anchor + 1, rows).await.unwrap();
    let mut run = Run::on(host, false, fork).await;
    let paid = Address::dummy(Network::Regtest, 0);
    run.wallet.write().await.paid = Some(paid.script_pubkey());
    let x = run.host.branch(&a, 4, 2, 1).await;
    let on_x = [paying(&x[0], &paid), FILTER.to_vec()];
    store_filter_headers_of(&run.host, fork + 1, &on_x).await;
    run.download(fork + 2).await;
    assert_eq!(run.requests().await, [(fork + 1, fork + 2)]);
    assert_eq!(needed(&run.serve(&x, &on_x).await), [fork + 1]);
    let processed = run.apply_block(&x[0], fork + 1).await;
    run.event(processed).await;

    if lag {
        run.host.lag(SubKind::Filters);
    }
    let y = run.host.branch(&a, 4, 5, 2).await;
    let mut on_y = vec![FILTER.to_vec(); 5];
    on_y[0] = paying(&y[0], &paid);
    store_filter_headers_of(&run.host, fork + 1, &on_y).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: fork + 1,
        end_height: fork + 5,
        tip_height: fork + 5,
    })
    .await;
    assert_eq!(run.requests().await, [(fork + 3, fork + 5)]);
    run.serve(&y[2..], &on_y[2..]).await;
    let next = match lag {
        true => resync(&mut run.sub, ResyncWhy::Lag).await,
        false => moved(&mut run.sub, &y[4], None).await,
    };
    run.handle(next).await;
    assert_eq!(run.truncates(), [fork], "lagged: {lag}");
    assert_eq!(run.requests().await, [(fork + 1, fork + 5)]);
    assert_eq!(needed(&run.serve(&y, &on_y).await), [fork + 1]);
    let (lo, hi, rows) = run.filters().await;
    assert_eq!((lo, hi, rows.len()), (Some(anchor + 1), fork + 5, 9));
}

#[tokio::test]
async fn new_branch_filters_stored_before_a_folded_reorg_rewind_the_wallets_once() {
    new_branch_filters_stored_before_the_notice(false).await;
}

#[tokio::test]
async fn new_branch_filters_stored_before_a_lag_resync_rewind_the_wallets_once() {
    new_branch_filters_stored_before_the_notice(true).await;
}

/// H2: after a restart, the frontier is the stored filters' tip, above the wallets', synced to
/// 8 by height. A reorg below them, inside the filters kept above them, met by a
/// `Resync{Lag}`, rewinds the wallets once, at its fork.
#[tokio::test]
async fn a_lagged_reorg_inside_filters_above_the_wallets_rewinds_them_once() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 10).await;
    store_filters(&host).await;
    let mut run = Run::on(host, false, anchor + 8).await;
    run.host.lag(SubKind::Filters);
    run.host.branch(&a, 6, 6, 2).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 6]);
}

/// H4: a store error in a rewind comes before the wallet call. Nothing is rewound, and the
/// next notice rewinds the wallets, committed on the old branch, and the manager, once.
#[tokio::test]
async fn a_store_error_in_a_rewind_leaves_it_to_the_next_notice() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    let mut run = Run::on(host, false, anchor).await;
    let more = run.host.branch(&a, 4, 4, 1).await;
    let x = [&a[..], &more[..]].concat();
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    run.download(anchor + 8).await;
    run.serve(&x, &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.manager.progress.stored_height(), anchor + 8);
    run.committed(&x[7], 8).await;
    let b = run.host.branch(&x, 6, 8, 2).await;
    let folded = moved(&mut run.sub, &b[7], None).await;
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    assert!(run.manager.handle_chain_item(folded, &network).await.is_err());
    assert!(run.truncates().is_empty(), "{:?}", run.truncates());

    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    let on_b = [&x[..6], &b[..]].concat();
    let c = run.host.branch(&on_b, 14, 1, 2).await;
    let advanced = moved(&mut run.sub, &c[0], None).await;
    run.handle(advanced).await;
    assert_eq!(run.truncates(), [anchor + 6]);
    assert_eq!(run.manager.progress.stored_height(), anchor + 6);
}

/// D6: a reorg while `Syncing` releases the filter batches in flight above the fork, and the
/// download starts again above the wallets, up to the filter headers the store kept.
#[tokio::test]
async fn a_reorg_while_syncing_releases_batches_above_the_fork_and_restarts() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    let original = run.mock.filter_entry(anchor + 3).unwrap().0;
    let b = run.host.branch(&a, 6, 8, 2).await;
    let reorg = moved(&mut run.sub, &b[7], Some(anchor + 6)).await;
    run.handle(reorg).await;
    assert_eq!(run.truncates(), [anchor + 6]);
    assert_ne!(run.mock.filter_entry(anchor + 3).unwrap().0, original);
    assert_eq!(run.mock.capped_requests_in_play(), 1);
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 6)]);
}

/// F4: filter headers stored on the new branch before the filters manager takes the reorg
/// bound its restarted download, with no new block.
#[tokio::test]
async fn after_a_rewind_filters_continue_to_the_stored_filter_header_tip() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    let b = run.host.branch(&a, 6, 8, 2).await;
    store_filter_headers(&run.host, anchor + 7, anchor + 14).await;
    let reorg = moved(&mut run.sub, &b[7], Some(anchor + 6)).await;
    run.handle(reorg).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 14)]);
}

/// F6: once a refused rewind has tripped the latch, the filters manager stores no filter and
/// needs no block, whatever arrives.
#[tokio::test]
async fn after_the_trip_no_filter_is_stored_and_no_block_is_needed() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(true).await;
    let more = run.host.branch(&a, 10, 2, 1).await;
    let advanced = moved(&mut run.sub, &more[1], None).await;
    run.handle(advanced).await;
    let x = [&a[..], &more[..]].concat();
    let b = run.host.branch(&x, 10, 4, 2).await;
    let reorg = moved(&mut run.sub, &b[3], Some(anchor + 10)).await;
    run.handle(reorg).await;
    assert!(run.host.fail().is_tripped());
    run.mock.clear_sent().await;

    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let peer = crate::test_utils::test_socket_address(1);
    let mut events = Vec::new();
    for header in &a[2..] {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        events.extend(
            run.manager
                .answer(crate::network::PeerRef::mock(peer, 1), msg, &network)
                .await
                .unwrap(),
        );
    }
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 1,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    };
    events.extend(run.manager.handle_sync_event(&stored, &network).await.unwrap());
    events.extend(run.manager.tick(&network).await.unwrap());
    let filters = run.host.storage.filters();
    assert_eq!(filters.read().await.filter_start_height().await, None, "no filter stored");
    assert!(!events.iter().any(|e| matches!(e, SyncEvent::BlocksNeeded { .. })), "{events:?}");
    assert!(run.mock.sent_messages().await.is_empty());
}

/// The hashes a locator of the block at `tip` holds, from the store's headers: the heights of
/// Core's `LocatorEntries`, ten dense below the tip, then doubling steps, down to the anchor.
async fn expected_locator(host: &Host, tip: u32) -> Vec<BlockHash> {
    let anchor = Host::anchor_height();
    let mut heights: Vec<u32> = (tip - 10..=tip).rev().collect();
    let mut step = 1;
    let mut h = tip - 10;
    while h > anchor + step {
        h -= step;
        heights.push(h);
        step *= 2;
    }
    heights.push(anchor);
    let headers = host.storage.block_headers();
    let headers = headers.read().await;
    let mut hashes = Vec::new();
    for height in heights {
        hashes.push(*headers.get_header(height).await.unwrap().expect("a header").hash());
    }
    hashes
}

/// A commit on the chain stores each scanned wallet's height and locator together: the
/// committed block's hash first, then Core's spacing down to the anchor.
#[tokio::test]
async fn a_commit_advances_the_checkpoint_with_its_locator() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(30, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 30).await;
    let mut run = Run::on(host, false, anchor).await;
    run.wallet.write().await.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    run.download(anchor + 30).await;
    run.serve(&a, &vec![FILTER.to_vec(); 30]).await;
    assert_eq!(run.manager.progress.committed_height(), anchor + 30);

    let locator = expected_locator(&run.host, anchor + 30).await;
    assert_eq!(locator.len(), 16);
    assert_eq!(locator[0], core_hash(&a[29]));
    assert_eq!(locator[11..15], [18, 16, 12, 4].map(|i| core_hash(&a[i])));
    assert_eq!(run.wallet.read().await.checkpoints, [(anchor + 30, Some(locator))]);
}

/// A run whose filter batch matched `a[..6]` and `b[..4]`, `b` forking from `a` at 6, while
/// its pin, from the `Start` before `b`, holds `a`: the `Reorg` to `b` waits on the subscriber.
async fn held() -> (Run, Vec<Header>, Vec<SyncEvent>) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let mut run = Run::on(host, false, anchor).await;
    run.wallet.write().await.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    let b = run.host.branch(&a, 6, 6, 2).await;
    store_filter_headers(&run.host, anchor + 1, anchor + 10).await;
    run.download(anchor + 10).await;
    assert_eq!(run.requests().await, [(anchor + 1, anchor + 10)]);
    let events = run.serve(&[&a[..6], &b[..4]].concat(), &vec![FILTER.to_vec(); 10]).await;
    (run, b, events)
}

/// A batch matched on headers the chain has since left, the notice not yet handled: its
/// commit leaves the wallets where they are, their maturity clock too, and keeps the batch.
#[tokio::test]
async fn a_commit_off_the_pinned_chain_holds_the_checkpoint() {
    let anchor = Host::anchor_height();
    let (run, _, events) = held().await;

    assert!(!events.iter().any(|e| matches!(e, SyncEvent::FiltersSyncComplete { .. })));
    assert_eq!(run.filters().await.1, anchor + 10);
    assert_eq!(run.manager.active_batches.keys().copied().collect::<Vec<_>>(), [anchor + 1]);
    assert_eq!(run.manager.progress.committed_height(), anchor);
    let wallet = run.wallet.read().await;
    assert!(wallet.checkpoints.is_empty(), "{:?}", wallet.checkpoints);
    assert_eq!(wallet.synced, anchor);
    assert_eq!(wallet.last_processed, Some(anchor), "the maturity clock stays");
}

/// A held batch asks for nothing again on a tick. The `Reorg` then rewinds the wallets and
/// drops it, and the wallets advance with the new chain's locator.
#[tokio::test]
async fn a_held_commit_waits_for_the_reorg_and_then_follows_it() {
    let anchor = Host::anchor_height();
    let (mut run, b, _) = held().await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();

    for _ in 0..2 {
        let events = run.manager.tick(&network).await.unwrap();
        assert!(needed(&events).is_empty(), "{events:?}");
        assert_eq!(run.requests().await, []);
        assert_eq!(run.manager.progress.committed_height(), anchor);
        assert_eq!(run.manager.active_batches.keys().copied().collect::<Vec<_>>(), [anchor + 1]);
    }

    let reorg = moved(&mut run.sub, &b[5], Some(anchor + 6)).await;
    run.handle(reorg).await;
    assert_eq!(run.truncates(), [anchor + 6]);
    assert!(run.wallet.read().await.checkpoints.is_empty());
    assert_eq!(run.requests().await, [(anchor + 7, anchor + 10)]);
    let events = run.serve(&b[..4], &vec![FILTER.to_vec(); 4]).await;

    assert!(events.iter().any(|e| matches!(e, SyncEvent::FiltersSyncComplete { .. })));
    let mut locator = expected_locator(&run.host, anchor + 10).await;
    locator.dedup();
    assert_eq!(locator[0], core_hash(&b[3]));
    let wallet = run.wallet.read().await;
    assert_eq!(wallet.checkpoints, [(anchor + 10, Some(locator))]);
    assert_eq!(wallet.last_processed, Some(anchor + 10));
}

/// A manager on a chain whose first notice it hasn't handled has no pin: its commit holds.
#[tokio::test]
async fn a_commit_before_the_first_notice_holds() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 10).await;
    let (wallet, _) = wallet(false);
    {
        let mut wallet = wallet.write().await;
        wallet.synced = anchor;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    }
    let mut manager = manager(&host, &wallet).await;
    let _sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let _sub_filters = manager.subscription(&network).await.unwrap();
    manager.start_download(&network).await.unwrap();
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 10,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    };
    manager.handle_sync_event(&stored, &network).await.unwrap();
    let peer = crate::test_utils::test_socket_address(1);
    for header in &a {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        manager.answer(crate::network::PeerRef::mock(peer, 1), msg, &network).await.unwrap();
    }
    assert_eq!(manager.progress.committed_height(), anchor, "the commit holds");
    assert_eq!(manager.active_batches.keys().copied().collect::<Vec<_>>(), [anchor + 1]);
    manager.tick(&network).await.unwrap();

    assert_eq!(manager.progress.committed_height(), anchor);
    let wallet = wallet.read().await;
    assert!(wallet.checkpoints.is_empty(), "{:?}", wallet.checkpoints);
    assert_eq!(wallet.last_processed, Some(anchor));
}

/// A chain input that ends with an error, not a stop, trips the latch with one diagnostic:
/// the pin no longer moves, so a held commit would otherwise wait unseen. A stop trips
/// nothing.
#[tokio::test]
async fn a_failed_chain_input_trips_the_latch_once() {
    failed_chain_input_trips_the_latch_once(|| SubError::WaitOnNoWaitTask).await;
}

/// A refused feed is a failed input too, not a stop.
#[tokio::test]
async fn a_refused_chain_feed_trips_the_latch_once() {
    failed_chain_input_trips_the_latch_once(|| {
        SubError::FeedRefused(dash_chain::Refused::WouldDeadlock)
    })
    .await;
}

async fn failed_chain_input_trips_the_latch_once(error: fn() -> SubError) {
    let _second = tracing::Dispatch::new(Diagnostics::of_the_fail_stop(Arc::default()));
    crate::client::SpvFailStop::default().trip("registers the callsite");
    let diagnostics = Arc::new(AtomicUsize::new(0));
    let _counting =
        tracing::subscriber::set_default(Diagnostics::of_the_fail_stop(Arc::clone(&diagnostics)));
    tracing::callsite::rebuild_interest_cache();
    let mut run = Run::new(false).await;
    let (_messages, message_receiver) = mpsc::unbounded_channel();
    let network_events = broadcast::Sender::<NetworkEvent>::new(100);
    let (progress_sender, _progress) = watch::channel(run.manager.progress());
    let context = SyncManagerTaskContext {
        capped: None,
        message_receiver,
        sync_event_sender: broadcast::Sender::<SyncEvent>::new(100),
        network_event_receiver: network_events.subscribe(),
        network: run.mock.clone(),
        shutdown: CancellationToken::new(),
        progress_sender,
    };
    let fail = run.host.fail();

    let mut chain = Some(run.host.subscribe(SubKind::Filters));
    on_chain_item(&mut run.manager, Ok(SubItem::Stop), &mut chain, &context).await;
    assert!(chain.is_none());
    assert!(!fail.is_tripped(), "a stop trips nothing");

    for _ in 0..2 {
        let mut chain = Some(run.host.subscribe(SubKind::Filters));
        let failed = Err(error());
        on_chain_item(&mut run.manager, failed, &mut chain, &context).await;
        assert!(chain.is_none());
    }

    assert!(fail.is_tripped());
    let reason = fail.reason().unwrap();
    assert!(reason.contains("chain input failed"), "{reason}");
    assert_eq!(diagnostics.load(Ordering::Relaxed), 1, "one diagnostic");
}

/// Without a chain the commit advances the wallets by height alone, as before.
#[tokio::test]
async fn a_commit_without_a_chain_advances_the_height_only() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 10).await;
    let (wallet, _) = wallet(false);
    {
        let mut wallet = wallet.write().await;
        wallet.synced = anchor;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    }
    let mut manager = unchained(&host, &wallet).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let _sub_filters = manager.subscription(&network).await.unwrap();
    manager.start_download(&network).await.unwrap();
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 10,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    };
    manager.handle_sync_event(&stored, &network).await.unwrap();
    let peer = crate::test_utils::test_socket_address(1);
    for header in &a {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        manager.answer(crate::network::PeerRef::mock(peer, 1), msg, &network).await.unwrap();
    }
    manager.tick(&network).await.unwrap();

    assert_eq!(manager.progress.committed_height(), anchor + 10);
    assert_eq!(wallet.read().await.checkpoints, [(anchor + 10, None)]);
}

type Wallets = key_wallet_manager::WalletManager<key_wallet::wallet::ManagedWalletInfo>;

const MNEMONICS: [&str; 3] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
];

/// What a rewind may change in one wallet.
#[derive(Debug, PartialEq)]
struct WalletState {
    chain_lock: Option<u32>,
    txids: BTreeSet<dashcore::Txid>,
    utxos: BTreeSet<OutPoint>,
    synced_height: u32,
    last_processed_height: u32,
    finality_floor: u32,
    balance: u64,
}

fn wallet_state(wallets: &Wallets, wallet_id: &WalletId) -> WalletState {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let info = wallets.get_wallet_info(wallet_id).expect("wallet info");
    WalletState {
        chain_lock: info.last_applied_chain_lock().map(|chain_lock| chain_lock.block_height),
        txids: info.transaction_history().iter().map(|record| record.txid).collect(),
        utxos: info.utxos().iter().map(|utxo| utxo.outpoint).collect(),
        synced_height: info.synced_height(),
        last_processed_height: info.last_processed_height(),
        finality_floor: info.finality_floor(),
        balance: info.balance().total(),
    }
}

/// Real wallets, one per mnemonic and sorted by id, each paid in the block of `a` at
/// `paid_at` above the anchor and synced to `synced` above it.
async fn real_wallets(a: &[Header], paid_at: &[u32], synced: &[u32]) -> (Wallets, Vec<WalletId>) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut wallets = Wallets::new(Network::Testnet);
    let mut ids: Vec<WalletId> = MNEMONICS[..paid_at.len()]
        .iter()
        .map(|mnemonic| {
            wallets
                .create_wallet_from_mnemonic(
                    mnemonic,
                    0,
                    key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
                )
                .expect("wallet")
        })
        .collect();
    ids.sort();
    for ((id, &paid), &synced) in ids.iter().zip(paid_at).zip(synced) {
        let addr = wallets.get_wallet_info(id).unwrap().monitored_addresses()[0].clone();
        let header = &a[paid as usize - 1];
        let block = Block {
            header: header_from_base(header.raw()),
            txdata: vec![Transaction::dummy(&addr, 0..0, &[100_000 + u64::from(paid)])],
        };
        let wallet_ids = BTreeSet::from([*id]);
        let result = wallets
            .process_block_for_wallets(&block, core_hash(header), anchor + paid, &wallet_ids)
            .await;
        assert!(result.relevant_txids().next().is_some(), "the block pays {id:?}");
        wallets.update_wallet_last_processed_height(id, anchor + synced);
        wallets.update_wallet_synced_height(id, anchor + synced);
    }
    (wallets, ids)
}

/// A filters manager following `host`'s chain for `wallets`, its first `Resync` handled.
async fn real_run(
    host: &Host,
    wallets: Wallets,
) -> (
    FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, Wallets>,
    ChainSub,
    Arc<RwLock<Wallets>>,
) {
    let wallets = Arc::new(RwLock::new(wallets));
    let mut manager = unchained(host, &wallets).await.with_chain(Some((
        host.subscribe(SubKind::Filters),
        host.fail(),
        host.reanchor(),
    )));
    manager.open_check = Some(host.opened());
    let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let start = resync(&mut sub, ResyncWhy::Start).await;
    manager.handle_chain_item(start, &network).await.unwrap();
    (manager, sub, wallets)
}

/// PLAN-r1 §2.5, rules 2-4: three wallets above a reorg's fork, of which only the last checked
/// has a finality floor above it, raised by a noted ChainLock over its applied one below the
/// fork. The one rewind is refused: one diagnostic, the latch tripped, and no wallet changed,
/// the locked one keeping its ChainLock. A further reorg tries nothing.
#[tokio::test]
async fn a_refused_reorg_changes_no_wallet_and_trips_once() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let _second = tracing::Dispatch::new(Diagnostics::of_the_fail_stop(Arc::default()));
    crate::client::SpvFailStop::default().trip("registers the callsite");
    let diagnostics = Arc::new(AtomicUsize::new(0));
    let _counting =
        tracing::subscriber::set_default(Diagnostics::of_the_fail_stop(Arc::clone(&diagnostics)));
    tracing::callsite::rebuild_interest_cache();
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[7, 8, 9], &[10, 10, 10]).await;
    let locked = ids[2];
    let info = wallets.get_wallet_info_mut(&locked).unwrap();
    info.apply_chain_lock(ChainLock::dummy(anchor + 5));
    info.note_chain_lock_height(anchor + 10);
    info.update_synced_height(anchor + 10);
    let before: Vec<_> = ids.iter().map(|id| wallet_state(&wallets, id)).collect();
    assert_eq!((before[2].chain_lock, before[2].finality_floor), (Some(anchor + 5), anchor + 10));
    assert!(before[..2].iter().all(|state| state.finality_floor < anchor + 6));
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

    let b = host.branch(&a, 6, 6, 2).await;
    let reorg = moved(&mut sub, &b[5], Some(anchor + 6)).await;
    manager.handle_chain_item(reorg, &network).await.unwrap();

    let fail = host.fail();
    assert!(fail.is_tripped(), "the refusal trips the fail-stop");
    let reason = fail.reason().unwrap();
    assert!(reason.contains("refused the reorg"), "{reason}");
    let on_b = [&a[..6], &b[..]].concat();
    let c = host.branch(&on_b, 4, 10, 3).await;
    let reorg = moved(&mut sub, &c[9], Some(anchor + 4)).await;
    manager.handle_chain_item(reorg, &network).await.unwrap();
    let after: Vec<_> = {
        let wallets = wallets.read().await;
        ids.iter().map(|id| wallet_state(&wallets, id)).collect()
    };
    assert_eq!(after, before, "no wallet changed");
    assert_eq!(after[2].chain_lock, Some(anchor + 5), "the ChainLock marker is kept");
    assert!(events.try_recv().is_err(), "no wallet event");
    assert_eq!(fail.reason().unwrap(), reason);
    assert_eq!(diagnostics.load(Ordering::Relaxed), 1, "one diagnostic");
}

/// PLAN-r1 §2.5, Q4: a reorg that disconnects four blocks rewinds the wallets once: one
/// `ChainTruncated` for the wallet above the fork, which keeps its ChainLock at or below the
/// fork, and none for the wallets at and below it.
#[tokio::test]
async fn a_reorg_truncates_each_wallet_above_the_fork_once() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[8, 5, 2], &[10, 6, 3]).await;
    let above = ids[0];
    wallets.get_wallet_info_mut(&above).unwrap().apply_chain_lock(ChainLock::dummy(anchor + 4));
    let before: Vec<_> = ids.iter().map(|id| wallet_state(&wallets, id)).collect();
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

    let b = host.branch(&a, 6, 6, 2).await;
    let reorg = moved(&mut sub, &b[5], Some(anchor + 6)).await;
    manager.handle_chain_item(reorg, &network).await.unwrap();

    assert!(!host.fail().is_tripped());
    let mut truncated = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WalletEvent::ChainTruncated {
            wallet_id,
            height,
            txids,
            reset,
            ..
        } = event
        {
            truncated.push((wallet_id, height, txids.len(), reset));
        }
    }
    assert_eq!(truncated, [(above, anchor + 6, 1, false)], "one event, for the wallet above");
    let wallets = wallets.read().await;
    let after = wallet_state(&wallets, &above);
    assert_eq!(after.chain_lock, Some(anchor + 4), "a reorg rewind keeps the ChainLock");
    assert_eq!((after.last_processed_height, after.synced_height), (anchor + 6, anchor + 6));
    assert!(after.txids.is_empty() && after.balance == 0, "{after:?}");
    for (id, state) in ids.iter().zip(&before).skip(1) {
        assert_eq!(&wallet_state(&wallets, id), state);
    }
}

/// What a notice did: the fail-stop's reason, each `ChainTruncated` as whether it is the wallet
/// on B and its height, and that wallet's state before and after.
struct Outcome {
    fail: Option<String>,
    truncated: Vec<(bool, u32)>,
    before: WalletState,
    after: WalletState,
}

/// A run beside B, ten blocks on the anchor, with two real wallets. One is new: it scans from 2
/// with no locator, and no filter frontier or seed. The other was paid at 7, committed at
/// `committed` with B's locator there and processed to 8, in an earlier run. The manager takes
/// its `Start` on B, and stores B's filters to `filters_to`: only their headers are stored.
struct TwoWallets {
    host: Host,
    b: Vec<Header>,
    manager: FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    sub: ChainSub,
    wallets: Arc<RwLock<Wallets>>,
    scanning: WalletId,
    on_b: WalletId,
    network: Arc<dyn NetworkManager>,
    _capped: crate::network::Subscription,
    events: broadcast::Receiver<WalletEvent>,
    filters_to: u32,
}

impl TwoWallets {
    async fn new(filters_to: u32, committed: u32) -> TwoWallets {
        Self::started_at(10, filters_to, committed).await
    }

    /// [`Self::new`] with only B's first `sent` blocks sent before the `Start`.
    async fn started_at(sent: u32, filters_to: u32, committed: u32) -> TwoWallets {
        let anchor = Host::anchor_height();
        let host = Host::new().await;
        let b = Host::mined(10, 1);
        host.send(&b[..sent as usize]).await;
        store_filter_headers(&host, anchor + 1, anchor + filters_to).await;
        let (mut wallets, ids) = real_wallets(&b, &[1, 7], &[2, committed - 1]).await;
        let (scanning, on_b) = (ids[0], ids[1]);
        let locator: Vec<_> = b[..committed as usize].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&on_b, anchor + committed, locator);
        wallets.update_wallet_last_processed_height(&on_b, anchor + 8);
        let before = wallet_state(&wallets, &on_b);
        assert_eq!(
            (before.synced_height, before.last_processed_height),
            (anchor + committed, anchor + 8)
        );
        assert!(before.balance > 0);

        let wallets = Arc::new(RwLock::new(wallets));
        let mut manager = unchained(&host, &wallets).await.with_chain(Some((
            host.subscribe(SubKind::Filters),
            host.fail(),
            host.reanchor(),
        )));
        manager.open_check = Some(host.opened());
        let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let start = resync(&mut sub, ResyncWhy::Start).await;
        manager.handle_chain_item(start, &network).await.unwrap();
        manager.start_download(&network).await.unwrap();
        assert_eq!(manager.frontier, None);
        let events = wallets.read().await.subscribe_events();
        let mut run = TwoWallets {
            host,
            b,
            manager,
            sub,
            wallets,
            scanning,
            on_b,
            network,
            _capped,
            events,
            filters_to,
        };
        let b = run.b.clone();
        run.serve(&b[2..filters_to as usize]).await;
        assert_eq!(run.manager.frontier, Some(core_hash(&b[filters_to as usize - 1])));
        assert_eq!(run.wallets.read().await.wallet_synced_height(&scanning), anchor + filters_to);
        run
    }

    async fn serve(&mut self, headers: &[Header]) {
        let peer = crate::test_utils::test_socket_address(1);
        for header in headers {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: FILTER.to_vec(),
            });
            let peer = crate::network::PeerRef::mock(peer, 1);
            self.manager.answer(peer, msg, &self.network).await.unwrap();
        }
        self.manager.tick(&self.network).await.unwrap();
    }

    /// The store moves to A, seven blocks forking B at 5 with more work, its subscriber lagged
    /// when `lag`. A's filter headers are stored, as the filter headers manager stores them,
    /// and its filters above the frontier: commits on A pause on the pin.
    async fn on_a(&mut self, lag: bool) -> Vec<Header> {
        let anchor = Host::anchor_height();
        let filters_to = self.filters_to;
        let frontier = self.manager.frontier;
        if lag {
            self.host.lag(SubKind::Filters);
        }
        let a = self.host.branch(&self.b, 5, 7, 2).await;
        store_filter_headers(&self.host, anchor + 6, anchor + 12).await;
        let stored = SyncEvent::FilterHeadersStored {
            start_height: anchor + 6,
            end_height: anchor + 12,
            tip_height: anchor + 12,
        };
        self.manager.handle_sync_event(&stored, &self.network).await.unwrap();
        self.serve(&a[(filters_to - 5) as usize..]).await;
        if filters_to == 5 {
            assert_eq!(self.manager.frontier, Some(core_hash(&a[6])), "the frontier moved onto A");
        } else {
            assert_eq!(self.manager.frontier, frontier, "the frontier stays on B");
        }
        let synced = self.wallets.read().await.wallet_synced_height(&self.scanning);
        assert_eq!(synced, anchor + filters_to, "commits on A paused");
        a
    }

    /// Handles `next`.
    async fn handle(&mut self, next: SubItem) -> Outcome {
        let before = wallet_state(&*self.wallets.read().await, &self.on_b);
        self.manager.handle_chain_item(next, &self.network).await.unwrap();
        let after = wallet_state(&*self.wallets.read().await, &self.on_b);
        let mut truncated = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let WalletEvent::ChainTruncated {
                wallet_id,
                height,
                ..
            } = event
            {
                truncated.push((wallet_id == self.on_b, height));
            }
        }
        Outcome {
            fail: self.host.fail().reason(),
            truncated,
            before,
            after,
        }
    }
}

/// The store moves from B to A and back to B, which grows heavier, while the subscriber is
/// behind or lagged when `lag`. The wallet on B is committed at `committed`, and has a ChainLock
/// floor at 8 when `floor`. The next notice is a folded `Advanced`, or a `Resync{Lag}`, on B.
async fn frontier_moved_to_a_branch_between_notices(
    lag: bool,
    floor: bool,
    filters_to: u32,
    committed: u32,
) -> Outcome {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(filters_to, committed).await;
    run.on_a(lag).await;
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    if floor {
        let mut wallets = run.wallets.write().await;
        let info = wallets.get_wallet_info_mut(&run.on_b).unwrap();
        info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        assert!(info.finality_floor() > anchor + 5);
    }
    let next = match lag {
        true => resync(&mut run.sub, ResyncWhy::Lag).await,
        false => moved(&mut run.sub, &grown[2], None).await,
    };
    run.handle(next).await
}

/// A wallet with nothing of A is left alone by a notice that finds the frontier on A.
fn assert_untouched(outcome: &Outcome, case: &str) {
    assert_eq!(outcome.fail, None, "{case}: fail-stop");
    assert!(outcome.truncated.is_empty(), "{case}: truncated {:?}", outcome.truncated);
    assert!(
        outcome.after.synced_height >= Host::anchor_height() + 8,
        "{case}: {:?}",
        outcome.after
    );
    assert_eq!(outcome.after, outcome.before, "{case}");
}

/// After the first notice, a new wallet scans up to the fork at 5 and the frontier moves onto
/// A, the store being there. The store returns to B, and the next notice, a folded `Advanced`,
/// finds the frontier off the chain. The wallet committed at 8 on B holds nothing of A: it is
/// not rewound.
#[tokio::test]
async fn a_folded_notice_with_the_frontier_on_a_branch_leaves_a_wallet_on_the_chain_alone() {
    let outcome = frontier_moved_to_a_branch_between_notices(false, false, 5, 8).await;
    assert_untouched(&outcome, "folded");
}

/// As above, the notice a `Resync{Lag}`.
#[tokio::test]
async fn a_lagged_resync_with_the_frontier_on_a_branch_leaves_a_wallet_on_the_chain_alone() {
    let outcome = frontier_moved_to_a_branch_between_notices(true, false, 5, 8).await;
    assert_untouched(&outcome, "lagged");
}

/// As above, folded, the wallet on B with a ChainLock floor at 8, above the fork: no rewind is
/// tried, and the client does not stop.
#[tokio::test]
async fn a_folded_notice_with_the_frontier_on_a_branch_does_not_stop_a_wallet_with_a_floor() {
    let outcome = frontier_moved_to_a_branch_between_notices(false, true, 5, 8).await;
    assert_untouched(&outcome, "folded, floor");
}

/// As above, lagged, with the floor.
#[tokio::test]
async fn a_lagged_resync_with_the_frontier_on_a_branch_does_not_stop_a_wallet_with_a_floor() {
    let outcome = frontier_moved_to_a_branch_between_notices(true, true, 5, 8).await;
    assert_untouched(&outcome, "lagged, floor");
}

/// The control: the filters reached 10 on B before the store moved, so the frontier is B's
/// block there and A's filters leave it on B. The next notice on B cuts nothing.
#[tokio::test]
async fn a_frontier_above_the_fork_stays_on_its_branch_and_cuts_nothing() {
    for (lag, floor) in [(false, false), (true, false), (false, true), (true, true)] {
        let outcome = frontier_moved_to_a_branch_between_notices(lag, floor, 10, 8).await;
        assert_untouched(&outcome, &format!("lag {lag}, floor {floor}"));
    }
}

/// After the first notice, the filters reached 10 on B and the store moves to A and stays
/// there. The `Resync{Lag}` on A finds the frontier off the chain, and carries no fork of its
/// own: the wallet whose committed block on B left the chain is still rewound to the fork.
#[tokio::test]
async fn a_lagged_resync_still_rewinds_a_wallet_whose_committed_block_left_the_chain() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(10, 8).await;
    run.on_a(true).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.synced_height, anchor + 5);
    assert!(outcome.after.txids.len() < outcome.before.txids.len(), "{:?}", outcome.after);
}

/// After the first notice, a `Reorg` to A forking B at 5, the frontier at the fork's block,
/// on A. The wallet on B committed at 5, whose locator is on A, but processed to 8 with a
/// payment at 7 in an earlier run: the notice's own fork is still owed to it.
#[tokio::test]
async fn a_reorg_still_owes_its_own_fork_to_a_wallet_whose_locator_is_on_the_chain() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 5).await;
    let a = run.on_a(false).await;
    let next = moved(&mut run.sub, &a[6], Some(anchor + 5)).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, anchor + 5)]);
    assert_eq!(outcome.after.last_processed_height, anchor + 5);
    assert!(outcome.after.txids.len() < outcome.before.txids.len(), "{:?}", outcome.after);
}

/// After the first notice, the wallet on B committed at 5, the fork's block, with its locator
/// on the chain, but processed to 8 with a payment at 7 in an earlier run: blocks past its last
/// commit that no list of this run holds. A folded notice, or a `Resync{Lag}`, finds the
/// frontier on A: the wallet is still owed its fork, as it may hold A's blocks.
#[tokio::test]
async fn a_wallet_processed_above_its_locator_is_owed_the_frontier_fork() {
    let anchor = Host::anchor_height();
    for lag in [false, true] {
        let outcome = frontier_moved_to_a_branch_between_notices(lag, false, 5, 5).await;
        assert_eq!(outcome.fail, None, "lag {lag}");
        assert_eq!(outcome.truncated, vec![(true, anchor + 5)], "lag {lag}");
        assert_eq!(outcome.after.last_processed_height, anchor + 5, "lag {lag}");
    }
}

/// After the first notice, the wallet on B committed at `committed` with B's locator there and
/// processed to 8. The frontier moves onto A, forking B at 5, and the store then moves to D,
/// forking A at 6, while the subscriber is lagged. The `Resync{Lag}` on D finds the frontier
/// leaving at 6, but the wallet's locator block left at 5.
async fn a_locator_that_left_the_chain_below_the_frontier_fork(committed: u32) -> Outcome {
    let mut run = TwoWallets::new(5, committed).await;
    let a = run.on_a(true).await;
    let on_a = [&run.b[..5], &a[..]].concat();
    run.host.branch(&on_a, 6, 8, 4).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await
}

/// As above, committed at 7: the wallet processed past its locator block is placed by that
/// block, and owed its own fork, 5, not the frontier's.
#[tokio::test]
async fn a_wallet_processed_past_a_locator_that_left_the_chain_is_owed_its_own_fork() {
    let outcome = a_locator_that_left_the_chain_below_the_frontier_fork(7).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, Host::anchor_height() + 5)]);
}

/// As above, committed at 8, its applied height: the locator block's own fork, 5, is owed.
#[tokio::test]
async fn a_wallet_at_a_locator_that_left_the_chain_is_owed_its_own_fork() {
    let outcome = a_locator_that_left_the_chain_below_the_frontier_fork(8).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, Host::anchor_height() + 5)]);
}

/// After the first notice, the wallet on B committed at 7, above the fork at 5, with its
/// locator on the chain, processed to 8, and a ChainLock at 7. The frontier moves onto A and
/// the folded notice back on B finds it off the chain. The wallet's blocks up to 7 are on the
/// chain, so it is owed 7, not the frontier's fork below its ChainLock, and the client does
/// not stop.
#[tokio::test]
async fn a_wallet_processed_past_its_locator_on_the_chain_is_owed_no_fork_below_it() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 7).await;
    run.on_a(false).await;
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    {
        let mut wallets = run.wallets.write().await;
        let info = wallets.get_wallet_info_mut(&run.on_b).expect("wallet info");
        info.apply_chain_lock(ChainLock::dummy(anchor + 7));
        assert_eq!(info.finality_floor(), anchor + 7);
    }
    let next = moved(&mut run.sub, &grown[2], None).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, anchor + 7)]);
    assert_eq!(outcome.after.last_processed_height, anchor + 7);
    assert_eq!(outcome.after.txids, outcome.before.txids, "the payment at 7 is kept");
}

/// Adds BIP44 account 1 to `id`, which lowers its checkpoint below its birth and keeps its
/// locator and last processed height.
fn add_account(wallets: &mut Wallets, id: &WalletId) {
    let account_type = key_wallet::AccountType::Standard {
        index: key_wallet::ChildIndex::new_const(1),
        standard_account_type: key_wallet::account::StandardAccountType::BIP44Account,
    };
    wallets.create_account(id, account_type, None).expect("account");
}

/// After the first notice, the filters reached 10 on B, where the wallet on B committed, and
/// the store moves to A and stays there. The scanning wallet is removed, and an account added
/// to the wallet on B lowers its checkpoint below its birth: it keeps its locator, and the
/// blocks it applied on B up to 10. The `Resync{Lag}` on A finds the frontier off the chain,
/// and the wallet is still owed the fork.
#[tokio::test]
async fn a_new_account_reset_still_owes_the_fork_to_a_wallet_with_blocks_on_the_left_branch() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(10, 8).await;
    run.on_a(true).await;
    {
        let mut wallets = run.wallets.write().await;
        wallets.remove_wallet(&run.scanning).expect("the scanning wallet");
        add_account(&mut wallets, &run.on_b);
        let reset = wallet_state(&wallets, &run.on_b);
        assert!(reset.synced_height < anchor, "{reset:?}");
        assert_eq!(reset.last_processed_height, anchor + 10, "{reset:?}");
    }
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, anchor + 5)]);
    assert_eq!(outcome.after.last_processed_height, anchor + 5);
    assert!(outcome.after.txids.len() < outcome.before.txids.len(), "{:?}", outcome.after);
}

/// BL-1147: per shape and ChainLock floor, the first notice's truncates, the next notice's, the
/// wallet on B's balance after [`later_refreshes`], and whether its own floor refused the fork.
type ResetEnds = Vec<(u8, Option<u32>, Vec<(bool, u32)>, Vec<(bool, u32)>, u64, bool)>;

/// BL-1147: the wallet on B, paid at B7, committed at 8 and processed to 8, with an account
/// added when `account`, under a ChainLock floor on B's block at each of [`FLOORS_AROUND_5`].
/// The store moves to A, and the first notice comes: shape 1 is B's rest folded into an
/// `Advanced` to A12; 2 is the same after the manager's tick; 3 is a `Resync{Lag}`; 4 is a
/// `Resync{Lag}` after the tick, which restarts the scan and clears the frontier, so the cut is
/// `Unplaced`, and then A's filters are served, the wallet born above the anchor so that it can
/// commit on A. A13's notice follows, then [`later_refreshes`].
async fn departed_after_a_reset(shape: u8, account: bool) -> ResetEnds {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut ends = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let (mut run, a) = if shape < 3 {
            let mut run = TwoWallets::started_at(5, 5, 8).await;
            let rest = run.b[5..].to_vec();
            run.host.send(&rest).await;
            let a = run.on_a(false).await;
            (run, a)
        } else {
            let mut run = TwoWallets::new(5, 8).await;
            let a = run.on_a(true).await;
            (run, a)
        };
        {
            let mut wallets = run.wallets.write().await;
            let info = wallets.get_wallet_info_mut(&run.on_b).expect("wallet info");
            if shape == 4 {
                info.metadata.birth_height = anchor + 2;
            }
            if let Some(lock) = lock {
                let block_hash = core_hash(&run.b[lock as usize - 1]);
                info.apply_chain_lock(ChainLock {
                    block_hash,
                    ..ChainLock::dummy(anchor + lock)
                });
            }
            if account {
                add_account(&mut wallets, &run.on_b);
            }
        }
        if shape == 2 || shape == 4 {
            run.manager.tick(&run.network).await.unwrap();
        }
        let next = match shape {
            1 | 2 => moved(&mut run.sub, &a[6], None).await,
            _ => resync(&mut run.sub, ResyncWhy::Lag).await,
        };
        let first = run.handle(next).await;
        let on_a = [&run.b[..5], &a[..]].concat();
        if shape == 4 {
            run.serve(&on_a[1..]).await;
        }
        let tip = run.host.branch(&on_a, 12, 1, 5).await;
        let next = moved(&mut run.sub, &tip[0], None).await;
        let second = run.handle(next).await;
        let chain = [&on_a[..], &tip[..]].concat();
        later_refreshes(&run.host, &mut run.manager, &mut run.sub, &run.network, chain).await;
        let balance = wallet_state(&*run.wallets.read().await, &run.on_b).balance;
        let refused = format!("refused the reorg to {}", anchor + 5);
        let tripped = run.host.fail().reason().is_some_and(|r| r.contains(&refused));
        ends.push((shape, lock, first.truncated, second.truncated, balance, tripped));
    }
    ends
}

/// BL-1147: the wanted ends of [`departed_after_a_reset`]: the wallet on B is owed the fork at
/// 5 once at the first notice, and A13's owes nothing more; under its own floor at 7 the fork is
/// refused and the fail-stop trips, the payment kept.
fn owed_once(shape: u8) -> ResetEnds {
    let owed = vec![(true, Host::anchor_height() + 5)];
    let end = |lock| match lock {
        Some(7) => (shape, lock, vec![], vec![], 100_007, true),
        _ => (shape, lock, owed.clone(), vec![], 0, false),
    };
    FLOORS_AROUND_5.into_iter().map(end).collect()
}

/// BL-1147 (shapes 1 to 3): a new-account reset lowers the wallet on B's checkpoint below its
/// birth, so its locator's fork is not below it, but the reset shows B7's record above it, and
/// the keeping notice owes the records' fork. Without the account the locator's fork is owed.
#[tokio::test]
async fn a_keeping_notice_owes_the_fork_once_after_a_new_account_reset() {
    for shape in 1..=3 {
        for account in [true, false] {
            assert_eq!(departed_after_a_reset(shape, account).await, owed_once(shape), "{account}");
        }
    }
}

/// BL-1147 (shape 4): after a new-account reset, the tick and a `Resync{Lag}` give an `Unplaced`
/// cut, and the wallet on B is still owed the fork before it commits on A with B7's payment.
#[tokio::test]
async fn an_unplaced_notice_owes_the_fork_once_after_a_new_account_reset() {
    assert_eq!(departed_after_a_reset(4, true).await, owed_once(4));
}

/// BL-1147: the control of shape 4 without the account: the tick leaves the frontier, the notice
/// keeps it, and the wallet on B is owed the fork once.
#[tokio::test]
async fn without_a_new_account_the_lagged_notice_after_a_tick_owes_the_fork_once() {
    assert_eq!(departed_after_a_reset(4, false).await, owed_once(4));
}

/// After the first notice, the filters reached the fork's block at 5, and the store moves to A
/// and stays there, the frontier following it onto A. The wallet on B committed at 8 with B's
/// locator, which left the chain at 5. A's headers are returned.
async fn the_frontier_followed_the_store_away_from_a_wallet() -> (TwoWallets, Vec<Header>) {
    let mut run = TwoWallets::new(5, 8).await;
    let a = run.on_a(true).await;
    (run, a)
}

/// `item`, a `Resync`, with its `why` set to `why`.
fn with_why(item: SubItem, why: ResyncWhy) -> SubItem {
    match item {
        SubItem::Notice(ChainNotice::Resync {
            pin,
            sync,
            ..
        }) => SubItem::Notice(ChainNotice::Resync {
            pin,
            sync,
            why,
        }),
        other => panic!("{other:?}"),
    }
}

/// The wallet on B was rewound to the fork at 5, once, and lost B's payment at 7.
fn assert_rewound_to_the_fork(outcome: &Outcome, case: &str) {
    let anchor = Host::anchor_height();
    assert_eq!(outcome.fail, None, "{case}");
    assert_eq!(outcome.truncated, vec![(true, anchor + 5)], "{case}: {:?}", outcome.after);
    assert_eq!(outcome.after.synced_height, anchor + 5, "{case}");
    assert_eq!(outcome.after.last_processed_height, anchor + 5, "{case}");
    assert!(outcome.after.txids.len() < outcome.before.txids.len(), "{case}: {:?}", outcome.after);
    assert_eq!(outcome.after.balance, 0, "{case}");
}

/// The `Resync{Lag}` on A finds the frontier on the chain, so the notice keeps the filters. The
/// wallet on B, whose own locator left the chain, is still owed its fork, once: when A grows,
/// the next notice owes it nothing.
#[tokio::test]
async fn a_lagged_resync_with_the_frontier_on_the_chain_rewinds_a_wallet_that_left_it() {
    let (mut run, a) = the_frontier_followed_the_store_away_from_a_wallet().await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_rewound_to_the_fork(&outcome, "lag");
    let fork = core_hash(&run.b[4]);
    assert_eq!(run.manager.frontier, Some(fork), "the filters are cut to the wallet's fork");
    let on_a = [&run.b[..5], &a[..]].concat();
    let grown = run.host.branch(&on_a, 12, 2, 5).await;
    let next = moved(&mut run.sub, &grown[1], None).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.is_empty(), "{:?}", outcome.truncated);
}

/// As above, the notice a `Resync{Gap}`. The host's feeds never skip a `seq`, so the lagged
/// `Resync` is handed over as a `Gap`: the manager reads the same pin and frontier.
#[tokio::test]
async fn a_gap_resync_with_the_frontier_on_the_chain_rewinds_a_wallet_that_left_it() {
    let (mut run, _) = the_frontier_followed_the_store_away_from_a_wallet().await;
    let next = with_why(resync(&mut run.sub, ResyncWhy::Lag).await, ResyncWhy::Gap);
    let outcome = run.handle(next).await;
    assert_rewound_to_the_fork(&outcome, "gap");
}

/// The first notice is at B5, the fork's block. B reaches 10 unseen, the store moves to A and
/// the frontier follows it, so the next notice is an `Advanced` from B5 that folds the reorg
/// away from B. It finds the frontier on the chain: the wallet on B committed at 8 is still
/// owed its fork.
#[tokio::test]
async fn a_folded_advance_with_the_frontier_on_the_chain_rewinds_a_wallet_that_left_it() {
    let mut run = TwoWallets::started_at(5, 5, 8).await;
    let rest = run.b[5..].to_vec();
    run.host.send(&rest).await;
    let a = run.on_a(false).await;
    let next = moved(&mut run.sub, &a[6], None).await;
    let outcome = run.handle(next).await;
    assert_rewound_to_the_fork(&outcome, "folded");
}

/// After the first notice, B grows while the frontier stays at 5, on the chain, and the wallet
/// on B, committed at 8 or at 5 and processed to 8, has a ChainLock floor at 8. A folded
/// `Advanced`, or a `Resync{Lag}`, keeps the filters and owes the wallet nothing: no rewind is
/// tried, and the client does not stop.
#[tokio::test]
async fn a_keeping_notice_owes_a_wallet_on_the_chain_nothing_under_its_floor() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    for (committed, lag) in [(8, false), (8, true), (5, false), (5, true)] {
        let case = format!("committed {committed}, lag {lag}");
        let mut run = TwoWallets::new(5, committed).await;
        if lag {
            run.host.lag(SubKind::Filters);
        }
        let grown = run.host.branch(&run.b, 10, 3, 3).await;
        {
            let mut wallets = run.wallets.write().await;
            let info = wallets.get_wallet_info_mut(&run.on_b).expect("wallet info");
            info.apply_chain_lock(ChainLock::dummy(anchor + 8));
            assert!(info.finality_floor() > anchor + 5, "{case}");
        }
        let next = match lag {
            true => resync(&mut run.sub, ResyncWhy::Lag).await,
            false => moved(&mut run.sub, &grown[2], None).await,
        };
        let outcome = run.handle(next).await;
        assert_eq!(outcome.fail, None, "{case}");
        assert!(outcome.truncated.is_empty(), "{case}: {:?}", outcome.truncated);
        assert_eq!(outcome.after, outcome.before, "{case}");
    }
}

/// After the first notice, the filters reached `filters_to` on B, and the store moves to A and
/// stays there. The `Resync{Lag}` on A rewinds the wallet on B to the fork at 5: through the
/// frontier's cut at 10, or as a keeping notice's debt at 5. The wallet then processes up to
/// `processed` above the anchor when given, and A grows: what the next notice does.
async fn the_notice_after_a_rewind(filters_to: u32, processed: Option<u32>) -> Outcome {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(filters_to, 8).await;
    let a = run.on_a(true).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    if let Some(processed) = processed {
        let on_b = run.on_b;
        run.wallets.write().await.update_wallet_last_processed_height(&on_b, anchor + processed);
    }
    let on_a = [&run.b[..5], &a[..]].concat();
    let grown = run.host.branch(&on_a, 12, 2, 5).await;
    let next = moved(&mut run.sub, &grown[1], None).await;
    run.handle(next).await
}

/// The frontier's cut at 10 rewinds the wallet on B to the fork, and nothing is processed
/// before A grows: the next notice keeps the filters, and owes the wallet nothing again.
#[tokio::test]
async fn a_wallet_rewound_to_its_fork_is_not_owed_it_again_at_the_next_notice() {
    let outcome = the_notice_after_a_rewind(10, None).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.is_empty(), "{:?}", outcome.truncated);
    assert_eq!(outcome.after, outcome.before);
}

/// The wallet on B, rewound to the fork at 5 by the frontier's cut or by a keeping notice's
/// debt, processes A6, on the chain, before its next commit: its kept locator's block at 6 is
/// B6. The next notice owes it nothing again, as its checkpoint is at the fork.
#[tokio::test]
async fn a_rewound_wallet_that_processed_a_block_on_the_chain_is_not_owed_its_fork_again() {
    let anchor = Host::anchor_height();
    for filters_to in [5, 10] {
        let outcome = the_notice_after_a_rewind(filters_to, Some(6)).await;
        assert_eq!(outcome.fail, None, "filters to {filters_to}");
        assert!(outcome.truncated.is_empty(), "filters to {filters_to}: {:?}", outcome.truncated);
        assert_eq!(outcome.after.last_processed_height, anchor + 6, "filters to {filters_to}");
    }
}

/// BL-1152: the frontier's cut at 10 rewinds the wallet on B to the fork at 5, and it keeps B's
/// locator. It processes A6, on the chain, and commits there with A's locator when `committed`.
/// The store moves to C, forking A at 8, while the subscriber is lagged: the filters of A6…A8 and
/// C9…C14 move the frontier onto C, and the pin on A holds their commit. A then grows past C:
/// what the `Resync{Lag}` on A, a frontier cut at 8, does.
async fn a_frontier_cut_after_a_rewind(committed: bool) -> Outcome {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(10, 8).await;
    let a = run.on_a(true).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    let on_b = run.on_b;
    let on_a = [&run.b[..5], &a[..]].concat();
    {
        let mut wallets = run.wallets.write().await;
        wallets.update_wallet_last_processed_height(&on_b, anchor + 6);
        if committed {
            let locator = on_a[..6].iter().rev().map(core_hash).collect();
            wallets.update_wallet_synced_checkpoint(&on_b, anchor + 6, locator);
        }
    }
    run.host.lag(SubKind::Filters);
    let c = run.host.branch(&on_a, 8, 6, 6).await;
    store_filter_headers(&run.host, anchor + 9, anchor + 14).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 9,
        end_height: anchor + 14,
        tip_height: anchor + 14,
    };
    run.manager.handle_sync_event(&stored, &run.network).await.unwrap();
    run.serve(&[&on_a[5..8], &c[..]].concat()).await;
    assert_eq!(run.manager.frontier, Some(core_hash(&c[5])), "the frontier moved onto C");
    let synced = run.wallets.read().await.wallet_synced_height(&on_b) - anchor;
    assert_eq!(synced, 5 + u32::from(committed), "the pin on A holds the commit");
    run.host.branch(&on_a, 12, 4, 7).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await
}

/// BL-1152: the wallet on B was rewound to 5 and processed A6 before its next commit. The
/// frontier's cut at 8 owes it nothing: A6 is on the chain, below the cut. Fails at 7100804d21:
/// its kept locator's block at 6 is B6, which places it at 5 again.
#[tokio::test]
async fn a_frontier_cut_owes_a_rewound_wallet_that_processed_a_block_on_the_chain_nothing() {
    let outcome = a_frontier_cut_after_a_rewind(false).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.iter().all(|e| !e.0), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.last_processed_height, Host::anchor_height() + 6);
}

/// BL-1152, the control: as above, but the wallet commits at A6 before the frontier's cut at 8,
/// which owes it nothing.
#[tokio::test]
async fn a_frontier_cut_owes_a_rewound_wallet_committed_on_the_chain_nothing() {
    let outcome = a_frontier_cut_after_a_rewind(true).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.iter().all(|e| !e.0), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.last_processed_height, Host::anchor_height() + 6);
}

/// BL-1152: the frontier follows the store onto A, and an account added to the wallet on B lowers
/// its checkpoint below its birth: it keeps B's locator, which leaves A at 5, and B7's payment.
/// The scanning wallet processes A10 before its commit. The store moves to C, forking A at 8,
/// and the frontier's cut at 8 owes the scanning wallet 8: the wallet on B is still owed its
/// locator's fork, 5, above its checkpoint, and loses B7's payment.
#[tokio::test]
async fn a_frontier_cut_owes_a_reset_wallet_its_locators_fork_above_its_checkpoint() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let a = run.on_a(true).await;
    {
        let mut wallets = run.wallets.write().await;
        add_account(&mut wallets, &run.on_b);
        let reset = wallet_state(&wallets, &run.on_b);
        assert!(reset.synced_height < anchor, "{reset:?}");
        assert_eq!(reset.last_processed_height, anchor + 8, "{reset:?}");
        let scanning = run.scanning;
        wallets.update_wallet_last_processed_height(&scanning, anchor + 10);
    }
    let on_a = [&run.b[..5], &a[..]].concat();
    run.host.branch(&on_a, 8, 6, 6).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.contains(&(false, anchor + 8)), "{:?}", outcome.truncated);
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.last_processed_height, anchor + 5);
    assert!(outcome.after.txids.len() < outcome.before.txids.len(), "{:?}", outcome.after);
}

/// The frontier leaves the chain at 3, below the fork at 5 that the wallet on B was rewound to:
/// the store moves to D, forking B at 3, then to A, forking B at 5, and the `Resync{Lag}` on A
/// rewinds the wallet on B to 5. It keeps B's locator and processes A6 before its next commit.
/// The store moves back to D, which grows, while the subscriber is lagged, and the frontier
/// follows it. A then grows past D: what the `Resync{Lag}` on A, a frontier cut at 3, does. With
/// `floor`, the wallet on B holds a ChainLock at 5.
async fn a_frontier_cut_below_a_rewound_wallets_fork(floor: bool) -> Outcome {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(3, 8).await;
    let on_b = run.on_b;
    if floor {
        let mut wallets = run.wallets.write().await;
        let info = wallets.get_wallet_info_mut(&on_b).expect("wallet info");
        let block_hash = core_hash(&run.b[4]);
        info.apply_chain_lock(ChainLock {
            block_hash,
            ..ChainLock::dummy(anchor + 5)
        });
    }
    run.host.lag(SubKind::Filters);
    let d = run.host.branch(&run.b, 3, 8, 3).await;
    store_filter_headers(&run.host, anchor + 4, anchor + 11).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 4,
        end_height: anchor + 11,
        tip_height: anchor + 11,
    };
    run.manager.handle_sync_event(&stored, &run.network).await.unwrap();
    run.serve(&d[..]).await;
    assert_eq!(run.manager.frontier, Some(core_hash(&d[7])), "the frontier moved onto D");
    let a = run.host.branch(&run.b, 5, 7, 2).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let first = run.handle(next).await;
    assert_eq!(first.fail, None);
    assert!(first.truncated.contains(&(true, anchor + 5)), "{:?}", first.truncated);
    assert_eq!(first.after.synced_height, anchor + 5, "{:?}", first.after);
    assert_eq!(run.manager.frontier, Some(core_hash(&run.b[2])), "the filters are cut at 3");
    run.wallets.write().await.update_wallet_last_processed_height(&on_b, anchor + 6);
    run.host.lag(SubKind::Filters);
    let on_d = [&run.b[..3], &d[..]].concat();
    let more = run.host.branch(&on_d, 11, 3, 4).await;
    store_filter_headers(&run.host, anchor + 4, anchor + 14).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 4,
        end_height: anchor + 14,
        tip_height: anchor + 14,
    };
    run.manager.handle_sync_event(&stored, &run.network).await.unwrap();
    run.serve(&[&d[..], &more[..]].concat()).await;
    assert_eq!(run.manager.frontier, Some(core_hash(&more[2])), "the frontier moved onto D again");
    let synced = run.wallets.read().await.wallet_synced_height(&on_b) - anchor;
    assert_eq!(synced, 5, "the pin on A holds the commit");
    let on_a = [&run.b[..5], &a[..]].concat();
    run.host.branch(&on_a, 12, 4, 7).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await
}

/// The wallet on B was rewound to 5 and processed A6. The frontier's cut at 3 owes it its fork at
/// 5, not 3: it keeps its checkpoint at 5.
#[tokio::test]
async fn a_frontier_cut_below_a_rewound_wallets_fork_keeps_its_checkpoint_at_the_fork() {
    let anchor = Host::anchor_height();
    let outcome = a_frontier_cut_below_a_rewound_wallets_fork(false).await;
    assert_eq!(outcome.fail, None);
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.synced_height, anchor + 5, "{:?}", outcome.truncated);
    assert_eq!(outcome.after.last_processed_height, anchor + 5);
}

/// As above, with a ChainLock floor at 5 on the wallet on B: the frontier's cut at 3 owes it 5,
/// which its floor allows, and does not trip the fail-stop.
#[tokio::test]
async fn a_frontier_cut_below_a_rewound_wallets_fork_does_not_stop_under_a_floor_at_the_fork() {
    let anchor = Host::anchor_height();
    let outcome = a_frontier_cut_below_a_rewound_wallets_fork(true).await;
    assert_eq!(outcome.fail, None, "{:?}", outcome.truncated);
    assert!(outcome.truncated.contains(&(true, anchor + 5)), "{:?}", outcome.truncated);
    assert_eq!(outcome.after.synced_height, anchor + 5, "{:?}", outcome.truncated);
    assert_eq!(outcome.after.last_processed_height, anchor + 5);
}

/// Processes `id` to 8 above the anchor and gives it a ChainLock floor at 8, above the fork at 5.
async fn floor_at_8(wallets: &RwLock<Wallets>, id: &WalletId) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut wallets = wallets.write().await;
    wallets.update_wallet_last_processed_height(id, anchor + 8);
    let info = wallets.get_wallet_info_mut(id).expect("wallet info");
    info.apply_chain_lock(ChainLock::dummy(anchor + 8));
    assert!(info.finality_floor() > anchor + 5, "{}", info.finality_floor());
}

/// One wallet committed at 5 and processed to 8 on the chain, with a ChainLock floor at 8; the
/// other committed at 8 on B, which left at 5. The keeping notice rewinds the wallet on B to that
/// fork, and the wallet with the floor keeps its blocks. The client does not stop.
#[tokio::test]
async fn a_keeping_debt_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone() {
    let (mut run, _) = the_frontier_followed_the_store_away_from_a_wallet().await;
    let scanning = run.scanning;
    floor_at_8(&run.wallets, &scanning).await;
    let kept = wallet_state(&*run.wallets.read().await, &scanning);
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_rewound_to_the_fork(&outcome, "keeping");
    assert_eq!(wallet_state(&*run.wallets.read().await, &scanning), kept, "the floored wallet");
}

/// After the first notice, the scanning wallet committed at 5, the fork's block, and the
/// frontier followed the store onto A, where that wallet processed A6…A8. The store returns
/// to B, which grows, and the scanning wallet, or the wallet on B committed at 8 when
/// `on_b_floor`, is given a ChainLock floor at 8. The next notice, a folded `Advanced` on B,
/// cuts the frontier at 5: the scanning wallet is owed that fork, the wallet on B nothing.
/// Returns the run and that notice, not yet handled.
async fn before_the_frontier_cut_with_a_floor(on_b_floor: bool) -> (TwoWallets, SubItem) {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    run.on_a(false).await;
    let scanning = run.scanning;
    run.wallets.write().await.update_wallet_last_processed_height(&scanning, anchor + 8);
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    let floored = if on_b_floor {
        run.on_b
    } else {
        scanning
    };
    floor_at_8(&run.wallets, &floored).await;
    let next = moved(&mut run.sub, &grown[2], None).await;
    (run, next)
}

/// [`before_the_frontier_cut_with_a_floor`], its notice handled. Returns the run, the outcome,
/// and the scanning wallet's state before and after.
async fn the_frontier_cut_with_a_floor(
    on_b_floor: bool,
) -> (TwoWallets, Outcome, WalletState, WalletState) {
    let (mut run, next) = before_the_frontier_cut_with_a_floor(on_b_floor).await;
    let scanning = run.scanning;
    let before = wallet_state(&*run.wallets.read().await, &scanning);
    let outcome = run.handle(next).await;
    let after = wallet_state(&*run.wallets.read().await, &scanning);
    (run, outcome, before, after)
}

/// The frontier's cut at 5 rewinds the scanning wallet, which processed A6…A8, to the fork,
/// and leaves the wallet on B, committed at 8 on the chain under its ChainLock floor there,
/// alone. The client does not stop.
#[tokio::test]
async fn a_frontier_cut_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone() {
    let anchor = Host::anchor_height();
    let (_run, outcome, before, after) = the_frontier_cut_with_a_floor(true).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(false, anchor + 5)]);
    assert_eq!(outcome.after, outcome.before, "the floored wallet");
    assert_eq!(before.last_processed_height, anchor + 8);
    assert_eq!((after.synced_height, after.last_processed_height), (anchor + 5, anchor + 5));
}

/// The frontier's cut of [`a_frontier_cut_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone`]
/// fails to truncate the filters, so the scanning wallet's fork stays owed for the next tick. The
/// scanning wallet is removed before it: its fork counts as paid, the wallet on B under its floor
/// is left alone, and the client does not stop.
#[tokio::test]
async fn the_fork_of_a_wallet_removed_before_its_rewind_counts_as_paid() {
    let (mut run, next) = before_the_frontier_cut_with_a_floor(true).await;
    let (scanning, on_b) = (run.scanning, run.on_b);
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let failed = run.manager.handle_chain_item(next, &run.network).await;
    assert!(failed.is_err(), "the filters' truncation fails");
    run.wallets.write().await.remove_wallet(&scanning).expect("the scanning wallet");
    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    let before = wallet_state(&*run.wallets.read().await, &on_b);
    while run.events.try_recv().is_ok() {}

    run.manager.tick(&run.network).await.unwrap();

    assert_eq!(run.host.fail().reason(), None);
    assert_eq!(wallet_state(&*run.wallets.read().await, &on_b), before);
    while let Ok(event) = run.events.try_recv() {
        assert!(!matches!(event, WalletEvent::ChainTruncated { .. }), "{event:?}");
    }
    let pending = run.manager.rewind_pending_cut(&run.network).await;
    assert!(matches!(pending, Ok(None)), "the debt is cleared");
}

/// The frontier's cut of [`a_frontier_cut_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone`]
/// pays only the scanning wallet's placed fork. B7, which the floored wallet on B applied in this
/// run and which stays on the chain, is kept in the applied blocks: were it to leave later, its fork
/// would be owed.
#[tokio::test]
async fn a_placed_fork_keeps_the_applied_blocks_above_it() {
    let anchor = Host::anchor_height();
    let (mut run, next) = before_the_frontier_cut_with_a_floor(true).await;
    let b7 = (anchor + 7, core_hash(&run.b[6]), run.on_b, 0);
    run.manager.applied.lock().await.insert(b7);
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(false, anchor + 5)]);
    assert!(run.manager.applied.lock().await.contains(&b7), "B7 is kept");
}

/// As above with no floor, and A7, applied in this run to the wallet on B, left the chain with A:
/// its fork, 5, is owed to that wallet. The wallet's applied blocks above it are dropped, B7, on
/// the chain, with them.
#[tokio::test]
async fn a_paid_fork_drops_the_wallets_applied_blocks_above_it() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let a = run.on_a(false).await;
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    let a7 = (anchor + 7, core_hash(&a[1]), run.on_b, 0);
    let b7 = (anchor + 7, core_hash(&run.b[6]), run.on_b, 0);
    run.manager.applied.lock().await.extend([a7, b7]);
    let next = moved(&mut run.sub, &grown[2], None).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, anchor + 5)]);
    let applied = run.manager.applied.lock().await;
    assert!(applied.is_empty(), "{applied:?}");
}

/// The control: a wallet that owes a fork below its own ChainLock floor refuses its rewind,
/// and the fail-stop trips. On the frontier's cut, the scanning wallet that processed A6…A8
/// has the floor; on the keeping notice, the wallet on B, whose locator left the chain at 5.
#[tokio::test]
async fn a_wallet_owing_a_fork_below_its_own_floor_trips_the_fail_stop() {
    let anchor = Host::anchor_height();
    let refused = format!("refused the reorg to {}", anchor + 5);
    let (_run, outcome, before, after) = the_frontier_cut_with_a_floor(false).await;
    let fail = outcome.fail.expect("the frontier cut trips the fail-stop");
    assert!(fail.contains(&refused), "{fail}");
    assert!(outcome.truncated.is_empty(), "{:?}", outcome.truncated);
    assert_eq!((after, outcome.after), (before, outcome.before));

    let (mut run, _) = the_frontier_followed_the_store_away_from_a_wallet().await;
    let on_b = run.on_b;
    floor_at_8(&run.wallets, &on_b).await;
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    let fail = outcome.fail.expect("the keeping debt trips the fail-stop");
    assert!(fail.contains(&refused), "{fail}");
    assert!(outcome.truncated.is_empty(), "{:?}", outcome.truncated);
    assert_eq!(outcome.after, outcome.before);
}

/// The first notice, a `Start` on A forking B at 5, finds the filters' frontier at B10, off the
/// chain. One wallet committed B8 with B's locator and was paid at B7; the other committed A8
/// with A's locator, processed to 8, and has a ChainLock floor there. The first is rewound to
/// the fork; the second keeps its blocks. The client does not stop.
#[tokio::test]
async fn a_first_notice_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let b = host.chain(10, 1).await;
    store_filters(&host).await;
    let a = host.branch(&b, 5, 7, 2).await;
    let on_a = [&b[..5], &a[..]].concat();
    let (mut wallets, ids) = real_wallets(&b, &[1, 7], &[7, 7]).await;
    let (on_chain, departed) = (ids[0], ids[1]);
    let locator = |chain: &[Header]| chain[..8].iter().rev().map(core_hash).collect::<Vec<_>>();
    wallets.update_wallet_synced_checkpoint(&departed, anchor + 8, locator(&b));
    wallets.update_wallet_synced_checkpoint(&on_chain, anchor + 8, locator(&on_a));
    wallets.update_wallet_last_processed_height(&departed, anchor + 8);
    let wallets = Arc::new(RwLock::new(wallets));
    floor_at_8(&wallets, &on_chain).await;
    let before = wallet_state(&*wallets.read().await, &on_chain);
    let mut events = wallets.read().await.subscribe_events();
    let mut manager = unchained(&host, &wallets).await.with_chain(Some((
        host.subscribe(SubKind::Filters),
        host.fail(),
        host.reanchor(),
    )));
    manager.open_check = Some(host.opened());
    let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    manager.frontier = Some(core_hash(&b[9]));
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

    let start = resync(&mut sub, ResyncWhy::Start).await;
    manager.handle_chain_item(start, &network).await.unwrap();

    assert_eq!(host.fail().reason(), None);
    let mut truncated = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WalletEvent::ChainTruncated {
            wallet_id,
            height,
            ..
        } = event
        {
            truncated.push((wallet_id, height));
        }
    }
    assert_eq!(truncated, vec![(departed, anchor + 5)]);
    let wallets = wallets.read().await;
    assert_eq!(wallet_state(&wallets, &on_chain), before, "the floored wallet");
    let after = wallet_state(&wallets, &departed);
    assert_eq!((after.synced_height, after.last_processed_height), (anchor + 5, anchor + 5));
}

/// A manager on `host` for `wallets`, opened on the host's chain, its frontier at `frontier`,
/// after its first notice, the `Start`. Returns it, its subscriber and its network.
async fn after_the_start(
    host: &Host,
    wallets: &Arc<RwLock<Wallets>>,
    frontier: Option<BlockHash>,
) -> (
    FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, Wallets>,
    ChainSub,
    Arc<dyn NetworkManager>,
) {
    let mut manager = unchained(host, wallets).await.with_chain(Some((
        host.subscribe(SubKind::Filters),
        host.fail(),
        host.reanchor(),
    )));
    manager.open_check = Some(host.opened());
    let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    manager.frontier = frontier;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let start = resync(&mut sub, ResyncWhy::Start).await;
    manager.handle_chain_item(start, &network).await.unwrap();
    (manager, sub, network)
}

/// Each `ChainTruncated` in `events` so far, as its wallet and height.
fn truncations(events: &mut broadcast::Receiver<WalletEvent>) -> Vec<(WalletId, u32)> {
    let mut truncated = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let WalletEvent::ChainTruncated {
            wallet_id,
            height,
            ..
        } = event
        {
            truncated.push((wallet_id, height));
        }
    }
    truncated
}

/// (ii) The first notice, a `Start` on A forking B at 5, keeps the frontier at the fork block, in
/// the generation the open check placed. The wallet committed at B8 with B's locator, on the
/// trait's default `MAX` applied height so that its locator stays its placing block, is owed its
/// fork at the `Start`, not deferred to the next keeping notice. Counting its rewind calls, not
/// its events: one at 5 across the `Start` and the next keeping notice, never two. The client
/// does not stop.
#[tokio::test]
async fn a_first_notice_keeping_the_frontier_owes_the_wallet_its_fork_once() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let b = host.chain(10, 1).await;
    let a = host.branch(&b, 5, 7, 2).await;
    let mut run = Run::unstarted(host, false, anchor + 8).await;
    {
        let mut wallet = run.wallet.write().await;
        wallet.locator = Some(b[..8].iter().rev().map(core_hash).collect());
        wallet.last_processed = Some(anchor + 8);
        wallet.max_applied = true;
    }
    run.manager.frontier = Some(core_hash(&b[4]));
    let start = resync(&mut run.sub, ResyncWhy::Start).await;
    run.handle(start).await;
    assert_eq!(run.truncates(), [anchor + 5], "the `Start`");

    let on_a = [&b[..5], &a[..]].concat();
    let grown = run.host.branch(&on_a, 12, 2, 3).await;
    let next = moved(&mut run.sub, &grown[1], None).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 5], "the next keeping notice");
    assert!(!run.host.fail().is_tripped());
}

/// (iii) The first notice, a `Start` with no frontier, places nothing, in the generation the open
/// check placed. The wallet committed at 8 with the chain's locator, processed to 8 or past its
/// checkpoint to 10 on the chain, with or without a ChainLock floor at 8, is owed nothing: no
/// truncate, and the client does not stop.
#[tokio::test]
async fn a_first_unplaced_notice_owes_a_wallet_on_the_chain_nothing_under_its_floor() {
    let anchor = Host::anchor_height();
    for (processed, floor) in [(8, false), (8, true), (10, false), (10, true)] {
        let case = format!("processed {processed}, floor {floor}");
        let host = Host::new().await;
        let b = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&b, &[7], &[7]).await;
        let on_chain = ids[0];
        let locator = b[..8].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&on_chain, anchor + 8, locator);
        wallets.update_wallet_last_processed_height(&on_chain, anchor + 8);
        let wallets = Arc::new(RwLock::new(wallets));
        if floor {
            floor_at_8(&wallets, &on_chain).await;
        }
        wallets.write().await.update_wallet_last_processed_height(&on_chain, anchor + processed);
        let before = wallet_state(&*wallets.read().await, &on_chain);
        let mut events = wallets.read().await.subscribe_events();
        let (manager, ..) = after_the_start(&host, &wallets, None).await;
        assert_eq!(manager.frontier, None, "{case}");
        assert_eq!(truncations(&mut events), [], "{case}");
        assert_eq!(host.fail().reason(), None, "{case}");
        assert_eq!(wallet_state(&*wallets.read().await, &on_chain), before, "{case}");
    }
}

impl TwoWallets {
    /// Applies `headers`, the blocks from `from` above the anchor up, to `id` through the blocks
    /// manager on the manager's applied set, and hands the manager each `BlockProcessed`.
    async fn apply(&mut self, headers: &[Header], from: u32, id: WalletId) {
        let anchor = Host::anchor_height();
        for (height, header) in (anchor + from..).zip(headers) {
            let processed = crate::sync::blocks::chain_tests::apply_for_filters(
                &self.host,
                Arc::clone(&self.wallets),
                self.manager.applied.clone(),
                header,
                height,
                id,
            )
            .await;
            self.manager.handle_sync_event(&processed, &self.network).await.unwrap();
        }
    }

    /// The wallets the applied set records for `header`, the block `height` above the anchor.
    async fn applied_to(&self, height: u32, header: &Header) -> Vec<WalletId> {
        let block = (Host::anchor_height() + height, core_hash(header));
        let applied = self.manager.applied.lock().await;
        applied
            .iter()
            .filter(|(at, hash, ..)| (*at, *hash) == block)
            .map(|(_, _, id, _)| *id)
            .collect()
    }
}

/// After the first notice, the scanning wallet committed at 5, the fork's block, and the frontier
/// followed the store onto A, where this run applies A6…A8 to the scanning wallet: their commit
/// pauses on the pin, so they stay in the applied set. The store returns to B, which grows, and
/// the wallet on B, committed at 8, or the scanning wallet when `scanning_floor`, gets a ChainLock
/// floor at 8. The next notice, a folded `Advanced`, or a `Resync{Lag}` when `lag`, cuts the
/// frontier at 5, and A6…A8 left the chain there. Returns the run, the outcome, the scanning
/// wallet's state before and after, and the grown B.
async fn applied_on_a_then_back_on_b(
    lag: bool,
    scanning_floor: bool,
) -> (TwoWallets, Outcome, WalletState, WalletState, Vec<Header>) {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let a = run.on_a(lag).await;
    let scanning = run.scanning;
    run.apply(&a[..3], 6, scanning).await;
    let on_a: Vec<_> =
        a[..3].iter().zip(anchor + 6..).map(|(h, at)| (at, core_hash(h), scanning, 0)).collect();
    let kept = run.manager.applied.lock().await.clone();
    assert!(on_a.iter().all(|entry| kept.contains(entry)), "{kept:?}");
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    let floored = if scanning_floor {
        scanning
    } else {
        run.on_b
    };
    floor_at_8(&run.wallets, &floored).await;
    let before = wallet_state(&*run.wallets.read().await, &scanning);
    assert_eq!(before.last_processed_height, anchor + 8);
    let next = match lag {
        true => resync(&mut run.sub, ResyncWhy::Lag).await,
        false => moved(&mut run.sub, &grown[2], None).await,
    };
    let outcome = run.handle(next).await;
    let after = wallet_state(&*run.wallets.read().await, &scanning);
    let on_b = [&run.b[..], &grown[..]].concat();
    (run, outcome, before, after, on_b)
}

/// The frontier's cut at 5 rewinds the scanning wallet, whose blocks A6…A8 applied in this run
/// left the chain, to the fork, and leaves the wallet on B, committed at 8 on the chain under its
/// ChainLock floor there, alone. The client does not stop.
#[tokio::test]
async fn a_frontier_cut_rewinds_the_wallet_whose_applied_blocks_left_and_leaves_another_floor() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lag in [false, true] {
        let (_run, outcome, _, after, _) = applied_on_a_then_back_on_b(lag, false).await;
        let floored_kept = outcome.after == outcome.before;
        let heights = (after.synced_height, after.last_processed_height);
        outcomes.push((lag, outcome.fail, outcome.truncated, floored_kept, heights));
    }
    let wanted = |lag| (lag, None, vec![(false, anchor + 5)], true, (anchor + 5, anchor + 5));
    assert_eq!(outcomes, [wanted(false), wanted(true)]);
}

/// After the first notice, at B10, the scanning wallet committed at 5 and the wallet on B at 9.
/// The store moves to Y, forking B at 7, where this run applies Y8 to the scanning wallet, and
/// then to Z, forking B at 9, while the wallet on B has a ChainLock floor at 8. The `Reorg` to Z
/// owes its own fork, 9, to each wallet not shown on the chain, and Y8 left the chain at 7: the
/// scanning wallet is rewound to 7, and the wallet on B, whose top B9 is on the chain, is not
/// owed 9 and keeps its blocks. The client does not stop.
#[tokio::test]
async fn a_reorg_rewinds_the_wallet_whose_applied_block_left_below_it_and_leaves_another_floor() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 9).await;
    let y = run.host.branch(&run.b, 7, 4, 2).await;
    let scanning = run.scanning;
    run.apply(&y[..1], 8, scanning).await;
    assert!(run.manager.applied.lock().await.contains(&(
        anchor + 8,
        core_hash(&y[0]),
        scanning,
        0
    )));
    let z = run.host.branch(&run.b, 9, 3, 3).await;
    let on_b = run.on_b;
    floor_at_8(&run.wallets, &on_b).await;
    let next = moved(&mut run.sub, &z[2], Some(anchor + 9)).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(false, anchor + 7)]);
    assert_eq!(outcome.after, outcome.before, "the floored wallet");
    let after = wallet_state(&*run.wallets.read().await, &scanning);
    assert_eq!(after.last_processed_height, anchor + 7);
}

/// The keeping notice of [`a_keeping_debt_rewinds_the_departed_wallet_and_leaves_another_wallets_floor_alone`],
/// with each wallet's blocks above the fork applied in this run: B6…B8 to the wallet on B before
/// the store moved to A, and A6…A8 to the scanning wallet, which has a ChainLock floor at 8. The
/// wallet on B is rewound to the fork, and the scanning wallet keeps its blocks. The client does
/// not stop.
#[tokio::test]
async fn a_keeping_notice_rewinds_the_wallet_whose_applied_blocks_left_and_leaves_another_floor() {
    let mut run = TwoWallets::new(5, 8).await;
    let (b, on_b) = (run.b.clone(), run.on_b);
    run.apply(&b[5..8], 6, on_b).await;
    let a = run.on_a(true).await;
    let scanning = run.scanning;
    run.apply(&a[..3], 6, scanning).await;
    floor_at_8(&run.wallets, &scanning).await;
    let kept = wallet_state(&*run.wallets.read().await, &scanning);
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    let outcome = run.handle(next).await;
    assert_rewound_to_the_fork(&outcome, "keeping");
    assert_eq!(wallet_state(&*run.wallets.read().await, &scanning), kept, "the floored wallet");
}

/// The control: the scanning wallet whose applied blocks A6…A8 left the chain has the ChainLock
/// floor at 8 itself. Its rewind to 5 is refused, the fail-stop trips, and no wallet changes.
#[tokio::test]
async fn a_wallet_whose_applied_blocks_left_below_its_own_floor_trips_the_fail_stop() {
    let anchor = Host::anchor_height();
    for lag in [false, true] {
        let (_run, outcome, before, after, _) = applied_on_a_then_back_on_b(lag, true).await;
        let fail = outcome.fail.expect("the fail-stop trips");
        assert!(fail.contains(&format!("refused the reorg to {}", anchor + 5)), "{fail}");
        assert!(outcome.truncated.is_empty(), "lag {lag}: {:?}", outcome.truncated);
        assert_eq!((after, outcome.after), (before, outcome.before), "lag {lag}");
    }
}

/// The frontier's cut of [`a_frontier_cut_rewinds_the_wallet_whose_applied_blocks_left_and_leaves_another_floor`]
/// pays A6…A8 through the scanning wallet's pair and drops them. The wallet then rescans B to 8
/// and gets a ChainLock floor there, and the next notice, as B grows, owes it nothing again.
#[tokio::test]
async fn a_departed_entry_paid_through_its_wallet_is_not_owed_again() {
    let anchor = Host::anchor_height();
    let (mut run, outcome, _, _, on_b) = applied_on_a_then_back_on_b(false, false).await;
    assert_eq!((outcome.fail, outcome.truncated), (None, vec![(false, anchor + 5)]));
    assert!(run.manager.applied.lock().await.is_empty());
    let scanning = run.scanning;
    floor_at_8(&run.wallets, &scanning).await;
    let grown = run.host.branch(&on_b, 13, 1, 4).await;
    let next = moved(&mut run.sub, &grown[0], None).await;
    let outcome = run.handle(next).await;
    assert_eq!((outcome.fail, outcome.truncated), (None, vec![]));
}

/// B6, on the chain, is applied in this run to both wallets, and A6…A8 to the scanning wallet.
/// The frontier's cut pays the scanning wallet its fork, 5, and drops its B6 entry; the floored
/// wallet on B, not paid, keeps its own.
#[tokio::test]
async fn an_on_chain_entry_above_a_placed_fork_is_kept_for_the_wallet_not_paid() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let (b6, scanning, on_b) = (run.b[5..6].to_vec(), run.scanning, run.on_b);
    run.apply(&b6, 6, scanning).await;
    run.apply(&b6, 6, on_b).await;
    let a = run.on_a(false).await;
    run.apply(&a[..3], 6, scanning).await;
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    floor_at_8(&run.wallets, &on_b).await;
    let next = moved(&mut run.sub, &grown[2], None).await;
    let outcome = run.handle(next).await;
    assert_eq!((outcome.fail, outcome.truncated), (None, vec![(false, anchor + 5)]));
    assert_eq!(run.applied_to(6, &b6[0]).await, [on_b]);
    assert!(run.applied_to(6, &a[0]).await.is_empty());
}

/// A6 is applied in this run to the scanning wallet and, on a second pass, to the wallet on B: it
/// is recorded for both, and when A leaves the chain each is owed the fork, 5.
#[tokio::test]
async fn a_block_applied_to_two_wallets_on_two_passes_owes_both() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let a = run.on_a(false).await;
    let (scanning, on_b) = (run.scanning, run.on_b);
    run.apply(&a[..1], 6, scanning).await;
    run.apply(&a[..1], 6, on_b).await;
    let both: Vec<_> = BTreeSet::from([scanning, on_b]).into_iter().collect();
    assert_eq!(run.applied_to(6, &a[0]).await, both);
    let grown = run.host.branch(&run.b, 10, 3, 3).await;
    let next = moved(&mut run.sub, &grown[2], None).await;
    let mut outcome = run.handle(next).await;
    outcome.truncated.sort();
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(false, anchor + 5), (true, anchor + 5)]);
}

/// BL-1151: the `Reorg` to Z, forking B at 6, owes its own fork to the wallet on B, whose locator
/// block B8 left the chain, and not to the scanning wallet, whose locator block B5 is on it. Z7,
/// on the new branch, was applied to the wallet on B before the notice was read, and the
/// truncate to 6 removes it from that wallet: its entry is dropped by that wallet's own fork. The
/// scan's seed fork is owed the same way, to each wallet not shown on the chain, as in
/// [`a_seed_fork_drops_an_on_chain_entry_above_it`].
#[tokio::test]
async fn a_reorgs_own_fork_drops_an_on_chain_entry_above_it() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 8).await;
    let z = run.host.branch(&run.b, 6, 5, 2).await;
    let on_b = run.on_b;
    run.apply(&z[..1], 7, on_b).await;
    assert_eq!(run.applied_to(7, &z[0]).await, [on_b]);
    let next = moved(&mut run.sub, &z[4], Some(anchor + 6)).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(true, anchor + 6)]);
    assert!(run.manager.applied.lock().await.is_empty());
}

/// BL-1149 r1, BL-1151: the wallet's locator block Y5 left the chain at 2, as in
/// [`pay_seed_after_folded_notice`], and Z6, on the chain, was applied to it in this run. The
/// scan's seed fork, 2, is owed to the wallet, whose locator block left the chain: the wallet is
/// truncated there, and Z6's entry, on the chain above it, is dropped by that fork.
#[tokio::test]
async fn a_seed_fork_drops_an_on_chain_entry_above_it() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(2, 1).await;
    let mut run = Run::on(host, false, anchor + 5).await;
    let y = run.host.branch(&common, 2, 5, 2).await;
    let z = run.host.branch(&common, 2, 6, 3).await;
    let folded = moved(&mut run.sub, &z[5], None).await;
    run.handle(folded).await;
    {
        let mut wallet = run.wallet.write().await;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
        wallet.locator = Some(vec![core_hash(&y[2])]);
    }
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    run.download(anchor + 8).await;
    let processed = run.apply_block(&z[3], anchor + 6).await;
    run.event(processed).await;
    let entry = (anchor + 6, core_hash(&z[3]), PAYEE, 0);
    assert!(run.manager.applied.lock().await.contains(&entry));
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let rewound = run.manager.rewind_pending_cut(&network).await.unwrap();
    let applied = run.manager.applied.lock().await.clone();
    let fail = run.host.fail().reason();
    assert_eq!(run.truncates(), [anchor + 2], "{rewound:?} {applied:?} {fail:?}");
    assert!(applied.is_empty(), "{rewound:?} {applied:?} {fail:?}");
    assert_eq!(fail, None);
}

/// BL-1151: the filters are stored to A10, and the wallet is committed at A4, on the chain below
/// the fork. The `Reorg` to B11, forking A at 6, owes the wallet nothing, and still cuts the
/// filters at its fork: they end at 6, with the frontier at A6.
#[tokio::test]
async fn a_reorg_owing_no_wallet_still_cuts_the_filters_at_its_fork() {
    let anchor = Host::anchor_height();
    let mut run = Run::new(false).await;
    let a = run.on_a().await;
    {
        let mut wallet = run.wallet.write().await;
        (wallet.synced, wallet.locator) = (anchor + 4, Some(vec![core_hash(&a[3])]));
    }
    let b = run.host.branch(&a, 6, 5, 2).await;
    assert_eq!(run.host.pinned().tip().hash, b[4].hash(), "B11 has more work than A10");
    let next = moved(&mut run.sub, &b[4], Some(anchor + 6)).await;
    run.handle(next).await;
    assert!(run.truncates().is_empty(), "{:?}", run.truncates());
    assert_eq!(run.filters().await.1, anchor + 6);
    assert_eq!(run.manager.frontier, Some(core_hash(&a[5])));
    assert!(!run.host.fail().is_tripped());
}

/// BL-1151 (DEC-2757): as in [`a_reorg_owing_no_wallet_still_cuts_the_filters_at_its_fork`], but
/// the wallet, committed at 10, has a locator block the store never had. Its fork can't be read,
/// so it can't show the wallet lost nothing: the `Reorg` to B11, forking A at 6, still owes the
/// wallet its fork.
#[tokio::test]
async fn a_reorg_owes_its_fork_to_a_wallet_whose_locator_block_the_store_lacks() {
    let anchor = Host::anchor_height();
    let mut run = Run::new(false).await;
    let a = run.on_a().await;
    let stray = Host::mined(10, 9);
    run.wallet.write().await.locator = Some(vec![core_hash(&stray[9])]);
    let b = run.host.branch(&a, 6, 5, 2).await;
    assert_eq!(run.host.pinned().tip().hash, b[4].hash(), "B11 has more work than A10");
    let next = moved(&mut run.sub, &b[4], Some(anchor + 6)).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 6]);
    assert!(!run.host.fail().is_tripped());
}

/// B7, the fork's own block, and Y8, forking B at 7, are applied to the scanning wallet. The
/// `Reorg` to Z pays the scanning wallet 7 for Y8. Y8's entry is dropped, and B7's is kept:
/// the truncate to 7 keeps that block.
#[tokio::test]
async fn an_entry_at_the_paid_fork_is_kept() {
    let anchor = Host::anchor_height();
    let mut run = TwoWallets::new(5, 9).await;
    let scanning = run.scanning;
    let b7 = run.b[6..7].to_vec();
    run.apply(&b7, 7, scanning).await;
    let y = run.host.branch(&run.b, 7, 4, 2).await;
    run.apply(&y[..1], 8, scanning).await;
    let z = run.host.branch(&run.b, 9, 3, 3).await;
    let on_b = run.on_b;
    floor_at_8(&run.wallets, &on_b).await;
    let next = moved(&mut run.sub, &z[2], Some(anchor + 9)).await;
    let outcome = run.handle(next).await;
    assert_eq!(outcome.fail, None);
    assert_eq!(outcome.truncated, vec![(false, anchor + 7)]);
    assert_eq!(run.applied_to(7, &b7[0]).await, [scanning]);
    assert!(run.applied_to(8, &y[0]).await.is_empty());
}

/// A wallet on the trait's default `MAX` applied height keeps its locator, A10, after the
/// `Reorg` to the fork at 4 rewinds it: placed by that block, off the chain, at every notice.
/// Three advances on the new branch owe it nothing again: its checkpoint is at the fork.
#[tokio::test]
async fn a_wallet_on_the_max_applied_default_is_rewound_once_by_a_reorg() {
    let anchor = Host::anchor_height();
    let mut run = Run::new(false).await;
    let a = run.on_a().await;
    run.wallet.write().await.max_applied = true;
    let b = run.host.branch(&a, 4, 8, 2).await;
    let next = moved(&mut run.sub, &b[7], Some(anchor + 4)).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 4]);
    let mut on_b = [&a[..4], &b[..]].concat();
    for salt in 10..13 {
        let grown = run.host.branch(&on_b, on_b.len() as u32, 1, salt).await;
        let next = moved(&mut run.sub, &grown[0], None).await;
        run.handle(next).await;
        on_b.push(grown[0]);
    }
    assert_eq!(run.truncates(), [anchor + 4]);
    assert!(!run.host.fail().is_tripped());
}

/// N1: a batch asked for and validated on one branch, and stored once the chain is back on the
/// frontier's, leaves the frontier where it is: the batch doesn't descend from it on the stored
/// chain.
#[tokio::test]
async fn a_batch_off_the_stored_chain_never_raises_the_frontier() {
    let (mut run, y, z) = branches_with_filters_in_flight(false).await;
    let frontier = run.manager.frontier;
    run.receive_filters(&y, &vec![FILTER.to_vec(); y.len()]).await;
    assert_eq!(run.manager.frontier, frontier);
    let next = moved(&mut run.sub, &z[2], None).await;
    run.handle(next).await;
    assert_restarted_on_winner(&run, true).await;
}

async fn branches_with_filters_in_flight(first_batch: bool) -> (Run, Vec<Header>, Vec<Header>) {
    let anchor = Host::anchor_height();
    let fork = anchor + 4;
    let host = Host::new().await;
    let (mut run, a) = if first_batch {
        // The wallet starts above the first pin, with no filter locator or frontier.
        let run = Run::on(host, false, fork).await;
        assert_eq!(run.manager.frontier, None);
        let a = run.host.chain(4, 1).await;
        (run, a)
    } else {
        let a = host.chain(4, 1).await;
        let rows = vec![FILTER.to_vec(); 4];
        host.storage.filters().write().await.store_filters(anchor + 1, rows).await.unwrap();
        let run = Run::on(host, false, fork).await;
        assert_eq!(run.manager.frontier, Some(core_hash(&a[3])));
        (run, a)
    };
    store_filter_headers(&run.host, anchor + 1, fork).await;
    let y = run.host.branch(&a, 4, 2, 2).await;
    store_filter_headers(&run.host, fork + 1, fork + 2).await;
    run.download(fork + 2).await;
    assert_eq!(run.requests().await, [(fork + 1, fork + 2)]);
    let z = run.host.branch(&a, 4, 3, 3).await;
    store_filter_headers(&run.host, fork + 1, fork + 2).await;
    (run, y, z)
}

async fn assert_restarted_on_winner(run: &Run, had_filters: bool) {
    let anchor = Host::anchor_height();
    let fork = anchor + 4;
    assert_eq!(run.manager.progress.stored_height(), fork);
    let (lo, hi, rows) = run.filters().await;
    if had_filters {
        assert_eq!((lo, hi, rows.len()), (Some(anchor + 1), fork, 4));
    } else {
        assert_eq!((lo, rows.len()), (None, 0));
    }
    assert_eq!(run.requests().await, [(fork + 1, fork + 2)]);
}

async fn receive_losing_filters_after_notice(first_batch: bool) -> Run {
    let (mut run, y, z) = branches_with_filters_in_flight(first_batch).await;
    let next = moved(&mut run.sub, &z[2], None).await;
    run.handle(next).await;
    let frontier = run.manager.frontier;
    run.receive_filters(&y, &vec![FILTER.to_vec(); y.len()]).await;
    assert_eq!(run.manager.progress.stored_height(), Host::anchor_height() + 6);
    assert_eq!(run.manager.frontier, frontier);
    run
}

#[tokio::test]
async fn a_tick_rewinds_filters_received_after_the_last_notice() {
    let mut run = receive_losing_filters_after_notice(false).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.tick(&network).await.unwrap();
    assert_restarted_on_winner(&run, true).await;
}

#[tokio::test]
async fn a_failed_pending_cut_is_retried() {
    let mut run = receive_losing_filters_after_notice(false).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(run.manager.tick(&network).await.is_err());
    assert_eq!(run.filters().await.1, Host::anchor_height() + 6);
    assert!(run.truncates().is_empty());

    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    run.manager.tick(&network).await.unwrap();
    assert_restarted_on_winner(&run, true).await;
}

#[tokio::test]
async fn a_failed_notice_leaves_its_pending_cut_for_the_tick() {
    let (mut run, y, z) = branches_with_filters_in_flight(false).await;
    run.receive_filters(&y, &vec![FILTER.to_vec(); y.len()]).await;
    let next = moved(&mut run.sub, &z[2], None).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(run.manager.handle_chain_item(next, &network).await.is_err());
    assert_eq!(run.filters().await.1, Host::anchor_height() + 6);
    assert!(run.truncates().is_empty());

    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    run.manager.tick(&network).await.unwrap();
    assert_restarted_on_winner(&run, true).await;
}

#[tokio::test]
async fn a_first_off_chain_batch_leaves_no_frontier_or_stale_rows() {
    let mut run = receive_losing_filters_after_notice(true).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.tick(&network).await.unwrap();
    assert_restarted_on_winner(&run, false).await;
    assert_eq!(run.manager.frontier, None);
}

/// N4: a `Resync` whose filters' locator is above its pin's tip, the store having moved on,
/// keeps the locator's block as the frontier, not none.
#[tokio::test]
async fn a_locator_above_the_pins_tip_is_the_frontier() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    let filters = host.storage.filters();
    filters.write().await.store_filters(anchor + 1, vec![FILTER.to_vec(); 4]).await.unwrap();
    let (wallet, _) = wallet(false);
    wallet.write().await.synced = anchor + 6;
    let mut manager = manager(&host, &wallet).await;
    let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    let start = resync(&mut sub, ResyncWhy::Start).await;
    let more = host.branch(&a, 4, 2, 1).await;
    filters.write().await.store_filters(anchor + 5, vec![FILTER.to_vec(); 2]).await.unwrap();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    manager.handle_chain_item(start, &network).await.unwrap();
    assert_eq!(manager.frontier, Some(core_hash(&more[1])));
}

#[tokio::test]
async fn a_pending_keep_cut_never_calls_the_wallets() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(4, 1).await;
    let fork = anchor + 4;
    let (mut wallets, ids) = real_wallets(&common, &[3, 1], &[4, 0]).await;
    wallets.get_wallet_info_mut(&ids[0]).unwrap().apply_chain_lock(ChainLock::dummy(fork - 1));
    let before = wallet_state(&wallets, &ids[0]);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let mock = Arc::new(MockNetworkManager::new());
    let network: Arc<dyn NetworkManager> = mock.clone();
    let mut capped = manager.subscription(&network).await.unwrap();
    let y = host.branch(&common, 4, 2, 2).await;
    let losing = [common.clone(), y].concat();
    store_filter_headers(&host, anchor + 1, fork + 2).await;
    manager.start_download(&network).await.unwrap();
    manager
        .handle_sync_event(
            &SyncEvent::FilterHeadersStored {
                start_height: anchor + 1,
                end_height: fork + 2,
                tip_height: fork + 2,
            },
            &network,
        )
        .await
        .unwrap();
    let z = host.branch(&common, 4, 3, 3).await;
    store_filter_headers(&host, fork + 1, fork + 2).await;
    manager.handle_chain_item(moved(&mut sub, &z[2], None).await, &network).await.unwrap();
    for header in &losing {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        let reply = mock.capped_reply(&mut capped, msg).await;
        manager.handle_capped(reply, &network).await.unwrap();
    }
    assert_eq!(manager.progress.stored_height(), fork + 2);
    mock.clear_sent().await;
    manager.tick(&network).await.unwrap();
    assert!(!host.fail().is_tripped());
    assert_eq!(wallet_state(&*wallets.read().await, &ids[0]), before);
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, WalletEvent::ChainTruncated { .. }));
    }
    assert_eq!(host.storage.filters().read().await.filter_start_height().await, None);
    assert!(mock
        .sent_messages()
        .await
        .iter()
        .any(|m| matches!(m, NetworkMessage::GetCFilters(req)
        if req.start_height == anchor + 1 && req.stop_hash == core_hash(&z[1]))));
}

// The filters end two blocks below the common fork. The wallet's floor is on that common chain.
async fn scan_above_kept_rows(notice_first: bool) -> (Run, Vec<Header>) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(4, 1).await;
    host.storage
        .filters()
        .write()
        .await
        .store_filters(anchor + 1, vec![FILTER.to_vec(); 2])
        .await
        .unwrap();
    let mut run = Run::on(host, false, anchor + 2).await;
    run.wallet.write().await.lock_height = anchor + 4;
    let y = run.host.branch(&a, 4, 2, 2).await;
    if !notice_first {
        let notice = moved(&mut run.sub, &y[1], None).await;
        run.handle(notice).await;
    }
    store_filter_headers(&run.host, anchor + 1, anchor + 6).await;
    run.download(anchor + 6).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 6)]);
    let z = run.host.branch(&a, 4, 3, 3).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 6).await;
    if notice_first {
        let notice = moved(&mut run.sub, &z[2], None).await;
        run.handle(notice).await;
    }
    let losing = [&a[2..], &y].concat();
    run.receive_filters(&losing, &vec![FILTER.to_vec(); 4]).await;
    assert_eq!(run.filters().await.1, anchor + 6);
    (run, z)
}

#[tokio::test]
async fn a_pending_cut_folded_into_a_reorg_truncates_wallets_at_the_notice_fork() {
    let anchor = Host::anchor_height();
    let (mut run, z) = scan_above_kept_rows(false).await;
    let notice = moved(&mut run.sub, &z[2], Some(anchor + 4)).await;
    run.handle(notice).await;
    assert_eq!(run.truncates(), [anchor + 4]);
    assert!(!run.host.fail().is_tripped());
    assert_eq!(run.filters().await.1, anchor + 2);
}

#[tokio::test]
async fn a_pending_cut_between_a_chainlock_and_the_fork_never_refuses() {
    let (mut run, _) = scan_above_kept_rows(true).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.tick(&network).await.unwrap();
    assert!(!run.host.fail().is_tripped());
    assert!(run.truncates().is_empty());
    assert_eq!(run.filters().await.1, Host::anchor_height() + 2);
}

#[tokio::test]
async fn a_pending_cut_holds_commits() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    run.wallet.write().await.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    run.host.branch(&a, 6, 6, 2).await;
    store_filter_headers(&run.host, anchor + 7, anchor + 10).await;
    run.receive_filters(&a[2..], &vec![FILTER.to_vec(); 8]).await;
    assert!(run.wallet.read().await.checkpoints.is_empty());
    assert_eq!(run.manager.progress.committed_height(), anchor + 2);
    assert_eq!(run.filters().await.1, anchor + 10);
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.tick(&network).await.unwrap();
    assert_eq!(run.filters().await.0, None);
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
}

#[tokio::test]
async fn an_unplaced_resync_keeps_a_pending_reorg_wallet_fork() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    let z = run.host.branch(&a, 1, 11, 2).await;
    store_filter_headers(&run.host, anchor + 2, anchor + 10).await;
    run.receive_filters(&a[2..], &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.manager.frontier, None);
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let notice = moved(&mut run.sub, &z[10], Some(anchor + 1)).await;
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(run.manager.handle_chain_item(notice, &network).await.is_err());
    assert!(run.truncates().is_empty());
    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    run.host.lag(SubKind::Filters);
    let next = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 1]);
    assert!(run.manager.rewind_pending_cut(&network).await.unwrap().is_none());
}

#[tokio::test]
async fn a_retried_cut_pays_the_wallet_fork_once() {
    let anchor = Host::anchor_height();
    let (mut run, z) = scan_above_kept_rows(false).await;
    let notice = moved(&mut run.sub, &z[2], Some(anchor + 4)).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_storage.read().await.fail_tip.store(true, Ordering::Relaxed);
    assert!(run.manager.handle_chain_item(notice, &network).await.is_err());
    assert_eq!(run.truncates(), [anchor + 4]);
    assert!(run.manager.rewind_pending_cut(&network).await.unwrap().is_some());
    assert_eq!(run.truncates(), [anchor + 4]);
}

#[tokio::test]
async fn a_retried_keep_cut_restores_its_frontier() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let mut run = Run::on(host, false, anchor).await;
    let a = run.host.chain(4, 1).await;
    store_filter_headers(&run.host, anchor + 1, anchor + 4).await;
    run.download(anchor + 4).await;
    run.serve(&a, &vec![FILTER.to_vec(); 4]).await;
    let kept = Some(core_hash(&a[3]));
    assert_eq!(run.manager.frontier, kept);
    let y = run.host.branch(&a, 4, 2, 2).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 6).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 6,
        tip_height: anchor + 6,
    })
    .await;
    run.host.branch(&a, 4, 3, 3).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 6).await;
    run.receive_filters(&y, &vec![FILTER.to_vec(); 2]).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_storage.read().await.fail_tip.store(true, Ordering::Relaxed);
    assert!(run.manager.tick(&network).await.is_err());
    assert_eq!(run.manager.frontier, kept);
    run.manager.tick(&network).await.unwrap();
    assert_eq!(run.manager.frontier, kept);
    assert_eq!(run.filters().await.1, anchor + 4);
}

#[tokio::test]
async fn a_tick_rewind_on_an_empty_store_leaves_no_frontier() {
    let mut run = receive_losing_filters_after_notice(true).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.tick(&network).await.unwrap();
    assert_eq!(run.filters().await.0, None);
    assert_eq!(run.manager.frontier, None);
}

#[tokio::test]
async fn a_first_batch_under_a_deep_reorg_rewinds_wallets_to_the_true_fork() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(2, 1).await;
    let mut run = Run::on(host, false, anchor + 5).await;
    let y = run.host.branch(&common, 2, 5, 2).await;
    {
        let mut wallet = run.wallet.write().await;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
        wallet.locator = Some(vec![core_hash(&y[2]), core_hash(&common[1])]);
    }
    store_filter_headers(&run.host, anchor + 1, anchor + 7).await;
    run.download(anchor + 7).await;
    assert_eq!(run.requests().await, [(anchor + 6, anchor + 7)]);
    let z = run.host.branch(&common, 2, 6, 3).await;
    store_filter_headers(&run.host, anchor + 3, anchor + 7).await;
    run.receive_filters(&y[3..], &vec![FILTER.to_vec(); 2]).await;
    let folded = moved(&mut run.sub, &z[5], None).await;
    run.handle(folded).await;
    assert_eq!(run.truncates(), [anchor + 2]);
    assert_eq!(run.filters().await.0, None);
    assert_eq!(run.wallet.read().await.synced, anchor + 2);
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 7)]);
}

#[tokio::test]
async fn an_applied_block_left_by_a_folded_flip_is_truncated() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(4, 1).await;
    host.storage
        .filters()
        .write()
        .await
        .store_filters(anchor + 1, vec![FILTER.to_vec(); 4])
        .await
        .unwrap();
    store_filter_headers(&host, anchor + 1, anchor + 4).await;
    let mut run = Run::on(host, false, anchor + 4).await;
    let paid = Address::dummy(Network::Regtest, 0);
    run.wallet.write().await.paid = Some(paid.script_pubkey());
    let y = run.host.branch(&common, 4, 2, 2).await;
    let filters = [paying(&y[0], &paid), FILTER.to_vec()];
    store_filter_headers_of(&run.host, anchor + 5, &filters).await;
    run.download(anchor + 6).await;
    let z = run.host.branch(&common, 4, 3, 3).await;
    store_filter_headers_of(&run.host, anchor + 5, &filters).await;
    let events = run.receive_filters(&y, &filters).await;
    assert_eq!(needed(&events), [anchor + 5]);
    assert_eq!(run.manager.frontier, Some(core_hash(&common[3])));

    let on_y = [&common[..], &y[..]].concat();
    run.host.branch(&on_y, 6, 2, 2).await;
    let processed = run.apply_block(&y[0], anchor + 5).await;
    run.event(processed).await;
    assert!(run.manager.applied.lock().await.contains(&(anchor + 5, core_hash(&y[0]), PAYEE, 0)));
    let on_z = [&common[..], &z[..]].concat();
    let win = run.host.branch(&on_z, 7, 2, 3).await;
    let folded = moved(&mut run.sub, &win[1], None).await;
    run.handle(folded).await;
    assert_eq!(run.truncates(), [anchor + 4]);
    assert_eq!(run.filters().await.1, anchor + 4);
    let extension = run.host.branch(&[&on_z[..], &win[..]].concat(), 9, 1, 3).await;
    let next = moved(&mut run.sub, &extension[0], None).await;
    run.handle(next).await;
    assert_eq!(run.truncates(), [anchor + 4]);
}

#[tokio::test]
async fn a_delayed_processed_event_preserves_the_paid_wallet_fork() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    run.wallet.write().await.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    let processed = run.apply_block(&a[9], anchor + 10).await;
    let z = run.host.branch(&a, 9, 2, 2).await;
    store_filter_headers(&run.host, anchor + 10, anchor + 11).await;
    let notice = moved(&mut run.sub, &z[1], Some(anchor + 9)).await;
    run.handle(notice).await;
    assert_eq!(run.truncates(), [anchor + 9]);
    run.event(processed).await;
    assert!(run.manager.applied.lock().await.is_empty(), "the truncate covered this application");

    let winner = [&a[..9], &z].concat();
    run.serve(&winner[2..], &vec![FILTER.to_vec(); 9]).await;
    assert_eq!(run.wallet.read().await.synced, anchor + 11);
    run.wallet.write().await.lock_height = anchor + 11;
    let next = run.host.branch(&winner, 11, 1, 3).await;
    let notice = moved(&mut run.sub, &next[0], None).await;
    run.handle(notice).await;
    assert_eq!(run.truncates(), [anchor + 9]);
    assert!(!run.host.fail().is_tripped());
}

#[tokio::test]
async fn a_seed_before_start_resync_preserves_the_stored_locator_check() {
    let anchor = Host::anchor_height();
    // Preserve the old rows and their real locator as they were at shutdown.
    let old = Host::new().await;
    let a = old.chain(7, 1).await;
    let filters = old.storage.filters();
    filters.write().await.store_filters(anchor + 3, vec![FILTER.to_vec(); 5]).await.unwrap();
    assert_eq!(filters.read().await.locator().await.unwrap(), Some((core_hash(&a[6]), anchor + 7)));

    let host = Host::new().await;
    host.send(&a).await;
    host.branch(&a, 4, 4, 2).await;
    store_filter_headers(&host, anchor + 1, anchor + 8).await;
    let (wallet, calls) = wallet(false);
    {
        let mut wallet = wallet.write().await;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
        wallet.synced = anchor + 2;
        wallet.locator = Some(vec![core_hash(&a[1])]);
    }
    let mut manager = manager(&host, &wallet).await;
    manager.filter_storage.write().await.inner =
        PersistentFilterStorage::new(old.storage.store().clone());
    let mut sub = manager.take_chain_sub().unwrap();
    let start = resync(&mut sub, ResyncWhy::Start).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let _sub_filters = manager.subscription(&network).await.unwrap();
    manager.start_download(&network).await.unwrap();
    assert_eq!(manager.frontier, None);
    assert_eq!(filters.read().await.filter_tip_height().await.unwrap(), anchor + 7);
    manager.handle_chain_item(start, &network).await.unwrap();
    assert_eq!(filters.read().await.filter_tip_height().await.unwrap(), anchor + 4);
    assert_eq!(manager.frontier, Some(core_hash(&a[3])));
    assert!(calls.lock().is_empty());
}

async fn pay_seed_after_folded_notice(during_rewind: bool) -> (Run, Vec<Header>) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(2, 1).await;
    let mut run = Run::on(host, false, anchor + 5).await;
    let y = run.host.branch(&common, 2, 5, 2).await;
    let z = run.host.branch(&common, 2, 6, 3).await;
    let folded = moved(&mut run.sub, &z[5], None).await;
    run.handle(folded).await;
    {
        let mut wallet = run.wallet.write().await;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
        wallet.locator = Some(vec![core_hash(&y[2])]);
    }
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    if during_rewind {
        // BL-1147: with no open check the lagged notice owes the wallet nothing itself, and the
        // seed finds its fork during the rewind.
        run.manager.open_check = None;
        run.manager.set_state(crate::sync::SyncState::Syncing);
        run.host.lag(SubKind::Filters);
        let lag = resync(&mut run.sub, ResyncWhy::Lag).await;
        run.handle(lag).await;
    } else {
        run.download(anchor + 8).await;
    }
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    // Probe the pending rewind before permitting a commit or a wallet truncate.
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(run.manager.rewind_pending_cut(&network).await.is_err(), "the seed owes a rewind");
    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    run.receive_filters(&z[3..], &vec![FILTER.to_vec(); 3]).await;
    assert!(run.wallet.read().await.checkpoints.is_empty());
    assert_eq!(run.manager.progress.committed_height(), anchor + 5);
    run.manager.tick(&network).await.unwrap();
    assert_eq!(run.truncates(), [anchor + 2]);
    assert_eq!(run.wallet.read().await.locator, Some(vec![core_hash(&y[2])]));
    (run, z)
}

async fn check_seed_after_folded_notice(during_rewind: bool) {
    let anchor = Host::anchor_height();
    let (mut run, z) = pay_seed_after_folded_notice(during_rewind).await;
    run.serve(&z, &vec![FILTER.to_vec(); 6]).await;
    assert_eq!(run.wallet.read().await.synced, anchor + 8);
}

#[tokio::test]
async fn a_seed_after_a_folded_notice_holds_the_first_batch() {
    check_seed_after_folded_notice(false).await;
}

#[tokio::test]
async fn a_seed_found_during_a_rewind_keeps_its_wallet_fork() {
    check_seed_after_folded_notice(true).await;
}

/// BL-1147: as [`a_seed_found_during_a_rewind_keeps_its_wallet_fork`], in the open check's
/// generation. The lagged `Resync` is an `Unplaced` cut, and the wallet, its locator on Y, which
/// left the chain at 2, is owed that fork at the notice, once: the debt the seed pays without
/// the open check. It then commits on Z at 8.
#[tokio::test]
async fn a_lagged_unplaced_notice_owes_the_wallet_its_locators_fork_at_the_notice() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let common = host.chain(2, 1).await;
    let mut run = Run::on(host, false, anchor + 5).await;
    let y = run.host.branch(&common, 2, 5, 2).await;
    let z = run.host.branch(&common, 2, 6, 3).await;
    let folded = moved(&mut run.sub, &z[5], None).await;
    run.handle(folded).await;
    {
        let mut wallet = run.wallet.write().await;
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
        wallet.locator = Some(vec![core_hash(&y[2])]);
    }
    store_filter_headers(&run.host, anchor + 1, anchor + 8).await;
    run.manager.set_state(crate::sync::SyncState::Syncing);
    run.host.lag(SubKind::Filters);
    let lag = resync(&mut run.sub, ResyncWhy::Lag).await;
    run.handle(lag).await;
    assert_eq!(run.truncates(), [anchor + 2], "the notice");
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.receive_filters(&z[3..5], &vec![FILTER.to_vec(); 2]).await;
    run.manager.tick(&network).await.unwrap();
    run.serve(&z, &vec![FILTER.to_vec(); 6]).await;
    let wallet = run.wallet.read().await;
    assert_eq!(wallet.synced, anchor + 8);
    assert_eq!(wallet.locator.as_ref().and_then(|loc| loc.first()), Some(&core_hash(&z[5])));
    assert_eq!(wallet.checkpoints, [(anchor + 8, wallet.locator.clone())]);
    assert_eq!(run.truncates(), [anchor + 2]);
    assert!(!run.host.fail().is_tripped());
}

#[tokio::test]
async fn a_paid_seed_fork_is_not_owed_again() {
    let anchor = Host::anchor_height();
    let (mut run, z) = pay_seed_after_folded_notice(false).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    // Probe the pending cut without permitting a second wallet call.
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(
        matches!(run.manager.rewind_pending_cut(&network).await, Ok(None)),
        "the paid cut must be clear"
    );
    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    run.manager.tick(&network).await.unwrap();
    assert_eq!(run.truncates(), [anchor + 2]);
    run.serve(&z, &vec![FILTER.to_vec(); z.len()]).await;
    let wallet = run.wallet.read().await;
    assert_eq!(wallet.synced, anchor + 8);
    assert_eq!(wallet.locator.as_ref().and_then(|loc| loc.first()), Some(&core_hash(&z[5])));
    assert_eq!(wallet.checkpoints, [(anchor + 8, wallet.locator.clone())]);
    assert_eq!(run.truncates(), [anchor + 2]);
}

/// A truncate can leave a wallet's locator above its synced height (DEC-2454): the scan seeds
/// from the locator block's ancestor at that height, and a deeper fork below it truncates the
/// wallets there, once.
#[tokio::test]
async fn start_reseeds_a_locator_above_its_height_from_its_ancestor_on_a_deeper_fork() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(7, 1).await;
    host.branch(&a, 2, 6, 2).await;
    store_filter_headers(&host, anchor + 1, anchor + 8).await;
    let (wallet, calls) = wallet(false);
    {
        let mut wallet = wallet.write().await;
        wallet.synced = anchor + 5;
        wallet.locator = Some(vec![core_hash(&a[6])]);
        wallet.paid = Some(Address::dummy(Network::Regtest, 0).script_pubkey());
    }
    let mut manager = manager(&host, &wallet).await;
    let mut sub = manager.take_chain_sub().unwrap();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let _sub_filters = manager.subscription(&network).await.unwrap();
    manager.start_download(&network).await.unwrap();
    let start = resync(&mut sub, ResyncWhy::Start).await;
    manager.handle_chain_item(start, &network).await.unwrap();
    assert_eq!(*calls.lock(), [anchor + 2], "the seed's ancestor at +5 left the chain at +2");
    assert_eq!(wallet.read().await.synced, anchor + 2);
    assert!(matches!(manager.rewind_pending_cut(&network).await, Ok(None)), "the fork is paid");
    assert_eq!(*calls.lock(), [anchor + 2]);
}

#[tokio::test]
async fn a_pending_cut_holds_a_batch_without_scanning_wallets() {
    let anchor = Host::anchor_height();
    let (mut run, a) = Run::syncing(false).await;
    assert!(run.wallet.read().await.wallets_behind(anchor + 10).is_empty());
    run.host.branch(&a, 6, 6, 2).await;
    store_filter_headers(&run.host, anchor + 7, anchor + 10).await;
    run.receive_filters(&a[2..], &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.manager.progress.committed_height(), anchor + 2);
    assert!(run.manager.active_batches.contains_key(&(anchor + 3)));
}

#[tokio::test]
async fn a_tick_with_an_older_pin_keeps_an_active_applied_block() {
    let anchor = Host::anchor_height();
    let (mut run, y, z) = branches_with_filters_in_flight(false).await;
    let notice = moved(&mut run.sub, &z[2], None).await;
    run.handle(notice).await;
    run.receive_filters(&y, &vec![FILTER.to_vec(); 2]).await;
    let common = Host::mined(4, 1);
    let on_y = [&common[..], &y[..]].concat();
    run.host.branch(&on_y, 6, 2, 2).await;
    let processed = run.apply_block(&y[0], anchor + 5).await;
    run.event(processed).await;
    assert!(run.manager.applied.lock().await.contains(&(anchor + 5, core_hash(&y[0]), PAYEE, 0)));
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    assert!(run.manager.rewind_pending_cut(&network).await.unwrap().is_some());
    assert!(run.truncates().is_empty());
    assert!(!run.host.fail().is_tripped());
}

/// The payee of [`ReorgWallet::paid`] in the BL-1116 runs.
fn payee() -> Address {
    Address::dummy(Network::Regtest, 0)
}

/// [`FILTER`] at each of `headers`, but a payment to [`payee`] at `paid`.
fn filters_paying_at(headers: &[Header], paid: Option<usize>) -> Vec<Vec<u8>> {
    let to = payee();
    let pays = |i| paid == Some(i);
    headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            if pays(i) {
                paying(h, &to)
            } else {
                FILTER.to_vec()
            }
        })
        .collect()
}

/// Ten headers `a` above the anchor with filter headers over `a_filters`, the paying wallet
/// synced to the second, and the manager `Syncing`: it has asked for the filters above.
async fn syncing_paid(a_paid: Option<usize>) -> (Run, Vec<Header>, Vec<Vec<u8>>) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let a_filters = filters_paying_at(&a, a_paid);
    store_filter_headers_of(&host, anchor + 1, &a_filters).await;
    let mut run = Run::on(host, false, anchor + 2).await;
    run.wallet.write().await.paid = Some(payee().script_pubkey());
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.start_download(&network).await.unwrap();
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    (run, a, a_filters)
}

impl Run {
    /// The filter of each of `headers` arrives; a message's error is left to the assertions.
    async fn deliver(&mut self, headers: &[Header], filters: &[Vec<u8>]) -> Vec<SyncEvent> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        let peer = crate::test_utils::test_socket_address(1);
        let mut events = Vec::new();
        for (header, filter) in headers.iter().zip(filters) {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: filter.clone(),
            });
            let handled =
                self.manager.answer(crate::network::PeerRef::mock(peer, 1), msg, &network).await;
            events.extend(handled.unwrap_or_default());
        }
        events
    }

    /// The filter-header manager's rewind: truncates the filter headers at `fork`.
    async fn truncate_filter_headers(&self, fork: u32) {
        let storage = self.host.storage.filter_headers();
        storage.write().await.truncate_above(fork).await.unwrap();
    }

    async fn tick(&mut self) -> Vec<SyncEvent> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.tick(&network).await.unwrap()
    }

    fn pending_starts(&self) -> Vec<u32> {
        self.manager.pending_batches.iter().map(|b| b.start_height()).collect()
    }

    /// The `GetCFilters` sent since the last call, as `(start, stop hash)`.
    async fn requested_stops(&self) -> Vec<(u32, BlockHash)> {
        let mut out = Vec::new();
        for msg in self.mock.sent_messages().await {
            if let NetworkMessage::GetCFilters(get) = msg {
                out.push((get.start_height, get.stop_hash));
            }
        }
        self.mock.clear_sent().await;
        out
    }
}

/// BL-1116, in the traced order: the filters manager restarts on the reorg to `c` with `c`'s
/// filter headers stored, the filter-header manager then truncates them at the fork, and the
/// batch completes before they are stored again. The batch waits for them, unasked again, and
/// is then stored and matched, and the store moves past it.
#[tokio::test]
async fn a_batch_completed_under_a_filter_header_truncate_waits_and_is_stored() {
    let anchor = Host::anchor_height();
    let (mut run, a, _) = syncing_paid(None).await;
    let c = run.host.branch(&a, 4, 8, 2).await;
    let c_filters = filters_paying_at(&c, Some(3));
    store_filter_headers_of(&run.host, anchor + 5, &c_filters).await;
    let reorg = moved(&mut run.sub, &c[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 12)]);

    run.truncate_filter_headers(anchor + 4).await;
    let served = [vec![FILTER.to_vec(); 2], c_filters.clone()].concat();
    run.deliver(&[&a[2..4], &c[..]].concat(), &served).await;
    assert_eq!(run.pending_starts(), [anchor + 3], "the batch waits");
    assert_eq!(run.filters().await.0, None);

    store_filter_headers_of(&run.host, anchor + 5, &c_filters).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    })
    .await;
    let events = run.tick().await;
    let (lo, hi, rows) = run.filters().await;
    assert_eq!((lo, hi), (Some(anchor + 3), anchor + 12));
    assert_eq!(rows, served);
    assert_eq!(run.manager.next_batch_to_store, anchor + 13);
    assert_eq!(needed(&events), [anchor + 8]);
    assert_eq!(run.requests().await, []);
}

/// BL-1116 (a): a batch waiting on filter headers the reorg truncated is cleared by the filters
/// manager's rewind, whatever the new branch's length; the download then follows the new
/// branch's filter headers. The chain host only reorgs onto more work at a fixed difficulty, so
/// the new branch here is longer than the batch.
#[tokio::test]
async fn a_waiting_batch_is_cleared_by_the_rewind() {
    let anchor = Host::anchor_height();
    let (mut run, a, a_filters) = syncing_paid(None).await;
    let c = run.host.branch(&a, 4, 8, 2).await;
    run.truncate_filter_headers(anchor + 4).await;
    run.deliver(&a[2..], &a_filters[2..]).await;
    assert_eq!(run.pending_starts(), [anchor + 3], "the batch waits");

    let reorg = moved(&mut run.sub, &c[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    assert!(run.pending_starts().is_empty());
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 4)]);

    store_filter_headers(&run.host, anchor + 5, anchor + 12).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    })
    .await;
    assert_eq!(run.requests().await, [(anchor + 5, anchor + 12)]);
    run.deliver(&a[2..4], &a_filters[2..4]).await;
    run.deliver(&c, &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.filters().await.1, anchor + 12);
    assert_eq!(run.manager.next_batch_to_store, anchor + 13);
}

/// BL-1116 (a): a rewind taken while the filter headers still reach above the new branch's
/// tip, as an old branch longer than the new one leaves them, asks only up to that tip.
#[tokio::test]
async fn a_rewind_below_stale_filter_headers_asks_up_to_the_new_tip() {
    let anchor = Host::anchor_height();
    let (mut run, a, _) = syncing_paid(None).await;
    let c = run.host.branch(&a, 4, 8, 2).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 20).await;
    let reorg = moved(&mut run.sub, &c[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 12)]);

    run.truncate_filter_headers(anchor + 4).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 12).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    })
    .await;
    run.deliver(&[&a[2..4], &c[..]].concat(), &vec![FILTER.to_vec(); 10]).await;
    assert_eq!(run.filters().await.1, anchor + 12);
    assert_eq!(run.manager.next_batch_to_store, anchor + 13);
}

/// BL-1116 (b): a batch of the abandoned branch's filters, completed after the filter-header
/// manager stored the new branch's, fails verification: it is never stored or matched, and
/// its range is asked for again on the new branch, whose filters are then stored and matched.
#[tokio::test(start_paused = true)]
async fn an_abandoned_branch_batch_is_asked_for_again_on_the_new_branch() {
    let anchor = Host::anchor_height();
    let (mut run, a, a_filters) = syncing_paid(Some(5)).await;
    let c = run.host.branch(&a, 4, 8, 2).await;
    let c_filters = filters_paying_at(&c, Some(3));
    run.truncate_filter_headers(anchor + 4).await;
    store_filter_headers_of(&run.host, anchor + 5, &c_filters).await;

    let events = run.deliver(&a[2..], &a_filters[2..]).await;
    assert!(needed(&events).is_empty(), "never matched");
    assert_eq!(run.filters().await.0, None, "never stored");
    assert!(run.pending_starts().is_empty());

    run.mock.expire_after(Duration::from_secs(31)).await;
    run.tick().await;
    assert_eq!(run.requested_stops().await, [(anchor + 3, core_hash(&c[5]))]);
    let served = [a_filters[2..4].to_vec(), c_filters[..6].to_vec()].concat();
    let events = run.deliver(&[&a[2..4], &c[..6]].concat(), &served).await;
    let (lo, hi, rows) = run.filters().await;
    assert_eq!((lo, hi), (Some(anchor + 3), anchor + 10));
    assert_eq!(rows, served);
    assert_eq!(needed(&events), [anchor + 8]);
    assert_eq!(run.manager.next_batch_to_store, anchor + 11);
}

/// BL-1116 (c): a peer's filters that never match the stored filter headers are asked for
/// again three times, then wait for the next filter headers, which allow three more.
#[tokio::test(start_paused = true)]
async fn bad_filters_are_asked_for_again_a_bounded_number_of_times() {
    let anchor = Host::anchor_height();
    let (mut run, a, a_filters) = syncing_paid(None).await;
    let bad = vec![vec![9]; 8];
    for _ in 0..3 {
        run.deliver(&a[2..], &bad).await;
        run.mock.expire_after(Duration::from_secs(31)).await;
        run.tick().await;
        assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    }
    run.deliver(&a[2..], &bad).await;
    for _ in 0..2 {
        run.mock.expire_after(Duration::from_secs(31)).await;
        run.tick().await;
        assert_eq!(run.requests().await, [], "parked");
    }
    assert_eq!(run.filters().await.0, None);

    let filter_headers = SyncEvent::FilterHeadersStored {
        start_height: anchor + 10,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    };
    run.event(filter_headers.clone()).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    for _ in 0..3 {
        run.deliver(&a[2..], &bad).await;
        run.mock.expire_after(Duration::from_secs(31)).await;
        run.tick().await;
        assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)], "asked again");
    }
    run.deliver(&a[2..], &bad).await;
    run.mock.expire_after(Duration::from_secs(31)).await;
    run.tick().await;
    assert_eq!(run.requests().await, [], "parked again");

    run.event(filter_headers).await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    run.deliver(&a[2..], &a_filters[2..]).await;
    assert_eq!(run.filters().await.1, anchor + 10);
    assert_eq!(run.manager.next_batch_to_store, anchor + 11);
}

impl Run {
    /// The manager's answer to the filter of `header`.
    async fn deliver_one(&mut self, header: &Header, filter: &[u8]) -> SyncResult<Vec<SyncEvent>> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        let peer = crate::test_utils::test_socket_address(1);
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.to_vec(),
        });
        self.manager.answer(crate::network::PeerRef::mock(peer, 1), msg, &network).await
    }

    async fn fail_store_at(&self, start: u32) {
        self.manager.filter_storage.read().await.fail_store_at.store(start, Ordering::Relaxed);
    }
}

fn is_store_error(result: &SyncResult<Vec<SyncEvent>>) -> bool {
    matches!(result, Err(SyncError::Storage(StorageError::WriteFailed(_))))
}

/// BL-1116 r1: a filter write that fails is returned as the error, not taken for bad filters,
/// and the range is asked for again. A write that keeps failing is asked for three times, then
/// parked: no tick returns an error. The next filter headers ask again, and the filters are
/// stored once the write works.
#[tokio::test(start_paused = true)]
async fn a_failed_filter_write_is_returned_and_its_range_asked_for_again() {
    let anchor = Host::anchor_height();
    let (mut run, a, a_filters) = syncing_paid(None).await;
    run.fail_store_at(0).await;
    for ask in 0..4 {
        run.deliver(&a[2..9], &a_filters[2..9]).await;
        let last = run.deliver_one(&a[9], &a_filters[9]).await;
        assert!(is_store_error(&last), "{last:?}");
        assert!(run.pending_starts().is_empty());
        run.mock.expire_after(Duration::from_secs(31)).await;
        run.tick().await;
        let asked = if ask < 3 {
            vec![(anchor + 3, anchor + 10)]
        } else {
            vec![]
        };
        assert_eq!(run.requests().await, asked);
    }
    run.mock.expire_after(Duration::from_secs(31)).await;
    run.tick().await;
    assert_eq!(run.requests().await, [], "parked");
    assert_eq!(run.filters().await.0, None);

    run.fail_store_at(u32::MAX).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 10,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    })
    .await;
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    run.deliver(&a[2..], &a_filters[2..]).await;
    assert_eq!(run.filters().await.1, anchor + 10);
    assert_eq!(run.manager.next_batch_to_store, anchor + 11);
}

/// BL-1116 r1: when a batch is stored and the next one's write fails in the same call, the
/// stored batch's `FiltersStored` is returned, and the failed batch stays pending; the next
/// call returns its error and asks for its range again.
#[tokio::test(start_paused = true)]
async fn a_failed_write_after_a_stored_batch_keeps_its_events_and_the_next_call_reports_it() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(1010, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 1010).await;
    let mut run = Run::on(host, false, anchor + 2).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.start_download(&network).await.unwrap();
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 1002), (anchor + 1003, anchor + 1010)]);
    run.fail_store_at(anchor + 1003).await;
    run.deliver(&a[1002..], &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.pending_starts(), [anchor + 1003]);

    run.deliver(&a[2..1001], &vec![FILTER.to_vec(); 999]).await;
    let last = run.deliver_one(&a[1001], &FILTER).await;
    let stored = |e: &SyncEvent| {
        matches!(e, SyncEvent::FiltersStored { start_height, end_height }
            if (*start_height, *end_height) == (anchor + 3, anchor + 1002))
    };
    assert!(last.as_ref().is_ok_and(|events| events.iter().any(stored)), "{last:?}");
    assert_eq!(run.pending_starts(), [anchor + 1003], "kept for the next call");
    assert_eq!(run.manager.next_batch_to_store, anchor + 1003);
    assert_eq!(run.filters().await.1, anchor + 1002);

    let ticked = run.manager.tick(&network).await;
    assert!(is_store_error(&ticked), "{ticked:?}");
    assert!(run.pending_starts().is_empty());
    run.fail_store_at(u32::MAX).await;
    run.mock.expire_after(Duration::from_secs(31)).await;
    run.tick().await;
    assert_eq!(run.requests().await, [(anchor + 1003, anchor + 1010)]);
    run.deliver(&a[1002..], &vec![FILTER.to_vec(); 8]).await;
    assert_eq!(run.filters().await.1, anchor + 1010);
    assert_eq!(run.manager.next_batch_to_store, anchor + 1011);
}

/// BL-1116 r1: a batch completed by a filter found by height leaves the old ask's hash of that
/// height behind. When the batch fails and is asked for again, that old-branch filter arriving
/// late is not taken into the new ask, whose filters are then stored.
#[tokio::test(start_paused = true)]
async fn a_late_old_branch_filter_is_not_taken_into_the_batch_asked_for_again() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let mut a_filters = filters_paying_at(&a, Some(5));
    a_filters[9] = vec![9];
    store_filter_headers_of(&host, anchor + 1, &a_filters).await;
    let mut run = Run::on(host, false, anchor + 2).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.start_download(&network).await.unwrap();
    assert_eq!(run.requests().await, [(anchor + 3, anchor + 10)]);
    let c = run.host.branch(&a, 4, 8, 2).await;
    run.truncate_filter_headers(anchor + 4).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 12).await;

    run.deliver(&a[2..9], &a_filters[2..9]).await;
    run.deliver(&c[5..6], &[FILTER.to_vec()]).await;
    assert_eq!(run.filters().await.0, None, "the mixed batch fails");
    run.mock.expire_after(Duration::from_secs(31)).await;
    run.tick().await;
    assert_eq!(run.requested_stops().await, [(anchor + 3, core_hash(&c[5]))]);

    let late = run.deliver_one(&a[9], &a_filters[9]).await;
    assert!(late.as_ref().is_ok_and(Vec::is_empty), "{late:?}");
    let served = vec![FILTER.to_vec(); 8];
    run.deliver(&[&a[2..4], &c[..6]].concat(), &served).await;
    let (lo, hi, rows) = run.filters().await;
    assert_eq!((lo, hi), (Some(anchor + 3), anchor + 10));
    assert_eq!(rows, served);
    assert_eq!(run.manager.next_batch_to_store, anchor + 11);
}

/// The pack a Reanchor for a wallet born at [`BIRTH`] lowers the 20000 anchor to.
const LOW: u32 = 10000;

/// A birth above [`LOW`], below the anchor.
const BIRTH: u32 = LOW + 5;

impl Run {
    /// `on`, the wallets born at [`BIRTH`].
    async fn born(host: Host, synced: u32) -> Run {
        let run = Self::on(host, false, synced).await;
        run.wallet.write().await.birth = BIRTH;
        run
    }

    /// The download started: the Reanchor's events.
    async fn post(&mut self) -> Vec<SyncEvent> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.start_download(&network).await.unwrap()
    }

    /// The `Generation` resync of the lowered chain, handled.
    async fn lowered(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let next = resync(&mut self.sub, ResyncWhy::Generation).await;
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        self.manager.handle_chain_item(next, &network).await
    }

    /// Ten headers on [`LOW`] with their filter headers, and the event that names them.
    async fn on_low(&mut self) -> Vec<Header> {
        let low = self.host.chain_at(LOW, 10, 3).await;
        store_filter_headers(&self.host, LOW + 1, LOW + 10).await;
        self.event(SyncEvent::FilterHeadersStored {
            start_height: LOW + 1,
            end_height: LOW + 10,
            tip_height: LOW + 10,
        })
        .await;
        low
    }
}

fn reanchored(events: &[SyncEvent]) -> bool {
    matches!(
        events,
        [SyncEvent::Reanchored {
            from_height: 20000,
            to_height: LOW,
        }]
    )
}

/// DEC-2513 (2), §3.3: a wallet born below the anchor posts one Reanchor; the lowered
/// chain's resync and filter headers restart the scan at the birth, with no second post.
#[tokio::test]
async fn reanchor_emits_one_reanchored_event() {
    let mut run = Run::born(Host::new().await, 0).await;
    let events = run.post().await;
    assert!(reanchored(&events), "{events:?}");
    assert_eq!(run.requests().await, []);
    assert_eq!(run.manager.state(), crate::sync::SyncState::WaitForEvents);
    assert!(run.lowered().await.unwrap().is_empty());
    run.on_low().await;
    assert_eq!(run.requests().await, [(BIRTH, LOW + 10)]);
    assert!(run.truncates().is_empty());
    assert!(!run.host.fail().is_tripped());
}

/// DEC-2394, R-5: the Reanchor cuts no wallet and no filter, as the reset deleted the filters
/// locator. With the locator kept, the resync would cut the filters at the new floor, which the
/// failing filter store shows; the wallet asserts guard against a wallet call in the Reanchor or
/// its rewind. The wallet is synced below the old anchor, so the Reanchor is posted (DEC-2520).
#[tokio::test]
async fn reanchor_truncates_no_wallet() {
    let mut run = Run::born(Host::new().await, 0).await;
    run.on_a().await;
    assert!(run.manager.filter_storage.read().await.locator().await.unwrap().is_some());
    run.wallet.write().await.synced = BIRTH;
    assert!(reanchored(&run.post().await));
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let resynced = run.lowered().await;
    assert!(resynced.is_ok(), "a filter cut: {resynced:?}");
    assert!(run.truncates().is_empty(), "{:?}", run.truncates());
    assert_eq!(run.wallet.read().await.synced, BIRTH);
    assert!(!run.host.fail().is_tripped());
}

/// Each tracing message with `needle`, logged on this thread while the guard lives.
fn capture_logs(
    needle: &'static str,
) -> (Arc<Mutex<Vec<String>>>, tracing::subscriber::DefaultGuard) {
    use std::fmt::Write as _;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    struct Capture(Arc<Mutex<Vec<String>>>, &'static str);
    struct Msg(String);
    impl Visit for Msg {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                let _ = write!(self.0, "{value:?}");
            }
        }
    }
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut msg = Msg(String::new());
            event.record(&mut msg);
            if msg.0.contains(self.1) {
                self.0.lock().push(msg.0);
            }
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    // As dash-p2p's capture (BL-479): no callsite stays cached as never interested.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    let guard = tracing::subscriber::set_default(Capture(Arc::clone(&lines), needle));
    tracing::callsite::rebuild_interest_cache();
    (lines, guard)
}

/// BL-1123: a wallet born below the anchor and synced past it, or to one below it, is rewound to
/// its birth before the store holds the lower anchor, so that a restart in between finds the gap
/// again; the lowered chain's scan starts at its birth.
#[tokio::test]
async fn a_wallet_synced_past_the_anchor_is_rewound_before_the_anchor_is_lowered() {
    let anchor = Host::anchor_height();
    for synced in [anchor - 1, anchor + 10] {
        let mut run = Run::born(Host::new().await, synced).await;
        let (logs, _guard) = capture_logs("will never be scanned");
        let at_reset = Arc::new(Mutex::new(None));
        let (seen, truncates) = (Arc::clone(&at_reset), Arc::clone(&run.truncates));
        run.host.storage.store().store().interleave(Point::ResetCommitted, move |_| {
            *seen.lock() = Some(truncates.lock().clone());
        });
        let events = run.post().await;
        assert!(reanchored(&events), "synced {synced}: {events:?}");
        assert_eq!(*at_reset.lock(), Some(vec![BIRTH - 1]), "synced {synced}");
        assert!(run.lowered().await.unwrap().is_empty());
        run.on_low().await;
        assert_eq!(run.requests().await, [(BIRTH, LOW + 10)], "synced {synced}");
        assert!(logs.lock().is_empty(), "synced {synced}: {:?}", logs.lock());
        assert!(!run.host.fail().is_tripped());
    }
}

/// DEC-2520 (2), review M-1: a wallet that can't be rewound keeps its gap, so the anchor is not
/// lowered for it, and the "never scanned" warning comes once for its birth and anchor.
#[tokio::test]
async fn a_wallet_that_cannot_be_rewound_posts_no_reanchor_and_is_warned() {
    let anchor = Host::anchor_height();
    let mut run = Run::born(Host::new().await, anchor + 10).await;
    run.wallet.write().await.refuse = true;
    let (logs, _guard) = capture_logs("will never be scanned");
    for _ in 0..2 {
        let events = run.post().await;
        assert!(!events.iter().any(|e| matches!(e, SyncEvent::Reanchored { .. })), "{events:?}");
    }
    let start = run.manager.header_storage.read().await.get_start_height().await;
    assert_eq!(start, Some(anchor));
    assert_eq!(run.wallet.read().await.synced, anchor + 10);
    let expected = format!("heights {BIRTH}..{} will never be scanned", anchor - 1);
    let logs = logs.lock().clone();
    assert!(matches!(&logs[..], [line] if line.contains(&expected)), "{logs:?}");
    assert!(!run.host.fail().is_tripped());
}

/// DEC-2520 (2): a wallet born below the anchor whose scan reaches below it, new or synced below
/// it, still posts the Reanchor, with no warning.
#[tokio::test]
async fn a_new_wallet_born_below_the_anchor_still_posts_the_reanchor() {
    let anchor = Host::anchor_height();
    for synced in [0, anchor - 2] {
        let mut run = Run::born(Host::new().await, synced).await;
        let (logs, _guard) = capture_logs("will never be scanned");
        let events = run.post().await;
        assert!(reanchored(&events), "synced {synced}: {events:?}");
        assert!(logs.lock().is_empty(), "synced {synced}: {:?}", logs.lock());
    }
}

/// Two real wallets on a chain anchored above [`LOW`]: `old`, synced to ten above the anchor and
/// born at `old_birth`, and one imported next, born at `import`. The anchor is lowered for the
/// one born below it, and the payment below the old anchor to the last wallet of the two, or to
/// `old` if `pays_old`, is found. A birth of 0 is below [`LOW`], where the scan then starts.
async fn payment_after_reanchor(old_birth: u32, import: Option<u32>, pays_old: bool, stored: bool) {
    let host = Host::new().await;
    let anchor = Host::anchor_height();
    let high = host.chain(10, 1).await;
    if stored {
        store_filter_headers(&host, anchor + 1, anchor + 10).await;
        host.storage
            .filters()
            .write()
            .await
            .store_filters(anchor + 1, vec![FILTER.to_vec(); 10])
            .await
            .unwrap();
    }
    let mut wallets = Wallets::new(Network::Testnet);
    let default = WalletAccountCreationOptions::Default;
    let old =
        wallets.create_wallet_from_mnemonic(MNEMONICS[0], old_birth, default.clone()).unwrap();
    wallets.update_wallet_synced_checkpoint(&old, anchor + 10, vec![core_hash(&high[9])]);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();

    let (payee, events) = match import {
        Some(birth) => {
            let new = wallets
                .write()
                .await
                .create_wallet_from_mnemonic(MNEMONICS[1], birth, default)
                .unwrap();
            let payee = if pays_old {
                old
            } else {
                new
            };
            (payee, manager.tick(&network).await.unwrap())
        }
        None => (old, manager.start_download(&network).await.unwrap()),
    };
    assert!(reanchored(&events), "the anchor must be lowered: {events:?}");
    let gap = old_birth < anchor;
    let birth = import.into_iter().chain(gap.then_some(old_birth)).min().unwrap().max(LOW);
    let old_synced = wallets.read().await.wallet_synced_height(&old);
    assert_eq!(
        old_synced,
        if gap {
            old_birth.saturating_sub(1)
        } else {
            anchor + 10
        }
    );
    let generation = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(generation, &network).await.unwrap();
    let low = host.chain_at(LOW, 10, 3).await;
    let advanced = moved(&mut sub, &low[9], None).await;
    manager.handle_chain_item(advanced, &network).await.unwrap();

    let block = paying_block(&*wallets.read().await, &payee, &low[7], 123_456);
    let low = [&[Host::pack_header(LOW)], &low[..]].concat();
    let mut filters = vec![FILTER.to_vec(); 11];
    filters[8] = BlockFilter::dummy(&block).content;
    store_filter_headers_of(&host, LOW, &filters).await;
    let headers = SyncEvent::FilterHeadersStored {
        start_height: LOW,
        end_height: LOW + 10,
        tip_height: LOW + 10,
    };
    let mut events = manager.handle_sync_event(&headers, &network).await.unwrap();
    assert_eq!(manager.next_batch_to_store, birth);
    for (header, filter) in low.iter().zip(&filters).skip((birth - LOW) as usize) {
        let peer = PeerRef::mock(test_socket_address(1), 1);
        let msg = filter_message(header, filter);
        events.extend(manager.answer(peer, msg, &network).await.unwrap());
    }
    events.extend(manager.tick(&network).await.unwrap());
    assert_eq!(needed(&events), [LOW + 8], "payment block missing with stored={stored}");
    let processed = apply_txs_for_filters(
        &host,
        Arc::clone(&wallets),
        manager.applied.clone(),
        &low[8],
        block.txdata,
        LOW + 8,
        payee,
    )
    .await;
    manager.handle_sync_event(&processed, &network).await.unwrap();
    let wallets = wallets.read().await;
    let state = wallet_state(&wallets, &payee);
    assert_eq!((state.balance, state.synced_height), (123_456, LOW + 10));
    if !gap {
        assert_eq!(wallets.wallet_synced_height(&old), anchor + 10, "born at the anchor");
    }
    assert!(!host.fail().is_tripped());
}

#[tokio::test]
async fn a_wallet_imported_with_a_birth_below_the_anchor_is_paid() {
    for stored in [false, true] {
        payment_after_reanchor(Host::anchor_height(), Some(BIRTH), false, stored).await;
    }
}

/// BL-1123: the wallet had synced from the anchor, with the range from its birth never scanned.
#[tokio::test]
async fn a_synced_wallet_is_paid_between_its_birth_and_the_anchor() {
    for stored in [false, true] {
        payment_after_reanchor(BIRTH, None, true, stored).await;
    }
}

/// S6c-B r2 m-1: a wallet imported beside one with a gap, with a birth above or below it.
#[tokio::test]
async fn a_wallet_imported_beside_one_with_a_gap_is_paid_as_it_is() {
    for import in [BIRTH - 2, BIRTH + 2] {
        for pays_old in [false, true] {
            payment_after_reanchor(BIRTH, Some(import), pays_old, false).await;
        }
    }
}

/// BL-1317: a birth of 0 places no anchor without a sync floor, and does not stop the lowering for
/// the wallet beside it that was born below the anchor. Both are then scanned from the lower one.
#[tokio::test]
async fn a_wallet_beside_one_born_at_0_is_paid_below_the_anchor() {
    for pays_old in [false, true] {
        payment_after_reanchor(0, Some(BIRTH), pays_old, false).await;
    }
}

/// BL-1317: with no birth but 0, or none below the anchor beside it, the anchor stays.
#[tokio::test]
async fn a_birth_of_0_alone_lowers_no_anchor() {
    let anchor = Host::anchor_height();
    for beside in [None, Some(anchor), Some(anchor + 5)] {
        let host = Host::new().await;
        let mut wallets = Wallets::new(Network::Testnet);
        for (birth, mnemonic) in [Some(0), beside].into_iter().flatten().zip(MNEMONICS) {
            let default = WalletAccountCreationOptions::Default;
            wallets.create_wallet_from_mnemonic(mnemonic, birth, default).unwrap();
        }
        let (mut manager, _sub, _wallets) = real_run(&host, wallets).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let events = manager.start_download(&network).await.unwrap();
        assert!(!reanchored(&events), "{beside:?}: {events:?}");
        let start = manager.header_storage.read().await.get_start_height().await;
        assert_eq!(start, Some(anchor), "{beside:?}");
        assert!(!host.fail().is_tripped());
    }
}

/// BL-1116's state goes at the rewind that posts the Reanchor, a `Lag` rewind here: the post
/// comes only from an idle `start_download`, so no Reanchor code clears it (review M-5). A
/// parked range, or a pending batch, of the old chain is gone; its filters, arriving late, are
/// stored nowhere; a wallet born below the anchor, new, is scanned from its birth.
#[tokio::test(start_paused = true)]
async fn a_reanchor_posted_from_a_rewind_leaves_no_parked_or_pending_batch_of_the_old_chain() {
    let anchor = Host::anchor_height();
    for parked in [true, false] {
        let (mut run, a, a_filters) = syncing_paid(None).await;
        if parked {
            for _ in 0..4 {
                run.deliver(&a[2..], &vec![vec![9]; 8]).await;
                run.mock.expire_after(Duration::from_secs(31)).await;
                run.tick().await;
            }
            assert_eq!(run.requests().await.len(), 3, "parked after three asks");
        } else {
            run.truncate_filter_headers(anchor + 4).await;
            run.deliver(&a[2..], &a_filters[2..]).await;
            assert_eq!(run.pending_starts(), [anchor + 3], "the batch waits");
        }
        assert!(!run.manager.is_idle(), "parked: {parked}");

        {
            let mut wallet = run.wallet.write().await;
            (wallet.birth, wallet.synced) = (BIRTH, 0);
        }
        run.host.lag(SubKind::Filters);
        let lag = resync(&mut run.sub, ResyncWhy::Lag).await;
        let network: Arc<dyn NetworkManager> = run.mock.clone();
        let events = run.manager.handle_chain_item(lag, &network).await.unwrap();
        assert!(reanchored(&events), "{events:?}");
        assert!(run.lowered().await.unwrap().is_empty());
        assert!(run.manager.is_idle(), "parked: {parked}");
        run.deliver(&a[2..], &a_filters[2..]).await;
        run.mock.expire_after(Duration::from_secs(31)).await;
        run.tick().await;
        assert_eq!(run.filters().await.0, None, "parked: {parked}");
        run.requests().await;
        run.on_low().await;
        assert_eq!(run.requests().await, [(BIRTH, LOW + 10)], "parked: {parked}");
    }
}

/// §3.5: a wallet cut owed before the Reanchor is paid at the rewind of its resync; the reset
/// touches no wallet. A wallet with nothing committed posts the Reanchor (DEC-2520).
#[tokio::test]
async fn a_wallet_cut_owed_before_a_reanchor_is_still_paid() {
    let anchor = Host::anchor_height();
    let mut run = Run::born(Host::new().await, 0).await;
    let a = run.on_a().await;
    let b = run.host.branch(&a, 4, 8, 2).await;
    let reorg = moved(&mut run.sub, &b[7], Some(anchor + 4)).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    assert!(run.manager.handle_chain_item(reorg, &network).await.is_err());
    run.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    assert!(run.truncates().is_empty(), "owed");
    run.wallet.write().await.synced = 0;
    assert!(reanchored(&run.post().await));
    assert!(run.truncates().is_empty(), "the Reanchor cuts no wallet");
    run.lowered().await.unwrap();
    assert_eq!(run.truncates(), [anchor + 4]);
    assert!(!run.host.fail().is_tripped());
}

impl Run {
    /// A late `FilterHeadersStored` of the old branch, to `tip`; then `n` headers on `base`'s
    /// first `keep`, with no filter header, and a tick: the requests the two leave.
    async fn late_event_then_grow(
        &mut self,
        tip: u32,
        base: &[Header],
        keep: u32,
        n: u32,
    ) -> Vec<(u32, u32)> {
        self.event(SyncEvent::FilterHeadersStored {
            start_height: tip,
            end_height: tip,
            tip_height: tip,
        })
        .await;
        self.host.branch(base, keep, n, 3).await;
        self.tick().await;
        self.requests().await
    }
}

/// BL-1117: a late filter-header event of an old branch whose filter headers reached above the
/// new, shorter tip asks for nothing above the filter headers stored since, even once the new
/// branch's headers grow past them.
#[tokio::test]
async fn a_late_filter_header_event_of_the_old_branch_asks_nothing_above_the_new_tip() {
    let anchor = Host::anchor_height();
    let (mut run, a, _) = syncing_paid(None).await;
    let c = run.host.branch(&a, 4, 8, 2).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 20).await;
    let reorg = moved(&mut run.sub, &c[7], Some(anchor + 4)).await;
    run.handle(reorg).await;
    run.truncate_filter_headers(anchor + 4).await;
    store_filter_headers(&run.host, anchor + 5, anchor + 12).await;
    run.event(SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    })
    .await;
    run.requests().await;
    let on_c = [&a[..4], &c[..]].concat();
    let asked = run.late_event_then_grow(anchor + 20, &on_c, 12, 8).await;
    assert!(asked.iter().all(|(_, stop)| *stop <= anchor + 12), "{asked:?}");
    assert_eq!(run.manager.progress.filter_header_tip_height(), anchor + 12);
}

/// BL-1117 after a Reanchor: a late filter-header event of the old chain asks for nothing above
/// the lowered chain's filter headers.
#[tokio::test]
async fn a_late_filter_header_event_after_a_reanchor_asks_nothing_above_the_new_tip() {
    let anchor = Host::anchor_height();
    let mut run = Run::born(Host::new().await, 0).await;
    run.host.chain(10, 1).await;
    store_filter_headers(&run.host, anchor + 1, anchor + 10).await;
    assert!(reanchored(&run.post().await));
    run.lowered().await.unwrap();
    let low = run.on_low().await;
    assert_eq!(run.requests().await, [(BIRTH, LOW + 10)]);
    let asked = run.late_event_then_grow(anchor + 10, &low, 10, 8).await;
    assert!(asked.iter().all(|(_, stop)| *stop <= LOW + 10), "{asked:?}");
    assert_eq!(run.manager.progress.filter_header_tip_height(), LOW + 10);
}

fn filter_message(header: &Header, data: &[u8]) -> NetworkMessage {
    NetworkMessage::CFilter(CFilter {
        filter_type: 0,
        block_hash: core_hash(header),
        filter: data.to_vec(),
    })
}

fn one_credit() -> crate::network::SubCap {
    crate::network::SubCap {
        requests: std::num::NonZeroUsize::MIN,
        ..crate::network::SubCap::for_kind(crate::network::MessageType::CFilter)
    }
}

impl Run {
    async fn flush_capped(&mut self) {
        use futures::FutureExt;
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        while let Some(Some(item)) = tokio::task::unconstrained(self.capped.next()).now_or_never() {
            match item {
                Ok(item) => drop(self.manager.handle_capped(item, &network).await.unwrap()),
                Err(peer) => self.manager.incomplete_reply(peer, &network).await,
            }
        }
    }

    fn wake_range(&self, start: u32, stop: &Header, count: u32) -> crate::network::RequestId {
        self.capped
            .request_filters(
                dashcore::network::message_filter::GetCFilters {
                    filter_type: 0,
                    start_height: start,
                    stop_hash: core_hash(stop),
                },
                count,
            )
            .unwrap()
    }

    async fn after_retry_delay(&mut self, start: u32) -> crate::network::PeerId {
        tokio::time::advance(Duration::from_millis(999)).await;
        self.tick().await;
        assert!(self.mock.filter_entry(start).is_none(), "range returned before its back-off");
        tokio::time::advance(Duration::from_millis(1)).await;
        self.tick().await;
        let entry = self.mock.filter_entry(start);
        assert!(entry.is_some_and(|(_, _, peer)| peer.is_some()), "retry did not go out");
        entry.unwrap().2.unwrap()
    }
}

#[tokio::test]
async fn incomplete_filters_retry_the_entry_then_avoid_the_last_sender() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    let (id, count, peer) = run.mock.filter_entry(start).unwrap();
    let first = peer.unwrap();
    run.mock.inject(first.addr(), filter_message(&a[9], &FILTER)).await;
    run.flush_capped().await;
    assert_eq!(run.mock.filter_entry(start), Some((id, count, None)), "stop ended one send");
    assert_eq!(run.wake_range(start, &a[9], count), id);
    let next = run.mock.filter_entry(start).unwrap().2.unwrap();
    assert_ne!(first, next);
    for header in &a[2..] {
        run.mock.inject(next.addr(), filter_message(header, &FILTER)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.filters().await.1, start + 7);
    assert_eq!(run.mock.capped_requests_in_play(), 0);

    for peers in [2, 1] {
        let (mut run, a) = Run::syncing(false).await;
        run.mock.set_connected(peers);
        tokio::time::pause();
        let (id, count, _) = run.mock.filter_entry(start).unwrap();
        let mut last = None;
        for n in 0..3 {
            if n != 0 {
                assert_eq!(run.wake_range(start, &a[9], count), id);
            }
            last = run.mock.filter_entry(start).unwrap().2;
            run.mock.inject(last.unwrap().addr(), filter_message(&a[9], &FILTER)).await;
            run.flush_capped().await;
        }
        assert_eq!(run.mock.capped_requests_in_play(), 0, "terminal entry retired");
        let peer = run.after_retry_delay(start).await;
        assert_eq!(Some(peer) == last, peers == 1, "retry route for {peers} peers");
        tokio::time::resume();
    }
}

impl Run {
    async fn send_pending(&mut self) {
        let manager = &mut self.manager;
        let storage = &manager.header_storage;
        manager.filter_pipeline.send_pending(&mut manager.requests, storage).await.unwrap();
    }

    /// Handles the next tagged filter while the store refuses every job.
    async fn handle_with_store_closed(&mut self) -> SyncResult<Vec<SyncEvent>> {
        let network: Arc<dyn NetworkManager> = self.mock.clone();
        let item = loop {
            match self.capped.recv().await.unwrap() {
                crate::network::Inbound::CreditAvailable => continue,
                item => break item,
            }
        };
        let closed = self.host.storage.store().close();
        let handled = self.manager.handle_capped(item, &network).await;
        drop(closed);
        handled
    }
}

/// DEC-2597 (1): a frame dropped as a stop without its range's last frame, or as another
/// range's, keeps its requested height, so the reply that completes the range reads no store.
#[tokio::test]
async fn dropped_frames_keep_their_requested_height() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    let (id, count, peer) = run.mock.filter_entry(start).unwrap();
    run.mock.inject(peer.unwrap().addr(), filter_message(&a[9], &FILTER)).await;
    run.flush_capped().await;
    assert_eq!(run.wake_range(start, &a[9], count), id);
    let next = run.mock.filter_entry(start).unwrap().2.unwrap();
    for header in &a[2..9] {
        run.mock.inject(next.addr(), filter_message(header, &FILTER)).await;
        run.flush_capped().await;
    }
    run.manager.next_batch_to_store = start - 1;
    run.mock.inject(next.addr(), filter_message(&a[9], &FILTER)).await;
    let handled = run.handle_with_store_closed().await;
    assert!(handled.is_ok(), "the completing stop read the store: {handled:?}");
    assert_eq!(run.pending_starts(), [start]);
    assert_eq!(run.mock.capped_requests_in_play(), 0);

    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let b = host.chain(2, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 2).await;
    let mut run = Run::on(host, false, anchor).await;
    run.manager.set_state(crate::sync::SyncState::Syncing);
    run.manager.next_batch_to_store = anchor + 1;
    run.manager.filter_pipeline.init(anchor + 1, anchor + 1);
    run.send_pending().await;
    let first = run.mock.filter_entry(anchor + 1).unwrap().2.unwrap();
    run.mock.refuse_send_to(first.addr(), true);
    run.manager.filter_pipeline.extend_target(anchor + 2);
    run.send_pending().await;
    run.mock.refuse_send_to(first.addr(), false);
    run.wake_range(anchor + 2, &b[1], 1);
    let second = run.mock.filter_entry(anchor + 2).unwrap().2.unwrap();
    assert_ne!(first, second);
    run.mock.inject(first.addr(), filter_message(&b[1], &FILTER)).await;
    run.flush_capped().await;
    run.mock.inject(second.addr(), filter_message(&b[1], &FILTER)).await;
    let handled = run.handle_with_store_closed().await;
    assert!(handled.is_ok(), "the other range's reply read the store: {handled:?}");
    assert_eq!(run.pending_starts(), [anchor + 2]);
}

/// DEC-2585 (2), DEC-2601, DEC-2613 (3): the sender of each reply that ended a send of a range
/// incomplete is reported once, as an invalid filter, also when the range then fails; a range
/// that failed with no reply reports nobody.
#[tokio::test]
async fn each_stop_only_sender_is_reported_once() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(3);
    let (id, count, _) = run.mock.filter_entry(start).unwrap();
    let mut senders = Vec::new();
    for n in 0..3 {
        if n != 0 {
            assert_eq!(run.wake_range(start, &a[9], count), id);
        }
        let sender = run.mock.filter_entry(start).unwrap().2.unwrap().addr();
        run.mock.inject(sender, filter_message(&a[9], &FILTER)).await;
        run.flush_capped().await;
        senders.push((sender, crate::network::Misbehaviour::InvalidCfilter));
        assert_eq!(run.mock.misbehaved(), senders, "send {n} ended incomplete");
    }
    let distinct: std::collections::HashSet<_> = senders.iter().map(|(addr, _)| addr).collect();
    assert_eq!(distinct.len(), 3, "{senders:?}");
    assert_eq!(run.mock.capped_requests_in_play(), 0, "terminal entry retired");

    let (mut run, a) = Run::syncing(false).await;
    let (id, count, _) = run.mock.filter_entry(start).unwrap();
    for _ in 0..3 {
        assert_eq!(run.wake_range(start, &a[9], count), id);
        run.mock.fail_write(id);
    }
    run.flush_capped().await;
    assert!(run.mock.misbehaved().is_empty());
}

/// DEC-2613 (3): X answers a range with only its stop filter and Y completes it, so X is
/// reported once and Y never.
#[tokio::test]
async fn a_stop_only_sender_is_reported_once_and_the_completing_peer_never() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(2);
    let (id, count, peer) = run.mock.filter_entry(start).unwrap();
    let x = peer.unwrap().addr();
    run.mock.inject(x, filter_message(&a[9], &FILTER)).await;
    run.flush_capped().await;
    assert_eq!(run.wake_range(start, &a[9], count), id);
    let y = run.mock.filter_entry(start).unwrap().2.unwrap().addr();
    assert_ne!(x, y);
    for header in &a[2..] {
        run.mock.inject(y, filter_message(header, &FILTER)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.filters().await.1, start + 7);
    assert_eq!(run.mock.misbehaved(), [(x, crate::network::Misbehaviour::InvalidCfilter)]);
}

impl Run {
    /// `peer` answers the range of `headers`, whose fourth block's filter is `fourth`.
    async fn answer(&mut self, peer: SocketAddr, headers: &[Header], fourth: &[u8]) {
        for (n, header) in headers.iter().enumerate() {
            let filter = if n == 3 {
                fourth
            } else {
                &FILTER
            };
            self.mock.inject(peer, filter_message(header, filter)).await;
            self.flush_capped().await;
        }
    }

    /// The answer of the peer that is asked for the range at `start`, which is refused; the peer.
    async fn refused(&mut self, start: u32, headers: &[Header], fourth: &[u8]) -> SocketAddr {
        let peer = self.mock.filter_entry(start).unwrap().2.unwrap().addr();
        self.answer(peer, headers, fourth).await;
        assert!(self.mock.filter_entry(start).is_none(), "the range backs off");
        assert!(self.mock.misbehaved().is_empty(), "our header may be the wrong one");
        peer
    }
}

/// BL-1431: the sender of a filter that does not match our header is reported once another peer's
/// filter for the block does, and a peer that then sends the right one itself is not.
#[tokio::test]
async fn a_filter_that_another_peers_refutes_is_reported() {
    let start = Host::anchor_height() + 3;
    for peers in [2, 1] {
        let (mut run, a) = Run::syncing(false).await;
        run.mock.set_connected(peers);
        tokio::time::pause();
        let bad = run.refused(start, &a[2..], &[9]).await;
        let next = run.after_retry_delay(start).await.addr();
        assert_eq!(next == bad, peers == 1);
        run.answer(next, &a[2..], &FILTER).await;
        assert_eq!(run.filters().await.1, start + 7);
        let reported = [(bad, crate::network::Misbehaviour::InvalidCfilter)];
        assert_eq!(run.mock.misbehaved(), reported[..usize::from(peers == 2)]);
        assert!(run.manager.refuted.is_empty());
        tokio::time::resume();
    }
}

/// BL-1431: while our own filter header is the wrong one nobody is reported, nor once it is right,
/// when the refused filter was right all along.
#[tokio::test]
async fn a_filter_that_our_wrong_header_refuses_reports_nobody() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(2);
    tokio::time::pause();
    run.truncate_filter_headers(start + 2).await;
    let mut wrong = vec![FILTER.to_vec(); 5];
    wrong[0] = vec![9];
    store_filter_headers_of(&run.host, start + 3, &wrong).await;
    let first = run.refused(start, &a[2..], &FILTER).await;
    let second = run.after_retry_delay(start).await.addr();
    assert_ne!(first, second);
    run.truncate_filter_headers(start + 2).await;
    store_filter_headers(&run.host, start + 3, start + 7).await;
    run.answer(second, &a[2..], &FILTER).await;
    assert_eq!(run.filters().await.1, start + 7);
    assert!(run.mock.misbehaved().is_empty());
}

#[cfg(feature = "legacy-net")]
mod legacy {
    use super::*;
    use crate::network::{PeerId, PeerNetworkManager};

    /// DEC-2601, DEC-2613 (3) on the old network: the owner kicks a stop-only sender and leaves
    /// a manual peer connected.
    #[tokio::test]
    async fn the_owner_kicks_a_stop_only_sender_unless_it_is_a_manual_peer() {
        let manual = std::net::SocketAddr::from(([192, 0, 2, 1], 6));
        let other = std::net::SocketAddr::from(([192, 0, 2, 1], 7));
        let (net, handles) =
            PeerNetworkManager::joined_at_for_test(&[manual], &[manual, other]).await;
        let net = Arc::new(net);
        let network: Arc<dyn NetworkManager> = net.clone();
        let (mut run, _) = Run::syncing(false).await;
        for addr in [manual, other] {
            run.manager.incomplete_reply(PeerId::for_test(addr, 0), &network).await;
        }
        let kicked = async {
            while !handles[1].is_closed() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), kicked).await.expect("the sender was kicked");
        assert!(!handles[0].is_closed(), "the manual peer was kicked");
        // A `Ban::Kicked` on the sender's address alone: it ends after ten minutes.
        assert_eq!(net.banned_for_test().await, std::collections::HashSet::from([other]));
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(10 * 60 + 1)).await;
        assert!(net.banned_for_test().await.is_empty(), "banned for longer than a kick");
    }
}

#[tokio::test]
async fn failed_request_reissued_after_backoff() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    let (id, count, _) = run.mock.filter_entry(start).unwrap();
    tokio::time::pause();
    for _ in 0..3 {
        assert_eq!(run.wake_range(start, &a[9], count), id);
        run.mock.fail_write(id);
    }
    run.flush_capped().await;
    run.after_retry_delay(start).await;
    assert_ne!(run.mock.filter_entry(start).unwrap().0, id);
}

#[tokio::test]
async fn filters_rescan_cancels_live_requests() {
    let start = Host::anchor_height() + 3;
    let (mut run, _) =
        crate::test_utils::SUBSCRIPTION_CAP.scope(one_credit(), Run::syncing(false)).await;
    let original = run.mock.filter_entry(start).unwrap().0;
    run.manager.reset_for_rescan();
    assert_eq!(run.mock.capped_requests_in_play(), 0, "rescan returned the credit");
    run.download(start + 7).await;
    assert!(run.mock.filter_entry(start).is_some_and(|(id, _, _)| id != original));
}

#[tokio::test]
async fn filters_disconnect_and_stale_reply_preserve_replacement() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) =
        crate::test_utils::SUBSCRIPTION_CAP.scope(one_credit(), Run::syncing(false)).await;
    let stale = run.mock.capped_reply(&mut run.capped, filter_message(&a[2], &FILTER)).await;
    assert!(matches!(
        stale,
        crate::network::Inbound::Message {
            request: Some(_),
            ..
        }
    ));
    run.mock.set_connected(0);
    run.manager.stop_sync();
    run.flush_capped().await;
    assert_eq!(run.mock.capped_requests_in_play(), 0, "disconnect returned the credit");
    run.mock.set_connected(1);
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.start_sync(&network).await.unwrap();
    let replacement = run.mock.filter_entry(start);
    assert!(replacement.is_some());
    run.manager.handle_capped(stale, &network).await.unwrap();
    assert_eq!(run.mock.filter_entry(start), replacement);
    assert_eq!(
        run.manager.filter_pipeline.requested_height(&core_hash(&a[2])),
        Some(start),
        "stale data entered the new range"
    );
    let peer = replacement.unwrap().2.unwrap();
    for header in &a[2..] {
        run.mock.inject(peer.addr(), filter_message(header, &FILTER)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.mock.capped_requests_in_play(), 0);
}

#[tokio::test]
async fn pending_cut_returns_credit_for_the_winning_range() {
    let fork = Host::anchor_height() + 4;
    let mut run = crate::test_utils::SUBSCRIPTION_CAP
        .scope(one_credit(), receive_losing_filters_after_notice(false))
        .await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    run.manager.filter_pipeline.extend_target(fork + 3);
    run.manager
        .filter_pipeline
        .send_pending(&mut run.manager.requests, &run.manager.header_storage)
        .await
        .unwrap();
    assert!(run.mock.filter_entry(fork + 3).is_some());
    run.manager.tick(&network).await.unwrap();
    assert!(run.mock.filter_entry(fork + 3).is_none(), "cut kept the losing request");
    assert!(run.mock.filter_entry(fork + 1).is_some());
    assert_eq!(run.mock.capped_requests_in_play(), 1);
}

#[tokio::test]
async fn unusable_filter_frames_back_off_and_retry_on_another_peer() {
    let start = Host::anchor_height() + 3;
    for path in ["outside range", "unknown block", "duplicate", "bad filter", "buffered bad filter"]
    {
        let (mut run, a) = Run::syncing(false).await;
        let (_, _, peer) = run.mock.filter_entry(start).unwrap();
        let peer = peer.unwrap();
        tokio::time::pause();
        match path {
            "outside range" => run.mock.inject(peer.addr(), filter_message(&a[0], &FILTER)).await,
            "unknown block" => {
                run.mock
                    .inject(
                        peer.addr(),
                        NetworkMessage::CFilter(CFilter {
                            filter_type: 0,
                            block_hash: BlockHash::from_byte_array([19; 32]),
                            filter: FILTER.to_vec(),
                        }),
                    )
                    .await;
            }
            "duplicate" => {
                for index in [2, 2, 4, 5, 6, 7, 8, 9] {
                    run.mock.inject(peer.addr(), filter_message(&a[index], &FILTER)).await;
                    run.flush_capped().await;
                }
            }
            _ => {
                if path == "buffered bad filter" {
                    run.truncate_filter_headers(start - 1).await;
                }
                for (index, header) in a.iter().enumerate().skip(2) {
                    let body: &[u8] = if index == 4 {
                        &[9]
                    } else {
                        &FILTER
                    };
                    run.mock.inject(peer.addr(), filter_message(header, body)).await;
                    run.flush_capped().await;
                }
                if path == "buffered bad filter" {
                    assert_eq!(run.pending_starts(), [start]);
                    store_filter_headers(&run.host, start, start + 7).await;
                    run.tick().await;
                }
            }
        }
        run.flush_capped().await;
        // Finish the old wire slot so both connections are eligible for a fresh send.
        run.mock.inject(peer.addr(), filter_message(&a[9], &FILTER)).await;
        run.flush_capped().await;
        let next = run.after_retry_delay(start).await;
        assert_ne!(next, peer, "retry after {path}");
        tokio::time::resume();
    }
}

/// BL-1468: a peer that was not asked for a range cannot fill it, nor replace what the asked peer
/// sent for it.
#[tokio::test]
async fn filters_of_a_peer_that_was_not_asked_are_dropped() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(2);
    let entry = run.mock.filter_entry(start);
    let asked = entry.unwrap().2.unwrap().addr();
    let other = [1, 2].map(crate::test_utils::test_socket_address);
    let other = *other.iter().find(|addr| **addr != asked).unwrap();
    for header in &a[2..] {
        run.mock.inject(other, filter_message(header, &[9])).await;
        run.flush_capped().await;
    }
    assert_eq!(run.mock.filter_entry(start), entry, "the request goes on");
    assert!(run.manager.senders.is_empty());
    for header in &a[2..] {
        run.mock.inject(asked, filter_message(header, &FILTER)).await;
        run.flush_capped().await;
        run.mock.inject(other, filter_message(header, &[9])).await;
        run.flush_capped().await;
    }
    assert_eq!(run.filters().await.1, start + 7);
    assert!(run.mock.misbehaved().is_empty());
}

/// BL-1468: when a range moves to a second peer, the late filters of the first one count for those
/// that the second has not sent yet, and replace none.
#[tokio::test]
async fn late_filters_of_the_peer_asked_first_count() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(2);
    tokio::time::pause();
    let (id, count, peer) = run.mock.filter_entry(start).unwrap();
    let first = peer.unwrap().addr();
    run.mock.inject(first, filter_message(&a[2], &FILTER)).await;
    run.flush_capped().await;
    run.mock.expire_after(Duration::from_secs(60)).await;
    assert_eq!(run.wake_range(start, &a[9], count), id);
    let second = run.mock.filter_entry(start).unwrap().2.unwrap().addr();
    assert_ne!(first, second);
    run.mock.inject(second, filter_message(&a[3], &FILTER)).await;
    run.flush_capped().await;
    for (n, header) in a[3..].iter().enumerate() {
        let filter: &[u8] = match n {
            0 => &[9],
            _ => &FILTER,
        };
        assert!(run.mock.filter_entry(start).is_some(), "the request ended before filter {n}");
        run.mock.inject(first, filter_message(header, filter)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.filters().await.1, start + 7);
    assert_eq!(run.mock.capped_requests_in_play(), 0);
    assert!(run.mock.misbehaved().is_empty());
}

/// A refused range that two peers filled is asked for again from the one whose filters were right,
/// though that one completed it.
#[tokio::test]
async fn a_refused_range_avoids_the_sender_of_its_bad_filter() {
    let start = Host::anchor_height() + 3;
    let (mut run, a) = Run::syncing(false).await;
    run.mock.set_connected(2);
    tokio::time::pause();
    let (id, count, peer) = run.mock.filter_entry(start).unwrap();
    let bad = peer.unwrap();
    for index in [2, 3, 4, 9] {
        let filter: &[u8] = match index {
            4 => &[9],
            _ => &FILTER,
        };
        run.mock.inject(bad.addr(), filter_message(&a[index], filter)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.wake_range(start, &a[9], count), id);
    let good = run.mock.filter_entry(start).unwrap().2.unwrap();
    assert_ne!(bad, good);
    // Eight filters, but not the one that the first peer got wrong.
    for index in [2, 3, 5, 5, 6, 7, 8, 9] {
        run.mock.inject(good.addr(), filter_message(&a[index], &FILTER)).await;
        run.flush_capped().await;
    }
    assert_eq!(run.after_retry_delay(start).await, good);
}

/// A filter that nobody asked for, of a block that the client doesn't know, is dropped without a
/// warning, and its sender stays: after a reorg an honest peer sends one too.
#[tokio::test]
async fn an_unasked_filter_of_an_unknown_block_warns_of_nothing() {
    const MODULE: &str = "dash_spv::sync::filters::sync_manager";
    let counting = |level| {
        let count = Arc::new(AtomicUsize::new(0));
        (Arc::clone(&count), Diagnostics(count, level, MODULE))
    };
    let (mut run, _) = Run::syncing(false).await;
    let network: Arc<dyn NetworkManager> = run.mock.clone();
    let asked = run.mock.capped_requests_in_play();
    let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
    for (level, lines) in [(tracing::Level::WARN, 0), (tracing::Level::DEBUG, 3)] {
        let (count, subscriber) = counting(level);
        let _counting = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        for byte in 1..=3 {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: BlockHash::from_byte_array([byte; 32]),
                filter: FILTER.to_vec(),
            });
            let events = run.manager.handle_message(peer.clone(), msg.into(), &network).await;
            assert!(events.unwrap().is_empty());
        }
        assert_eq!(count.load(Ordering::Relaxed), lines, "{level}");
    }
    assert_eq!(run.mock.capped_requests_in_play(), asked);
    assert!(run.mock.misbehaved().is_empty());
}

#[tokio::test]
async fn filter_ranges_wait_for_credit_in_height_order() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let headers = host.chain(67, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 67).await;
    let mut run = Run::on(host, false, anchor).await;
    run.manager.set_state(crate::sync::SyncState::Syncing);
    run.manager.next_batch_to_store = anchor + 1;
    run.manager.filter_pipeline.init(anchor + 1, anchor + 1);
    for height in anchor + 2..=anchor + 67 {
        run.manager.filter_pipeline.extend_target(height);
    }
    run.manager
        .filter_pipeline
        .send_pending(&mut run.manager.requests, &run.manager.header_storage)
        .await
        .unwrap();
    assert_eq!(run.mock.capped_requests_in_play(), 64);
    assert!(run.mock.filter_entry(anchor + 64).is_some());
    assert!(run.mock.filter_entry(anchor + 65).is_none());
    for (offset, header) in headers.iter().enumerate() {
        let start = anchor + 1 + offset as u32;
        let entry = run.mock.filter_entry(start);
        assert!(entry.is_some(), "credit wake omitted range {start}");
        if entry.unwrap().2.is_none() {
            run.wake_range(start, header, 1);
        }
        let peer = run.mock.filter_entry(start).unwrap().2.unwrap();
        run.mock.inject(peer.addr(), filter_message(header, &FILTER)).await;
        run.flush_capped().await;
        assert!(run.mock.filter_entry(start).is_none(), "range {start} still live");
        if offset == 0 {
            assert!(
                run.mock.filter_entry(anchor + 65).is_some(),
                "returned credit did not run the sender"
            );
        }
    }
    assert_eq!(run.mock.capped_requests_in_play(), 0);
    let asked = run.requests().await;
    assert_eq!(asked, (anchor + 1..=anchor + 67).map(|h| (h, h)).collect::<Vec<_>>());
    assert_eq!(run.filters().await.1, anchor + 67);
}

/// BL-1168: a range's reply is queued, then the task's cooperative budget is spent before the
/// flush; the flush still handles the reply, so the range leaves.
#[tokio::test]
async fn a_spent_budget_does_not_end_the_capped_flush_early() {
    use futures::FutureExt;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let headers = host.chain(2, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 2).await;
    let mut run = Run::on(host, false, anchor).await;
    run.manager.set_state(crate::sync::SyncState::Syncing);
    run.manager.next_batch_to_store = anchor + 1;
    run.manager.filter_pipeline.init(anchor + 1, anchor + 1);
    run.manager.filter_pipeline.extend_target(anchor + 2);
    run.manager
        .filter_pipeline
        .send_pending(&mut run.manager.requests, &run.manager.header_storage)
        .await
        .unwrap();
    let start = anchor + 1;
    let peer = run.mock.filter_entry(start).and_then(|e| e.2).expect("the range is sent");
    run.mock.inject(peer.addr(), filter_message(&headers[0], &FILTER)).await;
    for _ in 0..1000 {
        let _ = tokio::task::consume_budget().now_or_never();
    }
    assert!(!tokio::task::coop::has_budget_remaining(), "the budget is spent");
    run.flush_capped().await;
    assert!(run.mock.filter_entry(start).is_none(), "range {start} still live");
}

/// BL-1153 (B): a real wallet paid at A7 and committed at A10 with A's locator, A's filters
/// stored and scanned, with a ChainLock floor at 8 when `floor`; with `behind`, a second wallet
/// committed at A4, the fork, is the lowest and takes the scan's seed. A replacement's chain
/// holds A to 4 and Y on it with more work, and A5…A10 as a side branch when `side`. The manager
/// takes the `Generation` resync waiting for filter headers, at the anchor alone when `early`
/// (A to 4, then Y, follow as `Advanced`), then Y's filter headers and filters to Y12. Returns
/// the host, the wallets and the departed wallet.
async fn scanned_after_a_generation(
    side: bool,
    behind: bool,
    floor: bool,
    early: bool,
) -> (Host, Arc<RwLock<Wallets>>, WalletId) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    store_filter_headers(&host, anchor + 1, anchor + 10).await;
    let rows = vec![FILTER.to_vec(); 10];
    host.storage.filters().write().await.store_filters(anchor + 1, rows).await.unwrap();
    let (paid, synced): (&[u32], &[u32]) = match behind {
        true => (&[7, 2], &[9, 3]),
        false => (&[7], &[9]),
    };
    let (mut wallets, ids) = real_wallets(&a, paid, synced).await;
    let departed = ids[0];
    let locator = |n: usize| a[..n].iter().rev().map(core_hash).collect::<Vec<_>>();
    wallets.update_wallet_synced_checkpoint(&departed, anchor + 10, locator(10));
    wallets.update_wallet_last_processed_height(&departed, anchor + 10);
    if behind {
        wallets.update_wallet_synced_checkpoint(&ids[1], anchor + 4, locator(4));
        wallets.update_wallet_last_processed_height(&ids[1], anchor + 4);
    }
    if floor {
        let info = wallets.get_wallet_info_mut(&departed).expect("wallet info");
        info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        assert!(info.finality_floor() > anchor + 4, "{}", info.finality_floor());
    }
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    assert_eq!(manager.frontier, Some(core_hash(&a[9])));
    assert_eq!(manager.state(), crate::sync::SyncState::WaitForEvents);

    host.replace_at(anchor).await;
    if early {
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a[..4]).await;
        let next = moved(&mut sub, &a[3], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
    } else if side {
        drop(host.chain(10, 1).await);
    } else {
        host.send(&a[..4]).await;
    }
    let y = host.branch(&a, 4, 8, 2).await;
    let next = match early {
        true => moved(&mut sub, &y[7], None).await,
        false => resync(&mut sub, ResyncWhy::Generation).await,
    };
    manager.handle_chain_item(next, &network).await.unwrap();
    assert_eq!(manager.frontier, None, "the replacement emptied the stored filters");

    store_filter_headers(&host, anchor + 5, anchor + 12).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    };
    manager.handle_sync_event(&stored, &network).await.unwrap();
    let peer = crate::test_utils::test_socket_address(1);
    for header in &y {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: FILTER.to_vec(),
        });
        let peer = crate::network::PeerRef::mock(peer, 1);
        manager.answer(peer, msg, &network).await.unwrap();
    }
    manager.tick(&network).await.unwrap();
    (host, wallets, departed)
}

/// The next open's check on the host's chain as it is now.
async fn next_open(host: &Host, wallets: &RwLock<Wallets>) {
    let check = crate::client::chain::WalletOpenCheck::default();
    check.rewind_wallets_to_chain(&host.pinned(), wallets, &host.fail()).await.unwrap();
}

/// BL-1153 (B1): after a `Generation` resync onto Y, which forks the departed wallet's locator
/// A10 at 4, the open rule places the wallet once the pin's tip reaches it (DEC-2639), before
/// any commit on Y: it rewinds to the fork, A7's payment goes, and the scan commits it at Y12.
/// Nothing trips, and the next open owes nothing. Two ways the scan takes no seed for it: A
/// above the fork is not in the replacement's chain; or a second wallet at the fork is the
/// lowest and takes the seed. The first way also with the resync at the anchor alone: Y's pin
/// places the wallet.
#[tokio::test]
async fn a_departed_wallet_after_a_generation_resync_is_rewound_before_its_commit() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for (side, behind, early) in [(false, false, false), (true, true, false), (false, false, true)]
    {
        let (host, wallets, departed) =
            scanned_after_a_generation(side, behind, false, early).await;
        assert_eq!(host.fail().reason(), None, "side {side}, behind {behind}, early {early}");
        let before = wallet_state(&*wallets.read().await, &departed);
        next_open(&host, &wallets).await;
        let after = wallet_state(&*wallets.read().await, &departed);
        assert_eq!(after, before, "side {side}, behind {behind}, early {early}: the next open");
        outcomes.push((side, behind, early, before.synced_height, before.balance));
    }
    let y12 = anchor + 12;
    let ends =
        [(false, false, false, y12, 0), (true, true, false, y12, 0), (false, false, true, y12, 0)];
    assert_eq!(outcomes, ends);
}

/// BL-1153 (B2): A5…A10 stay in the replacement's chain as a side branch, and the departed
/// wallet is the lowest. The open rule places it at the `Generation` resync, whose tip reaches
/// it: with no floor it rewinds to the fork at 4, A7's payment goes and the scan commits it at
/// Y12; under a ChainLock floor at 8 it is reset to its birth. The seed owes it nothing, and
/// nothing trips.
#[tokio::test]
async fn a_departed_wallet_on_a_side_branch_is_placed_by_the_open_rule() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for floor in [false, true] {
        let (host, wallets, departed) = scanned_after_a_generation(true, false, floor, false).await;
        let after = wallet_state(&*wallets.read().await, &departed);
        let state = (after.synced_height, after.balance, after.chain_lock);
        outcomes.push((floor, host.fail().reason(), state));
    }
    let reset = (0, 0, None);
    assert_eq!(outcomes, [(false, None, (anchor + 12, 0, None)), (true, None, reset)]);
}

/// BL-1153: a departed wallet under a ChainLock floor at 8, above the fork at 4, on either
/// route. The open rule resets it to its birth when the pin reaches it, with no trip, and the
/// next open owes nothing.
#[tokio::test]
async fn a_floored_departed_wallet_is_reset_to_birth_with_no_trip() {
    let mut outcomes = Vec::new();
    for (side, behind) in [(false, false), (true, true)] {
        let (host, wallets, departed) = scanned_after_a_generation(side, behind, true, false).await;
        let reason = host.fail().reason();
        next_open(&host, &wallets).await;
        let after = wallet_state(&*wallets.read().await, &departed);
        let state = (after.synced_height, after.balance, after.chain_lock, after.txids.len());
        outcomes.push((side, behind, reason, state));
    }
    let reset = (0, 0, None, 0);
    assert_eq!(outcomes, [(false, false, None, reset), (true, true, None, reset)]);
}

/// BL-1153, DEC-2639 (2): a replacement syncs A again from the anchor. Wallet H, paid at A7 and
/// committed at A10, with a ChainLock floor at 8 when `floor`, and wallet L committed at A3. The
/// `Generation` resync comes at the anchor alone, then A to 8, then A to 10 and two blocks on it.
/// A locator entry above the pin's tip is not departed: H keeps its height and payment, and waits
/// uncommitted while L commits to 8 below it; once the tip passes it, both commit at 12.
#[tokio::test]
async fn a_wallet_above_the_new_tip_waits_for_its_blocks_and_keeps_them() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    for floor in [false, true] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[7, 2], &[9, 2]).await;
        let (h, l) = (ids[0], ids[1]);
        let locator = |n: usize| a[..n].iter().rev().map(core_hash).collect::<Vec<_>>();
        wallets.update_wallet_synced_checkpoint(&h, anchor + 10, locator(10));
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        wallets.update_wallet_synced_checkpoint(&l, anchor + 3, locator(3));
        wallets.update_wallet_last_processed_height(&l, anchor + 3);
        if floor {
            let info = wallets.get_wallet_info_mut(&h).expect("wallet info");
            info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let state = |wallets: &Wallets| {
            let (h, l) = (wallet_state(wallets, &h), wallet_state(wallets, &l));
            (h.synced_height, h.last_processed_height, h.balance, h.chain_lock, l.synced_height)
        };
        let lock = floor.then_some(anchor + 8);
        let kept = |l: u32| (anchor + 10, anchor + 10, 100_007, lock, anchor + l);

        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        assert_eq!(state(&*wallets.read().await), kept(3), "floor {floor}: at the anchor");

        host.send(&a[..8]).await;
        let next = moved(&mut sub, &a[7], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        scan_to(&host, &mut manager, &network, 4, 8).await;
        let mut seen = vec![state(&*wallets.read().await)];
        host.send(&a[8..]).await;
        let next = moved(&mut sub, &a[9], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let b = host.branch(&a, 10, 2, 3).await;
        let next = moved(&mut sub, &b[1], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        scan_to(&host, &mut manager, &network, 9, 12).await;
        seen.push(state(&*wallets.read().await));
        let committed = (anchor + 12, anchor + 12, 100_007, lock, anchor + 12);
        assert_eq!(seen, [kept(8), committed], "floor {floor}");
        assert_eq!(host.fail().reason(), None, "floor {floor}");
    }
}

/// Filter headers `from..=to` above the anchor stored and announced, the filters of the host's
/// chain there served, then a tick.
async fn scan_to(
    host: &Host,
    manager: &mut FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    network: &Arc<dyn NetworkManager>,
    from: u32,
    to: u32,
) {
    let filters = vec![FILTER.to_vec(); (to + 1 - from) as usize];
    scan_filters(host, manager, network, from, &filters).await;
}

/// [`scan_to`] with `filters`, the first at `from` above the anchor.
async fn scan_filters(
    host: &Host,
    manager: &mut FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    network: &Arc<dyn NetworkManager>,
    from: u32,
    filters: &[Vec<u8>],
) {
    let anchor = Host::anchor_height();
    let to = from + filters.len() as u32 - 1;
    store_filter_headers_of(host, anchor + from, filters).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + from,
        end_height: anchor + to,
        tip_height: anchor + to,
    };
    manager.handle_sync_event(&stored, network).await.unwrap();
    let chain = host.pinned();
    for (height, filter) in (anchor + from..=anchor + to).zip(filters) {
        let id = chain.at_height(height).unwrap().expect("on the chain");
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: dashcore::BlockHash::from_byte_array(
                *chain.entry(id).unwrap().hash.as_bytes(),
            ),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        manager.answer(peer, msg, network).await.unwrap();
    }
    manager.tick(network).await.unwrap();
}

/// BL-1153 M1 (review r1): wallet H, paid at A7 and committed at A10, with a ChainLock floor at 8
/// when `floor`, and wallet L at A4. After the `Generation` resync at the anchor alone, Y5…Y12
/// forks A at 4 and Y6 pays H. With `lag`, the notice reaching Y12 is handled only after the
/// filters for 5…12 are stored, served and scanned: the batch was scanned while H stood at A10.
/// The placement then rewinds H, and the commit of that batch skips it: H is scanned again from
/// its new height and Y6 is asked for, as when the notice comes first. Under the floor H is reset
/// to its birth and stays uncommitted. Nothing trips.
#[tokio::test]
async fn a_batch_scanned_before_a_placement_commits_no_rewound_wallet() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for (lag, floor) in [(false, false), (true, false), (false, true), (true, true)] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[7, 2], &[9, 2]).await;
        let (h, l) = (ids[0], ids[1]);
        let locator = |n: usize| a[..n].iter().rev().map(core_hash).collect::<Vec<_>>();
        wallets.update_wallet_synced_checkpoint(&h, anchor + 10, locator(10));
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        wallets.update_wallet_synced_checkpoint(&l, anchor + 4, locator(4));
        wallets.update_wallet_last_processed_height(&l, anchor + 4);
        let info = wallets.get_wallet_info_mut(&h).expect("wallet info");
        let h_addr = info.monitored_addresses()[0].clone();
        if floor {
            info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();

        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a[..4]).await;
        let y = host.branch(&a, 4, 8, 2).await;
        let mut notice = Some(moved(&mut sub, &y[7], None).await);
        if !lag {
            manager.handle_chain_item(notice.take().unwrap(), &network).await.unwrap();
        }
        let mut filters = vec![FILTER.to_vec(); 8];
        filters[1] = paying(&y[1], &h_addr);
        store_filter_headers_of(&host, anchor + 5, &filters).await;
        let stored = SyncEvent::FilterHeadersStored {
            start_height: anchor + 5,
            end_height: anchor + 12,
            tip_height: anchor + 12,
        };
        let mut events = manager.handle_sync_event(&stored, &network).await.unwrap();
        for (header, filter) in y.iter().zip(&filters) {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: filter.clone(),
            });
            let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
            events.extend(manager.answer(peer, msg, &network).await.unwrap());
        }
        events.extend(manager.tick(&network).await.unwrap());
        if let Some(notice) = notice {
            events.extend(manager.handle_chain_item(notice, &network).await.unwrap());
        }
        events.extend(manager.tick(&network).await.unwrap());
        events.extend(manager.tick(&network).await.unwrap());
        let after = wallet_state(&*wallets.read().await, &h);
        let asked = needed(&events).contains(&(anchor + 6));
        outcomes.push((
            lag,
            floor,
            after.synced_height,
            after.balance,
            asked,
            host.fail().reason(),
        ));
    }
    let (rewound, reset) = ((anchor + 4, 0, true, None), (0, 0, false, None));
    let ends = [(false, false), (true, false), (false, true), (true, true)].map(|(lag, floor)| {
        let (synced, balance, asked, fail) = if floor {
            reset.clone()
        } else {
            rewound.clone()
        };
        (lag, floor, synced, balance, asked, fail)
    });
    assert_eq!(outcomes, ends);
}

/// BL-1153 m1 (review r1): wallet H, paid at A7 and committed at A10, with a ChainLock floor at 8
/// when `floor`. After the `Generation` resync at the anchor alone, the store holds A1…A10 and
/// Y5…Y8 on A4 at DGW's bits with more work, so A5…A10 is a lower-work side branch above the
/// active tip. H's locator block A10 is stored off the chain, but the tip has not reached H: it
/// is not yet placed, and a keeping `Advanced` to Y8, then Y9, owes it nothing. H is unchanged,
/// and nothing trips.
#[tokio::test]
async fn a_keeping_notice_owes_an_unplaced_wallet_nothing() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    for floor in [false, true] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[7], &[9]).await;
        let h = ids[0];
        let locator = a[..10].iter().rev().map(core_hash).collect::<Vec<_>>();
        wallets.update_wallet_synced_checkpoint(&h, anchor + 10, locator);
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        if floor {
            let info = wallets.get_wallet_info_mut(&h).expect("wallet info");
            info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let before = wallet_state(&*wallets.read().await, &h);

        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a).await;
        let y = mined_dgw(&a, 4, 5, 2);
        host.send(&y[..4]).await;
        assert_eq!(host.pinned().tip().hash, y[3].hash(), "Y8 has more work than A10");
        assert!(host.pinned().lookup(&a[9].hash()).unwrap().is_some(), "A10 is stored");
        let next = moved(&mut sub, &y[3], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let mut seen = vec![(wallet_state(&*wallets.read().await, &h), host.fail().reason())];
        host.send(&y[4..]).await;
        let next = moved(&mut sub, &y[4], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        seen.push((wallet_state(&*wallets.read().await, &h), host.fail().reason()));
        let unchanged = seen.iter().all(|(state, fail)| *state == before && fail.is_none());
        assert!(unchanged, "floor {floor}: before {before:?}, at Y8 and Y9 {seen:?}");
    }
}

/// BL-1147 (DEC-2744 (a)): the shape of [`a_keeping_notice_owes_an_unplaced_wallet_nothing`],
/// but the filters subscriber lags after the `Generation` resync, so the notice on Y8 is a
/// `Resync{Lag}` with no frontier: an `Unplaced` cut in the open check's generation, which now
/// runs the keeping call. H's locator block A10 is stored off the chain above the tip, and the
/// open rule has not placed H, so the notice owes it nothing: H is unchanged, and nothing trips.
#[tokio::test]
async fn an_unplaced_notice_owes_an_unplaced_wallet_nothing() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for floor in [false, true] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[7], &[9]).await;
        let h = ids[0];
        let locator = a[..10].iter().rev().map(core_hash).collect::<Vec<_>>();
        wallets.update_wallet_synced_checkpoint(&h, anchor + 10, locator);
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        if floor {
            let info = wallets.get_wallet_info_mut(&h).expect("wallet info");
            info.apply_chain_lock(ChainLock::dummy(anchor + 8));
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let before = wallet_state(&*wallets.read().await, &h);

        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        assert_eq!(manager.frontier, None);
        host.lag_now(SubKind::Filters);
        host.send(&a).await;
        let y = mined_dgw(&a, 4, 5, 2);
        host.send(&y[..4]).await;
        assert_eq!(host.pinned().tip().hash, y[3].hash(), "Y8 has more work than A10");
        assert!(host.pinned().lookup(&a[9].hash()).unwrap().is_some(), "A10 is stored");
        let next = resync(&mut sub, ResyncWhy::Lag).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let state = wallet_state(&*wallets.read().await, &h);
        seen.push((floor, state == before, host.fail().reason()));
    }
    let unchanged = |floor| (floor, true, None);
    assert_eq!(seen, [unchanged(false), unchanged(true)]);
}

/// BL-1151: the real ChainLock floors of the cases on A: none, and one on A8, above the fork at 4.
const FLOORS_ABOVE_4: [Option<u32>; 2] = [None, Some(8)];

/// BL-1151 (DEC-2659 (2)(a)): wallet U, paid 100_007 at A7, committed at A10 with A's locator
/// and processed to it, with a real ChainLock on A`lock` when given. A `Generation` resync
/// replaces the store, which then holds A1…A6, and their `Advanced` is read: U, above the tip, is
/// left unplaced. Returns the run, U, its state and A.
async fn unplaced_above_a6(
    lock: Option<u32>,
) -> (
    Host,
    FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, Wallets>,
    ChainSub,
    Arc<RwLock<Wallets>>,
    WalletId,
    Vec<Header>,
) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[7], &[9]).await;
    let u = ids[0];
    let locator = a[..10].iter().rev().map(core_hash).collect::<Vec<_>>();
    wallets.update_wallet_synced_checkpoint(&u, anchor + 10, locator);
    wallets.update_wallet_last_processed_height(&u, anchor + 10);
    if let Some(lock) = lock {
        let info = wallets.get_wallet_info_mut(&u).expect("wallet info");
        let block_hash = core_hash(&a[lock as usize - 1]);
        info.apply_chain_lock(ChainLock {
            block_hash,
            ..ChainLock::dummy(anchor + lock)
        });
        assert_eq!(info.finality_floor(), anchor + lock);
    }
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a[..6]).await;
    let next = moved(&mut sub, &a[5], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    assert!(manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u)), "U is unplaced");
    assert_eq!(wallet_state(&*wallets.read().await, &u).balance, 100_007);
    (host, manager, sub, wallets, u, a)
}

/// BL-1151: the height of each `ChainTruncated` in `events` so far, of the run's one wallet.
fn truncated_heights(events: &mut broadcast::Receiver<WalletEvent>) -> Vec<u32> {
    truncations(events).into_iter().map(|(_, height)| height).collect()
}

/// BL-1177: U as in [`unplaced_above_a6`], L paid at A2 and committed at A4, and P paid at A1
/// and synced to A4 with no locator, each with a real ChainLock on A`locks[i]` when given. After
/// the `Generation` resync, A1…A6 are sent and the filter headers for 5 and 6 stored, as `scan`
/// says. U stays unplaced.
struct FrontierCut {
    host: Host,
    manager: FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    sub: ChainSub,
    wallets: Arc<RwLock<Wallets>>,
    network: Arc<dyn NetworkManager>,
    _capped: crate::network::Subscription,
    events: broadcast::Receiver<WalletEvent>,
    u: WalletId,
    l: WalletId,
    p: WalletId,
    a: Vec<Header>,
}

/// How [`FrontierCut`] reads A6 and scans A5 and A6.
#[derive(Clone, Copy, PartialEq)]
enum Scan {
    /// A6's `Advanced` places L and P, and no filter is served: no frontier, and the scan's seed
    /// is L's locator block A4.
    Seeded,
    /// A6's `Advanced` places L and P, and the filters, scanned for them, commit them on A6 and
    /// put the frontier there.
    Committed,
    /// The filters are served and stored before A6's `Advanced` is read: the frontier is on A6,
    /// and the batch, which the pin does not hold yet, commits no wallet.
    Ahead,
}

impl FrontierCut {
    async fn new(locks: [Option<u32>; 3], scan: Scan) -> FrontierCut {
        FrontierCut::with_u_on(None, locks, scan).await
    }

    /// BL-1181: [`Self::new`], with U's payment, locator and ChainLock on Y when `y` is given:
    /// Y forks A there, mined as [`mined_dgw`] mines it, to Y12.
    async fn with_u_on(y: Option<usize>, locks: [Option<u32>; 3], scan: Scan) -> FrontierCut {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
        let anchor = Host::anchor_height();
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let on_u = match y {
            Some(keep) => [&a[..keep], &mined_dgw(&a, keep, 12 - keep as u32, 2)].concat(),
            None => a.clone(),
        };
        let (mut wallets, ids) = real_wallets(&on_u, &[7, 2, 1], &[9, 2, 4]).await;
        let (u, l, p) = (ids[0], ids[1], ids[2]);
        let commits = [(u, Some(10), &on_u), (l, Some(4), &a), (p, None, &a)];
        for ((id, at, chain), lock) in commits.into_iter().zip(locks) {
            if let Some(at) = at {
                let locator = chain[..at as usize].iter().rev().map(core_hash).collect();
                wallets.update_wallet_synced_checkpoint(&id, anchor + at, locator);
                wallets.update_wallet_last_processed_height(&id, anchor + at);
            }
            if let Some(lock) = lock {
                let info = wallets.get_wallet_info_mut(&id).expect("wallet info");
                info.apply_chain_lock(ChainLock {
                    block_hash: core_hash(&chain[lock as usize - 1]),
                    ..ChainLock::dummy(anchor + lock)
                });
            }
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let events = wallets.read().await.subscribe_events();
        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a[..6]).await;
        if scan != Scan::Ahead {
            let next = moved(&mut sub, &a[5], None).await;
            manager.handle_chain_item(next, &network).await.unwrap();
        }
        let (frontier, synced) = match scan {
            Scan::Committed => {
                scan_to(&host, &mut manager, &network, 5, 6).await;
                (Some(core_hash(&a[5])), 6)
            }
            Scan::Ahead => {
                scan_to(&host, &mut manager, &network, 5, 6).await;
                (Some(core_hash(&a[5])), 4)
            }
            Scan::Seeded => {
                store_filter_headers_of(&host, anchor + 5, &[FILTER.to_vec(), FILTER.to_vec()])
                    .await;
                let stored = SyncEvent::FilterHeadersStored {
                    start_height: anchor + 5,
                    end_height: anchor + 6,
                    tip_height: anchor + 6,
                };
                manager.handle_sync_event(&stored, &network).await.unwrap();
                (None, 4)
            }
        };
        let unplaced = manager.unplaced.as_ref().map(|(_, ids)| ids.clone()).unwrap_or_default();
        let placed = [l, p].into_iter().filter(|_| scan == Scan::Ahead);
        assert_eq!(unplaced, placed.chain([u]).collect(), "U is unplaced");
        assert_eq!(manager.frontier, frontier);
        for id in [l, p] {
            assert_eq!(wallet_state(&*wallets.read().await, &id).synced_height, anchor + synced);
        }
        FrontierCut {
            host,
            manager,
            sub,
            wallets,
            network,
            _capped,
            events,
            u,
            l,
            p,
            a,
        }
    }

    /// Y forks A at `keep` with more work than A10, its first four blocks sent after A7…A10 when
    /// `stored`, while the filters subscriber lags: its `Resync` has no fork of its own. Returns
    /// Y's five blocks; the last is not sent.
    async fn fork_at(&mut self, keep: usize, stored: bool) -> Vec<Header> {
        self.host.lag_now(SubKind::Filters);
        if stored {
            self.host.send(&self.a[6..]).await;
        }
        let y = mined_dgw(&self.a, keep, 5, 2);
        self.host.send(&y[..4]).await;
        assert_eq!(self.host.pinned().tip().hash, y[3].hash(), "Y has more work than A10");
        let next = resync(&mut self.sub, ResyncWhy::Lag).await;
        let _ = self.manager.handle_chain_item(next, &self.network).await;
        y
    }

    /// Each `ChainTruncated` of the wallets so far, as its wallet, height and whether it was a
    /// reset to the wallet's birth.
    fn rewinds(&mut self) -> Vec<(WalletId, u32, bool)> {
        let mut rewinds = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            if let WalletEvent::ChainTruncated {
                wallet_id,
                height,
                reset,
                ..
            } = event
            {
                rewinds.push((wallet_id, height, reset));
            }
        }
        rewinds
    }

    /// The heights each of `ids` was truncated to so far.
    fn truncated<const N: usize>(&mut self, ids: [WalletId; N]) -> [Vec<u32>; N] {
        let rewinds = self.rewinds();
        ids.map(|id| rewinds.iter().filter(|r| r.0 == id).map(|r| r.1).collect())
    }

    /// [`later_refreshes`] on `chain`, its blocks mined as [`mined_dgw`] mines Y's.
    async fn later_refreshes(&mut self, mut chain: Vec<Header>) {
        for salt in 20..23 {
            for _ in 0..2 {
                let _ = self.manager.tick(&self.network).await;
            }
            let tip = mined_dgw(&chain, chain.len(), 1, salt)[0];
            self.host.send(&[tip]).await;
            chain.push(tip);
            let next = moved(&mut self.sub, &tip, None).await;
            let _ = self.manager.handle_chain_item(next, &self.network).await;
        }
    }

    /// Y's last block and [`Self::later_refreshes`], which place U on Y.
    async fn place_u(&mut self, keep: usize, y: &[Header]) {
        self.host.send(&y[4..]).await;
        let next = moved(&mut self.sub, &y[4], None).await;
        let _ = self.manager.handle_chain_item(next, &self.network).await;
        self.later_refreshes([&self.a[..keep], y].concat()).await;
    }
}

/// BL-1177: per floor of U in [`FLOORS_ABOVE_4`], [`FrontierCut::fork_at`] at `keep` with `scan`
/// and `stored`: after the `Resync`, U's and P's truncations, whether U is unplaced
/// and the trip; after [`FrontierCut::place_u`], U's balance and the trip. U is owed nothing at
/// the cut: it is not truncated, does not trip, and waits for the placement. P, placed, is owed
/// the cut's fork at `keep` as before. Y left A7's payment, so U ends with 0, and nothing trips.
async fn cut_with_u_unplaced(keep: usize, scan: Scan, stored: bool) {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        let mut rig = FrontierCut::new([lock, None, None], scan).await;
        let (u, p) = (rig.u, rig.p);
        let y = rig.fork_at(keep, stored).await;
        let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
        let at_cut = (rig.truncated([u, p]), unplaced, rig.host.fail().reason());
        rig.place_u(keep, &y).await;
        let balance = wallet_state(&*rig.wallets.read().await, &u).balance;
        seen.push((lock, at_cut, balance, rig.host.fail().reason()));
    }
    let p_owed = vec![anchor + keep as u32];
    let owed = |lock| (lock, ([vec![], p_owed.clone()], true, None), 0, None);
    assert_eq!(seen, [owed(None), owed(Some(8))]);
}

/// BL-1177 (U-a): the frontier on A6 leaves Y8's chain at 4, and U's locator block A10 is not in
/// the replaced store: `locators_fork`'s last arm finds that fork for U, below its applied A10.
#[tokio::test]
async fn a_frontier_cut_owes_nothing_to_an_unplaced_wallet_whose_locator_block_is_unknown() {
    cut_with_u_unplaced(4, Scan::Committed, false).await;
}

/// BL-1177 (U-c): A7…A10 are stored before Y wins, so U's locator block A10 leaves Y8's chain at
/// 4, and `locators_fork`'s `Forks` arm finds that fork for U.
#[tokio::test]
async fn a_frontier_cut_owes_nothing_to_an_unplaced_wallet_whose_locator_block_left_it() {
    cut_with_u_unplaced(4, Scan::Committed, true).await;
}

/// BL-1177: with no frontier, Y3…Y6 fork A at 2, below the scan's seed A4: the `Resync`'s seed
/// fork, 2, is owed to each placed wallet not shown on the chain, L, whose A4 left, and P, which
/// has no locator and which nothing else owes it, and not to U, unplaced.
#[tokio::test]
async fn a_seed_fork_owes_nothing_to_an_unplaced_wallet() {
    cut_with_u_unplaced(2, Scan::Seeded, false).await;
}

/// BL-1177 (DEC-2771 (v)): in U-a's shape, U's record at A7 departs at 4 while U is unplaced.
/// The cut owes U nothing, and its placement on Y by the open rule (DEC-2638) owes U its own
/// locator's fork, 4: with no floor, or a real ChainLock floor on A3, below the fork, or on A4,
/// at it, U is truncated to 4. Under one on A8, above it, the open rule's `Open` rewind resets
/// U to its birth (BL-1153). U ends without A7's payment, and nothing trips.
#[tokio::test]
async fn an_unplaced_wallet_is_owed_its_own_fork_at_its_placement() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in [None, Some(3), Some(4), Some(8)] {
        let mut rig = FrontierCut::new([lock, None, None], Scan::Committed).await;
        let u = rig.u;
        let y = rig.fork_at(4, false).await;
        let [at_cut] = rig.truncated([u]);
        rig.place_u(4, &y).await;
        let rewinds = rig.rewinds().into_iter().filter(|r| r.0 == u);
        let placed: Vec<_> = rewinds.map(|(_, height, reset)| (height, reset)).collect();
        let balance = wallet_state(&*rig.wallets.read().await, &u).balance;
        seen.push((lock, at_cut, placed, balance, rig.host.fail().reason()));
    }
    let owed = |lock, placed| (lock, vec![], vec![placed], 0, None);
    let truncated = [None, Some(3), Some(4)].map(|lock| owed(lock, (anchor + 4, false)));
    assert_eq!(seen, [truncated.to_vec(), vec![owed(Some(8), (0, true))]].concat());
}

/// BL-1177 (DEC-2771 (vi)): a `Reorg` whose frontier fork is lower than its own. In
/// [`FrontierCut`] with no frontier, Y3…Y7 fork A at 2, and the frontier is put on Y5, as a
/// first batch stored on Y before the filters subscriber reads Y puts it. Z4…Z9 then fork A at
/// 3 with more work, and the subscriber reads one `Reorg` from A6 to Z9: its own fork is 3, the
/// frontier's 2. The frontier call owes P, which has no locator and applied A4, the frontier's
/// fork, and L its locator's fork, 3; BL-1151's loop owes both 3. P is owed 2, the lower, and L
/// 3. U, unplaced, is owed nothing, and the later refreshes place it on Z at its locator's fork,
/// 3, without A7's payment. With no floor on P, or a real ChainLock floor on A2, nothing trips;
/// under one on A3, above 2, P refuses and the fail-stop trips, and the open rule still places U.
#[tokio::test]
async fn a_reorg_with_a_lower_frontier_fork_owes_each_placed_wallet_its_lower_fork() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in [None, Some(2), Some(3)] {
        let mut rig = FrontierCut::new([None, None, lock], Scan::Seeded).await;
        let (u, l, p) = (rig.u, rig.l, rig.p);
        let y = rig.host.branch(&rig.a, 2, 5, 3).await;
        rig.manager.frontier = Some(core_hash(&y[2]));
        let z = rig.host.branch(&rig.a, 3, 6, 4).await;
        assert_eq!(rig.host.pinned().tip().hash, z[5].hash(), "Z9 has more work than Y7");
        let next = moved(&mut rig.sub, &z[5], Some(anchor + 3)).await;
        let _ = rig.manager.handle_chain_item(next, &rig.network).await;
        let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
        let refused = format!("the wallets refused the reorg to {}", anchor + 2);
        let trip = rig.host.fail().reason().map(|r| r.starts_with(&refused));
        let at_cut = (rig.truncated([p, l, u]), unplaced, trip);
        let chain = [&rig.a[..3], &z[..]].concat();
        later_refreshes(&rig.host, &mut rig.manager, &mut rig.sub, &rig.network, chain).await;
        let [placed] = rig.truncated([u]);
        let balance = wallet_state(&*rig.wallets.read().await, &u).balance;
        seen.push((lock, at_cut, placed, balance));
    }
    let owed = |lock, cut, trip| (lock, (cut, true, trip), vec![anchor + 3], 0);
    let cut = [vec![anchor + 2], vec![anchor + 3], vec![]];
    let refused = owed(Some(3), [vec![], vec![], vec![]], Some(true));
    assert_eq!(seen, [owed(None, cut.clone(), None), owed(Some(2), cut, None), refused]);
}

/// BL-1177 (DEC-2775), a unit guard on the split's contract for future debt sources: with U
/// unplaced, a placed wallet owed its own fork below the seed's in the same cut is paid the lower.
/// No reachable cut builds this state today: P's applied X2, on a branch that left A at 1, is set
/// directly. Y forks A at 2 with the scan seeded on L's A4, so L, whose A4 left, and P, with no
/// locator, are owed 2, and P also 1 for X2. P is truncated to 1, L to 2, and U, unplaced, not at
/// all; nothing trips.
#[tokio::test]
async fn a_placed_wallet_owed_below_the_seed_fork_is_paid_the_lower_while_one_is_unplaced() {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let (u, l, p) = (rig.u, rig.l, rig.p);
    let x = rig.host.branch(&rig.a, 1, 2, 5).await;
    assert_eq!(rig.host.pinned().tip().hash, rig.a[5].hash(), "A6 has more work than X3");
    rig.manager.applied.lock().await.insert((anchor + 2, core_hash(&x[0]), p, 0));
    rig.fork_at(2, false).await;
    let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
    let at_cut = (rig.truncated([p, l, u]), unplaced, rig.host.fail().reason());
    assert_eq!(at_cut, ([vec![anchor + 1], vec![anchor + 2], vec![]], true, None));
}

/// BL-1177 (DEC-2780 (b)), the guard's other side: with U unplaced, a placed wallet owed its own
/// fork above the seed's in the same cut is paid the seed's. P's applied X4, on a branch that left
/// Y at 3, is set directly; Y forks A at 2 with the scan seeded on L's A4, so L, whose A4 left,
/// and P, with no locator, are owed 2, and P also 3 for X4. P and L are truncated to 2, and U,
/// unplaced, not at all; nothing trips.
#[tokio::test]
async fn a_placed_wallet_owed_above_the_seed_fork_is_paid_the_seed_fork_while_one_is_unplaced() {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let (u, l, p) = (rig.u, rig.l, rig.p);
    rig.host.lag_now(SubKind::Filters);
    let y = mined_dgw(&rig.a, 2, 5, 2);
    rig.host.send(&y[..4]).await;
    let x = mined_dgw(&[&rig.a[..2], &y[..1]].concat(), 3, 2, 7);
    rig.host.send(&x).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y6 has more work than X5");
    rig.manager.applied.lock().await.insert((anchor + 4, core_hash(&x[0]), p, 0));
    let next = resync(&mut rig.sub, ResyncWhy::Lag).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
    let at_cut = (rig.truncated([p, l, u]), unplaced, rig.host.fail().reason());
    assert_eq!(at_cut, ([vec![anchor + 2], vec![anchor + 2], vec![]], true, None));
}

/// BL-1177 (review r1 F1): an id R the store never had, with no removal counted so its entry's
/// count still matches, holds an applied X2 that left A at 1, while U is unplaced. The seed cut at
/// 2 owes R 1, which no wallet pays, and its entry goes at that cut; Y9's `Advanced`, read with the
/// frontier on Y8, owes nothing and keeps the frontier. A wallet removed through `remove_wallet`
/// has a raised count, so its entry is owed nothing and leaves the set at the cut.
#[tokio::test]
async fn a_removed_wallets_departed_entry_goes_at_the_cut_while_one_is_unplaced() {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let r: WalletId = [0xee; 32];
    let x = rig.host.branch(&rig.a, 1, 2, 5).await;
    let entry = (anchor + 2, core_hash(&x[0]), r, 0);
    rig.manager.applied.lock().await.insert(entry);
    let y = rig.fork_at(2, false).await;
    let kept_after_cut = rig.manager.applied.lock().await.contains(&entry);
    rig.manager.frontier = Some(core_hash(&y[3]));
    rig.host.send(&y[4..]).await;
    let next = moved(&mut rig.sub, &y[4], None).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let kept_after_next = rig.manager.applied.lock().await.contains(&entry);
    let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&rig.u));
    let seen = (kept_after_cut, kept_after_next, rig.manager.frontier, unplaced);
    assert_eq!(seen, (false, false, Some(core_hash(&y[3])), true));
}

/// BL-1177 (DEC-2783): a block applied for a wallet while it is unplaced. U, committed at A10, is
/// unplaced after the `Generation` resync, and L at A4. While the subscriber lags, A1…A12 are
/// stored and the filters for 5…12 served, the one at 11 paying U: the scan asks for A11 for U
/// alone, and A11 is recorded as applied for U, as the blocks manager records a batch's wallets.
/// Y5…Y8 forks A at 4 with more work and a tip below U's height: the cut owes U nothing and keeps
/// its entry, and Y9's `Advanced`, read with the frontier on Y8, keeps the frontier. Y10 places
/// U: the open rule truncates it to 4, the cut owes it A11's fork, 4, and the entry goes.
#[tokio::test]
async fn a_block_applied_for_an_unplaced_wallet_is_owed_after_its_placement() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(12, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[7, 2], &[9, 2]).await;
    let (u, l) = (ids[0], ids[1]);
    let locator = |n: usize| a[..n].iter().rev().map(core_hash).collect::<Vec<_>>();
    for (id, at) in [(u, 10), (l, 4)] {
        wallets.update_wallet_synced_checkpoint(&id, anchor + at, locator(at as usize));
        wallets.update_wallet_last_processed_height(&id, anchor + at);
    }
    let u_addr = wallets.get_wallet_info(&u).unwrap().monitored_addresses()[0].clone();
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    let mut wallet_events = wallets.read().await.subscribe_events();
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a[..12]).await;
    let mut filters = vec![FILTER.to_vec(); 8];
    filters[6] = paying(&a[10], &u_addr);
    store_filter_headers_of(&host, anchor + 5, &filters).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 5,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    };
    let mut events = manager.handle_sync_event(&stored, &network).await.unwrap();
    for (header, filter) in a[4..12].iter().zip(&filters) {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        events.extend(manager.answer(peer, msg, &network).await.unwrap());
    }
    events.extend(manager.tick(&network).await.unwrap());
    let mut asked = Vec::new();
    for event in &events {
        if let SyncEvent::BlocksNeeded {
            blocks,
            ..
        } = event
        {
            asked.extend(blocks.iter().map(|(key, ids)| (key.height(), ids.clone())));
        }
    }
    assert_eq!(asked, [(anchor + 11, BTreeSet::from([u]))], "A11 is asked for U alone");
    let unplaced =
        |set: &Option<(_, BTreeSet<WalletId>)>| set.as_ref().is_some_and(|s| s.1.contains(&u));
    assert!(unplaced(&manager.unplaced), "U is unplaced at the scan");
    assert!(anchor + 11 > wallets.read().await.synced_height(), "A11 is recorded");
    let entry = (anchor + 11, core_hash(&a[10]), u, 0);
    manager.applied.lock().await.insert(entry);
    let mut truncated = || {
        let mut heights = Vec::new();
        while let Ok(event) = wallet_events.try_recv() {
            if let WalletEvent::ChainTruncated {
                wallet_id,
                height,
                ..
            } = event
            {
                heights.extend((wallet_id == u).then_some(height));
            }
        }
        heights
    };
    host.lag_now(SubKind::Filters);
    let y = mined_dgw(&a, 4, 6, 2);
    host.send(&y[..4]).await;
    assert_eq!(host.pinned().tip().hash, y[3].hash(), "Y8 has more work than A12");
    let next = resync(&mut sub, ResyncWhy::Lag).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let kept = manager.applied.lock().await.contains(&entry);
    let at_cut = (kept, unplaced(&manager.unplaced), truncated());
    manager.frontier = Some(core_hash(&y[3]));
    host.send(&y[4..5]).await;
    let next = moved(&mut sub, &y[4], None).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let (kept, frontier) = (manager.applied.lock().await.contains(&entry), manager.frontier);
    let at_y9 =
        (kept, unplaced(&manager.unplaced), frontier == Some(core_hash(&y[3])), truncated());
    host.send(&y[5..]).await;
    let next = moved(&mut sub, &y[5], None).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let kept = manager.applied.lock().await.contains(&entry);
    let at_y10 = (kept, unplaced(&manager.unplaced), truncated());
    let seen = (at_cut, at_y9, at_y10, host.fail().reason());
    let wanted =
        ((true, true, vec![]), (true, true, true, vec![]), (false, false, vec![anchor + 4]));
    assert_eq!(seen, (wanted.0, wanted.1, wanted.2, None));
}

/// BL-1177 (DEC-2774 (vii)): a cut that owes only an unplaced wallet. With [`Scan::Ahead`], L
/// and P stay at A4, and Y6…Y9 fork A at 5: the frontier call owes U, unplaced, the frontier's
/// fork, 5, and no placed wallet anything, L's A4 being on Y and P having applied nothing above
/// it. No debt is kept back: the filters for Y6…Y9 then commit L and P on Y9. Y10 places U,
/// owed only its own locator's fork, 5: truncated there with no floor, reset to its birth under
/// a real ChainLock floor on A8 (BL-1153). U ends without A7's payment, and nothing trips.
#[tokio::test]
async fn a_cut_owing_only_an_unplaced_wallet_keeps_back_no_commit() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        let mut rig = FrontierCut::new([lock, None, None], Scan::Ahead).await;
        let (u, l, p) = (rig.u, rig.l, rig.p);
        let y = rig.fork_at(5, false).await;
        let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
        let at_cut = (rig.truncated([u]), unplaced, rig.host.fail().reason());
        scan_to(&rig.host, &mut rig.manager, &rig.network, 6, 9).await;
        let wallets = rig.wallets.read().await;
        let synced = [l, p].map(|id| wallet_state(&wallets, &id).synced_height);
        drop(wallets);
        rig.place_u(5, &y).await;
        let rewinds = rig.rewinds().into_iter().filter(|r| r.0 == u);
        let placed: Vec<_> = rewinds.map(|(_, height, reset)| (height, reset)).collect();
        let balance = wallet_state(&*rig.wallets.read().await, &u).balance;
        seen.push((lock, at_cut, synced, placed, balance, rig.host.fail().reason()));
    }
    let owed =
        |lock, placed| (lock, ([vec![]], true, None), [anchor + 9; 2], vec![placed], 0, None);
    assert_eq!(seen, [owed(None, (anchor + 5, false)), owed(Some(8), (0, true))]);
}

/// BL-1177, the control: [`FrontierCut::fork_at`] at 4 owes the frontier's fork to L, placed on
/// A with A5 and A6 scanned for it. L is truncated to 4 with no floor; under a real ChainLock
/// floor on A5, above the fork, the rewind is refused and the fail-stop trips (DEC-2619 (3)).
#[tokio::test]
async fn a_frontier_cut_owes_its_fork_to_a_placed_wallet_whose_blocks_left_it() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for l_lock in [None, Some(5)] {
        let mut rig = FrontierCut::new([None, l_lock, None], Scan::Committed).await;
        rig.fork_at(4, false).await;
        let l = rig.l;
        let refused = format!("refused the reorg to {}", anchor + 4);
        let tripped = rig.host.fail().reason().is_some_and(|r| r.contains(&refused));
        let [truncated] = rig.truncated([l]);
        seen.push((l_lock, truncated, tripped));
    }
    assert_eq!(seen, [(None, vec![anchor + 4], false), (Some(5), vec![], true)]);
}

/// BL-1151 (S-c1, DEC-2659 (2)(a)): U is unplaced above A6's tip when X5…X7 fork A at 4, and
/// the `Reorg` to X7 is read. U's blocks above 4 are above the tip, and the open rule places it
/// once a tip reaches it (DEC-2638), so the `Reorg`'s own fork owes it nothing. A comes back,
/// with A11…A13 the heavier, read by a lagged `Resync`, which places U on A, where its blocks
/// are. U keeps its payment through the later refreshes, and nothing trips.
#[tokio::test]
async fn a_reorg_owes_an_unplaced_wallet_nothing() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        let (host, mut manager, mut sub, wallets, u, a) = unplaced_above_a6(lock).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut events = wallets.read().await.subscribe_events();
        let before = wallet_state(&*wallets.read().await, &u);
        let x = host.branch(&a, 4, 3, 2).await;
        assert_eq!(host.pinned().tip().hash, x[2].hash(), "X7 has more work than A6");
        let next = moved(&mut sub, &x[2], Some(anchor + 4)).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let unchanged = wallet_state(&*wallets.read().await, &u) == before;
        let at_x = (truncated_heights(&mut events), unchanged, host.fail().reason());
        if at_x.2.is_some() {
            let balance = wallet_state(&*wallets.read().await, &u).balance;
            seen.push((lock, at_x, balance, host.fail().reason()));
            continue;
        }
        host.lag_now(SubKind::Filters);
        host.send(&a[6..]).await;
        let grown = host.branch(&a, 10, 3, 3).await;
        assert_eq!(host.pinned().tip().hash, grown[2].hash(), "A13 has more work than X7");
        let next = resync(&mut sub, ResyncWhy::Lag).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let chain = [&a[..], &grown[..]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let balance = wallet_state(&*wallets.read().await, &u).balance;
        seen.push((lock, at_x, balance, host.fail().reason()));
    }
    let wanted = |lock| (lock, (vec![], true, None), 100_007, None);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1151 (S-c2, the row's shape): U as in [`a_reorg_owes_an_unplaced_wallet_nothing`], but
/// X5…X7 come while the filters subscriber lags, so their notice is a `Resync{Lag}`, which owes
/// U nothing. A comes back, with A11…A13 the heavier, and the `Reorg` to A13, forking X at 4,
/// reaches U's checkpoint: the open rule places U on A, where its blocks are, and the `Reorg`'s
/// own fork owes it nothing, since it lost no block. U keeps its payment through the later
/// refreshes, and nothing trips.
#[tokio::test]
async fn a_reorg_onto_the_blocks_of_a_wallet_it_places_owes_it_nothing() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        let (host, mut manager, mut sub, wallets, u, a) = unplaced_above_a6(lock).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut events = wallets.read().await.subscribe_events();
        let before = wallet_state(&*wallets.read().await, &u);
        host.lag_now(SubKind::Filters);
        let x = host.branch(&a, 4, 3, 2).await;
        assert_eq!(host.pinned().tip().hash, x[2].hash(), "X7 has more work than A6");
        let next = resync(&mut sub, ResyncWhy::Lag).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let unchanged = wallet_state(&*wallets.read().await, &u) == before;
        let at_x = (truncated_heights(&mut events), unchanged, host.fail().reason());
        host.send(&a[6..]).await;
        let grown = host.branch(&a, 10, 3, 3).await;
        assert_eq!(host.pinned().tip().hash, grown[2].hash(), "A13 has more work than X7");
        let next = moved(&mut sub, &grown[2], Some(anchor + 4)).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let unchanged = wallet_state(&*wallets.read().await, &u) == before;
        let at_a = (truncated_heights(&mut events), unchanged, host.fail().reason());
        let chain = [&a[..], &grown[..]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let balance = wallet_state(&*wallets.read().await, &u).balance;
        seen.push((lock, at_x, at_a, balance, host.fail().reason()));
    }
    let wanted = |lock| (lock, (vec![], true, None), (vec![], true, None), 100_007, None);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1151, the control: U as in [`unplaced_above_a6`], but A7…A10 come before X, so A10's
/// notice places U on A. X5…X11 then fork A at 4 with more work: U's blocks above 4 left, and
/// the `Reorg`'s own fork is owed to it. U is truncated to 4 with no floor and under a real
/// ChainLock floor at 3, below the fork; under one at 8, above it, U refuses and the fail-stop
/// trips.
#[tokio::test]
async fn a_reorg_owes_a_placed_wallet_whose_blocks_left_its_fork() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in [None, Some(3), Some(8)] {
        let (host, mut manager, mut sub, wallets, u, a) = unplaced_above_a6(lock).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let mut events = wallets.read().await.subscribe_events();
        host.send(&a[6..]).await;
        let next = moved(&mut sub, &a[9], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        assert!(manager.unplaced.as_ref().is_none_or(|(_, ids)| !ids.contains(&u)), "U is placed");
        assert!(truncated_heights(&mut events).is_empty(), "U is on A");
        let x = host.branch(&a, 4, 7, 2).await;
        assert_eq!(host.pinned().tip().hash, x[6].hash(), "X11 has more work than A10");
        let next = moved(&mut sub, &x[6], Some(anchor + 4)).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let refused = format!("refused the reorg to {}", anchor + 4);
        let tripped = host.fail().reason().is_some_and(|r| r.contains(&refused));
        seen.push((lock, truncated_heights(&mut events), tripped));
    }
    let owed = |lock| (lock, vec![anchor + 4], false);
    assert_eq!(seen, [owed(None), owed(Some(3)), (Some(8), vec![], true)]);
}

/// BL-1181: [`FrontierCut::with_u_on`] Y at 3, U unplaced above A6 with a real ChainLock on
/// Y`lock` when given, and the scan seeded on L's A4 with no frontier. Y4…Y12 then come with
/// more work, read as one `Reorg` from A6, or as a `Resync{Lag}` when `lagging`: its tip places
/// U on its own blocks, and A4 left at 3. Returns U's and L's truncations and the trip after the
/// notice, then U's balance and the trip after later refreshes.
async fn seed_left_with_u_placed_on_its_blocks(
    lock: Option<u32>,
    lagging: bool,
) -> (Option<u32>, ([Vec<u32>; 2], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::with_u_on(Some(3), [lock, None, None], Scan::Seeded).await;
    let (u, l) = (rig.u, rig.l);
    let y = mined_dgw(&rig.a, 3, 9, 2);
    if lagging {
        rig.host.lag_now(SubKind::Filters);
    }
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[8].hash(), "Y12 has more work than A6");
    let next = match lagging {
        true => resync(&mut rig.sub, ResyncWhy::Lag).await,
        false => moved(&mut rig.sub, &y[8], Some(anchor + 3)).await,
    };
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
    assert!(!unplaced, "Y12 places U");
    let at_cut = (rig.truncated([u, l]), rig.host.fail().reason());
    rig.later_refreshes([&rig.a[..3], &y[..]].concat()).await;
    let balance = wallet_state(&*rig.wallets.read().await, &u).balance;
    (lock, at_cut, balance, rig.host.fail().reason())
}

/// BL-1181 (S-1), the row's shape: U, committed at Y10 in an earlier generation, is placed on
/// its own blocks by the `Reorg` to Y12, whose fork, 3, leaves the scan's seed A4. U lost
/// nothing: it is not truncated, does not trip under a real ChainLock floor on Y8, and keeps
/// Y7's payment through later refreshes. L, whose A4 left, is truncated to 3.
#[tokio::test]
async fn a_seed_fork_is_not_owed_to_a_wallet_a_reorg_places_on_its_blocks() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        seen.push(seed_left_with_u_placed_on_its_blocks(lock, false).await);
    }
    let wanted = |lock| (lock, ([vec![], vec![anchor + 3]], None), 100_007, None);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1181 (S-1, lagging): as in
/// [`a_seed_fork_is_not_owed_to_a_wallet_a_reorg_places_on_its_blocks`], with Y read as a
/// `Resync{Lag}`: the keeping call owes L its locator's fork, 3, and U nothing.
#[tokio::test]
async fn a_seed_fork_is_not_owed_to_a_wallet_a_lagging_resync_places_on_its_blocks() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        seen.push(seed_left_with_u_placed_on_its_blocks(lock, true).await);
    }
    let wanted = |lock| (lock, ([vec![], vec![anchor + 3]], None), 100_007, None);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1181, the control: as in
/// [`a_seed_fork_is_not_owed_to_a_wallet_a_reorg_places_on_its_blocks`], but Y stops at Y9,
/// below U's checkpoint, so U stays unplaced and L, whose A4 left at 3, is the one placed wallet
/// with a locator. L is owed 3: it is truncated there with no floor, and under a real ChainLock
/// floor on A4, above the fork, it refuses and the fail-stop trips (DEC-2619 (3)). U, unplaced,
/// is not truncated.
#[tokio::test]
async fn a_seed_fork_is_owed_to_the_placed_wallet_whose_locator_left() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in [None, Some(4)] {
        let mut rig = FrontierCut::with_u_on(Some(3), [None, lock, None], Scan::Seeded).await;
        let (u, l) = (rig.u, rig.l);
        let y = mined_dgw(&rig.a, 3, 6, 2);
        rig.host.send(&y).await;
        assert_eq!(rig.host.pinned().tip().hash, y[5].hash(), "Y9 has more work than A6");
        let next = moved(&mut rig.sub, &y[5], Some(anchor + 3)).await;
        let _ = rig.manager.handle_chain_item(next, &rig.network).await;
        let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&u));
        let refused = format!("the wallets refused the reorg to {}", anchor + 3);
        let trip = rig.host.fail().reason().map(|r| r.starts_with(&refused));
        seen.push((lock, rig.truncated([u, l]), unplaced, trip));
    }
    let truncated = (None, [vec![], vec![anchor + 3]], true, None);
    assert_eq!(seen, [truncated, (Some(4), [vec![], vec![]], true, Some(true))]);
}

/// BL-1182: what takes a wallet's place after its removal.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Insert {
    /// No removal: the wallet stays.
    Kept,
    /// Its keys again, under its id, as a re-import of its mnemonic does.
    Same,
    /// A wallet with other keys, under another id.
    Other,
}

/// BL-1182: a mnemonic none of [`MNEMONICS`] has.
const OTHER_MNEMONIC: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";

/// BL-1182: `id` removed and a wallet inserted, as `insert` says: paid 100_000 + `paid` at
/// `chain`'s block there, committed at `at` with `chain`'s locator and processed to `processed`,
/// with a real ChainLock on `chain`'s block at `lock` when given. Returns the new wallet's id.
async fn reinsert(
    wallets: &RwLock<Wallets>,
    id: &WalletId,
    insert: Insert,
    chain: &[Header],
    [paid, at, processed]: [u32; 3],
    lock: Option<u32>,
) -> WalletId {
    let mut wallets = wallets.write().await;
    let (wallet, _) = wallets.remove_wallet(id).expect("the wallet is in the store");
    let new = insert_paid(&mut wallets, wallet, insert, chain, [paid, at, processed], lock).await;
    assert_eq!(new == *id, insert == Insert::Same);
    new
}

/// BL-1191: the insert half of [`reinsert`]: `wallet`'s keys again for [`Insert::Same`], else
/// other keys, paid, committed and processed as [`reinsert`] says. Returns the new wallet's id.
async fn insert_paid(
    wallets: &mut Wallets,
    wallet: key_wallet::wallet::Wallet,
    insert: Insert,
    chain: &[Header],
    [paid, at, processed]: [u32; 3],
    lock: Option<u32>,
) -> WalletId {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    use key_wallet::wallet::ManagedWalletInfo;
    let anchor = Host::anchor_height();
    let new = match insert {
        Insert::Same => {
            let info = ManagedWalletInfo::from_wallet(&wallet, 0);
            wallets.insert_wallet(wallet, info).expect("its id is free again")
        }
        _ => wallets
            .create_wallet_from_mnemonic(
                OTHER_MNEMONIC,
                0,
                key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
            )
            .expect("wallet"),
    };
    let header = &chain[paid as usize - 1];
    let block = paying_block(wallets, &new, header, 100_000 + u64::from(paid));
    let ids = BTreeSet::from([new]);
    let result = wallets.process_block_for_wallets(&block, core_hash(header), anchor + paid, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "the block pays the new wallet");
    let locator = chain[..at as usize].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&new, anchor + at, locator);
    wallets.update_wallet_last_processed_height(&new, anchor + processed);
    if let Some(lock) = lock {
        let info = wallets.get_wallet_info_mut(&new).expect("wallet info");
        info.apply_chain_lock(ChainLock {
            block_hash: core_hash(&chain[lock as usize - 1]),
            ..ChainLock::dummy(anchor + lock)
        });
        assert_eq!(info.finality_floor(), anchor + lock);
    }
    new
}

/// BL-1182 (R-1): [`FrontierCut::new`] seeded on L's A4, with A6 applied to L past its
/// checkpoint and recorded as applied for it, though it pays L nothing; kept, L has a real
/// ChainLock on A`lock` when given. Y6…Y9 fork A at 5 with more work. Before their `Reorg` is
/// read, L is removed and, as `insert` says, a wallet takes its place: paid at Y7 above its
/// checkpoint on A4, processed to Y8, with a real ChainLock on Y`lock` when given. The `Reorg`
/// places it on A6 first. Returns its truncations and the trip after the `Reorg`, then its
/// balance and the trip after later refreshes.
async fn departed_entry_after(
    insert: Insert,
    lock: Option<u32>,
) -> (([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let kept_lock = lock.filter(|_| insert == Insert::Kept);
    let mut rig = FrontierCut::new([None, kept_lock, None], Scan::Seeded).await;
    let l = rig.l;
    rig.wallets.write().await.update_wallet_last_processed_height(&l, anchor + 6);
    let entry = (anchor + 6, core_hash(&rig.a[5]), l, 0);
    assert!(entry.0 > rig.wallets.read().await.synced_height(), "A6 is recorded");
    rig.manager.applied.lock().await.insert(entry);
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    let on_y = [&rig.a[..5], &y[..]].concat();
    let id = match insert {
        Insert::Kept => l,
        _ => reinsert(&rig.wallets, &l, insert, &on_y, [7, 4, 8], lock).await,
    };
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let at_cut = (rig.truncated([id]), rig.host.fail().reason());
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
    (at_cut, balance, rig.host.fail().reason())
}

/// BL-1182 (R-1), the row's shape: L's departed A6 is owed, at the `Reorg`, to the wallet
/// re-inserted under L's id, though it never applied A6 and its blocks and records are on Y.
/// Wanted: it is not truncated, does not trip under a real ChainLock floor on Y8, and keeps
/// Y7's payment through later refreshes.
#[tokio::test]
async fn a_reinserted_wallet_is_not_owed_the_removed_wallets_departed_entry() {
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        seen.push((lock, departed_entry_after(Insert::Same, lock).await));
    }
    let wanted = |lock| (lock, (([vec![]], None), 100_007, None));
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1182 (R-1), the controls: kept, L is owed its departed A6's fork, 5: truncated there with
/// no floor, keeping A2's payment, and refusing under its real ChainLock floor on A6, which
/// trips the fail-stop. A wallet with other keys, inserted after L's removal as in
/// [`a_reinserted_wallet_is_not_owed_the_removed_wallets_departed_entry`], is owed nothing.
#[tokio::test]
async fn a_departed_entry_is_owed_to_its_own_wallet_and_not_to_another_inserted_after_it() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for (insert, lock) in [
        (Insert::Kept, None),
        (Insert::Kept, Some(6)),
        (Insert::Other, None),
        (Insert::Other, Some(8)),
    ] {
        let (at_cut, balance, trip) = departed_entry_after(insert, lock).await;
        let refused = format!("the wallets refused the reorg to {}", anchor + 5);
        let trip = trip.map(|r| r.starts_with(&refused));
        seen.push((insert, lock, at_cut.0, at_cut.1.is_some(), balance, trip));
    }
    let owed = vec![anchor + 5];
    assert_eq!(
        seen,
        [
            (Insert::Kept, None, [owed], false, 100_002, None),
            (Insert::Kept, Some(6), [vec![]], true, 100_002, Some(true)),
            (Insert::Other, None, [vec![]], false, 100_007, None),
            (Insert::Other, Some(8), [vec![]], false, 100_007, None),
        ]
    );
}

/// BL-1188: [`FrontierCut::new`] seeded on L's A4, with U and P removed first when `alone`, so
/// no other wallet is owed a fork at a `Reorg`. Each of three cycles processes L to the
/// pinned chain's block 6 and records it as applied for L under L's removal count now, as the
/// blocks manager records it. A branch forking the chain at 5 with more work is sent; for
/// [`Insert::Same`], L is then removed and its keys are inserted again under its id, paid at the
/// branch's block 7 above its checkpoint on A4 and processed to its block 8, as in
/// [`departed_entry_after`]. The branch's `Reorg` is read. Returns L's applied entries after each
/// cycle.
async fn applied_entries_per_cycle(insert: Insert, alone: bool) -> Vec<usize> {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let l = rig.l;
    for id in [rig.u, rig.p].into_iter().filter(|_| alone) {
        rig.wallets.write().await.remove_wallet(&id).expect("the wallet is in the store");
    }
    let mut chain = rig.a[..6].to_vec();
    let mut seen = Vec::new();
    for (blocks, salt) in [(4, 2), (5, 3), (6, 4)] {
        let removals = rig.wallets.read().await.wallet_removals(&l);
        rig.wallets.write().await.update_wallet_last_processed_height(&l, anchor + 6);
        rig.manager.applied.lock().await.insert((anchor + 6, core_hash(&chain[5]), l, removals));
        let branch = mined_dgw(&chain, 5, blocks, salt);
        rig.host.send(&branch).await;
        let tip = branch[branch.len() - 1];
        assert_eq!(rig.host.pinned().tip().hash, tip.hash(), "the branch has more work");
        chain = [&chain[..5], &branch[..]].concat();
        if insert == Insert::Same {
            reinsert(&rig.wallets, &l, insert, &chain, [7, 4, 8], None).await;
        }
        let next = moved(&mut rig.sub, &tip, Some(anchor + 5)).await;
        let _ = rig.manager.handle_chain_item(next, &rig.network).await;
        seen.push(rig.manager.applied.lock().await.iter().filter(|e| e.2 == l).count());
    }
    seen
}

/// BL-1188 (DEC-2886 (d)): the entries a removed insert of L applied leave the set at the next
/// cut after the removal, so they do not grow by one per remove-then-reorg cycle, with other
/// wallets owed a fork at the `Reorg` or with L alone.
#[tokio::test]
async fn a_removed_inserts_departed_entries_do_not_grow_per_reinsert_and_reorg() {
    let mut seen = Vec::new();
    for alone in [false, true] {
        seen.push((alone, applied_entries_per_cycle(Insert::Same, alone).await));
    }
    assert_eq!(seen, [(false, vec![0, 0, 0]), (true, vec![0, 0, 0])]);
}

/// BL-1188, the control: kept, L is owed each branch's fork, 5, at its `Reorg`, and the rewind
/// drops L's departed entry: none is left after any cycle, with U and P or with L alone.
#[tokio::test]
async fn a_kept_wallets_departed_entry_leaves_at_each_reorg() {
    let mut seen = Vec::new();
    for alone in [false, true] {
        seen.push((alone, applied_entries_per_cycle(Insert::Kept, alone).await));
    }
    assert_eq!(seen, [(false, vec![0, 0, 0]), (true, vec![0, 0, 0])]);
}

/// BL-1188: [`FrontierCut::new`] seeded on L's A4, with A6 recorded as applied for L and for P.
/// L is then removed for good, and A7's `Advanced`, which leaves no block, is read. Wanted: L's
/// entry leaves the applied set at that cut, and P's, whose wallet is in the store, stays.
#[tokio::test]
async fn a_wallet_removed_for_good_leaves_the_applied_set_at_the_next_cut() {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let entries = [rig.l, rig.p].map(|id| (anchor + 6, core_hash(&rig.a[5]), id, 0));
    rig.manager.applied.lock().await.extend(entries);
    rig.wallets.write().await.remove_wallet(&rig.l).expect("the wallet is in the store");
    rig.host.send(&rig.a[6..7]).await;
    let next = moved(&mut rig.sub, &rig.a[6], None).await;
    rig.manager.handle_chain_item(next, &rig.network).await.unwrap();
    let applied = rig.manager.applied.lock().await;
    assert_eq!(entries.map(|e| applied.contains(&e)), [false, true]);
}

/// BL-1188: [`FrontierCut::new`] seeded on L's A4; for [`Insert::Same`], L is removed and its keys
/// are inserted again under its id, paid at A2 and committed at A4. L is processed to A6, which
/// is recorded as applied for L under its removal count now. A7's `Advanced` is read, then Y6…Y9,
/// forking A at 5 with more work, and their `Reorg`. Returns whether L's entry stays after A7,
/// L's truncations after A7 and after the `Reorg`, and whether the entry stays after it.
async fn present_entry_after(insert: Insert) -> (bool, [Vec<u32>; 1], [Vec<u32>; 1], bool) {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let l = rig.l;
    if insert == Insert::Same {
        reinsert(&rig.wallets, &l, insert, &rig.a, [2, 4, 4], None).await;
    }
    let removals = rig.wallets.read().await.wallet_removals(&l);
    rig.wallets.write().await.update_wallet_last_processed_height(&l, anchor + 6);
    let entry = (anchor + 6, core_hash(&rig.a[5]), l, removals);
    rig.manager.applied.lock().await.insert(entry);
    rig.host.send(&rig.a[6..7]).await;
    let next = moved(&mut rig.sub, &rig.a[6], None).await;
    rig.manager.handle_chain_item(next, &rig.network).await.unwrap();
    let kept = rig.manager.applied.lock().await.contains(&entry);
    let at_advance = rig.truncated([l]);
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A7");
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let left = rig.manager.applied.lock().await.contains(&entry);
    (kept, at_advance, rig.truncated([l]), left)
}

/// BL-1188 (DEC-3262 (2), DEC-3263): the entry of the insert in the store, kept or inserted
/// again under its id, stays through a cut that leaves no block, and once its block has left
/// the chain the `Reorg`'s rewind truncates the wallet at the fork, 5, and drops the entry.
#[tokio::test]
async fn a_present_inserts_departed_entry_stays_until_the_rewind_truncates_it() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for insert in [Insert::Kept, Insert::Same] {
        seen.push((insert, present_entry_after(insert).await));
    }
    let wanted = |insert| (insert, (true, [vec![]], [vec![anchor + 5]], false));
    assert_eq!(seen, [wanted(Insert::Kept), wanted(Insert::Same)]);
}

/// BL-1182 (R-2): [`FrontierCut::new`] seeded on L's A4, then A7's `Advanced`: U is unplaced
/// above A7, and A7, which pays it, is recorded as applied for it; kept, U has a real ChainLock
/// on A`lock` when given. Y5…Y8 fork A at 4 with more work and a tip below U's checkpoint, read
/// by a lagged `Resync`: the cut keeps U's entry. U is then removed and, as `insert` says, a
/// wallet takes its place: paid at Y7, committed at Y10 with Y's locator and processed to it,
/// with a real ChainLock on Y`lock` when given. A tick leaves it unplaced, above Y8, and
/// Y9…Y12's `Advanced` places it.
/// Returns whether the entry stays after the `Resync` and the new wallet is unplaced after the
/// tick, its truncations and the trip after Y12, then its balance and the trip after later
/// refreshes.
async fn unplaced_entry_after(
    insert: Insert,
    lock: Option<u32>,
) -> ((bool, bool), ([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let kept_lock = lock.filter(|_| insert == Insert::Kept);
    let mut rig = FrontierCut::new([kept_lock, None, None], Scan::Seeded).await;
    let u = rig.u;
    rig.host.send(&rig.a[6..7]).await;
    let next = moved(&mut rig.sub, &rig.a[6], None).await;
    rig.manager.handle_chain_item(next, &rig.network).await.unwrap();
    let entry = (anchor + 7, core_hash(&rig.a[6]), u, 0);
    assert!(entry.0 > rig.wallets.read().await.synced_height(), "A7 is recorded");
    rig.manager.applied.lock().await.insert(entry);
    rig.host.lag_now(SubKind::Filters);
    let y = mined_dgw(&rig.a, 4, 8, 2);
    rig.host.send(&y[..4]).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y8 has more work than A7");
    let next = resync(&mut rig.sub, ResyncWhy::Lag).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let kept = rig.manager.applied.lock().await.contains(&entry);
    let on_y = [&rig.a[..4], &y[..]].concat();
    let id = match insert {
        Insert::Kept => u,
        _ => reinsert(&rig.wallets, &u, insert, &on_y, [7, 10, 10], lock).await,
    };
    let _ = rig.manager.tick(&rig.network).await;
    let unplaced = rig.manager.unplaced.as_ref().is_some_and(|(_, ids)| ids.contains(&id));
    rig.host.send(&y[4..]).await;
    let next = moved(&mut rig.sub, &y[7], None).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    let at_y12 = (rig.truncated([id]), rig.host.fail().reason());
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
    ((kept, unplaced), at_y12, balance, rig.host.fail().reason())
}

/// BL-1182 (R-2), BL-1177's window: U's A7, kept while U is unplaced, is owed at Y12 to the
/// wallet re-inserted under U's id once the open rule places it, though it never applied A7 and
/// its blocks and records are on Y. Wanted: placed on its own blocks, it is not truncated, does
/// not trip under a real ChainLock floor on Y8, and keeps Y7's payment through later refreshes.
#[tokio::test]
async fn a_wallet_reinserted_while_unplaced_is_owed_only_its_own_fork_at_its_placement() {
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        seen.push((lock, unplaced_entry_after(Insert::Same, lock).await));
    }
    let wanted = |lock| (lock, ((true, true), ([vec![]], None), 100_007, None));
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1182 (R-2), the controls: kept, U is placed at Y12 and owed A7's fork, 4, as its own
/// locator's: truncated there with no floor, and reset to its birth under its real ChainLock
/// floor on A8 (BL-1153), losing A7's payment either way, with no trip. A wallet with other
/// keys, inserted after U's removal as in
/// [`a_wallet_reinserted_while_unplaced_is_owed_only_its_own_fork_at_its_placement`], is placed
/// at Y12 and owed nothing.
#[tokio::test]
async fn an_unplaced_entry_is_owed_to_its_own_wallet_and_not_to_another_inserted_after_it() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for (insert, lock) in [
        (Insert::Kept, None),
        (Insert::Kept, Some(8)),
        (Insert::Other, None),
        (Insert::Other, Some(8)),
    ] {
        let (state, at_y12, balance, trip) = unplaced_entry_after(insert, lock).await;
        seen.push((insert, lock, state, at_y12.0, at_y12.1.is_some(), balance, trip.is_some()));
    }
    let owed = vec![anchor + 4];
    assert_eq!(
        seen,
        [
            (Insert::Kept, None, (true, true), [owed], false, 0, false),
            (Insert::Kept, Some(8), (true, true), [vec![0]], false, 0, false),
            (Insert::Other, None, (true, true), [vec![]], false, 100_007, false),
            (Insert::Other, Some(8), (true, true), [vec![]], false, 100_007, false),
        ]
    );
}

/// BL-1182 (tick order): [`FrontierCut::new`] seeded on L's A4; kept, L has a real ChainLock on
/// A`lock` when given. Y6…Y9 fork A at 5 with more work, and their `Reorg`'s rewind fails, which
/// leaves its cut pending. A′7…A′12 on A6 take the store back, and the blocks manager applies A′7
/// to L and records it as applied for it. Y10…Y15 take the store to Y again: A′7 leaves it. L is
/// then removed and, as `insert` says, a wallet takes its place: paid at Y7 above its checkpoint
/// on A4, processed to Y8, with a real ChainLock on Y`lock` when given. A tick rewinds the
/// pending cut before it reads the wallets. Returns the new wallet's truncations and the trip
/// after the tick, then its balance and the trip after Y15's `Advanced` and later refreshes.
async fn pending_entry_after(
    insert: Insert,
    lock: Option<u32>,
) -> (([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let kept_lock = lock.filter(|_| insert == Insert::Kept);
    let mut rig = FrontierCut::new([None, kept_lock, None], Scan::Seeded).await;
    let l = rig.l;
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    rig.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    assert!(rig.manager.handle_chain_item(next, &rig.network).await.is_err(), "its rewind fails");
    rig.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    let back = mined_dgw(&rig.a, 6, 6, 3);
    rig.host.send(&back).await;
    assert_eq!(rig.host.pinned().tip().hash, back[5].hash(), "A′12 has more work than Y9");
    let (wallets, applied) = (Arc::clone(&rig.wallets), rig.manager.applied.clone());
    let processed = crate::sync::blocks::chain_tests::apply_for_filters(
        &rig.host,
        wallets,
        applied,
        &back[0],
        anchor + 7,
        l,
    )
    .await;
    rig.manager.handle_sync_event(&processed, &rig.network).await.unwrap();
    let entry = (anchor + 7, core_hash(&back[0]), l, 0);
    assert!(rig.manager.applied.lock().await.contains(&entry), "A′7 is recorded for L");
    let on_y = [&rig.a[..5], &y[..]].concat();
    let on_y = [&on_y[..], &mined_dgw(&on_y, 9, 6, 4)].concat();
    rig.host.send(&on_y[9..]).await;
    assert_eq!(rig.host.pinned().tip().hash, on_y[14].hash(), "Y15 has more work than A′12");
    let id = match insert {
        Insert::Kept => l,
        _ => reinsert(&rig.wallets, &l, insert, &on_y, [7, 4, 8], lock).await,
    };
    let _ = rig.manager.tick(&rig.network).await;
    let at_tick = (rig.truncated([id]), rig.host.fail().reason());
    let next = moved(&mut rig.sub, &on_y[14], None).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
    (at_tick, balance, rig.host.fail().reason())
}

/// BL-1182 (tick order): L's departed A′7 is owed, by the tick's pending cut, which runs before
/// the tick reads the wallets, to the wallet re-inserted under L's id, though it never applied
/// A′7 and its blocks and records are on Y. Wanted: it is not truncated, does not trip under a
/// real ChainLock floor on Y8, and keeps Y7's payment through later refreshes.
#[tokio::test]
async fn a_pending_cut_at_a_tick_owes_a_reinserted_wallet_nothing_for_the_removed_ones_entry() {
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        seen.push((lock, pending_entry_after(Insert::Same, lock).await));
    }
    let wanted = |lock| (lock, (([vec![]], None), 100_007, None));
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1182 (tick order), the controls: kept, L is owed its departed A′7's fork, 5, at the tick:
/// truncated there with no floor, keeping A2's payment, and refusing under its real ChainLock
/// floor on A6, which trips the fail-stop. A wallet with other keys, inserted after L's removal
/// as in [`a_pending_cut_at_a_tick_owes_a_reinserted_wallet_nothing_for_the_removed_ones_entry`],
/// is owed nothing.
#[tokio::test]
async fn a_pending_cuts_entry_is_owed_to_its_own_wallet_and_not_to_another_inserted_after_it() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for (insert, lock) in [(Insert::Kept, None), (Insert::Kept, Some(6)), (Insert::Other, None)] {
        let (at_tick, balance, trip) = pending_entry_after(insert, lock).await;
        let refused = format!("the wallets refused the reorg to {}", anchor + 5);
        let trip = trip.map(|r| r.starts_with(&refused));
        seen.push((insert, lock, at_tick.0, at_tick.1.is_some(), balance, trip));
    }
    let owed = vec![anchor + 5];
    assert_eq!(
        seen,
        [
            (Insert::Kept, None, [owed], false, 100_002, None),
            (Insert::Kept, Some(6), [vec![]], true, 100_002, Some(true)),
            (Insert::Other, None, [vec![]], false, 100_007, None),
        ]
    );
}

/// BL-1182 (own entry): [`FrontierCut::new`] seeded on L's A4. L is removed and its keys are
/// inserted again under its id: paid at A3, committed at A4 with A's locator and processed to
/// it, with a real ChainLock on A`lock` when given. Before a notice or tick reads the wallets,
/// the blocks manager applies A6 to it, paying nothing, and records A6 as applied for it under
/// its new removal count. Y6…Y9 fork A at 5 with more work. Returns its truncations and the trip
/// after their `Reorg`.
async fn own_entry_after(lock: Option<u32>) -> ([Vec<u32>; 1], Option<String>) {
    let anchor = Host::anchor_height();
    let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
    let id = reinsert(&rig.wallets, &rig.l, Insert::Same, &rig.a, [3, 4, 4], lock).await;
    let (wallets, applied) = (Arc::clone(&rig.wallets), rig.manager.applied.clone());
    let processed = crate::sync::blocks::chain_tests::apply_for_filters(
        &rig.host,
        wallets,
        applied,
        &rig.a[5],
        anchor + 6,
        id,
    )
    .await;
    rig.manager.handle_sync_event(&processed, &rig.network).await.unwrap();
    let entry = (anchor + 6, core_hash(&rig.a[5]), id, 1);
    assert!(rig.manager.applied.lock().await.contains(&entry), "A6 is recorded for the insert");
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    let _ = rig.manager.handle_chain_item(next, &rig.network).await;
    (rig.truncated([id]), rig.host.fail().reason())
}

/// BL-1182 (own entry): a block applied to a re-inserted wallet before the manager reads the
/// wallets again is that insert's own: when it leaves, the wallet is owed its fork, 5: truncated
/// there with no floor, and refusing under its real ChainLock floor on A6, which trips the
/// fail-stop.
#[tokio::test]
async fn a_reinserted_wallets_own_entry_is_owed_when_its_block_leaves() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in [None, Some(6)] {
        let (truncated, trip) = own_entry_after(lock).await;
        let refused = format!("the wallets refused the reorg to {}", anchor + 5);
        seen.push((lock, truncated, trip.map(|r| r.starts_with(&refused))));
    }
    assert_eq!(seen, [(None, [vec![anchor + 5]], None), (Some(6), [vec![]], Some(true))]);
}

/// A wallet added after the store moved to a new branch, and before that branch's `Reorg` is
/// read, keeps its own block on the new branch. [`FrontierCut::new`] seeded, its pin's tip A6;
/// Y6…Y9 fork A at 5 with more work and are sent. A wallet with other keys is then added: paid at
/// Y6, committed at A4 with Y's locator and processed to Y8, with a real ChainLock on Y`lock` when
/// given, and a tick after the add when `tick` is set. Wanted for each: Y6 is on the chain, so the
/// wallet is not truncated, does not trip, and keeps Y6's payment through later refreshes.
#[tokio::test]
async fn a_wallet_added_before_a_reorg_is_read_keeps_its_block_on_the_new_chain() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for (lock, tick) in FLOORS_ABOVE_4.into_iter().flat_map(|l| [(l, false), (l, true)]) {
        let mut rig = FrontierCut::new([None, None, None], Scan::Seeded).await;
        let y = mined_dgw(&rig.a, 5, 4, 2);
        rig.host.send(&y).await;
        assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
        let on_y = [&rig.a[..5], &y[..]].concat();
        let mut wallets = rig.wallets.write().await;
        let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
        let id = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
        let block = paying_block(&wallets, &id, &y[0], 100_006);
        let ids = BTreeSet::from([id]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&y[0]), anchor + 6, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "Y6 pays it");
        let locator = on_y[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&id, anchor + 4, locator);
        wallets.update_wallet_last_processed_height(&id, anchor + 8);
        if let Some(lock) = lock {
            let info = wallets.get_wallet_info_mut(&id).expect("wallet info");
            info.apply_chain_lock(ChainLock {
                block_hash: core_hash(&on_y[lock as usize - 1]),
                ..ChainLock::dummy(anchor + lock)
            });
        }
        drop(wallets);
        if tick {
            rig.manager.tick(&rig.network).await.unwrap();
        }
        let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
        let _ = rig.manager.handle_chain_item(next, &rig.network).await;
        let at_reorg = (rig.truncated([id]), rig.host.fail().reason());
        rig.later_refreshes(on_y).await;
        let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
        seen.push((lock, tick, at_reorg, balance, rig.host.fail().reason()));
    }
    let wanted = |(lock, tick)| (lock, tick, ([vec![]], None), 100_006, None);
    let rows = FLOORS_ABOVE_4.into_iter().flat_map(|l| [(l, false), (l, true)]);
    assert_eq!(seen, rows.map(wanted).collect::<Vec<_>>());
}

/// A wallet placed on a notice read before the store moved to another branch keeps its own block
/// that the store has. W, paid at Y6, committed at A4 with Y's locator and processed to Y8, with a
/// real ChainLock on Y`lock` when given, runs on A10. A `Generation` resync leaves it waiting;
/// A1…A6 are sent and their notice is read; then Y6…Y9 fork A at 5 with more work and are sent
/// before that notice is handled. Wanted for each: Y6 is on the store's chain, so W is not
/// truncated, does not trip, and keeps Y6's payment through Y9's `Reorg`.
#[tokio::test]
async fn a_wallet_placed_on_a_notice_read_before_the_store_moved_keeps_its_block() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for lock in FLOORS_ABOVE_4 {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let y = mined_dgw(&a, 5, 4, 2);
        let on_y = [&a[..5], &y[..]].concat();
        let mut wallets = Wallets::new(Network::Testnet);
        let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
        let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
        let block = paying_block(&wallets, &w, &y[0], 100_006);
        let ids = BTreeSet::from([w]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&y[0]), anchor + 6, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "Y6 pays W");
        let locator = on_y[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&w, anchor + 4, locator);
        wallets.update_wallet_last_processed_height(&w, anchor + 8);
        if let Some(lock) = lock {
            let info = wallets.get_wallet_info_mut(&w).expect("wallet info");
            info.apply_chain_lock(ChainLock {
                block_hash: core_hash(&on_y[lock as usize - 1]),
                ..ChainLock::dummy(anchor + lock)
            });
        }
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let mut events = wallets.read().await.subscribe_events();
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let waiting = manager.unplaced.as_ref().is_some_and(|u| u.1.contains(&w));
        host.send(&a[..6]).await;
        let next = moved(&mut sub, &a[5], None).await;
        host.send(&y).await;
        assert_eq!(host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
        let at_a6 =
            manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
        let truncated = truncated_heights(&mut events);
        let next = moved(&mut sub, &y[3], Some(anchor + 5)).await;
        let at_y9 =
            manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
        let balance = wallet_state(&*wallets.read().await, &w).balance;
        seen.push((lock, waiting, at_a6, truncated, at_y9, balance, host.fail().reason()));
    }
    let wanted = |lock| (lock, true, Ok(()), vec![], Ok(()), 100_006, None);
    assert_eq!(seen, FLOORS_ABOVE_4.into_iter().map(wanted).collect::<Vec<_>>());
}

/// A `Reorg` read before the store moved to another branch owes a wallet nothing for a record the
/// store has. W, paid at Z7, committed at A4 with A's locator and processed to Z9, runs on A10.
/// B6…B12 fork A at 5 and their `Reorg` is read; then Z6…Z14 fork A at 5 with more work and are
/// sent before that `Reorg` is handled, and Z14's `Reorg` follows. Wanted: Z7 is on the store's
/// chain, so W is not truncated, does not trip, and keeps Z7's payment.
#[tokio::test]
async fn a_reorg_read_before_the_store_moved_owes_no_record_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let z = mined_dgw(&a, 5, 9, 4);
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, &z[1], 100_007);
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&z[1]), anchor + 7, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "Z7 pays W");
    let locator = a[..4].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 4, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let b = host.branch(&a, 5, 7, 2).await;
    let next = moved(&mut sub, &b[6], Some(anchor + 5)).await;
    host.send(&z).await;
    assert_eq!(host.pinned().tip().hash, z[8].hash(), "Z14 has more work than B12");
    let at_b12 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let truncated = truncated_heights(&mut events);
    let next = moved(&mut sub, &z[8], Some(anchor + 5)).await;
    let at_z14 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    let seen = (at_b12, truncated, at_z14, balance, host.fail().reason());
    assert_eq!(seen, (Ok(()), vec![], Ok(()), 100_007, None));
}

/// A record kept at a `Reorg` read before the store moved is owed once the store leaves it. W, paid
/// at Z7, committed at A4 with A's locator and processed to Z9, runs on A10. B6…B12 fork A at 5
/// and their `Reorg` is read; then Z6…Z14 fork A at 5 with more work and are sent before that
/// `Reorg` is handled: Z7 is on the store's chain, so W keeps it. Then B13…B18 take the store back
/// onto B, and the next notice, `Advanced` from B12, is handled. Wanted: W is owed 5 there, so it
/// is truncated and loses Z7's payment, with no trip.
#[tokio::test]
async fn a_record_kept_at_a_reorg_read_early_is_owed_once_the_store_leaves_it() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let z = mined_dgw(&a, 5, 9, 4);
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, &z[1], 100_007);
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&z[1]), anchor + 7, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "Z7 pays W");
    let locator = a[..4].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 4, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let b = mined_dgw(&a, 5, 7, 2);
    host.send(&b).await;
    assert_eq!(host.pinned().tip().hash, b[6].hash(), "B12 has more work than A10");
    let next = moved(&mut sub, &b[6], Some(anchor + 5)).await;
    host.send(&z).await;
    assert_eq!(host.pinned().tip().hash, z[8].hash(), "Z14 has more work than B12");
    let at_b12 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let kept = truncated_heights(&mut events);
    let balance_kept = wallet_state(&*wallets.read().await, &w).balance;
    let on_b = [&a[..5], &b[..]].concat();
    let more = mined_dgw(&on_b, 12, 6, 7);
    host.send(&more).await;
    assert_eq!(host.pinned().tip().hash, more[5].hash(), "B18 has more work than Z14");
    let next = item(&mut sub).await;
    let kind = match &next {
        SubItem::Notice(ChainNotice::Advanced {
            ..
        }) => "advanced".to_string(),
        SubItem::Notice(ChainNotice::Reorg {
            fork,
            ..
        }) => format!("reorg {}", fork.height),
        other => format!("{other:?}"),
    };
    let at_b18 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let owed = truncated_heights(&mut events);
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    let seen = (at_b12, kept, balance_kept, kind, at_b18, owed, balance, host.fail().reason());
    assert_eq!(
        seen,
        (Ok(()), vec![], 100_007, "advanced".to_string(), Ok(()), vec![anchor + 5], 0, None)
    );
}

/// At a keeping notice read before the store moved, a wallet's higher record that left is owed
/// though a lower one the notice's pin also forks is one the store has. W, paid at Y6 and Y8,
/// committed at A4 with A's locator and processed to Y9, runs on A10. A11…A12 are sent and their
/// `Advanced` notice is read; then Y6…Y9 fork A at 5, and V8…V16 fork Y at 7 with more work, and
/// are sent before that notice is handled. On A12's pin both Y6 and Y8 fork at 5; the store has
/// Y6 at 6, and V8, not Y8, at 8. Wanted: W is owed 5 for Y8 at the A12 notice, with no trip.
#[tokio::test]
async fn a_higher_record_that_left_is_owed_above_a_lower_one_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let ext = mined_dgw(&a, 10, 2, 1);
    let y = mined_dgw(&a, 5, 4, 2);
    let on_y7 = [&a[..5], &y[..2]].concat();
    let v = mined_dgw(&on_y7, 7, 9, 3);
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let ids = BTreeSet::from([w]);
    for (at, header, amount) in [(6, &y[0], 100_006), (8, &y[2], 100_008)] {
        let block = paying_block(&wallets, &w, header, amount);
        let result =
            wallets.process_block_for_wallets(&block, core_hash(header), anchor + at, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "Y{at} pays W");
    }
    let locator = a[..4].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 4, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    host.send(&ext).await;
    assert_eq!(host.pinned().tip().hash, ext[1].hash(), "A12 extends A10");
    let next = moved(&mut sub, &ext[1], None).await;
    host.send(&y).await;
    host.send(&v).await;
    assert_eq!(host.pinned().tip().hash, v[8].hash(), "V16 has more work than A12 and Y9");
    let at_a12 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let owed = truncated_heights(&mut events);
    assert_eq!((at_a12, owed, host.fail().reason()), (Ok(()), vec![anchor + 5], None));
}

/// A wallet placed on a notice read before the store moved keeps a locator top the store has. W,
/// paid at Y7, committed at Y6 with Y's locator and processed to Y8, runs on A10. A `Generation`
/// resync leaves it waiting; A1…A6 are sent and their notice is read; then Y6…Y9 fork A at 5
/// with more work and are sent before that notice is handled, and Y9's `Reorg` follows. Wanted:
/// Y6 is on the store's chain, so W is not rewound, does not trip, and keeps Y7's payment.
#[tokio::test]
async fn a_placement_on_a_notice_read_early_keeps_a_locator_top_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let y = mined_dgw(&a, 5, 4, 2);
    let on_y = [&a[..5], &y[..]].concat();
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, &y[1], 100_007);
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&y[1]), anchor + 7, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "Y7 pays W");
    let locator = on_y[..6].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 6, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 8);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    let waiting = manager.unplaced.as_ref().is_some_and(|u| u.1.contains(&w));
    host.send(&a[..6]).await;
    let next = moved(&mut sub, &a[5], None).await;
    host.send(&y).await;
    assert_eq!(host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    let at_a6 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let rewound = truncated_heights(&mut events);
    let next = moved(&mut sub, &y[3], Some(anchor + 5)).await;
    let at_y9 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let later = truncated_heights(&mut events);
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    let seen = (waiting, at_a6, rewound, at_y9, later, balance, host.fail().reason());
    assert_eq!(seen, (true, Ok(()), vec![], Ok(()), vec![], 100_007, None));
}

/// A wallet added after the store moved, and placed at a tick on the last notice's pin, keeps a
/// locator top the store has. An empty run on A10; Y6…Y14 fork A at 5 with more work and are
/// sent, their notice not read. W, paid at Y8, committed at Y7 with Y's locator and processed to
/// Y9, is added, and a tick runs; then Y14's `Reorg` is read and handled. Wanted: Y7 is on the
/// store's chain, so W is not rewound, does not trip, and keeps Y8's payment.
#[tokio::test]
async fn a_tick_placement_keeps_a_locator_top_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut manager, mut sub, wallets) = real_run(&host, Wallets::new(Network::Testnet)).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let y = mined_dgw(&a, 5, 9, 4);
    host.send(&y).await;
    assert_eq!(host.pinned().tip().hash, y[8].hash(), "Y14 has more work than A10");
    let on_y = [&a[..5], &y[..]].concat();
    let mut guard = wallets.write().await;
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = guard.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&guard, &w, &y[2], 100_008);
    let ids = BTreeSet::from([w]);
    let result = guard.process_block_for_wallets(&block, core_hash(&y[2]), anchor + 8, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "Y8 pays W");
    let locator = on_y[..7].iter().rev().map(core_hash).collect();
    guard.update_wallet_synced_checkpoint(&w, anchor + 7, locator);
    guard.update_wallet_last_processed_height(&w, anchor + 9);
    drop(guard);
    let ticked = manager.tick(&network).await.map(|_| ()).map_err(|e| e.to_string());
    let rewound = truncated_heights(&mut events);
    let next = moved(&mut sub, &y[8], Some(anchor + 5)).await;
    let at_y14 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let later = truncated_heights(&mut events);
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    let seen = (ticked, rewound, at_y14, later, balance, host.fail().reason());
    assert_eq!(seen, (Ok(()), vec![], Ok(()), vec![], 100_008, None));
}

/// The first notice, read before the store moved back to a wallet's branch, owes it nothing for a
/// locator top the store has. D6…D14 fork A at 5 with more work and are sent; W, paid at D8,
/// committed at D7 with D's locator and processed to D9, is placed by an open check on D14.
/// E6…E17 fork A at 5 with more work and are sent, and the `Start` resync is read on E17; then
/// D15…D20 take the store back onto D before it is handled. Wanted: D7 is on the store's chain,
/// so W is not owed, does not trip, and keeps D8's payment.
#[tokio::test]
async fn the_first_notice_read_early_owes_no_locator_top_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let d = mined_dgw(&a, 5, 9, 4);
    host.send(&d).await;
    assert_eq!(host.pinned().tip().hash, d[8].hash(), "D14 has more work than A10");
    let on_d = [&a[..5], &d[..]].concat();
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, &d[2], 100_008);
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&d[2]), anchor + 8, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "D8 pays W");
    let locator = on_d[..7].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 7, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    let wallets = Arc::new(RwLock::new(wallets));
    let mut events = wallets.read().await.subscribe_events();
    let mut manager = unchained(&host, &wallets).await.with_chain(Some((
        host.subscribe(SubKind::Filters),
        host.fail(),
        host.reanchor(),
    )));
    manager.open_check = Some(host.opened());
    let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let e = mined_dgw(&a, 5, 12, 2);
    host.send(&e).await;
    assert_eq!(host.pinned().tip().hash, e[11].hash(), "E17 has more work than D14");
    let start = resync(&mut sub, ResyncWhy::Start).await;
    let on_e17 = match &start {
        SubItem::Notice(ChainNotice::Resync {
            pin,
            ..
        }) => pin.tip().hash == e[11].hash(),
        _ => false,
    };
    assert!(on_e17, "the Start pin is E17");
    let more = mined_dgw(&on_d, 14, 6, 4);
    host.send(&more).await;
    assert_eq!(host.pinned().tip().hash, more[5].hash(), "D20 has more work than E17");
    let at_start =
        manager.handle_chain_item(start, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let owed = truncated_heights(&mut events);
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    assert_eq!((at_start, owed, balance, host.fail().reason()), (Ok(()), vec![], 100_008, None));
}

/// A `Reorg` read before the store moved back to a wallet's branch owes it nothing for a locator
/// top the store has. Z6…Z14 fork A at 5 with more work and are sent; W, paid at Z8, committed at
/// Z7 with Z's locator and processed to Z9, runs on Z14. B6…B17 fork A at 5 with more work and
/// their `Reorg` is read; then Z15…Z20 take the store back onto Z before it is handled, and the
/// next notice follows. Wanted: Z7 is on the store's chain, so W is not owed, does not trip, and
/// keeps Z8's payment.
#[tokio::test]
async fn a_reorg_read_early_owes_no_locator_top_the_store_has() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let z = mined_dgw(&a, 5, 9, 4);
    host.send(&z).await;
    assert_eq!(host.pinned().tip().hash, z[8].hash(), "Z14 has more work than A10");
    let on_z = [&a[..5], &z[..]].concat();
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, &z[2], 100_008);
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&z[2]), anchor + 8, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "Z8 pays W");
    let locator = on_z[..7].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 7, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let b = mined_dgw(&a, 5, 12, 2);
    host.send(&b).await;
    assert_eq!(host.pinned().tip().hash, b[11].hash(), "B17 has more work than Z14");
    let next = moved(&mut sub, &b[11], Some(anchor + 5)).await;
    let more = mined_dgw(&on_z, 14, 6, 5);
    host.send(&more).await;
    assert_eq!(host.pinned().tip().hash, more[5].hash(), "Z20 has more work than B17");
    let at_b17 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let owed = truncated_heights(&mut events);
    let next = item(&mut sub).await;
    let at_next =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let later = truncated_heights(&mut events);
    let balance = wallet_state(&*wallets.read().await, &w).balance;
    let seen = (at_b17, owed, at_next, later, balance, host.fail().reason());
    assert_eq!(seen, (Ok(()), vec![], Ok(()), vec![], 100_008, None));
}

/// Two wallets on U6…U8, which fork A at 5 and are never sent, so the store lacks them: P, paid at
/// U7 and committed at A4 with A's locator, and B, paid at U8 and committed at U7 with U's
/// locator, each processed to A9. P's record at U7 and B's locator top are the same block.
async fn two_wallets_on_a_branch_the_store_lacks(
    a: &[Header],
    u: &[Header],
    wallets: &mut Wallets,
) -> (WalletId, WalletId) {
    let anchor = Host::anchor_height();
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let p = wallets.create_wallet_from_mnemonic(MNEMONICS[0], 0, options).expect("wallet P");
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let b = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet B");
    for (id, at, header, amount) in [(p, 7, &u[1], 100_007), (b, 8, &u[2], 100_008)] {
        let block = paying_block(wallets, &id, header, amount);
        let ids = BTreeSet::from([id]);
        let result =
            wallets.process_block_for_wallets(&block, core_hash(header), anchor + at, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "U{at} pays");
    }
    let on_u = [&a[..5], u].concat();
    let locator = a[..4].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&p, anchor + 4, locator);
    wallets.update_wallet_last_processed_height(&p, anchor + 9);
    let locator = on_u[..7].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&b, anchor + 7, locator);
    wallets.update_wallet_last_processed_height(&b, anchor + 9);
    let records = (wallets.wallet_block_records(&p), wallets.wallet_block_records(&b));
    assert_eq!(
        records,
        (
            BTreeSet::from([(anchor + 7, core_hash(&u[1]))]),
            BTreeSet::from([(anchor + 8, core_hash(&u[2]))])
        )
    );
    (p, b)
}

/// A tick placement rewinds a locator top the store lacks, though another wallet has a record on
/// that block at that height. An empty run on A10; P and B, as in
/// [`two_wallets_on_a_branch_the_store_lacks`], are added and a tick places them. Wanted: B is
/// rewound to A5, its first locator entry on the chain, and loses U8's payment; P keeps its
/// own; nothing trips.
#[tokio::test]
async fn a_tick_placement_rewinds_a_locator_top_the_store_lacks_beside_another_wallets_record() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let u = mined_dgw(&a, 5, 3, 9);
    let (mut manager, _sub, wallets) = real_run(&host, Wallets::new(Network::Testnet)).await;
    let mut events = wallets.read().await.subscribe_events();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let mut guard = wallets.write().await;
    let (p, b) = two_wallets_on_a_branch_the_store_lacks(&a, &u, &mut guard).await;
    drop(guard);
    let ticked = manager.tick(&network).await.map(|_| ()).map_err(|e| e.to_string());
    let rewound = truncations(&mut events);
    let guard = wallets.read().await;
    let balances = (wallet_state(&guard, &p).balance, wallet_state(&guard, &b).balance);
    let synced = (guard.wallet_synced_height(&p), guard.wallet_synced_height(&b));
    drop(guard);
    let seen = (ticked, rewound, balances, synced, host.fail().reason());
    assert_eq!(seen, (Ok(()), vec![(b, anchor + 5)], (100_007, 0), (anchor + 4, anchor + 5), None));
}

/// A `Reorg` owes its fork to a wallet whose locator top the store lacks, though another wallet
/// has a record on that block at that height. P and B, as in
/// [`two_wallets_on_a_branch_the_store_lacks`], run from the start on A10, placed with no rewind
/// by the opened check; Y7…Y12 fork A at 6 with more work, and their `Reorg` is read and
/// handled. Wanted: B is owed 6 and loses U8's payment; P is not owed; nothing trips.
#[tokio::test]
async fn a_reorg_owes_a_locator_top_the_store_lacks_beside_another_wallets_record() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let u = mined_dgw(&a, 5, 3, 9);
    let mut wallets = Wallets::new(Network::Testnet);
    let (p, b) = two_wallets_on_a_branch_the_store_lacks(&a, &u, &mut wallets).await;
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mut events = wallets.read().await.subscribe_events();
    let at_start = truncations(&mut events).len();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let y = mined_dgw(&a, 6, 6, 10);
    host.send(&y).await;
    assert_eq!(host.pinned().tip().hash, y[5].hash(), "Y12 has more work than A10");
    let next = moved(&mut sub, &y[5], Some(anchor + 6)).await;
    let at_y12 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    let owed = truncations(&mut events);
    let guard = wallets.read().await;
    let balances = (wallet_state(&guard, &p).balance, wallet_state(&guard, &b).balance);
    drop(guard);
    let seen = (at_start, at_y12, owed, balances, host.fail().reason());
    assert_eq!(seen, (0, Ok(()), vec![(b, anchor + 6)], (100_007, 0), None));
}

/// BL-1154: the ChainLock floors of the cases, above the anchor: none, one below the fork at 9,
/// and one above it.
const FLOORS_AROUND_9: [Option<u32>; 3] = [None, Some(8), Some(10)];

/// A block at `header` paying `id` `amount`, to its first monitored address.
fn paying_block(wallets: &Wallets, id: &WalletId, header: &Header, amount: u64) -> Block {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let addr = wallets.get_wallet_info(id).unwrap().monitored_addresses()[0].clone();
    Block {
        header: header_from_base(header.raw()),
        txdata: vec![Transaction::dummy(&addr, 0..0, &[amount])],
    }
}

/// `id` committed at A8 with A's locator, as a batch commit stores it.
fn commit_at_a8(wallets: &mut Wallets, id: &WalletId, a: &[Header]) {
    let locator = a[..8].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(id, Host::anchor_height() + 8, locator);
}

/// A ChainLock floor on `id` at `lock` above the anchor, when given, on `a`'s block there: below
/// the fork at 9 for 8, above it for 10.
fn floor_at(wallets: &mut Wallets, id: &WalletId, a: &[Header], lock: Option<u32>) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    if let Some(lock) = lock {
        let info = wallets.get_wallet_info_mut(id).expect("wallet info");
        let block_hash = core_hash(&a[lock as usize - 1]);
        info.apply_chain_lock(ChainLock {
            block_hash,
            ..ChainLock::dummy(anchor + lock)
        });
        assert_eq!(info.finality_floor() > anchor + 9, lock > 9, "{}", info.finality_floor());
    }
}

/// BL-1154: wallet H, paid 100_003 at A3, committed at A8 with A's locator, then processed to
/// A10, which pays it 200_000 above that locator: the blocks manager applied A10 before a batch
/// committed it, and the client stopped. A ChainLock floor at `lock`, when given.
async fn applied_above_the_locator(a: &[Header], lock: Option<u32>) -> (Wallets, WalletId) {
    let anchor = Host::anchor_height();
    let (mut wallets, ids) = real_wallets(a, &[3], &[7]).await;
    let h = ids[0];
    commit_at_a8(&mut wallets, &h, a);
    let block = paying_block(&wallets, &h, &a[9], 200_000);
    let ids = BTreeSet::from([h]);
    let result = wallets.process_block_for_wallets(&block, core_hash(&a[9]), anchor + 10, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "A10 pays H");
    wallets.update_wallet_last_processed_height(&h, anchor + 10);
    floor_at(&mut wallets, &h, a, lock);
    let state = wallet_state(&wallets, &h);
    assert_eq!((state.synced_height, state.last_processed_height), (anchor + 8, anchor + 10));
    assert_eq!(state.balance, 300_003);
    (wallets, h)
}

/// BL-1154 (R1), a reorg while the client is stopped: H's A10 payment is above its locator A8.
/// Then B10…B11 fork A at 9, so A8 stays on the chain and A10 leaves. At reopen the open check
/// places H's locator on B, and the filters `Start` follows. Wanted: A10 is undone, H keeping
/// A3's payment, with no trip under a floor below the fork; under a floor above it the open rule
/// resets H to its birth, with no trip, as for a locator that left.
#[tokio::test]
async fn a_block_applied_above_the_locator_that_left_while_stopped_is_undone_at_open() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let (wallets, h) = applied_above_the_locator(&a, lock).await;
        drop(host.branch(&a, 9, 2, 2).await);
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (_manager, _sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let state = wallet_state(&*wallets.read().await, &h);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(8), 100_003, None), (Some(10), 0, None)]);
}

/// BL-1154 (R2), a reorg between the open check and the filters `Start`: H as in (R1), and the
/// open check's pin still holds A10, so it owes nothing. B10…B11 fork A at 9 before the `Start`,
/// which is `Unplaced`: it finds the filters' locator A10 off the chain and keeps them through 9.
/// Wanted: A10 is undone at that first notice, as by a reorg after it: H keeps A3's payment
/// under a floor below the fork, and under a floor above it the rewind is refused and trips.
#[tokio::test]
async fn a_block_applied_above_the_locator_that_left_before_the_start_is_undone_at_it() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        store_filters(&host).await;
        let (wallets, h) = applied_above_the_locator(&a, lock).await;
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        assert_eq!(wallet_state(&*wallets.read().await, &h).balance, 300_003, "the open check");
        drop(host.branch(&a, 9, 2, 2).await);
        let (_manager, _sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let kept = host.storage.filters().read().await.filter_tip_height().await.unwrap();
        let state = wallet_state(&*wallets.read().await, &h);
        outcomes.push((lock, kept, state.balance, host.fail().is_tripped()));
    }
    let kept = anchor + 9;
    let ends = [(None, kept, 100_003, false), (Some(8), kept, 100_003, false)];
    assert_eq!(outcomes, [ends[0], ends[1], (Some(10), kept, 300_003, true)]);
}

/// BL-1154's control: H committed at A8 with A's locator, processed to A8, and the run started
/// on A10. The blocks manager applies A10, which pays H above its locator, into the applied set,
/// and B10…B11 fork A at 9: the `Reorg` undoes A10 (BL-1149's applied path), H keeping A3's
/// payment. Under a floor above the fork the rewind is refused and trips.
#[tokio::test]
async fn a_block_applied_above_the_locator_that_leaves_in_the_run_is_undone() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[7]).await;
        let h = ids[0];
        commit_at_a8(&mut wallets, &h, &a);
        let (manager, mut sub, wallets) = real_run(&host, wallets).await;
        let outcome = applied_then_left(&host, manager, &mut sub, &wallets, &a, h, lock).await;
        outcomes.push(outcome);
    }
    let ends = [(true, 100_003, false), (true, 100_003, false), (true, 300_003, true)];
    let ends: Vec<_> =
        FLOORS_AROUND_9.iter().zip(ends).map(|(l, (k, b, f))| (*l, k, b, f)).collect();
    assert_eq!(outcomes, ends);
}

/// The blocks manager applies A10, paying `id` 200_000, into `manager`'s applied set; a floor at
/// `lock`; then B10…B11 fork A at 9 and `manager` takes the `Reorg`. Returns `lock`, whether the
/// applied set kept A10 for `id`, `id`'s balance, and whether the fail-stop tripped.
async fn applied_then_left(
    host: &Host,
    mut manager: FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    sub: &mut ChainSub,
    wallets: &Arc<RwLock<Wallets>>,
    a: &[Header],
    id: WalletId,
    lock: Option<u32>,
) -> (Option<u32>, bool, u64, bool) {
    let anchor = Host::anchor_height();
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let txdata = paying_block(&*wallets.read().await, &id, &a[9], 200_000).txdata;
    let applied = manager.applied.clone();
    let processed = crate::sync::blocks::chain_tests::apply_txs_for_filters(
        host,
        Arc::clone(wallets),
        applied,
        &a[9],
        txdata,
        anchor + 10,
        id,
    )
    .await;
    manager.handle_sync_event(&processed, &network).await.unwrap();
    let kept = manager.applied.lock().await.contains(&(anchor + 10, core_hash(&a[9]), id, 0));
    floor_at(&mut *wallets.write().await, &id, a, lock);
    assert_eq!(wallet_state(&*wallets.read().await, &id).last_processed_height, anchor + 10);
    let b = host.branch(a, 9, 2, 2).await;
    let next = moved(sub, &b[1], Some(anchor + 9)).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let balance = wallet_state(&*wallets.read().await, &id).balance;
    (lock, kept, balance, host.fail().is_tripped())
}

/// BL-1154 (R3): after a `Generation` resync placed wallet W (committed at A10), wallet N is
/// added in that generation, so it is not in the unplaced set. It is paid 100_003 at A3 and
/// committed at A8 with A's locator, as its scan commits it, and the blocks manager applies A10,
/// paying it 200_000 above the locator, into the applied set. Returns the run.
async fn added_after_the_placement() -> (
    Host,
    Vec<Header>,
    FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, Wallets>,
    ChainSub,
    Arc<RwLock<Wallets>>,
    WalletId,
) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[7]).await;
    let w = ids[0];
    let locator = a.iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 10, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 10);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a).await;
    let next = moved(&mut sub, &a[9], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();

    let n = {
        let mut wallets = wallets.write().await;
        let n = wallets
            .create_wallet_from_mnemonic(
                MNEMONICS[1],
                0,
                key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
            )
            .expect("wallet");
        let block = paying_block(&wallets, &n, &a[2], 100_003);
        let ids = BTreeSet::from([n]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&a[2]), anchor + 3, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "A3 pays N");
        wallets.update_wallet_last_processed_height(&n, anchor + 7);
        commit_at_a8(&mut wallets, &n, &a);
        let info = wallets.get_wallet_info(&n).unwrap();
        assert_eq!(info.synced_height(), anchor + 8);
        n
    };
    (host, a, manager, sub, wallets, n)
}

/// BL-1154 (R3) in the run: N's A10 is in the applied set, and B10…B11 fork A at 9: the `Reorg`
/// undoes it, N keeping A3's payment, and under a floor above the fork the rewind is refused
/// and trips, as for a wallet the open check placed.
#[tokio::test]
async fn a_wallet_added_after_the_placement_has_its_applied_block_undone_in_the_run() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let (host, a, manager, mut sub, wallets, n) = added_after_the_placement().await;
        outcomes.push(applied_then_left(&host, manager, &mut sub, &wallets, &a, n, lock).await);
    }
    let ends = [(true, 100_003, false), (true, 100_003, false), (true, 300_003, true)];
    let ends: Vec<_> =
        FLOORS_AROUND_9.iter().zip(ends).map(|(l, (k, b, f))| (*l, k, b, f)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1154 (R3) while stopped: N's A10 is applied in the run, then the client stops, B10…B11
/// fork A at 9, and the client reopens: the open check, then the filters `Start`. Wanted, as in
/// (R1): A10 is undone, N keeping A3's payment, with no trip under a floor below the fork; under
/// a floor above it the open rule resets N to its birth, with no trip.
#[tokio::test]
async fn a_wallet_added_after_the_placement_has_a_block_that_left_while_stopped_undone_at_open() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let (host, a, mut manager, sub, wallets, n) = added_after_the_placement().await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let txdata = paying_block(&*wallets.read().await, &n, &a[9], 200_000).txdata;
        let processed = crate::sync::blocks::chain_tests::apply_txs_for_filters(
            &host,
            Arc::clone(&wallets),
            manager.applied.clone(),
            &a[9],
            txdata,
            anchor + 10,
            n,
        )
        .await;
        manager.handle_sync_event(&processed, &network).await.unwrap();
        floor_at(&mut *wallets.write().await, &n, &a, lock);
        drop((manager, sub));
        drop(host.branch(&a, 9, 2, 2).await);
        next_open(&host, &wallets).await;
        let wallets = Arc::try_unwrap(wallets).unwrap_or_else(|_| panic!("the run stopped"));
        let wallets = wallets.into_inner();
        let (_manager, _sub, wallets) = real_run(&host, wallets).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(8), 100_003, None), (Some(10), 0, None)]);
}

/// BL-1154's guard: H as in (R1), with A still the chain, so A10 above its locator and, under
/// the floor at 10, its ChainLock on A10 are on it. H is untouched at the open check and at the
/// filters `Start`, under each floor, and the client doesn't stop.
#[tokio::test]
async fn applied_blocks_still_on_the_chain_are_untouched_at_open_and_at_the_first_notice() {
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        store_filters(&host).await;
        let (wallets, h) = applied_above_the_locator(&a, lock).await;
        let before = wallet_state(&wallets, &h);
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        assert_eq!(wallet_state(&*wallets.read().await, &h), before, "{lock:?}: the open check");
        let (_manager, _sub, wallets) = real_run(&host, wallets.into_inner()).await;
        assert_eq!(wallet_state(&*wallets.read().await, &h), before, "{lock:?}: the `Start`");
        assert_eq!(host.fail().reason(), None, "{lock:?}");
    }
}

/// BL-1154's guard: H paid at A3 and committed at A8, processed to A10 with no record above A8,
/// and a ChainLock on A10, which is still on the chain. The open check doesn't reset H.
#[tokio::test]
async fn a_chain_lock_above_the_checkpoint_on_the_chain_resets_nothing_at_open() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[7]).await;
    let h = ids[0];
    commit_at_a8(&mut wallets, &h, &a);
    wallets.update_wallet_last_processed_height(&h, anchor + 10);
    floor_at(&mut wallets, &h, &a, Some(10));
    let before = wallet_state(&wallets, &h);
    assert_eq!((before.synced_height, before.balance), (anchor + 8, 100_003));
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    assert_eq!(wallet_state(&*wallets.read().await, &h), before);
    assert_eq!(host.fail().reason(), None);
}

/// BL-1154: H paid 100_003 at A3, committed at A4 with A's locator and processed to A10, which
/// pays it 200_000. Y5…Y8, then Y9 and Y10, fork A at 4 with more work. At the open check on
/// Y8, A10 is above the tip and owes nothing; on Y10 it is at the tip, off the chain, and H is
/// rewound to the fork, keeping A3's payment.
#[tokio::test]
async fn an_applied_block_above_the_tip_owes_nothing_and_one_at_it_is_owed_its_fork() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for sent in [4, 6] {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[3]).await;
        let h = ids[0];
        let locator = a[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&h, anchor + 4, locator);
        let block = paying_block(&wallets, &h, &a[9], 200_000);
        let ids = BTreeSet::from([h]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&a[9]), anchor + 10, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "A10 pays H");
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        let y = mined_dgw(&a, 4, 6, 2);
        host.send(&y[..sent]).await;
        assert_eq!(host.pinned().tip().hash, y[sent - 1].hash(), "Y has more work than A10");
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let state = wallet_state(&*wallets.read().await, &h);
        outcomes.push((anchor + 4 + sent as u32, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(anchor + 8, 300_003, None), (anchor + 10, 100_003, None)]);
}

/// BL-1154: H as in (R1) with a ChainLock at 9 on a block the store doesn't have, below its
/// A10, and B10…B11 fork A at 9 while the client is stopped. The ChainLock's entry owes
/// nothing, and A10's, above it, is still owed: the open check undoes A10.
#[tokio::test]
async fn an_unknown_entry_owes_nothing_and_a_higher_one_that_left_is_still_owed() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, h) = applied_above_the_locator(&a, None).await;
    let info = wallets.get_wallet_info_mut(&h).expect("wallet info");
    info.apply_chain_lock(ChainLock::dummy(anchor + 9));
    let entries = wallets.wallet_block_records(&h);
    assert_eq!(entries.iter().map(|e| e.0).collect::<Vec<_>>(), [anchor + 9, anchor + 10]);
    drop(host.branch(&a, 9, 2, 2).await);
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let state = wallet_state(&*wallets.read().await, &h);
    assert_eq!((state.balance, host.fail().reason()), (100_003, None));
}

/// BL-1154 at BL-1153's placement: H as in (R1), placed by the open check on A. A `Generation`
/// resync replaces the store, which then holds A and B10…B11, forking A at 9: the first notice
/// whose tip reaches H's checkpoint is on B, and its placement undoes A10 as the open check
/// does, H keeping A3's payment; under a floor above the fork it resets H to its birth.
#[tokio::test]
async fn the_placement_after_a_generation_undoes_an_applied_block_that_left() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (wallets, h) = applied_above_the_locator(&a, lock).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        assert_eq!(wallet_state(&*wallets.read().await, &h).balance, 300_003, "{lock:?}");
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a).await;
        let b = host.branch(&a, 9, 2, 2).await;
        let next = moved(&mut sub, &b[1], None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &h);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(8), 100_003, None), (Some(10), 0, None)]);
}

/// BL-1154: H as in (R1) with the filters stored through A9, so their frontier stays on the
/// chain below a fork at 9. The open check and the filters `Start` run on A10 and leave H as it
/// is. Returns the run, H and A.
async fn started_on_a_to_a9(
    lock: Option<u32>,
) -> (
    Host,
    FiltersManager<PersistentBlockHeaderStorage, PersistentFilterHeaderStorage, Faulty, Wallets>,
    ChainSub,
    Arc<RwLock<Wallets>>,
    WalletId,
    Vec<Header>,
) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let rows = (1..=9u8).map(|i| vec![i; 8]).collect();
    host.storage.filters().write().await.store_filters(anchor + 1, rows).await.unwrap();
    let (wallets, h) = applied_above_the_locator(&a, lock).await;
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let (manager, sub, wallets) = real_run(&host, wallets.into_inner()).await;
    assert_eq!(manager.frontier, Some(core_hash(&a[8])), "{lock:?}: the frontier is A9");
    assert_eq!(wallet_state(&*wallets.read().await, &h).balance, 300_003, "{lock:?}");
    (host, manager, sub, wallets, h, a)
}

/// Asserts that `next` keeps the filters: its cut is [`Cut::Keep`] from `manager`'s frontier.
fn assert_keeping<W: WalletInterface>(
    manager: &FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        W,
    >,
    next: &SubItem,
) {
    let mut frontier = manager.frontier;
    let cut = crate::sync::chain_input::cut(next, &mut frontier).unwrap().map(|c| c.0);
    assert_eq!(cut, Some(crate::sync::chain_input::Cut::Keep));
}

/// BL-1154 (m2): as [`started_on_a_to_a9`], then B10…B11 fork A at 9 and a lagged `Resync` is
/// read on B. Before it is handled, A11…A13 retake the chain, so header storage again has A10
/// active at 10: the notice's pin is older. The keeping notice owes H nothing for A10, as
/// `departed_fork` owes nothing for an applied block active in header storage, with and
/// without a floor, and the client doesn't stop.
#[tokio::test]
async fn a_keeping_notice_on_an_older_pin_owes_nothing_for_a_block_active_in_header_storage() {
    let anchor = Host::anchor_height();
    for lock in [None, Some(10)] {
        let (host, mut manager, mut sub, wallets, h, a) = started_on_a_to_a9(lock).await;
        let before = wallet_state(&*wallets.read().await, &h);
        host.lag(SubKind::Filters);
        drop(host.branch(&a, 9, 2, 2).await);
        let next = resync(&mut sub, ResyncWhy::Lag).await;
        drop(host.branch(&a, 10, 3, 3).await);
        let headers = host.storage.block_headers();
        let active = headers.read().await.get_header_height_by_hash(&core_hash(&a[9])).await;
        assert_eq!(active.unwrap(), Some(anchor + 10), "{lock:?}: A10 is active again");
        assert_keeping(&manager, &next);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _ = manager.handle_chain_item(next, &network).await;
        assert_eq!(wallet_state(&*wallets.read().await, &h), before, "{lock:?}");
        assert_eq!(host.fail().reason(), None, "{lock:?}");
    }
}

/// BL-1154 (m3): wallet H has no locator: paid 100_003 at A3 and synced to 7, then processed to
/// A10, which pays it 200_000. B10…B11 fork A at 9 while the client is stopped. The open check
/// undoes A10 by H's records: rewound to the fork, H keeping A3's payment, with no trip under a
/// floor below the fork; under a floor above it, reset to its birth with no trip.
#[tokio::test]
async fn a_wallet_without_a_locator_has_an_applied_block_that_left_undone_at_open() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[7]).await;
        let h = ids[0];
        assert!(wallets.wallet_synced_locator(&h).unwrap_or_default().is_empty(), "no locator");
        let block = paying_block(&wallets, &h, &a[9], 200_000);
        let ids = BTreeSet::from([h]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&a[9]), anchor + 10, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "A10 pays H");
        wallets.update_wallet_last_processed_height(&h, anchor + 10);
        floor_at(&mut wallets, &h, &a, lock);
        drop(host.branch(&a, 9, 2, 2).await);
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let state = wallet_state(&*wallets.read().await, &h);
        let rewound = state.last_processed_height <= anchor + 9;
        outcomes.push((lock, state.balance, rewound, host.fail().reason()));
    }
    let ends = [(None, 100_003), (Some(8), 100_003), (Some(10), 0)];
    let ends: Vec<_> =
        ends.into_iter().map(|(lock, balance)| (lock, balance, true, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1154 (M1): as [`started_on_a_to_a9`], then B10…B11 fork A at 9 after the `Start`, and a
/// lagged `Resync` keeps the filters, their frontier A9 still on the chain: no fork is owed to
/// every wallet. That keeping notice undoes A10 by H's records: H keeps A3's payment under a
/// floor below the fork, and under a floor above it the rewind is refused and trips.
#[tokio::test]
async fn a_keeping_notice_after_the_start_undoes_an_applied_block_that_left() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let (host, mut manager, mut sub, wallets, h, a) = started_on_a_to_a9(lock).await;
        host.lag(SubKind::Filters);
        drop(host.branch(&a, 9, 2, 2).await);
        let next = resync(&mut sub, ResyncWhy::Lag).await;
        assert_keeping(&manager, &next);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _ = manager.handle_chain_item(next, &network).await;
        let kept = host.storage.filters().read().await.filter_tip_height().await.unwrap();
        let state = wallet_state(&*wallets.read().await, &h);
        outcomes.push((lock, kept, state.balance, host.fail().is_tripped()));
    }
    let kept = anchor + 9;
    let ends = [(None, kept, 100_003, false), (Some(8), kept, 100_003, false)];
    assert_eq!(outcomes, [ends[0], ends[1], (Some(10), kept, 300_003, true)]);
}

/// BL-1157: the ChainLock floors of the cases above the anchor: none, one below the fork at 5,
/// and one above it.
const FLOORS_AROUND_5: [Option<u32>; 3] = [None, Some(4), Some(7)];

/// BL-1157: wallet N added to the run's `wallets` with stored state: paid at each `(height,
/// amount)` of A, committed at A8 with A's locator, processed to `last`, and under a ChainLock
/// floor at `lock` on A's block there, when given.
async fn add_n(
    wallets: &RwLock<Wallets>,
    a: &[Header],
    paid: &[(u32, u64)],
    last: u32,
    lock: Option<u32>,
) -> WalletId {
    let anchor = Host::anchor_height();
    let mut wallets = wallets.write().await;
    let n = wallets
        .create_wallet_from_mnemonic(
            MNEMONICS[1],
            0,
            key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
        )
        .expect("wallet");
    for &(at, amount) in paid {
        let header = &a[at as usize - 1];
        let block = paying_block(&wallets, &n, header, amount);
        let ids = BTreeSet::from([n]);
        let result =
            wallets.process_block_for_wallets(&block, core_hash(header), anchor + at, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "A{at} pays N");
    }
    wallets.update_wallet_last_processed_height(&n, anchor + last);
    commit_at_a8(&mut wallets, &n, a);
    floor_at(&mut wallets, &n, a, lock);
    n
}

/// One header on the branch of the first `keep` of `a` then `b`, sent: the notice of it keeps
/// the filters.
async fn one_more(host: &Host, a: &[Header], keep: usize, b: &[Header]) -> Header {
    let chain: Vec<Header> = a[..keep].iter().chain(b).copied().collect();
    host.branch(&chain, chain.len() as u32, 1, 3).await[0]
}

/// BL-1157 (S1): B6…B12 fork A at 5, and the open check and the filters `Start` run on B12,
/// with no wallet. Then N is added in the open check's generation, paid 100_003 at A3 and
/// 100_007 at A7 and committed at A8 with A's locator, and B13 comes, a keeping notice. Wanted, as
/// the open rule places a wallet: N rewound to the fork, A7's payment gone, with no trip under a
/// floor below it; under a floor above it, reset to its birth with no trip.
#[tokio::test]
async fn a_wallet_added_with_a_locator_that_left_is_placed_by_the_open_rule() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let wallets = RwLock::new(Wallets::new(Network::Testnet));
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        assert_keeping(&manager, &next);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(4), 100_003, None), (Some(7), 0, None)]);
}

/// BL-1157 (S2): W committed at A4 with A's locator. A `Generation` resync replaces the store,
/// which then holds A and B6…B12, forking A at 5: the notice of B12 places W, on the chain, as
/// in `added_after_the_placement`. Then N is added as in (S1), with its locator on the branch
/// that left, and B13 comes, a keeping notice. Wanted as in (S1).
#[tokio::test]
async fn a_wallet_added_after_the_placement_with_a_locator_that_left_is_placed_by_the_open_rule() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[4]).await;
        let locator = a[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&ids[0], anchor + 4, locator);
        let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        host.replace_at(anchor).await;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let next = moved(&mut sub, &b[6], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let placed = *manager.open_check.as_ref().unwrap().placed.lock();
        assert_eq!(placed, Some(host.pinned().gen), "W is placed");
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        assert_keeping(&manager, &next);
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(4), 100_003, None), (Some(7), 0, None)]);
}

/// BL-1157 (S3): B10…B11 fork A at 9, and the open check and the filters `Start` run on B11,
/// with no wallet. Then N is added: paid 100_003 at A3, committed at A8 with A's locator, still
/// on the chain, and processed to A10, which pays it 200_000 and left. B12 comes, a keeping
/// notice. Wanted, as the open rule places a wallet by its records: A10 undone, N keeping A3's
/// payment, with no trip under a floor below the fork; under a floor above it, reset to its
/// birth with no trip.
#[tokio::test]
async fn a_wallet_added_with_a_record_that_left_is_placed_by_the_open_rule() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_9 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 9, 2, 2).await;
        let wallets = RwLock::new(Wallets::new(Network::Testnet));
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let n = add_n(&wallets, &a, &[(3, 100_003), (10, 200_000)], 10, lock).await;
        let tip = one_more(&host, &a, 9, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        assert_keeping(&manager, &next);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, state.balance, host.fail().reason()));
    }
    assert_eq!(outcomes, [(None, 100_003, None), (Some(8), 100_003, None), (Some(10), 0, None)]);
}

/// BL-1157, a commit first: B6…B12 fork A at 5, and W, paid at A3 and synced to 3, runs on
/// B12, whose scan commits W there. Then N is added as in (S1). The next tick rescans N from the
/// stored filters, which hold A8's height, so it takes no seed, and commits N at B12 with B's
/// locator before any notice; B13's keeping notice then finds N's locator on the chain. Wanted:
/// N placed by the open rule before that commit, as in (S1).
#[tokio::test]
async fn a_wallet_added_behind_the_scan_is_placed_before_its_rescan_commits_it() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let (wallets, ids) = real_wallets(&a, &[3], &[3]).await;
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        scan_to(&host, &mut manager, &network, 4, 12).await;
        assert_eq!(wallet_state(&*wallets.read().await, &ids[0]).synced_height, anchor + 12);
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        for _ in 0..3 {
            manager.tick(&network).await.unwrap();
        }
        let committed = wallet_state(&*wallets.read().await, &n);
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, committed.balance, state.balance, host.fail().reason()));
    }
    let ends = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = ends.into_iter().map(|(l, b)| (l, b, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1157, the seed: B6…B12 fork A at 5, and W, paid at A3 and committed at B12 with B's
/// locator under a ChainLock on B10, runs on B12 with no filters stored. Then N is added as in
/// (S1), with no floor. The next tick rescans N: its locator block A8 would seed the scan with
/// its fork at 5, owed to each placed wallet not shown on the chain. Wanted: W, on the chain under
/// its own ChainLock, untouched, and N placed alone, rewound to the fork, with no trip.
#[tokio::test]
async fn a_wallet_added_behind_the_scan_owes_its_seed_fork_to_no_other_wallet() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let b = host.branch(&a, 5, 7, 2).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[12]).await;
    let w = ids[0];
    let locator = a[..5].iter().chain(&b).rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&w, anchor + 12, locator);
    let info = wallets.get_wallet_info_mut(&w).expect("wallet info");
    info.apply_chain_lock(ChainLock {
        block_hash: core_hash(&b[4]),
        ..ChainLock::dummy(anchor + 10)
    });
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let (mut manager, _sub, wallets) = real_run(&host, wallets.into_inner()).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let before = wallet_state(&*wallets.read().await, &w);
    let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, None).await;
    for _ in 0..3 {
        manager.tick(&network).await.unwrap();
    }
    let after = wallet_state(&*wallets.read().await, &w);
    let state = wallet_state(&*wallets.read().await, &n);
    assert_eq!((after == before, state.balance, host.fail().reason()), (true, 100_003, None));
}

/// BL-1154 m1 (DEC-2677 (3)): the filters stored through A10, and H, paid 100_002 at A2 and
/// committed there with A's locator. After the `Start`, C4…C7 fork A at 3 with less work, and H
/// is processed to C7, which pays it 200_000. A lagged `Resync` reads B7…B12, forking A at 6: the
/// frontier A10 left, and H is owed that fork, having applied blocks above it. C7 left below the
/// fork, and a frontier cut owes no records' fork: H and the filters are rewound to 6 alone.
#[tokio::test]
async fn a_frontier_cut_owes_a_wallet_its_fork_and_not_a_lower_record_that_left() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    store_filters(&host).await;
    let (mut wallets, ids) = real_wallets(&a, &[2], &[2]).await;
    let h = ids[0];
    let locator = a[..2].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&h, anchor + 2, locator);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    assert_eq!(manager.frontier, Some(core_hash(&a[9])), "the frontier is A10");
    let c = host.branch(&a, 3, 4, 5).await;
    assert_eq!(host.pinned().tip().hash, a[9].hash(), "C7 has less work than A10");
    {
        let mut wallets = wallets.write().await;
        let block = paying_block(&wallets, &h, &c[3], 200_000);
        let ids = BTreeSet::from([h]);
        let result = wallets.process_block_for_wallets(&block, core_hash(&c[3]), anchor + 7, &ids);
        assert!(result.await.relevant_txids().next().is_some(), "C7 pays H");
        wallets.update_wallet_last_processed_height(&h, anchor + 7);
    }
    host.lag(SubKind::Filters);
    drop(host.branch(&a, 6, 6, 6).await);
    let next = resync(&mut sub, ResyncWhy::Lag).await;
    let mut frontier = manager.frontier;
    let cut = crate::sync::chain_input::cut(&next, &mut frontier).unwrap().map(|c| c.0);
    assert_eq!(cut, Some(crate::sync::chain_input::Cut::At(anchor + 6)));
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    manager.handle_chain_item(next, &network).await.unwrap();
    let kept = host.storage.filters().read().await.filter_tip_height().await.unwrap();
    let state = wallet_state(&*wallets.read().await, &h);
    let seen = (kept, state.last_processed_height, state.balance, host.fail().reason());
    assert_eq!(seen, (anchor + 6, anchor + 6, 100_002, None));
}

/// BL-1157 (DEC-2683 (2)): B6…B12 fork A at 5, and W, paid at A3 and committed at B12 with B's
/// locator, runs on B12. N is added as in (S1), and a replacement retires the run's pin before
/// a tick: the tick doesn't place N, nor rescan it, and nothing trips. The `Generation` resync's
/// pin, at the anchor, is below N; once A and B are sent again, the notice of B12 places N by
/// the open rule: rewound to the fork, or reset to its birth under a floor above it.
#[tokio::test]
async fn a_tick_on_a_retired_pin_leaves_an_added_wallet_to_the_next_notice() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in [None, Some(7)] {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[12]).await;
        let locator = a[..5].iter().chain(&b).rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&ids[0], anchor + 12, locator);
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        host.replace_at(anchor).await;
        let ticked = manager.tick(&network).await.map(|_| manager.progress.committed_height());
        let waited = wallet_state(&*wallets.read().await, &n).balance;
        let next = resync(&mut sub, ResyncWhy::Generation).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        host.send(&a).await;
        host.send(&b).await;
        let next = moved(&mut sub, &b[6], None).await;
        manager.handle_chain_item(next, &network).await.unwrap();
        let placed = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, ticked.ok(), waited, placed, host.fail().reason()));
    }
    let tick = (Some(anchor + 12), 200_010);
    assert_eq!(
        outcomes,
        [(None, tick.0, tick.1, 100_003, None), (Some(7), tick.0, tick.1, 0, None)]
    );
}

/// BL-1157 (DEC-2685 (4)): A1…A10, and the open check and the filters `Start` run on A10 with
/// no wallet. N is added as in (S1), its locator A8 on the chain, and B6…B12 fork A at 5 before
/// any tick: the `Reorg` places N on A10, which it was added under, owing nothing, and its own
/// fork is owed to N live, as to every wallet. N is rewound to the fork with no trip under a
/// floor below it; under a floor above it the rewind is refused and trips.
#[tokio::test]
async fn a_reorg_before_any_tick_after_an_add_is_owed_to_the_added_wallet_live() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let wallets = RwLock::new(Wallets::new(Network::Testnet));
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let next = moved(&mut sub, &b[6], Some(anchor + 5)).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, state.balance, host.fail().is_tripped()));
    }
    assert_eq!(
        outcomes,
        [(None, 100_003, false), (Some(4), 100_003, false), (Some(7), 200_010, true)]
    );
}

/// BL-1154 r2 n1 (DEC-2677 (2)): a wallet with no locator, and no record above its synced
/// height, makes no pin read at open: the open check on a pin a replacement retired leaves it
/// as it is, and nothing trips.
#[tokio::test]
async fn an_open_on_a_retired_pin_reads_nothing_for_a_wallet_without_a_locator_or_records() {
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let (wallets, ids) = real_wallets(&a, &[3], &[7]).await;
    assert!(wallets.wallet_synced_locator(&ids[0]).unwrap_or_default().is_empty(), "no locator");
    assert!(wallets.wallet_block_records(&ids[0]).is_empty(), "no records");
    let pin = host.pinned();
    host.replace_at(Host::anchor_height()).await;
    let check = crate::client::chain::WalletOpenCheck::default();
    let wallets = RwLock::new(wallets);
    let result = check.rewind_wallets_to_chain(&pin, &wallets, &host.fail()).await;
    assert_eq!((result.map_err(|e| e.to_string()), host.fail().reason()), (Ok(()), None));
}

/// A wallet with a locator on A makes a pin read at open: the open check on a pin a replacement
/// retired reads the generation's latest publication, which answers `Retired`, and trips.
#[tokio::test]
async fn an_open_on_a_retired_pin_trips_for_a_wallet_with_a_locator() {
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[6]).await;
    let locator = a[..7].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&ids[0], Host::anchor_height() + 7, locator);
    assert!(!wallets.wallet_synced_locator(&ids[0]).unwrap_or_default().is_empty(), "a locator");
    let pin = host.pinned();
    host.replace_at(Host::anchor_height()).await;
    let check = crate::client::chain::WalletOpenCheck::default();
    let wallets = RwLock::new(wallets);
    let result = check.rewind_wallets_to_chain(&pin, &wallets, &host.fail()).await;
    let why = format!("the wallet open check: {}", dash_chain::AncestryError::Retired);
    let named = result.map_err(|e| e.to_string().contains(&why));
    assert_eq!((named, host.fail().reason()), (Err(true), Some(why)));
}

/// W, paid by `pay` at `paid` above the anchor, committed at `synced` with `locator`, and
/// processed to 9, in a wallet set of its own.
async fn a_paid_wallet(
    pay: &Header,
    paid: u32,
    synced: u32,
    locator: Vec<dashcore::BlockHash>,
) -> (Wallets, WalletId) {
    let anchor = Host::anchor_height();
    let mut wallets = Wallets::new(Network::Testnet);
    let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
    let w = wallets.create_wallet_from_mnemonic(OTHER_MNEMONIC, 0, options).expect("wallet");
    let block = paying_block(&wallets, &w, pay, 100_000 + u64::from(paid));
    let ids = BTreeSet::from([w]);
    let result = wallets.process_block_for_wallets(&block, core_hash(pay), anchor + paid, &ids);
    assert!(result.await.relevant_txids().next().is_some(), "the block pays W");
    wallets.update_wallet_synced_checkpoint(&w, anchor + synced, locator);
    wallets.update_wallet_last_processed_height(&w, anchor + 9);
    (wallets, w)
}

/// The open check on a pin taken on A10 waits for the wallet write lock, taken first; `moved`,
/// with more work than A10, is stored while it waits, and then the lock is released. Returns
/// the check's result, W's truncations, its balance and synced height, and the trip.
async fn an_open_while_the_store_moves(
    host: &Host,
    moved: &[Header],
    wallets: Wallets,
    w: WalletId,
) -> (Result<(), String>, Vec<u32>, (u64, u32), Option<String>) {
    let mut events = wallets.subscribe_events();
    let wallets = Arc::new(RwLock::new(wallets));
    let check = Arc::new(crate::client::chain::WalletOpenCheck::default());
    let guard = wallets.write().await;
    let pin = host.pinned();
    let fail = host.fail();
    let task = tokio::spawn({
        let (wallets, check) = (Arc::clone(&wallets), Arc::clone(&check));
        async move { check.rewind_wallets_to_chain(&pin, &wallets, &fail).await }
    });
    while check.placed.lock().is_none() {
        tokio::task::yield_now().await;
    }
    host.send(moved).await;
    let tip = moved.last().expect("blocks").hash();
    assert_eq!(host.pinned().tip().hash, tip, "the store moved while the check waited");
    drop(guard);
    let result = task.await.expect("the check's task").map_err(|e| e.to_string());
    let rewound = truncated_heights(&mut events);
    let guard = wallets.read().await;
    let state = (wallet_state(&guard, &w).balance, guard.wallet_synced_height(&w));
    drop(guard);
    (result, rewound, state, host.fail().reason())
}

/// An open check that waits for the wallet lock keeps a record on the chain the store moved to
/// while it waited. W, paid at Y7 and committed at A4 with A's locator, is checked on a pin taken
/// on A10; Y6…Y12 fork A at 5 with more work and are stored while the check waits. Wanted: W is
/// not rewound, keeps Y7's payment, and nothing trips.
#[tokio::test]
async fn an_open_check_waiting_for_the_lock_keeps_a_record_the_store_moved_onto() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let y = mined_dgw(&a, 5, 7, 2);
    let locator = a[..4].iter().rev().map(core_hash).collect();
    let (wallets, w) = a_paid_wallet(&y[1], 7, 4, locator).await;
    let seen = an_open_while_the_store_moves(&host, &y, wallets, w).await;
    assert_eq!(seen, (Ok(()), vec![], (100_007, anchor + 4), None));
}

/// An open check that waits for the wallet lock keeps a locator top on the chain the store moved
/// to while it waited. W, paid at Y8 and committed at Y7 with Y's locator, is checked on a pin
/// taken on A10; Y6…Y12 fork A at 5 with more work and are stored while the check waits.
/// Wanted: W is not rewound, keeps Y8's payment and its synced height, and nothing trips.
#[tokio::test]
async fn an_open_check_waiting_for_the_lock_keeps_a_locator_top_the_store_moved_onto() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let y = mined_dgw(&a, 5, 7, 2);
    let on_y = [&a[..5], &y[..]].concat();
    let locator = on_y[..7].iter().rev().map(core_hash).collect();
    let (wallets, w) = a_paid_wallet(&y[2], 8, 7, locator).await;
    let seen = an_open_while_the_store_moves(&host, &y, wallets, w).await;
    assert_eq!(seen, (Ok(()), vec![], (100_008, anchor + 7), None));
}

/// An open check that waits for the wallet lock rewinds a wallet whose branch the store left
/// while it waited. W, paid at A7 and committed at A4 with A's locator, is checked on a pin taken
/// on A10, its own branch; Y6…Y12 fork A at 5 with more work and are stored while the check
/// waits. Wanted: the open check rewinds W to A5, the fork, and W loses A7's payment; nothing
/// trips.
#[tokio::test]
async fn an_open_check_waiting_for_the_lock_rewinds_a_wallet_whose_branch_the_store_left() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let y = mined_dgw(&a, 5, 7, 2);
    let locator = a[..4].iter().rev().map(core_hash).collect();
    let (wallets, w) = a_paid_wallet(&a[6], 7, 4, locator).await;
    let seen = an_open_while_the_store_moves(&host, &y, wallets, w).await;
    assert_eq!(seen, (Ok(()), vec![anchor + 5], (0, anchor + 4), None));
}

/// BL-1157 (DEC-2692 (1), DEC-2694 (1)): as in the retired-pin tick test, with no floor, but the
/// replacement retires the pin while the placement waits for the wallet lock, after the tick, or
/// the keeping notice of B13, began. Returns whether that tick or notice returned `Ok`, N's
/// balance then, the trip, and N's balance after the notice of B12 that follows the `Generation`
/// resync, when nothing tripped.
async fn retired_during_the_placement(at_notice: bool) -> (bool, u64, Option<String>, Option<u64>) {
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let b = host.branch(&a, 5, 7, 2).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[12]).await;
    let locator = a[..5].iter().chain(&b).rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&ids[0], anchor + 12, locator);
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, None).await;
    let notice = match at_notice {
        true => Some(moved(&mut sub, &one_more(&host, &a, 5, &b).await, None).await),
        false => None,
    };
    let guard = wallets.read().await;
    let mut run = Box::pin(async {
        match notice {
            Some(item) => manager.handle_chain_item(item, &network).await.is_ok(),
            None => manager.tick(&network).await.is_ok(),
        }
    });
    let early = tokio::time::timeout(Duration::from_millis(200), &mut run).await;
    assert!(early.is_err(), "the placement waits for the wallet lock");
    host.replace_at(anchor).await;
    drop(guard);
    let ran = run.await;
    let waited = wallet_state(&*wallets.read().await, &n).balance;
    if host.fail().is_tripped() {
        return (ran, waited, host.fail().reason(), None);
    }
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a).await;
    host.send(&b).await;
    let next = moved(&mut sub, &b[6], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    let placed = wallet_state(&*wallets.read().await, &n).balance;
    (ran, waited, host.fail().reason(), Some(placed))
}

/// BL-1157 (DEC-2692 (1)): [`retired_during_the_placement`] at a tick: the tick returns `Ok`,
/// keeps N from its rescan, and nothing trips; the notice of B12 places N.
#[tokio::test]
async fn a_pin_retired_during_a_ticks_placement_trips_nothing_and_the_wallet_waits() {
    let outcome = retired_during_the_placement(false).await;
    assert_eq!(outcome, (true, 200_010, None, Some(100_003)));
}

/// BL-1157 (DEC-2694 (1)): [`retired_during_the_placement`] at the keeping notice of B13: the
/// notice's later reads of the retired pin fail, and nothing trips; the notice of B12 places N.
#[tokio::test]
async fn a_pin_retired_during_a_notices_placement_trips_nothing_and_the_wallet_waits() {
    let outcome = retired_during_the_placement(true).await;
    assert_eq!(outcome, (false, 200_010, None, Some(100_003)));
}

/// As in the retired-pin tick test, with N also paid at A9 and processed to A9, a record above
/// its synced height and at or below the retired pin's tip: a tick on the retired pin returns
/// `Ok`, the `Generation` resync's notice and the notice of B12 are read with `Ok`, and nothing
/// trips.
#[tokio::test]
async fn a_tick_on_a_retired_pin_leaves_an_added_wallet_with_a_record_to_the_next_notice() {
    let out = retired_with_a_record_above_synced(true).await;
    assert_eq!(out, (Some(Ok(())), Ok(()), Ok(()), None));
}

/// As above with no tick: N is added after the replacement retires the run's pin, and the first
/// item read is the `Generation` resync, whose notice and B12's are read with `Ok`, and nothing
/// trips.
#[tokio::test]
async fn a_wallet_added_with_a_record_after_its_pin_retired_waits_for_the_generation_notice() {
    let out = retired_with_a_record_above_synced(false).await;
    assert_eq!(out, (None, Ok(()), Ok(()), None));
}

/// B6…B12 fork A at 5, and W, paid at A3 and committed at B12 with B's locator, runs on B12. N,
/// paid at A3, A7 and A9 and processed to A9, is added before the replacement when `tick`, else
/// after it. Returns the tick's result when `tick`, the `Generation` notice's, B12's, and the
/// trip.
#[allow(clippy::type_complexity)]
async fn retired_with_a_record_above_synced(
    tick: bool,
) -> (Option<Result<(), String>>, Result<(), String>, Result<(), String>, Option<String>) {
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(10, 1).await;
    let b = host.branch(&a, 5, 7, 2).await;
    let (mut wallets, ids) = real_wallets(&a, &[3], &[12]).await;
    let locator = a[..5].iter().chain(&b).rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&ids[0], anchor + 12, locator);
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let paid = [(3, 100_003), (7, 100_007), (9, 100_009)];
    let n = if tick {
        Some(add_n(&wallets, &a, &paid, 9, None).await)
    } else {
        None
    };
    host.replace_at(anchor).await;
    let n = match n {
        Some(n) => n,
        None => add_n(&wallets, &a, &paid, 9, None).await,
    };
    let records = wallets.read().await.wallet_block_records(&n);
    assert!(records.iter().any(|e| e.0 == anchor + 9), "a record above synced: {records:?}");
    let ticked = match tick {
        true => Some(manager.tick(&network).await.map(|_| ()).map_err(|e| e.to_string())),
        false => None,
    };
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    let generation = manager.handle_chain_item(next, &network).await;
    let generation = generation.map(|_| ()).map_err(|e| e.to_string());
    host.send(&a).await;
    host.send(&b).await;
    let next = moved(&mut sub, &b[6], None).await;
    let b12 =
        manager.handle_chain_item(next, &network).await.map(|_| ()).map_err(|e| e.to_string());
    (ticked, generation, b12, host.fail().reason())
}

/// BL-1157 (DEC-2692 (3)): as in (S1), but N is added after the open check read the wallets and
/// before the run's first notice, the `Start` on B12, in the open check's generation, with or
/// without a tick before it: the `Start` places N by the open rule. Wanted as in (S1).
#[tokio::test]
async fn a_wallet_added_before_the_first_notice_is_placed_by_the_open_rule() {
    let mut outcomes = Vec::new();
    for (lock, tick) in FLOORS_AROUND_5.into_iter().flat_map(|l| [(l, false), (l, true)]) {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let wallets = Arc::new(RwLock::new(Wallets::new(Network::Testnet)));
        let check = Arc::new(crate::client::chain::WalletOpenCheck::default());
        check.rewind_wallets_to_chain(&host.pinned(), &wallets, &host.fail()).await.unwrap();
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let mut manager = unchained(&host, &wallets).await.with_chain(Some((
            host.subscribe(SubKind::Filters),
            host.fail(),
            host.reanchor(),
        )));
        manager.open_check = Some(check);
        let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        if tick {
            manager.tick(&network).await.unwrap();
        }
        let start = resync(&mut sub, ResyncWhy::Start).await;
        let _ = manager.handle_chain_item(start, &network).await;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        outcomes.push((lock, tick, state.balance, host.fail().reason()));
    }
    let wanted = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let wanted: Vec<_> =
        wanted.into_iter().flat_map(|(l, b)| [(l, false, b, None), (l, true, b, None)]).collect();
    assert_eq!(outcomes, wanted);
}

/// BL-1157 (DEC-2692 (2)): the run on A10 with no wallet. C11 and C12 extend A10 and are sent,
/// their notice not yet handled, and N is added committed at C12 with C's locator: a tick keeps
/// N waiting, above the pin's tip, and the notice of C12 places it, owing nothing.
#[tokio::test]
async fn a_wallet_added_above_the_tip_waits_for_the_notice_that_reaches_it() {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let wallets = RwLock::new(Wallets::new(Network::Testnet));
    next_open(&host, &wallets).await;
    let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
    let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let c = host.branch(&a, 10, 2, 3).await;
    let n = add_n(&wallets, &a, &[(3, 100_003)], 12, None).await;
    let locator = a.iter().chain(&c).rev().map(core_hash).collect();
    wallets.write().await.update_wallet_synced_checkpoint(&n, anchor + 12, locator);
    let _ = manager.tick(&network).await;
    let ticked = wallet_state(&*wallets.read().await, &n).synced_height;
    let next = moved(&mut sub, &c[1], None).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let placed = wallet_state(&*wallets.read().await, &n).synced_height;
    assert_eq!((ticked, placed, host.fail().reason()), (anchor + 12, anchor + 12, None));
}

/// BL-1157 (DEC-2709 (1)): W, paid 100_003 at A3 and committed at A8 with A's locator, is on the
/// chain at the open check on A10. Then N is added as in (S1), and a replacement at the anchor
/// comes before the filters `Start`, so the run's first notice is in a new generation. A and
/// B6…B12, forking A at 5, are sent, and the notice of B12 places both W and N by the open rule:
/// rewound to the fork, or reset to their births under a floor above it, with no trip.
#[tokio::test]
async fn a_first_notice_in_a_new_generation_places_the_open_checks_wallets_by_the_open_rule() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::replaceable().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[7]).await;
        let w = ids[0];
        commit_at_a8(&mut wallets, &w, &a);
        floor_at(&mut wallets, &w, &a, lock);
        let wallets = Arc::new(RwLock::new(wallets));
        let check = Arc::new(crate::client::chain::WalletOpenCheck::default());
        check.rewind_wallets_to_chain(&host.pinned(), &wallets, &host.fail()).await.unwrap();
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        host.replace_at(anchor).await;
        let mut manager = unchained(&host, &wallets).await.with_chain(Some((
            host.subscribe(SubKind::Filters),
            host.fail(),
            host.reanchor(),
        )));
        manager.open_check = Some(check);
        let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let start = resync(&mut sub, ResyncWhy::Start).await;
        let _ = manager.handle_chain_item(start, &network).await;
        host.send(&a).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let next = moved(&mut sub, &b[6], None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let wallets = wallets.read().await;
        let balances = (wallet_state(&wallets, &w).balance, wallet_state(&wallets, &n).balance);
        outcomes.push((lock, balances, host.fail().reason()));
    }
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let wanted: Vec<_> = placed.into_iter().map(|(l, b)| (l, (b, b), None)).collect();
    assert_eq!(outcomes, wanted);
}

/// BL-1159: wallet N1, with no locator and no records, synced to `synced` above the anchor:
/// the open rule finds nothing to rewind in it.
async fn add_n1(wallets: &RwLock<Wallets>, synced: u32) -> WalletId {
    let anchor = Host::anchor_height();
    let mut wallets = wallets.write().await;
    let n1 = wallets
        .create_wallet_from_mnemonic(
            MNEMONICS[2],
            0,
            key_wallet::wallet::initialization::WalletAccountCreationOptions::Default,
        )
        .expect("wallet");
    wallets.update_wallet_synced_height(&n1, anchor + synced);
    wallets.update_wallet_last_processed_height(&n1, anchor + synced);
    n1
}

/// BL-1159 (R2): `run` begun with the wallets read-locked, so the placement in it waits for the
/// wallet lock, then `add` queued behind it, then the lock let go. The tokio lock is fair: `add`
/// lands after the placement and before `run`'s next wallet read.
async fn inserted_after_the_placement<T, U>(
    wallets: &RwLock<Wallets>,
    run: impl std::future::Future<Output = T>,
    add: impl std::future::Future<Output = U>,
) -> (T, U) {
    let guard = wallets.read().await;
    let (mut run, mut add) = (std::pin::pin!(run), std::pin::pin!(add));
    let early = tokio::time::timeout(Duration::from_millis(200), &mut run).await;
    assert!(early.is_err(), "the placement waits for the wallet lock");
    let queued = tokio::time::timeout(Duration::from_millis(50), &mut add).await;
    assert!(queued.is_err(), "the insert waits behind the placement");
    drop(guard);
    tokio::join!(run, add)
}

/// BL-1159 (DEC-2719 (2)): three rounds of two ticks, then one more header on `chain`'s tip and
/// its keeping notice: the later refreshes a placed wallet keeps its balance through.
async fn later_refreshes(
    host: &Host,
    manager: &mut FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    sub: &mut ChainSub,
    network: &Arc<dyn NetworkManager>,
    mut chain: Vec<Header>,
) {
    for salt in 20..23 {
        for _ in 0..2 {
            let _ = manager.tick(network).await;
        }
        let tip = host.branch(&chain, chain.len() as u32, 1, salt).await[0];
        chain.push(tip);
        let next = moved(sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, network).await;
    }
}

/// BL-1159 (R1): per floor, N's balance after the first tick, after B13's notice and after
/// [`later_refreshes`], and the trip.
type ReinsertedEnds = Vec<(Option<u32>, u64, u64, u64, Option<String>)>;

/// BL-1159 (R1): B6…B12 fork A at 5, and the open check and the filters `Start` run on B12, with
/// no wallet. N is added as in (S1) and a tick places it. Then N is removed and inserted again
/// with the same stored state, A7's payment applied, with a tick between when `between`, and
/// B13 comes, a keeping notice, then [`later_refreshes`]. Returns, per floor, N's balance after
/// the first tick, after B13's notice and after the later refreshes, and the trip.
async fn reinserted(between: bool) -> ReinsertedEnds {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let wallets = RwLock::new(Wallets::new(Network::Testnet));
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let _ = manager.tick(&network).await;
        let first = wallet_state(&*wallets.read().await, &n).balance;
        wallets.write().await.remove_wallet(&n).unwrap();
        if between {
            let _ = manager.tick(&network).await;
        }
        let again = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        assert_eq!(again, n);
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        assert_keeping(&manager, &next);
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..], &[tip]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, first, state.balance, later, host.fail().reason()));
    }
    outcomes
}

/// BL-1159 (R1): the ends wanted in [`reinserted`]: N placed by the open rule each time, as in
/// (S1): rewound to the fork, or reset to its birth under a floor above it, with no trip.
fn reinserted_ends() -> ReinsertedEnds {
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    placed.into_iter().map(|(l, b)| (l, b, b, b, None)).collect()
}

/// BL-1159 (R1): [`reinserted`] with no tick between the removal and the insert. The insert
/// reads a higher removal count, so the keeping notice places N again by the open rule.
#[tokio::test]
async fn a_wallet_removed_and_inserted_again_within_one_refresh_is_placed_by_the_open_rule() {
    assert_eq!(reinserted(false).await, reinserted_ends());
}

/// BL-1159 (R1), the control: [`reinserted`] with a tick between the removal and the insert.
#[tokio::test]
async fn a_wallet_removed_and_inserted_again_after_a_tick_is_placed_by_the_open_rule() {
    assert_eq!(reinserted(true).await, reinserted_ends());
}

/// BL-1159 (R2, `locators_fork`): as in (S1), but N1 is added first, and N is inserted while the
/// keeping notice of B13 places N1, after its placement read the wallets: the notice's
/// `locators_fork` reads N and owes it its fork live. Wanted: N untouched by that notice, with no
/// trip, and placed by the open rule as in (S1) at a later refresh, after [`later_refreshes`].
#[tokio::test]
async fn a_wallet_inserted_after_a_notices_placement_read_is_placed_by_the_open_rule() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let wallets = RwLock::new(Wallets::new(Network::Testnet));
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let n1 = add_n1(&wallets, 12).await;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        assert_keeping(&manager, &next);
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let run = manager.handle_chain_item(next, &network);
        let add = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock);
        let (_, n) = inserted_after_the_placement(&wallets, run, add).await;
        let read = manager.open_check.as_ref().unwrap().wallets.lock().clone();
        assert_eq!(read, Some(BTreeSet::from([(n1, 0)])), "the placement read N1 alone");
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..], &[tip]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, state.balance, later, host.fail().reason()));
    }
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = placed.into_iter().map(|(l, b)| (l, 200_010, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (R2, the rescan trigger): as in the test of a wallet added behind the scan, but B11's
/// stored filter pays N's first address, and N1, synced to 12, is added first. N is inserted
/// while the next tick places N1, after its placement read the wallets. A rescan trigger that
/// read N would rescan it from A8's height and ask for B11, and B11, processed before the next
/// tick, would let the batch commit N. Wanted: N not committed at B12 with A7's payment applied,
/// and placed by the open rule as in (S1) after two more ticks, after B13's keeping notice, and
/// after [`later_refreshes`].
#[tokio::test]
async fn a_wallet_inserted_after_a_ticks_placement_read_is_placed_before_its_rescan_commits_it() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let mut alone = Wallets::new(Network::Testnet);
        let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
        let id = alone.create_wallet_from_mnemonic(MNEMONICS[1], 0, options).expect("wallet");
        let n_addr = alone.get_wallet_info(&id).unwrap().monitored_addresses()[0].clone();
        let (wallets, ids) = real_wallets(&a, &[3], &[3]).await;
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let mut filters = vec![FILTER.to_vec(); 9];
        filters[7] = paying(&b[5], &n_addr);
        scan_filters(&host, &mut manager, &network, 4, &filters).await;
        assert_eq!(wallet_state(&*wallets.read().await, &ids[0]).synced_height, anchor + 12);
        let n1 = add_n1(&wallets, 12).await;
        let run = manager.tick(&network);
        let add = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock);
        let (_, n) = inserted_after_the_placement(&wallets, run, add).await;
        assert_eq!(n, id);
        assert_eq!(manager.progress.committed_height(), anchor + 12, "no scan restart for N");
        let read = manager.open_check.as_ref().unwrap().wallets.lock().clone();
        assert_eq!(read, Some(BTreeSet::from([(ids[0], 0), (n1, 0)])), "N1 read alone");
        let processed = SyncEvent::BlockProcessed {
            block_hash: core_hash(&b[5]),
            height: anchor + 11,
            wallets: BTreeSet::from([n]),
            new_scripts: Default::default(),
            confirmed_txids: Vec::new(),
            scan: manager.scan,
        };
        let _ = manager.handle_sync_event(&processed, &network).await;
        let first = wallet_state(&*wallets.read().await, &n);
        let committed = first.synced_height == anchor + 12 && first.balance == 200_010;
        for _ in 0..2 {
            let _ = manager.tick(&network).await;
        }
        let ticked = wallet_state(&*wallets.read().await, &n).balance;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..], &[tip]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, committed, ticked, state.balance, later, host.fail().reason()));
    }
    let ends = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = ends.into_iter().map(|(l, b)| (l, false, b, b, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (R2, the rescan trigger), the control: as in the test above, with no filter paying N
/// and no block processed between the ticks. The tick that reads N leaves it as inserted, and
/// the next tick places N by the open rule before any batch commits it, through
/// [`later_refreshes`].
#[tokio::test]
async fn a_wallet_inserted_after_a_ticks_placement_read_is_placed_by_the_next_tick() {
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let (wallets, ids) = real_wallets(&a, &[3], &[3]).await;
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        scan_to(&host, &mut manager, &network, 4, 12).await;
        assert_eq!(wallet_state(&*wallets.read().await, &ids[0]).synced_height, anchor + 12);
        let n1 = add_n1(&wallets, 12).await;
        let run = manager.tick(&network);
        let add = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock);
        let (_, n) = inserted_after_the_placement(&wallets, run, add).await;
        let read = manager.open_check.as_ref().unwrap().wallets.lock().clone();
        assert_eq!(read, Some(BTreeSet::from([(ids[0], 0), (n1, 0)])), "N1 read alone");
        let first = wallet_state(&*wallets.read().await, &n);
        let first = (first.synced_height == anchor + 8, first.balance);
        for _ in 0..2 {
            let _ = manager.tick(&network).await;
        }
        let ticked = wallet_state(&*wallets.read().await, &n).balance;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..], &[tip]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, first, ticked, state.balance, later, host.fail().reason()));
    }
    let ends = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let first = (true, 200_010);
    let ends: Vec<_> = ends.into_iter().map(|(l, b)| (l, first, b, b, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (R2, the scan checkpoint): as in the seed test, but N1, synced to 8 with no locator,
/// is added first, and N, under each floor, is inserted while the next tick places N1, after its
/// placement read the wallets. N1 sets the rescan off at A9's height without N; the checkpoint
/// then reads N too, and N's locator block A8 seeds the scan, which owes its fork at 5 to every
/// wallet, live. Wanted: W, on the chain under its own ChainLock, untouched, and N placed alone
/// by the open rule as in (S1), with no trip, after two more ticks and after [`later_refreshes`].
#[tokio::test]
async fn a_wallet_inserted_after_a_ticks_placement_read_owes_its_seed_fork_to_no_other_wallet() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let (mut wallets, ids) = real_wallets(&a, &[3], &[12]).await;
        let w = ids[0];
        let locator = a[..5].iter().chain(&b).rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&w, anchor + 12, locator);
        let info = wallets.get_wallet_info_mut(&w).expect("wallet info");
        info.apply_chain_lock(ChainLock {
            block_hash: core_hash(&b[4]),
            ..ChainLock::dummy(anchor + 10)
        });
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let before = wallet_state(&*wallets.read().await, &w);
        let n1 = add_n1(&wallets, 8).await;
        let run = manager.tick(&network);
        let add = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock);
        let (_, n) = inserted_after_the_placement(&wallets, run, add).await;
        let read = manager.open_check.as_ref().unwrap().wallets.lock().clone();
        assert_eq!(read, Some(BTreeSet::from([(w, 0), (n1, 0)])), "N1 read alone");
        for _ in 0..2 {
            let _ = manager.tick(&network).await;
        }
        let after = wallet_state(&*wallets.read().await, &w);
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, after == before, state.balance, later, host.fail().reason()));
    }
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = placed.into_iter().map(|(l, b)| (l, true, b, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (R3): B6…B12 fork A at 5, and W, paid at A3 and synced to 3, runs on B12, whose
/// filters through B10 are scanned and committed by a tick. Then N is inserted: paid 100_003 at
/// A3 and 100_007 at A7, committed at A10 with A's locator, under a floor at `lock`. Before any
/// tick or notice, the filters of B11 and B12 come, and their batch is scanned and committed;
/// with `block`, B11's filter pays W, and the batch commits when B11 is processed. Returns
/// whether that batch committed N at B12 with A7's payment applied, N's balance after the next
/// tick, after B13's keeping notice and after [`later_refreshes`], and the trip.
async fn batch_between_refreshes(
    block: bool,
    lock: Option<u32>,
) -> (bool, u64, u64, u64, Option<String>) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let b = host.branch(&a, 5, 7, 2).await;
    let (wallets, ids) = real_wallets(&a, &[3], &[3]).await;
    let w = ids[0];
    let w_addr = wallets.get_wallet_info(&w).unwrap().monitored_addresses()[0].clone();
    let wallets = RwLock::new(wallets);
    next_open(&host, &wallets).await;
    let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    scan_to(&host, &mut manager, &network, 4, 10).await;
    assert_eq!(wallet_state(&*wallets.read().await, &w).synced_height, anchor + 10);
    let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 10, lock).await;
    let locator = a[..10].iter().rev().map(core_hash).collect();
    wallets.write().await.update_wallet_synced_checkpoint(&n, anchor + 10, locator);
    let mut filters = vec![FILTER.to_vec(); 2];
    if block {
        filters[0] = paying(&b[5], &w_addr);
    }
    store_filter_headers_of(&host, anchor + 11, &filters).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 11,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    };
    let mut events = manager.handle_sync_event(&stored, &network).await.unwrap();
    for (header, filter) in b[5..].iter().zip(&filters) {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        events.extend(manager.answer(peer, msg, &network).await.unwrap());
    }
    if block {
        assert!(needed(&events).contains(&(anchor + 11)), "B11 is asked for");
        let synced = wallet_state(&*wallets.read().await, &n).synced_height;
        assert_eq!(synced, anchor + 10, "the batch waits for B11");
        let processed = SyncEvent::BlockProcessed {
            block_hash: core_hash(&b[5]),
            height: anchor + 11,
            wallets: BTreeSet::from([w]),
            new_scripts: Default::default(),
            confirmed_txids: Vec::new(),
            scan: manager.scan,
        };
        manager.handle_sync_event(&processed, &network).await.unwrap();
    }
    let batch = wallet_state(&*wallets.read().await, &n);
    let committed = batch.synced_height == anchor + 12 && batch.balance == 200_010;
    let _ = manager.tick(&network).await;
    let ticked = wallet_state(&*wallets.read().await, &n).balance;
    let tip = one_more(&host, &a, 5, &b).await;
    let next = moved(&mut sub, &tip, None).await;
    let _ = manager.handle_chain_item(next, &network).await;
    let state = wallet_state(&*wallets.read().await, &n);
    let chain = [&a[..5], &b[..], &[tip]].concat();
    later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
    let later = wallet_state(&*wallets.read().await, &n).balance;
    (committed, ticked, state.balance, later, host.fail().reason())
}

/// BL-1159 (R3): [`batch_between_refreshes`], the batch committed from the filter message
/// handler, and with `block` from the block-processed handler. Wanted: N placed by the open rule
/// before that commit, as in (S1): not committed at B12 with A7's payment applied, and the next
/// tick, the notice and the later refreshes leave it placed.
#[tokio::test]
async fn a_batch_between_refreshes_commits_no_wallet_the_open_rule_has_not_placed() {
    let mut outcomes = Vec::new();
    for block in [false, true] {
        for lock in FLOORS_AROUND_5 {
            outcomes.push((block, lock, batch_between_refreshes(block, lock).await));
        }
    }
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = [false, true]
        .into_iter()
        .flat_map(|block| placed.map(|(l, b)| (block, l, (false, b, b, b, None))))
        .collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (R4): N as [`add_n`] adds it, paid at A3 and A7, processed to A10 and committed there
/// with A's locator.
async fn add_n_at_a10(wallets: &RwLock<Wallets>, a: &[Header], lock: Option<u32>) -> WalletId {
    let n = add_n(wallets, a, &[(3, 100_003), (7, 100_007)], 10, lock).await;
    let locator = a[..10].iter().rev().map(core_hash).collect();
    let mut wallets = wallets.write().await;
    wallets.update_wallet_synced_checkpoint(&n, Host::anchor_height() + 10, locator);
    n
}

/// BL-1159 (R4, the scan snapshot): B6…B12 fork A at 5, and W, paid at A3 and synced to 3, runs
/// on B12, whose filters through B10 are scanned and committed. Then N is inserted: paid 100_003
/// at A3 and 100_007 at A7, committed at A10 with A's locator, under a floor at `lock`, and the
/// next ticks place N by the open rule. The filters of B11 and B12 come, B11's paying W, and
/// their batch is scanned with N in it and waits for B11. Before B11 is processed, N is removed
/// and inserted again with its stored state from before the placement, A7's payment applied and
/// committed at A10. Wanted: the batch commits no N its scan did not read, and N is placed by the
/// open rule as in (S1) at the next tick, after B13's keeping notice and after
/// [`later_refreshes`]. Under the floor above the fork, N is reset to its birth, below the stored
/// filter headers, so no batch is scanned with N in it and B11 is not asked for.
#[tokio::test]
async fn a_wallet_replaced_between_a_batchs_scan_and_its_commit_is_not_committed_by_it() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let (wallets, ids) = real_wallets(&a, &[3], &[3]).await;
        let w = ids[0];
        let w_addr = wallets.get_wallet_info(&w).unwrap().monitored_addresses()[0].clone();
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        scan_to(&host, &mut manager, &network, 4, 10).await;
        let n = add_n_at_a10(&wallets, &a, lock).await;
        for _ in 0..3 {
            let _ = manager.tick(&network).await;
        }
        let placed = wallet_state(&*wallets.read().await, &n).balance;
        let filters = vec![paying(&b[5], &w_addr), FILTER.to_vec()];
        store_filter_headers_of(&host, anchor + 11, &filters).await;
        let stored = SyncEvent::FilterHeadersStored {
            start_height: anchor + 11,
            end_height: anchor + 12,
            tip_height: anchor + 12,
        };
        let mut events = manager.handle_sync_event(&stored, &network).await.unwrap();
        for (header, filter) in b[5..].iter().zip(&filters) {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: filter.clone(),
            });
            let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
            events.extend(manager.answer(peer, msg, &network).await.unwrap());
        }
        let asked = needed(&events).contains(&(anchor + 11));
        let scanned = manager.active_batches.values().any(|x| x.scanned_wallets().contains_key(&n));
        wallets.write().await.remove_wallet(&n).unwrap();
        assert_eq!(add_n_at_a10(&wallets, &a, lock).await, n);
        let processed = SyncEvent::BlockProcessed {
            block_hash: core_hash(&b[5]),
            height: anchor + 11,
            wallets: BTreeSet::from([w]),
            new_scripts: Default::default(),
            confirmed_txids: Vec::new(),
            scan: manager.scan,
        };
        manager.handle_sync_event(&processed, &network).await.unwrap();
        let batch = wallet_state(&*wallets.read().await, &n);
        let committed = batch.synced_height == anchor + 12 && batch.balance == 200_010;
        let _ = manager.tick(&network).await;
        let ticked = wallet_state(&*wallets.read().await, &n).balance;
        let tip = one_more(&host, &a, 5, &b).await;
        let next = moved(&mut sub, &tip, None).await;
        let _ = manager.handle_chain_item(next, &network).await;
        let state = wallet_state(&*wallets.read().await, &n);
        let chain = [&a[..5], &b[..], &[tip]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        let fail = host.fail().reason();
        let ends = (placed, asked, scanned, committed, ticked, state.balance, later, fail);
        outcomes.push((lock, ends));
    }
    let ends = [(None, 100_003, true), (Some(4), 100_003, true), (Some(7), 0, false)];
    let ends: Vec<_> =
        ends.into_iter().map(|(l, b, x)| (l, (b, x, x, false, b, b, b, None))).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (DEC-2715): as in the rescan-trigger test, a wallet the `known` filter skips. The tick
/// that reads N after its placement leaves N out of its rescan, and B11 is not asked for. The
/// next tick places N by the open rule and restarts the scan below B12 for it, asking for B11;
/// once B11 is processed, that batch commits N at B12, so no later read skipped it again.
/// Under the floor above the fork, N is reset to its birth, below the stored filter headers, so
/// its rescan waits for them: nothing is asked for or committed.
/// Returns, per floor: whether the first tick asked for B11, N's balance after the next tick,
/// whether that tick restarted the scan below B12, whether it asked for B11, whether the batch
/// then committed N at B12, N's balance after [`later_refreshes`], and the trip.
#[tokio::test]
async fn a_wallet_the_known_filter_skips_is_placed_then_rescanned_and_committed() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let mut alone = Wallets::new(Network::Testnet);
        let options = key_wallet::wallet::initialization::WalletAccountCreationOptions::Default;
        let id = alone.create_wallet_from_mnemonic(MNEMONICS[1], 0, options).expect("wallet");
        let n_addr = alone.get_wallet_info(&id).unwrap().monitored_addresses()[0].clone();
        let (wallets, _) = real_wallets(&a, &[3], &[3]).await;
        let wallets = RwLock::new(wallets);
        next_open(&host, &wallets).await;
        let (mut manager, mut sub, wallets) = real_run(&host, wallets.into_inner()).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let mut filters = vec![FILTER.to_vec(); 9];
        filters[7] = paying(&b[5], &n_addr);
        scan_filters(&host, &mut manager, &network, 4, &filters).await;
        add_n1(&wallets, 12).await;
        let run = manager.tick(&network);
        let add = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock);
        let (first, n) = inserted_after_the_placement(&wallets, run, add).await;
        let asked_first = needed(&first.unwrap()).contains(&(anchor + 11));
        let next = manager.tick(&network).await.unwrap();
        let placed = wallet_state(&*wallets.read().await, &n).balance;
        let rescanned = manager.progress.committed_height() < anchor + 12;
        let asked_next = needed(&next).contains(&(anchor + 11));
        let processed = SyncEvent::BlockProcessed {
            block_hash: core_hash(&b[5]),
            height: anchor + 11,
            wallets: BTreeSet::from([n]),
            new_scripts: Default::default(),
            confirmed_txids: Vec::new(),
            scan: manager.scan,
        };
        let _ = manager.handle_sync_event(&processed, &network).await;
        let committed = wallet_state(&*wallets.read().await, &n).synced_height == anchor + 12;
        let chain = [&a[..5], &b[..]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        let fail = host.fail().reason();
        outcomes.push((lock, asked_first, placed, rescanned, asked_next, committed, later, fail));
    }
    let placed = [(None, 100_003, true), (Some(4), 100_003, true), (Some(7), 0, false)];
    let ends: Vec<_> =
        placed.into_iter().map(|(l, b, c)| (l, false, b, true, c, c, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (DEC-2715 (1)): B6…B12 fork A at 5, and N, added as in (S1), is read and placed by the
/// open check on B12. N is then removed and inserted again with its older stored state, A7's
/// payment applied, before the filters `Start` on B12, the run's first notice. The open check
/// read N under count 0 and N now reads 1, so the `Start` places N by the open rule. Wanted as
/// in (S1) after the `Start` and after [`later_refreshes`].
#[tokio::test]
async fn a_wallet_removed_after_the_open_check_is_placed_by_the_first_notice() {
    let mut outcomes = Vec::new();
    for lock in FLOORS_AROUND_5 {
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let b = host.branch(&a, 5, 7, 2).await;
        let wallets = Arc::new(RwLock::new(Wallets::new(Network::Testnet)));
        let n = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        let check = Arc::new(crate::client::chain::WalletOpenCheck::default());
        check.rewind_wallets_to_chain(&host.pinned(), &wallets, &host.fail()).await.unwrap();
        let checked = wallet_state(&*wallets.read().await, &n).balance;
        wallets.write().await.remove_wallet(&n).unwrap();
        let again = add_n(&wallets, &a, &[(3, 100_003), (7, 100_007)], 8, lock).await;
        assert_eq!(again, n);
        let mut manager = unchained(&host, &wallets).await.with_chain(Some((
            host.subscribe(SubKind::Filters),
            host.fail(),
            host.reanchor(),
        )));
        manager.open_check = Some(check);
        let mut sub = manager.take_chain_sub().expect("the manager holds its subscriber");
        let network: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let start = resync(&mut sub, ResyncWhy::Start).await;
        let _ = manager.handle_chain_item(start, &network).await;
        let started = wallet_state(&*wallets.read().await, &n).balance;
        let chain = [&a[..5], &b[..]].concat();
        later_refreshes(&host, &mut manager, &mut sub, &network, chain).await;
        let later = wallet_state(&*wallets.read().await, &n).balance;
        outcomes.push((lock, checked, started, later, host.fail().reason()));
    }
    let placed = [(None, 100_003), (Some(4), 100_003), (Some(7), 0)];
    let ends: Vec<_> = placed.into_iter().map(|(l, b)| (l, b, b, b, None)).collect();
    assert_eq!(outcomes, ends);
}

/// BL-1159 (DEC-2739): N1 is added, removed and inserted again before the open check, which
/// records N1 under the removal count it reads then, 1.
#[tokio::test]
async fn the_open_check_records_a_wallet_inserted_again_under_its_removal_count() {
    let host = Host::new().await;
    host.chain(10, 1).await;
    let wallets = RwLock::new(Wallets::new(Network::Testnet));
    let n1 = add_n1(&wallets, 4).await;
    wallets.write().await.remove_wallet(&n1).unwrap();
    assert_eq!(add_n1(&wallets, 4).await, n1);
    let check = crate::client::chain::WalletOpenCheck::default();
    check.rewind_wallets_to_chain(&host.pinned(), &wallets, &host.fail()).await.unwrap();
    assert_eq!(*check.wallets.lock(), Some(BTreeSet::from([(n1, 1)])));
}

/// BL-1191: per row, the wallet's truncations and whether a refusal of the fork at 5 tripped
/// the fail-stop at the step, then its balance and the same after later refreshes.
type DebtRow = (Insert, Option<u32>, [Vec<u32>; 1], Option<bool>, u64, Option<bool>);

/// BL-1191: what each test's helper returns: the wallet's truncations and the trip at the step,
/// then its balance and the trip after later refreshes.
type DebtSeen = (([Vec<u32>; 1], Option<String>), u64, Option<String>);

/// BL-1191: the rows of the three tests below. Kept, L is owed its A6's fork, 5: truncated there
/// with no floor, keeping A2's payment, and refusing under its real ChainLock floor on A6, which
/// trips the fail-stop. Its keys inserted again, or a wallet with other keys, under a floor on
/// Y8 or none, are owed nothing: not truncated, no trip, and Y7's payment kept.
const DEBT_ROWS: [(Insert, Option<u32>); 6] = [
    (Insert::Kept, None),
    (Insert::Kept, Some(6)),
    (Insert::Same, None),
    (Insert::Same, Some(8)),
    (Insert::Other, None),
    (Insert::Other, Some(8)),
];

/// BL-1191: the row [`DEBT_ROWS`] wants for `insert` under `lock`.
fn debt_row_wanted((insert, lock): (Insert, Option<u32>)) -> DebtRow {
    let anchor = Host::anchor_height();
    match (insert, lock) {
        (Insert::Kept, None) => (insert, lock, [vec![anchor + 5]], None, 100_002, None),
        (Insert::Kept, _) => (insert, lock, [vec![]], Some(true), 100_002, Some(true)),
        _ => (insert, lock, [vec![]], None, 100_007, None),
    }
}

/// BL-1191: `seen`'s row for `insert` under `lock`, its trips read as refusals of the fork at 5.
fn debt_row((insert, lock): (Insert, Option<u32>), (at_step, balance, trip): DebtSeen) -> DebtRow {
    let refused = format!("the wallets refused the reorg to {}", Host::anchor_height() + 5);
    let refusal = |trip: Option<String>| trip.map(|r| r.starts_with(&refused));
    (insert, lock, at_step.0, refusal(at_step.1), balance, refusal(trip))
}

/// BL-1191: [`FrontierCut::new`] seeded on L's A4, with A6 applied to L past its checkpoint and
/// recorded as applied for it, though it pays L nothing; kept, L has a real ChainLock on A`lock`
/// when given. Y6…Y9 fork A at 5 with more work and are sent. Returns the run and Y.
async fn a6_applied_to_l(insert: Insert, lock: Option<u32>) -> (FrontierCut, Vec<Header>) {
    let anchor = Host::anchor_height();
    let kept_lock = lock.filter(|_| insert == Insert::Kept);
    let rig = FrontierCut::new([None, kept_lock, None], Scan::Seeded).await;
    let l = rig.l;
    rig.wallets.write().await.update_wallet_last_processed_height(&l, anchor + 6);
    rig.manager.applied.lock().await.insert((anchor + 6, core_hash(&rig.a[5]), l, 0));
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    (rig, y)
}

/// BL-1191 (path 0): as in [`a6_applied_to_l`]. The `Reorg`'s filter truncate fails after the
/// departed loop owes L 5, which leaves that debt in the pending cut. L is then removed and, as
/// `insert` says, a wallet takes its place: paid at Y7 above its checkpoint on A4, processed to
/// Y8, with a real ChainLock on Y`lock` when given. A tick rewinds the pending cut. Returns the
/// wallet's truncations and the trip after the tick, then its balance and the trip after later
/// refreshes.
async fn failed_rewind_debt_after(
    insert: Insert,
    lock: Option<u32>,
) -> (([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let (mut rig, y) = a6_applied_to_l(insert, lock).await;
    let l = rig.l;
    rig.manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    assert!(rig.manager.handle_chain_item(next, &rig.network).await.is_err(), "its rewind fails");
    rig.manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    assert_eq!(rig.truncated([l]), [Vec::<u32>::new()], "the failed rewind truncates nothing");
    let on_y = [&rig.a[..5], &y[..]].concat();
    let id = match insert {
        Insert::Kept => l,
        _ => reinsert(&rig.wallets, &l, insert, &on_y, [7, 4, 8], lock).await,
    };
    rig.manager.tick(&rig.network).await.expect("the retry succeeds");
    let at_tick = (rig.truncated([id]), rig.host.fail().reason());
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
    (at_tick, balance, rig.host.fail().reason())
}

/// BL-1191 (path 0): a debt a failed rewind leaves in the pending cut is owed only to the wallet
/// it was recorded for: kept, L is owed it at the tick; L's keys inserted again, or another
/// wallet, are not. [`DEBT_ROWS`] gives the rows.
#[tokio::test]
async fn a_failed_rewinds_debt_is_owed_only_to_the_insert_it_was_recorded_for() {
    let mut seen = Vec::new();
    for row in DEBT_ROWS {
        seen.push(debt_row(row, failed_rewind_debt_after(row.0, row.1).await));
    }
    assert_eq!(seen, DEBT_ROWS.map(debt_row_wanted));
}

/// BL-1191 (path (i)): [`FrontierCut::new`] seeded on L's A4; kept, L has a real ChainLock on
/// A`lock` when given. The blocks manager is asked for A6 for L and receives it. Unless `insert`
/// is [`Insert::Kept`], L is removed before A6 is applied, and its keys are inserted again after
/// it: paid at Y7 above its checkpoint on A4, processed to Y8, with a real ChainLock on Y`lock`
/// when given. Y6…Y9 fork A at 5 with more work, and their `Reorg` is read. Returns L's
/// truncations and the trip after the `Reorg`, then its balance and the trip after later
/// refreshes.
async fn absent_entry_after(
    insert: Insert,
    lock: Option<u32>,
) -> (([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let kept_lock = lock.filter(|_| insert == Insert::Kept);
    let mut rig = FrontierCut::new([None, kept_lock, None], Scan::Seeded).await;
    let l = rig.l;
    let (wallets, applied) = (Arc::clone(&rig.wallets), rig.manager.applied.clone());
    let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
        &rig.host,
        wallets,
        applied,
        &rig.a[5],
        vec![],
        anchor + 6,
        l,
    )
    .await;
    let removed = match insert {
        Insert::Kept => None,
        _ => Some(rig.wallets.write().await.remove_wallet(&l).expect("L is in the store").0),
    };
    let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
    rig.manager.handle_sync_event(&processed, &rig.network).await.unwrap();
    let y = mined_dgw(&rig.a, 5, 4, 2);
    rig.host.send(&y).await;
    assert_eq!(rig.host.pinned().tip().hash, y[3].hash(), "Y9 has more work than A6");
    let on_y = [&rig.a[..5], &y[..]].concat();
    if let Some(wallet) = removed {
        let mut wallets = rig.wallets.write().await;
        let id = insert_paid(&mut wallets, wallet, insert, &on_y, [7, 4, 8], lock).await;
        assert_eq!(id, l);
    }
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    rig.manager.handle_chain_item(next, &rig.network).await.expect("the notice succeeds");
    let at_cut = (rig.truncated([l]), rig.host.fail().reason());
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &l).balance;
    (at_cut, balance, rig.host.fail().reason())
}

/// BL-1191 (path (i)): a block asked for L and applied while the store has no wallet under L's
/// id is not L's next insert's: when the block leaves, that insert is owed nothing. Kept, L is
/// owed its fork. The [`DEBT_ROWS`] for L kept and for its keys inserted again.
#[tokio::test]
async fn a_block_applied_while_its_wallet_is_absent_is_owed_to_no_later_insert() {
    let rows = DEBT_ROWS.into_iter().filter(|row| row.0 != Insert::Other);
    let mut seen = Vec::new();
    for row in rows.clone() {
        seen.push(debt_row(row, absent_entry_after(row.0, row.1).await));
    }
    assert_eq!(seen, rows.map(debt_row_wanted).collect::<Vec<_>>());
}

/// BL-1191 (path (ii)): as in [`a6_applied_to_l`]. Another reader takes the filter storage's
/// read lock, and the `Reorg` is read until it waits for the rewind's filter truncate, past the
/// departed loop's wallet read. There L is removed and, as `insert` says, a wallet takes its
/// place, as in [`failed_rewind_debt_after`]; then the reader lets go. Returns the wallet's
/// truncations and the trip after the `Reorg`, then its balance and the trip after later
/// refreshes. Each wait fails the test after 30 s.
async fn replaced_at_the_truncate_after(
    insert: Insert,
    lock: Option<u32>,
) -> (([Vec<u32>; 1], Option<String>), u64, Option<String>) {
    let anchor = Host::anchor_height();
    let limit = Duration::from_secs(30);
    let (mut rig, y) = a6_applied_to_l(insert, lock).await;
    let l = rig.l;
    let on_y = [&rig.a[..5], &y[..]].concat();
    let next = moved(&mut rig.sub, &y[3], Some(anchor + 5)).await;
    let (filters, wallets) = (Arc::clone(&rig.manager.filter_storage), Arc::clone(&rig.wallets));
    let id = {
        let reader = filters.read().await;
        let mut notice = std::pin::pin!(rig.manager.handle_chain_item(next, &rig.network));
        let queued = async {
            while filters.try_read().is_ok() {
                tokio::task::yield_now().await;
            }
        };
        let paused = async {
            tokio::select! {
                _ = &mut notice => false,
                _ = queued => true,
            }
        };
        let paused = tokio::time::timeout(limit, paused).await.expect("the notice never waits");
        assert!(paused, "the notice waits for the filter truncate");
        let id = match insert {
            Insert::Kept => l,
            _ => {
                let replaced = reinsert(&wallets, &l, insert, &on_y, [7, 4, 8], lock);
                tokio::time::timeout(limit, replaced).await.expect("the wallets are free")
            }
        };
        drop(reader);
        let result = tokio::time::timeout(limit, notice).await.expect("the notice ends");
        assert!(result.is_ok(), "{result:?}");
        id
    };
    let at_cut = (rig.truncated([id]), rig.host.fail().reason());
    rig.later_refreshes(on_y).await;
    let balance = wallet_state(&*rig.wallets.read().await, &id).balance;
    (at_cut, balance, rig.host.fail().reason())
}

/// BL-1191 (path (ii)): a wallet replaced while the `Reorg` waits between the departed loop's
/// wallet read and the rewind is not owed the removed wallet's debt: kept, L is owed it; L's
/// keys inserted again, or another wallet, are not. [`DEBT_ROWS`] gives the rows.
#[tokio::test]
async fn a_wallet_replaced_while_the_rewind_waits_is_not_owed_the_removed_ones_debt() {
    let mut seen = Vec::new();
    for row in DEBT_ROWS {
        seen.push(debt_row(row, replaced_at_the_truncate_after(row.0, row.1).await));
    }
    assert_eq!(seen, DEBT_ROWS.map(debt_row_wanted));
}

/// BL-1191 r1 (DEC-2982): per floor, the new insert's truncations at the tick's retry, whether
/// the next notice returned success, the new insert's truncations and its trip read as a refusal
/// of the fork at 5 after that notice, and its balance.
type SeedRow = (Option<u32>, Vec<u32>, bool, Vec<u32>, Option<bool>, u64);

/// BL-1191 r1 (DEC-2982): L alone, paid at A2 and committed at A8 with A's locator, runs on A10,
/// and filter headers through A8 leave the scan waiting with A8 as its seed. B6…B12 fork A at 5
/// with more work, and their `Reorg`'s filter truncate fails, which leaves L's debt at 5. L is
/// removed, and a tick's retry drops that debt. L's keys are inserted again on B: synced to B6
/// by height alone, with no locator, paid 100_007 at B7 and processed to B8, with a real
/// ChainLock on B`lock` when given. Then B13's `Advanced` is read.
async fn dropped_debt_then_next_notice(lock: Option<u32>) -> SeedRow {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    use key_wallet::wallet::ManagedWalletInfo;
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let a = host.chain(10, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[2], &[2]).await;
    let l = ids[0];
    let locator = a[..8].iter().rev().map(core_hash).collect();
    wallets.update_wallet_synced_checkpoint(&l, anchor + 8, locator);
    wallets.update_wallet_last_processed_height(&l, anchor + 8);
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    let mut events = wallets.read().await.subscribe_events();
    store_filter_headers(&host, anchor + 8, anchor + 8).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 8,
        end_height: anchor + 8,
        tip_height: anchor + 8,
    };
    manager.handle_sync_event(&stored, &network).await.unwrap();
    assert_eq!(manager.frontier, None, "no frontier: the scan waits on its seed");
    let b = mined_dgw(&a, 5, 7, 2);
    host.send(&b).await;
    assert_eq!(host.pinned().tip().hash, b[6].hash(), "B12 has more work than A10");
    manager.filter_storage.read().await.fail.store(true, Ordering::Relaxed);
    let next = moved(&mut sub, &b[6], Some(anchor + 5)).await;
    assert!(manager.handle_chain_item(next, &network).await.is_err(), "its truncate fails");
    manager.filter_storage.read().await.fail.store(false, Ordering::Relaxed);
    let (wallet, _) = wallets.write().await.remove_wallet(&l).expect("L is in the store");
    manager.tick(&network).await.expect("the retry succeeds");
    let at_retry = truncated_heights(&mut events);
    let on_b = [&a[..5], &b[..]].concat();
    {
        let mut wallets = wallets.write().await;
        let info = ManagedWalletInfo::from_wallet(&wallet, 0);
        assert_eq!(wallets.insert_wallet(wallet, info).expect("its id is free again"), l);
        let block = paying_block(&wallets, &l, &on_b[6], 100_007);
        let paid = BTreeSet::from([l]);
        let result =
            wallets.process_block_for_wallets(&block, core_hash(&on_b[6]), anchor + 7, &paid);
        assert!(result.await.relevant_txids().next().is_some(), "B7 pays L's new insert");
        wallets.update_wallet_synced_height(&l, anchor + 6);
        wallets.update_wallet_last_processed_height(&l, anchor + 8);
        assert!(wallets.wallet_synced_locator(&l).unwrap_or_default().is_empty(), "no locator");
        if let Some(lock) = lock {
            let info = wallets.get_wallet_info_mut(&l).expect("wallet info");
            info.apply_chain_lock(ChainLock {
                block_hash: core_hash(&on_b[lock as usize - 1]),
                ..ChainLock::dummy(anchor + lock)
            });
            assert_eq!(info.finality_floor(), anchor + lock);
        }
    }
    let b13 = mined_dgw(&on_b, 12, 1, 3)[0];
    host.send(&[b13]).await;
    let next = moved(&mut sub, &b13, None).await;
    let notice = manager.handle_chain_item(next, &network).await.is_ok();
    let refused = format!("the wallets refused the reorg to {}", anchor + 5);
    let trip = host.fail().reason().map(|r| r.starts_with(&refused));
    let balance = wallet_state(&*wallets.read().await, &l).balance;
    (lock, at_retry, notice, truncated_heights(&mut events), trip, balance)
}

/// BL-1191 r1 (DEC-2982): a debt the retry drops leaves no seed behind for the next notice to
/// owe the wallet's new insert: it is not truncated at the retry or at B13's notice, does not
/// trip under a real ChainLock floor on B8, and keeps B7's payment.
#[tokio::test]
async fn a_dropped_debt_leaves_no_seed_for_the_next_notice_to_owe_a_new_insert() {
    let mut seen = Vec::new();
    for lock in [None, Some(8)] {
        seen.push(dropped_debt_then_next_notice(lock).await);
    }
    let wanted = |lock| (lock, vec![], true, vec![], None, 100_007);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1210: where [`absent_record_run`] puts the block paid to L.
#[derive(Clone, Copy, Debug, PartialEq)]
enum AbsentAt {
    /// h = 7 in the first active batch 5…8, which P's block at 8, still asked for, keeps open.
    FirstBatch,
    /// h = 11 in the batch 9…12, while 5…8 is kept back by a pin on A6.
    LaterBatch,
}

/// BL-1210: per run, whether the state was reached (the `BlockProcessed` for h carried L, the
/// tracker recorded L at h, and h sat above the committed height), then L''s balance, the tick
/// rescans, the trip, the committed height and L''s synced height at the end.
type AbsentSeen = (bool, u64, usize, Option<String>, u32, u32);

/// BL-1210: the filters for `headers`, the first at `from` above the anchor, stored, announced
/// and served, then a tick. Returns every event.
async fn serve_filters(
    host: &Host,
    manager: &mut FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    network: &Arc<dyn NetworkManager>,
    from: u32,
    headers: &[Header],
    filters: &[Vec<u8>],
) -> Vec<SyncEvent> {
    let anchor = Host::anchor_height();
    let to = from + filters.len() as u32 - 1;
    store_filter_headers_of(host, anchor + from, filters).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + from,
        end_height: anchor + to,
        tip_height: anchor + to,
    };
    let mut events = manager.handle_sync_event(&stored, network).await.unwrap();
    for (header, filter) in headers.iter().zip(filters) {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        events.extend(manager.answer(peer, msg, network).await.unwrap());
    }
    events.extend(manager.tick(network).await.unwrap());
    events
}

/// BL-1210: the committed height, and whether the batch A5…A8 is scanned and still active.
fn first_batch_open(
    manager: &FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
) -> (u32, bool) {
    let anchor = Host::anchor_height();
    let batch = manager.active_batches.get(&(anchor + 5));
    let open = batch.is_some_and(|b| b.scanned() && b.end_height() == anchor + 8);
    (manager.progress.committed_height(), open)
}

/// BL-1210: each block `events` ask for, as its height, its hash and one wallet asked for.
fn asked_blocks(events: &[SyncEvent]) -> Vec<(u32, BlockHash, WalletId)> {
    let mut asked = Vec::new();
    for event in events {
        if let SyncEvent::BlocksNeeded {
            blocks,
            ..
        } = event
        {
            for (key, ids) in blocks {
                asked.extend(ids.iter().map(|id| (key.height(), *key.hash(), *id)));
            }
        }
    }
    asked
}

/// BL-1210: L and P on A, L paid at A2 and P at A1, both committed at A4. The filters pay L at h
/// and, for [`AbsentAt::FirstBatch`], P at 8. h is asked for L and received; L is removed, then
/// h is applied and its `BlockProcessed` read. L's keys are inserted again under its id (L'),
/// paid at A2 and committed just below h. Ticks, the blocks asked for and, for
/// [`AbsentAt::LaterBatch`], the notice to A12 then run until the asks stop.
async fn absent_record_run(at: AbsentAt) -> AbsentSeen {
    let anchor = Host::anchor_height();
    let (h, pin_at, l_synced) = match at {
        AbsentAt::FirstBatch => (7u32, 8usize, 6u32),
        AbsentAt::LaterBatch => (11, 6, 9),
    };
    let host = Host::replaceable().await;
    let a = host.chain(12, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[2, 1], &[2, 1]).await;
    let (l, p) = (ids[0], ids[1]);
    for id in [l, p] {
        let locator = a[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&id, anchor + 4, locator);
        wallets.update_wallet_last_processed_height(&id, anchor + 4);
    }
    let paid_block = |wallets: &Wallets, id: &WalletId, at: u32| {
        paying_block(wallets, id, &a[at as usize - 1], 200_000 + u64::from(at)).txdata
    };
    let mut txdata = std::collections::BTreeMap::new();
    txdata.insert(anchor + h, paid_block(&wallets, &l, h));
    if at == AbsentAt::FirstBatch {
        txdata.insert(anchor + 8, paid_block(&wallets, &p, 8));
    }
    let addr = |id: &WalletId| {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
        wallets.get_wallet_info(id).unwrap().monitored_addresses()[0].clone()
    };
    let (l_addr, p_addr) = (addr(&l), addr(&p));
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a[..pin_at]).await;
    let next = moved(&mut sub, &a[pin_at - 1], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    if pin_at < 12 {
        host.send(&a[pin_at..]).await;
    }
    let (logs, _guard) = capture_logs("fell below filter committed_height");

    let mut filters = vec![FILTER.to_vec(); 8];
    filters[h as usize - 5] = paying(&a[h as usize - 1], &l_addr);
    if at == AbsentAt::FirstBatch {
        filters[3] = paying(&a[7], &p_addr);
    }
    let mut events = serve_filters(&host, &mut manager, &network, 5, &a[4..8], &filters[..4]).await;
    if at == AbsentAt::LaterBatch {
        events.extend(
            serve_filters(&host, &mut manager, &network, 9, &a[8..12], &filters[4..]).await,
        );
    }
    let h_key = key_wallet_manager::FilterMatchKey::new(anchor + h, core_hash(&a[h as usize - 1]));
    let mut asked = asked_blocks(&events);
    assert!(asked.contains(&(anchor + h, *h_key.hash(), l)), "h is asked for L: {asked:?}");
    asked.retain(|ask| ask.0 != anchor + h);

    let applied = manager.applied.clone();
    let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
        &host,
        Arc::clone(&wallets),
        applied.clone(),
        &a[h as usize - 1],
        txdata[&(anchor + h)].clone(),
        anchor + h,
        l,
    )
    .await;
    let (wallet, _) = wallets.write().await.remove_wallet(&l).expect("L is in the store");
    let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
    let carried = matches!(&processed, SyncEvent::BlockProcessed { height, wallets, .. }
        if *height == anchor + h && wallets == &BTreeSet::from([l]));
    let mut queue = manager.handle_sync_event(&processed, &network).await.unwrap();
    let recorded = manager.tracker.last_pass(&h_key, &l).is_some();
    let above = manager.progress.committed_height() < anchor + l_synced;
    let reached = carried && recorded && above;
    if !reached {
        let committed = manager.progress.committed_height();
        return (false, 0, logs.lock().len(), host.fail().reason(), committed, 0);
    }
    if at == AbsentAt::LaterBatch {
        let open = first_batch_open(&manager);
        assert_eq!(open, (anchor + 4, true), "A5…A8 is scanned and still active at the insert");
    }
    {
        let mut wallets = wallets.write().await;
        let back =
            insert_paid(&mut wallets, wallet, Insert::Same, &a, [2, l_synced, l_synced], None);
        assert_eq!(back.await, l, "L' takes L's id");
    }

    queue.extend(asked.drain(..).map(|(height, hash, id)| SyncEvent::BlocksNeeded {
        blocks: std::collections::BTreeMap::from([(
            key_wallet_manager::FilterMatchKey::new(height, hash),
            BTreeSet::from([id]),
        )]),
        scan: u64::MAX,
    }));
    let mut moved_on = at == AbsentAt::FirstBatch;
    for _ in 0..20 {
        let mut quiet = true;
        while !queue.is_empty() {
            let event = queue.remove(0);
            for (height, hash, id) in asked_blocks(std::slice::from_ref(&event)) {
                quiet = false;
                let header = &a[(height - anchor) as usize - 1];
                assert_eq!(core_hash(header), hash);
                let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
                    &host,
                    Arc::clone(&wallets),
                    applied.clone(),
                    header,
                    txdata.get(&height).cloned().unwrap_or_default(),
                    height,
                    id,
                )
                .await;
                let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
                queue.extend(manager.handle_sync_event(&processed, &network).await.unwrap());
            }
        }
        if !moved_on {
            let open = first_batch_open(&manager);
            assert_eq!(open, (anchor + 4, true), "A5…A8 is scanned and still active at the notice");
            moved_on = true;
            let next = moved(&mut sub, &a[11], None).await;
            queue.extend(manager.handle_chain_item(next, &network).await.unwrap());
            continue;
        }
        queue.extend(manager.tick(&network).await.unwrap());
        if quiet && queue.is_empty() {
            break;
        }
    }
    let state = wallet_state(&*wallets.read().await, &l);
    let committed = manager.progress.committed_height();
    let rescans = logs.lock().len();
    (true, state.balance, rescans, host.fail().reason(), committed, state.synced_height)
}

/// BL-1210 (DEC-2979 (e)): the `BlockProcessed` for a block asked for L and applied while the
/// store has no wallet under L's id carries L, and the tracker records L at it. L's keys inserted
/// again under its id below that block are still credited its payment after the commit and a
/// tick rescan, and nothing trips. h in the first active batch.
#[tokio::test]
async fn an_absent_wallets_record_leaves_its_next_insert_its_block_in_the_first_batch() {
    let anchor = Host::anchor_height();
    let seen = absent_record_run(AbsentAt::FirstBatch).await;
    assert_eq!(seen, (true, 100_002 + 200_007, 1, None, anchor + 8, anchor + 8));
}

/// BL-1210 (DEC-2979 (e)): as the first-batch case, with h at 11 in the batch 9…12 while the
/// batch 5…8 is kept back by the pin on A6 until the notice to A12.
#[tokio::test]
async fn an_absent_wallets_record_leaves_its_next_insert_its_block_in_a_later_batch() {
    let anchor = Host::anchor_height();
    let seen = absent_record_run(AbsentAt::LaterBatch).await;
    assert_eq!(seen, (true, 100_002 + 200_011, 1, None, anchor + 12, anchor + 12));
}

/// BL-1210 (DEC-3003): `filters` for `headers` served to `manager` as `CFilter` messages, their
/// filter headers already stored, then a tick. Returns every event.
async fn filters_served(
    manager: &mut FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    network: &Arc<dyn NetworkManager>,
    headers: &[Header],
    filters: &[Vec<u8>],
) -> Vec<SyncEvent> {
    let mut events = Vec::new();
    for (header, filter) in headers.iter().zip(filters) {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        events.extend(manager.answer(peer, msg, network).await.unwrap());
    }
    events.extend(manager.tick(network).await.unwrap());
    events
}

/// BL-1210 (DEC-3003): L and P on A, L paid at A2 and P at A1, both committed at A4, the pin on
/// A12 and A4's filter stored. The A5…A8 scan asks for A7, which pays L; the filter headers
/// reach A12 and A9…A12's filters are kept pending. A7 is received for L, then L is removed and
/// Q, synced to A3, is added: a tick resets the filters to a new A4…A12 batch. A7 is applied
/// with L absent and its report read by the new tracker. L's keys are inserted again under its
/// id (L'), paid at A2 and synced to A6, a tick places L', and A9…A12 are served. Ticks and the
/// blocks asked for then run until the asks stop. Returns whether the new tracker recorded L at
/// A7 from that report, whether A7 was asked for L' after the insert, then L''s balance, its
/// synced height, the committed height and the trip.
async fn report_after_reset_run() -> (bool, bool, u64, u32, u32, Option<String>) {
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(12, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[2, 1], &[2, 1]).await;
    let (l, p) = (ids[0], ids[1]);
    for id in [l, p] {
        let locator = a[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&id, anchor + 4, locator);
        wallets.update_wallet_last_processed_height(&id, anchor + 4);
    }
    let a7_txdata = paying_block(&wallets, &l, &a[6], 200_007).txdata;
    let l_addr = {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
        wallets.get_wallet_info(&l).unwrap().monitored_addresses()[0].clone()
    };
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a).await;
    let next = moved(&mut sub, &a[11], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    store_filter_headers_of(&host, anchor + 4, &[FILTER.to_vec()]).await;
    let stored_a4 =
        host.storage.filters().write().await.store_filters(anchor + 4, vec![FILTER.to_vec()]).await;
    stored_a4.unwrap();
    let (logs, _guard) = capture_logs("fell below filter committed_height");

    let mut filters = vec![FILTER.to_vec(); 8];
    filters[2] = paying(&a[6], &l_addr);
    let events = serve_filters(&host, &mut manager, &network, 5, &a[4..8], &filters[..4]).await;
    let a7 = key_wallet_manager::FilterMatchKey::new(anchor + 7, core_hash(&a[6]));
    let asked = asked_blocks(&events);
    assert_eq!(asked, [(anchor + 7, *a7.hash(), l)], "A7 is asked for L alone");
    store_filter_headers_of(&host, anchor + 9, &filters[4..]).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 9,
        end_height: anchor + 12,
        tip_height: anchor + 12,
    };
    let mut queue = manager.handle_sync_event(&stored, &network).await.unwrap();

    let applied = manager.applied.clone();
    let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
        &host,
        Arc::clone(&wallets),
        applied.clone(),
        &a[6],
        a7_txdata.clone(),
        anchor + 7,
        l,
    )
    .await;
    let wallet = {
        let mut wallets = wallets.write().await;
        let (wallet, _) = wallets.remove_wallet(&l).expect("L is in the store");
        let q = insert_paid(&mut wallets, wallet.clone(), Insert::Other, &a, [1, 3, 3], None);
        assert_ne!(q.await, l, "Q is another wallet");
        wallet
    };
    queue.extend(manager.tick(&network).await.unwrap());
    assert_eq!(logs.lock().len(), 1, "the tick resets the filters for Q");
    let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
    let carried = matches!(&processed, SyncEvent::BlockProcessed { height, wallets, .. }
        if *height == anchor + 7 && wallets == &BTreeSet::from([l]));
    let batch = manager.active_batches.get(&(anchor + 4)).map(|b| (b.end_height(), b.scanned()));
    queue.extend(manager.handle_sync_event(&processed, &network).await.unwrap());
    let recorded = manager.tracker.last_pass(&a7, &l).is_some();
    let committed = manager.progress.committed_height();
    let state = (carried, batch, committed);
    let reached = (true, Some((anchor + 12, false)), anchor + 3);
    assert_eq!(state, reached, "the report reaches the new batch before its first scan");

    {
        let mut wallets = wallets.write().await;
        let back = insert_paid(&mut wallets, wallet, Insert::Same, &a, [2, 6, 6], None);
        assert_eq!(back.await, l, "L' takes L's id");
    }
    queue.extend(manager.tick(&network).await.unwrap());
    queue.extend(filters_served(&mut manager, &network, &a[8..12], &filters[4..]).await);
    let mut asked_again = false;
    for _ in 0..20 {
        let mut quiet = true;
        while !queue.is_empty() {
            let event = queue.remove(0);
            for (height, hash, id) in asked_blocks(std::slice::from_ref(&event)) {
                quiet = false;
                asked_again |= (height, id) == (anchor + 7, l);
                let header = &a[(height - anchor) as usize - 1];
                assert_eq!(core_hash(header), hash);
                let txdata = if height == anchor + 7 {
                    a7_txdata.clone()
                } else {
                    vec![]
                };
                let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
                    &host,
                    Arc::clone(&wallets),
                    applied.clone(),
                    header,
                    txdata,
                    height,
                    id,
                )
                .await;
                let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
                queue.extend(manager.handle_sync_event(&processed, &network).await.unwrap());
            }
        }
        queue.extend(manager.tick(&network).await.unwrap());
        if quiet && queue.is_empty() {
            break;
        }
    }
    let state = wallet_state(&*wallets.read().await, &l);
    let committed = manager.progress.committed_height();
    let trip = host.fail().reason();
    (recorded, asked_again, state.balance, state.synced_height, committed, trip)
}

/// BL-1210 (DEC-3003): a block asked for L before a tick reset the filters, and applied with L
/// absent after it, is reported for L to the new tracker before the new batch's first scan, which
/// records no pass for L there. L's keys, inserted again under its id below that block, are still
/// asked for it and credited its payment, and nothing trips.
#[tokio::test]
async fn a_block_report_from_before_a_filters_reset_leaves_a_new_insert_its_block() {
    let anchor = Host::anchor_height();
    let seen = report_after_reset_run().await;
    assert_eq!(seen, (false, true, 300_009, anchor + 12, anchor + 12, None));
}

/// BL-1210 (DEC-3004): W and P on B, W paid at B2 and P at B1, both committed at B5, the pin on
/// B10. The B6…B9 scan asks for B9, which pays W, and B10's filter is kept pending. B9 is applied
/// to W and its report kept back. The store moves to Y, forking B at 7, where Y8 is applied to W
/// and its report kept back too. Z then forks B at 9 with more work, and its `Reorg` is handled
/// before both reports: Y8 left the chain at 7, so W is rewound there, which takes B9's payment
/// out, and the filters restart. The reports then arrive in the order the blocks were applied: B9's
/// is read by the new tracker before any scan since the rewind covers B9, then Y8's. B8, B9 and
/// Z10…Z12 are served, and ticks and the blocks asked for run until the asks stop. Returns W's
/// truncations and balance when B9's report is read, whether the new tracker recorded W at B9 from
/// it, whether B9 was asked for W after the rewind, W's balance, its synced height, the committed
/// height and the trip.
async fn report_after_rewind_run() -> ((Vec<u32>, u64), bool, bool, u64, u32, u32, Option<String>) {
    let anchor = Host::anchor_height();
    let host = Host::new().await;
    let b = Host::mined(10, 1);
    host.send(&b).await;
    let (mut wallets, ids) = real_wallets(&b, &[2, 1], &[2, 1]).await;
    let (w, p) = (ids[0], ids[1]);
    for id in [w, p] {
        let locator = b[..5].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&id, anchor + 5, locator);
        wallets.update_wallet_last_processed_height(&id, anchor + 5);
    }
    let b9_txdata = paying_block(&wallets, &w, &b[8], 200_009).txdata;
    let w_addr = {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
        wallets.get_wallet_info(&w).unwrap().monitored_addresses()[0].clone()
    };
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    let mut wallet_events = wallets.read().await.subscribe_events();

    let mut filters = vec![FILTER.to_vec(); 4];
    filters[3] = paying(&b[8], &w_addr);
    let events = serve_filters(&host, &mut manager, &network, 6, &b[5..9], &filters).await;
    let b9 = key_wallet_manager::FilterMatchKey::new(anchor + 9, core_hash(&b[8]));
    assert_eq!(asked_blocks(&events), [(anchor + 9, *b9.hash(), w)], "B9 is asked for W alone");
    store_filter_headers_of(&host, anchor + 10, &[FILTER.to_vec()]).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 10,
        end_height: anchor + 10,
        tip_height: anchor + 10,
    };
    let mut queue = manager.handle_sync_event(&stored, &network).await.unwrap();

    let applied = manager.applied.clone();
    let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
        &host,
        Arc::clone(&wallets),
        applied.clone(),
        &b[8],
        b9_txdata.clone(),
        anchor + 9,
        w,
    )
    .await;
    let b9_report = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
    let paid = wallet_state(&*wallets.read().await, &w).balance;
    assert_eq!(paid, 100_002 + 200_009, "B9 is applied to W");

    let y = host.branch(&b, 7, 4, 2).await;
    let y8 = crate::sync::blocks::chain_tests::apply_for_filters(
        &host,
        Arc::clone(&wallets),
        applied.clone(),
        &y[0],
        anchor + 8,
        w,
    )
    .await;
    let z = host.branch(&b, 9, 3, 3).await;
    let next = moved(&mut sub, &z[2], Some(anchor + 9)).await;
    queue.extend(manager.handle_chain_item(next, &network).await.unwrap());

    let mut truncated = Vec::new();
    while let Ok(event) = wallet_events.try_recv() {
        if let WalletEvent::ChainTruncated {
            wallet_id,
            height,
            ..
        } = event
        {
            truncated.extend((wallet_id == w).then_some(height));
        }
    }
    let at_report = (truncated, wallet_state(&*wallets.read().await, &w).balance);
    let carried = matches!(&b9_report, SyncEvent::BlockProcessed { height, wallets, .. }
        if *height == anchor + 9 && wallets == &BTreeSet::from([w]));
    let batches = manager.active_batches.values();
    let batches: Vec<_> =
        batches.map(|b| (b.start_height(), b.end_height(), b.scanned())).collect();
    let holds_b9 = |b: &&(u32, u32, bool)| b.0 <= anchor + 9 && anchor + 9 <= b.1;
    let unscanned = batches.iter().find(holds_b9).is_none_or(|b| !b.2);
    queue.extend(manager.handle_sync_event(&b9_report, &network).await.unwrap());
    let recorded = manager.tracker.last_pass(&b9, &w).is_some();
    queue.extend(manager.handle_sync_event(&y8, &network).await.unwrap());
    let state = (carried, unscanned);
    assert_eq!(state, (true, true), "no scan since the rewind holds B9: {batches:?}");

    let mut z_filters = filters[2..].to_vec();
    z_filters.extend(vec![FILTER.to_vec(); 3]);
    let on_z = [&b[..9], &z[..]].concat();
    queue.extend(serve_filters(&host, &mut manager, &network, 8, &on_z[7..], &z_filters).await);
    let mut asked_again = false;
    for _ in 0..20 {
        let mut quiet = true;
        while !queue.is_empty() {
            let event = queue.remove(0);
            for (height, hash, id) in asked_blocks(std::slice::from_ref(&event)) {
                quiet = false;
                asked_again |= (height, id) == (anchor + 9, w);
                let header = &on_z[(height - anchor) as usize - 1];
                assert_eq!(core_hash(header), hash);
                let txdata = if height == anchor + 9 {
                    b9_txdata.clone()
                } else {
                    vec![]
                };
                let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
                    &host,
                    Arc::clone(&wallets),
                    applied.clone(),
                    header,
                    txdata,
                    height,
                    id,
                )
                .await;
                let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
                queue.extend(manager.handle_sync_event(&processed, &network).await.unwrap());
            }
        }
        queue.extend(manager.tick(&network).await.unwrap());
        if quiet && queue.is_empty() {
            break;
        }
    }
    let state = wallet_state(&*wallets.read().await, &w);
    let committed = manager.progress.committed_height();
    let trip = host.fail().reason();
    (at_report, recorded, asked_again, state.balance, state.synced_height, committed, trip)
}

/// BL-1210 (DEC-3004): a block applied to W before a `Reorg` rewinds W below it, and reported after
/// the `Reorg` restarted the filters, is read by the new tracker before any scan since the rewind
/// covers it, which records no pass for W there. W, still in the store, is asked for that block
/// again and credited its payment, and nothing trips.
#[tokio::test]
async fn a_block_report_from_before_a_rewind_leaves_its_wallet_the_block() {
    let anchor = Host::anchor_height();
    let seen = report_after_rewind_run().await;
    let at_report = (vec![anchor + 7], 100_002);
    assert_eq!(seen, (at_report, false, true, 300_011, anchor + 12, anchor + 12, None));
}

/// BL-1212: a blocks manager for `wallet` with no connection that took the `needed` events in
/// order and then received `header`'s block holding `txdata`, not yet applied.
async fn blocks_for_needed(
    host: &Host,
    wallet: Arc<RwLock<Wallets>>,
    applied: crate::sync::AppliedBlocks,
    needed: &[&SyncEvent],
    header: &Header,
    txdata: Vec<Transaction>,
    network: &Arc<dyn NetworkManager>,
) -> crate::sync::BlocksManager<
    PersistentBlockHeaderStorage,
    crate::storage::PersistentBlockStorage,
    Wallets,
> {
    let mut blocks = crate::sync::BlocksManager::new(
        wallet,
        host.storage.block_headers(),
        host.storage.blocks(),
    )
    .await
    .with_chain(Some((host.subscribe(SubKind::Blocks), applied)));
    blocks.set_state(crate::sync::SyncState::WaitingForConnections);
    for event in needed {
        assert!(blocks.handle_sync_event(event, network).await.unwrap().is_empty());
    }
    crate::sync::blocks::chain_tests::receive_for_filters(&mut blocks, header, txdata);
    blocks
}

/// BL-1212: whether the block report kept from before the rescan is read, or the new ask is
/// merged into the old one's queued request before A7 is applied.
#[derive(Clone, Copy, Debug, PartialEq)]
enum KeptReport {
    Read,
    Unread,
    Merged,
}

/// BL-1212: L and P on A, L paid at A2 and P at A1, both committed at A4, the pin on A12 and
/// A4…A12's filters stored. A7 pays every address L watches, so applying it derives more, and A9
/// pays one of those. The A5…A12 scan asks for A7 for L. A7 is taken by the blocks manager for
/// that ask, L is removed, and A7 is applied with L absent; its report is kept. L's keys are
/// inserted again under its id (L'), paid at A2 and synced to A3. A tick resets the filters for
/// L' and scans A4…A12 at once from the stored filters, asking for A7 for L'. The kept report is
/// read then, as `kept` says; with `Merged`, A7 is applied only after the new ask joins the old
/// request, and that one report is read. Ticks and the blocks asked for run until the asks stop.
/// Returns the reached state (the tick asked for A7 for L', the new entry awaited L, the batch
/// was scanned with one block pending, the report carried L, with derived scripts only when
/// merged), the committed height, L''s synced height and balance right after the report, then
/// whether A9 was asked for L', L''s balance and the balance it should have, its synced height
/// and the trip, and last, for a report read, whether it had the current scan and whether the new
/// entry was finished by it.
async fn report_over_a_new_ask_run(
    kept: KeptReport,
) -> (
    (bool, bool, bool, bool),
    (u32, u32, u64),
    (bool, u64, u64, u32, Option<String>),
    Option<(bool, bool)>,
) {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let host = Host::replaceable().await;
    let a = host.chain(12, 1).await;
    let (mut wallets, ids) = real_wallets(&a, &[2, 1], &[2, 1]).await;
    let (l, p) = (ids[0], ids[1]);
    for id in [l, p] {
        let locator = a[..4].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&id, anchor + 4, locator);
        wallets.update_wallet_last_processed_height(&id, anchor + 4);
    }
    let (a7_block, a9_block, wanted) = {
        let (mut twin, twin_ids) = real_wallets(&a, &[2, 1], &[2, 1]).await;
        assert_eq!(twin_ids[0], l, "the twin holds L's keys");
        let before = twin.get_wallet_info(&l).unwrap().monitored_addresses();
        let txdata = before.iter().map(|addr| Transaction::dummy(addr, 0..0, &[1_000])).collect();
        let a7_block = Block {
            header: header_from_base(a[6].raw()),
            txdata,
        };
        let ids = BTreeSet::from([l]);
        let applied =
            twin.process_block_for_wallets(&a7_block, core_hash(&a[6]), anchor + 7, &ids).await;
        assert!(!applied.new_scripts.is_empty(), "A7 derives addresses");
        let after = twin.get_wallet_info(&l).unwrap().monitored_addresses();
        let derived = after.into_iter().find(|addr| !before.contains(addr)).expect("derived");
        let a9_block = Block {
            header: header_from_base(a[8].raw()),
            txdata: vec![Transaction::dummy(&derived, 0..0, &[300_009])],
        };
        let paid = twin.process_block_for_wallets(&a9_block, core_hash(&a[8]), anchor + 9, &ids);
        assert!(paid.await.relevant_txids().next().is_some(), "A9 pays L once A7 is applied");
        (a7_block, a9_block, wallet_state(&twin, &l).balance)
    };
    let (mut manager, mut sub, wallets) = real_run(&host, wallets).await;
    let mock = Arc::new(MockNetworkManager::new());
    mock.set_connected(2);
    let network: Arc<dyn NetworkManager> = mock;
    let _capped = manager.subscription(&network).await.unwrap();
    host.replace_at(anchor).await;
    let next = resync(&mut sub, ResyncWhy::Generation).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    host.send(&a).await;
    let next = moved(&mut sub, &a[11], None).await;
    manager.handle_chain_item(next, &network).await.unwrap();
    store_filter_headers_of(&host, anchor + 4, &[FILTER.to_vec()]).await;
    let stored_a4 =
        host.storage.filters().write().await.store_filters(anchor + 4, vec![FILTER.to_vec()]).await;
    stored_a4.unwrap();

    let mut filters = vec![FILTER.to_vec(); 8];
    filters[2] = BlockFilter::dummy(&a7_block).content;
    filters[4] = BlockFilter::dummy(&a9_block).content;
    let events = serve_filters(&host, &mut manager, &network, 5, &a[4..12], &filters).await;
    let a7 = key_wallet_manager::FilterMatchKey::new(anchor + 7, core_hash(&a[6]));
    assert_eq!(asked_blocks(&events), [(anchor + 7, *a7.hash(), l)], "A7 is asked for L alone");
    let old_ask = events.iter().find(|e| matches!(e, SyncEvent::BlocksNeeded { .. })).unwrap();

    let applied = manager.applied.clone();
    let mut blocks = blocks_for_needed(
        &host,
        Arc::clone(&wallets),
        applied.clone(),
        &[old_ask],
        &a[6],
        a7_block.txdata.clone(),
        &network,
    )
    .await;
    let wallet = wallets.write().await.remove_wallet(&l).expect("L is in the store").0;
    let kept_report = match kept {
        KeptReport::Merged => None,
        _ => Some(crate::sync::blocks::chain_tests::apply_received(&mut blocks).await),
    };
    {
        let mut wallets = wallets.write().await;
        let back = insert_paid(&mut wallets, wallet, Insert::Same, &a, [2, 3, 3], None);
        assert_eq!(back.await, l, "L' takes L's id");
    }

    let mut queue = manager.tick(&network).await.unwrap();
    let asked = asked_blocks(&queue).contains(&(anchor + 7, *a7.hash(), l));
    let awaits = manager.tracker.awaiting(a7.hash()) == Some(BTreeSet::from([l]));
    let batch = manager.active_batches.get(&(anchor + 4));
    let open = batch.map(|b| (b.end_height(), b.scanned(), b.pending_blocks()));
    let report = match kept {
        KeptReport::Read => kept_report.clone(),
        KeptReport::Unread => None,
        KeptReport::Merged => {
            let at = queue.iter().position(|e| matches!(e, SyncEvent::BlocksNeeded { .. }));
            let new_ask = queue.remove(at.expect("the tick asks for A7"));
            assert_eq!(asked_blocks(std::slice::from_ref(&new_ask)), [(anchor + 7, *a7.hash(), l)]);
            let applied = blocks.handle_sync_event(&new_ask, &network).await.unwrap();
            applied.into_iter().find(|e| matches!(e, SyncEvent::BlockProcessed { .. }))
        }
    };
    let carried = matches!(kept_report.as_ref().or(report.as_ref()),
        Some(SyncEvent::BlockProcessed { height, wallets, new_scripts, .. })
        if *height == anchor + 7 && wallets == &BTreeSet::from([l])
            && new_scripts.is_empty() == (kept != KeptReport::Merged));
    let reached = (asked, awaits, open == Some((anchor + 12, true, 1)), carried);
    let mut read = None;
    if let Some(report) = &report {
        let current =
            matches!(report, SyncEvent::BlockProcessed { scan, .. } if *scan == manager.scan);
        queue.extend(manager.handle_sync_event(report, &network).await.unwrap());
        read = Some((current, manager.tracker.awaiting(a7.hash()).is_none()));
    }
    let after_report = {
        let state = wallet_state(&*wallets.read().await, &l);
        (manager.progress.committed_height(), state.synced_height, state.balance)
    };

    let mut a9_asked = false;
    for _ in 0..20 {
        let mut quiet = true;
        while !queue.is_empty() {
            let event = queue.remove(0);
            for (height, hash, id) in asked_blocks(std::slice::from_ref(&event)) {
                quiet = false;
                a9_asked |= (height, id) == (anchor + 9, l);
                let header = &a[(height - anchor) as usize - 1];
                assert_eq!(core_hash(header), hash);
                let txdata = match height - anchor {
                    7 => a7_block.txdata.clone(),
                    9 => a9_block.txdata.clone(),
                    _ => vec![],
                };
                let mut blocks = crate::sync::blocks::chain_tests::receive_txs_for_filters(
                    &host,
                    Arc::clone(&wallets),
                    applied.clone(),
                    header,
                    txdata,
                    height,
                    id,
                )
                .await;
                let processed = crate::sync::blocks::chain_tests::apply_received(&mut blocks).await;
                queue.extend(manager.handle_sync_event(&processed, &network).await.unwrap());
            }
        }
        queue.extend(manager.tick(&network).await.unwrap());
        if quiet && queue.is_empty() {
            break;
        }
    }
    let state = wallet_state(&*wallets.read().await, &l);
    let trip = host.fail().reason();
    (reached, after_report, (a9_asked, state.balance, wanted, state.synced_height, trip), read)
}

/// BL-1212: a block report kept from before a rescan, read after the new scan asked for that
/// block for a wallet inserted again under the same id, does not settle the new ask: L' is
/// credited A7 and the payment to the address A7 derives at A9, and nothing trips.
#[tokio::test]
async fn a_block_report_from_before_a_rescan_leaves_the_new_ask_its_block() {
    let anchor = Host::anchor_height();
    let (reached, after_report, end, read) = report_over_a_new_ask_run(KeptReport::Read).await;
    eprintln!("BL-1212: reached {reached:?} after_report {after_report:?} end {end:?}");
    assert_eq!(reached, (true, true, true, true), "the kept report meets the new entry");
    assert_eq!(read, Some((false, false)), "the kept report leaves the new entry waiting");
    let (a9_asked, balance, wanted, synced, trip) = end;
    assert_eq!((a9_asked, balance, synced, trip), (true, wanted, anchor + 12, None));
}

/// BL-1212: the same run with the kept report never read. L' gets A7 before the commit, and the
/// address A7 derives is matched at A9.
#[tokio::test]
async fn a_rescan_with_no_kept_report_gives_the_new_ask_its_block() {
    let anchor = Host::anchor_height();
    let (reached, after_report, end, read) = report_over_a_new_ask_run(KeptReport::Unread).await;
    eprintln!("BL-1212 unread: reached {reached:?} after_report {after_report:?} end {end:?}");
    assert_eq!(reached, (true, true, true, true), "the new entry awaits L");
    assert_eq!(read, None);
    let (a9_asked, balance, wanted, synced, trip) = end;
    assert_eq!((a9_asked, balance, synced, trip), (true, wanted, anchor + 12, None));
}

/// BL-1212: the new ask for A7 joins the old ask's request, still queued, before A7 is applied.
/// The one report carries the newest scan and finishes the new entry: L' is credited A7 and the
/// payment at A9, and nothing trips.
#[tokio::test]
async fn a_new_ask_merged_into_a_queued_request_takes_the_newest_scan() {
    let anchor = Host::anchor_height();
    let (reached, after_report, end, read) = report_over_a_new_ask_run(KeptReport::Merged).await;
    eprintln!("BL-1212 merged: reached {reached:?} after_report {after_report:?} end {end:?}");
    assert_eq!(reached, (true, true, true, true), "the merged report meets the new entry");
    assert_eq!(read, Some((true, true)), "the merged report finishes the new entry");
    let (a9_asked, balance, wanted, synced, trip) = end;
    assert_eq!((a9_asked, balance, synced, trip), (true, wanted, anchor + 12, None));
}

/// BL-1211: L alone, paid at A2 and committed at A8 with A's locator, runs on A10, and filter
/// headers through A8 leave the scan waiting with A8 as its seed, read for L. B6…B12 fork A at
/// 5 with more work and are sent; their `Reorg` is not read yet.
struct SeededOnA8 {
    host: Host,
    manager: FiltersManager<
        PersistentBlockHeaderStorage,
        PersistentFilterHeaderStorage,
        Faulty,
        Wallets,
    >,
    sub: ChainSub,
    wallets: Arc<RwLock<Wallets>>,
    network: Arc<dyn NetworkManager>,
    _capped: crate::network::Subscription,
    events: broadcast::Receiver<WalletEvent>,
    l: WalletId,
    a: Vec<Header>,
    b: Vec<Header>,
}

impl SeededOnA8 {
    async fn new() -> SeededOnA8 {
        let anchor = Host::anchor_height();
        let host = Host::new().await;
        let a = host.chain(10, 1).await;
        let (mut wallets, ids) = real_wallets(&a, &[2], &[2]).await;
        let l = ids[0];
        let locator = a[..8].iter().rev().map(core_hash).collect();
        wallets.update_wallet_synced_checkpoint(&l, anchor + 8, locator);
        wallets.update_wallet_last_processed_height(&l, anchor + 8);
        let (mut manager, sub, wallets) = real_run(&host, wallets).await;
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock;
        let _capped = manager.subscription(&network).await.unwrap();
        let events = wallets.read().await.subscribe_events();
        store_filter_headers(&host, anchor + 8, anchor + 8).await;
        let stored = SyncEvent::FilterHeadersStored {
            start_height: anchor + 8,
            end_height: anchor + 8,
            tip_height: anchor + 8,
        };
        manager.handle_sync_event(&stored, &network).await.unwrap();
        assert_eq!(manager.frontier, None, "no frontier: the scan waits on its seed");
        let b = mined_dgw(&a, 5, 7, 2);
        host.send(&b).await;
        assert_eq!(host.pinned().tip().hash, b[6].hash(), "B12 has more work than A10");
        SeededOnA8 {
            host,
            manager,
            sub,
            wallets,
            network,
            _capped,
            events,
            l,
            a,
            b,
        }
    }

    /// Sets whether the filter store fails.
    async fn store_fails(&self, fails: bool) {
        self.manager.filter_storage.read().await.fail.store(fails, Ordering::Relaxed);
    }

    /// B12's `Reorg` read, its rewind failing when `fails`: whether it returned success.
    async fn reorg_to_b(&mut self, fails: bool) -> bool {
        self.store_fails(fails).await;
        let next = moved(&mut self.sub, &self.b[6], Some(Host::anchor_height() + 5)).await;
        let ok = self.manager.handle_chain_item(next, &self.network).await.is_ok();
        self.store_fails(false).await;
        ok
    }

    /// A tick, its retry failing when `fails`: whether it returned success.
    async fn tick(&mut self, fails: bool) -> bool {
        self.store_fails(fails).await;
        let ok = self.manager.tick(&self.network).await.is_ok();
        self.store_fails(false).await;
        ok
    }

    /// B13 sent, kept as `b`'s last, and its `Advanced` read, its rewind failing when `fails`:
    /// whether it returned success.
    async fn advance_to_b13(&mut self, fails: bool) -> bool {
        let on_b = [&self.a[..5], &self.b[..]].concat();
        let b13 = mined_dgw(&on_b, 12, 1, 3)[0];
        self.host.send(&[b13]).await;
        self.b.push(b13);
        self.store_fails(fails).await;
        let next = moved(&mut self.sub, &b13, None).await;
        let ok = self.manager.handle_chain_item(next, &self.network).await.is_ok();
        self.store_fails(false).await;
        ok
    }

    /// L removed: its wallet.
    async fn remove_l(&self) -> key_wallet::wallet::Wallet {
        self.wallets.write().await.remove_wallet(&self.l).expect("L is in the store").0
    }

    /// `wallet`'s keys again for [`Insert::Same`], else other keys, inserted on B: paid 100_007 at
    /// B7, synced to B6 by height alone with no locator and processed to B8, with a real
    /// ChainLock on B`lock` when given. Returns its id.
    async fn insert_on_b(
        &self,
        wallet: key_wallet::wallet::Wallet,
        insert: Insert,
        lock: Option<u32>,
    ) -> WalletId {
        let on_b = [&self.a[..5], &self.b[..]].concat();
        let mut wallets = self.wallets.write().await;
        let id = insert_paid(&mut wallets, wallet, insert, &on_b, [7, 0, 8], lock).await;
        wallets.update_wallet_synced_height(&id, Host::anchor_height() + 6);
        assert!(wallets.wallet_synced_locator(&id).unwrap_or_default().is_empty(), "no locator");
        assert_eq!(id == self.l, insert == Insert::Same);
        id
    }

    /// `id`'s truncations so far, its trip read as a refusal of the fork at 5, and its balance.
    async fn ends(&mut self, id: WalletId) -> (Vec<u32>, Option<bool>, u64) {
        let truncated = truncations(&mut self.events).into_iter().filter(|e| e.0 == id);
        let refused = format!("the wallets refused the reorg to {}", Host::anchor_height() + 5);
        let trip = self.host.fail().reason().map(|r| r.starts_with(&refused));
        let balance = wallet_state(&*self.wallets.read().await, &id).balance;
        (truncated.map(|e| e.1).collect(), trip, balance)
    }
}

/// BL-1211: the orders in which a scan checkpoint read for L outlives L.
#[derive(Clone, Copy, Debug, PartialEq)]
enum StaleSeed {
    /// O1: L is removed before the `Reorg` is read, which succeeds.
    RemovedFirst,
    /// O2: the `Reorg`'s rewind fails, then L leaves; B13's notice comes before the tick's retry,
    /// which succeeds.
    NoticeFirst,
    /// O3: as [`Self::NoticeFirst`], but the tick's retry fails again, and so does the rewind at
    /// B13's notice; the next tick's retry succeeds.
    RetryFailsAgain,
}

/// BL-1211: per order, insert and floor, the inserted wallet's truncations, its trip read as a
/// refusal of the fork at 5, and its balance.
type StaleSeedRow = (StaleSeed, Insert, Option<u32>, Vec<u32>, Option<bool>, u64);

/// BL-1211: [`SeededOnA8`] in `order`, with L's place taken as `insert` says by a wallet inserted
/// on B as [`SeededOnA8::insert_on_b`] says, under a real ChainLock on B`lock` when given.
/// Returns the run and the inserted wallet's id.
async fn stale_seed_run(
    order: StaleSeed,
    insert: Insert,
    lock: Option<u32>,
) -> (SeededOnA8, WalletId) {
    let mut rig = SeededOnA8::new().await;
    let id = match order {
        StaleSeed::RemovedFirst => {
            let wallet = rig.remove_l().await;
            assert!(rig.reorg_to_b(false).await, "the reorg succeeds");
            let id = rig.insert_on_b(wallet, insert, lock).await;
            assert!(rig.advance_to_b13(false).await, "the notice succeeds");
            id
        }
        StaleSeed::NoticeFirst | StaleSeed::RetryFailsAgain => {
            assert!(!rig.reorg_to_b(true).await, "its rewind fails");
            let wallet = rig.remove_l().await;
            let id = rig.insert_on_b(wallet, insert, lock).await;
            let again = order == StaleSeed::RetryFailsAgain;
            if again {
                assert!(!rig.tick(true).await, "the retry fails again");
            }
            assert_eq!(rig.advance_to_b13(again).await, !again, "the notice");
            assert!(rig.tick(false).await, "the retry succeeds");
            id
        }
    };
    (rig, id)
}

/// BL-1211: [`stale_seed_run`]'s row.
async fn stale_seed_after(order: StaleSeed, insert: Insert, lock: Option<u32>) -> StaleSeedRow {
    let (mut rig, id) = stale_seed_run(order, insert, lock).await;
    let (truncated, trip, balance) = rig.ends(id).await;
    (order, insert, lock, truncated, trip, balance)
}

/// BL-1211: the rows of `order` for `insert` under no floor and a floor on B8, and the rows
/// wanted: the inserted wallet is not truncated, does not trip and keeps B7's payment.
async fn stale_seed_rows(order: StaleSeed, insert: Insert) {
    let mut seen = Vec::new();
    for lock in [None, Some(8)] {
        seen.push(stale_seed_after(order, insert, lock).await);
    }
    let wanted = |lock| (order, insert, lock, vec![], None, 100_007);
    assert_eq!(seen, [wanted(None), wanted(Some(8))]);
}

/// BL-1211 (O1): a seed read for L, which leaves before the `Reorg`, is owed to no insert
/// of L's keys after it.
#[tokio::test]
async fn a_seed_read_for_a_wallet_removed_before_the_reorg_is_owed_to_no_later_insert() {
    stale_seed_rows(StaleSeed::RemovedFirst, Insert::Same).await;
}

/// BL-1211 (O2): a seed read for L, whose rewind failed before L left, is owed to no insert of
/// L's keys at a notice before the successful retry.
#[tokio::test]
async fn a_seed_kept_by_a_failed_rewind_is_owed_to_no_insert_at_the_next_notice() {
    stale_seed_rows(StaleSeed::NoticeFirst, Insert::Same).await;
}

/// BL-1211 (O3): as O2, with the retry failing again before the notice.
#[tokio::test]
async fn a_seed_kept_by_a_retry_that_fails_again_is_owed_to_no_insert_at_the_next_notice() {
    stale_seed_rows(StaleSeed::RetryFailsAgain, Insert::Same).await;
}

/// BL-1211 (O4): as O1, with a wallet with other keys, under another id, inserted on B.
#[tokio::test]
async fn a_seed_read_for_a_removed_wallet_is_owed_to_no_other_wallet_inserted_after_it() {
    stale_seed_rows(StaleSeed::RemovedFirst, Insert::Other).await;
}

/// BL-1211: O1 and O4 with no floor. After B13's notice the checkpoint read for L at A8 is still
/// kept, though its fork is owed to no wallet, and no pending cut is left.
#[tokio::test]
async fn a_seed_owed_to_no_wallet_stays_kept_with_no_pending_cut() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for insert in [Insert::Same, Insert::Other] {
        let (mut rig, _) = stale_seed_run(StaleSeed::RemovedFirst, insert, None).await;
        let kept = rig.manager.scan_checkpoint == Some((anchor + 8, core_hash(&rig.a[7])));
        let pending = rig.manager.rewind_pending_cut(&rig.network).await.unwrap().is_some();
        seen.push((insert, kept, pending));
    }
    assert_eq!(seen, [(Insert::Same, true, false), (Insert::Other, true, false)]);
}

/// BL-1211: from [`a_seed_owed_to_no_wallet_stays_kept_with_no_pending_cut`]'s state, filter
/// headers for A1…A5 and B6…B13 are stored. Their `FilterHeadersStored` restarts the scan and
/// sets the checkpoint again from the scan start and the wallets behind it before any filter is
/// stored: the one wallet behind it has no locator, so there is none. B's filters, served above
/// the wallet's synced height, are then stored and put the frontier on B13, which the A8 seed
/// as its stand-in would have kept from moving. The wallet is not truncated, nothing trips, and
/// B7's payment is kept.
#[tokio::test]
async fn the_next_filter_headers_set_the_seed_again_before_any_filter_is_stored() {
    let anchor = Host::anchor_height();
    let mut seen = Vec::new();
    for insert in [Insert::Same, Insert::Other] {
        let (mut rig, id) = stale_seed_run(StaleSeed::RemovedFirst, insert, None).await;
        let on_b = [&rig.a[..5], &rig.b[..]].concat();
        let filters = vec![FILTER.to_vec(); on_b.len()];
        store_filter_headers_of(&rig.host, anchor + 1, &filters).await;
        let stored = SyncEvent::FilterHeadersStored {
            start_height: anchor + 1,
            end_height: anchor + 13,
            tip_height: anchor + 13,
        };
        rig.manager.handle_sync_event(&stored, &rig.network).await.unwrap();
        let checkpoint = rig.manager.scan_checkpoint;
        let empty = rig.manager.filter_storage.read().await.filter_start_height().await.is_none();
        let synced = wallet_state(&*rig.wallets.read().await, &id).synced_height;
        for (header, filter) in on_b.iter().zip(&filters).skip((synced - anchor) as usize) {
            let msg = NetworkMessage::CFilter(CFilter {
                filter_type: 0,
                block_hash: core_hash(header),
                filter: filter.clone(),
            });
            let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
            rig.manager.answer(peer, msg, &rig.network).await.unwrap();
        }
        rig.manager.tick(&rig.network).await.unwrap();
        let frontier = rig.manager.frontier == Some(core_hash(&on_b[12]));
        let (truncated, trip, balance) = rig.ends(id).await;
        seen.push((insert, checkpoint, empty, synced, frontier, truncated, trip, balance));
    }
    let wanted = |insert| (insert, None, true, anchor + 6, true, vec![], None, 100_007);
    assert_eq!(seen, [wanted(Insert::Same), wanted(Insert::Other)]);
}

/// BL-1211 (C1): [`SeededOnA8`] with L kept. B12's `Reorg` fails its rewind, and C4…C13 fork A
/// at 3 with more work before the retry, C5 paying L. C13's `Reorg` truncates L to the deeper
/// fork, 3, and once C's filters are stored and served, C5 is asked for L.
#[tokio::test]
async fn a_deeper_reorg_before_the_retry_owes_the_seeds_wallet_its_fork() {
    use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
    let anchor = Host::anchor_height();
    let mut rig = SeededOnA8::new().await;
    let l = rig.l;
    assert!(!rig.reorg_to_b(true).await, "its rewind fails");
    let c = mined_dgw(&rig.a, 3, 10, 4);
    rig.host.send(&c).await;
    assert_eq!(rig.host.pinned().tip().hash, c[9].hash(), "C13 has more work than B12");
    let next = moved(&mut rig.sub, &c[9], Some(anchor + 3)).await;
    rig.manager.handle_chain_item(next, &rig.network).await.expect("the notice succeeds");
    let (truncated, trip, _) = rig.ends(l).await;
    let addr =
        rig.wallets.read().await.get_wallet_info(&l).unwrap().monitored_addresses()[0].clone();
    let mut filters = vec![FILTER.to_vec(); 13];
    filters[4] = paying(&c[1], &addr);
    let on_c = [&rig.a[..3], &c[..]].concat();
    store_filter_headers_of(&rig.host, anchor + 1, &filters).await;
    let stored = SyncEvent::FilterHeadersStored {
        start_height: anchor + 1,
        end_height: anchor + 13,
        tip_height: anchor + 13,
    };
    let mut events = rig.manager.handle_sync_event(&stored, &rig.network).await.unwrap();
    let synced = wallet_state(&*rig.wallets.read().await, &l).synced_height;
    for (header, filter) in on_c.iter().zip(&filters).skip((synced - anchor) as usize) {
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: core_hash(header),
            filter: filter.clone(),
        });
        let peer = crate::network::PeerRef::mock(crate::test_utils::test_socket_address(1), 1);
        events.extend(rig.manager.answer(peer, msg, &rig.network).await.unwrap());
    }
    events.extend(rig.manager.tick(&rig.network).await.unwrap());
    events.extend(rig.manager.tick(&rig.network).await.unwrap());
    let asked = needed(&events).contains(&(anchor + 5));
    assert_eq!((truncated, trip, synced, asked), (vec![anchor + 3], None, anchor + 3, true));
}
