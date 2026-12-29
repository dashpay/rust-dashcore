//! Mempool manager for monitoring unconfirmed transactions.
//!
//! Activates after initial sync is complete, or as peers connect with
//! `ClientConfig::mempool_during_sync`, and uses either BIP37 bloom
//! filters or local address matching to identify wallet-relevant
//! transactions from the mempool.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashcore::blockdata::constants::MAX_MONEY;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::network::constants::ASSET_UNLOCK_INV_VERSION;
use dashcore::network::message::{NetworkMessage, MAX_INV_SIZE};
use dashcore::network::message_blockdata::Inventory;
use dashcore::{Amount, Transaction, Txid};
use rand::seq::IteratorRandom;
use tokio::sync::RwLock;

use super::broadcast::{BroadcastConfig, BroadcastResult, BroadcastStatus, TxBroadcastState};
use super::filter::{build_wallet_bloom_filter, script_pushes};
use super::BLOOM_FALSE_POSITIVE_RATE;
use crate::client::config::MempoolStrategy;
use crate::error::SyncResult;
use crate::network::{NetworkManager, PeerRef};
use crate::sync::mempool::MempoolProgress;
use crate::sync::SyncEvent;
use crate::types::UnconfirmedTransaction;
use key_wallet_manager::WalletInterface;

/// Timeout for pruning expired mempool transactions (24 hours).
pub(super) const MEMPOOL_TX_EXPIRY: Duration = Duration::from_secs(24 * 3600);

/// Timeout for pending getdata requests that never received a response.
const PENDING_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Timeouts after which a request is dropped instead of asked of another peer, so one no peer
/// can serve any more does not hold an in-flight slot for good. A peer that announced it and
/// has it queued still, or announces it later, is asked after that: once while the timeouts
/// are counted.
const MAX_REQUEST_TIMEOUTS: u32 = 5;

/// How long a request's timeouts are counted after the last one.
const REQUEST_TIMEOUTS_EXPIRY: Duration = Duration::from_secs(600);

/// Maximum number of in-flight getdata requests.
const MAX_IN_FLIGHT: usize = 100;

/// Maximum number of txids queued for download per peer.
/// Bounding each peer, not the total, keeps a flooding peer from starving the others.
/// It holds a full `inv`, so a single announcement is never cut short.
const MAX_QUEUED_PER_PEER: usize = MAX_INV_SIZE;

/// Maximum number of pending IS locks awaiting their corresponding transaction.
const MAX_PENDING_IS_LOCKS: usize = 1000;

/// How long a downloaded txid stays in the dedup map.
/// Covers the window where multiple peers respond to the initial `mempool` request.
const SEEN_TXID_EXPIRY: Duration = Duration::from_secs(180);

/// Most entries peer transactions can fill `seen_txids` to. Full 2 MB blocks every 150 s carry
/// about 60 tx/s, so about 10,800 txids per `SEEN_TXID_EXPIRY`; this allows about twice that.
const MAX_SEEN_TXIDS: usize = 20_000;

/// Per-transaction interval between rebroadcast attempts (10 minutes).
const REBROADCAST_INTERVAL: Duration = Duration::from_secs(600);

/// Key for a mempool transaction request: plain/DSTX by txid, version 2 asset unlock by instance hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum TxRequest {
    Tx(Txid),
    AssetUnlock(Txid),
}

impl TxRequest {
    fn from_inv(item: &Inventory) -> Option<Self> {
        match *item {
            Inventory::Transaction(txid) | Inventory::Dstx(txid) => Some(Self::Tx(txid)),
            Inventory::AssetUnlock(hash) => Some(Self::AssetUnlock(hash)),
            _ => None,
        }
    }

    fn to_inv(self) -> Inventory {
        match self {
            Self::Tx(txid) => Inventory::Transaction(txid),
            Self::AssetUnlock(hash) => Inventory::AssetUnlock(hash),
        }
    }
}

/// The announcer, or the connection selected when a download was reassigned.
pub(super) type QueuedTx = (TxRequest, Arc<PeerRef>);

/// Mempool manager that monitors unconfirmed transactions from the P2P network.
///
/// Tracks connected peers via a unified map where:
/// - `None` = peer is connected but not yet activated
/// - `Some(VecDeque)` = peer is activated (relay enabled), queue holds pending getdata requests
pub(crate) struct MempoolManager<W: WalletInterface> {
    pub(super) progress: MempoolProgress,
    pub(super) wallet: Arc<RwLock<W>>,
    pub(super) transactions: HashMap<Txid, UnconfirmedTransaction>,
    /// Self-broadcast transactions and their network-acceptance state.
    pub(super) broadcasts: HashMap<Txid, TxBroadcastState>,
    broadcast_config: BroadcastConfig,
    pub(super) strategy: MempoolStrategy,
    max_transactions: usize,
    /// Requests sent via getdata but not yet received, with request time.
    pending_requests: HashMap<TxRequest, Instant>,
    /// How often a request timed out, and when last.
    request_timeouts: HashMap<TxRequest, (u32, Instant)>,
    /// Connected peers and their activation state.
    pub(super) peers: HashMap<SocketAddr, Option<VecDeque<QueuedTx>>>,
    /// Requests waiting in a peer's queue, with that peer. Each announcer queues its own copy.
    queued: HashSet<(SocketAddr, TxRequest)>,
    /// Peer whose queue `send_queued` took a request from last.
    last_served: Option<SocketAddr>,
    /// IS locks that arrived before their corresponding transaction, with insertion time.
    pending_is_locks: HashMap<Txid, (InstantLock, Instant)>,
    /// Requests already downloaded, with download timestamp.
    /// Prevents duplicate downloads when multiple peers announce the same transactions.
    /// Entries expire after `SEEN_TXID_EXPIRY`.
    seen_txids: HashMap<TxRequest, Instant>,
    /// `seen_txids` entries in recording order. An entry whose time no longer matches
    /// `seen_txids` is stale and skipped.
    seen_order: VecDeque<(TxRequest, Instant)>,
    max_seen_txids: usize,
    /// Wallet monitor hash the activated peers' mempool was last judged against. Activating a
    /// single peer leaves it unchanged, so the refresh at filter sync completion covers every peer.
    pub(super) last_monitor_hash: u64,
    /// Whether peers are activated as they connect rather than once filter sync completes.
    pub(super) activate_during_sync: bool,
    /// Whether filter sync has completed at least once, or never runs because filters are off.
    pub(super) filters_synced: bool,
}

impl<W: WalletInterface> MempoolManager<W> {
    /// Creates a new mempool manager with the given wallet,
    /// bloom filter strategy, and transaction capacity limit.
    pub(crate) fn new(
        wallet: Arc<RwLock<W>>,
        strategy: MempoolStrategy,
        max_transactions: usize,
        initial_monitor_hash: u64,
        broadcast_config: BroadcastConfig,
    ) -> Self {
        Self {
            progress: MempoolProgress::default(),
            wallet,
            transactions: HashMap::new(),
            broadcasts: HashMap::new(),
            broadcast_config,
            strategy,
            max_transactions,
            pending_requests: HashMap::new(),
            request_timeouts: HashMap::new(),
            peers: HashMap::new(),
            queued: HashSet::new(),
            last_served: None,
            pending_is_locks: HashMap::new(),
            seen_txids: HashMap::new(),
            seen_order: VecDeque::new(),
            max_seen_txids: MAX_SEEN_TXIDS,
            last_monitor_hash: initial_monitor_hash,
            activate_during_sync: false,
            filters_synced: false,
        }
    }

    /// Activates peers as they connect when `enabled`, instead of once filter sync completes.
    /// With `filters_enabled` off no filter sync runs, so nothing waits for one.
    pub(crate) fn with_activation_during_sync(
        mut self,
        enabled: bool,
        filters_enabled: bool,
    ) -> Self {
        self.activate_during_sync = enabled;
        self.filters_synced = !filters_enabled;
        self
    }

    async fn connections(&self, network: &Arc<dyn NetworkManager>) -> HashMap<SocketAddr, PeerRef> {
        let mut peers = HashMap::new();
        for peer in network.connected_peer_refs().await {
            if self.peers.contains_key(&peer.addr()) {
                peers.entry(peer.addr()).or_insert(peer);
            }
        }
        peers
    }

    /// Activate mempool monitoring on a single peer.
    ///
    /// Since we connect with `relay=false`, peers won't send transaction INVs
    /// until we explicitly enable relay:
    /// - BloomFilter strategy: sends `filterload` (which enables filtered relay) + `mempool`
    /// - FetchAll strategy: sends `filterclear` (which enables unfiltered relay) + `mempool`
    pub(super) async fn activate_peer(
        &mut self,
        peer: &PeerRef,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        tracing::info!(
            "Activating mempool on peer {} (strategy: {:?})",
            peer.addr(),
            self.strategy
        );

        // Addressed to this peer, not the router: relay is per-peer state on the remote
        // node, so activation messages landing elsewhere would leave this peer mute.
        match self.strategy {
            MempoolStrategy::BloomFilter => {
                self.load_bloom_filter(peer, network).await?;
            }
            MempoolStrategy::FetchAll => {
                network.send_to(peer, NetworkMessage::FilterClear).await;
            }
        }
        network.send_to(peer, NetworkMessage::MemPool).await;

        self.peers.insert(peer.addr(), Some(VecDeque::new()));
        Ok(())
    }

    /// Activate mempool relay on all connected but not-yet-activated peers.
    pub(super) async fn activate_all_peers(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        self.last_monitor_hash = self.wallet.read().await.monitor_hash();
        for (addr, peer) in self.connections(network).await {
            if self.peers[&addr].is_none() {
                self.activate_peer(&peer, network).await?;
            }
        }
        Ok(())
    }

    /// Build and send a bloom filter to the mempool peer.
    async fn load_bloom_filter(
        &mut self,
        peer: &PeerRef,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        let wallet = self.wallet.read().await;
        let addresses = wallet.monitored_addresses();
        let outpoints = wallet.watched_outpoints();
        let pushes = script_pushes(&wallet.monitored_extra_scripts());
        drop(wallet);

        if addresses.is_empty() && outpoints.is_empty() && pushes.is_empty() {
            tracing::debug!("No addresses, outpoints or scripts to build bloom filter from");
            return Ok(());
        }

        let filter_load = build_wallet_bloom_filter(
            &addresses,
            &outpoints,
            &pushes,
            BLOOM_FALSE_POSITIVE_RATE,
            rand::random(),
        )?;

        tracing::info!(
            "Built bloom filter with {} addresses, {} outpoints and {} script pushes (fp_rate={}, size={}B)",
            addresses.len(),
            outpoints.len(),
            pushes.len(),
            BLOOM_FALSE_POSITIVE_RATE,
            filter_load.filter.len()
        );

        network.send_to(peer, NetworkMessage::FilterLoad(filter_load)).await;

        Ok(())
    }

    /// Requests the mempool again from every activated peer if the monitored set changed since
    /// it was last requested, reloading the bloom filter first. The txids found irrelevant
    /// are forgotten before that, so the reply's announcements of them are downloaded again.
    pub(super) async fn refresh_if_monitored_set_changed(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        let current_hash = self.wallet.read().await.monitor_hash();
        if current_hash == self.last_monitor_hash {
            return Ok(());
        }
        tracing::info!("Wallet monitored set changed, requesting the mempool again");
        self.forget_irrelevant_txids();
        if self.strategy == MempoolStrategy::BloomFilter {
            self.rebuild_filter(network).await?;
        } else {
            for peer in self.activated_connections(network).await {
                network.send_to(&peer, NetworkMessage::MemPool).await;
            }
        }
        self.last_monitor_hash = current_hash;
        Ok(())
    }

    async fn activated_connections(&self, network: &Arc<dyn NetworkManager>) -> Vec<PeerRef> {
        let live = self.connections(network).await;
        live.into_iter().filter(|(addr, _)| self.peers[addr].is_some()).map(|(_, p)| p).collect()
    }

    /// Forgets the downloaded txids the wallet found irrelevant, so a new announcement of
    /// one is downloaded again.
    pub(super) fn forget_irrelevant_txids(&mut self) {
        self.seen_txids.retain(|key, _| match key {
            TxRequest::Tx(txid) => self.transactions.contains_key(txid),
            TxRequest::AssetUnlock(_) => false,
        });
    }

    fn is_tracked(&self, key: TxRequest) -> bool {
        match key {
            TxRequest::Tx(txid) => self.transactions.contains_key(&txid),
            TxRequest::AssetUnlock(_) => false,
        }
    }

    /// Rebuild the bloom filter on all activated peers.
    pub(super) async fn rebuild_filter(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        if self.strategy != MempoolStrategy::BloomFilter {
            return Ok(());
        }

        for peer in self.activated_connections(network).await {
            network.send_to(&peer, NetworkMessage::FilterClear).await;
            self.load_bloom_filter(&peer, network).await?;
            network.send_to(&peer, NetworkMessage::MemPool).await;
        }

        Ok(())
    }

    /// Handle incoming inventory announcements.
    ///
    /// Filters for new transaction txids and enqueues them. The actual getdata
    /// requests are sent by `send_queued()`, respecting the in-flight limit.
    pub(super) async fn handle_inv(
        &mut self,
        inv: &[Inventory],
        peer: &PeerRef,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Acceptance detection must run before any early return: an inv for
        // one of our own broadcasts from a peer we did NOT send it to proves
        // the transaction relayed through the network.
        let events = self.record_broadcast_echoes(inv, peer.addr());

        let mempool_full = self.transactions.len() >= self.max_transactions;
        if mempool_full || !network.connection_open(peer) {
            return Ok(events);
        }

        // Only queue on activated peers
        if !self.peers.get(&peer.addr()).is_some_and(Option::is_some) {
            return Ok(events);
        }
        let sender = Arc::new(peer.clone());
        let mut enqueued = 0;
        let mut skipped = 0;
        for item in inv {
            let Some(key) = TxRequest::from_inv(item) else {
                continue;
            };
            if matches!(key, TxRequest::AssetUnlock(_))
                && peer.protocol_version() < ASSET_UNLOCK_INV_VERSION
            {
                continue;
            }

            let entry = (peer.addr(), key);
            if self.seen_recently(key)
                || self.pending_requests.contains_key(&key)
                || self.queued.contains(&entry)
                || self.is_tracked(key)
            {
                continue;
            }
            let Some(Some(queue)) = self.peers.get_mut(&peer.addr()) else {
                break;
            };
            if queue.len() >= MAX_QUEUED_PER_PEER {
                skipped += 1;
                continue;
            }
            queue.push_back((key, sender.clone()));
            self.queued.insert(entry);
            enqueued += 1;
        }

        if skipped > 0 {
            tracing::warn!(
                "Skipped {} mempool txids announced by {}: its download queue is full",
                skipped,
                peer.addr()
            );
        }

        if enqueued > 0 {
            tracing::debug!("Enqueued {} mempool txids for download", enqueued);
            self.send_queued(network).await?;
        }

        Ok(events)
    }

    /// Record `inv` announcements of our own broadcast transactions and
    /// promote broadcasts to accepted once enough non-recipient peers have
    /// announced them back.
    fn record_broadcast_echoes(&mut self, inv: &[Inventory], peer: SocketAddr) -> Vec<SyncEvent> {
        if self.broadcasts.is_empty() {
            return Vec::new();
        }
        let by_instance: HashMap<Txid, Txid> =
            if inv.iter().any(|item| matches!(item, Inventory::AssetUnlock(_))) {
                self.broadcasts
                    .iter()
                    .filter_map(|(txid, state)| state.instance_hash.map(|h| (h, *txid)))
                    .collect()
            } else {
                HashMap::new()
            };
        let mut events = Vec::new();
        for item in inv {
            let (txid, state) = match item {
                Inventory::Transaction(txid) | Inventory::Dstx(txid) => {
                    let Some(state) =
                        self.broadcasts.get_mut(txid).filter(|s| s.instance_hash.is_none())
                    else {
                        continue;
                    };
                    (*txid, state)
                }
                Inventory::AssetUnlock(hash) => {
                    let Some(&txid) = by_instance.get(hash) else {
                        continue;
                    };
                    let Some(state) = self.broadcasts.get_mut(&txid) else {
                        continue;
                    };
                    (txid, state)
                }
                _ => continue,
            };
            // Announcements from direct recipients carry no information: a
            // peer only ever announces to peers it did not get the tx from,
            // so a recipient echoing back would just be a protocol quirk.
            if state.sent_to.contains(&peer) || !state.announced_by.insert(peer) {
                continue;
            }
            tracing::debug!(
                "Broadcast {} announced back by non-recipient peer {} ({}/{} needed)",
                txid,
                peer,
                state.announced_by.len(),
                self.broadcast_config.acceptance_threshold
            );
            if matches!(state.status, BroadcastStatus::Pending | BroadcastStatus::Uncertain)
                && state.announced_by.len() >= self.broadcast_config.acceptance_threshold
            {
                state.status = BroadcastStatus::Accepted;
                tracing::info!(
                    "Broadcast {} accepted by the network ({} peer(s) relayed it back)",
                    txid,
                    state.announced_by.len()
                );
                events.push(SyncEvent::TransactionBroadcastResult {
                    txid,
                    result: BroadcastResult::Accepted {
                        relayed_by: state.announced_by.len(),
                    },
                });
            }
        }
        events
    }

    /// Drain per-peer queues and send getdata for up to `MAX_IN_FLIGHT` items.
    ///
    /// Deduplicates at send time against `pending_requests` and `mempool_state`
    /// in case a transaction was received between enqueue and send.
    pub(super) async fn send_queued(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        let mut available = MAX_IN_FLIGHT.saturating_sub(self.pending_requests.len());
        let has_queued = self.peers.values().any(|v| v.as_ref().is_some_and(|q| !q.is_empty()));
        if available == 0 || !has_queued {
            return Ok(());
        }

        let now = Instant::now();
        let mut per_peer = HashMap::new();
        let mut serving: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, v)| v.as_ref().is_some_and(|q| !q.is_empty()))
            .map(|(k, _)| *k)
            .collect();
        // Take one txid per peer in turn, starting after the peer served last, so a
        // flooded queue cannot hold back the txids other peers announced.
        serving.sort();
        let start = serving.partition_point(|p| Some(*p) <= self.last_served);
        serving.rotate_left(start);
        let mut progressed = true;
        while available > 0 && progressed {
            progressed = false;
            for addr in &serving {
                if available == 0 {
                    break;
                }
                let Some(Some(queue)) = self.peers.get_mut(addr) else {
                    continue;
                };
                let Some((key, peer)) = queue.pop_front() else {
                    continue;
                };
                progressed = true;
                self.queued.remove(&(*addr, key));
                // Another announcer's queue may have had it requested or downloaded first.
                if self.seen_recently(key)
                    || self.pending_requests.contains_key(&key)
                    || self.is_tracked(key)
                {
                    continue;
                }
                self.pending_requests.insert(key, now);
                let (_, items) = per_peer.entry(peer.conn()).or_insert_with(|| (peer, Vec::new()));
                items.push(key);
                self.last_served = Some(*addr);
                available -= 1;
            }
        }

        let total_queued = self.queued.len();
        for (peer, keys) in per_peer.into_values() {
            tracing::debug!(
                "Requesting {} mempool transactions via getdata from {} ({} still queued)",
                keys.len(),
                peer.addr(),
                total_queued,
            );
            // Ask the peer that announced these items, not the router's pick: a mempool
            // transaction only exists on the nodes that have it.
            let inventory = keys.iter().copied().map(TxRequest::to_inv).collect();
            if !network.send_to(&peer, NetworkMessage::GetData(inventory)).await {
                for key in &keys {
                    self.pending_requests.remove(key);
                }
                let dropped = self.requeue(keys, network, Some(&peer)).await;
                if dropped > 0 {
                    tracing::warn!(
                        "Dropped {dropped} refused mempool requests: no other activated connection"
                    );
                }
            }
        }
        Ok(())
    }

    /// Handle a received transaction.
    ///
    /// When `peer` is the local sentinel address (`0.0.0.0:0`), the transaction
    /// is treated as self-originated: it is sent to a subset of connected peers
    /// (withholding a holdout set) and tracked in `broadcasts` for network
    /// acceptance detection.
    pub(super) async fn handle_tx(
        &mut self,
        tx: Transaction,
        peer: SocketAddr,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        let txid = tx.txid();
        let instance_hash = tx.has_stable_txid().then(|| tx.instance_hash());
        let mut settled_pending = [None; 4];
        let mut pending_len = 0;
        for hash in [Some(txid), instance_hash].into_iter().flatten() {
            for key in [TxRequest::Tx(hash), TxRequest::AssetUnlock(hash)] {
                if self.pending_requests.remove(&key).is_some() {
                    self.request_timeouts.remove(&key);
                    settled_pending[pending_len] = Some(key);
                    pending_len += 1;
                }
            }
        }
        let is_local = peer.ip().is_unspecified();
        let dropped = check_output_values(&tx).err();

        // Send self-originated transactions to the network regardless of
        // wallet relevance — the caller explicitly asked to broadcast. Our own copy is recorded
        // as seen below, after `start_broadcast` looked for a copy from a peer.
        let mut events = Vec::new();
        if is_local && dropped.is_none() {
            events.extend(self.start_broadcast(&tx, network).await);
        }

        let duplicate_stable_unlock =
            !is_local && instance_hash.is_some() && self.seen_recently(TxRequest::Tx(txid));

        if !duplicate_stable_unlock {
            self.record_seen(TxRequest::Tx(txid), is_local);
        }
        if let Some(h) = instance_hash {
            self.record_seen(TxRequest::AssetUnlock(h), is_local);
        }
        for key in settled_pending[..pending_len].iter().flatten().copied() {
            if key != TxRequest::Tx(txid)
                && instance_hash.is_none_or(|h| key != TxRequest::AssetUnlock(h))
            {
                self.record_seen(key, is_local);
            }
        }

        if let Some(reason) = dropped {
            tracing::debug!("Dropping mempool tx {} from {}: {}", txid, peer, reason);
            return Ok(events);
        }

        // Skip if already tracked or if another instance/copy of a stable-txid unlock arrived recently.
        if self.transactions.contains_key(&txid) || duplicate_stable_unlock {
            return Ok(events);
        }
        if !is_local && self.transactions.len() >= self.max_transactions {
            // The wallet never judged this unlock, so don't let Tx(txid) hide a later instance.
            if instance_hash.is_some() {
                self.seen_txids.remove(&TxRequest::Tx(txid));
            }
            tracing::debug!("Mempool full ({}), dropping tx {}", self.max_transactions, txid);
            return Ok(events);
        }
        self.progress.add_received(1);

        // Check for a pre-arrived IS lock before wallet processing consumes it
        let pending_lock = self.pending_is_locks.remove(&txid).map(|(lock, _)| lock);
        let is_locked = pending_lock.is_some();

        let result = {
            let mut wallet = self.wallet.write().await;
            wallet.process_mempool_transaction(&tx, pending_lock).await
        };

        if !result.is_relevant {
            return Ok(events);
        }

        self.progress.add_relevant(1);
        tracing::info!("Wallet-relevant mempool transaction: {}", txid);

        // Build and store the unconfirmed transaction.
        // The wallet already confirmed relevance, so we store unconditionally.
        let unconfirmed_tx = UnconfirmedTransaction::new(
            tx,
            Amount::ZERO,
            is_locked,
            result.is_outgoing,
            result.addresses,
            result.net_amount,
        );
        self.transactions.insert(txid, unconfirmed_tx);
        self.progress.set_tracked(self.transactions.len() as u32);

        Ok(events)
    }

    fn record_seen(&mut self, key: TxRequest, is_local: bool) {
        self.record_seen_at(key, is_local, Instant::now());
    }

    /// Records `key` as downloaded at `now` and drops expired entries. A new peer key evicts
    /// the oldest entries while `seen_txids` holds `max_seen_txids`, so peer traffic cannot grow
    /// it without bound.
    fn record_seen_at(&mut self, key: TxRequest, is_local: bool, now: Instant) {
        let needs_room = !is_local && !self.seen_txids.contains_key(&key);
        while let Some(&(oldest, recorded)) = self.seen_order.front() {
            let current = self.seen_txids.get(&oldest) == Some(&recorded);
            let evict = now.saturating_duration_since(recorded) >= SEEN_TXID_EXPIRY
                || (needs_room && self.seen_txids.len() >= self.max_seen_txids);
            if current && !evict {
                break;
            }
            self.seen_order.pop_front();
            if current {
                self.seen_txids.remove(&oldest);
            }
        }
        self.seen_txids.insert(key, now);
        self.seen_order.push_back((key, now));
        if self.seen_order.len() > 2 * self.seen_txids.len().max(self.max_seen_txids) {
            let mut live: Vec<_> = self.seen_txids.iter().map(|(t, at)| (*t, *at)).collect();
            live.sort_by_key(|(_, at)| *at);
            self.seen_order = live.into();
        }
    }

    /// Acceptance evidence gathered before this node broadcast the transaction
    /// itself, with the label to log it under.
    ///
    /// The echo heuristic can only observe signals that arrive *after* the
    /// broadcast is registered: a holdout peer announcing the txid back. When
    /// the very same signed transaction reached the network by another route
    /// first — a BIP70 merchant broadcasting the bytes it was just paid with,
    /// another copy of the wallet, a rebroadcast after a restart — its
    /// InstantSend lock or peer relay lands before `start_broadcast` runs and
    /// is then invisible to that heuristic. No peer re-announces a transaction
    /// it is only now being sent, so the broadcast would sit `Pending` until
    /// the timeout and be reported as `Uncertain` while the network had in
    /// fact accepted it seconds earlier.
    fn preexisting_acceptance(&self, tx: &Transaction, txid: &Txid) -> Option<&'static str> {
        if self.pending_is_locks.contains_key(txid) {
            return Some("InstantSend lock arrived before the broadcast");
        }
        let instance_hash = tx.has_stable_txid().then(|| tx.instance_hash());
        if let Some(tracked) = self.transactions.get(txid) {
            if tracked.is_instant_send {
                return Some("mempool entry is already InstantSend-locked");
            }
            if instance_hash.is_none_or(|h| tracked.transaction.instance_hash() == h) {
                return Some("already relayed to us by a peer");
            }
        }
        let seen_key = instance_hash.map_or(TxRequest::Tx(*txid), TxRequest::AssetUnlock);
        self.seen_recently(seen_key).then_some("already received from a peer")
    }

    /// Begin tracking a self-originated transaction and send it to the
    /// network, withholding it from a holdout subset of peers.
    ///
    /// Idempotent per txid: repeated local dispatches of the same transaction
    /// do not resend (the rebroadcast timer handles resends).
    ///
    /// Returns the acceptance event when the network's verdict is already
    /// known (see [`Self::preexisting_acceptance`]); the transaction is still
    /// sent, since knowing one peer has it says nothing about the rest.
    pub(super) async fn start_broadcast(
        &mut self,
        tx: &Transaction,
        network: &Arc<dyn NetworkManager>,
    ) -> Vec<SyncEvent> {
        let txid = tx.txid();
        if self.broadcasts.contains_key(&txid) {
            return Vec::new();
        }

        let known_acceptance = self.preexisting_acceptance(tx, &txid);

        let mut state = TxBroadcastState::new(tx.clone(), Instant::now());
        let connections = self.connections(network).await;
        let peers: Vec<_> = connections.keys().copied().collect();
        let holdout_count = self.broadcast_config.holdout.count_for(peers.len());
        state.holdout = peers
            .iter()
            .copied()
            .choose_multiple(&mut rand::rng(), holdout_count)
            .into_iter()
            .collect();

        for peer in &peers {
            if state.holdout.contains(peer) {
                continue;
            }
            // Addressed sends, not router sends: the holdout only means something
            // if we control exactly which peers received the transaction.
            if network.send_to(&connections[peer], NetworkMessage::Tx(Box::new(tx.clone()))).await {
                state.sent_to.insert(*peer);
            }
        }

        if peers.is_empty() {
            // No peers right now; the rebroadcast timer sends once one connects.
            tracing::warn!("Broadcast {} deferred: no connected peers", txid);
        } else {
            tracing::info!(
                "Broadcast {} to {}/{} peers ({} withheld for acceptance detection)",
                txid,
                state.sent_to.len(),
                peers.len(),
                state.holdout.len()
            );
        }
        if let Some(reason) = known_acceptance {
            tracing::info!("Broadcast {} accepted before dispatch ({})", txid, reason);
            state.status = BroadcastStatus::Accepted;
            self.broadcasts.insert(txid, state);
            return vec![SyncEvent::TransactionBroadcastResult {
                txid,
                result: BroadcastResult::Accepted {
                    relayed_by: 0,
                },
            }];
        }

        self.broadcasts.insert(txid, state);
        Vec::new()
    }

    /// Transition pending broadcasts that outlived the acceptance timeout to
    /// `Uncertain`, emitting one event per transition. A late echo, IS lock,
    /// or confirmation can still upgrade them to `Accepted`.
    pub(super) fn expire_broadcasts(&mut self) -> Vec<SyncEvent> {
        self.expire_broadcasts_at(Instant::now())
    }

    fn expire_broadcasts_at(&mut self, now: Instant) -> Vec<SyncEvent> {
        let timeout = self.broadcast_config.acceptance_timeout;
        let mut events = Vec::new();
        for (txid, state) in &mut self.broadcasts {
            if state.status == BroadcastStatus::Pending
                && now.saturating_duration_since(state.created_at) >= timeout
            {
                state.status = BroadcastStatus::Uncertain;
                tracing::info!(
                    "Broadcast {} outcome uncertain: no acceptance signal within {:?}",
                    txid,
                    timeout
                );
                events.push(SyncEvent::TransactionBroadcastResult {
                    txid: *txid,
                    result: BroadcastResult::Uncertain,
                });
            }
        }
        events
    }

    /// Remove transactions from the mempool that have been confirmed in a block.
    ///
    /// Confirmation is definitive acceptance: pending or uncertain broadcasts
    /// for confirmed txids are promoted to accepted and dropped from tracking.
    pub(super) fn remove_confirmed(&mut self, txids: &[Txid]) -> Vec<SyncEvent> {
        self.seen_txids.retain(|_, t| t.elapsed() < SEEN_TXID_EXPIRY);
        let mut events = Vec::new();
        let mut removed = Vec::new();
        for txid in txids {
            if let Some(state) = self.broadcasts.remove(txid) {
                tracing::warn!(
                    "Broadcast {} confirmed after {:.1?} with no verified InstantSend lock since dispatch",
                    txid,
                    state.created_at.elapsed()
                );
                if matches!(state.status, BroadcastStatus::Pending | BroadcastStatus::Uncertain) {
                    events.push(SyncEvent::TransactionBroadcastResult {
                        txid: *txid,
                        result: BroadcastResult::Accepted {
                            relayed_by: state.announced_by.len(),
                        },
                    });
                }
            }
            if let Some(removed_tx) = self.transactions.remove(txid) {
                if removed_tx.transaction.has_stable_txid() {
                    self.record_seen(TxRequest::Tx(*txid), false);
                }
                removed.push(*txid);
            }
        }
        if !removed.is_empty() {
            self.progress.add_removed(removed.len() as u32);
            self.progress.set_tracked(self.transactions.len() as u32);
            tracing::debug!("Removed {} confirmed transactions from mempool", removed.len());
        }
        events
    }

    /// Mark a mempool transaction as InstantSend-locked and notify the wallet.
    ///
    /// If the transaction hasn't arrived yet, remembers the lock so it
    /// can be applied when the transaction is later received via `handle_tx`.
    ///
    /// An InstantSend lock is definitive acceptance: any pending or uncertain
    /// broadcast for the txid is promoted to accepted and dropped from tracking.
    pub(super) async fn process_instant_send(
        &mut self,
        instant_lock: InstantLock,
    ) -> Vec<SyncEvent> {
        let txid = instant_lock.txid;
        let mut events = Vec::new();
        if let Some(state) = self.broadcasts.remove(&txid) {
            tracing::info!(
                "Broadcast {} InstantSend-locked after {:.1?}",
                txid,
                state.created_at.elapsed()
            );
            if matches!(state.status, BroadcastStatus::Pending | BroadcastStatus::Uncertain) {
                events.push(SyncEvent::TransactionBroadcastResult {
                    txid,
                    result: BroadcastResult::Accepted {
                        relayed_by: state.announced_by.len(),
                    },
                });
            }
        }
        let instant_lock_opt = if let Some(tx) = self.transactions.get_mut(&txid) {
            tx.is_instant_send = true;
            tracing::debug!("Marked mempool tx {} as InstantSend-locked", txid);
            Some(instant_lock)
        } else if self.seen_recently(TxRequest::Tx(txid)) {
            tracing::debug!("Not parking the IS lock of irrelevant or confirmed tx {}", txid);
            None
        } else {
            if !self.pending_is_locks.contains_key(&txid)
                && self.pending_is_locks.len() >= MAX_PENDING_IS_LOCKS
            {
                let oldest = self
                    .pending_is_locks
                    .iter()
                    .min_by_key(|(_, (_, inserted_at))| *inserted_at)
                    .map(|(txid, _)| *txid);
                if let Some(evicted) = oldest {
                    self.pending_is_locks.remove(&evicted);
                    tracing::debug!(
                        "Pending IS locks at capacity ({}), evicted {} for {}",
                        MAX_PENDING_IS_LOCKS,
                        evicted,
                        txid
                    );
                }
            }
            self.pending_is_locks.insert(txid, (instant_lock, Instant::now()));
            tracing::debug!("IS lock arrived before tx {}, remembering for later", txid);
            None
        };
        if let Some(lock) = instant_lock_opt {
            let mut wallet = self.wallet.write().await;
            if let Some(tx) = self.transactions.get(&txid) {
                wallet.process_mempool_instant_send_lock(&tx.transaction, lock).await;
            }
        }
        events
    }

    /// Whether `key` was received within `SEEN_TXID_EXPIRY`.
    fn seen_recently(&self, key: TxRequest) -> bool {
        self.seen_txids.get(&key).is_some_and(|seen| seen.elapsed() < SEEN_TXID_EXPIRY)
    }

    /// Prune transactions and pending IS locks older than `timeout`.
    pub(super) fn prune_expired(&mut self, timeout: Duration) {
        let mut expired_txids = Vec::new();
        self.transactions.retain(|txid, tx| {
            if tx.is_expired(timeout) {
                expired_txids.push(*txid);
                false
            } else {
                true
            }
        });

        // Prune old broadcast tracking states
        if let Some(cutoff) = Instant::now().checked_sub(timeout) {
            self.broadcasts.retain(|txid, state| {
                if state.created_at > cutoff {
                    return true;
                }
                tracing::warn!(
                    "Broadcast {} dropped from tracking after {:.1?} with no verified InstantSend lock or block since dispatch",
                    txid,
                    state.created_at.elapsed()
                );
                false
            });
        }

        if !expired_txids.is_empty() {
            self.progress.add_removed(expired_txids.len() as u32);
            self.progress.set_tracked(self.transactions.len() as u32);
            tracing::debug!("Pruned {} expired mempool transactions", expired_txids.len());
            for txid in &expired_txids {
                self.pending_is_locks.remove(txid);
            }
        }

        // Prune pending IS locks whose transaction never arrived
        let before = self.pending_is_locks.len();
        self.pending_is_locks.retain(|_, (_, inserted_at)| inserted_at.elapsed() < timeout);
        let expired = before - self.pending_is_locks.len();
        if expired > 0 {
            tracing::debug!("Pruned {} expired pending IS locks", expired);
        }
    }

    /// Rebroadcast unconfirmed self-sent transactions.
    ///
    /// Each entry in `broadcasts` tracks when it was last sent. Entries whose
    /// last send was more than `REBROADCAST_INTERVAL` ago are resent:
    /// - `Pending`: targeted resend that keeps respecting the holdout set so
    ///   an acceptance echo remains possible. If every holdout peer has
    ///   disconnected, replacement holdouts are picked from peers that never
    ///   received the transaction.
    /// - `Accepted`/`Uncertain`: plain broadcast to all peers (the holdout no
    ///   longer matters; a late echo from a new peer can still upgrade
    ///   `Uncertain` to `Accepted`).
    pub(super) async fn rebroadcast_if_due(&mut self, network: &Arc<dyn NetworkManager>) {
        self.rebroadcast_if_due_at(network, Instant::now()).await
    }

    /// `now`-injected variant of [`Self::rebroadcast_if_due`]. Tests project `now`
    /// forward instead of subtracting from `Instant::now()`, which underflows on
    /// Windows when the QPC-based monotonic clock has a small value at boot.
    async fn rebroadcast_if_due_at(&mut self, network: &Arc<dyn NetworkManager>, now: Instant) {
        if self.broadcasts.is_empty() {
            return;
        }
        let connections = self.connections(network).await;
        let current_peers: Vec<_> = connections.keys().copied().collect();
        let mut count: usize = 0;
        for (txid, state) in &mut self.broadcasts {
            if current_peers.is_empty() {
                continue;
            }
            // A pending broadcast that never reached any peer (no peers were
            // connected at send time) is due immediately.
            let never_sent = state.status == BroadcastStatus::Pending && state.sent_to.is_empty();
            if !never_sent
                && now.saturating_duration_since(state.last_broadcast) < REBROADCAST_INTERVAL
            {
                continue;
            }
            if state.status == BroadcastStatus::Pending {
                // Re-pick the holdout from never-sent peers if all holdouts left.
                let holdout_alive = current_peers.iter().any(|p| state.holdout.contains(p));
                if !holdout_alive {
                    let needed = self.broadcast_config.holdout.count_for(current_peers.len());
                    let eligible: Vec<SocketAddr> = current_peers
                        .iter()
                        .filter(|p| !state.sent_to.contains(*p))
                        .copied()
                        .collect();
                    state
                        .holdout
                        .extend(eligible.into_iter().choose_multiple(&mut rand::rng(), needed));
                }
                let targets: Vec<SocketAddr> =
                    current_peers.iter().filter(|p| !state.holdout.contains(*p)).copied().collect();
                // No targets means every peer is a holdout: relay through everyone rather
                // than stall. `sent_to` must only record peers that actually took the tx,
                // since crediting one that got nothing retires the evidence for this broadcast.
                let targets = if targets.is_empty() {
                    current_peers.clone()
                } else {
                    targets
                };
                for peer in targets {
                    if network
                        .send_to(
                            &connections[&peer],
                            NetworkMessage::Tx(Box::new(state.transaction.clone())),
                        )
                        .await
                    {
                        state.sent_to.insert(peer);
                    }
                }
            } else {
                // Best-effort keep-alive for an already-resolved broadcast.
                if let Err(e) =
                    network.broadcast(NetworkMessage::Tx(Box::new(state.transaction.clone()))).await
                {
                    tracing::debug!("Keep-alive relay of {} reached no peer: {}", txid, e);
                }
            }
            tracing::debug!("Rebroadcast unconfirmed transaction {}", txid);
            state.last_broadcast = now;
            count += 1;
        }

        if count > 0 {
            tracing::info!("Rebroadcast {} unconfirmed transaction(s)", count);
        }
    }

    /// Register a newly connected peer (not yet activated).
    pub(super) fn handle_peer_connected(&mut self, peer: SocketAddr) {
        self.peers.entry(peer).or_insert(None);
    }

    async fn requeue(
        &mut self,
        keys: impl IntoIterator<Item = TxRequest>,
        network: &Arc<dyn NetworkManager>,
        refused: Option<&PeerRef>,
    ) -> usize {
        let live = self.connections(network).await;
        let candidates: Vec<(SocketAddr, PeerRef)> = self
            .peers
            .iter()
            .filter(|(_, q)| q.is_some())
            .filter_map(|(addr, _)| {
                let peer = live.get(addr)?;
                if refused.is_some_and(|r| r.conn() == peer.conn()) {
                    return None;
                }
                Some((*addr, peer.clone()))
            })
            .collect();
        let pick = |min_version: u32| -> Option<(SocketAddr, Arc<PeerRef>)> {
            let mut eligible: Vec<_> = candidates
                .iter()
                .filter(|(_, p)| p.protocol_version() >= min_version)
                .cloned()
                .collect();
            let first =
                eligible.iter().position(|(addr, _)| Some(*addr) == refused.map(PeerRef::addr));
            match first {
                Some(i) => Some(eligible.swap_remove(i)),
                None => eligible.into_iter().choose(&mut rand::rng()),
            }
            .map(|(addr, peer)| (addr, Arc::new(peer)))
        };
        let tx_target = pick(0);
        let unlock_target = pick(ASSET_UNLOCK_INV_VERSION);
        let mut dropped = 0;
        for key in keys {
            let target = match key {
                TxRequest::Tx(_) => &tx_target,
                TxRequest::AssetUnlock(_) => &unlock_target,
            };
            if let Some((addr, peer)) = target {
                if self.queued.insert((*addr, key)) {
                    if let Some(Some(queue)) = self.peers.get_mut(addr) {
                        queue.push_back((key, peer.clone()));
                    }
                }
            } else {
                dropped += 1;
            }
        }
        dropped
    }

    /// Removes a disconnected peer and drops the requests queued on it.
    /// Every peer queues what it announces, so another announcer still holds them.
    pub(super) fn handle_peer_disconnected(&mut self, peer: SocketAddr) {
        if let Some(Some(orphaned)) = self.peers.remove(&peer) {
            for (key, _) in orphaned {
                self.queued.remove(&(peer, key));
            }
        }
    }

    /// Clear all peer state, pending requests, and pending IS locks.
    pub(super) fn clear_pending(&mut self) {
        self.pending_requests.clear();
        self.request_timeouts.clear();
        self.peers.clear();
        self.queued.clear();
        self.pending_is_locks.clear();
    }

    /// Remove pending requests that have timed out without receiving a response.
    /// Timed-out requests are re-queued to any connected peer for retry, up to
    /// [`MAX_REQUEST_TIMEOUTS`].
    pub(super) async fn prune_pending_requests(&mut self, network: &Arc<dyn NetworkManager>) {
        let mut timed_out = Vec::new();
        self.pending_requests.retain(|key, requested_at| {
            if requested_at.elapsed() >= PENDING_REQUEST_TIMEOUT {
                timed_out.push(*key);
                false
            } else {
                true
            }
        });
        if timed_out.is_empty() {
            return;
        }
        self.request_timeouts.retain(|_, (_, last)| last.elapsed() < REQUEST_TIMEOUTS_EXPIRY);
        let expired = timed_out.len();
        timed_out.retain(|key| {
            let (count, last) = self.request_timeouts.entry(*key).or_insert((0, Instant::now()));
            *count += 1;
            *last = Instant::now();
            *count < MAX_REQUEST_TIMEOUTS
        });
        tracing::debug!(
            "Pruned {expired} timed-out pending requests, re-queuing {}",
            timed_out.len()
        );
        let dropped = self.requeue(timed_out, network, None).await;
        if dropped > 0 {
            tracing::warn!(
                "Dropped {dropped} timed-out mempool requests: no activated peer available"
            );
        }
    }
}

/// Core's `CheckTransaction` output-value range and sum checks (`MAX_MONEY`).
pub(crate) fn check_output_values(tx: &Transaction) -> Result<(), &'static str> {
    let mut total = 0u64;
    for output in &tx.output {
        if output.value > MAX_MONEY {
            return Err("bad-txns-vout-toolarge");
        }
        total += output.value;
        if total > MAX_MONEY {
            return Err("bad-txns-txouttotal-toolarge");
        }
    }
    Ok(())
}

impl<W: WalletInterface> fmt::Debug for MempoolManager<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let activated = self.peers.values().filter(|v| v.is_some()).count();
        f.debug_struct("MempoolManager")
            .field("progress", &self.progress)
            .field("strategy", &self.strategy)
            .field("broadcasts", &self.broadcasts.len())
            .field("pending_requests", &self.pending_requests.len())
            .field("peers", &self.peers.len())
            .field("activated_peers", &activated)
            .field("queued", &self.queued.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::thread;

    use super::*;
    use dashcore::network::message::NetworkMessage;
    use dashcore::{Address, BlockHash, Network, ScriptBuf, Transaction};
    use key_wallet::transaction_checking::TransactionContext;
    use key_wallet_manager::test_utils::MockWallet;

    use crate::sync::SyncState;
    use crate::test_utils::{test_asset_unlock_v2, test_socket_address, MockNetworkManager};

    fn dummy_instant_lock(txid: Txid) -> InstantLock {
        InstantLock {
            txid,
            ..InstantLock::default()
        }
    }

    fn rich_instant_lock(txid: Txid) -> InstantLock {
        InstantLock {
            txid,
            cyclehash: BlockHash::from_byte_array([0xab; 32]),
            ..InstantLock::default()
        }
    }

    fn queued_on(manager: &MempoolManager<MockWallet>, peer: SocketAddr, txid: Txid) -> bool {
        manager.peers[&peer].as_ref().unwrap().iter().any(|(id, _)| *id == TxRequest::Tx(txid))
    }

    fn is_queued(manager: &MempoolManager<MockWallet>, txid: &Txid) -> bool {
        manager.queued.iter().any(|(_, id)| *id == TxRequest::Tx(*txid))
    }

    fn create_test_manager(
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<MockNetworkManager>) {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();

        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            1000,
            0,
            BroadcastConfig::default(),
        );
        manager.progress.set_state(SyncState::Synced);

        (manager, requests, rx)
    }

    fn create_bloom_manager(
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<MockNetworkManager>) {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();

        let manager = MempoolManager::new(
            wallet,
            MempoolStrategy::BloomFilter,
            1000,
            0,
            BroadcastConfig::default(),
        );

        (manager, requests, rx)
    }

    #[tokio::test]
    async fn sends_use_the_selected_connection_across_address_reuse() {
        let (mut manager, network, mock) = create_bloom_manager();
        let addr = test_socket_address(1);
        let old = mock.peer(addr);
        let watched = Address::dummy(Network::Testnet, 1);
        manager.wallet.write().await.set_addresses(vec![watched]);
        manager.handle_peer_connected(addr);
        manager.activate_all_peers(&network).await.unwrap();
        let sent = mock.sent_on_messages();
        assert!(
            matches!(sent.as_slice(), [(a, NetworkMessage::FilterLoad(_)), (b, NetworkMessage::MemPool)]
            if a == &old && b == &old)
        );
        mock.clear_sent().await;
        manager.rebuild_filter(&network).await.unwrap();
        let sent = mock.sent_on_messages();
        assert!(
            matches!(sent.as_slice(), [(a, NetworkMessage::FilterClear), (b, NetworkMessage::FilterLoad(_)), (c, NetworkMessage::MemPool)]
            if [a, b, c] == [&old; 3])
        );

        let tx = test_transaction(50);
        let id = tx.txid();
        let inv = vec![Inventory::Transaction(id)];
        for i in 0..MAX_IN_FLIGHT {
            manager
                .pending_requests
                .insert(TxRequest::Tx(test_transaction(100 + i as u16).txid()), Instant::now());
        }
        let queued = test_transaction(51).txid();
        manager.handle_inv(&[Inventory::Transaction(queued)], &old, &network).await.unwrap();
        assert!(is_queued(&manager, &queued));
        mock.clear_sent().await;
        mock.set_connected(0);
        mock.set_connected(1);
        let live = mock.peer(addr);
        manager.pending_requests.clear();
        manager.send_queued(&network).await.unwrap();
        assert!(mock.sent_to_messages().await.is_empty(), "queued inv crossed a reconnect");
        assert!(is_queued(&manager, &queued), "a refused send must return to the queue");
        manager.handle_peer_disconnected(addr);
        manager.handle_peer_connected(addr);
        manager.strategy = MempoolStrategy::FetchAll;
        manager.activate_all_peers(&network).await.unwrap();
        assert_eq!(
            mock.sent_on_messages(),
            [(live.clone(), NetworkMessage::FilterClear), (live.clone(), NetworkMessage::MemPool)]
        );
        mock.clear_sent().await;
        manager.handle_inv(&inv, &old, &network).await.unwrap();
        assert!(mock.sent_to_messages().await.is_empty(), "old inv crossed a reconnect");
        manager.handle_inv(&inv, &live, &network).await.unwrap();
        manager.start_broadcast(&tx, &network).await;
        manager.rebroadcast_if_due_at(&network, Instant::now() + REBROADCAST_INTERVAL).await;
        let relay = NetworkMessage::Tx(Box::new(tx));
        assert_eq!(
            mock.sent_on_messages(),
            [
                (live.clone(), NetworkMessage::GetData(inv)),
                (live.clone(), relay.clone()),
                (live, relay)
            ]
        );
    }

    #[tokio::test]
    async fn refused_batch_is_requeued_on_the_live_connection() {
        let (mut manager, network, mock) = create_test_manager();
        let addr = test_socket_address(1);
        let old = Arc::new(mock.peer(addr));
        let ids = [test_transaction(51).txid(), test_transaction(52).txid()];
        manager
            .peers
            .insert(addr, Some(ids.iter().map(|id| (TxRequest::Tx(*id), old.clone())).collect()));
        mock.set_connected(0);
        mock.set_connected(1);

        manager.send_queued(&network).await.unwrap();
        assert!(manager.pending_requests.is_empty(), "refused txids still occupy in-flight slots");
        assert!(ids.iter().all(|id| is_queued(&manager, id)));
        assert!(mock.sent_on_messages().is_empty());

        manager.send_queued(&network).await.unwrap();
        let batch = ids.into_iter().map(Inventory::Transaction).collect();
        assert_eq!(mock.sent_on_messages(), [(mock.peer(addr), NetworkMessage::GetData(batch))]);
        assert!(ids.iter().all(|id| manager.pending_requests.contains_key(&TxRequest::Tx(*id))));
    }

    /// DEC-2594: a refused batch goes back to its announcer's live connection, not to another
    /// address's, whenever the announcer has one.
    #[tokio::test]
    async fn refused_batch_goes_back_to_its_announcer_first() {
        let (a, b) = (test_socket_address(1), test_socket_address(2));
        for _ in 0..64 {
            let (mut manager, network, mock) = create_test_manager();
            let id = test_transaction(51).txid();
            let old = Arc::new(mock.peer(a));
            manager.peers.insert(a, Some([(TxRequest::Tx(id), old)].into_iter().collect()));
            manager.peers.insert(b, Some(Default::default()));
            mock.set_connected(0);
            mock.set_connected(2);
            manager.send_queued(&network).await.unwrap();
            let queued = |addr| {
                manager.peers[&addr].as_ref().unwrap().iter().any(|(t, _)| *t == TxRequest::Tx(id))
            };
            assert!(queued(a) && !queued(b), "the batch left its announcer");
        }
    }

    /// R1 n-5: a send refused on the announcer's connection, still listed as live, goes to
    /// another address, not back to the connection that refused it.
    #[tokio::test]
    async fn a_refused_connection_is_not_given_its_batch_back() {
        let (a, b) = (test_socket_address(1), test_socket_address(2));
        for _ in 0..64 {
            let (mut manager, network, mock) = create_test_manager();
            let id = test_transaction(51).txid();
            let announcer = Arc::new(mock.peer(a));
            manager.peers.insert(a, Some([(TxRequest::Tx(id), announcer)].into_iter().collect()));
            manager.peers.insert(b, Some(Default::default()));
            mock.refuse_send_to(a, true);
            manager.send_queued(&network).await.unwrap();
            let queued = |addr| {
                manager.peers[&addr].as_ref().unwrap().iter().any(|(t, _)| *t == TxRequest::Tx(id))
            };
            assert!(queued(b) && !queued(a), "the batch went back to the refused connection");
        }
    }

    /// Keeps the message of every warning logged while it is the default subscriber.
    #[derive(Clone, Default)]
    struct Warnings(Arc<parking_lot::Mutex<Vec<String>>>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            *meta.level() == tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().push(message.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// R2 n-8: with one activated address, a batch its connection refuses is dropped, not
    /// requeued, and the warning names the refused connection's case and the count.
    #[tokio::test]
    async fn a_batch_refused_by_the_only_activated_connection_is_dropped() {
        let a = test_socket_address(1);
        let (mut manager, network, mock) = create_test_manager();
        let ids = [test_transaction(51).txid(), test_transaction(52).txid()];
        let announcer = Arc::new(mock.peer(a));
        let queue = ids.iter().map(|id| (TxRequest::Tx(*id), announcer.clone())).collect();
        manager.peers.insert(a, Some(queue));
        mock.refuse_send_to(a, true);

        let warnings = Warnings::default();
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let guard = tracing::subscriber::set_default(warnings.clone());
        manager.send_queued(&network).await.unwrap();
        drop(guard);

        assert!(manager.peers[&a].as_ref().unwrap().is_empty(), "the batch was requeued");
        assert!(manager.pending_requests.is_empty());
        assert!(mock.sent_to_messages().await.is_empty());
        let dropped = "Dropped 2 refused mempool requests: no other activated connection";
        assert_eq!(*warnings.0.lock(), [dropped]);
    }

    #[tokio::test]
    async fn test_activation_fetch_all() {
        let peer = test_socket_address(1);
        let (mut manager, requests, rx) = create_test_manager();
        manager.activate_peer(&rx.peer(peer), &requests).await.unwrap();

        // FetchAll activation sends filterclear then mempool to the chosen peer
        let sent = rx.sent_to_messages().await;
        assert!(matches!(&sent[0], (p, NetworkMessage::FilterClear) if *p == peer));
        assert!(matches!(&sent[1], (p, NetworkMessage::MemPool) if *p == peer));
        assert!(matches!(manager.peers.get(&peer), Some(Some(_))));
    }

    #[tokio::test]
    async fn test_activation_bloom_filter_skips_empty_wallet() {
        let (mut manager, requests, rx) = create_bloom_manager();
        manager.activate_peer(&rx.peer(test_socket_address(1)), &requests).await.unwrap();

        // No addresses in mock wallet, so only MemPool should be sent (no FilterLoad)
        let mut found_filter_load = false;
        for msg in rx.sent_to_messages().await {
            if matches!(msg, (_, NetworkMessage::FilterLoad(_))) {
                found_filter_load = true;
            }
        }
        assert!(!found_filter_load, "should not send FilterLoad for empty wallet");
    }

    #[tokio::test]
    async fn test_handle_inv_deduplication() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1u8; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // First call should add to pending
        let events = manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.pending_requests.contains_key(&TxRequest::Tx(txid)));

        // Second call with same txid should be filtered out
        let events = manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_requests.len(), 1);
    }

    #[tokio::test]
    async fn test_handle_inv_capacity_limit() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();

        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            2, // Very small capacity
            0,
            BroadcastConfig::default(),
        );
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        // Fill mempool to capacity
        for i in 0..2u32 {
            let tx = Transaction {
                version: 1,
                lock_time: i,
                input: vec![],
                output: vec![],
                special_transaction_payload: None,
            };
            let txid = tx.txid();
            manager.transactions.insert(
                txid,
                UnconfirmedTransaction::new(tx, Amount::from_sat(0), false, false, Vec::new(), 0),
            );
        }

        // New transactions should be filtered out
        let new_txid = Txid::from_byte_array([99u8; 32]);
        let inv = vec![Inventory::Transaction(new_txid)];
        let events = manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(events.is_empty());
        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(new_txid)));
    }

    #[tokio::test]
    async fn test_handle_inv_caps_each_peer_queue() {
        let (mut manager, requests, rx) = create_test_manager();
        let flooder = test_socket_address(1);
        let other = test_socket_address(2);
        manager.activate_peer(&rx.peer(flooder), &requests).await.unwrap();
        manager.activate_peer(&rx.peer(other), &requests).await.unwrap();

        let flood: Vec<Inventory> = (0..MAX_INV_SIZE as u32 + 1)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[0..4].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();
        manager.handle_inv(&flood, &rx.peer(flooder), &requests).await.unwrap();
        let flooder_queue = manager.peers[&flooder].as_ref().unwrap();
        assert_eq!(manager.pending_requests.len() + flooder_queue.len(), MAX_INV_SIZE);

        let txid = Txid::from_byte_array([0xff; 32]);
        manager
            .handle_inv(&[Inventory::Transaction(txid)], &rx.peer(other), &requests)
            .await
            .unwrap();
        assert!(queued_on(&manager, other, txid));
    }

    #[tokio::test]
    async fn test_announcement_behind_spam_is_requested() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.activate_peer(&rx.peer(peer), &requests).await.unwrap();

        let spam: Vec<Transaction> = (0..1000).map(test_transaction).collect();
        let inv: Vec<Inventory> = spam.iter().map(|tx| Inventory::Transaction(tx.txid())).collect();
        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        let payment = Inventory::Transaction(test_transaction(1000).txid());
        manager.handle_inv(&[payment], &rx.peer(peer), &requests).await.unwrap();

        for tx in spam {
            manager.handle_tx(tx, peer, &requests).await.unwrap();
            manager.send_queued(&requests).await.unwrap();
        }

        let requested =
            rx.sent_to_messages().await.into_iter().any(
                |(_, msg)| matches!(msg, NetworkMessage::GetData(inv) if inv.contains(&payment)),
            );
        assert!(requested, "the payment announced behind the spam was never requested");
    }

    #[tokio::test]
    async fn test_send_queued_takes_turns_between_peers() {
        // Without turns the first peer in `HashMap` order takes every slot, and that order
        // differs per map, so run several managers to catch it whichever peer comes first.
        for _ in 0..16 {
            let (mut manager, requests, rx) = create_test_manager();
            let flooder = test_socket_address(1);
            let payer = test_socket_address(2);
            manager.activate_peer(&rx.peer(flooder), &requests).await.unwrap();
            manager.activate_peer(&rx.peer(payer), &requests).await.unwrap();

            let spam: Vec<Transaction> = (0..1000).map(test_transaction).collect();
            let inv: Vec<Inventory> =
                spam.iter().map(|tx| Inventory::Transaction(tx.txid())).collect();
            manager.handle_inv(&inv, &rx.peer(flooder), &requests).await.unwrap();
            let payment = Inventory::Transaction(test_transaction(1000).txid());
            manager.handle_inv(&[payment], &rx.peer(payer), &requests).await.unwrap();

            for tx in spam.into_iter().take(2) {
                manager.handle_tx(tx, flooder, &requests).await.unwrap();
                manager.send_queued(&requests).await.unwrap();
            }

            let requested = rx.sent_to_messages().await.into_iter().any(|(p, msg)| {
                p == payer && matches!(msg, NetworkMessage::GetData(inv) if inv.contains(&payment))
            });
            assert!(requested, "the payment waited behind the flooder's queue");
        }
    }

    #[tokio::test]
    async fn test_prune_pending_requests_timeout() {
        let (mut manager, requests, _) = create_test_manager();
        let fresh_txid = Txid::from_byte_array([1; 32]);
        let stale_txid = Txid::from_byte_array([2; 32]);

        manager.pending_requests.insert(TxRequest::Tx(fresh_txid), Instant::now());
        manager.pending_requests.insert(
            TxRequest::Tx(stale_txid),
            Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1),
        );

        manager.prune_pending_requests(&requests).await;

        assert!(manager.pending_requests.contains_key(&TxRequest::Tx(fresh_txid)));
        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(stale_txid)));
    }

    #[tokio::test]
    async fn test_handle_tx_irrelevant() {
        let (mut manager, requests, _rx) = create_test_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        let events = manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
        // MockWallet returns is_relevant=false by default
        assert!(events.is_empty());
        assert_eq!(manager.progress.received(), 1);

        // Irrelevant tx should not be stored
        assert!(!manager.transactions.contains_key(&txid));
        assert_eq!(manager.progress.relevant(), 0);
    }

    #[tokio::test]
    async fn test_handle_inv_non_transaction_filtered() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let inv = vec![
            Inventory::Block(BlockHash::all_zeros()),
            Inventory::Transaction(Txid::from_byte_array([1u8; 32])),
        ];

        let events = manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(events.is_empty());
        // Only the transaction should be tracked, not the block
        assert_eq!(manager.pending_requests.len(), 1);
    }

    #[test]
    fn test_prune_expired() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let fresh_tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let fresh_txid = fresh_tx.txid();

        let expired_tx = Transaction {
            version: 1,
            lock_time: 99,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let expired_txid = expired_tx.txid();
        let test_timeout = Duration::from_secs(2);

        manager.transactions.insert(
            fresh_txid,
            UnconfirmedTransaction::new(fresh_tx, Amount::from_sat(0), false, false, Vec::new(), 0),
        );
        let mut expired_utx = UnconfirmedTransaction::new(
            expired_tx,
            Amount::from_sat(0),
            false,
            false,
            Vec::new(),
            0,
        );
        expired_utx.first_seen = Instant::now() - test_timeout - Duration::from_secs(1);
        manager.transactions.insert(expired_txid, expired_utx);

        manager.prune_expired(test_timeout);

        assert_eq!(manager.transactions.len(), 1);
        assert!(manager.transactions.contains_key(&fresh_txid));
        assert!(!manager.transactions.contains_key(&expired_txid));
        assert_eq!(manager.progress.removed(), 1);
    }

    /// Create a manager with BloomFilter strategy where the wallet reports
    /// mempool transactions as relevant. BloomFilter strategy skips local
    /// address pre-filtering, relying on the wallet for definitive checks.
    fn create_relevant_manager(
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<RwLock<MockWallet>>) {
        create_relevant_manager_with_capacity(1000)
    }

    fn create_relevant_manager_with_capacity(
        max_transactions: usize,
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<RwLock<MockWallet>>) {
        let mut mock = MockWallet::new();
        mock.set_mempool_relevant(true);
        let wallet = Arc::new(RwLock::new(mock));
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

        let manager = MempoolManager::new(
            wallet.clone(),
            MempoolStrategy::BloomFilter,
            max_transactions,
            0,
            BroadcastConfig::default(),
        );

        (manager, requests, wallet)
    }

    #[tokio::test]
    async fn test_handle_tx_relevant_stores_transaction() {
        let (mut manager, requests, _wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        let events = manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
        assert!(events.is_empty());

        // Verify transaction was stored
        assert!(manager.transactions.contains_key(&txid));
        assert_eq!(manager.progress.received(), 1);
        assert_eq!(manager.progress.relevant(), 1);
        assert_eq!(manager.progress.tracked(), 1);

        // Processing the same transaction again should be a no-op (dedup guard)
        let tx2 = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let events = manager.handle_tx(tx2, test_socket_address(1), &requests).await.unwrap();
        assert!(events.is_empty());

        assert_eq!(manager.transactions.len(), 1);
        // Progress counters should not have incremented
        assert_eq!(manager.progress.received(), 1);
        assert_eq!(manager.progress.relevant(), 1);
    }

    #[tokio::test]
    async fn test_handle_tx_local_records_send() {
        let (mut manager, requests, _wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 2,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        // Use the unspecified address to simulate a locally broadcast transaction
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        manager.handle_tx(tx, local_addr, &requests).await.unwrap();

        assert!(manager.transactions.contains_key(&txid));
        assert!(
            manager.broadcasts.contains_key(&txid),
            "locally dispatched transaction should be tracked as a broadcast"
        );
    }

    #[tokio::test]
    async fn test_handle_tx_remote_does_not_record_send() {
        let (mut manager, requests, _wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 3,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();

        assert!(manager.transactions.contains_key(&txid));
        assert!(
            !manager.broadcasts.contains_key(&txid),
            "peer-received transaction should not be tracked as a broadcast"
        );
    }

    #[tokio::test]
    async fn test_handle_tx_clears_pending_request() {
        let (mut manager, requests, _wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        // Simulate that we requested this transaction
        manager.pending_requests.insert(TxRequest::Tx(txid), Instant::now());
        assert!(manager.pending_requests.contains_key(&TxRequest::Tx(txid)));

        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
        // Pending request should be cleared regardless of relevance
        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(txid)));

        // Since the manager uses BloomFilter strategy (relevant mock), tx should be stored
        assert!(manager.transactions.contains_key(&txid));
    }

    fn create_bloom_manager_with_addresses(
        addresses: Vec<Address>,
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<MockNetworkManager>) {
        let mut mock = MockWallet::new();
        mock.set_addresses(addresses);
        let wallet = Arc::new(RwLock::new(mock));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();

        let manager = MempoolManager::new(
            wallet,
            MempoolStrategy::BloomFilter,
            1000,
            0,
            BroadcastConfig::default(),
        );

        (manager, requests, rx)
    }

    /// Create a test P2PKH address from a byte pattern.
    fn test_address(byte: u8) -> Address {
        // Build OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
        let mut script_bytes = vec![0x76, 0xa9, 0x14]; // OP_DUP OP_HASH160 PUSH20
        script_bytes.extend_from_slice(&[byte; 20]);
        script_bytes.push(0x88); // OP_EQUALVERIFY
        script_bytes.push(0xac); // OP_CHECKSIG
        let script = ScriptBuf::from(script_bytes);
        Address::from_script(&script, Network::Testnet).unwrap()
    }

    /// A wallet that watches one bare public key and nothing else has a filter with that key, and
    /// a new one once the wallet watches another.
    #[tokio::test]
    async fn a_script_without_an_address_loads_and_renews_the_filter() {
        let p2pk = |byte| ScriptBuf::from([&[33][..], &[byte; 33], &[0xac]].concat());
        let (mut manager, requests, rx) = create_bloom_manager_with_addresses(Vec::new());
        let set = |scripts| {
            let wallet = Arc::clone(&manager.wallet);
            async move { wallet.write().await.set_extra_scripts(scripts) }
        };
        set(vec![p2pk(2)]).await;
        let before = manager.wallet.read().await.monitor_hash();
        set(vec![p2pk(2), p2pk(3)]).await;
        assert_ne!(manager.wallet.read().await.monitor_hash(), before);

        manager.activate_peer(&rx.peer(test_socket_address(1)), &requests).await.unwrap();
        let sent = rx.sent_to_messages().await;
        let filter = sent.iter().find_map(|(_, message)| match message {
            NetworkMessage::FilterLoad(load) => Some(load.to_bloom_filter().unwrap()),
            _ => None,
        });
        let filter = filter.expect("the scripts alone need a filter");
        assert!(filter.contains(&[2; 33]) && filter.contains(&[3; 33]));
    }

    #[tokio::test]
    async fn test_bloom_filter_loaded_with_addresses() {
        let addr = test_address(0xab);

        let (mut manager, requests, rx) = create_bloom_manager_with_addresses(vec![addr]);
        manager.activate_peer(&rx.peer(test_socket_address(1)), &requests).await.unwrap();

        let mut found_filter_load = false;
        for msg in rx.sent_to_messages().await {
            if matches!(msg, (_, NetworkMessage::FilterLoad(_))) {
                found_filter_load = true;
            }
        }
        assert!(found_filter_load, "expected FilterLoad for wallet with addresses");
    }

    #[tokio::test]
    async fn test_mark_instant_send_emits_status_change() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 42,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();
        manager.broadcasts.insert(txid, TxBroadcastState::new(tx.clone(), Instant::now()));
        manager.transactions.insert(
            txid,
            UnconfirmedTransaction::new(tx, Amount::from_sat(0), false, false, Vec::new(), 0),
        );

        let events = manager.process_instant_send(dummy_instant_lock(txid)).await;

        // Verify IS flag, broadcast promotion, and tracking cleanup
        assert!(manager.transactions.get(&txid).unwrap().is_instant_send);
        assert!(
            !manager.broadcasts.contains_key(&txid),
            "IS-locked transaction should no longer be tracked as a broadcast"
        );
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::TransactionBroadcastResult {
                result: BroadcastResult::Accepted { .. },
                ..
            }]
        ));

        let wallet = manager.wallet.read().await;
        let status_changes = wallet.status_changes();
        let changes = status_changes.lock().await;
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].0, txid);
        assert!(matches!(changes[0].1, TransactionContext::InstantSend(_)));
        let locks = wallet.processed_instant_locks.lock().await;
        assert_eq!(locks.len(), 1, "custom wallets receive the tracked lock once");
        assert_eq!(locks[0], (txid, Some(dummy_instant_lock(txid))));
    }

    #[tokio::test]
    async fn test_mark_instant_send_stores_pending_for_unknown() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let unknown_txid = Txid::from_byte_array([0xbb; 32]);
        manager.process_instant_send(dummy_instant_lock(unknown_txid)).await;

        // No immediate wallet notification
        let wallet = manager.wallet.read().await;
        let status_changes = wallet.status_changes();
        let changes = status_changes.lock().await;
        assert!(changes.is_empty());

        // But the txid is remembered for when the transaction arrives
        assert!(manager.pending_is_locks.contains_key(&unknown_txid));
    }

    #[tokio::test]
    async fn test_in_flight_limit() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        // Send 200 INVs — only MAX_IN_FLIGHT should go to pending, rest queued
        let inv: Vec<Inventory> = (0..200u16)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[0..2].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();

        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            100
        );
    }

    #[tokio::test]
    async fn test_send_queued_drains_after_response() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        // Fill with 150 INVs
        let inv: Vec<Inventory> = (0..150u16)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[0..2].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();

        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            50
        );

        // Simulate receiving 10 responses (freeing 10 slots)
        let pending_txids: Vec<TxRequest> =
            manager.pending_requests.keys().take(10).copied().collect();
        for txid in &pending_txids {
            manager.pending_requests.remove(txid);
        }
        assert_eq!(manager.pending_requests.len(), 90);

        // send_queued should fill the freed slots
        manager.send_queued(&requests).await.unwrap();
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            40
        );
    }

    #[tokio::test]
    async fn test_send_queued_skips_already_received() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);

        // Create a real transaction and get its actual txid
        let tx = Transaction {
            version: 1,
            lock_time: 0xaa,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        // Enqueue the txid on an activated peer
        manager
            .peers
            .insert(peer, Some(VecDeque::from([(TxRequest::Tx(txid), Arc::new(rx.peer(peer)))])));

        // Simulate the transaction arriving before send
        manager.transactions.insert(
            txid,
            UnconfirmedTransaction::new(tx, Amount::from_sat(0), false, false, Vec::new(), 0),
        );

        manager.send_queued(&requests).await.unwrap();
        // Txid should have been skipped, not added to pending
        assert!(manager.pending_requests.is_empty());
        assert!(manager.peers.values().filter_map(|v| v.as_ref()).all(|q| q.is_empty()));
    }

    #[test]
    fn test_clear_pending_clears_queue() {
        let (mut manager, _requests, rx) = create_test_manager();

        manager
            .pending_requests
            .insert(TxRequest::Tx(Txid::from_byte_array([1; 32])), Instant::now());
        manager.peers.insert(
            test_socket_address(1),
            Some(VecDeque::from([(
                TxRequest::Tx(Txid::from_byte_array([2; 32])),
                Arc::new(rx.peer(test_socket_address(1))),
            )])),
        );
        let txid3 = Txid::from_byte_array([3; 32]);
        manager.pending_is_locks.insert(txid3, (dummy_instant_lock(txid3), Instant::now()));

        manager.clear_pending();

        assert!(manager.pending_requests.is_empty());
        assert!(manager.peers.is_empty());
        assert!(manager.pending_is_locks.is_empty());
    }

    #[tokio::test]
    async fn test_send_queued_noop_at_capacity() {
        let (mut manager, requests, rx) = create_test_manager();

        // Fill pending to MAX_IN_FLIGHT
        for i in 0..MAX_IN_FLIGHT as u16 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            manager
                .pending_requests
                .insert(TxRequest::Tx(Txid::from_byte_array(bytes)), Instant::now());
        }

        // Add something to the queue on an activated peer
        manager.peers.insert(
            test_socket_address(1),
            Some(VecDeque::from([(
                TxRequest::Tx(Txid::from_byte_array([0xff; 32])),
                Arc::new(rx.peer(test_socket_address(1))),
            )])),
        );

        manager.send_queued(&requests).await.unwrap();
        // Queue should remain unchanged (one peer with one txid)
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            1
        );
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
    }

    #[tokio::test]
    async fn test_instant_send_before_transaction() {
        let (mut manager, requests, wallet) = create_relevant_manager();

        // Spam first: each irrelevant transaction, then its lock, which is not parked.
        wallet.write().await.set_mempool_relevant(false);
        for i in 0..MAX_PENDING_IS_LOCKS as u32 {
            let spam = Transaction {
                lock_time: i,
                ..test_transaction(2)
            };
            let spam_txid = spam.txid();
            manager.handle_tx(spam, test_socket_address(1), &requests).await.unwrap();
            manager.process_instant_send(dummy_instant_lock(spam_txid)).await;
        }
        assert!(manager.pending_is_locks.is_empty());
        wallet.write().await.set_mempool_relevant(true);

        let tx = Transaction {
            version: 1,
            lock_time: 77,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        // IS lock arrives before the transaction (with a distinct cyclehash)
        manager.process_instant_send(rich_instant_lock(txid)).await;
        assert!(manager.pending_is_locks.contains_key(&txid));

        // Transaction arrives
        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();

        // Pending IS lock consumed
        assert!(manager.pending_is_locks.is_empty());

        // Transaction stored with IS flag set
        assert!(manager.transactions.get(&txid).unwrap().is_instant_send);

        // Wallet received the IS lock payload with the correct cyclehash
        let w = wallet.read().await;
        let locks = w.processed_instant_locks.lock().await;
        let received = locks.iter().find(|(id, lock)| {
            *id == txid
                && lock
                    .as_ref()
                    .is_some_and(|l| l.cyclehash == BlockHash::from_byte_array([0xab; 32]))
        });
        assert!(received.is_some(), "wallet should have received rich IS lock with cyclehash 0xab");
    }

    #[tokio::test]
    async fn test_instant_send_before_irrelevant_transaction() {
        let (mut manager, requests, _rx) = create_test_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 88,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        // IS lock arrives before the transaction
        manager.process_instant_send(dummy_instant_lock(txid)).await;
        assert!(manager.pending_is_locks.contains_key(&txid));

        // Transaction arrives but wallet says it's not relevant
        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();

        // Pending IS lock cleaned up (no leak)
        assert!(manager.pending_is_locks.is_empty());

        // Irrelevant tx should not be stored
        assert!(!manager.transactions.contains_key(&txid));
    }

    #[tokio::test]
    async fn test_pending_is_locks_capacity_limit() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let txid_for = |i: u32| {
            Transaction {
                lock_time: i,
                ..test_transaction(3)
            }
            .txid()
        };
        manager.process_instant_send(dummy_instant_lock(txid_for(0))).await;
        thread::sleep(Duration::from_millis(2));
        for i in 1..MAX_PENDING_IS_LOCKS as u32 {
            manager.process_instant_send(dummy_instant_lock(txid_for(i))).await;
        }
        assert_eq!(manager.pending_is_locks.len(), MAX_PENDING_IS_LOCKS);

        // A lock delivered again for a parked txid evicts nothing.
        manager.process_instant_send(dummy_instant_lock(txid_for(1))).await;
        assert!(manager.pending_is_locks.contains_key(&txid_for(0)));
        assert_eq!(manager.pending_is_locks.len(), MAX_PENDING_IS_LOCKS);

        // A new lock evicts the oldest one.
        let overflow_txid = txid_for(MAX_PENDING_IS_LOCKS as u32);
        manager.process_instant_send(dummy_instant_lock(overflow_txid)).await;
        assert!(manager.pending_is_locks.contains_key(&overflow_txid));
        assert!(!manager.pending_is_locks.contains_key(&txid_for(0)));
        assert_eq!(manager.pending_is_locks.len(), MAX_PENDING_IS_LOCKS);
    }

    #[test]
    fn test_prune_expired_removes_is_lock_for_expired_tx() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        let test_timeout = Duration::from_secs(2);

        // Add the tx with a timestamp in the past so it expires
        let mut utx =
            UnconfirmedTransaction::new(tx, Amount::from_sat(0), false, false, Vec::new(), 0);
        utx.first_seen = Instant::now() - test_timeout - Duration::from_secs(1);
        manager.transactions.insert(txid, utx);

        // Also store a pending IS lock for this txid and an unrelated one
        let unrelated_txid = Txid::from_byte_array([0xdd; 32]);
        manager.pending_is_locks.insert(txid, (dummy_instant_lock(txid), Instant::now()));
        manager
            .pending_is_locks
            .insert(unrelated_txid, (dummy_instant_lock(unrelated_txid), Instant::now()));

        manager.prune_expired(test_timeout);

        // The expired tx's IS lock should be removed
        assert!(
            !manager.pending_is_locks.contains_key(&txid),
            "IS lock for expired tx should be removed"
        );
        // The unrelated IS lock should be preserved
        assert!(
            manager.pending_is_locks.contains_key(&unrelated_txid),
            "IS lock for non-expired tx should be preserved"
        );
    }

    #[test]
    fn test_prune_expired_removes_stale_pending_is_locks() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let test_timeout = Duration::from_secs(2);

        // Insert a pending IS lock that is older than the test timeout
        let stale_txid = Txid::from_byte_array([0xaa; 32]);
        manager.pending_is_locks.insert(
            stale_txid,
            (
                dummy_instant_lock(stale_txid),
                Instant::now() - test_timeout - Duration::from_secs(1),
            ),
        );

        // Insert a fresh pending IS lock
        let fresh_txid = Txid::from_byte_array([0xbb; 32]);
        manager
            .pending_is_locks
            .insert(fresh_txid, (dummy_instant_lock(fresh_txid), Instant::now()));

        manager.prune_expired(test_timeout);

        assert!(
            !manager.pending_is_locks.contains_key(&stale_txid),
            "stale pending IS lock should be pruned"
        );
        assert!(
            manager.pending_is_locks.contains_key(&fresh_txid),
            "fresh pending IS lock should be preserved"
        );
    }

    #[tokio::test]
    async fn test_handle_inv_dedup_against_queue() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        // Fill pending to capacity so items go to queue
        for i in 0..MAX_IN_FLIGHT as u16 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            manager
                .pending_requests
                .insert(TxRequest::Tx(Txid::from_byte_array(bytes)), Instant::now());
        }

        let txid = Txid::from_byte_array([0xff; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // First call enqueues
        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            1
        );

        // Second call with same txid should be deduped
        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            1
        );
    }

    #[tokio::test]
    async fn test_handle_tx_relevant_populates_wallet_effect_fields() {
        let (mut manager, requests, wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        let addr: Address =
            "yWdXnYxGbouNoo8yMvcbZmZ3Gdp6BpySxL".parse::<Address<_>>().unwrap().assume_checked();
        {
            let mut w = wallet.write().await;
            w.set_mempool_net_amount(50000);
            w.set_mempool_addresses(vec![addr.clone()]);
        }

        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();

        let stored = manager.transactions.get(&txid).unwrap();
        assert_eq!(stored.net_amount, 50000);
        assert!(!stored.is_outgoing);
        assert!(!stored.is_instant_send);
        assert_eq!(stored.addresses.len(), 1);
        assert_eq!(stored.addresses[0].to_string(), "yWdXnYxGbouNoo8yMvcbZmZ3Gdp6BpySxL");
    }

    #[tokio::test]
    async fn test_handle_tx_outgoing_transaction() {
        let (mut manager, requests, wallet) = create_relevant_manager();

        let tx = Transaction {
            version: 1,
            lock_time: 123,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        };
        let txid = tx.txid();

        {
            let mut w = wallet.write().await;
            w.set_mempool_net_amount(-30000);
        }

        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();

        let stored = manager.transactions.get(&txid).unwrap();
        assert_eq!(stored.net_amount, -30000);
        assert!(stored.is_outgoing);
        assert!(!stored.is_instant_send);
        assert!(stored.addresses.is_empty());
    }

    #[test]
    fn test_peer_connected_creates_entry() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);

        assert!(!manager.peers.contains_key(&peer));
        manager.handle_peer_connected(peer);
        assert!(manager.peers.contains_key(&peer));
        assert!(manager.peers[&peer].is_none());
    }

    #[tokio::test]
    async fn test_peer_disconnected_drops_its_queue() {
        let (mut manager, requests, rx) = create_test_manager();
        let leaving = test_socket_address(1);
        let staying = test_socket_address(2);
        manager.activate_peer(&rx.peer(leaving), &requests).await.unwrap();
        manager.activate_peer(&rx.peer(staying), &requests).await.unwrap();
        let announced: Vec<Inventory> = (0..MAX_IN_FLIGHT as u32 + 1)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[0..4].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();
        manager.handle_inv(&announced, &rx.peer(leaving), &requests).await.unwrap();
        manager
            .handle_inv(&announced[MAX_IN_FLIGHT..], &rx.peer(staying), &requests)
            .await
            .unwrap();
        let Inventory::Transaction(queued) = announced[MAX_IN_FLIGHT] else {
            unreachable!()
        };
        assert!(queued_on(&manager, leaving, queued));

        manager.handle_peer_disconnected(leaving);

        assert!(!manager.peers.contains_key(&leaving));
        assert!(queued_on(&manager, staying, queued));
    }

    #[test]
    fn test_peer_disconnected_no_peers_drops_queue() {
        let (mut manager, _requests, rx) = create_test_manager();
        let peer = test_socket_address(1);

        manager.peers.insert(
            peer,
            Some(VecDeque::from([(
                TxRequest::Tx(Txid::from_byte_array([1; 32])),
                Arc::new(rx.peer(peer)),
            )])),
        );

        manager.handle_peer_disconnected(peer);

        assert!(manager.peers.is_empty());
    }

    #[tokio::test]
    async fn test_prune_pending_requeues_to_activated_peer() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1; 32]);
        manager.pending_requests.insert(
            TxRequest::Tx(txid),
            Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1),
        );

        manager.prune_pending_requests(&requests).await;

        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(txid)));
        assert!(manager.peers[&peer]
            .as_ref()
            .unwrap()
            .contains(&(TxRequest::Tx(txid), Arc::new(rx.peer(peer)))));
    }

    /// A request no peer answers frees its slot after `MAX_REQUEST_TIMEOUTS` tries, and a new
    /// announcement is asked for again.
    #[tokio::test]
    async fn an_unanswered_request_is_dropped_after_its_last_try() {
        let (mut manager, requests, rx) = create_test_manager();
        let peers = [test_socket_address(1), test_socket_address(2)];
        activate_peers(&mut manager, &rx, &requests, &peers).await;
        let unlock = Inventory::AssetUnlock(Txid::from_byte_array([1; 32]));
        announce(&mut manager, &rx, &requests, peers[0], &[unlock]).await;
        for _ in 1..MAX_REQUEST_TIMEOUTS {
            assert_eq!(manager.pending_requests.len(), 1);
            expire_pending(&mut manager);
            manager.prune_pending_requests(&requests).await;
            manager.send_queued(&requests).await.unwrap();
        }
        assert_eq!(manager.pending_requests.len(), 1);
        expire_pending(&mut manager);
        manager.prune_pending_requests(&requests).await;
        manager.send_queued(&requests).await.unwrap();
        assert!(manager.pending_requests.is_empty());
        assert!(manager.queued.is_empty());

        // An announcer that was not asked yet, or announces it now, is asked once.
        for _ in 0..2 {
            announce(&mut manager, &rx, &requests, peers[1], &[unlock]).await;
            assert_eq!(manager.pending_requests.len(), 1);
            expire_pending(&mut manager);
            manager.prune_pending_requests(&requests).await;
            manager.send_queued(&requests).await.unwrap();
            assert!(manager.pending_requests.is_empty());
        }
    }

    /// Announcers whose copies wait behind full slots at the last timeout are asked, once.
    #[tokio::test]
    async fn a_queued_announcer_is_asked_after_the_last_timeout() {
        let (mut manager, requests, rx) = create_test_manager();
        let peers = [test_socket_address(1), test_socket_address(2)];
        activate_peers(&mut manager, &rx, &requests, &peers).await;
        for i in 0..MAX_IN_FLIGHT {
            let other = TxRequest::Tx(test_transaction(100 + i as u16).txid());
            manager.pending_requests.insert(other, Instant::now());
        }
        let hash = Txid::from_byte_array([1; 32]);
        let key = TxRequest::AssetUnlock(hash);
        for peer in peers {
            announce(&mut manager, &rx, &requests, peer, &[Inventory::AssetUnlock(hash)]).await;
        }
        assert_eq!(manager.queued.len(), 2);
        let past = Instant::now() - PENDING_REQUEST_TIMEOUT;
        manager.pending_requests.insert(key, past);
        manager.request_timeouts.insert(key, (MAX_REQUEST_TIMEOUTS - 1, past));
        manager.prune_pending_requests(&requests).await;
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT, "not dropped");

        manager.pending_requests.clear();
        manager.send_queued(&requests).await.unwrap();
        assert!(manager.pending_requests.contains_key(&key) && manager.queued.is_empty());
        expire_pending(&mut manager);
        manager.prune_pending_requests(&requests).await;
        manager.send_queued(&requests).await.unwrap();
        assert!(manager.pending_requests.is_empty() && manager.queued.is_empty());
    }

    #[tokio::test]
    async fn test_prune_pending_drops_when_no_peers() {
        let (mut manager, requests, _rx) = create_test_manager();

        let txid = Txid::from_byte_array([1; 32]);
        manager.pending_requests.insert(
            TxRequest::Tx(txid),
            Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1),
        );

        manager.prune_pending_requests(&requests).await;

        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(txid)));
        assert!(manager.peers.is_empty());
    }

    #[test]
    fn test_remove_confirmed_removes_txids() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let mut txids = Vec::new();
        for i in 0..3u32 {
            let tx = Transaction {
                version: 1,
                lock_time: i,
                input: vec![],
                output: vec![],
                special_transaction_payload: None,
            };
            let txid = tx.txid();
            txids.push(txid);
            if i < 2 {
                // Mark the first two as self-broadcasts
                manager.broadcasts.insert(txid, TxBroadcastState::new(tx.clone(), Instant::now()));
            }
            manager.transactions.insert(
                txid,
                UnconfirmedTransaction::new(tx, Amount::from_sat(0), false, false, Vec::new(), 0),
            );
        }
        assert_eq!(manager.transactions.len(), 3);

        // Remove 2 of the 3 transactions
        let events = manager.remove_confirmed(&txids[..2]);

        assert_eq!(manager.transactions.len(), 1);
        assert!(manager.transactions.contains_key(&txids[2]));
        assert!(!manager.broadcasts.contains_key(&txids[0]));
        assert!(!manager.broadcasts.contains_key(&txids[1]));
        // Both pending broadcasts were confirmed => promoted to accepted
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| matches!(
            e,
            SyncEvent::TransactionBroadcastResult {
                result: BroadcastResult::Accepted {
                    relayed_by: 0
                },
                ..
            }
        )));

        assert_eq!(manager.progress.removed(), 2);
        assert_eq!(manager.progress.tracked(), 1);
    }

    #[test]
    fn test_remove_confirmed_unknown_txids_noop() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let unknown = vec![Txid::from_byte_array([0xaa; 32]), Txid::from_byte_array([0xbb; 32])];

        manager.remove_confirmed(&unknown);

        assert!(manager.transactions.is_empty());
        assert_eq!(manager.progress.removed(), 0);
    }

    #[tokio::test]
    async fn test_rebuild_filter_clears_and_reloads() {
        let addr = test_address(0xab);
        let (mut manager, requests, rx) = create_bloom_manager_with_addresses(vec![addr]);
        let peer = test_socket_address(1);

        manager.activate_peer(&rx.peer(peer), &requests).await.unwrap();

        // Drain activation messages
        rx.clear_sent().await;

        manager.rebuild_filter(&requests).await.unwrap();

        // Verify message sequence: FilterClear, FilterLoad, MemPool
        let sent = rx.sent_to_messages().await;
        assert!(matches!(sent[0], (_, NetworkMessage::FilterClear)));
        assert!(matches!(sent[1], (_, NetworkMessage::FilterLoad(_))));
        assert!(matches!(sent[2], (_, NetworkMessage::MemPool)));
    }

    #[tokio::test]
    async fn test_rebuild_filter_no_activated_peers_noop() {
        let (mut manager, requests, rx) = create_bloom_manager();
        // No activation, so no activated peers
        assert!(manager.peers.values().all(|v| v.is_none()));

        manager.rebuild_filter(&requests).await.unwrap();
        assert!(rx.sent_to_messages().await.is_empty());
    }

    #[tokio::test]
    async fn test_seen_txids_deduplication_window() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1u8; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // A fresh seen_txids entry should cause handle_inv to skip the txid
        manager.seen_txids.insert(TxRequest::Tx(txid), Instant::now());
        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(manager.pending_requests.is_empty(), "seen txid should be skipped");

        // An expired entry should allow the txid to be accepted again
        manager.seen_txids.insert(
            TxRequest::Tx(txid),
            Instant::now() - SEEN_TXID_EXPIRY - Duration::from_secs(1),
        );
        manager.handle_inv(&inv, &rx.peer(peer), &requests).await.unwrap();
        assert!(
            manager.pending_requests.contains_key(&TxRequest::Tx(txid)),
            "expired seen txid should be accepted"
        );
    }

    #[tokio::test]
    async fn test_broadcast_seeds_acceptance_from_earlier_instant_lock() {
        let (mut manager, requests, _rx) = create_test_manager();
        let tx = test_transaction(40);
        let txid = tx.txid();

        // The same signed transaction reached the network by another route first (a BIP70
        // merchant broadcasting the bytes it was just paid with), so its InstantSend lock
        // arrives before this node dispatches its own copy.
        manager.process_instant_send(dummy_instant_lock(txid)).await;
        assert!(manager.pending_is_locks.contains_key(&txid));

        let events = manager.start_broadcast(&tx, &requests).await;

        assert!(
            matches!(
                events.as_slice(),
                [SyncEvent::TransactionBroadcastResult {
                    txid: seen,
                    result: BroadcastResult::Accepted { relayed_by: 0 },
                }] if *seen == txid
            ),
            "a lock that preceded the broadcast still proves acceptance, got {:?}",
            events
        );
        assert_eq!(
            manager.broadcasts.get(&txid).map(|state| state.status),
            Some(BroadcastStatus::Accepted)
        );
    }

    #[tokio::test]
    async fn test_broadcast_seeds_acceptance_from_peer_relay() {
        let (mut manager, requests, _rx) = create_test_manager();
        let tx = test_transaction(41);
        let txid = tx.txid();

        // A peer relayed the transaction to us before we broadcast it — the same proof of
        // propagation the echo threshold waits for, and one no later echo can repeat.
        manager.transactions.insert(
            txid,
            UnconfirmedTransaction::new(tx.clone(), Amount::ZERO, false, false, vec![], 0),
        );

        let events = manager.start_broadcast(&tx, &requests).await;

        assert!(
            matches!(
                events.as_slice(),
                [SyncEvent::TransactionBroadcastResult {
                    result: BroadcastResult::Accepted {
                        relayed_by: 0
                    },
                    ..
                }]
            ),
            "a peer relay that preceded the broadcast still proves acceptance, got {:?}",
            events
        );
    }

    #[tokio::test]
    async fn test_broadcast_seeds_acceptance_from_irrelevant_peer_relay() {
        let (mut manager, requests, _rx) = create_test_manager();
        let tx = test_transaction(44);
        let txid = tx.txid();

        // A peer relayed the transaction and the wallet found it irrelevant, so it never entered
        // `transactions` — but the network demonstrably has it.
        manager.handle_tx(tx.clone(), test_socket_address(1), &requests).await.unwrap();
        assert!(!manager.transactions.contains_key(&txid));
        assert!(manager.seen_txids.contains_key(&TxRequest::Tx(txid)));

        let events = manager.start_broadcast(&tx, &requests).await;

        assert!(
            matches!(
                events.as_slice(),
                [SyncEvent::TransactionBroadcastResult {
                    result: BroadcastResult::Accepted {
                        relayed_by: 0
                    },
                    ..
                }]
            ),
            "relay is relay even when the wallet ignored the transaction, got {:?}",
            events
        );
    }

    #[tokio::test]
    async fn test_broadcast_without_prior_evidence_stays_pending() {
        let (mut manager, requests, _rx) = create_test_manager();
        let tx = test_transaction(42);
        let txid = tx.txid();

        let events = manager.start_broadcast(&tx, &requests).await;

        assert!(events.is_empty(), "nothing is known yet, got {:?}", events);
        assert_eq!(
            manager.broadcasts.get(&txid).map(|state| state.status),
            Some(BroadcastStatus::Pending)
        );
    }

    #[tokio::test]
    async fn test_handle_tx_reports_acceptance_proven_before_dispatch() {
        let (mut manager, requests, _rx) = create_test_manager();
        let tx = test_transaction(43);
        let txid = tx.txid();

        manager.process_instant_send(dummy_instant_lock(txid)).await;

        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let events = manager.handle_tx(tx, local_addr, &requests).await.unwrap();

        assert!(
            events.iter().any(|event| matches!(
                event,
                SyncEvent::TransactionBroadcastResult {
                    txid: seen,
                    result: BroadcastResult::Accepted { .. },
                } if *seen == txid
            )),
            "handle_tx must forward the verdict, otherwise the waiter never sees it: {:?}",
            events
        );
    }

    #[tokio::test]
    async fn test_handle_tx_drops_peer_tx_when_full() {
        let (mut manager, requests, wallet) = create_relevant_manager_with_capacity(1);
        manager.handle_peer_connected(test_socket_address(1));
        let processed = wallet.read().await.processed_transactions();

        manager.handle_tx(test_transaction(1), test_socket_address(1), &requests).await.unwrap();
        let dropped = test_transaction(2).txid();
        manager.handle_tx(test_transaction(2), test_socket_address(1), &requests).await.unwrap();
        assert_eq!(manager.transactions.len(), 1);
        assert!(!manager.transactions.contains_key(&dropped));
        assert!(!processed.lock().await.contains(&dropped));
        assert!(manager.seen_txids.contains_key(&TxRequest::Tx(dropped)));

        let local = test_transaction(3).txid();
        manager.handle_tx(test_transaction(3), LOCAL_SENTINEL, &requests).await.unwrap();
        assert!(manager.transactions.contains_key(&local));
        assert_eq!(manager.broadcasts[&local].sent_to.len(), 1);
    }

    #[tokio::test]
    async fn test_seen_txids_keeps_newest_within_bound() {
        let (mut manager, requests, _rx) = create_test_manager();
        manager.max_seen_txids = 3;

        for version in 0..10 {
            manager
                .handle_tx(test_transaction(version), test_socket_address(1), &requests)
                .await
                .unwrap();
            assert!(manager.seen_txids.len() <= 3);
        }

        let newest: HashSet<TxRequest> =
            (7..10).map(|v| TxRequest::Tx(test_transaction(v).txid())).collect();
        assert_eq!(manager.seen_txids.keys().copied().collect::<HashSet<_>>(), newest);
    }

    #[tokio::test]
    async fn test_seen_txids_bound_covers_transactions_dropped_for_their_outputs() {
        let (mut manager, requests, _rx) = create_test_manager();
        manager.max_seen_txids = 4;
        let peer = test_socket_address(1);
        let spk = ScriptBuf::new();
        let oversupply = |n| tx_paying(&spk, n, &[MAX_MONEY + 1]);

        for n in 0..6 {
            manager.handle_tx(oversupply(n), peer, &requests).await.unwrap();
            assert!(manager.seen_txids.len() <= 4);
        }

        let good = test_transaction(1);
        let good_txid = good.txid();
        manager.handle_tx(good, peer, &requests).await.unwrap();
        for n in 6..9 {
            manager.handle_tx(oversupply(n), peer, &requests).await.unwrap();
            assert!(manager.seen_txids.len() <= 4);
            assert!(manager.seen_txids.contains_key(&TxRequest::Tx(good_txid)));
        }
        manager.handle_tx(oversupply(9), peer, &requests).await.unwrap();
        let newest: HashSet<TxRequest> =
            (6..10).map(|n| TxRequest::Tx(oversupply(n).txid())).collect();
        assert_eq!(manager.seen_txids.keys().copied().collect::<HashSet<_>>(), newest);
    }

    #[test]
    fn test_seen_txids_drops_expired_before_oldest() {
        let (mut manager, _requests, _rx) = create_test_manager();
        manager.max_seen_txids = 3;
        let [a, b, c, d, e, f, g] =
            [1, 2, 3, 4, 5, 6, 7].map(|v| TxRequest::Tx(test_transaction(v).txid()));
        let t0 = Instant::now();
        let later = t0 + SEEN_TXID_EXPIRY;

        manager.record_seen_at(a, false, t0);
        manager.record_seen_at(b, false, t0 + Duration::from_secs(1));
        manager.record_seen_at(c, false, later);
        assert!(!manager.seen_txids.contains_key(&a));
        assert!(manager.seen_txids.contains_key(&b));

        manager.record_seen_at(d, false, later + Duration::from_secs(1));
        manager.record_seen_at(e, false, later + Duration::from_secs(2));
        assert_eq!(manager.seen_txids.keys().copied().collect::<HashSet<_>>(), [c, d, e].into());

        for i in 0..100 {
            manager.record_seen_at(e, false, later + Duration::from_millis(2000 + i));
        }
        assert!(manager.seen_order.len() <= 6);

        let last = later + Duration::from_secs(3);
        manager.record_seen_at(f, true, last);
        assert_eq!(manager.seen_txids.len(), 4);
        manager.record_seen_at(g, false, last + Duration::from_secs(1));
        assert_eq!(manager.seen_txids.keys().copied().collect::<HashSet<_>>(), [e, f, g].into());
    }

    #[tokio::test]
    async fn test_early_lock_survives_burst_of_locked_irrelevant_txs() {
        let (mut manager, requests, _rx) = create_test_manager();
        manager.max_seen_txids = 8;
        let payment = test_transaction(u16::MAX);
        let payment_txid = payment.txid();
        manager.process_instant_send(rich_instant_lock(payment_txid)).await;

        for version in 0..(MAX_PENDING_IS_LOCKS + manager.max_seen_txids) as u16 {
            let tx = test_transaction(version);
            let txid = tx.txid();
            manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
            manager.process_instant_send(dummy_instant_lock(txid)).await;
        }
        assert_eq!(manager.pending_is_locks.len(), 1);

        manager.wallet.write().await.set_mempool_relevant(true);
        manager.handle_tx(payment, test_socket_address(1), &requests).await.unwrap();
        assert!(manager.transactions[&payment_txid].is_instant_send);
    }

    #[tokio::test]
    async fn test_early_lock_survives_burst_while_mempool_full() {
        let (mut manager, requests, _wallet) = create_relevant_manager_with_capacity(1);
        manager.max_seen_txids = 8;
        let payment = test_transaction(u16::MAX);
        let payment_txid = payment.txid();
        manager.process_instant_send(rich_instant_lock(payment_txid)).await;
        let filler = test_transaction(u16::MAX - 1);
        let filler_txid = filler.txid();
        manager.handle_tx(filler, test_socket_address(1), &requests).await.unwrap();
        assert!(manager.transactions.contains_key(&filler_txid));

        for version in 0..(MAX_PENDING_IS_LOCKS + manager.max_seen_txids) as u16 {
            let tx = test_transaction(version);
            let txid = tx.txid();
            manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
            manager.process_instant_send(dummy_instant_lock(txid)).await;
        }
        assert_eq!(manager.pending_is_locks.len(), 1);

        manager.remove_confirmed(&[filler_txid]);
        manager.handle_tx(payment, test_socket_address(1), &requests).await.unwrap();
        assert!(manager.transactions[&payment_txid].is_instant_send);
    }

    fn test_transaction(version: u16) -> Transaction {
        Transaction {
            version,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: None,
        }
    }

    #[tokio::test]
    async fn test_rebroadcast_sends_old_pending_broadcasts() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let tx = test_transaction(10);
        let txid = tx.txid();

        let t0 = Instant::now();
        let later = t0 + REBROADCAST_INTERVAL + Duration::from_secs(1);

        let mut state = TxBroadcastState::new(tx, t0);
        state.sent_to.insert(peer);
        manager.broadcasts.insert(txid, state);

        manager.rebroadcast_if_due_at(&requests, later).await;

        // Pending entries are resent via targeted sends (respecting the holdout)
        let msg = rx.sent_to_messages().await.pop().expect("expected a rebroadcast message");
        assert!(
            matches!(msg, (p, NetworkMessage::Tx(_)) if p == peer),
            "expected send_to(Tx), got {:?}",
            msg
        );

        // Timestamp should be reset to `later`, so a second call at the same instant
        // must not rebroadcast.
        rx.clear_sent().await;
        manager.rebroadcast_if_due_at(&requests, later).await;
        assert!(
            rx.sent_to_messages().await.is_empty(),
            "should not rebroadcast immediately after reset"
        );
    }

    #[tokio::test]
    async fn test_rebroadcast_uncertain_uses_full_broadcast() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let tx = test_transaction(12);
        let txid = tx.txid();

        let t0 = Instant::now();
        let later = t0 + REBROADCAST_INTERVAL + Duration::from_secs(1);

        let mut state = TxBroadcastState::new(tx, t0);
        state.sent_to.insert(peer);
        state.status = BroadcastStatus::Uncertain;
        manager.broadcasts.insert(txid, state);

        manager.rebroadcast_if_due_at(&requests, later).await;

        let msg = rx.broadcast_messages().await.pop().expect("expected a rebroadcast message");
        assert!(matches!(msg, NetworkMessage::Tx(_)), "expected broadcast(Tx), got {:?}", msg);
    }

    #[tokio::test]
    async fn test_rebroadcast_skips_recent_transactions() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let tx = test_transaction(11);
        let txid = tx.txid();

        // Add a broadcast that was just sent (within the rebroadcast interval)
        let mut state = TxBroadcastState::new(tx, Instant::now());
        state.sent_to.insert(peer);
        manager.broadcasts.insert(txid, state);

        manager.rebroadcast_if_due(&requests).await;

        assert!(
            rx.sent_to_messages().await.is_empty() && rx.broadcast_messages().await.is_empty(),
            "recently sent transactions should not be rebroadcast"
        );
    }

    #[tokio::test]
    async fn test_peer_disconnect_keeps_other_peers_intact() {
        let (mut manager, _requests, rx) = create_test_manager();
        let peer1 = test_socket_address(1);
        let peer2 = test_socket_address(2);

        // Both activated
        manager.peers.insert(peer1, Some(VecDeque::new()));
        manager.peers.insert(
            peer2,
            Some(VecDeque::from([(
                TxRequest::Tx(Txid::from_byte_array([1; 32])),
                Arc::new(rx.peer(peer2)),
            )])),
        );

        manager.handle_peer_disconnected(peer1);

        assert!(!manager.peers.contains_key(&peer1));
        // peer2 should still be present and activated
        assert!(manager.peers.contains_key(&peer2));
        assert!(manager.peers[&peer2].is_some());
    }

    // ---- Broadcast acceptance tracking ----

    const LOCAL_SENTINEL: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

    async fn drain_tx_sends(rx: &MockNetworkManager) -> Vec<SocketAddr> {
        let mut sends = Vec::new();
        for msg in rx.sent_to_messages().await {
            if let (peer, NetworkMessage::Tx(_)) = msg {
                sends.push(peer);
            }
        }
        rx.clear_sent().await;
        sends
    }

    fn accepted_event_count(events: &[SyncEvent]) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    SyncEvent::TransactionBroadcastResult {
                        result: BroadcastResult::Accepted { .. },
                        ..
                    }
                )
            })
            .count()
    }

    #[tokio::test]
    async fn test_local_tx_sends_to_half_of_peers() {
        let (mut manager, requests, rx) = create_test_manager();
        for i in 1..=4 {
            manager.peers.insert(test_socket_address(i), None);
        }

        let tx = test_transaction(20);
        let txid = tx.txid();
        manager.handle_tx(tx, LOCAL_SENTINEL, &requests).await.unwrap();

        let sends = drain_tx_sends(&rx).await;
        assert_eq!(sends.len(), 2, "should send to half of 4 peers");

        let state = manager.broadcasts.get(&txid).expect("broadcast tracked");
        assert_eq!(state.sent_to.len(), 2);
        assert_eq!(state.holdout.len(), 2);
        assert!(state.sent_to.is_disjoint(&state.holdout));
        assert_eq!(state.status, BroadcastStatus::Pending);

        // A second local dispatch of the same tx must not resend
        let tx = test_transaction(20);
        manager.handle_tx(tx, LOCAL_SENTINEL, &requests).await.unwrap();
        assert!(drain_tx_sends(&rx).await.is_empty(), "idempotent per txid");
    }

    #[tokio::test]
    async fn test_local_tx_single_peer_no_holdout() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, None);

        let tx = test_transaction(21);
        let txid = tx.txid();
        manager.handle_tx(tx, LOCAL_SENTINEL, &requests).await.unwrap();

        assert_eq!(drain_tx_sends(&rx).await, vec![peer]);
        let state = manager.broadcasts.get(&txid).unwrap();
        assert!(state.holdout.is_empty(), "single peer leaves nobody to hold out");
    }

    #[tokio::test]
    async fn test_echo_from_holdout_peer_accepts_once() {
        let (mut manager, requests, rx) = create_test_manager();
        let recipient = test_socket_address(1);
        let holdout = test_socket_address(2);
        manager.peers.insert(recipient, None);
        manager.peers.insert(holdout, None);

        let tx = test_transaction(22);
        let txid = tx.txid();
        let mut state = TxBroadcastState::new(tx, Instant::now());
        state.sent_to.insert(recipient);
        state.holdout.insert(holdout);
        manager.broadcasts.insert(txid, state);
        drain_tx_sends(&rx).await;

        let inv = vec![Inventory::Transaction(txid)];

        // Echo from the recipient peer carries no information
        let events = manager.handle_inv(&inv, &rx.peer(recipient), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Pending);

        // Echo from the holdout peer proves propagation
        let events = manager.handle_inv(&inv, &rx.peer(holdout), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Accepted);

        // A repeat announcement must not emit a second event
        let events = manager.handle_inv(&inv, &rx.peer(holdout), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0);
    }

    #[tokio::test]
    async fn test_echo_detected_when_mempool_full() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();
        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            1, // capacity of one
            0,
            BroadcastConfig::default(),
        );

        // Fill the mempool to capacity with an unrelated transaction
        let filler = test_transaction(23);
        manager.transactions.insert(
            filler.txid(),
            UnconfirmedTransaction::new(filler, Amount::from_sat(0), false, false, Vec::new(), 0),
        );

        let holdout = test_socket_address(2);
        let tx = test_transaction(24);
        let txid = tx.txid();
        let mut state = TxBroadcastState::new(tx, Instant::now());
        state.sent_to.insert(test_socket_address(1));
        state.holdout.insert(holdout);
        manager.broadcasts.insert(txid, state);

        // The mempool-full early return must not swallow the acceptance echo
        let inv = vec![Inventory::Transaction(txid)];
        let events = manager.handle_inv(&inv, &rx.peer(holdout), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1);
    }

    #[tokio::test]
    async fn test_timeout_uncertain_then_late_echo_upgrades() {
        let (mut manager, requests, rx) = create_test_manager();
        let holdout = test_socket_address(2);

        let tx = test_transaction(28);
        let txid = tx.txid();
        let t0 = Instant::now();
        let mut state = TxBroadcastState::new(tx, t0);
        state.sent_to.insert(test_socket_address(1));
        state.holdout.insert(holdout);
        manager.broadcasts.insert(txid, state);

        // Before the timeout nothing expires
        let events = manager.expire_broadcasts_at(t0 + Duration::from_secs(1));
        assert!(events.is_empty());

        // At the timeout the broadcast becomes uncertain, exactly once
        let deadline = t0 + BroadcastConfig::default().acceptance_timeout;
        let events = manager.expire_broadcasts_at(deadline);
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::TransactionBroadcastResult {
                result: BroadcastResult::Uncertain,
                ..
            }]
        ));
        assert!(manager.expire_broadcasts_at(deadline + Duration::from_secs(9)).is_empty());
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Uncertain);

        // A late echo still upgrades the outcome to accepted
        let inv = vec![Inventory::Transaction(txid)];
        let events = manager.handle_inv(&inv, &rx.peer(holdout), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Accepted);
    }

    #[tokio::test]
    async fn test_zero_peers_at_broadcast_sends_on_next_tick() {
        let (mut manager, requests, rx) = create_test_manager();

        // No peers connected at broadcast time
        let tx = test_transaction(29);
        let txid = tx.txid();
        manager.handle_tx(tx, LOCAL_SENTINEL, &requests).await.unwrap();
        assert!(drain_tx_sends(&rx).await.is_empty());
        assert!(manager.broadcasts[&txid].sent_to.is_empty());

        // A peer connects; the never-sent broadcast is due immediately
        let peer = test_socket_address(1);
        manager.peers.insert(peer, None);
        manager.rebroadcast_if_due(&requests).await;
        assert_eq!(drain_tx_sends(&rx).await, vec![peer]);
        assert!(manager.broadcasts[&txid].sent_to.contains(&peer));
    }

    #[tokio::test]
    async fn test_holdout_sticky_across_rebroadcasts() {
        let (mut manager, requests, rx) = create_test_manager();
        let recipient = test_socket_address(1);
        let holdout = test_socket_address(2);
        manager.peers.insert(recipient, None);
        manager.peers.insert(holdout, None);

        let tx = test_transaction(30);
        let txid = tx.txid();
        let t0 = Instant::now();
        let mut state = TxBroadcastState::new(tx, t0);
        state.sent_to.insert(recipient);
        state.holdout.insert(holdout);
        manager.broadcasts.insert(txid, state);

        let later = t0 + REBROADCAST_INTERVAL + Duration::from_secs(1);
        manager.rebroadcast_if_due_at(&requests, later).await;

        // Only the original recipient is resent to; the holdout stays withheld
        assert_eq!(drain_tx_sends(&rx).await, vec![recipient]);
        assert_eq!(manager.broadcasts[&txid].holdout, [holdout].into_iter().collect());
    }

    #[tokio::test]
    async fn test_holdout_repicked_when_all_holdouts_disconnect() {
        let (mut manager, requests, rx) = create_test_manager();
        let recipient = test_socket_address(1);
        let new_peer = test_socket_address(3);
        manager.peers.insert(recipient, None);
        manager.peers.insert(new_peer, None);

        let tx = test_transaction(31);
        let txid = tx.txid();
        let t0 = Instant::now();
        let mut state = TxBroadcastState::new(tx, t0);
        state.sent_to.insert(recipient);
        // Original holdout peer already disconnected (not in manager.peers)
        state.holdout.insert(test_socket_address(2));
        manager.broadcasts.insert(txid, state);

        let later = t0 + REBROADCAST_INTERVAL + Duration::from_secs(1);
        manager.rebroadcast_if_due_at(&requests, later).await;

        // The never-sent connected peer becomes the replacement holdout,
        // so the resend goes only to the original recipient.
        assert_eq!(drain_tx_sends(&rx).await, vec![recipient]);
        assert!(manager.broadcasts[&txid].holdout.contains(&new_peer));
        assert!(!manager.broadcasts[&txid].sent_to.contains(&new_peer));
    }

    #[tokio::test]
    async fn test_acceptance_threshold_two_requires_two_peers() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();
        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            1000,
            0,
            BroadcastConfig {
                acceptance_threshold: 2,
                ..BroadcastConfig::default()
            },
        );

        let holdout1 = test_socket_address(2);
        let holdout2 = test_socket_address(3);
        let tx = test_transaction(32);
        let txid = tx.txid();
        let mut state = TxBroadcastState::new(tx, Instant::now());
        state.sent_to.insert(test_socket_address(1));
        state.holdout.extend([holdout1, holdout2]);
        manager.broadcasts.insert(txid, state);

        let inv = vec![Inventory::Transaction(txid)];
        let events = manager.handle_inv(&inv, &rx.peer(holdout1), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0, "one echo below threshold");

        let events = manager.handle_inv(&inv, &rx.peer(holdout2), &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1, "second distinct peer meets threshold");
        assert!(matches!(
            events.as_slice(),
            [SyncEvent::TransactionBroadcastResult {
                result: BroadcastResult::Accepted {
                    relayed_by: 2
                },
                ..
            }]
        ));
    }

    #[tokio::test]
    async fn test_clear_pending_preserves_broadcasts() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let tx = test_transaction(33);
        let txid = tx.txid();
        manager.broadcasts.insert(txid, TxBroadcastState::new(tx, Instant::now()));

        manager.clear_pending();

        assert!(
            manager.broadcasts.contains_key(&txid),
            "broadcast tracking must survive disconnects"
        );
    }

    #[test]
    fn test_prune_expired_removes_old_broadcasts() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let timeout = Duration::from_secs(2);

        let fresh = test_transaction(34);
        let fresh_txid = fresh.txid();
        manager.broadcasts.insert(fresh_txid, TxBroadcastState::new(fresh, Instant::now()));

        let stale = test_transaction(35);
        let stale_txid = stale.txid();
        let mut stale_state =
            TxBroadcastState::new(stale, Instant::now() - timeout - Duration::from_secs(1));
        stale_state.status = BroadcastStatus::Uncertain;
        manager.broadcasts.insert(stale_txid, stale_state);

        manager.prune_expired(timeout);

        assert!(manager.broadcasts.contains_key(&fresh_txid));
        assert!(!manager.broadcasts.contains_key(&stale_txid));
    }

    type RelevantTestManager = (
        MempoolManager<MockWallet>,
        Arc<dyn NetworkManager>,
        Arc<MockNetworkManager>,
        Arc<RwLock<MockWallet>>,
    );

    fn create_relevant_test_manager() -> RelevantTestManager {
        let mut mock_wallet = MockWallet::new();
        mock_wallet.set_mempool_relevant(true);
        let wallet = Arc::new(RwLock::new(mock_wallet));
        let rx = Arc::new(MockNetworkManager::new());
        rx.set_connected(4);
        let requests: Arc<dyn NetworkManager> = rx.clone();

        let mut manager = MempoolManager::new(
            wallet.clone(),
            MempoolStrategy::FetchAll,
            1000,
            0,
            BroadcastConfig::default(),
        );
        manager.progress.set_state(SyncState::Synced);
        (manager, requests, rx, wallet)
    }

    async fn activate_peers(
        manager: &mut MempoolManager<MockWallet>,
        rx: &MockNetworkManager,
        requests: &Arc<dyn NetworkManager>,
        peers: &[SocketAddr],
    ) {
        for &peer in peers {
            manager.activate_peer(&rx.peer(peer), requests).await.unwrap();
        }
        rx.clear_sent().await;
    }

    async fn announce(
        manager: &mut MempoolManager<MockWallet>,
        rx: &MockNetworkManager,
        requests: &Arc<dyn NetworkManager>,
        peer: SocketAddr,
        inv: &[Inventory],
    ) -> Vec<SyncEvent> {
        manager.handle_inv(inv, &rx.peer(peer), requests).await.unwrap()
    }

    fn expire_pending(manager: &mut MempoolManager<MockWallet>) {
        let past = Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1);
        for requested_at in manager.pending_requests.values_mut() {
            *requested_at = past;
        }
    }

    #[tokio::test]
    async fn test_dstx_inv_requests_transaction_and_reaches_wallet() {
        let (mut manager, requests, rx, wallet) = create_relevant_test_manager();
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;

        let tx = test_transaction(77);
        let txid = tx.txid();
        announce(&mut manager, &rx, &requests, peer1, &[Inventory::Dstx(txid)]).await;
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(peer1, NetworkMessage::GetData(vec![Inventory::Transaction(txid)]))]
        );
        assert_eq!(manager.pending_requests.len(), 1);

        assert!(manager.handle_tx(tx, peer1, &requests).await.unwrap().is_empty());
        assert!(manager.pending_requests.is_empty());
        assert!(manager.transactions.contains_key(&txid));
        assert_eq!(*wallet.read().await.processed_transactions().lock().await, vec![txid]);

        rx.clear_sent().await;
        announce(&mut manager, &rx, &requests, peer2, &[Inventory::Dstx(txid)]).await;
        assert!(rx.sent_to_messages().await.is_empty());
    }

    #[tokio::test]
    async fn test_asset_unlock_inv_requests_instance_hash_and_dedups() {
        let (mut manager, requests, rx, wallet) = create_relevant_test_manager();
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;

        let tx = test_asset_unlock_v2(101, 500, 0x01);
        let (txid, instance) = (tx.txid(), tx.instance_hash());
        assert_ne!(instance, txid);

        announce(&mut manager, &rx, &requests, peer1, &[Inventory::AssetUnlock(instance)]).await;
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(peer1, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)]))]
        );
        assert_eq!(manager.pending_requests.len(), 1);

        assert!(manager.handle_tx(tx, peer1, &requests).await.unwrap().is_empty());
        assert!(manager.pending_requests.is_empty());
        assert!(manager.transactions.contains_key(&txid));
        assert_eq!(*wallet.read().await.processed_transactions().lock().await, vec![txid]);

        rx.clear_sent().await;
        announce(&mut manager, &rx, &requests, peer2, &[Inventory::AssetUnlock(instance)]).await;
        assert!(
            rx.sent_to_messages().await.is_empty(),
            "same instance from a second peer must not be fetched again"
        );
    }

    #[tokio::test]
    async fn test_asset_unlock_announced_by_txid_and_by_instance_hash() {
        let (mut manager, requests, rx, _) = create_relevant_test_manager();
        let (old_peer, v24_peer, third_peer) =
            (test_socket_address(1), test_socket_address(2), test_socket_address(3));
        activate_peers(&mut manager, &rx, &requests, &[old_peer, v24_peer, third_peer]).await;

        let tx = test_asset_unlock_v2(102, 500, 0x03);
        let (txid, instance) = (tx.txid(), tx.instance_hash());
        assert_ne!(instance, txid);

        announce(&mut manager, &rx, &requests, old_peer, &[Inventory::Transaction(txid)]).await;
        announce(&mut manager, &rx, &requests, v24_peer, &[Inventory::AssetUnlock(instance)]).await;
        assert_eq!(
            rx.sent_to_messages().await,
            vec![
                (old_peer, NetworkMessage::GetData(vec![Inventory::Transaction(txid)])),
                (v24_peer, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)])),
            ]
        );
        assert_eq!(manager.pending_requests.len(), 2);

        // One reply settles both pending requests and marks both hashes seen.
        manager.handle_tx(tx.clone(), old_peer, &requests).await.unwrap();
        assert!(manager.pending_requests.is_empty());

        rx.clear_sent().await;
        announce(
            &mut manager,
            &rx,
            &requests,
            third_peer,
            &[Inventory::Transaction(txid), Inventory::AssetUnlock(instance)],
        )
        .await;
        assert!(rx.sent_to_messages().await.is_empty());

        // Even when the wallet ignores the tx, arriving via either kind suppresses the other.
        for (first_peer, first_inv, second_peer, second_inv) in [
            (old_peer, Inventory::Transaction(txid), v24_peer, Inventory::AssetUnlock(instance)),
            (v24_peer, Inventory::AssetUnlock(instance), old_peer, Inventory::Transaction(txid)),
        ] {
            let (mut m, req, mock) = create_test_manager();
            activate_peers(&mut m, &mock, &req, &[old_peer, v24_peer]).await;
            announce(&mut m, &mock, &req, first_peer, &[first_inv]).await;
            m.handle_tx(tx.clone(), first_peer, &req).await.unwrap();
            mock.clear_sent().await;
            announce(&mut m, &mock, &req, second_peer, &[second_inv]).await;
            assert!(mock.sent_to_messages().await.is_empty());
        }
    }

    #[tokio::test]
    async fn test_resigned_asset_unlock_has_one_wallet_entry_event_and_count() {
        let (mut manager, requests, rx, wallet) = create_relevant_test_manager();
        let (peer1, peer2, peer3) =
            (test_socket_address(1), test_socket_address(2), test_socket_address(3));
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2, peer3]).await;

        let tx1 = test_asset_unlock_v2(104, 500, 0x10);
        let tx2 = test_asset_unlock_v2(104, 700, 0x20);
        assert_eq!(tx1.txid(), tx2.txid());
        assert_ne!(tx1.instance_hash(), tx2.instance_hash());

        announce(
            &mut manager,
            &rx,
            &requests,
            peer1,
            &[Inventory::AssetUnlock(tx1.instance_hash())],
        )
        .await;
        assert!(manager.handle_tx(tx1, peer1, &requests).await.unwrap().is_empty());
        assert_eq!(
            (manager.transactions.len(), manager.progress.received(), manager.progress.relevant()),
            (1, 1, 1)
        );

        rx.clear_sent().await;
        announce(
            &mut manager,
            &rx,
            &requests,
            peer2,
            &[Inventory::AssetUnlock(tx2.instance_hash())],
        )
        .await;
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(
                peer2,
                NetworkMessage::GetData(vec![Inventory::AssetUnlock(tx2.instance_hash())])
            )]
        );
        assert!(manager.handle_tx(tx2.clone(), peer2, &requests).await.unwrap().is_empty());
        assert!(manager.pending_requests.is_empty());
        assert_eq!(
            (
                manager.transactions.len(),
                wallet.read().await.processed_transactions().lock().await.len(),
                manager.progress.received(),
                manager.progress.relevant(),
                manager.progress.tracked(),
            ),
            (1, 1, 1, 1, 1)
        );

        rx.clear_sent().await;
        announce(
            &mut manager,
            &rx,
            &requests,
            peer3,
            &[Inventory::AssetUnlock(tx2.instance_hash())],
        )
        .await;
        assert!(rx.sent_to_messages().await.is_empty());
    }

    #[tokio::test]
    async fn test_asset_unlock_timeout_and_refusal_retry_as_asset_unlock() {
        let instance = test_asset_unlock_v2(105, 500, 0x33).instance_hash();
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));

        // Timed-out request re-queues and resends as AssetUnlock, not Transaction.
        let (mut manager, requests, rx) = create_test_manager();
        activate_peers(&mut manager, &rx, &requests, &[peer1]).await;
        announce(&mut manager, &rx, &requests, peer1, &[Inventory::AssetUnlock(instance)]).await;
        assert_eq!(manager.pending_requests.len(), 1);
        expire_pending(&mut manager);
        rx.clear_sent().await;
        manager.prune_pending_requests(&requests).await;
        assert!(manager.pending_requests.is_empty());
        manager.send_queued(&requests).await.unwrap();
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(peer1, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)]))]
        );

        // Refused send re-queues onto another peer and resends as AssetUnlock, not Transaction.
        let (mut manager, requests, rx) = create_test_manager();
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;
        rx.refuse_send_to(peer1, true);
        announce(&mut manager, &rx, &requests, peer1, &[Inventory::AssetUnlock(instance)]).await;
        assert!(manager.pending_requests.is_empty());
        assert!(rx.sent_to_messages().await.is_empty());

        manager.send_queued(&requests).await.unwrap();
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(peer2, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)]))]
        );
    }

    #[tokio::test]
    async fn test_broadcast_echoes_dstx_and_asset_unlock_instances() {
        let (mut manager, requests, rx) = create_test_manager();
        let (recipient, holdout) = (test_socket_address(1), test_socket_address(2));
        manager.peers.insert(recipient, None);
        manager.peers.insert(holdout, None);

        // DSTX echo counts like a Transaction echo for non-stable broadcasts.
        let mix_tx = test_transaction(88);
        let mix_txid = mix_tx.txid();
        let mut mix_state = TxBroadcastState::new(mix_tx, Instant::now());
        mix_state.sent_to.insert(recipient);
        mix_state.holdout.insert(holdout);
        manager.broadcasts.insert(mix_txid, mix_state);

        assert_eq!(
            accepted_event_count(
                &announce(&mut manager, &rx, &requests, recipient, &[Inventory::Dstx(mix_txid)])
                    .await
            ),
            0
        );
        assert_eq!(
            accepted_event_count(
                &announce(&mut manager, &rx, &requests, holdout, &[Inventory::Dstx(mix_txid)])
                    .await
            ),
            1
        );
        assert_eq!(manager.broadcasts[&mix_txid].status, BroadcastStatus::Accepted);

        // Asset unlock echo counts only for the broadcast instance hash from a holdout peer.
        let tx1 = test_asset_unlock_v2(106, 500, 0x41);
        let tx2 = test_asset_unlock_v2(106, 700, 0x42);
        let txid = tx1.txid();
        assert_eq!(txid, tx2.txid());
        assert_ne!(tx1.instance_hash(), tx2.instance_hash());

        let mut unlock_state = TxBroadcastState::new(tx1.clone(), Instant::now());
        unlock_state.sent_to.insert(recipient);
        unlock_state.holdout.insert(holdout);
        manager.broadcasts.insert(txid, unlock_state);

        for (from, item) in [
            (holdout, Inventory::Transaction(txid)),
            (holdout, Inventory::Dstx(txid)),
            (holdout, Inventory::AssetUnlock(tx2.instance_hash())),
            (holdout, Inventory::AssetUnlock(txid)),
            (recipient, Inventory::AssetUnlock(tx1.instance_hash())),
        ] {
            let events = announce(&mut manager, &rx, &requests, from, &[item]).await;
            assert_eq!(accepted_event_count(&events), 0, "{item:?} from {from} must not accept");
            assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Pending);
        }
        let events = announce(
            &mut manager,
            &rx,
            &requests,
            holdout,
            &[Inventory::AssetUnlock(tx1.instance_hash())],
        )
        .await;
        assert_eq!(accepted_event_count(&events), 1);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Accepted);

        // Preexisting peer relay accepts the same instance, not a re-signed one, tracked or irrelevant.
        for (relevant, same_instance) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let (mut m, req, _) = create_test_manager();
            if relevant {
                m.wallet.write().await.set_mempool_relevant(true);
            }
            m.handle_tx(tx1.clone(), test_socket_address(1), &req).await.unwrap();
            assert_eq!(m.transactions.contains_key(&txid), relevant);
            let candidate = if same_instance {
                &tx1
            } else {
                &tx2
            };
            let events = m.start_broadcast(candidate, &req).await;
            assert_eq!(
                accepted_event_count(&events),
                usize::from(same_instance),
                "relevant={relevant} same_instance={same_instance}"
            );
        }
    }

    #[tokio::test]
    async fn test_asset_unlock_timeout_and_inv_respect_peer_protocol_version() {
        let instance = test_asset_unlock_v2(107, 500, 0x51).instance_hash();
        let plain_txid = test_transaction(91).txid();
        let old_ver = ASSET_UNLOCK_INV_VERSION - 1;
        let (old_peer, new_peer) = (test_socket_address(1), test_socket_address(2));

        // An AssetUnlock announcement from a pre-70242 peer is ignored.
        let (mut manager, requests, rx) = create_test_manager();
        rx.set_peer_version(old_peer, old_ver);
        activate_peers(&mut manager, &rx, &requests, &[old_peer]).await;
        announce(&mut manager, &rx, &requests, old_peer, &[Inventory::AssetUnlock(instance)]).await;
        assert!(manager.pending_requests.is_empty());
        assert!(rx.sent_to_messages().await.is_empty());

        // A timed-out AssetUnlock with one old and one new peer always requeues to the new peer.
        for _ in 0..32 {
            let (mut manager, requests, rx) = create_test_manager();
            rx.set_peer_version(old_peer, old_ver);
            activate_peers(&mut manager, &rx, &requests, &[old_peer, new_peer]).await;
            announce(&mut manager, &rx, &requests, new_peer, &[Inventory::AssetUnlock(instance)])
                .await;
            expire_pending(&mut manager);
            rx.clear_sent().await;
            manager.prune_pending_requests(&requests).await;
            manager.send_queued(&requests).await.unwrap();
            assert_eq!(
                rx.sent_to_messages().await,
                vec![(new_peer, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)]))]
            );
        }

        // With only an old peer left, a timed-out AssetUnlock is dropped while a Tx requeues,
        // and the warning counts only the dropped unlock.
        let (mut manager, requests, rx) = create_test_manager();
        rx.set_peer_version(old_peer, old_ver);
        activate_peers(&mut manager, &rx, &requests, &[old_peer, new_peer]).await;
        announce(
            &mut manager,
            &rx,
            &requests,
            new_peer,
            &[Inventory::Transaction(plain_txid), Inventory::AssetUnlock(instance)],
        )
        .await;
        manager.handle_peer_disconnected(new_peer);
        expire_pending(&mut manager);
        rx.clear_sent().await;

        let warnings = Warnings::default();
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let guard = tracing::subscriber::set_default(warnings.clone());
        manager.prune_pending_requests(&requests).await;
        drop(guard);

        manager.send_queued(&requests).await.unwrap();
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(old_peer, NetworkMessage::GetData(vec![Inventory::Transaction(plain_txid)]))]
        );
        assert_eq!(
            *warnings.0.lock(),
            ["Dropped 1 timed-out mempool requests: no activated peer available"]
        );

        // Refused mixed batch with only an old peer left: Tx moves to old peer, unlock is dropped.
        let (mut manager, requests, rx) = create_test_manager();
        rx.set_peer_version(old_peer, old_ver);
        activate_peers(&mut manager, &rx, &requests, &[old_peer, new_peer]).await;
        rx.refuse_send_to(new_peer, true);

        let warnings = Warnings::default();
        let guard = tracing::subscriber::set_default(warnings.clone());
        announce(
            &mut manager,
            &rx,
            &requests,
            new_peer,
            &[Inventory::Transaction(plain_txid), Inventory::AssetUnlock(instance)],
        )
        .await;
        drop(guard);

        assert!(rx.sent_to_messages().await.is_empty());
        assert_eq!(
            *warnings.0.lock(),
            ["Dropped 1 refused mempool requests: no other activated connection"]
        );
        manager.send_queued(&requests).await.unwrap();
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(old_peer, NetworkMessage::GetData(vec![Inventory::Transaction(plain_txid)]))]
        );
    }

    #[tokio::test]
    async fn test_asset_unlock_wrong_inv_kinds_settle_and_mark_seen() {
        let tx = test_asset_unlock_v2(108, 500, 0x61);
        let (txid, instance) = (tx.txid(), tx.instance_hash());
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));

        for wrong in [Inventory::AssetUnlock(txid), Inventory::Transaction(instance)] {
            let (mut manager, requests, rx) = create_test_manager();
            activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;

            announce(&mut manager, &rx, &requests, peer1, &[wrong]).await;
            assert_eq!(
                rx.sent_to_messages().await,
                vec![(peer1, NetworkMessage::GetData(vec![wrong]))]
            );
            assert_eq!(manager.pending_requests.len(), 1);

            manager.handle_tx(tx.clone(), peer1, &requests).await.unwrap();
            assert!(manager.pending_requests.is_empty(), "wrong kind {wrong:?} was not settled");

            rx.clear_sent().await;
            announce(&mut manager, &rx, &requests, peer2, &[wrong]).await;
            assert!(
                rx.sent_to_messages().await.is_empty(),
                "wrong kind {wrong:?} was not marked seen"
            );
        }
    }

    #[tokio::test]
    async fn test_resigned_unlock_after_irrelevant_confirmed_local_and_full() {
        let tx1 = test_asset_unlock_v2(109, 500, 0x71);
        let tx2 = test_asset_unlock_v2(109, 700, 0x72);
        let txid = tx1.txid();
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));

        // Irrelevant first instance: re-signed instance makes no second call/count and does not restamp Tx(txid).
        let (mut manager, requests, rx) = create_test_manager();
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;
        manager.handle_tx(tx1.clone(), peer1, &requests).await.unwrap();
        let earlier = Instant::now() - Duration::from_secs(60);
        manager.seen_txids.insert(TxRequest::Tx(txid), earlier);
        manager.handle_tx(tx2.clone(), peer1, &requests).await.unwrap();
        assert_eq!(manager.progress.received(), 1);
        assert_eq!(manager.wallet.read().await.processed_transactions().lock().await.len(), 1);
        assert_eq!(manager.seen_txids.get(&TxRequest::Tx(txid)), Some(&earlier));
        rx.clear_sent().await;
        announce(
            &mut manager,
            &rx,
            &requests,
            peer2,
            &[Inventory::AssetUnlock(tx2.instance_hash())],
        )
        .await;
        assert!(rx.sent_to_messages().await.is_empty());

        // Confirmed first instance after original seen entry expired: remove_confirmed re-marks Tx(txid)
        // so an in-flight re-signed instance is not re-tracked or re-counted.
        let (mut manager, requests, _, wallet) = create_relevant_test_manager();
        manager.handle_tx(tx1.clone(), peer1, &requests).await.unwrap();
        manager.seen_txids.insert(
            TxRequest::Tx(txid),
            Instant::now() - SEEN_TXID_EXPIRY - Duration::from_secs(1),
        );
        manager.remove_confirmed(&[txid]);
        assert!(manager.transactions.is_empty());
        manager.handle_tx(tx2.clone(), peer1, &requests).await.unwrap();
        assert!(manager.transactions.is_empty(), "confirmed unlock re-entered mempool");
        assert_eq!((manager.progress.received(), manager.progress.relevant()), (1, 1));
        assert_eq!(wallet.read().await.processed_transactions().lock().await.len(), 1);

        // Own local broadcast (irrelevant wallet so `transactions` stays empty): peer re-signed copy is suppressed.
        let (mut manager, requests, _) = create_test_manager();
        manager.handle_tx(tx1.clone(), LOCAL_SENTINEL, &requests).await.unwrap();
        assert!(manager.transactions.is_empty());
        let events = manager.handle_tx(tx2.clone(), peer1, &requests).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.progress.received(), 1);
        assert_eq!(manager.wallet.read().await.processed_transactions().lock().await.len(), 1);

        // Mempool full: first instance dropped before wallet sees it; once space opens, re-signed instance is processed.
        let (mut manager, requests, wallet) = create_relevant_manager_with_capacity(1);
        let filler = test_transaction(99);
        let filler_txid = filler.txid();
        manager.handle_tx(filler, peer1, &requests).await.unwrap();
        manager.handle_tx(tx1, peer1, &requests).await.unwrap();
        assert!(!manager.transactions.contains_key(&txid));
        manager.remove_confirmed(&[filler_txid]);
        manager.handle_tx(tx2, peer1, &requests).await.unwrap();
        assert!(manager.transactions.contains_key(&txid));
        assert_eq!(wallet.read().await.processed_transactions().lock().await.len(), 2);
    }

    #[tokio::test]
    async fn test_forget_irrelevant_txids_allows_unlock_refetch() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        activate_peers(&mut manager, &rx, &requests, &[peer]).await;

        let tx = test_asset_unlock_v2(110, 500, 0x81);
        let instance = tx.instance_hash();
        manager.handle_tx(tx.clone(), peer, &requests).await.unwrap();
        assert!(!manager.transactions.contains_key(&tx.txid()));

        announce(&mut manager, &rx, &requests, peer, &[Inventory::AssetUnlock(instance)]).await;
        assert!(rx.sent_to_messages().await.is_empty());

        manager.forget_irrelevant_txids();
        manager.wallet.write().await.set_mempool_relevant(true);
        announce(&mut manager, &rx, &requests, peer, &[Inventory::AssetUnlock(instance)]).await;
        assert_eq!(
            rx.sent_to_messages().await,
            vec![(peer, NetworkMessage::GetData(vec![Inventory::AssetUnlock(instance)]))]
        );

        manager.handle_tx(tx.clone(), peer, &requests).await.unwrap();
        assert!(manager.transactions.contains_key(&tx.txid()));
    }

    #[tokio::test]
    async fn test_in_flight_cap_shared_across_tx_and_asset_unlock() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        activate_peers(&mut manager, &rx, &requests, &[peer]).await;

        let half = MAX_IN_FLIGHT / 2;
        let mut inv = Vec::with_capacity(MAX_IN_FLIGHT + 1);
        for i in 0..half as u16 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            inv.push(Inventory::Transaction(Txid::from_byte_array(bytes)));
        }
        for i in 0..(MAX_IN_FLIGHT - half + 1) as u16 {
            let mut bytes = [1u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            inv.push(Inventory::AssetUnlock(Txid::from_byte_array(bytes)));
        }

        announce(&mut manager, &rx, &requests, peer, &inv).await;
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(manager.peers[&peer].as_ref().unwrap().len(), 1);
    }

    type RealWallets = key_wallet_manager::WalletManager<
        key_wallet::wallet::managed_wallet_info::ManagedWalletInfo,
    >;

    fn create_real_wallet_manager() -> (
        MempoolManager<RealWallets>,
        Arc<dyn NetworkManager>,
        Arc<MockNetworkManager>,
        ScriptBuf,
        key_wallet_manager::WalletId,
    ) {
        use key_wallet::wallet::initialization::WalletAccountCreationOptions;
        use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
        use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
        use key_wallet::ChildIndex;
        use key_wallet_manager::WalletManager;

        let mut wm = WalletManager::<ManagedWalletInfo>::new(Network::Regtest);
        let id = wm
            .create_wallet_from_mnemonic(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                 abandon about",
                0,
                WalletAccountCreationOptions::Default,
            )
            .unwrap();
        let spk = wm
            .next_receive_address(&id, ChildIndex::ZERO, AccountTypePreference::BIP44, false)
            .unwrap()
            .script_pubkey();
        let wallet = Arc::new(RwLock::new(wm));
        let mock = Arc::new(MockNetworkManager::new());
        mock.set_connected(2);
        let network: Arc<dyn NetworkManager> = mock.clone();
        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            1000,
            0,
            BroadcastConfig::default(),
        );
        manager.progress.set_state(SyncState::Synced);
        (manager, network, mock, spk, id)
    }

    fn tx_paying(spk: &ScriptBuf, lock_time: u32, values: &[u64]) -> Transaction {
        use dashcore::{OutPoint, TxIn, TxOut};

        Transaction {
            version: 2,
            lock_time,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([lock_time as u8; 32]), 0),
                ..Default::default()
            }],
            output: values
                .iter()
                .map(|&value| TxOut {
                    value,
                    script_pubkey: spk.clone(),
                })
                .collect(),
            special_transaction_payload: None,
        }
    }

    async fn assert_bad_supply_tx_dropped(values: &[u64]) {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface as _;

        let (mut manager, network, mock, spk, id) = create_real_wallet_manager();
        let peer_addr = test_socket_address(1);
        let peer = mock.peer(peer_addr);
        manager.peers.insert(peer_addr, Some(VecDeque::new()));

        // Seed one valid unconfirmed transaction so balance and history are non-empty.
        let seed = tx_paying(&spk, 1, &[1_000]);
        manager.handle_tx(seed, peer_addr, &network).await.unwrap();
        let (bal_before, hist_before) = {
            let w = manager.wallet.read().await;
            let info = w.get_all_wallet_infos().get(&id).unwrap();
            let txids: Vec<Txid> = info.transaction_history().iter().map(|r| r.txid).collect();
            (info.balance(), txids)
        };
        let recv_before = manager.progress.received();
        let rel_before = manager.progress.relevant();
        let tracked_before = manager.transactions.len();

        let bad = tx_paying(&spk, 2, values);
        let bad_txid = bad.txid();
        let inv = [Inventory::Transaction(bad_txid)];
        manager.handle_inv(&inv, &peer, &network).await.unwrap();
        assert!(manager.pending_requests.contains_key(&TxRequest::Tx(bad_txid)));
        mock.clear_sent().await;

        let events = manager.handle_tx(bad.clone(), peer_addr, &network).await.unwrap();
        assert!(events.is_empty());
        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(bad_txid)));
        assert!(!manager.transactions.contains_key(&bad_txid));
        assert_eq!(manager.transactions.len(), tracked_before);
        assert_eq!(manager.progress.received(), recv_before);
        assert_eq!(manager.progress.relevant(), rel_before);
        assert!(manager.peers.contains_key(&peer_addr));

        // Second announcement of the same txid is not asked for again.
        manager.handle_inv(&inv, &peer, &network).await.unwrap();
        assert!(!manager.pending_requests.contains_key(&TxRequest::Tx(bad_txid)));
        assert!(mock.sent_to_messages().await.is_empty());

        // Local broadcast of the same bad transaction is dropped before sending.
        let local = SocketAddr::from(([0, 0, 0, 0], 0));
        let events = manager.handle_tx(bad, local, &network).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.broadcasts.is_empty());
        assert!(mock.sent_to_messages().await.is_empty());

        let (bal_after, hist_after) = {
            let w = manager.wallet.read().await;
            let info = w.get_all_wallet_infos().get(&id).unwrap();
            let txids: Vec<Txid> = info.transaction_history().iter().map(|r| r.txid).collect();
            (info.balance(), txids)
        };
        assert_eq!(bal_after, bal_before);
        assert_eq!(hist_after, hist_before);
    }

    #[tokio::test]
    async fn mempool_tx_supply_drops_single_output_above_max_money() {
        assert_bad_supply_tx_dropped(&[MAX_MONEY + 1]).await;
    }

    #[tokio::test]
    async fn mempool_tx_supply_drops_two_outputs_summing_above_max_money() {
        assert_bad_supply_tx_dropped(&[MAX_MONEY / 2 + 1, MAX_MONEY / 2 + 1]).await;
    }

    #[tokio::test]
    async fn mempool_tx_supply_drops_outputs_that_would_overflow_u64() {
        // Each output is within MAX_MONEY (reaches the sum check), while 8_785 * MAX_MONEY > u64::MAX.
        let count = (u64::MAX / MAX_MONEY) as usize + 1;
        assert_bad_supply_tx_dropped(&vec![MAX_MONEY; count]).await;
    }

    #[tokio::test]
    async fn asset_unlock_dropped_for_its_outputs_is_not_fetched_again() {
        let (mut manager, requests, rx, wallet) = create_relevant_test_manager();
        let (peer1, peer2) = (test_socket_address(1), test_socket_address(2));
        activate_peers(&mut manager, &rx, &requests, &[peer1, peer2]).await;

        let mut tx = test_asset_unlock_v2(105, 500, 0x01);
        tx.output[0].value = MAX_MONEY + 1;
        let (txid, instance) = (tx.txid(), tx.instance_hash());
        let invs = [Inventory::AssetUnlock(instance), Inventory::Transaction(txid)];

        announce(&mut manager, &rx, &requests, peer1, &invs[..1]).await;
        assert_eq!(rx.sent_to_messages().await.len(), 1);
        assert!(manager.handle_tx(tx, peer1, &requests).await.unwrap().is_empty());
        assert!(manager.pending_requests.is_empty());
        assert!(manager.transactions.is_empty());
        assert!(wallet.read().await.processed_transactions().lock().await.is_empty());

        rx.clear_sent().await;
        announce(&mut manager, &rx, &requests, peer2, &invs).await;
        assert!(rx.sent_to_messages().await.is_empty());
    }

    #[tokio::test]
    async fn mempool_tx_supply_accepts_outputs_summing_to_exact_max_money() {
        use key_wallet::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface as _;

        let (mut manager, network, _mock, spk, id) = create_real_wallet_manager();
        let peer_addr = test_socket_address(1);
        manager.peers.insert(peer_addr, Some(VecDeque::new()));

        let ok_tx = tx_paying(&spk, 3, &[MAX_MONEY - 1, 1]);
        let txid = ok_tx.txid();
        manager.handle_tx(ok_tx, peer_addr, &network).await.unwrap();

        assert_eq!(manager.progress.received(), 1);
        assert_eq!(manager.progress.relevant(), 1);
        assert!(manager.transactions.contains_key(&txid));
        let w = manager.wallet.read().await;
        let info = w.get_all_wallet_infos().get(&id).unwrap();
        assert_eq!(info.balance().unconfirmed(), MAX_MONEY);
        assert!(info.transaction_history().iter().any(|r| r.txid == txid));
    }
}
