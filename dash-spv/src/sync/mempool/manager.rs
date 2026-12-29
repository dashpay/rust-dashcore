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

use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::network::message::{NetworkMessage, MAX_INV_SIZE};
use dashcore::network::message_blockdata::Inventory;
use dashcore::{Amount, OutPoint, Transaction, Txid};
use rand::seq::IteratorRandom;
use tokio::sync::RwLock;

use super::broadcast::{BroadcastConfig, BroadcastResult, BroadcastStatus, TxBroadcastState};
use super::filter::build_wallet_bloom_filter;
use super::BLOOM_FALSE_POSITIVE_RATE;
use crate::client::config::MempoolStrategy;
use crate::error::SyncResult;
use crate::network::NetworkManager;
use crate::sync::mempool::MempoolProgress;
use crate::sync::SyncEvent;
use crate::types::UnconfirmedTransaction;
use key_wallet_manager::WalletInterface;

/// Timeout for pruning expired mempool transactions (24 hours).
pub(super) const MEMPOOL_TX_EXPIRY: Duration = Duration::from_secs(24 * 3600);

/// Timeout for pending getdata requests that never received a response.
const PENDING_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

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

/// Mempool manager that monitors unconfirmed transactions from the P2P network.
///
/// Tracks connected peers via a unified map where:
/// - `None` = peer is connected but not yet activated
/// - `Some(VecDeque)` = peer is activated (relay enabled), queue holds pending getdata txids
pub(crate) struct MempoolManager<W: WalletInterface> {
    pub(super) progress: MempoolProgress,
    pub(super) wallet: Arc<RwLock<W>>,
    pub(super) transactions: HashMap<Txid, UnconfirmedTransaction>,
    /// Self-broadcast transactions and their network-acceptance state.
    pub(super) broadcasts: HashMap<Txid, TxBroadcastState>,
    broadcast_config: BroadcastConfig,
    pub(super) strategy: MempoolStrategy,
    max_transactions: usize,
    /// Txids we have requested via getdata but not yet received, with request time.
    pending_requests: HashMap<Txid, Instant>,
    /// Connected peers and their activation state.
    pub(super) peers: HashMap<SocketAddr, Option<VecDeque<Txid>>>,
    /// Txids waiting in a peer's queue, with that peer. Each announcer queues its own copy.
    queued: HashSet<(SocketAddr, Txid)>,
    /// Peer whose queue `send_queued` took a txid from last.
    last_served: Option<SocketAddr>,
    /// IS locks that arrived before their corresponding transaction, with insertion time.
    pending_is_locks: HashMap<Txid, (InstantLock, Instant)>,
    /// Txids already downloaded, with download timestamp.
    /// Prevents duplicate downloads when multiple peers announce the same transactions.
    /// Entries expire after `SEEN_TXID_EXPIRY`.
    seen_txids: HashMap<Txid, Instant>,
    /// `seen_txids` entries in recording order. An entry whose time no longer matches
    /// `seen_txids` is stale and skipped.
    seen_order: VecDeque<(Txid, Instant)>,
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

    /// Activate mempool monitoring on a single peer.
    ///
    /// Since we connect with `relay=false`, peers won't send transaction INVs
    /// until we explicitly enable relay:
    /// - BloomFilter strategy: sends `filterload` (which enables filtered relay) + `mempool`
    /// - FetchAll strategy: sends `filterclear` (which enables unfiltered relay) + `mempool`
    pub(super) async fn activate_peer(
        &mut self,
        peer: SocketAddr,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        tracing::info!("Activating mempool on peer {} (strategy: {:?})", peer, self.strategy);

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

        self.peers.insert(peer, Some(VecDeque::new()));
        Ok(())
    }

    /// Activate mempool relay on all connected but not-yet-activated peers.
    pub(super) async fn activate_all_peers(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        self.last_monitor_hash = self.wallet.read().await.monitor_hash();
        let inactive: Vec<SocketAddr> =
            self.peers.iter().filter(|(_, v)| v.is_none()).map(|(k, _)| *k).collect();
        for peer in inactive {
            self.activate_peer(peer, network).await?;
        }
        Ok(())
    }

    /// Build and send a bloom filter to the mempool peer.
    async fn load_bloom_filter(
        &mut self,
        peer: SocketAddr,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        let wallet = self.wallet.read().await;
        let addresses = wallet.monitored_addresses();
        let outpoints = wallet.watched_outpoints();
        drop(wallet);

        if addresses.is_empty() && outpoints.is_empty() {
            tracing::debug!("No addresses or outpoints to build bloom filter from");
            return Ok(());
        }

        let filter_load = build_wallet_bloom_filter(
            &addresses,
            &outpoints,
            BLOOM_FALSE_POSITIVE_RATE,
            rand::random(),
        )?;

        tracing::info!(
            "Built bloom filter with {} addresses and {} outpoints (fp_rate={}, size={}B)",
            addresses.len(),
            outpoints.len(),
            BLOOM_FALSE_POSITIVE_RATE,
            filter_load.filter.len()
        );

        network.send_to(peer, NetworkMessage::FilterLoad(filter_load)).await;

        Ok(())
    }

    /// Requests the mempool again from every activated peer if the monitored set changed since
    /// it was first requested, reloading the bloom filter first. The txids found irrelevant
    /// are forgotten before that, so the reply's announcements of them are downloaded again.
    pub(super) async fn refresh_after_filter_sync(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        let current_hash = self.wallet.read().await.monitor_hash();
        if current_hash == self.last_monitor_hash {
            return Ok(());
        }
        self.forget_irrelevant_txids();
        self.last_monitor_hash = current_hash;
        if self.strategy == MempoolStrategy::BloomFilter {
            return self.rebuild_filter(network).await;
        }
        for peer in self.activated_peers() {
            network.send_to(peer, NetworkMessage::MemPool).await;
        }
        Ok(())
    }

    fn activated_peers(&self) -> Vec<SocketAddr> {
        self.peers.iter().filter(|(_, v)| v.is_some()).map(|(k, _)| *k).collect()
    }

    /// Forgets the downloaded txids the wallet found irrelevant, so a new announcement of
    /// one is downloaded again.
    pub(super) fn forget_irrelevant_txids(&mut self) {
        self.seen_txids.retain(|txid, _| self.transactions.contains_key(txid));
    }

    /// Rebuild the bloom filter on all activated peers.
    pub(super) async fn rebuild_filter(
        &mut self,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<()> {
        if self.strategy != MempoolStrategy::BloomFilter {
            return Ok(());
        }

        for peer in self.activated_peers() {
            network.send_to(peer, NetworkMessage::FilterClear).await;
            self.load_bloom_filter(peer, network).await?;
            network.send_to(peer, NetworkMessage::MemPool).await;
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
        peer: SocketAddr,
        network: &Arc<dyn NetworkManager>,
    ) -> SyncResult<Vec<SyncEvent>> {
        // Acceptance detection must run before any early return: an inv for
        // one of our own broadcasts from a peer we did NOT send it to proves
        // the transaction relayed through the network.
        let events = self.record_broadcast_echoes(inv, peer);

        let mempool_full = self.transactions.len() >= self.max_transactions;
        if mempool_full {
            return Ok(events);
        }

        // Only queue on activated peers
        let Some(Some(queue)) = self.peers.get_mut(&peer) else {
            return Ok(events);
        };
        let mut enqueued = 0;
        let mut skipped = 0;
        for item in inv {
            let Inventory::Transaction(txid) = item else {
                continue;
            };

            if self.seen_txids.get(txid).is_some_and(|t| t.elapsed() < SEEN_TXID_EXPIRY)
                || self.pending_requests.contains_key(txid)
                || self.queued.contains(&(peer, *txid))
                || self.transactions.contains_key(txid)
            {
                continue;
            }
            if queue.len() >= MAX_QUEUED_PER_PEER {
                skipped += 1;
                continue;
            }
            queue.push_back(*txid);
            self.queued.insert((peer, *txid));
            enqueued += 1;
        }

        if skipped > 0 {
            tracing::warn!(
                "Skipped {} mempool txids announced by {}: its download queue is full",
                skipped,
                peer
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
        let mut events = Vec::new();
        for item in inv {
            let Inventory::Transaction(txid) = item else {
                continue;
            };
            let Some(state) = self.broadcasts.get_mut(txid) else {
                continue;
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
                    txid: *txid,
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
        let mut per_peer: HashMap<SocketAddr, Vec<Inventory>> = HashMap::new();

        let mut activated_peers: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|(_, v)| v.as_ref().is_some_and(|q| !q.is_empty()))
            .map(|(k, _)| *k)
            .collect();
        // Take one txid per peer in turn, starting after the peer served last, so a
        // flooded queue cannot hold back the txids other peers announced.
        activated_peers.sort();
        let start = activated_peers.partition_point(|p| Some(*p) <= self.last_served);
        activated_peers.rotate_left(start);
        let mut progressed = true;
        while available > 0 && progressed {
            progressed = false;
            for peer in &activated_peers {
                if available == 0 {
                    break;
                }
                let Some(Some(queue)) = self.peers.get_mut(peer) else {
                    continue;
                };
                let Some(txid) = queue.pop_front() else {
                    continue;
                };
                progressed = true;
                self.queued.remove(&(*peer, txid));
                // Another announcer's queue may have had it requested or downloaded first.
                if self.seen_txids.get(&txid).is_some_and(|t| t.elapsed() < SEEN_TXID_EXPIRY)
                    || self.pending_requests.contains_key(&txid)
                    || self.transactions.contains_key(&txid)
                {
                    continue;
                }
                self.pending_requests.insert(txid, now);
                per_peer.entry(*peer).or_default().push(Inventory::Transaction(txid));
                self.last_served = Some(*peer);
                available -= 1;
            }
        }

        let total_queued = self.queued.len();
        for (peer, inventory) in per_peer {
            if inventory.is_empty() {
                continue;
            }
            tracing::debug!(
                "Requesting {} mempool transactions via getdata from {} ({} still queued)",
                inventory.len(),
                peer,
                total_queued,
            );
            // Ask the peer that announced these txids, not the router's pick: a mempool
            // transaction only exists on the nodes that have it.
            network.send_to(peer, NetworkMessage::GetData(inventory)).await;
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
        self.pending_requests.remove(&txid);
        let is_local = peer.ip().is_unspecified();

        // Send self-originated transactions to the network regardless of
        // wallet relevance — the caller explicitly asked to broadcast.
        let mut events = Vec::new();
        if is_local {
            events.extend(self.start_broadcast(&tx, network).await);
        }

        // Skip if already tracked (e.g., locally broadcast then received from a peer)
        if self.transactions.contains_key(&txid) {
            self.record_seen(txid, is_local);
            return Ok(events);
        }

        self.record_seen(txid, is_local);
        if !is_local && self.transactions.len() >= self.max_transactions {
            tracing::debug!("Mempool full ({}), dropping tx {}", self.max_transactions, txid);
            return Ok(events);
        }
        self.progress.add_received(1);

        // Check for a pre-arrived IS lock before wallet processing consumes it
        let pending_lock = self.pending_is_locks.remove(&txid).map(|(lock, _)| lock);
        let is_locked = pending_lock.is_some();
        if let Some(lock) = &pending_lock {
            // A broadcast sent after the lock arrived has not been compared with it yet.
            events.extend(self.end_conflicted_with_lock(lock));
        }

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

    fn record_seen(&mut self, txid: Txid, is_local: bool) {
        self.record_seen_at(txid, is_local, Instant::now());
    }

    /// Records `txid` as downloaded at `now` and drops expired entries. A new peer txid evicts
    /// the oldest entries while `seen_txids` holds `max_seen_txids`, so peer traffic cannot grow
    /// it without bound.
    fn record_seen_at(&mut self, txid: Txid, is_local: bool, now: Instant) {
        let needs_room = !is_local && !self.seen_txids.contains_key(&txid);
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
        self.seen_txids.insert(txid, now);
        self.seen_order.push_back((txid, now));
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
    fn preexisting_acceptance(&self, txid: &Txid) -> Option<&'static str> {
        if self.pending_is_locks.contains_key(txid) {
            return Some("InstantSend lock arrived before the broadcast");
        }
        match self.transactions.get(txid) {
            Some(tx) if tx.is_instant_send => Some("mempool entry is already InstantSend-locked"),
            // Present in our mempool view without a local broadcast behind it means a peer
            // relayed it to us — the same proof of propagation the echo threshold waits for.
            Some(_) => Some("already relayed to us by a peer"),
            // `transactions` only keeps wallet-relevant entries, but relay is relay: a
            // transaction the wallet ignored still reached us from the network. `seen_txids`
            // records recent downloads, and at this point it can only hold a txid some
            // peer sent us — our own copy is inserted after `start_broadcast` runs, and a second
            // local dispatch never reaches here (`broadcasts` short-circuits it).
            None => self
                .seen_txids
                .get(txid)
                .is_some_and(|seen| seen.elapsed() < SEEN_TXID_EXPIRY)
                .then_some("already received from a peer"),
        }
    }

    /// Begin tracking a self-originated transaction and send it to the
    /// network, withholding it from a holdout subset of peers.
    ///
    /// Idempotent per txid: repeated local dispatches of the same transaction
    /// do not resend (the rebroadcast timer handles resends). One that ended as
    /// conflicted reports so again.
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
        if let Some(state) = self.broadcasts.get(&txid) {
            return match state.status {
                BroadcastStatus::Conflicted {
                    by,
                } => vec![SyncEvent::TransactionBroadcastResult {
                    txid,
                    result: BroadcastResult::Conflicted {
                        by,
                    },
                }],
                _ => Vec::new(),
            };
        }

        let known_acceptance = self.preexisting_acceptance(&txid);

        let mut state = TxBroadcastState::new(tx.clone(), Instant::now());
        let peers: Vec<SocketAddr> = self.peers.keys().copied().collect();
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
            if network.send_to(*peer, NetworkMessage::Tx(Box::new(tx.clone()))).await {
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
    /// Confirmation is definitive acceptance: broadcasts for confirmed txids are
    /// promoted to accepted, if they are not yet, and dropped from tracking.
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
                if state.status != BroadcastStatus::Accepted {
                    events.push(SyncEvent::TransactionBroadcastResult {
                        txid: *txid,
                        result: BroadcastResult::Accepted {
                            relayed_by: state.announced_by.len(),
                        },
                    });
                }
            }
            if self.transactions.remove(txid).is_some() {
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

    /// End the broadcasts that a mined or InstantSend-locked transaction beat: each spends one
    /// of the `spent` outpoints, or is built on an unconfirmed transaction that does. `spent`
    /// names the winner next to the outpoint.
    pub(super) fn end_conflicted(&mut self, spent: &[(OutPoint, Txid)]) -> Vec<SyncEvent> {
        if self.broadcasts.is_empty() {
            return Vec::new();
        }
        let unlocked = self.transactions.iter().filter(|(_, tx)| !tx.is_instant_send);
        let unconfirmed = unlocked
            .map(|(txid, tx)| (*txid, &tx.transaction))
            .chain(self.broadcasts.iter().map(|(txid, state)| (*txid, &state.transaction)));
        // The txid is carried along, as a match on every input would hash the transaction again.
        let mut spenders: HashMap<OutPoint, Vec<(Txid, &Transaction)>> = HashMap::new();
        for (txid, tx) in unconfirmed {
            for input in &tx.input {
                spenders.entry(input.previous_output).or_default().push((txid, tx));
            }
        }

        let mut beaten: HashMap<Txid, Txid> = HashMap::new();
        let mut queue = spent.to_vec();
        while let Some((outpoint, winner)) = queue.pop() {
            for &(txid, tx) in spenders.get(&outpoint).into_iter().flatten() {
                if txid != winner && beaten.insert(txid, winner).is_none() {
                    let outputs = 0..tx.output.len() as u32;
                    queue.extend(outputs.map(|vout| (OutPoint::new(txid, vout), winner)));
                }
            }
        }

        let mut events = Vec::new();
        for (txid, by) in beaten {
            let Some(state) = self.broadcasts.get_mut(&txid) else {
                continue;
            };
            if matches!(state.status, BroadcastStatus::Conflicted { .. }) {
                continue;
            }
            tracing::warn!(
                "Broadcast {} conflicts with {}, ended after {:.1?}",
                txid,
                by,
                state.created_at.elapsed()
            );
            state.status = BroadcastStatus::Conflicted {
                by,
            };
            events.push(SyncEvent::TransactionBroadcastResult {
                txid,
                result: BroadcastResult::Conflicted {
                    by,
                },
            });
        }
        events
    }

    fn end_conflicted_with_lock(&mut self, lock: &InstantLock) -> Vec<SyncEvent> {
        let spent: Vec<_> = lock.inputs.iter().map(|input| (*input, lock.txid)).collect();
        self.end_conflicted(&spent)
    }

    /// Mark a mempool transaction as InstantSend-locked and notify the wallet.
    ///
    /// If the transaction hasn't arrived yet, remembers the lock so it
    /// can be applied when the transaction is later received via `handle_tx`.
    ///
    /// An InstantSend lock is definitive acceptance: a broadcast for the txid is
    /// promoted to accepted, if it is not yet, and dropped from tracking.
    /// Every broadcast that conflicts with the locked transaction ends.
    pub(super) async fn process_instant_send(
        &mut self,
        instant_lock: InstantLock,
    ) -> Vec<SyncEvent> {
        let txid = instant_lock.txid;
        let mut events = self.end_conflicted_with_lock(&instant_lock);
        if let Some(state) = self.broadcasts.remove(&txid) {
            tracing::info!(
                "Broadcast {} InstantSend-locked after {:.1?}",
                txid,
                state.created_at.elapsed()
            );
            if state.status != BroadcastStatus::Accepted {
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
        } else if self.seen_recently(&txid) {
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

    /// Whether `txid` was received within `SEEN_TXID_EXPIRY`. Announcements of it are not
    /// downloaded again, so if it is not in `transactions` it was irrelevant or already confirmed.
    fn seen_recently(&self, txid: &Txid) -> bool {
        self.seen_txids.get(txid).is_some_and(|seen| seen.elapsed() < SEEN_TXID_EXPIRY)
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
    /// last send was more than `REBROADCAST_INTERVAL` ago are resent, unless they
    /// ended as `Conflicted`:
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
        let current_peers: Vec<SocketAddr> = self.peers.keys().copied().collect();
        let mut count: usize = 0;
        for (txid, state) in &mut self.broadcasts {
            let has_ended = matches!(state.status, BroadcastStatus::Conflicted { .. });
            if current_peers.is_empty() || has_ended {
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
                    let candidates: Vec<SocketAddr> = current_peers
                        .iter()
                        .filter(|p| !state.sent_to.contains(*p))
                        .copied()
                        .collect();
                    state
                        .holdout
                        .extend(candidates.into_iter().choose_multiple(&mut rand::rng(), needed));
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
                        .send_to(peer, NetworkMessage::Tx(Box::new(state.transaction.clone())))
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

    /// Removes a disconnected peer and drops the txids queued on it.
    /// Every peer queues what it announces, so another announcer still holds them.
    pub(super) fn handle_peer_disconnected(&mut self, peer: SocketAddr) {
        if let Some(Some(orphaned)) = self.peers.remove(&peer) {
            for txid in orphaned {
                self.queued.remove(&(peer, txid));
            }
        }
    }

    /// Clear all peer state, pending requests, and pending IS locks.
    pub(super) fn clear_pending(&mut self) {
        self.pending_requests.clear();
        self.peers.clear();
        self.queued.clear();
        self.pending_is_locks.clear();
    }

    /// Remove pending requests that have timed out without receiving a response.
    /// Timed-out txids are re-queued to any connected peer for retry.
    pub(super) fn prune_pending_requests(&mut self) {
        let mut timed_out = Vec::new();
        self.pending_requests.retain(|txid, requested_at| {
            if requested_at.elapsed() >= PENDING_REQUEST_TIMEOUT {
                timed_out.push(*txid);
                false
            } else {
                true
            }
        });
        if timed_out.is_empty() {
            return;
        }
        tracing::debug!("Pruned {} timed-out pending requests, re-queuing", timed_out.len());
        let target = self
            .peers
            .iter_mut()
            .filter_map(|(peer, queue)| Some((*peer, queue.as_mut()?)))
            .choose(&mut rand::rng());
        if let Some((peer, queue)) = target {
            self.queued.extend(timed_out.iter().map(|txid| (peer, *txid)));
            queue.extend(timed_out);
        } else {
            tracing::warn!(
                "Dropped {} timed-out txids: no activated peers available for re-queue",
                timed_out.len()
            );
        }
    }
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
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::thread;

    use super::*;
    use dashcore::network::message::NetworkMessage;
    use dashcore::{Address, BlockHash, Network, ScriptBuf, Transaction, TxIn, TxOut};
    use key_wallet::transaction_checking::TransactionContext;
    use key_wallet_manager::test_utils::MockWallet;
    use test_case::test_case;

    use crate::sync::{SyncManager, SyncState};
    use crate::test_utils::{test_socket_address, MockNetworkManager};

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

    fn create_test_manager(
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<MockNetworkManager>) {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let rx = Arc::new(MockNetworkManager::new());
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
    async fn test_activation_fetch_all() {
        let peer = test_socket_address(1);
        let (mut manager, requests, rx) = create_test_manager();
        manager.activate_peer(peer, &requests).await.unwrap();

        // FetchAll activation sends filterclear then mempool to the chosen peer
        let sent = rx.sent_to_messages().await;
        assert!(matches!(&sent[0], (p, NetworkMessage::FilterClear) if *p == peer));
        assert!(matches!(&sent[1], (p, NetworkMessage::MemPool) if *p == peer));
        assert!(matches!(manager.peers.get(&peer), Some(Some(_))));
    }

    #[tokio::test]
    async fn test_activation_bloom_filter_skips_empty_wallet() {
        let (mut manager, requests, rx) = create_bloom_manager();
        manager.activate_peer(test_socket_address(1), &requests).await.unwrap();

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
        let (mut manager, requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1u8; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // First call should add to pending
        let events = manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert!(events.is_empty());
        assert!(manager.pending_requests.contains_key(&txid));

        // Second call with same txid should be filtered out
        let events = manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert!(events.is_empty());
        assert_eq!(manager.pending_requests.len(), 1);
    }

    #[tokio::test]
    async fn test_handle_inv_capacity_limit() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());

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
        let events = manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert!(events.is_empty());
        assert!(!manager.pending_requests.contains_key(&new_txid));
    }

    #[tokio::test]
    async fn test_handle_inv_caps_each_peer_queue() {
        let (mut manager, requests, _rx) = create_test_manager();
        let flooder = test_socket_address(1);
        let other = test_socket_address(2);
        manager.activate_peer(flooder, &requests).await.unwrap();
        manager.activate_peer(other, &requests).await.unwrap();

        let flood: Vec<Inventory> = (0..MAX_INV_SIZE as u32 + 1)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[0..4].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();
        manager.handle_inv(&flood, flooder, &requests).await.unwrap();
        let flooder_queue = manager.peers[&flooder].as_ref().unwrap();
        assert_eq!(manager.pending_requests.len() + flooder_queue.len(), MAX_INV_SIZE);

        let txid = Txid::from_byte_array([0xff; 32]);
        manager.handle_inv(&[Inventory::Transaction(txid)], other, &requests).await.unwrap();
        assert!(manager.peers[&other].as_ref().unwrap().contains(&txid));
    }

    #[tokio::test]
    async fn test_announcement_behind_spam_is_requested() {
        let (mut manager, requests, rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.activate_peer(peer, &requests).await.unwrap();

        let spam: Vec<Transaction> = (0..1000).map(test_transaction).collect();
        let inv: Vec<Inventory> = spam.iter().map(|tx| Inventory::Transaction(tx.txid())).collect();
        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        let payment = Inventory::Transaction(test_transaction(1000).txid());
        manager.handle_inv(&[payment], peer, &requests).await.unwrap();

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
            manager.activate_peer(flooder, &requests).await.unwrap();
            manager.activate_peer(payer, &requests).await.unwrap();

            let spam: Vec<Transaction> = (0..1000).map(test_transaction).collect();
            let inv: Vec<Inventory> =
                spam.iter().map(|tx| Inventory::Transaction(tx.txid())).collect();
            manager.handle_inv(&inv, flooder, &requests).await.unwrap();
            let payment = Inventory::Transaction(test_transaction(1000).txid());
            manager.handle_inv(&[payment], payer, &requests).await.unwrap();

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

    #[test]
    fn test_prune_pending_requests_timeout() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));

        let mut manager = MempoolManager::new(
            wallet,
            MempoolStrategy::FetchAll,
            1000,
            0,
            BroadcastConfig::default(),
        );

        let fresh_txid = Txid::from_byte_array([1; 32]);
        let stale_txid = Txid::from_byte_array([2; 32]);

        manager.pending_requests.insert(fresh_txid, Instant::now());
        manager
            .pending_requests
            .insert(stale_txid, Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1));

        manager.prune_pending_requests();

        assert!(manager.pending_requests.contains_key(&fresh_txid));
        assert!(!manager.pending_requests.contains_key(&stale_txid));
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
        let (mut manager, requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let inv = vec![
            Inventory::Block(BlockHash::all_zeros()),
            Inventory::Transaction(Txid::from_byte_array([1u8; 32])),
        ];

        let events = manager.handle_inv(&inv, peer, &requests).await.unwrap();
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
        manager.pending_requests.insert(txid, Instant::now());
        assert!(manager.pending_requests.contains_key(&txid));

        manager.handle_tx(tx, test_socket_address(1), &requests).await.unwrap();
        // Pending request should be cleared regardless of relevance
        assert!(!manager.pending_requests.contains_key(&txid));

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

    #[tokio::test]
    async fn test_bloom_filter_loaded_with_addresses() {
        let addr = test_address(0xab);

        let (mut manager, requests, rx) = create_bloom_manager_with_addresses(vec![addr]);
        manager.activate_peer(test_socket_address(1), &requests).await.unwrap();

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
        let (mut manager, requests, _rx) = create_test_manager();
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

        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            100
        );
    }

    #[tokio::test]
    async fn test_send_queued_drains_after_response() {
        let (mut manager, requests, _rx) = create_test_manager();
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

        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert_eq!(manager.pending_requests.len(), MAX_IN_FLIGHT);
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            50
        );

        // Simulate receiving 10 responses (freeing 10 slots)
        let pending_txids: Vec<Txid> = manager.pending_requests.keys().take(10).copied().collect();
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
        let (mut manager, requests, _rx) = create_test_manager();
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
        manager.peers.insert(peer, Some(VecDeque::from([txid])));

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
        let (mut manager, _requests, _rx) = create_test_manager();

        manager.pending_requests.insert(Txid::from_byte_array([1; 32]), Instant::now());
        manager
            .peers
            .insert(test_socket_address(1), Some(VecDeque::from([Txid::from_byte_array([2; 32])])));
        let txid3 = Txid::from_byte_array([3; 32]);
        manager.pending_is_locks.insert(txid3, (dummy_instant_lock(txid3), Instant::now()));

        manager.clear_pending();

        assert!(manager.pending_requests.is_empty());
        assert!(manager.peers.is_empty());
        assert!(manager.pending_is_locks.is_empty());
    }

    #[tokio::test]
    async fn test_send_queued_noop_at_capacity() {
        let (mut manager, requests, _rx) = create_test_manager();

        // Fill pending to MAX_IN_FLIGHT
        for i in 0..MAX_IN_FLIGHT as u16 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            manager.pending_requests.insert(Txid::from_byte_array(bytes), Instant::now());
        }

        // Add something to the queue on an activated peer
        manager.peers.insert(
            test_socket_address(1),
            Some(VecDeque::from([Txid::from_byte_array([0xff; 32])])),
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
        let (mut manager, requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        // Fill pending to capacity so items go to queue
        for i in 0..MAX_IN_FLIGHT as u16 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            manager.pending_requests.insert(Txid::from_byte_array(bytes), Instant::now());
        }

        let txid = Txid::from_byte_array([0xff; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // First call enqueues
        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert_eq!(
            manager.peers.values().filter_map(|v| v.as_ref()).map(|q| q.len()).sum::<usize>(),
            1
        );

        // Second call with same txid should be deduped
        manager.handle_inv(&inv, peer, &requests).await.unwrap();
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
        let (mut manager, requests, _rx) = create_test_manager();
        let leaving = test_socket_address(1);
        let staying = test_socket_address(2);
        manager.activate_peer(leaving, &requests).await.unwrap();
        manager.activate_peer(staying, &requests).await.unwrap();
        let announced: Vec<Inventory> = (0..MAX_IN_FLIGHT as u32 + 1)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[0..4].copy_from_slice(&i.to_le_bytes());
                Inventory::Transaction(Txid::from_byte_array(bytes))
            })
            .collect();
        manager.handle_inv(&announced, leaving, &requests).await.unwrap();
        manager.handle_inv(&announced[MAX_IN_FLIGHT..], staying, &requests).await.unwrap();
        let Inventory::Transaction(queued) = announced[MAX_IN_FLIGHT] else {
            unreachable!()
        };
        assert!(manager.peers[&leaving].as_ref().unwrap().contains(&queued));

        manager.handle_peer_disconnected(leaving);

        assert!(!manager.peers.contains_key(&leaving));
        assert!(manager.peers[&staying].as_ref().unwrap().contains(&queued));
    }

    #[test]
    fn test_peer_disconnected_no_peers_drops_queue() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);

        manager.peers.insert(peer, Some(VecDeque::from([Txid::from_byte_array([1; 32])])));

        manager.handle_peer_disconnected(peer);

        assert!(manager.peers.is_empty());
    }

    #[test]
    fn test_prune_pending_requeues_to_activated_peer() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1; 32]);
        manager
            .pending_requests
            .insert(txid, Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1));

        manager.prune_pending_requests();

        assert!(!manager.pending_requests.contains_key(&txid));
        assert!(manager.peers[&peer].as_ref().unwrap().contains(&txid));
    }

    #[test]
    fn test_prune_pending_drops_when_no_peers() {
        let (mut manager, _requests, _rx) = create_test_manager();

        let txid = Txid::from_byte_array([1; 32]);
        manager
            .pending_requests
            .insert(txid, Instant::now() - PENDING_REQUEST_TIMEOUT - Duration::from_secs(1));

        manager.prune_pending_requests();

        assert!(!manager.pending_requests.contains_key(&txid));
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

        manager.activate_peer(peer, &requests).await.unwrap();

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
        let (mut manager, requests, _rx) = create_test_manager();
        let peer = test_socket_address(1);
        manager.peers.insert(peer, Some(VecDeque::new()));

        let txid = Txid::from_byte_array([1u8; 32]);
        let inv = vec![Inventory::Transaction(txid)];

        // A fresh seen_txids entry should cause handle_inv to skip the txid
        manager.seen_txids.insert(txid, Instant::now());
        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert!(manager.pending_requests.is_empty(), "seen txid should be skipped");

        // An expired entry should allow the txid to be accepted again
        manager.seen_txids.insert(txid, Instant::now() - SEEN_TXID_EXPIRY - Duration::from_secs(1));
        manager.handle_inv(&inv, peer, &requests).await.unwrap();
        assert!(
            manager.pending_requests.contains_key(&txid),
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
        assert!(manager.seen_txids.contains_key(&txid));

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
        manager.handle_peer_connected(test_socket_address(2));
        let processed = wallet.read().await.processed_transactions();

        manager.handle_tx(test_transaction(1), test_socket_address(1), &requests).await.unwrap();
        let dropped = test_transaction(2).txid();
        manager.handle_tx(test_transaction(2), test_socket_address(1), &requests).await.unwrap();
        assert_eq!(manager.transactions.len(), 1);
        assert!(!manager.transactions.contains_key(&dropped));
        assert!(!processed.lock().await.contains(&dropped));
        assert!(manager.seen_txids.contains_key(&dropped));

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

        let newest: HashSet<Txid> = (7..10).map(|v| test_transaction(v).txid()).collect();
        assert_eq!(manager.seen_txids.keys().copied().collect::<HashSet<_>>(), newest);
    }

    #[test]
    fn test_seen_txids_drops_expired_before_oldest() {
        let (mut manager, _requests, _rx) = create_test_manager();
        manager.max_seen_txids = 3;
        let [a, b, c, d, e, f, g] = [1, 2, 3, 4, 5, 6, 7].map(|v| test_transaction(v).txid());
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

    #[test]
    fn test_peer_disconnect_keeps_other_peers_intact() {
        let (mut manager, _requests, _rx) = create_test_manager();
        let peer1 = test_socket_address(1);
        let peer2 = test_socket_address(2);

        // Both activated
        manager.peers.insert(peer1, Some(VecDeque::new()));
        manager.peers.insert(peer2, Some(VecDeque::from([Txid::from_byte_array([1; 32])])));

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

    /// How a transaction that wins or confirms reaches the manager.
    #[derive(Clone, Copy, Debug)]
    enum Arrival {
        Block,
        LockOnly,
        BodyThenLock,
        LockThenBody,
    }

    fn spend(outpoint: OutPoint, value: u64) -> Transaction {
        Transaction {
            input: vec![TxIn {
                previous_output: outpoint,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value,
                script_pubkey: ScriptBuf::new(),
            }],
            ..test_transaction(2)
        }
    }

    async fn deliver(
        manager: &mut MempoolManager<MockWallet>,
        network: &Arc<dyn NetworkManager>,
        tx: &Transaction,
        arrival: Arrival,
        is_relevant: bool,
    ) -> Vec<SyncEvent> {
        let txid = tx.txid();
        let inputs: Vec<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
        let block = SyncEvent::BlockProcessed {
            block_hash: BlockHash::all_zeros(),
            height: 100,
            wallets: BTreeSet::new(),
            new_scripts: BTreeMap::new(),
            confirmed_txids: is_relevant.then_some(txid).into_iter().collect(),
            spent_outpoints: inputs.iter().map(|input| (*input, txid)).collect(),
        };
        let lock = SyncEvent::InstantLockReceived {
            instant_lock: InstantLock {
                inputs,
                ..dummy_instant_lock(txid)
            },
            validated: true,
        };
        manager.wallet.write().await.set_mempool_relevant(is_relevant);
        let peer = test_socket_address(1);
        let mut events = Vec::new();
        if matches!(arrival, Arrival::BodyThenLock) {
            events.extend(manager.handle_tx(tx.clone(), peer, network).await.unwrap());
        }
        let event = if matches!(arrival, Arrival::Block) {
            block
        } else {
            lock
        };
        events.extend(manager.handle_sync_event(&event, network).await.unwrap());
        if matches!(arrival, Arrival::LockThenBody) {
            events.extend(manager.handle_tx(tx.clone(), peer, network).await.unwrap());
        }
        events
    }

    /// Dispatches `tx` locally and brings its broadcast to `status`.
    async fn dispatch(
        manager: &mut MempoolManager<MockWallet>,
        network: &Arc<dyn NetworkManager>,
        tx: &Transaction,
        status: BroadcastStatus,
    ) {
        let txid = tx.txid();
        manager.wallet.write().await.set_mempool_relevant(true);
        manager.handle_tx(tx.clone(), LOCAL_SENTINEL, network).await.unwrap();
        match status {
            BroadcastStatus::Pending => {}
            BroadcastStatus::Uncertain => {
                let deadline = Instant::now() + BroadcastConfig::default().acceptance_timeout;
                manager.expire_broadcasts_at(deadline);
            }
            BroadcastStatus::Conflicted {
                ..
            } => panic!("reached through `deliver`"),
            BroadcastStatus::Accepted => {
                let holdout = *manager.broadcasts[&txid].holdout.iter().next().unwrap();
                let inv = [Inventory::Transaction(txid)];
                manager.handle_inv(&inv, holdout, network).await.unwrap();
            }
        }
        assert_eq!(manager.broadcasts[&txid].status, status);
    }

    fn create_manager_with_two_peers(
    ) -> (MempoolManager<MockWallet>, Arc<dyn NetworkManager>, Arc<MockNetworkManager>) {
        let (mut manager, requests, rx) = create_test_manager();
        manager.handle_peer_connected(test_socket_address(1));
        manager.handle_peer_connected(test_socket_address(2));
        (manager, requests, rx)
    }

    /// Returns each broadcast that `events` end as conflicted, with the winner.
    fn conflicts(events: &[SyncEvent]) -> BTreeMap<Txid, Txid> {
        let ended: Vec<(Txid, Txid)> = events
            .iter()
            .filter_map(|event| match event {
                SyncEvent::TransactionBroadcastResult {
                    txid,
                    result:
                        BroadcastResult::Conflicted {
                            by,
                        },
                } => Some((*txid, *by)),
                _ => None,
            })
            .collect();
        let by_txid: BTreeMap<Txid, Txid> = ended.iter().copied().collect();
        assert_eq!(by_txid.len(), ended.len(), "one result per broadcast");
        by_txid
    }

    /// A winner ends the broadcast that spends the same coin and the one built on it. When a peer
    /// relayed the parent, as for a payment to us that its sender replaced, only the child is ours.
    #[test_case(Arrival::Block)]
    #[test_case(Arrival::LockOnly)]
    #[test_case(Arrival::BodyThenLock)]
    #[test_case(Arrival::LockThenBody)]
    #[tokio::test]
    async fn test_conflicting_transaction_ends_broadcasts(arrival: Arrival) {
        let coin = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let parent = spend(coin, 900);
        let child = spend(OutPoint::new(parent.txid(), 0), 800);
        let winner = spend(coin, 700);
        let unrelated = spend(OutPoint::new(Txid::from_byte_array([1; 32]), 1), 600);
        let later = Instant::now() + REBROADCAST_INTERVAL + Duration::from_secs(1);

        let statuses =
            [BroadcastStatus::Pending, BroadcastStatus::Uncertain, BroadcastStatus::Accepted];
        for status in statuses {
            for (parent_is_ours, winner_is_relevant) in
                [(true, true), (true, false), (false, true), (false, false)]
            {
                let case = format!("{status:?}, {parent_is_ours}, {winner_is_relevant}");
                let (mut manager, requests, rx) = create_manager_with_two_peers();
                let mut expected = BTreeMap::from([(child.txid(), winner.txid())]);
                if parent_is_ours {
                    dispatch(&mut manager, &requests, &parent, status).await;
                    expected.insert(parent.txid(), winner.txid());
                } else {
                    manager.wallet.write().await.set_mempool_relevant(true);
                    let peer = test_socket_address(1);
                    manager.handle_tx(parent.clone(), peer, &requests).await.unwrap();
                }
                dispatch(&mut manager, &requests, &child, status).await;

                let events =
                    deliver(&mut manager, &requests, &winner, arrival, winner_is_relevant).await;

                assert_eq!(conflicts(&events), expected, "{case}");
                let repeated =
                    deliver(&mut manager, &requests, &winner, Arrival::Block, true).await;
                assert_eq!(conflicts(&repeated), BTreeMap::new(), "reported once: {case}");
                dispatch(&mut manager, &requests, &unrelated, BroadcastStatus::Pending).await;
                rx.clear_sent().await;
                manager.rebroadcast_if_due_at(&requests, later).await;
                let sent: Vec<Txid> = rx
                    .sent_to_messages()
                    .await
                    .into_iter()
                    .map(|(_, message)| message)
                    .chain(rx.broadcast_messages().await)
                    .filter_map(|message| match message {
                        NetworkMessage::Tx(tx) => Some(tx.txid()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(sent, [unrelated.txid()], "an ended broadcast is not resent: {case}");

                rx.clear_sent().await;
                manager.wallet.write().await.set_mempool_relevant(true);
                let processed = manager.wallet.read().await.processed_transactions();
                processed.lock().await.clear();
                let again = manager.handle_tx(child.clone(), LOCAL_SENTINEL, &requests).await;
                let expected = BTreeMap::from([(child.txid(), winner.txid())]);
                assert_eq!(conflicts(&again.unwrap()), expected, "{case}");
                assert!(drain_tx_sends(&rx).await.is_empty(), "{case}");
                assert!(processed.lock().await.is_empty(), "the wallet gets no copy: {case}");
            }
        }
    }

    #[test_case(Arrival::Block)]
    #[test_case(Arrival::LockOnly)]
    #[test_case(Arrival::BodyThenLock)]
    #[test_case(Arrival::LockThenBody)]
    #[tokio::test]
    async fn test_lock_or_block_of_a_broadcast_keeps_its_child(arrival: Arrival) {
        let parent = spend(OutPoint::new(Txid::from_byte_array([1; 32]), 0), 900);
        let child = spend(OutPoint::new(parent.txid(), 0), 800);
        let (mut manager, requests, _rx) = create_manager_with_two_peers();
        dispatch(&mut manager, &requests, &parent, BroadcastStatus::Pending).await;
        dispatch(&mut manager, &requests, &child, BroadcastStatus::Pending).await;

        let events = deliver(&mut manager, &requests, &parent, arrival, true).await;

        assert_eq!(conflicts(&events), BTreeMap::new());
        assert_eq!(accepted_event_count(&events), 1, "only the parent is settled");
        assert_eq!(manager.broadcasts[&child.txid()].status, BroadcastStatus::Pending);
        let both = [&parent, &child];
        let block = SyncEvent::BlockProcessed {
            block_hash: BlockHash::all_zeros(),
            height: 101,
            wallets: BTreeSet::new(),
            new_scripts: BTreeMap::new(),
            confirmed_txids: both.iter().map(|tx| tx.txid()).collect(),
            spent_outpoints: both
                .iter()
                .map(|tx| (tx.input[0].previous_output, tx.txid()))
                .collect(),
        };
        let events = manager.handle_sync_event(&block, &requests).await.unwrap();
        assert_eq!(conflicts(&events), BTreeMap::new());
        assert_eq!(accepted_event_count(&events), 1);
    }

    /// An announcement alone does not prove that the beaten transaction won after all.
    #[test_case(Arrival::LockOnly, Arrival::Block; "a block overturns the lock of the winner")]
    #[test_case(Arrival::Block, Arrival::LockOnly; "a lock overturns the block of the winner")]
    #[tokio::test]
    async fn test_conflicted_broadcast_is_accepted_once_it_wins(beaten_by: Arrival, wins: Arrival) {
        let coin = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let (loser, winner) = (spend(coin, 900), spend(coin, 700));
        let (mut manager, requests, _rx) = create_manager_with_two_peers();
        dispatch(&mut manager, &requests, &loser, BroadcastStatus::Pending).await;
        let holdout = *manager.broadcasts[&loser.txid()].holdout.iter().next().unwrap();
        deliver(&mut manager, &requests, &winner, beaten_by, true).await;

        let inv = [Inventory::Transaction(loser.txid())];
        assert!(manager.handle_inv(&inv, holdout, &requests).await.unwrap().is_empty());

        let events = deliver(&mut manager, &requests, &loser, wins, true).await;
        assert_eq!(accepted_event_count(&events), 1);
        assert!(!manager.broadcasts.contains_key(&loser.txid()));
    }

    #[test_case(true; "relevant winner")]
    #[test_case(false; "irrelevant winner")]
    #[tokio::test]
    async fn test_body_of_a_locked_winner_ends_a_broadcast_sent_before_it(is_relevant: bool) {
        let coin = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let (loser, winner) = (spend(coin, 900), spend(coin, 700));
        let (mut manager, requests, _rx) = create_manager_with_two_peers();
        deliver(&mut manager, &requests, &winner, Arrival::LockOnly, is_relevant).await;
        dispatch(&mut manager, &requests, &loser, BroadcastStatus::Pending).await;
        manager.wallet.write().await.set_mempool_relevant(is_relevant);

        let peer = test_socket_address(1);
        let events = manager.handle_tx(winner.clone(), peer, &requests).await.unwrap();

        assert_eq!(conflicts(&events), BTreeMap::from([(loser.txid(), winner.txid())]));
    }

    /// The wallet may refuse a transaction dispatched after the lock of the one it conflicts
    /// with, and then removes nothing when the winner is mined.
    #[test_case(true; "relevant winner")]
    #[test_case(false; "irrelevant winner")]
    #[tokio::test]
    async fn test_block_ends_a_broadcast_sent_after_the_winner_was_locked(is_relevant: bool) {
        let coin = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let (loser, winner) = (spend(coin, 900), spend(coin, 700));
        let (mut manager, requests, _rx) = create_manager_with_two_peers();
        deliver(&mut manager, &requests, &winner, Arrival::BodyThenLock, is_relevant).await;
        manager.wallet.write().await.set_mempool_relevant(false);
        manager.handle_tx(loser.clone(), LOCAL_SENTINEL, &requests).await.unwrap();

        let events = deliver(&mut manager, &requests, &winner, Arrival::Block, is_relevant).await;

        assert_eq!(conflicts(&events), BTreeMap::from([(loser.txid(), winner.txid())]));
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
        let events = manager.handle_inv(&inv, recipient, &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Pending);

        // Echo from the holdout peer proves propagation
        let events = manager.handle_inv(&inv, holdout, &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1);
        assert_eq!(manager.broadcasts[&txid].status, BroadcastStatus::Accepted);

        // A repeat announcement must not emit a second event
        let events = manager.handle_inv(&inv, holdout, &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0);
    }

    #[tokio::test]
    async fn test_echo_detected_when_mempool_full() {
        let wallet = Arc::new(RwLock::new(MockWallet::new()));
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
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
        let events = manager.handle_inv(&inv, holdout, &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 1);
    }

    #[tokio::test]
    async fn test_timeout_uncertain_then_late_echo_upgrades() {
        let (mut manager, requests, _rx) = create_test_manager();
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
        let events = manager.handle_inv(&inv, holdout, &requests).await.unwrap();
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
        let requests: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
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
        let events = manager.handle_inv(&inv, holdout1, &requests).await.unwrap();
        assert_eq!(accepted_event_count(&events), 0, "one echo below threshold");

        let events = manager.handle_inv(&inv, holdout2, &requests).await.unwrap();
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
}
