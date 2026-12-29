use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

// Tokio's clock, so tests can pause time to drive the request-timeout machinery.
use tokio::time::{self, Instant};

use dashcore::network::constants::ServiceFlags;
use dashcore::network::message::NetworkMessage;
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{broadcast, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MAX_ADDR_PER_MESSAGE: usize = 1000;

use crate::error::{NetworkError, NetworkResult};
use crate::network::clock::TokioClock;
use crate::network::costs::{ChargeId, Ledger, ResponseCosts};
use crate::network::hub::{Conn, Offer};
use crate::network::ledger::{self, BlockReason, Horizon, RequestLedger};
use crate::network::legacy::bans::{Ban, Bans};
use crate::network::legacy::discovery::PeerDiscoverer;
use crate::network::legacy::inbox::Inbox;
use crate::network::legacy::peer::{ConnectedPeer, DisconnectedPeer, PeerEvent, PeerHandle};
use crate::network::legacy::peer_set::{Admission, PeerSet};
use crate::network::limiter::{link_silent, PeerFlow, FLOW_TICK, SLOW_RATE_FRACTION};
use crate::network::limits::{
    request_timeout, Keyless, BAD_LAG_FLOOR_MS, BAD_LAG_MULTIPLIER, CONNECT_CHUNK,
    CONNECT_DEADLINE, DIAL_MARGIN, FILL_TICK, REQUEST_TIMEOUT, SWAP_BACK_AFTER, SWAP_COOLDOWN,
};
use crate::network::registry::{Registry, SpvRoute};
use crate::network::stall::{Observed, StallJudge, Verdict, TIMEOUT_CHECK};
use crate::network::{
    CappedHub, InboundMessage, MessageType, Misbehaviour, NetworkEvent, NetworkManager, PeerId,
    PeerRef, PeerRefInner, RequestId, SubCap, Subscription, TransportPreference,
};
use crate::ClientConfig;
use async_trait::async_trait;
use dash_clock::Clock;
use dash_p2p_core::CommandString;

pub struct NetworkState {
    pub(crate) connected: PeerSet,
    pub(crate) open: parking_lot::Mutex<HashSet<crate::network::ConnId>>,
    pub discoverer: Mutex<PeerDiscoverer>,
    pub bans: Bans,
    pub(crate) wake: Notify,
    pub(crate) keyless: parking_lot::Mutex<Keyless>,
    pub ledger: Arc<RequestLedger>,
    charge_owners: parking_lot::Mutex<HashMap<(PeerId, ChargeId), Arc<Ledger>>>,
    pub hub: Arc<CappedHub>,
    pub registry: parking_lot::Mutex<Registry>,
    #[cfg(test)]
    pub hub_offers: AtomicU64,
    /// Held by a test to stop the pump between a departure's two steps.
    #[cfg(test)]
    pub departing: Mutex<()>,
    /// Taken by the router between its peer snapshot and `route_ledger`: it signals the
    /// sender, then waits on the receiver.
    #[cfg(test)]
    pub before_route_ledger: parking_lot::Mutex<Option<RouterHold>>,
    /// Set by a test whose timeout monitor also sees a peer whose bytes grow, so our link works.
    #[cfg(test)]
    witness: AtomicBool,
    pub inbound: Inbox,
    pub bytes: AtomicU64,
    pub peer_wake: Notify,
    pub costs: Arc<ResponseCosts>,
    pub max_peers: usize,
    pub required_services: ServiceFlags,
    pub user_agent: String,
    pub transport_preference: TransportPreference,
    /// Whether the timeout monitor sees our own link stalled.
    link_stalled: AtomicBool,
    /// Whether the flow controller's last tick saw our own link silent.
    link_silent: AtomicBool,
    /// Whether the supervisor still has to look for a replacement of a slow peer.
    swap_wanted: AtomicBool,
}

impl NetworkState {
    /// Whether our own link looks stalled. A silent tick counts at once, the timeout monitor
    /// sees a stall only after the request timeout.
    fn link_looks_stalled(&self) -> bool {
        self.link_silent.load(Ordering::Relaxed) || self.link_stalled.load(Ordering::Relaxed)
    }
}

impl NetworkState {
    /// PLAN-r3 §2.5.5's legacy rule, judged by what `peer` captured at connect: a manual or
    /// local peer loses only that connection; any other peer's address is banned and every
    /// connection at it closed.
    pub(crate) async fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
        let (id, manual, local) = match peer.handle {
            PeerRefInner::Legacy {
                id,
                manual,
                local,
            } => (id, manual, local),
            PeerRefInner::Router {
                ..
            } => return,
        };
        tracing::warn!(target: "dash_spv::network", "{} misbehaved: {:?}", peer.addr, why);
        let exempt = manual || local;
        if why.kicks() {
            if !exempt {
                self.bans.ban(peer.addr, Ban::Kicked).await;
                self.connected.read().await.iter().filter(|p| p.id() == id).for_each(|p| p.close());
            }
            return;
        }
        if !exempt {
            self.bans.ban(peer.addr, Ban::Misbehaved).await;
        }
        for p in self.connected.read().await.iter() {
            if p.id() == id || (!exempt && p.addr() == peer.addr) {
                p.close();
            }
        }
    }
}

pub struct PeerNetworkManager {
    state: Arc<NetworkState>,
    /// Where misbehaviour reports run, so a caller outside the runtime can report.
    runtime: tokio::runtime::Handle,
    shutdown: CancellationToken,
    session: Mutex<CancellationToken>,
}

impl Drop for PeerNetworkManager {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

impl PeerNetworkManager {
    pub async fn new(config: &ClientConfig) -> Self {
        let max_peers = config.max_peers.max(1) as usize;
        // NETWORK is unconditional: the block pipeline asks for full blocks at
        // arbitrary historical heights (and the gap-limit rescan far more so), which
        // a NETWORK_LIMITED peer stops serving past its last ~288 blocks.
        let mut required_services = ServiceFlags::NETWORK;
        // A filter-syncing client can only use peers that serve compact filters
        // (BIP157 — the same flag also covers compact filter headers).
        if config.enable_filters {
            required_services |= ServiceFlags::COMPACT_FILTERS;
        }
        // Mempool tracking sends `mempool` to every activated peer, and `filterload`
        // too under the BloomFilter strategy. A peer with bloom filters disabled
        // answers the first by dropping us and the second, per BIP111, by banning us.
        if config.enable_mempool_tracking {
            required_services |= ServiceFlags::BLOOM;
        }

        let hub = Arc::new(CappedHub::new());
        let ledger = Arc::new(RequestLedger::new(Arc::new(TokioClock), hub.clone()));
        let state = Arc::new(NetworkState {
            connected: PeerSet::new(30),
            open: Default::default(),
            discoverer: Mutex::new(PeerDiscoverer::new(config)),
            bans: Bans::new(config.peers.iter().copied()),
            wake: Notify::new(),
            keyless: Default::default(),
            ledger: ledger.clone(),
            charge_owners: Default::default(),
            hub,
            registry: parking_lot::Mutex::default(),
            #[cfg(test)]
            hub_offers: AtomicU64::new(0),
            #[cfg(test)]
            departing: Mutex::new(()),
            #[cfg(test)]
            witness: AtomicBool::new(false),
            #[cfg(test)]
            before_route_ledger: parking_lot::Mutex::default(),
            inbound: Inbox::with_ledger(ledger),
            bytes: AtomicU64::new(0),
            peer_wake: Notify::new(),
            costs: Arc::new(ResponseCosts::new()),
            max_peers,
            required_services,
            user_agent: config.user_agent.clone(),
            transport_preference: config.transport_preference,
            link_stalled: AtomicBool::new(false),
            link_silent: AtomicBool::new(false),
            swap_wanted: AtomicBool::new(false),
        });
        let shutdown = CancellationToken::new();

        spawn_pump(state.clone(), shutdown.clone());
        spawn_router(state.clone(), shutdown.clone());
        spawn_timeout_monitor(state.clone(), shutdown.clone());
        spawn_flow_controller(state.clone(), shutdown.clone());

        PeerNetworkManager {
            state,
            runtime: tokio::runtime::Handle::current(),
            session: Mutex::new(shutdown.child_token()),
            shutdown,
        }
    }
}

#[async_trait]
impl NetworkManager for PeerNetworkManager {
    /// Connect to peers and announce them. Separate from `new` so `PeerConnected` and
    /// `PeersUpdated` fire only after the sync managers have subscribed; otherwise they
    /// are lost and e.g. the mempool never sends `filterload`.
    async fn start(&self) {
        let session = {
            let mut session = self.session.lock().await;
            if session.is_cancelled() {
                *session = self.shutdown.child_token();
            }
            session.clone()
        };
        // Non-blocking: the supervisor connects peers in the background and announces each,
        // so sync starts on the first decent one.
        spawn_peer_supervisor(self.state.clone(), session);
    }

    /// Disconnect and announce every peer, and forget the requests in play, so none
    /// of them reaches the peers of the next `start()`.
    async fn stop(&self) {
        tracing::info!(target: "dash_spv::network", "network manager stopping: cancelling peers");
        let session = self.session.lock().await;
        session.cancel();
        self.state.ledger.clear();
        release_charges(&self.state);
        let disconnected = self.state.connected.clear().await;
        for id in &disconnected {
            self.state.hub.disconnect(id.key());
        }
        tracing::info!(
            target: "dash_spv::network",
            "network manager stopping: disconnected {} peer(s) {:?}",
            disconnected.len(),
            disconnected.iter().map(|id| id.addr()).collect::<Vec<_>>(),
        );
        self.state.keyless.lock().0.clear();
    }

    fn enqueue(&self, msg: NetworkMessage) -> bool {
        if ledger::untracked_refuses(&msg) || !self.state.keyless.lock().push(msg) {
            return false;
        }
        self.state.wake.notify_one();
        true
    }

    async fn send_to(&self, peer: &PeerRef, msg: NetworkMessage) -> bool {
        if ledger::untracked_refuses(&msg) || !self.connection_open(peer) {
            return false;
        }
        let handle = self
            .state
            .connected
            .read()
            .await
            .iter()
            .find(|p| p.id() == peer.id())
            .map(|p| p.handle());
        match handle {
            Some(handle) if !handle.is_closed() => handle.send(&msg).await.is_ok(),
            _ => false,
        }
    }

    fn connection_open(&self, peer: &PeerRef) -> bool {
        self.state.open.lock().contains(&peer.conn())
    }

    /// Broadcast a message to all connected peers
    async fn broadcast(&self, msg: NetworkMessage) -> NetworkResult<()> {
        if ledger::untracked_refuses(&msg) {
            return Err(NetworkError::ProtocolError("a tracked request kind".into()));
        }
        let handles: Vec<PeerHandle> =
            self.state.connected.read().await.iter().map(|p| p.handle()).collect();
        if handles.is_empty() {
            return Err(NetworkError::ConnectionFailed("No connected peers".to_string()));
        }

        let mut writes: FuturesUnordered<_> = handles.iter().map(|peer| peer.send(&msg)).collect();
        let mut delivered = 0;
        while let Some(result) = writes.next().await {
            if result.is_ok() {
                delivered += 1;
            }
        }
        if delivered == 0 {
            return Err(NetworkError::ConnectionFailed("All broadcast sends failed".to_string()));
        }
        Ok(())
    }

    /// Inject a message into the local pump as if it arrived from a peer, so
    /// managers process it through the same path. Uses the `0.0.0.0:0` sentinel
    /// address that managers treat as locally-originated.
    fn dispatch_local(&self, msg: NetworkMessage) -> bool {
        let Some(msg) = InboundMessage::normalize(msg) else {
            tracing::warn!("Local message refused during the consensus round trip");
            return false;
        };
        let queued = self.state.inbound.push_local(msg);
        if !queued {
            tracing::debug!("Local message refused because the queue is full");
        }
        queued
    }

    async fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
        let state = Arc::downgrade(&self.state);
        let wake = Arc::new(move || {
            if let Some(state) = state.upgrade() {
                state.wake.notify_one();
            }
        });
        Subscription::new(&self.state.hub, kinds, cap, self.state.ledger.clone(), wake)
    }

    fn request_answered(&self, id: RequestId) {
        self.state.ledger.request_answered(id);
        self.state.wake.notify_one();
    }

    fn cancel(&self, id: RequestId) {
        self.state.ledger.cancel(id);
        self.state.wake.notify_one();
    }

    fn tip(&self) -> u32 {
        self.state.connected.best_tip()
    }

    async fn connected_count(&self) -> u32 {
        self.state.connected.len().await as u32
    }

    fn disconnects(&self) -> u64 {
        self.state.connected.disconnects()
    }

    async fn connected_peers(&self) -> Vec<SocketAddr> {
        self.state.connected.addresses().await
    }

    async fn connected_peer_refs(&self) -> Vec<PeerRef> {
        self.state
            .connected
            .read()
            .await
            .iter()
            .map(|p| PeerRef::legacy(p.id(), p.protocol_version(), &self.state.bans))
            .collect()
    }

    fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
        let (state, peer, shutdown) = (self.state.clone(), peer.clone(), self.shutdown.clone());
        self.runtime.spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = state.misbehaving(&peer, why) => {}
            }
        });
    }

    fn events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.state.connected.subscribe()
    }
}

fn spawn_router(state: Arc<NetworkState>, shutdown: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let NetworkState {
            wake,
            connected,
            ..
        } = &*state;
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            // Wait for work. `notify` fires both when a message is queued and
            // when a response frees a peer slot.
            if state.ledger.is_empty() && state.keyless.lock().0.is_empty() {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = wake.notified() => continue,
                }
            }

            let peers: Vec<PeerHandle> =
                connected.read().await.iter().map(|p| p.handle()).collect();
            #[cfg(test)]
            hold_router(&state).await;
            let sent = route_ledger(&state, &peers).await + route_keyless(&state, &peers).await;
            drop(peers);

            if sent == 0 {
                // Wait for a response or a kicked peer to free a slot (both notify). The sleep is
                // for what only time brings: a request due a hedge, a refusal that lapses.
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = wake.notified() => {},
                    _ = time::sleep(FLOW_TICK) => {},
                }
            }
        }
    })
}

#[cfg(test)]
type RouterHold = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);

#[cfg(test)]
async fn hold_router(state: &NetworkState) {
    let hold = state.before_route_ledger.lock().take();
    if let Some((reached, resume)) = hold {
        let _ = reached.send(());
        let _ = resume.await;
    }
}

/// Sends the ledger's requests (PLAN-r3 §2.5.3). Each reservation is attached or withdrawn
/// in the step that made it (O13).
async fn route_ledger(state: &NetworkState, peers: &[PeerHandle]) -> usize {
    let (ledger, costs) = (&state.ledger, &state.costs);
    if ledger.is_empty() {
        return 0;
    }
    // Held through the reservations, so a connection that leaves the set meanwhile is
    // reserved nothing after its departure resolves its slots.
    let connected = state.connected.read().await;
    let timeouts: HashMap<PeerId, Duration> =
        connected.iter().map(|p| (p.id(), request_timeout(p.lag_ms()))).collect();
    let peers: Vec<PeerHandle> =
        peers.iter().filter(|p| timeouts.contains_key(&p.id())).cloned().collect();
    let peers = &peers[..];
    ledger.end_pins_off(|pin| timeouts.contains_key(&pin));
    let mut writes = Vec::new();
    {
        for (conn, attempt, msg) in
            ledger.route(peers, costs).into_iter().chain(ledger.hedge(peers, costs))
        {
            let Some(peer) = peers.iter().find(|p| p.id() == conn && !p.is_closed()) else {
                ledger.unreserve(attempt);
                continue;
            };
            let timeout = timeouts.get(&conn).copied().unwrap_or(REQUEST_TIMEOUT);
            let charges = peer.charge_tracked(&msg);
            state
                .charge_owners
                .lock()
                .extend(charges.iter().map(|(_, id)| ((conn, *id), peer.ledger.clone())));
            if let Some(reserved) = ledger.attach(attempt, conn, charges) {
                reserved.send_if_live(timeout, |_, msg| {
                    writes.push((peer.clone(), attempt, msg.clone()))
                });
            }
        }
    }
    drop(connected);
    let sent = writes.len();
    for (peer, attempt, msg) in writes {
        if peer.write(&msg).await.is_err() {
            ledger.unmark_sent(attempt);
        }
    }
    release_charges(state);
    sent
}

/// Sends the queued untracked requests in order, each to the open connection with the least
/// in flight. A failed write closes its connection, so its request goes to another.
async fn route_keyless(state: &NetworkState, peers: &[PeerHandle]) -> usize {
    let mut sent = 0;
    let open = || peers.iter().filter(|p| !p.is_closed() && p.in_flight_bytes() < p.cap());
    while let Some(peer) = open().min_by_key(|p| p.in_flight_bytes()) {
        let Some(queued) = state.keyless.lock().0.pop_front() else {
            break;
        };
        match peer.send(&queued.0).await {
            Ok(()) => sent += 1,
            Err(_) => state.keyless.lock().0.push_front(queued),
        }
    }
    sent
}

/// Releases the charges the ledger resolved without a reply (PLAN-r3 §2.2.7).
fn release_charges(state: &NetworkState) {
    let mut owners = state.charge_owners.lock();
    for key in state.ledger.take_released() {
        if let Some(book) = owners.remove(&key) {
            book.release_ids(&[key.1]);
        }
    }
}

/// Matches a reply in the ledger, then offers it to the hub if a capped subscriber wants its
/// kind (§2.5.2). Nothing is offered while the hub's budget is used up, which blocks every
/// connection. A parked delivery blocks only its connection, whose queue the inbox stops
/// taking from until the hub resumes it; a closing connection is never resumed, so it is
/// marked closed first and never parked (§2.2.6).
async fn offer_capped(
    state: &NetworkState,
    peer: PeerId,
    msg: &Arc<InboundMessage>,
    shutdown: &CancellationToken,
) {
    let (ledger, hub, wire) = (&state.ledger, &state.hub, msg.wire);
    let route = state.registry.lock().route(&CommandString::from_static(msg.cmd()));
    let (kind, matched, mut settle) = match (route, &***msg) {
        // The single ledger entry point for `notfound`: tracked records first, else one
        // untracked record per item it names.
        (SpvRoute::LedgerThen(kind), NetworkMessage::NotFound(inv)) => {
            let settled = ledger.not_found(peer, inv);
            if settled.is_empty() {
                let peers = state.connected.read().await;
                if let Some(book) = peers.iter().find(|p| p.id() == peer) {
                    book.handle().ledger.settle_untracked(msg, wire);
                }
            }
            (kind, None, settled)
        }
        (SpvRoute::Subscribed(kind), reply) => (kind, ledger.response(peer, reply), Vec::new()),
        _ => return,
    };
    let matched = matched.unwrap_or_default();
    settle.extend(matched.settle);
    if !settle.is_empty() || matched.accrue.is_some() {
        let mut owners = state.charge_owners.lock();
        for id in settle {
            if let Some(book) = owners.remove(&(peer, id)) {
                book.settle_id(id, wire);
            }
        }
        if let Some((id, book)) =
            matched.accrue.and_then(|id| owners.get(&(peer, id)).map(|b| (id, b)))
        {
            book.add_bytes(id, wire);
        }
    }
    if !hub.wants(kind) {
        return;
    }
    #[cfg(test)]
    state.hub_offers.fetch_add(1, Ordering::Relaxed);
    if !hub.may_poll() {
        ledger.block_all(BlockReason::Budget, TokioClock.steady());
        while !hub.may_poll() {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = hub.space().notified() => {}
            }
        }
        ledger.unblock_all(BlockReason::Budget, TokioClock.steady());
        state.wake.notify_one();
    }
    let closing = state.inbound.closing(peer);
    if closing {
        hub.disconnect(peer.key());
    }
    let from = msg.sender().cloned().unwrap_or_else(|| PeerRef::legacy(peer, 0, &state.bans));
    let Some(bytes) = msg.retained_bytes() else {
        return;
    };
    let mut offer = hub.offer(from, kind, msg.clone(), bytes, matched.tag.map(|tag| (tag, ())));
    while let Err(p) = offer {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = hub.space().notified() => {}
        }
        offer = hub.offer(p.peer, p.kind, p.msg, p.bytes, p.request);
    }
    if matches!(offer, Ok(Offer::Parked)) && !closing {
        ledger.block(peer, BlockReason::Park, TokioClock.steady());
        state.inbound.park(peer);
    }
}

/// Whether `peer`'s reader waits for queue space, or started waiting since `seen` last
/// recorded its count. Leaves the liveness monitor's [`Inbox::read_blocked`] state alone.
/// The flag is read before the count, so a wait that ends between the reads is caught by
/// the flag and one that starts between them by the count.
fn waited_since(seen: &mut HashMap<PeerId, u64>, inbox: &Inbox, peer: PeerId) -> bool {
    let waiting = inbox.waiting(peer);
    #[cfg(test)]
    inbox.between_reads();
    let waits = inbox.waits(peer);
    let moved = seen.insert(peer, waits).unwrap_or(0) != waits;
    moved || waiting
}

/// Sizes the byte cap of every peer with a [`PeerFlow`] on its own throughput. Each cap
/// follows its peer's share of the client's link, so a full link needs no cap of its own.
/// Also reports how fast each peer serves while serving all it can, for [`underserving_peer`].
fn spawn_flow_controller(state: Arc<NetworkState>, shutdown: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let NetworkState {
            bytes,
            connected,
            peer_wake,
            costs,
            inbound,
            swap_wanted,
            ..
        } = &*state;
        let mut peers: HashMap<PeerId, PeerFlow> = HashMap::new();
        let mut waits: HashMap<PeerId, u64> = HashMap::new();
        let mut last_underserving: Option<SocketAddr> = None;
        // Bytes read, in flight and cap at each peer's last `peer_speed` line. A peer is
        // reported again only once one of them changes, so an idle client stays quiet.
        let mut reported: HashMap<PeerId, (u64, u64, u64)> = HashMap::new();
        let mut reported_bandwidth = None;
        let mut ticks = 0u64;
        let mut ticker = tokio::time::interval(FLOW_TICK);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
            ticks += 1;

            let g = connected.read().await;
            if g.is_empty() {
                continue;
            }
            let live: HashSet<PeerId> = g.iter().map(|p| p.id()).collect();
            peers.retain(|id, _| live.contains(id));
            waits.retain(|id, _| live.contains(id));

            let in_flights: Vec<u64> = g.iter().map(ConnectedPeer::in_flight_bytes).collect();
            let total_in_flight: u64 = in_flights.iter().sum();
            let silent = link_silent(g.iter().zip(&in_flights).map(|(p, &in_flight)| {
                let flow = peers.entry(p.id()).or_insert_with(|| PeerFlow::new(p.bytes_read()));
                (p.bytes_read().saturating_sub(flow.limiter.last_bytes), in_flight)
            }));
            state.link_silent.store(silent, Ordering::Relaxed);
            // By the time the timeout monitor sees a stall the caps would have decayed, so the
            // silent tick itself holds them.
            let stalled = state.link_looks_stalled();
            for (p, &in_flight) in g.iter().zip(&in_flights) {
                let flow = peers.entry(p.id()).or_insert_with(|| PeerFlow::new(p.bytes_read()));
                let blocked = waited_since(&mut waits, inbound, p.id());
                p.set_cap(flow.tick(p.bytes_read(), in_flight, stalled, blocked));
                p.set_serving_rate(flow.serving_rate());
                p.set_served(flow.limiter.served as u64);
            }

            if ticks.is_multiple_of(2) {
                let caps: u64 = g.iter().map(|p| p.cap()).sum();
                reported.retain(|id, _| live.contains(id));
                let mut any_reported = false;
                for p in g.iter() {
                    let flow = &peers[&p.id()];
                    let snapshot = (p.bytes_read(), p.in_flight_bytes(), p.cap());
                    if reported.insert(p.id(), snapshot) == Some(snapshot) {
                        continue;
                    }
                    any_reported = true;
                    tracing::debug!(
                        target: "peer_speed",
                        "peer {}: cap={} KB in_flight={} KB rate={:.2} MB/s served={:.2} MB/s rtt={:.0}ms lag={}ms total={:.1} MB",
                        p.addr(),
                        p.cap() >> 10,
                        p.in_flight_bytes() >> 10,
                        flow.limiter.rate / 1e6,
                        flow.limiter.served / 1e6,
                        flow.limiter.rtt() * 1e3,
                        p.lag_ms(),
                        p.bytes_read() as f64 / 1e6,
                    );
                }
                let bind = if total_in_flight >= caps {
                    "peers"
                } else {
                    "work"
                };
                let snapshot =
                    Some((bytes.load(Ordering::Relaxed), total_in_flight, caps, g.len()));
                if any_reported || reported_bandwidth != snapshot {
                    reported_bandwidth = snapshot;
                    let rate: f64 = peers.values().map(|flow| flow.limiter.rate).sum();
                    tracing::debug!(
                        target: "peer_speed",
                        "bandwidth: {:.1} MB/s bind={} | sum_peer_cap={} in_flight={} KB | rtt={:.0}ms | peers={} | resp KB {:?}",
                        rate / 1e6,
                        bind,
                        caps >> 10,
                        total_in_flight >> 10,
                        total_in_flight as f64 / rate.max(1.0) * 1e3,
                        g.len(),
                        costs.expected_kb(),
                    );
                }
            }

            // Only the transition wakes the supervisor, so a peer with no replacement
            // is not re-probed every tick. A stall of our own link drags every rate down
            // unevenly, so nobody is judged during one and the last verdict stands.
            let underserving = (!stalled).then(|| underserving_peer(&g, inbound)).flatten();
            drop(g);
            if let Some(slow) = underserving.filter(|slow| Some(slow.addr) != last_underserving) {
                tracing::debug!(
                    target: "dash_spv::network",
                    "{} serving at {:.2} MB/s vs best {:.2} MB/s — a replacement is worth probing for",
                    slow.addr,
                    slow.rate as f64 / 1e6,
                    slow.best as f64 / 1e6,
                );
                swap_wanted.store(true, Ordering::Relaxed);
                peer_wake.notify_one();
            }
            if !stalled {
                last_underserving = underserving.map(|slow| slow.addr);
            }
        }
    })
}

/// Sort key for a connected peer's handshake ping: lower is better, and an
/// unmeasured lag (0) sorts as worst.
fn lag_key(peer: &ConnectedPeer) -> u32 {
    match peer.lag_ms() {
        0 => u32::MAX,
        ms => ms,
    }
}

/// The peer supervisor: the single task that owns the connected-peer set, keeping it
/// filled toward `max_peers` with the lowest-latency peers it can find.
///
/// - Below cap it probes candidates in parallel and accepts those with handshake
///   ping under the bad-lag threshold ([`BAD_LAG_MULTIPLIER`]), announcing each so sync
///   starts on the first. A very
///   bad peer is taken only when the set would otherwise be empty.
/// - At cap it waits to be woken by a lost or underserving peer, then probes for a
///   replacement. No periodic improvement pass: each probe costs a full handshake.
/// - Probed-but-unused peers are closed and remembered in the discoverer so
///   later rounds reconnect the best without probing blindly.
struct Supervisor {
    state: Arc<NetworkState>,
    shutdown: CancellationToken,
    /// Lowest handshake ping seen, the reference for the bad-lag threshold.
    best_lag_ms: AtomicU32,
    /// When a slow peer was last swapped out, for [`SWAP_COOLDOWN`].
    last_swap: Mutex<Option<Instant>>,
    /// When each peer was swapped out, for [`SWAP_BACK_AFTER`].
    swapped_out: Mutex<HashMap<SocketAddr, Instant>>,
}

impl Supervisor {
    fn new(state: Arc<NetworkState>, shutdown: CancellationToken) -> Self {
        Supervisor {
            state,
            shutdown,
            best_lag_ms: AtomicU32::new(u32::MAX),
            last_swap: Mutex::new(None),
            swapped_out: Mutex::default(),
        }
    }

    async fn run(self) {
        loop {
            let done = self.repair_round().await;

            tokio::select! {
                _ = self.shutdown.cancelled() => break,
                _ = self.state.peer_wake.notified() => {}
                _ = tokio::time::sleep(FILL_TICK), if !done => {}
            }
        }
    }

    /// Up to `want` peers to dial, for a `swap` none that was itself swapped out lately.
    async fn next_candidates(&self, want: usize, swap: bool) -> Vec<DisconnectedPeer> {
        // Snapshot under the lock, so a ban landing during the wait for it is seen. Live
        // before bans: a peer banned before it leaves the set is seen by one of the reads.
        let mut discoverer = self.state.discoverer.lock().await;
        let mut skip: HashSet<SocketAddr> =
            self.state.connected.read().await.iter().map(|p| p.addr()).collect();
        let stranded = skip.is_empty();
        skip.extend(self.state.bans.banned().await);
        if swap {
            let mut swapped_out = self.swapped_out.lock().await;
            swapped_out.retain(|_, at| at.elapsed() < SWAP_BACK_AFTER);
            skip.extend(swapped_out.keys());
        }
        discoverer.get(want, &skip, stranded, self.bad_lag_ms()).await
    }

    /// The handshake ping from which a candidate is turned away.
    fn bad_lag_ms(&self) -> u32 {
        self.best_lag_ms
            .load(Ordering::Relaxed)
            .saturating_mul(BAD_LAG_MULTIPLIER)
            .max(BAD_LAG_FLOOR_MS)
    }

    /// Whether a handshake ping turns a candidate away. A missing one (0) does.
    fn is_bad_lag(&self, lag: u32) -> bool {
        lag == 0 || lag >= self.bad_lag_ms()
    }

    /// Closes probed-but-unused peers and remembers them for the next round.
    async fn stash_backups(&self, peers: impl IntoIterator<Item = ConnectedPeer>) {
        let mut discoverer = self.state.discoverer.lock().await;
        for peer in peers {
            peer.close();
            discoverer.probed(peer.addr(), peer.lag_ms());
        }
    }

    /// One pass at whatever the peer set needs: fill a deficit, replace a peer that is
    /// underserving the rest, or both. Returns whether the next pass can wait for a wake:
    /// nothing wakes it for the end of a cooldown or of a stall of our link.
    async fn repair_round(&self) -> bool {
        let (deficit, mut slow) = {
            let peers = self.state.connected.read().await;
            let deficit = self.state.max_peers.saturating_sub(peers.len());
            // Only look for a laggard once full: below cap every arrival is wanted anyway.
            // Each swap re-sends the work the old peer held, so at most one per cooldown.
            let cooled = self.last_swap.lock().await.is_none_or(|t| t.elapsed() >= SWAP_COOLDOWN);
            let can_swap = deficit == 0 && cooled && !self.state.link_looks_stalled();
            if can_swap {
                self.state.swap_wanted.store(false, Ordering::Relaxed);
            }
            let slow = can_swap
                .then(|| underserving_peer(&peers, &self.state.inbound))
                .flatten()
                .map(|slow| slow.id);
            (deficit, slow)
        };
        if deficit == 0 && slow.is_none() {
            return self.is_done().await;
        }

        // Scale the probe to the need: a few candidates to find one replacement, a
        // full chunk when several slots are open and sync is waiting on them.
        let want = (deficit.max(1) + DIAL_MARGIN).min(CONNECT_CHUNK);
        let batch = self.next_candidates(want, slow.is_some()).await;
        if batch.is_empty() {
            return self.is_done().await;
        }

        // Take each peer as soon as ITS handshake lands rather than waiting for the batch,
        // so one unreachable address doesn't delay sync. Completion order is itself a
        // latency ranking; the rest of the batch is drained only to bank backups.
        let mut inflight: FuturesUnordered<_> = batch
            .into_iter()
            .map(|c| {
                let addr = c.addr();
                let connect = c.connect(self.state.clone(), self.shutdown.clone());
                async move {
                    let result = tokio::select! {
                        _ = self.shutdown.cancelled() => Err(NetworkError::Timeout),
                        result = tokio::time::timeout(CONNECT_DEADLINE, connect) => {
                            result.unwrap_or(Err(NetworkError::Timeout))
                        }
                    };
                    (addr, result)
                }
            })
            .collect();

        let mut accepted = 0usize;
        let mut leftover: Vec<ConnectedPeer> = Vec::new();
        while let Some((addr, result)) = inflight.next().await {
            // Our link can stall while the candidates are dialed, and then `slow` is stale and
            // a failed handshake says nothing about the candidate.
            let held_back = slow.is_some() && self.state.link_looks_stalled();
            let Ok(peer) = result else {
                if held_back {
                    self.state.swap_wanted.store(true, Ordering::Relaxed);
                } else {
                    self.state.bans.ban(addr, Ban::DialFailed).await;
                }
                continue;
            };
            self.state.bans.dialed(addr).await;
            let handle = peer.handle();
            self.state.connected.raise_best_tip(peer.version().start_height.max(0) as u32);

            let lag = peer.lag_ms();
            if lag > 0 {
                self.best_lag_ms.fetch_min(lag, Ordering::Relaxed);
            }
            let turned_away = self.is_bad_lag(lag);
            // A late pong is a measurement, stall or not.
            if held_back && (lag == 0 || !turned_away) {
                self.state.swap_wanted.store(true, Ordering::Relaxed);
            }
            if turned_away {
                leftover.push(peer);
                continue;
            }

            let new_addr = peer.addr();
            let target = swap_victim(slow.filter(|_| !held_back), &self.state.inbound);
            match self
                .state
                .connected
                .admit(peer, &self.shutdown, &self.state.bans, self.state.max_peers, target)
                .await
            {
                Admission::Joined => accepted += 1,
                Admission::Swapped(old) => {
                    slow = None;
                    tracing::info!(
                        target: "dash_spv::network",
                        "peer supervisor: swapped out slow {} for {}",
                        old.addr(),
                        new_addr,
                    );
                    // Close it: the pump requeues every request routed to THIS connection, as for any
                    // lost peer. Safe because the departure names a connection, not an address, so a
                    // reconnection to the same peer is not disturbed.
                    old.close();
                    *self.last_swap.lock().await = Some(Instant::now());
                    self.swapped_out.lock().await.insert(old.addr(), Instant::now());
                }
                Admission::Full(peer) => {
                    leftover.push(peer);
                    continue;
                }
                Admission::Stopped(peer) | Admission::Banned(peer) => {
                    peer.close();
                    continue;
                }
            }
            let _ = handle.send(&NetworkMessage::GetAddr).await;
        }

        // Leave out leftovers banned while the round waited on slower dials, so the last
        // resort can take another.
        let mut unbanned = Vec::with_capacity(leftover.len());
        for peer in leftover {
            if self.state.bans.is_banned(peer.addr()).await {
                peer.close();
            } else {
                unbanned.push(peer);
            }
        }
        let mut leftover = unbanned;

        // Last resort: never sit at zero peers. If nothing decent connected and the
        // set is empty, take the least-bad handshake we got so sync can start; a
        // later round upgrades it once a decent peer appears.
        if accepted == 0 && self.state.connected.read().await.is_empty() && !leftover.is_empty() {
            leftover.sort_by_key(lag_key);
            let peer = leftover.remove(0);
            let (addr, lag) = (peer.addr(), peer.lag_ms());
            let handle = peer.handle();
            match self
                .state
                .connected
                .admit(peer, &self.shutdown, &self.state.bans, self.state.max_peers, None)
                .await
            {
                Admission::Joined => {
                    tracing::warn!(
                        target: "dash_spv::network",
                        "no decent peer available; accepting {} (ping {}ms) as last resort",
                        addr,
                        lag,
                    );
                    let _ = handle.send(&NetworkMessage::GetAddr).await;
                    accepted += 1;
                }
                Admission::Full(peer) => leftover.push(peer),
                // Nothing is swapped out without a slow peer to name.
                Admission::Swapped(peer) | Admission::Stopped(peer) | Admission::Banned(peer) => {
                    peer.close()
                }
            }
        }

        self.stash_backups(leftover).await;

        if accepted > 0 {
            tracing::info!(
                target: "dash_spv::network",
                "peer supervisor: +{} peers -> {}",
                accepted,
                self.state.connected.read().await.len(),
            );
        }
        self.is_done().await
    }

    /// Whether the set is full and no swap is wanted.
    async fn is_done(&self) -> bool {
        !self.state.swap_wanted.load(Ordering::Relaxed)
            && self.state.connected.len().await >= self.state.max_peers
    }
}

/// The address `admit` may swap out: the slow peer named before the round, unless that peer's
/// reader has started waiting since (DEC-2196 (b)).
fn swap_victim(slow: Option<PeerId>, inbox: &Inbox) -> Option<SocketAddr> {
    slow.filter(|id| !inbox.waiting(*id)).map(|id| id.addr())
}

/// A peer underserving the rest, with its serving rate and the best one in bytes/s.
#[derive(Clone, Copy)]
struct SlowPeer {
    id: PeerId,
    addr: SocketAddr,
    rate: u64,
    best: u64,
}

/// The connected peer clearly underserving the rest, if any: serving bytes at a small
/// fraction of the best connected peer's rate while serving all it can. Relative, so a slow
/// client link (every peer slow alike) never condemns anyone. A peer whose reader waits
/// for queue space is neither ranked nor named (PLAN-r3 §2.5.6).
fn underserving_peer(peers: &[ConnectedPeer], inbox: &Inbox) -> Option<SlowPeer> {
    let measured: Vec<(PeerId, u64)> = peers
        .iter()
        .filter_map(|p| {
            let rate = p.serving_rate();
            (rate > 0 && !inbox.waiting(p.id())).then_some((p.id(), rate))
        })
        .collect();
    // Comparing needs a reference point: with fewer than two measured peers there
    // is no "the rest" to be slow against.
    if measured.len() < 2 {
        return None;
    }
    let best = measured.iter().map(|&(_, r)| r).max().expect("non-empty");
    let (id, worst) = measured.iter().copied().min_by_key(|&(_, r)| r).expect("non-empty");
    ((worst as f64) < best as f64 * SLOW_RATE_FRACTION).then_some(SlowPeer {
        id,
        addr: id.addr(),
        rate: worst,
        best,
    })
}

fn spawn_peer_supervisor(state: Arc<NetworkState>, shutdown: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(Supervisor::new(state, shutdown).run())
}

/// Every [`TIMEOUT_CHECK`], ends the requests past their deadline and kicks the peers
/// [`StallJudge`] finds stalled. A kicked peer is banned, except one kicked with no witness, and
/// its requests go to other peers. The supervisor refills the set.
fn spawn_timeout_monitor(state: Arc<NetworkState>, shutdown: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let NetworkState {
            connected,
            peer_wake,
            max_peers,
            bans,
            inbound,
            link_stalled,
            ..
        } = &*state;
        let mut ticker = tokio::time::interval(TIMEOUT_CHECK);
        let mut judge = StallJudge::default();
        #[cfg(test)]
        let mut passes = 0;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }

            let now = Instant::now();
            for stalled in state.hub.stalled(now) {
                tracing::warn!(target: "dash_spv::network", "subscriber of {:?} stalled", stalled.kinds);
                connected.send(NetworkEvent::SubscriberStalled {
                    kinds: stalled.kinds,
                });
            }
            // PLAN-r3 §2.2.6: a connection whose reader waits for the pump is skipped by
            // liveness, and its wait does not count once it resumes. The pump takes nothing
            // from a connection the hub holds back.
            let blocked = inbound.read_blocked();
            let held = |id: PeerId| {
                blocked.contains(&id) || state.ledger.deadline_horizon(id) == Horizon::Blocked
            };
            #[allow(unused_mut)]
            let mut peers: Vec<Observed> = connected
                .read()
                .await
                .iter()
                .map(|p| Observed {
                    id: p.id(),
                    bytes: p.bytes_read(),
                    partial: p.partial_message(),
                    settled: p.settled_replies(),
                    answered: state.ledger.last_answer(p.id()),
                    blocked: held(p.id()),
                    pending: false,
                    in_flight: p.in_flight_bytes(),
                    timeout: request_timeout(p.lag_ms()),
                })
                .collect();
            #[cfg(test)]
            if state.witness.load(Ordering::Relaxed) {
                passes += 1;
                peers.push(Observed {
                    id: PeerId::synthetic(([0, 0, 0, 0], 1).into()),
                    bytes: passes,
                    partial: false,
                    settled: 0,
                    answered: None,
                    blocked: false,
                    pending: false,
                    in_flight: 0,
                    timeout: REQUEST_TIMEOUT,
                });
            }
            let steady = now.into_std();
            state.ledger.receiving(&judge.observe(steady, &peers));
            // An orphan left unanswered is kicked as a timeout is: the 10-minute back-off,
            // never the misbehaviour ban (PLAN-r3 §2.2.4).
            let expired = state.ledger.expire();
            release_charges(&state);
            let Verdict {
                kicked: culprits,
                unwitnessed,
                spared,
            } = judge.judge(steady, &peers, expired.since);
            link_stalled.store(judge.link_stalled(), Ordering::Relaxed);
            if culprits.is_empty() {
                if spared > 0 {
                    tracing::debug!(
                        target: "dash_spv::network",
                        "request timeout: kicked none, spared {}",
                        spared,
                    );
                }
                continue;
            }

            // Ban before removing, so the supervisor's candidate read sees the peer in the set
            // or banned. A peer kicked only because its hold ran out is likely a victim of our
            // own link. If it is unreachable after all, redialing it fails and backs off.
            for peer in culprits.iter().filter(|&&peer| Some(peer) != unwitnessed) {
                bans.ban(peer.addr(), Ban::Kicked).await;
            }
            // Drop culprits still in the set (some may already be gone) before their work
            // is re-queued, so the router cannot hand it back to them.
            let (kicked, remaining) = connected.remove(&culprits).await;
            for peer in &kicked {
                peer.close();
            }
            let dropped = kicked.len();
            // The set is now short: wake the supervisor, which otherwise idles.
            if dropped > 0 && remaining < *max_peers {
                peer_wake.notify_one();
            }

            tracing::warn!(
                target: "dash_spv::network",
                "request timeout: kicked {} peer(s) {:?}, spared {}",
                dropped,
                culprits,
                spared,
            );
            state.wake.notify_one();
        }
    })
}

fn spawn_pump(state: Arc<NetworkState>, shutdown: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let NetworkState {
            inbound,
            connected,
            wake,
            peer_wake,
            max_peers,
            discoverer,
            required_services,
            ..
        } = &*state;
        // Per-peer received-message counter to check load balance across peers.
        let mut recv_by_peer: HashMap<SocketAddr, u64> = HashMap::new();
        let mut total_recv: u64 = 0;
        let mut addr_answered: HashSet<PeerId> = HashSet::new();
        loop {
            for resumed in state.hub.resumed() {
                state.ledger.unblock(resumed.id(), BlockReason::Park, TokioClock.steady());
                inbound.resume(resumed.id());
                wake.notify_one();
            }
            let pass = tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = state.hub.space().notified() => continue,
                pass = inbound.pass() => pass,
            };
            for event in pass {
                match event {
                    PeerEvent::Message(peer, msg) => {
                        let addr = peer.addr();
                        *recv_by_peer.entry(addr).or_insert(0) += 1;
                        total_recv += 1;

                        if total_recv.is_multiple_of(250_000) {
                            let mut dist: Vec<(SocketAddr, u64)> =
                                recv_by_peer.iter().map(|(a, c)| (*a, *c)).collect();
                            dist.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
                            tracing::info!(
                                target: "filt_depth",
                                "recv balance ({} peers, {} total): {:?}",
                                dist.len(),
                                total_recv,
                                dist,
                            );
                            let lat: Vec<(SocketAddr, u64, String)> = connected
                                .read()
                                .await
                                .iter()
                                .map(|p| {
                                    let (n, avg, max) = p.latency_stats();
                                    (p.addr(), n, format!("avg={avg:.1}ms max={max:.1}ms"))
                                })
                                .collect();
                            tracing::info!(
                                target: "filt_depth",
                                "peer latency: {:?}",
                                lat,
                            );
                        }
                        // Addr gossip feeds the discovery pool, otherwise it stays frozen at the seeds and
                        // one DNS lookup. Both spellings: a peer that ignored `sendaddrv2` answers
                        // `getaddr` with legacy `addr`.
                        let gossiped: Option<Vec<(SocketAddr, u32)>> = match &*msg {
                            NetworkMessage::AddrV2(addrs)
                                if addrs.len() <= MAX_ADDR_PER_MESSAGE =>
                            {
                                Some(
                                    addrs
                                        .iter()
                                        .filter(|a| a.services.has(*required_services))
                                        .filter_map(|a| Some((a.socket_addr().ok()?, a.time)))
                                        .collect(),
                                )
                            }
                            NetworkMessage::Addr(addrs) if addrs.len() <= MAX_ADDR_PER_MESSAGE => {
                                Some(
                                    addrs
                                        .iter()
                                        .filter(|(_, a)| a.services.has(*required_services))
                                        .filter_map(|(time, a)| {
                                            Some((a.socket_addr().ok()?, *time))
                                        })
                                        .collect(),
                                )
                            }
                            _ => None,
                        }
                        .filter(|_| addr_answered.insert(peer));
                        if let Some(gossiped) = gossiped {
                            let learned = discoverer.lock().await.learn(gossiped);
                            if learned > 0 {
                                tracing::debug!(
                                    target: "dash_spv::network",
                                    "learned {} new peer address(es) from {}",
                                    learned,
                                    addr
                                );
                                // Fresh candidates are what a short set is waiting for.
                                if connected.read().await.len() < *max_peers {
                                    peer_wake.notify_one();
                                }
                            }
                        }

                        let mt = MessageType::from_cmd(msg.cmd());
                        // Early router wake on inbound traffic; a `cfilter` mostly frees nothing.
                        if mt != Some(MessageType::CFilter) {
                            wake.notify_one();
                        }

                        let msg = Arc::new(msg);
                        offer_capped(&state, peer, &msg, &shutdown).await;
                    }
                    PeerEvent::Disconnected(peer) => {
                        state.open.lock().remove(&peer.key());
                        addr_answered.remove(&peer);
                        let addr = peer.addr();
                        // By CONNECTION: this event can arrive for one that already left the set while
                        // the supervisor reconnected to the same address; matching by address would
                        // evict the live one. One that already left was announced by whoever removed
                        // it, and a probed backup never joined.
                        let departed = HashSet::from([peer]);
                        let (removed, remaining) = connected.remove(&departed).await;
                        #[cfg(test)]
                        drop(state.departing.lock().await);
                        // After the removal, as the monitor does, so the router cannot hand the
                        // requeued work back to the departed connection.
                        state.ledger.disconnected(peer);
                        release_charges(&state);

                        if remaining < *max_peers {
                            peer_wake.notify_one();
                        }

                        state.hub.disconnect(peer.key());

                        if removed.is_empty() {
                            tracing::debug!(
                                target: "dash_spv::network",
                                "connection to {} closed outside the peer set",
                                addr,
                            );
                        } else {
                            tracing::info!(
                                target: "dash_spv::network",
                                "peer disconnected: {} | {} peers remaining",
                                addr,
                                remaining,
                            );
                        }
                        wake.notify_one();
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    mod link;

    use super::*;
    use crate::client::chain::{report_mn_misbehaviour, MnMisbehaviour};
    use crate::client::ClientConfig;
    use crate::network::hub::HUB_BYTES;
    use crate::network::legacy::inbox::RECV_FLOOD_SIZE;
    use crate::network::limiter::SERVING_SAMPLE_TICKS;
    use crate::network::limits::{LOCAL_QUEUE_LEN, MIN_CAP_BYTES};
    use crate::network::{FailReason, Inbound, Priority, RequestError, Tag};
    use crate::test_utils::test_socket_address;
    use dash_evo::cbtx::CbTxProofError;
    use dash_mnlist::MnReject;
    use dashcore::block::Header;
    use dashcore::consensus::encode::serialize;
    use dashcore::hash_types::FilterHeader;
    use dashcore::network::constants::PROTOCOL_VERSION;
    use dashcore::network::message::RawNetworkMessage;
    use dashcore::network::message_blockdata::Inventory;
    use dashcore::network::message_filter::{CFHeaders, CFilter, GetCFHeaders, GetCFilters};
    use dashcore::network::message_headers2::{CompressionState, Headers2Message};
    use dashcore::network::message_qrinfo::{GetQRInfo, QRInfo};
    use dashcore::network::message_sml::{GetMnListDiff, MnListDiff};
    use dashcore::{BlockHash, Network, Txid};
    use futures::FutureExt;
    use std::num::NonZeroUsize;
    use test_case::test_case;
    use tokio::io::AsyncWriteExt;
    use tokio::net::tcp::OwnedWriteHalf;
    use tokio::task;
    use tokio::time;

    fn get_cfilters(start: u32) -> NetworkMessage {
        NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: start,
            stop_hash: BlockHash::dummy(9),
        })
    }

    fn block(n: u32) -> Inventory {
        Inventory::Block(BlockHash::dummy(n))
    }

    fn get_mnlistd(n: u32) -> NetworkMessage {
        NetworkMessage::GetMnListD(GetMnListDiff {
            base_block_hash: BlockHash::dummy(0),
            block_hash: BlockHash::dummy(n),
        })
    }

    /// Every message kind a reply to which could settle a ledger slot (PLAN-r3 O8-O11).
    fn tracked_kinds() -> Vec<NetworkMessage> {
        let locator = |hashes| {
            dashcore::network::message_blockdata::GetHeadersMessage::new(
                hashes,
                BlockHash::dummy(0),
            )
        };
        vec![
            NetworkMessage::GetHeaders(locator(vec![BlockHash::dummy(1)])),
            NetworkMessage::GetHeaders2(locator(vec![])),
            get_cfheaders(1),
            get_cfilters(1),
            NetworkMessage::GetData(vec![block(1)]),
            NetworkMessage::GetData(vec![Inventory::CompactBlock(BlockHash::dummy(1))]),
            NetworkMessage::GetData(vec![block(1), Inventory::Transaction(Txid::all_zeros())]),
        ]
    }

    /// `send_to` and `broadcast` refuse every tracked kind, writing nothing, on the network and
    /// on the mock; masternode requests stay legal on both.
    #[tokio::test(start_paused = true)]
    async fn untracked_paths_refuse_tracked_kinds() {
        let net = broker().await;
        let a = conn(1, 0);
        let (handle, _far) = reading_peer(&net, a).await;
        let peer = PeerRef::legacy(a, PROTOCOL_VERSION, &net.state.bans);
        let mock = crate::test_utils::MockNetworkManager::new();
        let on_mock = mock.peer(test_socket_address(1));
        for msg in tracked_kinds() {
            assert!(!net.send_to(&peer, msg.clone()).await, "send_to {msg:?}");
            assert!(net.broadcast(msg.clone()).await.is_err(), "broadcast {msg:?}");
            assert!(!mock.send_to(&on_mock, msg.clone()).await, "mock send_to {msg:?}");
            assert!(mock.broadcast(msg.clone()).await.is_err(), "mock broadcast {msg:?}");
        }
        assert_eq!(handle.in_flight_bytes(), 0, "a refused kind was written");
        assert!(
            mock.sent_to_messages().await.is_empty() && mock.broadcast_messages().await.is_empty()
        );
        let qrinfo = NetworkMessage::GetQRInfo(GetQRInfo {
            base_block_hashes: vec![],
            block_request_hash: BlockHash::dummy(2),
            extra_share: false,
        });
        for msg in [get_mnlistd(1), qrinfo] {
            assert!(net.send_to(&peer, msg.clone()).await);
            net.broadcast(msg.clone()).await.unwrap();
            assert!(mock.send_to(&on_mock, msg.clone()).await);
            mock.broadcast(msg).await.unwrap();
        }
    }

    fn wait_ceiling(lag_ms: u32) -> Duration {
        ledger::wait_ceiling(request_timeout(lag_ms))
    }

    fn conn(addr: u8, n: u64) -> PeerId {
        PeerId::for_test(test_socket_address(addr), n)
    }

    /// `start()` is never called, so nothing touches the network.
    async fn broker() -> PeerNetworkManager {
        let config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
        PeerNetworkManager::new(&config).await
    }

    /// A capped subscription to `kinds` with the first kind's budget.
    async fn subscribed(net: &PeerNetworkManager, kinds: &[MessageType]) -> Subscription {
        net.subscribe(kinds, SubCap::for_kind(kinds[0])).await
    }

    /// The next message `sub` delivers and its connection, skipping credit notices.
    async fn next_message(sub: &mut Subscription) -> Option<(PeerRef, Arc<InboundMessage>)> {
        loop {
            if let Inbound::Message {
                peer,
                msg,
                ..
            } = sub.recv().await?
            {
                return Some((peer, msg));
            }
        }
    }

    #[tokio::test]
    async fn inbound_messages_carry_their_connection() {
        let net = broker().await;
        let mut sub = subscribed(&net, &[MessageType::Inv]).await;
        let id = conn(1, 1);
        inject(&net, id, inv(1));
        let (_, received) = next_message(&mut sub).await.unwrap();
        assert_eq!(received.sender().map(PeerRef::id), Some(id));
        assert!(net.dispatch_local(inv(2)));
        let (_, local) = next_message(&mut sub).await.unwrap();
        assert!(local.sender().is_none());
    }

    /// `enqueue` refuses the tracked kinds and queues at most 1 MiB or 256 messages, oldest
    /// first; the router sends from the front to the connection with the least in flight.
    #[tokio::test(start_paused = true)]
    async fn enqueue_bounds_the_keyless_queue_and_routes_it_in_order() {
        let net = broker().await;
        for msg in tracked_kinds() {
            assert!(!net.enqueue(msg.clone()), "{msg:?}");
        }
        let txs = |n| NetworkMessage::GetData(vec![Inventory::Transaction(Txid::all_zeros()); n]);
        assert!(net.enqueue(txs(20_000)));
        assert!(!net.enqueue(txs(10_000)), "the queue passed 1 MiB");
        net.state.keyless.lock().0.clear();
        for n in 0..256 {
            assert!(net.enqueue(get_mnlistd(n)));
        }
        assert!(!net.enqueue(get_mnlistd(256)), "the queue passed 256 messages");
        net.state.keyless.lock().0.clear();
        let (a, _far_a) = reading_peer(&net, conn(1, 1)).await;
        let (b, _far_b) = reading_peer(&net, conn(2, 1)).await;
        let peers = [a.clone(), b.clone()];
        for _ in 0..10 {
            assert!(net.enqueue(txs(1)));
        }
        assert_eq!(route_keyless(&net.state, &peers).await, 10);
        assert!(
            a.in_flight_bytes() > 0 && a.in_flight_bytes() == b.in_flight_bytes(),
            "unbalanced"
        );
        for n in 0..100 {
            assert!(net.enqueue(get_mnlistd(n)));
        }
        let sent = route_keyless(&net.state, &peers).await as u32;
        let next = net.state.keyless.lock().0.pop_front().map(|q| q.0);
        assert_eq!(next, Some(get_mnlistd(sent)), "the queue's order after {sent} sends");
    }

    #[tokio::test]
    async fn connected_peer_refs_list_only_admitted_connections() {
        let net = broker().await;
        let (_reader, _far) = ConnectedPeer::for_test_reading(conn(1, 1), net.state.clone()).await;
        let id = conn(1, 2);
        let (_live, _far_live) = reading_peer(&net, id).await;
        assert_eq!(
            net.connected_peer_refs().await,
            [PeerRef::legacy(id, PROTOCOL_VERSION, &net.state.bans)]
        );
    }

    #[tokio::test]
    async fn send_on_reaches_only_its_connection() {
        let net = broker().await;
        // The old connection's reader still runs, so it is open, but it is no longer admitted:
        // the live one holds its address.
        let (_old_reader, _old_far) =
            ConnectedPeer::for_test_reading(conn(1, 1), net.state.clone()).await;
        let (live_handle, _far) = reading_peer(&net, conn(1, 2)).await;
        let old = PeerRef::legacy(conn(1, 1), PROTOCOL_VERSION, &net.state.bans);
        let live = PeerRef::legacy(conn(1, 2), PROTOCOL_VERSION, &net.state.bans);
        assert!(net.connection_open(&old));
        let ask = || get_mnlistd(1);
        // What a connection is sent is charged on its own ledger before the write.
        assert!(!net.send_to(&old, ask()).await);
        assert_eq!(
            live_handle.in_flight_bytes(),
            0,
            "the old connection's send reached the live one"
        );
        assert!(net.send_to(&live, ask()).await);
        assert!(live_handle.in_flight_bytes() > 0, "the live connection was not sent its message");
    }

    #[tokio::test(start_paused = true)]
    async fn masternode_sends_and_replies_leave_a_live_request_alone() {
        let net = broker().await;
        let conn = conn(1, 1);
        let (handle, _far) = reading_peer(&net, conn).await;
        let peer = PeerRef::legacy(conn, PROTOCOL_VERSION, &net.state.bans);
        let kinds = [MessageType::MnListDiff, MessageType::QrInfo];
        let mut mn = net.subscribe(&kinds, SubCap::for_kind(kinds[0])).await;
        let mut headers = capped(&net, 1).await;
        let id = headers.request_on(&peer, 1, get_cfheaders(1), Priority::CfHeaders).unwrap();
        until(Duration::ZERO, || handle.in_flight_bytes() > 0).await;

        let diff = MnListDiff::dummy_between(0, 1);
        let info = QRInfo::dummy(1);
        for (ask, reply) in [
            (
                NetworkMessage::GetMnListD(GetMnListDiff {
                    base_block_hash: diff.base_block_hash,
                    block_hash: diff.block_hash,
                }),
                NetworkMessage::MnListDiff(Box::new(diff)),
            ),
            (
                NetworkMessage::GetQRInfo(GetQRInfo {
                    base_block_hashes: vec![],
                    block_request_hash: info.mn_list_diff_tip.block_hash,
                    extra_share: false,
                }),
                NetworkMessage::QRInfo(Box::new(info)),
            ),
        ] {
            let admission = mn.request(1, ask.clone(), Priority::Other);
            assert!(net.send_to(&peer, ask).await);
            assert_eq!(admission, Err(RequestError::Keyless));
            inject(&net, conn, reply.clone());
            let Some(Inbound::Message {
                peer: from,
                msg: received,
                request: None,
            }) = mn.recv().await
            else {
                panic!("the reply was not delivered untagged");
            };
            assert_eq!(received.sender(), Some(&peer));
            assert_eq!(**received, reply);
            assert_eq!(from, peer);
            assert_eq!(net.state.ledger.len(), 1);
            assert_eq!(
                headers.request(2, get_cfheaders(2), Priority::CfHeaders),
                Err(RequestError::NoCredit)
            );
        }
        inject(&net, conn, cfheaders(1));
        assert_eq!(answered(headers.recv().await).id, id);
        net.request_answered(id);
        assert!(headers.request(2, get_cfheaders(2), Priority::CfHeaders).is_ok());
    }

    #[tokio::test]
    async fn a_connection_is_open_from_connect_until_its_reader_ends() {
        let net = broker().await;
        let id = conn(1, 3);
        let peer = PeerRef::legacy(id, PROTOCOL_VERSION, &net.state.bans);
        let (_probe, far) = ConnectedPeer::for_test_reading(id, net.state.clone()).await;
        assert!(net.connection_open(&peer));
        assert_eq!(net.connected_count().await, 0);
        drop(far);
        time::timeout(Duration::from_secs(10), async {
            while net.connection_open(&peer) {
                task::yield_now().await;
            }
        })
        .await
        .expect("pump processed reader departure");
    }

    /// Lets the spawned tasks run what the last time advance made due.
    async fn settle() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    /// Advances the clock `secs` seconds, one timeout check at a time.
    async fn seconds(secs: u64) {
        for _ in 0..secs {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
        }
    }

    /// The events received until none arrives for a while.
    async fn drain(events: &mut broadcast::Receiver<NetworkEvent>) -> Vec<NetworkEvent> {
        let mut received = Vec::new();
        while let Ok(event) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await
        {
            received.push(event.expect("channel open"));
        }
        received
    }

    /// A peer's flow, driven tick by tick as the flow controller would.
    struct Served {
        flow: PeerFlow,
        bytes: u64,
        cap: u64,
    }

    impl Served {
        fn new() -> Self {
            Self {
                flow: PeerFlow::new(0),
                bytes: 0,
                cap: MIN_CAP_BYTES,
            }
        }

        fn tick(&mut self, delivered: u64, in_flight: u64) {
            self.bytes += delivered;
            self.cap = self.flow.tick(self.bytes, in_flight, false, false);
        }

        /// `ticks` ticks at its cap with nothing arriving, its reader `blocked` or not.
        fn stall(&mut self, ticks: u32, mut blocked: impl FnMut() -> bool) {
            for _ in 0..ticks {
                let blocked = blocked();
                self.cap = self.flow.tick(self.bytes, self.cap, false, blocked);
            }
        }

        /// Bulk download at `rate` bytes/s, with the router keeping the peer at its cap.
        fn bulk(&mut self, rate: u64, ticks: u32) {
            let delivered = (rate as f64 * FLOW_TICK.as_secs_f64()) as u64;
            for _ in 0..ticks {
                self.tick(delivered, self.cap);
            }
        }

        /// Small replies as at the chain tip, each answered `latency` ticks after its
        /// request and followed by ten quiet seconds.
        fn replies(&mut self, latency: u32, count: u32) {
            const REPLY_BYTES: u64 = 4 * 1024;
            for _ in 0..count {
                for _ in 1..latency {
                    self.tick(0, REPLY_BYTES);
                }
                self.tick(REPLY_BYTES, 0);
                for _ in 0..40 {
                    self.tick(0, 0);
                }
            }
        }
    }

    /// Only a peer serving all it can is compared. Small replies at the tip measure the round
    /// trip, so a far peer must not look slow for them.
    #[test_case(1_000_000, true => None; "latency bound replies at the tip")]
    #[test_case(100_000, false => Some(1); "a slow peer at its own cap")]
    #[tokio::test]
    async fn only_a_peer_serving_all_it_can_is_condemned(
        second_rate: u64,
        then_idle: bool,
    ) -> Option<usize> {
        let mut served = [Served::new(), Served::new()];
        for (s, rate) in served.iter_mut().zip([1_000_000, second_rate]) {
            s.bulk(rate, SERVING_SAMPLE_TICKS * 10);
            assert!(s.flow.serving_rate() > 0, "a peer at its cap is measured");
        }
        if then_idle {
            served[0].replies(1, 50);
            served[1].replies(8, 50);
        }
        let mut peers = Vec::new();
        for (n, s) in served.iter().enumerate() {
            let peer = ConnectedPeer::for_test(conn(n as u8, 0)).await;
            peer.set_serving_rate(s.flow.serving_rate());
            peers.push(peer);
        }
        let slow = underserving_peer(&peers, &Inbox::new())?;
        peers.iter().position(|p| p.addr() == slow.addr)
    }

    /// Two peers measured at the same bulk rate.
    fn measured_pair() -> [Served; 2] {
        let mut served = [Served::new(), Served::new()];
        for s in &mut served {
            s.bulk(1_000_000, SERVING_SAMPLE_TICKS * 10);
            assert!(s.flow.serving_rate() > 0);
        }
        served
    }

    /// Ticks in which the peer's reader waited take no serving sample, so its rate stays
    /// what it was. The same ticks unblocked decay it.
    #[test]
    fn blocked_ticks_take_no_serving_sample() {
        let [mut blocked, mut unblocked] = measured_pair();
        let rate = blocked.flow.serving_rate();
        let samples = blocked.flow.serving_ticks;
        blocked.stall(SERVING_SAMPLE_TICKS * 10, || true);
        assert_eq!(blocked.flow.serving_rate(), rate);
        assert_eq!(blocked.flow.serving_ticks, samples);

        unblocked.stall(SERVING_SAMPLE_TICKS * 10, || false);
        assert!(unblocked.flow.serving_rate() < rate / 4, "the control stall decays the rate");
    }

    /// A peer that never waited is sampled from its first bound tick, as before DEC-2237.
    #[test]
    fn never_waiting_peer_samples_from_its_first_bound_tick() {
        let mut served = Served::new();
        served.tick(0, 0);
        assert_eq!(served.flow.serving_ticks, 0, "an idle tick is not bound");
        served.tick(1000, served.cap);
        assert_eq!(served.flow.serving_ticks, 1);
    }

    /// DEC-2237: long waits with one unblocked tick at its cap between them, beside a peer
    /// twice as fast that never waits. The limiter's average still spans the waits on that
    /// tick, so it is not sampled, and the slower peer is not named.
    #[tokio::test]
    async fn alternating_waits_do_not_condemn_the_slower_peer() {
        const RATE: u64 = 1_000_000;
        let per_tick = (RATE as f64 * FLOW_TICK.as_secs_f64()) as u64;
        let [mut a, mut b] = [Served::new(), Served::new()];
        a.bulk(RATE, SERVING_SAMPLE_TICKS * 10);
        b.bulk(2 * RATE, SERVING_SAMPLE_TICKS * 10);
        for _ in 0..150 {
            a.stall(8, || true);
            a.bytes += per_tick;
            a.cap = a.flow.tick(a.bytes, a.cap, false, true);
            a.tick(per_tick, a.cap);
            b.bulk(2 * RATE, 10);
        }
        let rate = a.flow.serving_rate();
        assert!(rate.abs_diff(RATE) < RATE / 20, "the waits pulled A's rate to {rate}");

        let mut peers = Vec::new();
        for (n, served) in [a, b].iter().enumerate() {
            let peer = ConnectedPeer::for_test(conn(n as u8, 0)).await;
            peer.set_serving_rate(served.flow.serving_rate());
            peers.push(peer);
        }
        assert!(underserving_peer(&peers, &Inbox::new()).is_none());
    }

    /// A peer whose reader waits for a long stall of the pump, at its cap with nothing
    /// arriving, is not named underserving during or after the wait, so the supervisor
    /// swaps nothing out. The flow controller learns of the wait from the inbox's counter
    /// and leaves the liveness monitor's view alone.
    #[tokio::test]
    async fn waiting_peer_is_not_swapped_out() {
        let net = broker().await;
        let ids = [conn(1, 0), conn(2, 0)];
        let mut peers = Vec::new();
        for id in ids {
            peers.push(ConnectedPeer::for_test(id).await);
        }
        let inbox = &net.state.inbound;
        let open = CancellationToken::new();
        let ping = |n| InboundMessage::from(NetworkMessage::Ping(n));
        assert!(!inbox.push(ids[0], ping(0), RECV_FLOOD_SIZE + 1, &open).now_or_never().unwrap());
        let mut waiting = Box::pin(inbox.push(ids[0], ping(1), 1, &open));
        assert!(waiting.as_mut().now_or_never().is_none());

        let [mut a, mut b] = measured_pair();
        let mut seen = HashMap::new();
        a.stall(SERVING_SAMPLE_TICKS * 10, || waited_since(&mut seen, inbox, ids[0]));
        b.bulk(1_000_000, SERVING_SAMPLE_TICKS * 10);
        let rates = |peers: &[ConnectedPeer], a: &Served, b: &Served| {
            peers[0].set_serving_rate(a.flow.serving_rate());
            peers[1].set_serving_rate(b.flow.serving_rate());
        };
        rates(&peers, &a, &b);
        assert!(underserving_peer(&peers, inbox).is_none(), "named while waiting");
        peers[0].set_serving_rate(1);
        assert!(underserving_peer(&peers, inbox).is_none(), "a waiting peer was ranked");

        assert_eq!(inbox.pass().now_or_never().map(|pass| pass.len()), Some(1));
        assert!(waiting.now_or_never().expect("resumed"));
        assert!(waited_since(&mut seen, inbox, ids[0]), "a wait that ended since the last tick");
        assert!(!waited_since(&mut seen, inbox, ids[0]));
        assert_eq!(inbox.read_blocked(), HashSet::from([ids[0]]), "the monitor's view was cleared");
        a.bulk(1_000_000, 4);
        b.bulk(1_000_000, 4);
        rates(&peers, &a, &b);
        assert!(underserving_peer(&peers, inbox).is_none(), "named after the wait");
    }

    /// `repair_round` checks the named peer again at admit time: a peer whose reader started
    /// waiting since it was named is not swapped out.
    #[test]
    fn swap_recheck_skips_a_peer_that_started_waiting() {
        let inbox = Inbox::new();
        let open = CancellationToken::new();
        let slow = conn(1, 0);
        assert_eq!(swap_victim(Some(slow), &inbox), Some(slow.addr()));
        assert_eq!(swap_victim(None, &inbox), None);

        let ping = |n| InboundMessage::from(NetworkMessage::Ping(n));
        assert!(!inbox.push(slow, ping(0), RECV_FLOOD_SIZE + 1, &open).now_or_never().unwrap());
        let mut waiting = Box::pin(inbox.push(slow, ping(1), 1, &open));
        assert!(waiting.as_mut().now_or_never().is_none());
        assert_eq!(swap_victim(Some(slow), &inbox), None, "swapped out while waiting");
    }

    /// The r3 interleaving: the reader waits at one tick, and its wait ends between the
    /// flow controller's two reads at the next. That tick still counts as blocked.
    #[test]
    fn wait_ending_between_the_reads_blocks_the_tick() {
        let inbox = Arc::new(Inbox::new());
        let open = CancellationToken::new();
        let peer = conn(1, 0);
        let ping = |n| InboundMessage::from(NetworkMessage::Ping(n));
        assert!(!inbox.push(peer, ping(0), RECV_FLOOD_SIZE + 1, &open).now_or_never().unwrap());
        let mut waiting = {
            let (inbox, open) = (inbox.clone(), open.clone());
            Box::pin(async move { inbox.push(peer, ping(1), 1, &open).await })
        };
        assert!(waiting.as_mut().now_or_never().is_none());
        let mut seen = HashMap::new();
        assert!(waited_since(&mut seen, &inbox, peer), "the tick the wait started");

        let pump = inbox.clone();
        inbox.on_between_reads(move || {
            assert_eq!(pump.pass().now_or_never().map(|pass| pass.len()), Some(1));
            assert_eq!(waiting.now_or_never(), Some(true), "the wait ended");
        });
        assert!(waited_since(&mut seen, &inbox, peer), "a wait that ended between the reads");
        assert!(!inbox.waiting(peer), "the hook ran");
        assert!(!waited_since(&mut seen, &inbox, peer));
    }

    #[test]
    fn headers_carry_the_hashes_computed_while_decompressing_them() {
        let header = Header::dummy(1);
        let headers2 = Headers2Message::new(vec![CompressionState::default().compress(&header)]);
        let msg = InboundMessage::decompressed(&headers2).unwrap();

        assert_eq!(msg.header_hashes(), Some(vec![header.block_hash()]));
        assert_eq!(*msg, NetworkMessage::Headers(vec![header]));
        assert_eq!(InboundMessage::new(NetworkMessage::Verack).header_hashes(), None);
    }

    enum Departure {
        Drop,
        Kick,
        Stop,
    }

    /// Subscribers mirror the peer set from these events, so every departure is
    /// announced exactly once, every `PeersUpdated` lists the peers the other events
    /// left, and the last list is empty, which is what the sync layer acts on. A connection's own disconnect arriving after it left the set
    /// stays silent, and a handshake completing while `stop` runs never joins.
    #[test_case(Departure::Drop, 2; "the peers drop")]
    #[test_case(Departure::Kick, 2; "the timeout monitor kicks them")]
    #[test_case(Departure::Stop, 2; "the network stops")]
    #[test_case(Departure::Stop, 0; "the network stops while connecting its first peers")]
    #[tokio::test(start_paused = true)]
    async fn a_departed_peer_is_announced_once(departure: Departure, joined: u8) {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let session = net.session.lock().await.clone();
        let mut events = net.events();
        let peers: Vec<PeerId> = (1..=joined).map(|n| conn(n, 0)).collect();
        for (start, id) in peers.iter().enumerate() {
            let peer = ConnectedPeer::for_test(*id).await;
            peer.handle().send(&get_mnlistd(start as u32)).await.unwrap();
            let admitted = net
                .state
                .connected
                .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
                .await;
            assert!(matches!(admitted, Admission::Joined));
        }
        let disconnect_all = || {
            for id in &peers {
                net.state.inbound.inject(PeerEvent::Disconnected(*id));
            }
        };

        let mut late = None;
        match departure {
            Departure::Drop => disconnect_all(),
            // One goes per request timeout.
            Departure::Kick => seconds(REQUEST_TIMEOUT.as_secs() * 2 + 4).await,
            Departure::Stop => {
                net.stop().await;
                // A handshake that completed while `stop` ran.
                let peer = ConnectedPeer::for_test(conn(9, 0)).await;
                late = Some(
                    net.state
                        .connected
                        .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
                        .await,
                );
            }
        }
        let received = drain(&mut events).await;
        let mut tracked = HashSet::new();
        for event in &received {
            match event {
                NetworkEvent::PeerConnected(addr) => {
                    tracked.insert(*addr);
                }
                NetworkEvent::PeerDisconnected(addr) => {
                    tracked.remove(addr);
                }
                NetworkEvent::PeersUpdated {
                    addresses,
                    ..
                } => {
                    let listed: HashSet<_> = addresses.iter().copied().collect();
                    assert_eq!(listed, tracked, "got {received:?}");
                }
                NetworkEvent::SubscriberStalled {
                    ..
                }
                | NetworkEvent::PinnedPeerFailing {
                    ..
                } => panic!("a stall in a departure: {received:?}"),
            }
        }
        assert!(tracked.is_empty(), "connected peers never announced as gone: {received:?}");
        let mut departed: Vec<_> = received
            .iter()
            .filter_map(|event| match event {
                NetworkEvent::PeerDisconnected(addr) => Some(*addr),
                _ => None,
            })
            .collect();
        departed.sort();
        let expected: Vec<_> = peers.iter().map(|id| id.addr()).collect();
        assert_eq!(departed, expected, "got {received:?}");
        let last_listed = received.iter().rev().find_map(|event| match event {
            NetworkEvent::PeersUpdated {
                addresses,
                ..
            } => Some(addresses.clone()),
            _ => None,
        });
        assert_eq!(last_listed, (joined > 0).then(Vec::new), "got {received:?}");
        assert!(late.is_none_or(|admitted| matches!(admitted, Admission::Stopped(_))));

        disconnect_all();
        let late = drain(&mut events).await;
        assert!(late.is_empty(), "late disconnects were announced again: {late:?}");
        assert_eq!(net.connected_count().await, 0);
    }

    async fn bytes_read(net: &PeerNetworkManager, addr: SocketAddr) -> u64 {
        let peers = net.state.connected.read().await;
        peers.iter().find(|p| p.addr() == addr).map(|p| p.bytes_read()).expect("connected")
    }

    /// `count` framed filters of about 100 kB each, the nth for `BlockHash::dummy(n)`.
    fn filter_frames(count: u32) -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| {
                serialize(&RawNetworkMessage {
                    magic: Network::Regtest.magic(),
                    payload: NetworkMessage::CFilter(CFilter {
                        filter_type: 0,
                        block_hash: BlockHash::dummy(n),
                        filter: vec![0; 100_000],
                    }),
                })
            })
            .collect()
    }

    /// A joined peer with a real reader, and its socket's far end.
    async fn reading_peer(net: &PeerNetworkManager, id: PeerId) -> (PeerHandle, OwnedWriteHalf) {
        let session = net.session.lock().await.clone();
        let (peer, far) = ConnectedPeer::for_test_reading(id, net.state.clone()).await;
        let handle = peer.handle();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));
        (handle, far)
    }

    fn write_frames(
        mut far: OwnedWriteHalf,
        frames: Vec<Vec<u8>>,
    ) -> JoinHandle<std::io::Result<OwnedWriteHalf>> {
        tokio::spawn(async move {
            for f in frames {
                far.write_all(&f).await?;
            }
            Ok(far)
        })
    }

    /// Receives filters `0..count` and asserts they arrive in that order.
    async fn receive_in_order(filters: &mut Subscription, count: u32) {
        for n in 0..count {
            let (_, msg) = time::timeout(Duration::from_secs(30), next_message(filters))
                .await
                .expect("the pump drains the queue")
                .expect("subscribed");
            assert!(
                matches!(&**msg, NetworkMessage::CFilter(f) if f.block_hash == BlockHash::dummy(n)),
                "message {n} out of order"
            );
        }
    }

    /// A peer that sends more than its queue's budget while the pump stands still stops
    /// being read, and loses nothing once the pump drains its queue.
    #[tokio::test]
    async fn reader_stops_on_full_queue() {
        let net = broker().await;
        let id = conn(1, 0);
        let (handle, far) = reading_peer(&net, id).await;
        let mut filters = subscribed(&net, &[MessageType::CFilter]).await;
        let frames = filter_frames(24);
        let frame = frames[0].len() as u64;
        let total: u64 = frames.iter().map(|f| f.len() as u64).sum();
        assert!(total > 2 * RECV_FLOOD_SIZE);

        let inbox = &net.state.inbound;
        let held = inbox.hold().await;
        let writer = write_frames(far, frames);
        inbox.until(|inbox| inbox.waiting(id)).await;
        let queued = inbox.queued_bytes(id);
        assert!(queued > RECV_FLOOD_SIZE && queued <= RECV_FLOOD_SIZE + frame, "queued {queued}");
        let read = bytes_read(&net, id.addr()).await;
        for _ in 0..16 {
            task::yield_now().await;
        }
        assert_eq!(bytes_read(&net, id.addr()).await, read, "a waiting reader reads nothing");
        assert!(read < total, "the rest stays in the socket");
        assert_eq!(inbox.queued_bytes(id), queued);

        drop(held);
        receive_in_order(&mut filters, 24).await;
        let _far = writer.await.expect("writer task").expect("every byte written");
        assert_eq!(net.connected_count().await, 1);
        assert!(!handle.is_closed());
        assert!(net.state.bans.banned().await.is_empty());
    }

    impl PeerNetworkManager {
        /// A network whose configured peers are `configured`, with one joined connection at
        /// each of `addrs`.
        pub(crate) async fn joined_at_for_test(
            configured: &[SocketAddr],
            addrs: &[SocketAddr],
        ) -> (Self, Vec<PeerHandle>) {
            let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
            config.peers = configured.to_vec();
            let net = PeerNetworkManager::new(&config).await;
            let ids: Vec<_> = addrs.iter().map(|addr| PeerId::for_test(*addr, 0)).collect();
            let handles = joined_for_test(&net, &ids).await;
            (net, handles)
        }

        /// The addresses banned now.
        pub(crate) async fn banned_for_test(&self) -> HashSet<SocketAddr> {
            self.state.bans.banned().await
        }
    }

    async fn joined_for_test(net: &PeerNetworkManager, ids: &[PeerId]) -> Vec<PeerHandle> {
        let session = net.session.lock().await.clone();
        let mut handles = Vec::new();
        for id in ids {
            let peer = ConnectedPeer::for_test(*id).await;
            handles.push(peer.handle());
            let admitted = net
                .state
                .connected
                .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
                .await;
            assert!(matches!(admitted, Admission::Joined));
        }
        handles
    }

    /// A reader that waited for the pump for a whole timeout and resumed just before a
    /// monitor tick is not a culprit at that tick. Its own silence after the wait still counts.
    #[tokio::test(start_paused = true)]
    async fn wait_time_does_not_count_after_resume() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let session = net.session.lock().await.clone();
        let id = conn(1, 0);
        let peer = ConnectedPeer::for_test(id).await;
        let handle = peer.handle();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));
        time::advance(TIMEOUT_CHECK + TIMEOUT_CHECK / 2).await;
        settle().await;

        let inbox = &net.state.inbound;
        let open = CancellationToken::new();
        let ping = |n| InboundMessage::from(NetworkMessage::Ping(n));
        let guard = inbox.hold().await;
        let _ = handle.send(&get_cfilters(0)).await;
        assert!(!inbox.push(id, ping(0), RECV_FLOOD_SIZE + 1, &open).await);
        let mut waiting = Box::pin(inbox.push(id, ping(1), 1, &open));
        assert!(waiting.as_mut().now_or_never().is_none());
        for _ in 0..REQUEST_TIMEOUT.as_secs() {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
        }

        drop(guard);
        settle().await;
        assert!(waiting.await, "the reader resumed half a tick before the next tick");
        for second in 1..=REQUEST_TIMEOUT.as_secs() + 1 {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
            assert_eq!(net.connected_count().await, 1, "kicked {second}s after the wait");
        }
        time::advance(TIMEOUT_CHECK).await;
        settle().await;
        assert_eq!(net.connected_count().await, 0, "silent with work past the timeout");
    }

    /// A peer whose reader waits for a stalled pump is neither kicked, banned nor blamed for
    /// its charged request, however long the pump stalls, and loses nothing afterwards.
    #[tokio::test]
    async fn waiting_reader_is_not_kicked_while_the_pump_stalls() {
        let net = broker().await;
        let id = conn(1, 0);
        let (handle, far) = reading_peer(&net, id).await;
        let mut filters = subscribed(&net, &[MessageType::CFilter]).await;
        let _ = handle.send(&get_cfilters(0)).await;
        assert!(handle.in_flight_bytes() > 0);

        let inbox = &net.state.inbound;
        let paused = inbox.hold().await;
        let writer = write_frames(far, filter_frames(24));
        inbox.until(|inbox| inbox.waiting(id)).await;

        // Past the request timeout, its answer timeouts and two pings.
        time::pause();
        for _ in 0..30 * REQUEST_TIMEOUT.as_secs() {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
        }
        assert!(inbox.waiting(id));
        assert_eq!(net.connected_count().await, 1, "kicked while waiting for the pump");
        assert!(!handle.is_closed());
        assert!(net.state.bans.banned().await.is_empty());
        assert!(handle.in_flight_bytes() > 0, "the request left its carrier");

        drop(paused);
        time::resume();
        receive_in_order(&mut filters, 24).await;
        let _far = writer.await.expect("writer task").expect("every byte written");
        assert_eq!(net.connected_count().await, 1);
        assert!(!handle.is_closed());
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// A keyless request whose write fails goes back to the front of the queue.
    #[tokio::test(start_paused = true)]
    async fn a_failed_keyless_write_is_requeued() {
        let net = broker().await;
        let handle = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        assert!(net.enqueue(NetworkMessage::GetAddr));

        let writes = handle.hold_writes().await;
        assert_eq!(route_keyless(&net.state, std::slice::from_ref(&handle)).await, 0);
        drop(writes);
        assert_eq!(net.state.keyless.lock().0.len(), 1);
    }

    /// A connection closed while its reader waits for space still delivers the frame the
    /// reader was waiting to queue, then departs with nothing after it.
    #[tokio::test]
    async fn cancel_while_waiting_keeps_the_frame() {
        let net = broker().await;
        let id = conn(1, 0);
        let (_handle, far) = reading_peer(&net, id).await;
        let mut filters = subscribed(&net, &[MessageType::CFilter]).await;
        let mut events = net.events();
        let frames = filter_frames(24);
        let frame = frames[0].len() as u64;

        let inbox = &net.state.inbound;
        let guard = inbox.hold().await;
        let _writer = write_frames(far, frames);
        inbox.until(|inbox| inbox.waiting(id)).await;
        let queued = inbox.queued_bytes(id) / frame;
        net.state.connected.read().await.iter().for_each(|p| p.close());
        settle().await;
        assert_eq!(inbox.queued_bytes(id), (queued + 1) * frame, "the waiting frame was dropped");

        drop(guard);
        receive_in_order(&mut filters, queued as u32 + 1).await;
        let departed = drain(&mut events).await;
        assert!(
            departed
                .iter()
                .any(|e| matches!(e, NetworkEvent::PeerDisconnected(a) if *a == id.addr())),
            "got {departed:?}"
        );
        assert!(
            next_message(&mut filters).now_or_never().is_none(),
            "a message after the disconnect"
        );
        assert!(!inbox.has_queue(id), "an event followed the connection's Disconnected");
    }

    /// A reader that waited longer than two ping intervals restarts its ping interval
    /// when it resumes, so the missed ticks don't fire back to back and close the peer.
    #[tokio::test]
    async fn ping_interval_restarts_after_a_wait() {
        let net = broker().await;
        let id = conn(1, 0);
        let (handle, far) = reading_peer(&net, id).await;
        let probe = filter_frames(1);
        let count = (RECV_FLOOD_SIZE / probe[0].len() as u64 + 2) as u32;
        let frames = filter_frames(count);
        let total: u64 = frames.iter().map(|f| f.len() as u64).sum();

        let inbox = &net.state.inbound;
        let held = inbox.hold().await;
        let _writer = write_frames(far, frames);
        inbox.until(|inbox| inbox.waiting(id)).await;
        assert_eq!(bytes_read(&net, id.addr()).await, total, "the waiting frame is the last");

        time::pause();
        for _ in 0..30 * REQUEST_TIMEOUT.as_secs() {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
        }
        drop(held);
        settle().await;
        assert!(!inbox.waiting(id));
        for _ in 0..5 {
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
        }
        assert_eq!(net.connected_count().await, 1, "closed by the missed pings");
        assert!(!handle.is_closed());
    }

    /// A peer that was silent while idle is timed from the request it is given, and
    /// kicked only when it stays silent with that work for the full timeout.
    #[tokio::test(start_paused = true)]
    async fn the_timeout_monitor_times_an_idle_peer_from_its_first_request() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let session = net.session.lock().await.clone();
        let id = conn(1, 0);
        let peer = ConnectedPeer::for_test(id).await;
        let handle = peer.handle();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));

        seconds(3 * REQUEST_TIMEOUT.as_secs()).await;
        // Only the charge matters here: the loopback has no reader to answer it.
        let _ = handle.send(&get_cfilters(0)).await;
        assert!(handle.in_flight_bytes() > 0);

        seconds(2).await;
        assert_eq!(net.connected_count().await, 1, "kicked right after its first request");

        seconds(REQUEST_TIMEOUT.as_secs()).await;
        assert_eq!(net.connected_count().await, 0, "a peer silent with work stays connected");
    }

    /// A peer that answers slowly stays: within the timeout while our link works, and past it
    /// while it is held for what may be our own outage. Such a late answer frees it for good.
    #[tokio::test(start_paused = true)]
    async fn a_slow_peer_that_answers_is_not_kicked() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let sub = capped(&net, 4).await;
        let pass = async |secs| {
            for _ in 0..secs {
                time::advance(TIMEOUT_CHECK).await;
                settle().await;
            }
        };
        let timeout = REQUEST_TIMEOUT.as_secs();
        let (slow, late) = ((true, timeout - 2), (false, timeout + 5));
        for (n, (link_up, wait)) in (1..).zip([slow, slow, late, late]) {
            net.state.witness.store(link_up, Ordering::Relaxed);
            sub.request(n, get_cfheaders(n), Priority::CfHeaders).expect("free");
            until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
            pass(wait).await;
            assert!(!handles[0].is_closed(), "request {n}: kicked before its answer");
            assert_eq!(net.state.link_stalled.load(Ordering::Relaxed), !link_up, "request {n}");
            inject(&net, a, cfheaders(n));
            until(Duration::ZERO, || handles[0].in_flight_bytes() == 0).await;
        }
        net.state.witness.store(true, Ordering::Relaxed);
        pass(3 * timeout).await;
        assert!(!handles[0].is_closed(), "kicked for a request it answered");
        assert!(!net.state.link_stalled.load(Ordering::Relaxed));
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// A reply settled with no new bytes is progress: the reader decoded it from bytes it
    /// read earlier, so the wait was the client's. A peer that stops answering is still
    /// kicked once its last settled reply is older than the timeout.
    #[tokio::test(start_paused = true)]
    async fn the_timeout_monitor_counts_settled_replies_as_progress() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let session = net.session.lock().await.clone();
        let peer = ConnectedPeer::for_test(conn(1, 0)).await;
        let handle = peer.handle();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));
        seconds(1).await;

        let tx = Inventory::Transaction(Txid::all_zeros());
        let _ = handle.send(&NetworkMessage::GetData(vec![tx])).await;
        let _ = handle.send(&NetworkMessage::GetData(vec![tx])).await;
        seconds(REQUEST_TIMEOUT.as_secs() - 1).await;

        let reply = NetworkMessage::NotFound(vec![tx]);
        let _ = handle.send(&NetworkMessage::GetData(vec![tx])).await;
        handle.settle_for_test(&reply).await;
        seconds(REQUEST_TIMEOUT.as_secs() - 1).await;
        assert_eq!(net.connected_count().await, 1, "kicked while its replies were settling");

        seconds(REQUEST_TIMEOUT.as_secs() + 2).await;
        assert_eq!(net.connected_count().await, 0, "a peer that stopped answering stays connected");
    }

    /// A routable address, so a report about it is neither manual nor local.
    fn routable(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    /// A network whose configured peers are `configured`, with `count` joined connections
    /// at `addr`, numbered from 0.
    async fn connections_at(
        configured: &[SocketAddr],
        addr: SocketAddr,
        count: u64,
    ) -> (PeerNetworkManager, Vec<PeerHandle>) {
        let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
        config.peers = configured.to_vec();
        let net = PeerNetworkManager::new(&config).await;
        let session = net.session.lock().await.clone();
        let mut handles = Vec::new();
        for n in 0..count {
            let peer = ConnectedPeer::for_test(PeerId::for_test(addr, n)).await;
            handles.push(peer.handle());
            let admitted = net
                .state
                .connected
                .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
                .await;
            assert!(matches!(admitted, Admission::Joined));
        }
        (net, handles)
    }

    /// Reports connection 0 and waits until the report closed it.
    async fn report_first(net: &PeerNetworkManager, handles: &[PeerHandle], report: &PeerRef) {
        net.misbehaving(report, Misbehaviour::InvalidBlock);
        while !handles[0].is_closed() {
            task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn ordinary_report_bans_and_closes_every_connection_at_the_address() {
        let addr = routable(1);
        let (net, handles) = connections_at(&[], addr, 2).await;
        let report = PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
        report_first(&net, &handles, &report).await;
        assert!(handles[1].is_closed(), "the other connection at the address stayed open");
        assert_eq!(net.state.bans.banned().await, HashSet::from([addr]));
    }

    #[tokio::test]
    async fn bad_coinbase_proof_uses_the_reported_connections_exemption() {
        let manual = routable(2);
        for (addr, configured, exempt) in [
            (manual, vec![manual], true),
            (test_socket_address(1), vec![], true),
            (routable(1), vec![], false),
        ] {
            let (net, handles) = connections_at(&configured, addr, 2).await;
            let peer =
                PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
            let reject = MnReject::CbTxProof(CbTxProofError::RootMismatch);
            report_mn_misbehaviour(
                &net,
                &peer,
                MnMisbehaviour::Payload(Misbehaviour::InvalidMnListDiff, &reject),
            )
            .await;
            time::timeout(Duration::from_secs(5), async {
                while !handles[0].is_closed() {
                    task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(handles[1].is_closed(), !exempt);
            assert_eq!(net.state.bans.banned().await.contains(&addr), !exempt);
        }
    }

    /// A manual (configured) peer is disconnected though Core keeps it, and not banned.
    #[tokio::test]
    async fn pinned_report_closes_only_its_connection() {
        let addr = routable(2);
        let (net, handles) = connections_at(&[addr], addr, 2).await;
        let report = PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
        report_first(&net, &handles, &report).await;
        assert!(!handles[1].is_closed());
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// The exemption comes from the reported connection: a replacement at the same address
    /// captured as pinned does not exempt an ordinary connection's report.
    #[tokio::test]
    async fn pinned_replacement_does_not_exempt_an_ordinary_report() {
        let addr = routable(3);
        let (net, handles) = connections_at(&[], addr, 2).await;
        let pinned =
            PeerRef::legacy(PeerId::for_test(addr, 1), PROTOCOL_VERSION, &Bans::new([addr]));
        assert!(matches!(
            pinned.handle,
            PeerRefInner::Legacy {
                manual: true,
                ..
            }
        ));
        let report = PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
        report_first(&net, &handles, &report).await;
        assert!(handles[1].is_closed(), "the pinned replacement stayed open");
        assert_eq!(net.state.bans.banned().await, HashSet::from([addr]));
    }

    /// A report runs on the network's runtime after its caller returns, even from a thread
    /// outside any runtime, and none runs once the network has shut down.
    #[tokio::test]
    async fn misbehaviour_reports_run_on_the_networks_runtime_until_shutdown() {
        let addr = routable(8);
        let (net, handles) = connections_at(&[], addr, 1).await;
        let report = PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
        let caller = std::thread::scope(|s| {
            s.spawn(|| net.misbehaving(&report, Misbehaviour::InvalidBlock)).join()
        });
        assert!(caller.is_ok(), "a report outside the runtime panicked");
        time::timeout(Duration::from_secs(5), async {
            while !handles[0].is_closed() {
                task::yield_now().await;
            }
        })
        .await
        .expect("the report never ran");

        let (net, handles) = connections_at(&[], addr, 1).await;
        net.shutdown.cancel();
        net.misbehaving(&report, Misbehaviour::InvalidBlock);
        for _ in 0..10 {
            task::yield_now().await;
        }
        assert!(!handles[0].is_closed(), "a report ran after the shutdown");
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// DEC-2601: a filter report kicks only its connection, for ten minutes, and leaves a manual
    /// or local peer connected and unbanned.
    #[tokio::test(start_paused = true)]
    async fn filter_reports_kick_only_their_connection() {
        let manual = routable(6);
        for why in [Misbehaviour::InvalidCfilter, Misbehaviour::InvalidCfHeaders] {
            for (addr, configured, exempt) in [
                (routable(7), vec![], false),
                (manual, vec![manual], true),
                (test_socket_address(6), vec![], true),
            ] {
                let (net, handles) = connections_at(&configured, addr, 2).await;
                let peer = PeerRef::legacy(
                    PeerId::for_test(addr, 0),
                    dashcore::network::constants::PROTOCOL_VERSION,
                    &net.state.bans,
                );
                net.state.misbehaving(&peer, why).await;
                assert_eq!(handles[0].is_closed(), !exempt, "{why:?} at {addr}");
                assert!(!handles[1].is_closed(), "{why:?} closed another connection");
                assert_eq!(net.state.bans.banned().await.contains(&addr), !exempt);
                time::advance(Duration::from_secs(10 * 60 + 1)).await;
                assert!(net.state.bans.banned().await.is_empty(), "{why:?} banned past a kick");
            }
        }
    }

    /// A local peer is disconnected but not banned, as Core's `IsLocal` rule.
    #[tokio::test]
    async fn local_report_closes_only_its_connection() {
        let addr = test_socket_address(4);
        let (net, handles) = connections_at(&[], addr, 2).await;
        let report = PeerRef::legacy(PeerId::for_test(addr, 0), PROTOCOL_VERSION, &net.state.bans);
        report_first(&net, &handles, &report).await;
        assert!(!handles[1].is_closed());
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// A frame the reader cannot decode reports its connection as `Undecodable`, so every
    /// connection at its address closes and the address is banned.
    #[tokio::test]
    async fn undecodable_frame_reports_through_misbehaving() {
        let addr = routable(5);
        let (net, handles) = connections_at(&[], addr, 1).await;
        let (reading, mut far) = reading_peer(&net, PeerId::for_test(addr, 1)).await;
        let mut events = net.events();
        let mut frame = serialize(&RawNetworkMessage {
            magic: Network::Regtest.magic(),
            payload: NetworkMessage::Ping(1),
        });
        frame[20] ^= 0xff;
        far.write_all(&frame).await.expect("written");
        // The reading connection's departure. The other connection at the address stays in
        // the set, so the address is not announced as disconnected.
        loop {
            let event = time::timeout(Duration::from_secs(30), events.recv()).await;
            if let NetworkEvent::PeersUpdated {
                ..
            } = event.expect("the reader left").unwrap()
            {
                break;
            }
        }
        assert!(handles[0].is_closed(), "the other connection at the address stayed open");
        assert!(reading.is_closed());
        assert_eq!(net.state.bans.banned().await, HashSet::from([addr]));
    }

    #[test_case(&[&[MessageType::Inv], &[MessageType::Inv]], 0, &[1, 1]; "every subscriber of the type")]
    #[test_case(&[&[MessageType::Inv; 3]], 0, &[1]; "a repeated type delivers once")]
    #[test_case(&[&[MessageType::Headers]], 0, &[0]; "other types are filtered out")]
    #[test_case(&[&[MessageType::Inv], &[MessageType::Inv]], 1, &[1]; "a dropped subscriber does not break the others")]
    #[tokio::test]
    async fn dispatch_local_delivers_to_subscribers(
        subscriptions: &[&[MessageType]],
        dropped: usize,
        expected: &[usize],
    ) {
        let net = broker().await;
        let mut receivers = Vec::new();
        for kinds in subscriptions {
            receivers.push(subscribed(&net, kinds).await);
        }
        receivers.drain(..dropped);

        assert!(net.dispatch_local(NetworkMessage::Inv(vec![block(1)])));

        for (rx, &want) in receivers.iter_mut().zip(expected) {
            let mut got = 0;
            while let Ok(Some((peer, msg))) =
                tokio::time::timeout(Duration::from_millis(100), next_message(rx)).await
            {
                assert!(
                    peer.addr().ip().is_unspecified() && peer.addr().port() == 0,
                    "local sentinel address"
                );
                assert!(matches!(**msg, NetworkMessage::Inv(_)));
                got += 1;
            }
            assert_eq!(got, want);
        }
    }

    /// While the pump stands still the local queue refuses a message once it holds 64, and it
    /// takes one again once the pump drained it.
    #[tokio::test]
    async fn dispatch_local_reports_a_full_queue() {
        let net = broker().await;
        let mut invs = subscribed(&net, &[MessageType::Inv]).await;
        let held = net.state.inbound.hold().await;
        let inv = || NetworkMessage::Inv(vec![block(1)]);
        for n in 0..LOCAL_QUEUE_LEN {
            assert!(net.dispatch_local(inv()), "refused message {n}");
        }
        assert!(!net.dispatch_local(inv()), "a full local queue took one more");

        drop(held);
        for _ in 0..LOCAL_QUEUE_LEN {
            next_message(&mut invs).await.expect("subscribed");
        }
        assert!(net.dispatch_local(inv()));
    }

    #[tokio::test]
    async fn reports_no_peers_and_no_tip_before_start() {
        let net = broker().await;
        assert_eq!(net.connected_count().await, 0);
        assert_eq!(net.tip(), 0);
        assert!(net.broadcast(NetworkMessage::MemPool).await.is_err());
    }

    #[test_case("headers" => Some(MessageType::Headers))]
    #[test_case("clsig" => Some(MessageType::ChainLock))]
    #[test_case("ping" => None)]
    #[test_case("Headers" => None; "case sensitive")]
    fn message_type_from_cmd(cmd: &str) -> Option<MessageType> {
        MessageType::from_cmd(cmd)
    }

    fn get_cfheaders(n: u32) -> NetworkMessage {
        NetworkMessage::GetCFHeaders(GetCFHeaders {
            filter_type: 0,
            start_height: n,
            stop_hash: BlockHash::dummy(n),
        })
    }

    fn cfheaders(n: u32) -> NetworkMessage {
        NetworkMessage::CFHeaders(CFHeaders {
            filter_type: 0,
            stop_hash: BlockHash::dummy(n),
            previous_filter_header: FilterHeader::all_zeros(),
            filter_hashes: Vec::new(),
        })
    }

    /// Runs the spawned tasks, advancing the paused clock by `step` between rounds, until
    /// `done` holds.
    async fn until(step: Duration, mut done: impl FnMut() -> bool) {
        for _ in 0..64 {
            settle().await;
            if done() {
                return;
            }
            time::advance(step).await;
        }
        panic!("the condition never held");
    }

    /// Injects another `Disconnected` for `peer` and returns once the pump has taken it.
    async fn disconnect_again(net: &PeerNetworkManager, peer: PeerId) {
        net.state.inbound.inject(PeerEvent::Disconnected(peer));
        assert!(net.state.inbound.has_queue(peer));
        until(Duration::ZERO, || !net.state.inbound.has_queue(peer)).await;
        settle().await;
    }

    async fn capped(net: &PeerNetworkManager, requests: usize) -> Subscription {
        let cap = SubCap {
            requests: NonZeroUsize::new(requests).expect("nonzero"),
            ..SubCap::for_kind(MessageType::CfHeaders)
        };
        net.subscribe(&[MessageType::CfHeaders], cap).await
    }

    async fn close(net: &PeerNetworkManager, id: PeerId) {
        net.state.connected.read().await.iter().find(|p| p.id() == id).expect("joined").close();
    }

    fn answered(item: Option<Inbound>) -> Tag {
        match item {
            Some(Inbound::Message {
                request: Some(tag),
                ..
            }) => tag,
            other => panic!("expected a tagged reply, got {other:?}"),
        }
    }

    /// A capped request is routed and charged, its reply settles the charge and reaches the
    /// subscription tagged, and `request_answered` retires it.
    #[tokio::test(start_paused = true)]
    async fn capped_request_routes_settles_and_answers() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 4).await;
        let id = sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("a credit is free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;

        inject(&net, a, cfheaders(1));
        let tag = answered(sub.recv().await);
        assert_eq!((tag.id, tag.last), (id, true));
        assert_eq!(handles[0].in_flight_bytes(), 0, "the reply settles its charge");
        assert_eq!(net.state.ledger.len(), 1, "kept until it is answered");
        net.request_answered(id);
        assert!(net.state.ledger.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn disconnected_peer_releases_capped_charge_once() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 1).await;
        let peer = PeerRef::legacy(a, PROTOCOL_VERSION, &net.state.bans);
        let id = sub.request_on(&peer, 1, get_cfheaders(1), Priority::CfHeaders).unwrap();
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        net.state.inbound.inject(PeerEvent::Disconnected(a));
        assert!(matches!(sub.recv().await, Some(Inbound::RequestFailed(f, _))
            if f.id == id && f.last == FailReason::Disconnected));
        assert_eq!(handles[0].in_flight_bytes(), 0, "departed peer kept its charge");
        assert_eq!(handles[0].released_charges(), 1);
        disconnect_again(&net, a).await;
        assert_eq!(handles[0].released_charges(), 1, "charge released twice");
    }

    /// Review r2's minor 1. A, the sole connection, closes from the remote side with an
    /// unpinned capped request on the wire. The router runs while the pump is between the
    /// departure's removal and its ledger step: the request is never sent to A again, A's
    /// address is neither banned nor backed off, and its charge is released once.
    #[tokio::test(start_paused = true)]
    async fn departed_connection_work_is_not_routed_back_to_it() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let sub = capped(&net, 1).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let window = net.state.departing.lock().await;
        net.state.inbound.inject(PeerEvent::Disconnected(a));
        for _ in 0..4 {
            net.state.wake.notify_one();
            settle().await;
        }
        drop(window);
        until(Duration::ZERO, || handles[0].released_charges() == 1).await;
        for _ in 0..3 {
            net.state.wake.notify_one();
            time::advance(REQUEST_TIMEOUT).await;
            settle().await;
        }
        assert_eq!(handles[0].in_flight_bytes(), 0, "the request was routed back to A");
        assert_eq!(handles[0].released_charges(), 1, "the charge was not released once");
        assert!(net.state.bans.banned().await.is_empty(), "A was backed off");
        assert_eq!(net.state.ledger.len(), 1, "the request waits for another peer");
    }

    /// A timeout kick takes the stalled connection out of the set and closes it before the
    /// router routes its requeued work, which then goes to the connection that stays.
    #[tokio::test(start_paused = true)]
    async fn a_kicked_peer_gets_none_of_its_requeued_work() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let mut handles = joined_for_test(&net, &[conn(1, 0)]).await;
        let sub = capped(&net, 1).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        handles.extend(joined_for_test(&net, &[conn(2, 0)]).await);

        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (resume, resume_rx) = tokio::sync::oneshot::channel();
        *net.state.before_route_ledger.lock() = Some((reached_tx, resume_rx));
        seconds(REQUEST_TIMEOUT.as_secs() + 2).await;
        reached.await.expect("the router reached the requeued work");
        assert_eq!(net.connected_count().await, 1, "requeued before the kick");
        assert!(handles[0].is_closed(), "requeued before the stalled peer was closed");
        assert_eq!(handles[1].in_flight_bytes(), 0);
        resume.send(()).expect("router waiting");
        until(Duration::ZERO, || handles[1].in_flight_bytes() > 0).await;

        assert_eq!(handles[0].in_flight_bytes(), 0, "work went back to the kicked peer");
        assert!(handles[1].in_flight_bytes() > 0, "the peer that stays carries the work");
    }

    /// A timeout kick bans the peer before it leaves the set, so the supervisor, which reads the
    /// set and then the bans, always finds it in one of them. Holding the bans stops the monitor
    /// at its ban.
    #[tokio::test(start_paused = true)]
    async fn a_kicked_peer_is_banned_while_still_in_the_set() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let peer = conn(1, 0);
        let handles = joined_for_test(&net, &[peer]).await;
        let sub = capped(&net, 1).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;

        let bans_held = net.state.bans.hold().await;
        seconds(REQUEST_TIMEOUT.as_secs() + 2).await;
        assert_eq!(net.connected_count().await, 1, "the kicked peer left the set before its ban");
        assert!(!handles[0].is_closed(), "the kicked peer was closed before its ban");
        drop(bans_held);
        settle().await;
        assert_eq!(net.connected_count().await, 0, "the monitor was at its ban");
        assert!(net.state.bans.banned().await.contains(&peer.addr()));
    }

    /// A late reply after a monitor kick still finds its charge owner, and a later
    /// `Disconnected` for the kicked connection releases nothing twice. The older request
    /// times out and gets its connection kicked; the fresh one is answered late.
    #[tokio::test(start_paused = true)]
    async fn kicked_peer_releases_capped_charge_once() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 2).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let older = handles[0].in_flight_bytes();
        time::advance(REQUEST_TIMEOUT / 2).await;
        let id = sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > older).await;
        until(TIMEOUT_CHECK, || handles[0].is_closed()).await;
        assert_eq!(net.connected_count().await, 0);
        assert!(handles[0].in_flight_bytes() > 0, "fresh request is still on wire");
        let (held, settled) = (handles[0].in_flight_bytes(), handles[0].settled_replies());

        inject(&net, a, cfheaders(2));
        let tag = loop {
            match sub.recv().await {
                Some(Inbound::CreditAvailable) => continue,
                item => break answered(item),
            }
        };
        assert_eq!(tag.id, id);
        assert_eq!(held - handles[0].in_flight_bytes(), older, "late reply lost its charge owner");
        assert_eq!(handles[0].settled_replies(), settled + 1);
        disconnect_again(&net, a).await;
        assert_eq!(handles[0].in_flight_bytes(), 0, "the older request's second charge was kept");
        let released = handles[0].released_charges();
        disconnect_again(&net, a).await;
        assert_eq!(handles[0].released_charges(), released, "charge released twice");
    }

    /// A `cfilter` that arrives on its connection while the `getcfilters` write is still
    /// pending counts for that send: the send is marked before its write.
    #[tokio::test]
    async fn a_filter_that_arrives_while_its_request_is_written_is_counted() {
        let net = broker().await;
        let (handle, far) = reading_peer(&net, conn(1, 0)).await;
        let mut filters = subscribed(&net, &[MessageType::CFilter]).await;
        let writes = handle.hold_writes().await;
        let range = GetCFilters {
            filter_type: 0,
            start_height: 0,
            stop_hash: BlockHash::dummy(1),
        };
        let id = filters.request_filters(range, 2).expect("free");
        for _ in 0..1000 {
            if handle.in_flight_bytes() > 0 {
                break;
            }
            task::yield_now().await;
        }
        assert!(handle.in_flight_bytes() > 0, "the router never started its write");

        let writer = write_frames(far, filter_frames(2));
        for n in 0..2 {
            let tag = loop {
                match time::timeout(Duration::from_secs(30), filters.recv()).await {
                    Ok(Some(Inbound::CreditAvailable)) => continue,
                    Ok(item) => break answered(item),
                    Err(_) => panic!("filter {n} never arrived"),
                }
            };
            assert_eq!((tag.id, tag.last), (id, n == 1), "filter {n}");
        }
        drop(writes);
        let _far = writer.await.expect("writer task").expect("every byte written");
        assert_eq!(net.state.ledger.expire(), ledger::Expired::default());
    }

    /// Review r1's nit 4. The router snapshots the peers with A, then the pump removes A
    /// and resolves its slots before `route_ledger` runs on that snapshot: A, closed only
    /// from the remote side, is not routed the requeued request.
    #[tokio::test(start_paused = true)]
    async fn stale_router_snapshot_routes_nothing_to_a_departed_connection() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let sub = capped(&net, 1).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (resume, resume_rx) = tokio::sync::oneshot::channel();
        *net.state.before_route_ledger.lock() = Some((reached_tx, resume_rx));
        net.state.wake.notify_one();
        reached.await.expect("the router took its snapshot");
        net.state.inbound.inject(PeerEvent::Disconnected(a));
        until(Duration::ZERO, || handles[0].released_charges() == 1).await;
        assert_eq!(net.connected_count().await, 0);
        assert!(!handles[0].is_closed(), "A left from the remote side");
        resume.send(()).expect("the router waits");
        for _ in 0..3 {
            net.state.wake.notify_one();
            settle().await;
        }
        assert_eq!(handles[0].in_flight_bytes(), 0, "the stale snapshot routed A the request");
        assert_eq!(handles[0].released_charges(), 1);
        assert_eq!(net.state.ledger.len(), 1, "the request waits for another peer");
    }

    #[tokio::test(start_paused = true)]
    async fn stop_releases_capped_requests_and_charges() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 2).await;
        let mut invs = capped_one_inv(&net).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let one = handles[0].in_flight_bytes();
        for n in [1, 2] {
            inject(&net, a, inv(n));
        }
        settle().await;
        assert_eq!(net.state.ledger.deadline_horizon(a), Horizon::Blocked, "A not parked");
        sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("second request queued");
        assert_eq!(
            sub.request(3, get_cfheaders(3), Priority::CfHeaders),
            Err(RequestError::NoCredit)
        );
        net.state.wake.notify_one();
        settle().await;
        assert_eq!(handles[0].in_flight_bytes(), one, "request 2 left the queue before stop");
        assert_eq!((handles[0].settled_replies(), net.state.ledger.len()), (0, 2));
        net.stop().await;
        assert!(net.state.ledger.is_empty());
        assert_eq!(handles[0].in_flight_bytes(), 0);
        assert!(matches!(sub.recv().now_or_never(), Some(Some(Inbound::CreditAvailable))));
        assert_eq!(message(invs.recv().now_or_never()), inv(1));
        assert!(net.state.hub.resumed().is_empty(), "the hub resumes a stopped connection");
        assert_eq!(message(invs.recv().now_or_never()), inv(2), "the parked delivery is lost");
        net.start().await;
        let fresh = joined_for_test(&net, &[conn(2, 0)]).await;
        settle().await;
        assert_eq!(fresh[0].in_flight_bytes(), 0, "stale requests reached a new peer");
        for n in [3, 4] {
            sub.request(n, get_cfheaders(n), Priority::CfHeaders).expect("both credits returned");
        }
    }

    /// M22 end to end: a request past the credits is refused, `CreditAvailable` follows the
    /// answered one, and the retry is admitted and sent.
    #[tokio::test(start_paused = true)]
    async fn credit_exhaustion_defers_until_credit_available() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 1).await;
        let first = sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        let refused = sub.request(2, get_cfheaders(2), Priority::CfHeaders);
        assert_eq!(refused, Err(RequestError::NoCredit));
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;

        inject(&net, a, cfheaders(1));
        assert_eq!(answered(sub.recv().await).id, first);
        net.request_answered(first);
        assert!(matches!(sub.recv().await, Some(Inbound::CreditAvailable)));
        sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("the retry is admitted");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        assert_eq!(net.state.ledger.len(), 1);
    }

    /// O8: a request on a closed connection fails there once and never goes to the idler peer.
    #[tokio::test(start_paused = true)]
    async fn request_on_never_moves() {
        let net = broker().await;
        let (a, b) = (conn(1, 0), conn(2, 0));
        let handles = joined_for_test(&net, &[a, b]).await;
        handles[0].send(&NetworkMessage::GetData(vec![block(9)])).await.expect("sent");
        let cap = SubCap::for_kind(MessageType::Headers);
        let mut headers = net.subscribe(&[MessageType::Headers], cap).await;
        let later = BlockHash::dummy(2);
        let ask = dashcore::network::message_blockdata::GetHeadersMessage::new(
            vec![BlockHash::dummy(1), later],
            BlockHash::all_zeros(),
        );
        let on_a = PeerRef::legacy(a, PROTOCOL_VERSION, &net.state.bans);
        let id = headers
            .request_on(&on_a, 1, NetworkMessage::GetHeaders(ask), Priority::Headers)
            .unwrap();
        until(Duration::ZERO, || {
            net.state.ledger.deadline_horizon(a) != crate::network::ledger::Horizon::None
        })
        .await;
        let reply = NetworkMessage::Headers(dashcore::block::Header::dummy_chain(1, later));
        for (peer, expected) in [(b, None), (a, Some(id))] {
            inject(&net, peer, reply.clone());
            let item = headers.recv().await;
            assert!(
                matches!(item, Some(Inbound::Message { request, .. }) if request.as_ref().map(|tag| tag.id) == expected)
            );
        }
        net.request_answered(id);
        close(&net, a).await;
        let mut sub = capped(&net, 4).await;
        let on_a = PeerRef::legacy(a, PROTOCOL_VERSION, &net.state.bans);
        let id = sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        for _ in 0..3 {
            settle().await;
            time::advance(FLOW_TICK).await;
        }
        assert_eq!(handles[1].in_flight_bytes(), 0, "the pinned request moved to B");

        let failure = match sub.recv().now_or_never() {
            Some(Some(Inbound::RequestFailed(failure, _))) => failure,
            other => panic!("expected the request's failure, got {other:?}"),
        };
        assert_eq!((failure.id, failure.sends, failure.last), (id, 1, FailReason::Disconnected));
        assert!(net.state.ledger.is_empty());
    }

    /// O13: a reservation on a connection that closed before its write is withdrawn at once,
    /// so the request goes to the next peer instead of waiting on a send that never happens.
    #[tokio::test(start_paused = true)]
    async fn every_reservation_is_attached_or_unreserved() {
        let net = broker().await;
        let (a, b) = (conn(1, 0), conn(2, 0));
        let handles = joined_for_test(&net, &[a, b]).await;
        handles[1].send(&NetworkMessage::GetData(vec![block(9)])).await.expect("sent");
        let b_before = handles[1].in_flight_bytes();
        close(&net, a).await;
        let sub = capped(&net, 4).await;
        sub.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");

        let mut rounds = 0;
        until(FLOW_TICK, || {
            rounds += 1;
            handles[1].in_flight_bytes() > b_before || rounds > 4
        })
        .await;
        assert!(handles[1].in_flight_bytes() > b_before, "the closed peer's reservation stuck");
        assert_eq!(handles[0].in_flight_bytes(), 0, "a closed peer was charged");
    }

    /// The M25 legacy twin: a write that fails releases exactly its own charges, leaving the
    /// other request on the connection charged until its reply settles it.
    #[tokio::test(start_paused = true)]
    async fn charges_exact_with_other_request_charged() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut sub = capped(&net, 4).await;
        let other = sub.request(2, get_cfheaders(2), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let before = handles[0].in_flight_bytes();

        let held = handles[0].hold_writes().await;
        let on_a = PeerRef::legacy(a, PROTOCOL_VERSION, &net.state.bans);
        let id = sub.request_on(&on_a, 1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > before).await;
        let mut stalled = 0;
        until(TIMEOUT_CHECK, || {
            stalled += 1;
            stalled > 6
        })
        .await;
        assert_eq!(handles[0].in_flight_bytes(), before, "the failed write kept its charges");
        drop(held);

        let failure = match sub.recv().now_or_never() {
            Some(Some(Inbound::RequestFailed(failure, _))) => failure,
            other => panic!("expected the request's failure, got {other:?}"),
        };
        assert_eq!((failure.id, failure.last), (id, FailReason::WriteFailed));
        inject(&net, a, cfheaders(2));
        assert_eq!(answered(sub.recv().await).id, other);
        assert_eq!(handles[0].in_flight_bytes(), 0);
    }

    fn inv(n: u32) -> NetworkMessage {
        NetworkMessage::Inv(vec![block(n)])
    }

    fn inject(net: &PeerNetworkManager, from: PeerId, msg: NetworkMessage) {
        let sender = PeerRef::legacy(from, PROTOCOL_VERSION, &net.state.bans);
        net.state
            .inbound
            .inject(PeerEvent::Message(from, InboundMessage::from(msg).with_sender(sender)));
    }

    /// The monitor reports a subscriber that stopped taking its kinds once per stall, and
    /// again only after it drained and stalled anew.
    #[tokio::test(start_paused = true)]
    async fn subscriber_stalled_is_emitted_once_per_stall() {
        let net = broker().await;
        let a = conn(1, 0);
        let _handles = joined_for_test(&net, &[a]).await;
        let cap = SubCap {
            msgs: NonZeroUsize::MIN,
            ..SubCap::for_kind(MessageType::Inv)
        };
        let mut sub = net.subscribe(&[MessageType::Inv], cap).await;
        let mut events = net.events();
        let mut stalls = || {
            let mut kinds = Vec::new();
            while let Ok(event) = events.try_recv() {
                if let NetworkEvent::SubscriberStalled {
                    kinds: stalled,
                } = event
                {
                    kinds.push(stalled);
                }
            }
            kinds
        };
        for round in 0..2 {
            inject(&net, a, inv(2 * round));
            inject(&net, a, inv(2 * round + 1));
            settle().await;
            time::advance(Duration::from_secs(9)).await;
            settle().await;
            assert!(stalls().is_empty(), "reported before the stall lasted");
            time::advance(Duration::from_secs(2)).await;
            settle().await;
            assert_eq!(stalls(), [vec![MessageType::Inv]], "round {round}");
            time::advance(Duration::from_secs(30)).await;
            settle().await;
            assert!(stalls().is_empty(), "one stall reported twice");
            for _ in 0..2 {
                time::timeout(Duration::from_secs(5), sub.recv()).await.unwrap().unwrap();
            }
        }
    }

    /// Delivers a message of `HUB_BYTES` to `subscriber`'s queue, which uses up the budget.
    async fn fill_hub(net: &PeerNetworkManager, from: PeerId) -> Subscription {
        let cap = SubCap::for_kind(MessageType::Inv);
        let subscriber = net.subscribe(&[MessageType::Inv], cap).await;
        let mut inventory = Vec::with_capacity(HUB_BYTES.div_ceil(size_of::<Inventory>()));
        inventory.push(block(100));
        let full = InboundMessage::from(NetworkMessage::Inv(inventory))
            .with_sender(PeerRef::legacy(from, PROTOCOL_VERSION, &net.state.bans));
        net.state.inbound.inject(PeerEvent::Message(from, full));
        settle().await;
        assert!(!net.state.hub.may_poll());
        subscriber
    }

    /// A subscriber holding one message, whose queue the next one parks behind.
    async fn capped_one_inv(net: &PeerNetworkManager) -> Subscription {
        let one = SubCap {
            msgs: NonZeroUsize::MIN,
            ..SubCap::for_kind(MessageType::Inv)
        };
        net.subscribe(&[MessageType::Inv], one).await
    }

    fn message(item: Option<Option<Inbound>>) -> NetworkMessage {
        match item {
            Some(Some(Inbound::Message {
                msg,
                ..
            })) => (*msg).clone().into_inner(),
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// One full subscriber parks only the connection its message came from: the inbox takes
    /// nothing more from it and the ledger blocks it, while another connection's messages
    /// still reach their subscribers. Reading resumes it.
    #[tokio::test(start_paused = true)]
    async fn one_full_subscriber_parks_only_its_connection() {
        let net = broker().await;
        let (a, b) = (conn(1, 1), conn(2, 2));
        joined_for_test(&net, &[a, b]).await;
        let mut invs = capped_one_inv(&net).await;
        let mut headers = capped(&net, 1).await;
        for n in 1..=3 {
            inject(&net, a, inv(n));
        }
        settle().await;
        inject(&net, b, cfheaders(7));
        settle().await;

        assert_eq!(message(headers.recv().now_or_never()), cfheaders(7), "B's message held back");
        let taken = || net.state.hub_offers.load(Ordering::Relaxed);
        assert_eq!(taken(), 3, "A's third message was taken");
        assert_eq!(net.state.ledger.deadline_horizon(a), Horizon::Blocked);
        assert_ne!(net.state.ledger.deadline_horizon(b), Horizon::Blocked);

        for n in 1..=3 {
            assert_eq!(message(invs.recv().now_or_never()), inv(n));
            settle().await;
        }
        assert_eq!(taken(), 4, "A's third message was not taken after the resume");
        assert_ne!(net.state.ledger.deadline_horizon(a), Horizon::Blocked, "A stayed parked");
    }

    /// Review r2's minor 2. The pump waits on a used-up hub budget across `stop` and `start`:
    /// the new peer B is sent no capped request while every connection is blocked, so it is
    /// not timed out, kicked or backed off; once the subscriber reads, B gets and answers it.
    #[tokio::test(start_paused = true)]
    async fn stop_keeps_the_budget_block_while_the_pump_waits() {
        let net = broker().await;
        let a = conn(1, 0);
        joined_for_test(&net, &[a]).await;
        let mut invs = fill_hub(&net, a).await;
        inject(&net, a, inv(2));
        settle().await;
        net.stop().await;
        net.start().await;
        let b = conn(2, 2);
        let fresh = joined_for_test(&net, &[b]).await;
        let mut headers = capped(&net, 1).await;
        let id = headers.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        for _ in 0..3 {
            time::advance(REQUEST_TIMEOUT).await;
            settle().await;
        }
        assert_eq!(net.connected_count().await, 1, "B was kicked while the pump waited");
        assert!(net.state.bans.banned().await.is_empty(), "B was backed off");
        assert_eq!(fresh[0].in_flight_bytes(), 0, "B was sent work while every connection waited");

        assert_eq!(message(invs.recv().now_or_never()), inv(100));
        until(Duration::ZERO, || fresh[0].in_flight_bytes() > 0).await;
        inject(&net, b, cfheaders(1));
        settle().await;
        assert_eq!(answered(headers.recv().now_or_never().flatten()).id, id);
        assert_eq!(message(invs.recv().now_or_never()), inv(2));
    }

    /// The M24 legacy twin: while the hub's budget is used up the pump takes nothing from any
    /// connection and offers nothing more, nothing expires and nobody is blamed, however long
    /// it lasts. Once space returns, the sent request's deadline has moved past the wait.
    #[tokio::test(start_paused = true)]
    async fn budget_blocked_not_scanned() {
        let net = broker().await;
        let (a, b) = (conn(1, 1), conn(2, 2));
        let handles = joined_for_test(&net, &[a, b]).await;
        let headers = capped(&net, 1).await;
        headers.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles.iter().any(|h| h.in_flight_bytes() > 0)).await;
        let carrier = handles.iter().find(|h| h.in_flight_bytes() > 0).expect("sent").id();
        let mut invs = fill_hub(&net, a).await;
        inject(&net, a, inv(2));
        inject(&net, b, inv(3));
        settle().await;
        let offers = net.state.hub_offers.load(Ordering::Relaxed);
        for _ in 0..60 {
            time::advance(Duration::from_secs(60)).await;
            settle().await;
        }
        assert_eq!(net.connected_count().await, 2, "a peer was kicked while the pump waited");
        assert!(net.state.bans.banned().await.is_empty());
        assert_eq!(net.state.hub_offers.load(Ordering::Relaxed), offers, "the pump kept offering");
        assert_eq!(net.state.ledger.deadline_horizon(carrier), Horizon::Blocked);

        assert_eq!(message(invs.recv().now_or_never()), inv(100));
        settle().await;
        let Horizon::At(deadline) = net.state.ledger.deadline_horizon(carrier) else {
            panic!("the carrier is still blocked or its request ended");
        };
        assert!(deadline > TokioClock.steady(), "the deadline did not move past the wait");
    }

    /// The M24 legacy twin: a cancelled request's orphan on a connection parked for an hour
    /// neither expires nor gets its peer kicked, and absorbs the late reply after the park.
    #[tokio::test(start_paused = true)]
    async fn cancel_orphan_across_long_park() {
        let net = broker().await;
        let a = conn(1, 0);
        let handles = joined_for_test(&net, &[a]).await;
        let mut headers = capped(&net, 1).await;
        let id = headers.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        net.cancel(id);
        assert!(net.state.ledger.is_empty());
        let mut invs = capped_one_inv(&net).await;
        inject(&net, a, inv(1));
        inject(&net, a, inv(2));
        settle().await;
        for _ in 0..60 {
            time::advance(Duration::from_secs(60)).await;
            settle().await;
        }
        assert_eq!(net.connected_count().await, 1, "kicked while parked");
        assert!(!handles[0].is_closed());
        assert!(net.state.bans.banned().await.is_empty());

        for n in 1..=2 {
            assert_eq!(message(invs.recv().now_or_never()), inv(n));
            settle().await;
        }
        inject(&net, a, cfheaders(1));
        settle().await;
        assert!(matches!(
            headers.recv().now_or_never(),
            Some(Some(Inbound::Message {
                request: None,
                ..
            }))
        ));
        assert_eq!(handles[0].in_flight_bytes(), 0, "the orphan did not absorb its reply");
        for _ in 0..3 {
            time::advance(REQUEST_TIMEOUT).await;
            settle().await;
        }
        assert_eq!(net.connected_count().await, 1);
        assert!(net.state.bans.banned().await.is_empty());
    }

    /// Queues more than a full queue's worth from `peer` behind the held pump and spawns its
    /// reader's next push, returning once that reader waits.
    async fn reader_waiting(net: &PeerNetworkManager, peer: PeerId) -> JoinHandle<bool> {
        let (state, open) = (net.state.clone(), CancellationToken::new());
        let ping = |n| InboundMessage::from(NetworkMessage::Ping(n));
        assert!(!state.inbound.push(peer, ping(0), RECV_FLOOD_SIZE + 1, &open).await);
        let waiter = {
            let state = state.clone();
            tokio::spawn(async move { state.inbound.push(peer, ping(1), 1, &open).await })
        };
        state.inbound.until(|inbox| inbox.waiting(peer)).await;
        waiter
    }

    /// DEC-2230's minor-2 input: a peer that answers nothing while its reader waits briefly
    /// once a second is still timed out and blamed. Each wait moves its send's deadline only
    /// by the wait's own length, long before the ceiling.
    #[tokio::test(start_paused = true)]
    async fn silent_peer_with_waiting_reader_still_times_out_past_the_ceiling() {
        let net = broker().await;
        net.state.witness.store(true, Ordering::Relaxed);
        let a = conn(1, 1);
        let handles = joined_for_test(&net, &[a]).await;
        let headers = capped(&net, 1).await;
        headers.request(1, get_cfheaders(1), Priority::CfHeaders).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        for _ in 0..wait_ceiling(1).as_secs() {
            if handles[0].is_closed() {
                break;
            }
            let held = net.state.inbound.hold().await;
            let waiter = reader_waiting(&net, a).await;
            time::advance(Duration::from_millis(100)).await;
            drop(held);
            assert!(waiter.await.expect("reader task"), "the reader did not wait");
            settle().await;
            time::advance(Duration::from_millis(900)).await;
            settle().await;
        }
        assert!(handles[0].is_closed(), "the silent peer escaped its answer timeout");
        assert_eq!(net.state.bans.banned().await, HashSet::from([a.addr()]));
    }

    /// Capped requests R0 and R are on A, whose reader then waits behind the held pump for
    /// `ticks` monitor ticks beside idle B. The ledger settles R0's reply before tick
    /// `settle_at`. Returns, after each tick, whether work moved to B. A stays connected,
    /// open and unbanned throughout (Q1).
    async fn ledger_moves_while_waiting(ticks: u64, settle_at: Option<u64>) -> Vec<bool> {
        let net = broker().await;
        let (a, b) = (conn(1, 1), conn(2, 2));
        let handles = joined_for_test(&net, &[a]).await;
        let sub = capped(&net, 2).await;
        for n in [0, 1] {
            sub.request(n, get_cfheaders(n), Priority::CfHeaders).expect("free");
        }
        let both = 2 * net.state.costs.cost(&get_cfheaders(0));
        until(Duration::ZERO, || handles[0].in_flight_bytes() == both).await;
        let others = joined_for_test(&net, &[b]).await;
        let held = net.state.inbound.hold().await;
        let waiter = reader_waiting(&net, a).await;
        let mut moved = Vec::new();
        for tick in 1..=ticks {
            if settle_at == Some(tick) {
                assert!(net.state.ledger.response(a, &cfheaders(0)).is_some());
            }
            time::advance(TIMEOUT_CHECK).await;
            settle().await;
            moved.push(others[0].in_flight_bytes() > 0);
        }
        assert!(net.state.inbound.waiting(a));
        assert_eq!(net.connected_count().await, 2, "a peer was kicked");
        assert!(!handles[0].is_closed());
        assert!(net.state.bans.banned().await.is_empty());
        drop(held);
        waiter.await.expect("reader task");
        moved
    }

    /// BL-1070's ledger form: up to the ceiling a waiting reader keeps its connection's
    /// requests; past it they end `Timeout` with no culprit and go to B, and A stays.
    #[tokio::test(start_paused = true)]
    async fn ledger_inbox_block_ceiling_moves_the_request() {
        let ceiling = wait_ceiling(1).as_secs();
        let moved = ledger_moves_while_waiting(ceiling + 2, None).await;
        assert!(!moved[..ceiling as usize].iter().any(|m| *m), "moved before the ceiling");
        assert_eq!(moved.last(), Some(&true), "kept past the ceiling");
    }

    /// A reply the ledger settles restarts the ceiling: the request stays until a full
    /// ceiling has passed since it.
    #[tokio::test(start_paused = true)]
    async fn ledger_inbox_block_ceiling_settled_reply_keeps_the_request() {
        let ceiling = wait_ceiling(1).as_secs();
        let settle_at = ceiling - 20;
        let ticks = settle_at + ceiling + 1;
        let moved = ledger_moves_while_waiting(ticks, Some(settle_at)).await;
        let kept = (settle_at + ceiling - 1) as usize;
        assert!(!moved[..kept].iter().any(|m| *m), "the reply did not restart the ceiling");
        assert_eq!(moved.last(), Some(&true));
    }

    /// The single ledger entry point for `notfound`: one naming the capped request's block
    /// settles its record once through the `LedgerThen` arm, and one naming a transaction
    /// settles one of its two untracked records.
    #[tokio::test(start_paused = true)]
    async fn one_notfound_settles_once_through_the_ledger_arm() {
        let net = broker().await;
        let a = conn(1, 1);
        let handles = joined_for_test(&net, &[a]).await;
        let cap = SubCap::for_kind(MessageType::Block);
        let sub = net.subscribe(&[MessageType::Block], cap).await;
        let get_block = NetworkMessage::GetData(vec![block(1)]);
        sub.request(1, get_block, Priority::Blocks).expect("free");
        until(Duration::ZERO, || handles[0].in_flight_bytes() > 0).await;
        let tracked = handles[0].in_flight_bytes();
        let tx = Inventory::Transaction(Txid::from_byte_array([1; 32]));
        for _ in 0..2 {
            handles[0].ledger.charge_untracked(&NetworkMessage::GetData(vec![tx]));
        }
        let tx_cost = (handles[0].in_flight_bytes() - tracked) / 2;
        assert!(tx_cost > 0);

        inject(&net, a, NetworkMessage::NotFound(vec![block(1)]));
        settle().await;
        assert_eq!(handles[0].in_flight_bytes(), 2 * tx_cost, "the block record was not settled");
        inject(&net, a, NetworkMessage::NotFound(vec![tx]));
        settle().await;
        assert_eq!(handles[0].in_flight_bytes(), tx_cost, "not exactly one record settled");
    }

    #[tokio::test]
    async fn mempool_inv_for_dstx_and_asset_unlock_requests_the_right_getdata() {
        use crate::client::config::MempoolStrategy;
        use crate::sync::{BroadcastConfig, MempoolManager, SyncManager, SyncState};
        use crate::test_utils::test_asset_unlock_v2;
        use dashcore::network::message::RawNetworkMessageCodec;
        use dashcore::Transaction;
        use key_wallet_manager::test_utils::MockWallet;
        use tokio_util::codec::FramedRead;

        let net = Arc::new(broker().await);
        let id = conn(1, 1);
        let (peer, far_read, mut far_write) =
            ConnectedPeer::for_test_duplex(id, net.state.clone()).await;
        let handle = peer.handle();
        let session = net.session.lock().await.clone();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));

        let mut sub = subscribed(&net, &[MessageType::Inv, MessageType::Tx]).await;
        let dyn_net: Arc<dyn NetworkManager> = net.clone();
        let mut mock_wallet = MockWallet::new();
        mock_wallet.set_mempool_relevant(true);
        let wallet = Arc::new(tokio::sync::RwLock::new(mock_wallet));
        let mut manager = MempoolManager::new(
            wallet.clone(),
            MempoolStrategy::FetchAll,
            100,
            0,
            BroadcastConfig::default(),
        );
        manager.set_state(SyncState::Synced);
        manager
            .handle_network_event(&NetworkEvent::PeerConnected(id.addr()), &dyn_net)
            .await
            .unwrap();

        let dstx = Transaction::dummy_empty();
        let unlock = test_asset_unlock_v2(801, 500, 0x11);
        let frame = |payload| {
            serialize(&RawNetworkMessage {
                magic: Network::Regtest.magic(),
                payload,
            })
        };
        far_write
            .write_all(&frame(NetworkMessage::Inv(vec![
                Inventory::Dstx(dstx.txid()),
                Inventory::AssetUnlock(unlock.instance_hash()),
            ])))
            .await
            .unwrap();
        let (from, msg) = next_message(&mut sub).await.expect("inv");
        assert_eq!(from.protocol_version(), PROTOCOL_VERSION);
        manager.handle_message(from, Arc::unwrap_or_clone(msg), &dyn_net).await.unwrap();

        let mut frames = FramedRead::new(far_read, RawNetworkMessageCodec);
        let items = time::timeout(Duration::from_secs(5), async {
            while let Some(Ok(raw)) = frames.next().await {
                if let NetworkMessage::GetData(items) = raw.payload {
                    return items;
                }
            }
            panic!("socket closed before getdata");
        })
        .await
        .expect("expected getdata for dstx and unlock");
        assert_eq!(
            items,
            vec![
                Inventory::Transaction(dstx.txid()),
                Inventory::AssetUnlock(unlock.instance_hash())
            ]
        );
        assert!(handle.in_flight_bytes() > 0);

        far_write.write_all(&frame(NetworkMessage::Tx(Box::new(dstx.clone())))).await.unwrap();
        far_write.write_all(&frame(NetworkMessage::Tx(Box::new(unlock.clone())))).await.unwrap();
        for _ in 0..2 {
            let (from, msg) = next_message(&mut sub).await.expect("tx");
            manager.handle_message(from, Arc::unwrap_or_clone(msg), &dyn_net).await.unwrap();
        }
        assert_eq!(handle.in_flight_bytes(), 0);
        assert_eq!(
            *wallet.read().await.processed_transactions().lock().await,
            vec![dstx.txid(), unlock.txid()]
        );
    }
}
