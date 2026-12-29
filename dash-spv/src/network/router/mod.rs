//! SPV's processor on dash-p2p's [`NetCore`] (PLAN-r3 §2.5, SB16 S5). Its factory builds it on a
//! client's store (S7), which `DashSpvClient::with_router` reaches.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dash_p2p::handshake::{version_for, HandshakeHost, LocalIdentity, VersionInputs};
use dash_p2p::{
    Clock, ConnectionType, NetConfig, NetCore, NetEvents, PeerHandle, ProtocolVersion, Resolver,
    ServiceFlags, SubNet, Why,
};
use dash_p2p_core::UserAgent;
use dashcore::network::message::NetworkMessage;
use parking_lot::Mutex;
use tokio::runtime::Handle;
use tokio::sync::{broadcast, Notify};
use tokio::task::JoinHandle;

use super::costs::{Ledger as CostLedger, ResponseCosts};
use super::hub::Conn as _;
use super::ledger::{untracked_refuses, BlockReason, RequestLedger};
use super::limits::{
    normalize_user_agent, Keyless, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, INITIAL_CAP_BYTES,
    LOCAL_QUEUE_LEN, MISBEHAVIOUR_BAN,
};
use super::{
    CappedHub, InboundMessage, MessageType, Misbehaviour, NetworkEvent, NetworkManager, PeerId,
    PeerRef, PeerRefInner, RequestId, SubCap, Subscription, TransportPreference,
};
use crate::chain::{Checkpoint, CheckpointManager};
use crate::client::{chain_setup, ClientConfig, NetworkFactory, SpvFailStop};
use crate::error::{NetworkError, NetworkResult, SpvError, StorageError, StorageResult};
use crate::storage::SpvStore;
use netstore::{Bridge, NetRows, SpvNetStore};

mod dial;
mod drain;
mod flow;
mod netstore;
mod resolver;
mod send;
mod supervisor;
#[cfg(test)]
pub(crate) mod tests;
mod timers;

/// `fPauseSend` is set above this many queued bytes per connection.
const SEND_BUFFER_MAX: usize = 256 * 1024;
/// `fPauseRecv` is set above this many received bytes waiting per connection.
const RECV_FLOOD_SIZE: usize = 1024 * 1024;
/// A kicked address is not dialled again for this long (DEC-2601).
const KICK_BACKOFF: Duration = Duration::from_secs(10 * 60);
/// Core's `DumpAddresses` interval.
const DUMP_EVERY: Duration = Duration::from_secs(15 * 60);

/// What the router takes from its host.
pub struct RouterDeps {
    pub(crate) rt: Handle,
    pub(crate) resolver: Arc<dyn Resolver>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl RouterDeps {
    /// The current Tokio runtime, its DNS resolver and the system clock. Panics outside a runtime.
    pub fn new() -> Self {
        Self {
            rt: Handle::current(),
            resolver: Arc::new(resolver::SpvResolver),
            clock: Arc::new(dash_clock::SystemClock),
        }
    }

    /// The host's own runtime, resolver and clock.
    pub fn with(rt: Handle, resolver: Arc<dyn Resolver>, clock: Arc<dyn Clock>) -> Self {
        Self {
            rt,
            resolver,
            clock,
        }
    }
}

impl Default for RouterDeps {
    /// [`RouterDeps::new`]: panics outside a runtime.
    fn default() -> Self {
        Self::new()
    }
}

/// The network on dash-p2p, which [`DashSpvClient::with_router`](crate::DashSpvClient::with_router)
/// builds.
pub struct SpvRouter {
    core: Arc<NetCore>,
    shared: Arc<Shared>,
    rt: Handle,
    /// The drain task, which `stop` ends and `start` runs again.
    drain: Task,
    dial: Arc<dial::Policy>,
    /// The dial and flow tasks, which `start` runs and `stop` ends before its first scan (D4).
    dialing: Task,
    /// One `start`, `stop`, `reset_addresses` or `shutdown` at a time, as legacy's session lock;
    /// `true` once `shutdown` began.
    session: Arc<tokio::sync::Mutex<bool>>,
    store: Arc<dyn Bridge>,
    /// Kept by each of the core's saving jobs until it returns, so one whose caller has ended
    /// lands before the next.
    dumping: Arc<tokio::sync::Mutex<()>>,
    /// Set under `session` once `shutdown` finished, the bridge closed: its flush's error, if any.
    shut: Arc<OnceLock<Option<String>>>,
}

/// A task the router runs, shared with the one that ends it.
type Task = Arc<Mutex<Option<JoinHandle<()>>>>;

/// What ends the router, for `stop`, `shutdown` and the `Drop` fallback. It owns all it needs, so
/// [`Finishing`] can see it through without its caller (BL-1224).
struct Ending {
    core: Arc<NetCore>,
    shared: Arc<Shared>,
    rt: Handle,
    drain: Task,
    dialing: Task,
    session: Arc<tokio::sync::Mutex<bool>>,
    store: Arc<dyn Bridge>,
    dumping: Arc<tokio::sync::Mutex<()>>,
    shut: Arc<OnceLock<Option<String>>>,
    /// A `shutdown`'s: dropped unfinished, it closes the bridge.
    last: bool,
}

/// The router's state that dash-p2p's events reach.
struct Shared {
    identity: LocalIdentity,
    /// `enable_mempool_tracking`: our `version`'s relay flag.
    relay: bool,
    /// Ends the drain's park: dash-p2p queued a message or unpaused a send.
    wake: Notify,
    ledger: Arc<RequestLedger>,
    hub: Arc<CappedHub>,
    costs: Arc<ResponseCosts>,
    conns: Mutex<HashMap<dash_p2p::PeerId, Conn>>,
    events: broadcast::Sender<NetworkEvent>,
    /// Our chain tip, which the caller supplies: our `version`'s height.
    local_tip: AtomicU32,
    /// The best height an admitted peer advertised, which only rises: `PeersUpdated`'s height.
    peer_tip: AtomicU32,
    disconnects: AtomicU64,
    counts: drain::Counts,
    /// `dispatch_local`'s pseudo-connection: normalized messages the drain takes in turn.
    local: Mutex<VecDeque<InboundMessage>>,
    /// Kicked addresses and when each may be dialled again.
    backoff: Mutex<HashMap<SocketAddr, Instant>>,
    /// Addresses whose dials failed: how many times since their last handshake, and when each
    /// may be dialled again.
    dial_backoff: Mutex<HashMap<SocketAddr, (u32, Instant)>>,
    /// `max_peers`, at least 1, as legacy's.
    max_peers: usize,
    /// The services legacy requires of a peer it dials.
    required: ServiceFlags,
    /// `V2Preferred`: legacy retries over V1 a V2 dial the peer closed unanswered.
    retries_v1: bool,
    /// Addresses that fell back to V1, and until when they are dialled over V1 first (Q7).
    v1_fallback: Mutex<HashMap<SocketAddr, Instant>>,
    /// Each configured peer's failures in a row (C8).
    pinned: Mutex<HashMap<SocketAddr, u32>>,
    /// Connections `finalize` spared for a V1 retry, with their addresses, until their dial
    /// takes the retry or `stop` counts it failed.
    v1_retries: Mutex<HashMap<dash_p2p::PeerId, SocketAddr>>,
    /// Ends a dial's wait: a handshake completed or a connection left.
    settled: Notify,
    /// Wakes the dial task: an admitted connection left.
    lost: Notify,
    /// The lowest height a peer we dial may advertise: the chain's last checkpoint, as legacy's.
    min_height: u32,
    /// The flow controller's last pass found our own link silent.
    link_silent: AtomicBool,
    /// The timer pass sees our own link stalled.
    link_stalled: AtomicBool,
    /// A slow connection still waits for a replacement, as legacy's `swap_wanted`.
    swap_wanted: AtomicBool,
    /// The flow controller's limiters, which `start` resets as legacy's session starts a new one.
    flow: Mutex<flow::Flow>,
    supervisor: Mutex<supervisor::Supervisor>,
    /// `enqueue`'s untracked messages, oldest first, for the least loaded connection.
    keyless: Mutex<Keyless>,
    #[cfg(test)]
    sent: Mutex<Vec<(NetworkEvent, u64)>>,
    #[cfg(test)]
    popped: Mutex<Vec<dash_p2p::PeerId>>,
    #[cfg(test)]
    finalize_pause: Mutex<Option<Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    hooks: tests::Hooks,
}

/// One dash-p2p connection as the ledger and the hub know it.
struct Conn {
    id: PeerId,
    our_services: ServiceFlags,
    book: Arc<CostLedger>,
    gate: Arc<send::SendGate>,
    /// `finalize` is cleaning it up: out of the drain and routing, still announced.
    closing: bool,
    /// Its handshake completed with the services we require, whether or not it was admitted.
    dialed: bool,
    /// The router closed it before its handshake: at its connect deadline, or `stop`'s scan.
    local_close: bool,
    /// A tagged response came from it, or `admit` kept it as a reserve, whose close is no failure.
    answered: bool,
    /// The timer pass kicked it for a request it did not answer (DEC-2763).
    timed_out: bool,
    /// The height its `version` advertised, once its handshake completed and it was announced.
    admitted: Option<u32>,
    /// That height while it waits unannounced at a full set, until the supervisor judges it.
    reserve: Option<u32>,
    /// When `initialize` ran, which starts the handshake's round trip.
    opened: Instant,
    /// Its requests' lag: the handshake's round trip, raised to its first ping's, which is the
    /// legacy lag, so a routed timeout is never shorter than legacy's (S5d Opus r1 m-3).
    lag_ms: u32,
    /// The flow controller's cap on its bytes in flight, its serving rate, 0 until measured, and
    /// what it served lately, 0 before.
    cap: u64,
    serving: u64,
    served: u64,
    /// How often the drain read-blocked it, a reserve's since the last flow pass.
    blocks: u64,
    /// Its first pong's round trip (at least 1 ms) and read time; its deadline without one (D11).
    ping_ms: Option<u32>,
    pong_us: i64,
    judge_at: Option<Instant>,
    /// The fill round that dialled it, which decides its last resort with its round's others.
    round: u64,
    /// Whether it was read-blocked before its first pong was read, which then came late.
    ping_blocked: bool,
}

/// A dash-p2p connection in a [`PeerRef`], compared by its connection id.
#[derive(Clone, Debug)]
pub(crate) struct RouterHandle(PeerHandle);

impl PartialEq for RouterHandle {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}

impl Eq for RouterHandle {}

/// The router factory: its `NetCore` on the client's store (PLAN-r3 §2.9).
impl NetworkFactory<SpvRouter> for RouterDeps {
    async fn build(
        self,
        config: &ClientConfig,
        store: SpvStore,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
    ) -> crate::error::Result<SpvRouter> {
        let persist = config.persist_addrman && !config.restrict_to_configured_peers;
        let bridge = SpvNetStore::new(store, rt, fail_stop, persist);
        SpvRouter::on_bridge(config, self, bridge).await
    }
}

impl SpvRouter {
    /// Builds the router on `bridge` off the runtime, as `NetCore::new` reads the store, and
    /// returns it once its construction writes have committed, else their error (DEC-3106 (1)).
    async fn on_bridge<R: NetRows>(
        config: &ClientConfig,
        deps: RouterDeps,
        bridge: Arc<SpvNetStore<R>>,
    ) -> Result<Self, SpvError> {
        let (config, store) = (config.clone(), bridge.clone());
        let mut unclaimed = Unclaimed(Some(bridge.clone()));
        let built = tokio::task::spawn_blocking(move || Self::build(&config, deps, store)).await;
        let built = built.map_err(|e| SpvError::Config(format!("building the network: {e}")));
        let router = match built.and_then(|built| built) {
            Ok(router) => router,
            Err(e) => {
                bridge.closed().await;
                return Err(e);
            }
        };
        unclaimed.0 = None;
        bridge.set_core(&router.core);
        if let Err(e) = bridge.flush().await {
            let _ = router.shutdown().await;
            return Err(e.into());
        }
        Ok(router)
    }

    pub(crate) fn build(
        config: &ClientConfig,
        deps: RouterDeps,
        store: Arc<dyn Bridge>,
    ) -> Result<Self, SpvError> {
        let mut services = ServiceFlags::NODE_HEADERS_COMPRESSED;
        if config.transport_preference != TransportPreference::V1Only {
            services |= ServiceFlags::NODE_P2P_V2;
        }
        let mut cfg = NetConfig::new(chain_setup(config)?, services);
        cfg.connect_timeout = CONNECT_TIMEOUT;
        cfg.priority_queues = false;
        cfg.v1_retry = false;
        cfg.send_buffer_max = SEND_BUFFER_MAX;
        cfg.recv_flood_size = RECV_FLOOD_SIZE;
        debug_assert!(cfg.capture.is_none(), "dash-spv records no messages (O7)");
        let user_agent = UserAgent::new(normalize_user_agent(&config.user_agent).into_bytes())
            .map_err(|_| SpvError::Config("user agent too long".into()))?;
        let mut required = ServiceFlags::NODE_NETWORK;
        if config.enable_filters {
            required |= ServiceFlags::NODE_COMPACT_FILTERS;
        }
        if config.enable_mempool_tracking {
            required |= ServiceFlags::NODE_BLOOM;
        }
        let hub = Arc::new(CappedHub::new());
        let shared = Arc::new(Shared {
            identity: LocalIdentity {
                protocol_version: ProtocolVersion::V24_0,
                advertised_version: ProtocolVersion::V24_0.get(),
                user_agent,
                masternode: false,
            },
            relay: config.enable_mempool_tracking,
            wake: Notify::new(),
            ledger: Arc::new(RequestLedger::new(deps.clock.clone(), hub.clone())),
            hub,
            costs: Arc::new(ResponseCosts::new()),
            conns: Mutex::default(),
            events: broadcast::channel(4096).0,
            local_tip: AtomicU32::new(0),
            peer_tip: AtomicU32::new(0),
            disconnects: AtomicU64::new(0),
            counts: drain::Counts::default(),
            local: Mutex::default(),
            backoff: Mutex::default(),
            dial_backoff: Mutex::default(),
            max_peers: config.max_peers.max(1) as usize,
            required,
            retries_v1: config.transport_preference == TransportPreference::V2Preferred,
            v1_fallback: Mutex::default(),
            v1_retries: Mutex::default(),
            pinned: Mutex::new(dial::pinned(config).into_iter().map(|at| (at, 0)).collect()),
            settled: Notify::new(),
            lost: Notify::new(),
            min_height: CheckpointManager::for_network(config.network)
                .last_checkpoint_before_height(u32::MAX)
                .map_or(0, Checkpoint::height),
            link_silent: AtomicBool::new(false),
            link_stalled: AtomicBool::new(false),
            swap_wanted: AtomicBool::new(false),
            flow: Mutex::default(),
            supervisor: Mutex::default(),
            keyless: Mutex::default(),
            #[cfg(test)]
            sent: Mutex::default(),
            #[cfg(test)]
            popped: Mutex::default(),
            #[cfg(test)]
            finalize_pause: Mutex::default(),
            #[cfg(test)]
            hooks: tests::Hooks::default(),
        });
        let rt = deps.rt.clone();
        let core = NetCore::new(
            cfg,
            deps.rt,
            store.clone(),
            deps.resolver,
            deps.clock,
            Arc::new(Events(Arc::downgrade(&shared))),
        )
        .map_err(|e| SpvError::Config(e.to_string()))?;
        let router = Self {
            core,
            shared,
            rt,
            drain: Arc::default(),
            dial: Arc::new(dial::Policy::new(config)),
            dialing: Arc::default(),
            session: Arc::default(),
            store,
            dumping: Arc::default(),
            shut: Arc::default(),
        };
        router.run_drain();
        Ok(router)
    }

    /// Spawns the drain unless it runs, logging one that ended on its own (S5b Opus n-4).
    fn run_drain(&self) {
        let mut drain = self.drain.lock();
        if drain.as_ref().is_some_and(JoinHandle::is_finished) {
            tracing::error!(target: "dash_spv::network", "the router's drain ended; running it again");
        }
        if drain.as_ref().is_none_or(JoinHandle::is_finished) {
            let task = drain::Drain::new(self.core.clone(), self.shared.clone()).run();
            *drain = Some(self.rt.spawn(task));
        }
    }

    /// A capped subscription whose requests, and their cancels, wake the drain to route them.
    pub(crate) fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
        let shared = Arc::downgrade(&self.shared);
        let wake = Arc::new(move || {
            if let Some(shared) = shared.upgrade() {
                shared.wake.notify_waiters();
            }
        });
        Subscription::new(&self.shared.hub, kinds, cap, self.shared.ledger.clone(), wake)
    }

    /// The connections announced to consumers: each from its handshake until its `finalize`.
    pub(crate) fn connected_peers(&self) -> Vec<SocketAddr> {
        let conns = self.shared.conns.lock();
        conns.values().filter(|c| c.admitted.is_some()).map(|c| c.id.addr()).collect()
    }

    pub(crate) fn connected_count(&self) -> usize {
        self.connected_peers().len()
    }

    fn ending(&self, last: bool) -> Ending {
        Ending {
            core: self.core.clone(),
            shared: self.shared.clone(),
            rt: self.rt.clone(),
            drain: self.drain.clone(),
            dialing: self.dialing.clone(),
            session: self.session.clone(),
            store: self.store.clone(),
            dumping: self.dumping.clone(),
            shut: self.shut.clone(),
            last,
        }
    }

    fn finishing<F>(&self, run: F) -> Finishing<F>
    where
        F: Future<Output: Send> + Send + 'static,
    {
        Finishing {
            run: Some(Box::pin(run)),
            rt: self.rt.clone(),
        }
    }
}

impl Ending {
    /// `stop`'s work, for a caller that keeps the session lock.
    async fn stop_locked(&self) {
        tracing::info!(target: "dash_spv::network", "network manager stopping: cancelling peers");
        self.shared.pinned.lock().values_mut().for_each(|failures| *failures = 0);
        let dialing = self.dialing.lock().take();
        if let Some(dialing) = dialing {
            dialing.abort();
            let _ = dialing.await;
        }
        let shared = &self.shared;
        loop {
            let finalized = shared.wake.notified();
            tokio::pin!(finalized);
            finalized.as_mut().enable();
            shared.conns.lock().values_mut().for_each(|c| c.local_close |= !c.dialed);
            for peer in self.core.peers().iter() {
                self.core.disconnect(peer.id(), Why::Processor("stop"));
            }
            let left = shared.conns.lock().len();
            if left == 0 {
                break;
            }
            if self.core.interrupted() {
                tracing::warn!(target: "dash_spv::network", "stop: the core was interrupted with {left} connections left");
                self.core.peers().iter().for_each(|peer| shared.finalize(&self.core, peer));
                break;
            }
            tokio::select! {
                () = finalized => {}
                () = tokio::time::sleep(drain::TIMER_TICK) => {}
            }
        }
        let drain = self.drain.lock().take();
        if let Some(drain) = drain {
            drain.abort();
            let _ = drain.await;
        }
        let now = self.core.clock().steady();
        let owed: Vec<_> = shared.v1_retries.lock().drain().collect();
        owed.into_iter().for_each(|(_, at)| shared.dial_failed(at, now));
        shared.ledger.unblock_all(BlockReason::Budget, now);
        let parked = shared.ledger.is_blocked(drain::local_id());
        shared.ledger.clear();
        shared.ledger.take_released();
        if parked {
            shared.ledger.block(drain::local_id(), BlockReason::Park, now);
        }
        shared.keyless.lock().0.clear();
        saving(&self.core, &self.dumping, NetCore::dump).await;
        let _ = flush(&*self.store, "stop").await;
    }

    async fn stop(self) {
        let session = self.session.clone();
        let _one = session.lock().await;
        if self.shut.get().is_none() {
            self.stop_locked().await;
        }
    }

    async fn shutdown(self) -> StorageResult<()> {
        let session = self.session.clone();
        let mut shut = session.lock().await;
        if let Some(failed) = self.shut.get() {
            return failed.clone().map_or(Ok(()), |e| Err(StorageError::WriteFailed(e)));
        }
        *shut = true;
        self.stop_locked().await;
        let rt = self.rt.clone();
        saving(&self.core, &self.dumping, move |core| rt.block_on(core.shutdown())).await;
        let flushed = flush(&*self.store, "shutdown").await;
        self.store.closed().await;
        let _ = self.shut.set(flushed.as_ref().err().map(|e| match e {
            StorageError::WriteFailed(why) => why.clone(),
            e => e.to_string(),
        }));
        flushed
    }
}

/// A `shutdown` whose runtime ended first loses its final dump, as Core's on a crash, and closes
/// the bridge, so the store and its lock are released.
impl Drop for Ending {
    fn drop(&mut self) {
        if self.last && self.shut.get().is_none() {
            tracing::warn!(target: "dash_spv::network", "the router's shutdown did not finish; its final dump is lost");
            drop(self.store.closed());
        }
    }
}

async fn flush(store: &dyn Bridge, after: &str) -> StorageResult<()> {
    let flushed = store.flush().await;
    if let Err(e) = &flushed {
        tracing::error!(target: "dash_spv::network", "{after}: the address and ban saves failed: {e}");
    }
    flushed
}

/// Runs `run` in its caller's task and, when dropped before the end, leaves the rest to a task of
/// its own. So a caller that drops a `stop` or `shutdown` leaves nothing half done: what is left
/// keeps its place at the session lock, or the lock itself, until it is through.
struct Finishing<F>
where
    F: Future<Output: Send> + Send + 'static,
{
    run: Option<Pin<Box<F>>>,
    rt: Handle,
}

impl<F> Future for Finishing<F>
where
    F: Future<Output: Send> + Send + 'static,
{
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let mut run = self.run.take().expect("not polled again once finished");
        let polled = run.as_mut().poll(cx);
        if polled.is_pending() {
            self.run = Some(run);
        }
        polled
    }
}

impl<F> Drop for Finishing<F>
where
    F: Future<Output: Send> + Send + 'static,
{
    fn drop(&mut self) {
        if let Some(run) = self.run.take() {
            self.rt.spawn(run);
        }
    }
}

/// The facade with the legacy shapes (D3, D17).
#[async_trait]
impl NetworkManager for SpvRouter {
    /// Runs the drain again after a `stop`, and the dial, flow and 15-minute dump tasks, waiting
    /// for a `stop` in progress. The core reads its anchors first, on a blocking thread (m30).
    /// Configured peers start new failing streaks, and the supervisor a new best lag and swap
    /// cooldown with its probed peers kept, as legacy's. It does nothing once `shutdown` began.
    async fn start(&self) {
        let shut = self.session.lock().await;
        if *shut {
            return;
        }
        self.shared.pinned.lock().values_mut().for_each(|failures| *failures = 0);
        saving(&self.core, &self.dumping, NetCore::start_addresses).await;
        self.run_drain();
        let mut dialing = self.dialing.lock();
        if dialing.as_ref().is_none_or(JoinHandle::is_finished) {
            *self.shared.flow.lock() = flow::Flow::default();
            for state in
                [&self.shared.link_silent, &self.shared.link_stalled, &self.shared.swap_wanted]
            {
                state.store(false, Ordering::Relaxed);
            }
            let mut sup = self.shared.supervisor.lock();
            *sup = supervisor::Supervisor {
                probed: std::mem::take(&mut sup.probed),
                ..Default::default()
            };
            let (core, shared) = (self.core.clone(), self.shared.clone());
            let dial = dial::run(core.clone(), shared.clone(), self.dial.clone());
            let dumps = dumps(core.clone(), self.dumping.clone());
            let flow = flow::run(core, shared);
            *dialing = Some(self.rt.spawn(async move {
                tokio::join!(dial, flow, dumps);
            }));
        }
    }

    /// Ends the dial task first, so no dial attaches after its scans (D4). Then it disconnects
    /// every connection and waits for each `finalize`, ends the drain, then forgets
    /// the requests in play and the keyless queue, as the legacy `stop` does. A V1 retry the
    /// ended dial task did not make is a failed dial, as legacy's shutdown fails its connect. A
    /// budget block the ended drain left is lifted, so the next drain starts unblocked. The local messages stay,
    /// as legacy's: a parked local delivery keeps its block, which the next drain lifts when the
    /// hub resumes it.
    /// It scans again each tick, for a connection listed after a scan. Once the core is
    /// interrupted, as its sweep has ended, it finalizes each connection the core still lists
    /// (S5e Opus r1 n-1). Configured peers' streaks end first, so its own closes report none
    /// failing (S6c r1 M-1). Last, the core dumps on a blocking thread and the bridge is flushed.
    ///
    /// It waits for a `shutdown` in progress, and does nothing once one finished. Dropping its
    /// future does not end it.
    async fn stop(&self) {
        self.finishing(self.ending(false).stop()).await;
    }

    /// `stop`, then the core's shutdown on a blocking thread, as it saves through the store,
    /// then the final flush and the bridge's close (PLAN-r3 §2.9). Returns the flush's result.
    /// A `start` that comes after it began does nothing. It keeps the session lock until the
    /// bridge is closed, so no other call saves after the final flush (BL-1224); a `shutdown`
    /// after one that finished only returns that one's result. Dropping its future does not end
    /// it.
    async fn shutdown(&self) -> StorageResult<()> {
        self.finishing(self.ending(true).shutdown()).await
    }

    /// Forgets AddrMan and the banned list, Core's `ClearBanned`; discouragement and the back-off
    /// tables stay (A5). It does nothing once `shutdown` finished.
    async fn reset_addresses(&self) {
        let _one = self.session.lock().await;
        if self.shut.get().is_some() {
            return;
        }
        self.core.addrman().clear();
        self.core.banlist().clear();
        let _ = flush(&*self.store, "reset").await;
    }

    fn local_services(&self) -> u64 {
        self.core.config().local_services.get()
    }

    /// Queues an untracked message for the least loaded connection, in order, unless the
    /// untracked paths refuse its kind or the queue is full (256 messages or 1 MiB).
    fn enqueue(&self, msg: NetworkMessage) -> bool {
        if untracked_refuses(&msg) || !self.shared.keyless.lock().push(msg) {
            return false;
        }
        self.shared.wake.notify_waiters();
        true
    }

    /// Pushes `msg` through `peer`'s gate while it is admitted and not closing, charged untracked
    /// as `getmnlistd` and `getqrinfo` are (D5). It refuses what the untracked paths refuse
    /// (O8–O11). Never awaits (D3).
    async fn send_to(&self, peer: &PeerRef, msg: NetworkMessage) -> bool {
        let (shared, core) = (&self.shared, &self.core);
        !untracked_refuses(&msg)
            && shared
                .outs(core)
                .iter()
                .any(|out| out.id == peer.id() && shared.push(core, out, &msg))
    }

    /// From `initialize` until it is marked for disconnect, admitted or not, as legacy's from
    /// connect until its reader ends.
    fn connection_open(&self, peer: &PeerRef) -> bool {
        let marked = matches!(&peer.handle, PeerRefInner::Router { handle: RouterHandle(handle), .. } if handle.disconnect_requested());
        !marked && self.shared.conns.lock().values().any(|c| !c.closing && c.id == peer.id())
    }

    /// Pushes `msg` through every admitted connection's gate, with the legacy errors (D3).
    async fn broadcast(&self, msg: NetworkMessage) -> NetworkResult<()> {
        if untracked_refuses(&msg) {
            return Err(NetworkError::ProtocolError("a tracked request kind".into()));
        }
        let outs = self.shared.outs(&self.core);
        if outs.is_empty() {
            return Err(NetworkError::ConnectionFailed("No connected peers".to_string()));
        }
        if !outs.iter().fold(false, |any, out| self.shared.push(&self.core, out, &msg) | any) {
            return Err(NetworkError::ConnectionFailed("All broadcast sends failed".to_string()));
        }
        Ok(())
    }

    /// Queues `msg` on the local pseudo-connection as if a peer sent it, once it survives the
    /// consensus round trip (DEC-2539). It refuses a message the round trip rejects, and one that
    /// finds `LOCAL_QUEUE_LEN` messages queued, logging each refusal on its own line.
    fn dispatch_local(&self, msg: NetworkMessage) -> bool {
        let Some(msg) = InboundMessage::normalize(msg) else {
            tracing::warn!("Local message refused during the consensus round trip");
            return false;
        };
        let mut local = self.shared.local.lock();
        if local.len() >= LOCAL_QUEUE_LEN {
            tracing::debug!("Local message refused because the queue is full");
            return false;
        }
        local.push_back(msg);
        drop(local);
        self.shared.wake.notify_waiters();
        true
    }

    async fn subscribe(&self, kinds: &[MessageType], cap: SubCap) -> Subscription {
        SpvRouter::subscribe(self, kinds, cap)
    }

    fn request_answered(&self, id: RequestId) {
        self.shared.ledger.request_answered(id);
        self.shared.wake.notify_waiters();
    }

    fn cancel(&self, id: RequestId) {
        self.shared.ledger.cancel(id);
        self.shared.wake.notify_waiters();
    }

    fn events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.shared.events.subscribe()
    }

    /// The best height an admitted connection advertised, kept once it leaves, as legacy's
    /// `best_tip`.
    fn tip(&self) -> u32 {
        self.shared.peer_tip.load(Ordering::Relaxed)
    }

    async fn connected_count(&self) -> u32 {
        SpvRouter::connected_count(self) as u32
    }

    fn disconnects(&self) -> u64 {
        self.shared.disconnects.load(Ordering::Acquire)
    }

    async fn connected_peers(&self) -> Vec<SocketAddr> {
        SpvRouter::connected_peers(self)
    }

    /// The admitted connections that `finalize` is not closing.
    async fn connected_peer_refs(&self) -> Vec<PeerRef> {
        self.shared.outs(&self.core).iter().map(|out| router_ref(out.id, &out.peer)).collect()
    }

    /// Reports `peer` through the handle it captured (PLAN-r3 §2.5.5), never waiting. A filter
    /// kind kicks only that connection and backs its address off for ten minutes, leaving a
    /// manual or local peer alone (DEC-2645 (2)). Any other kind discourages the address unless
    /// Core spares a noban, manual or local peer, and always closes that connection, as the
    /// legacy network does (DEC-2645 (3), R8).
    fn misbehaving(&self, peer: &PeerRef, why: Misbehaviour) {
        self.shared.misbehaving(&self.core, peer, why);
    }
}

/// The fallback for a router dropped without `shutdown`, which never blocks: it warns and leaves
/// the shutdown to its task.
impl Drop for SpvRouter {
    fn drop(&mut self) {
        if self.shut.get().is_none() {
            tracing::warn!(target: "dash_spv::network", "the router was dropped without its shutdown; shutting it down");
            self.rt.spawn(self.ending(true).shutdown());
        }
    }
}

/// A bridge no router has taken yet, closed if dropped so (a dropped build), so its writer
/// releases the store.
struct Unclaimed<R: NetRows>(Option<Arc<SpvNetStore<R>>>);

impl<R: NetRows> Drop for Unclaimed<R> {
    fn drop(&mut self) {
        if let Some(bridge) = self.0.take() {
            bridge.close();
        }
    }
}

/// Core's `DumpAddresses` every 15 minutes.
async fn dumps(core: Arc<NetCore>, dumping: Arc<tokio::sync::Mutex<()>>) {
    #[cfg(feature = "__fault-hooks")]
    let period = crate::fault_hooks::dump_period().unwrap_or(DUMP_EVERY);
    #[cfg(not(feature = "__fault-hooks"))]
    let period = DUMP_EVERY;
    let mut every = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        saving(&core, &dumping, NetCore::dump).await;
    }
}

/// `job`, which saves through the store, on a blocking thread, after the one before it.
async fn saving(
    core: &Arc<NetCore>,
    dumping: &Arc<tokio::sync::Mutex<()>>,
    job: impl FnOnce(&NetCore) + Send + 'static,
) {
    let (core, one) = (core.clone(), dumping.clone().lock_owned().await);
    let _ = tokio::task::spawn_blocking(move || {
        let _one = one;
        job(&core);
    })
    .await;
}

/// A manual or local peer is exempt from the back-off (DEC-2645 (2)).
fn exempt(peer: &PeerHandle) -> bool {
    peer.conn_type() == ConnectionType::Manual || peer.addr().service.addr.is_local()
}

/// A router connection as consumers see it.
fn router_ref(id: PeerId, peer: &PeerHandle) -> PeerRef {
    PeerRef {
        addr: id.addr(),
        conn: id.key(),
        protocol_version: u32::try_from(peer.common_version().get()).unwrap_or(0),
        handle: PeerRefInner::Router {
            id,
            handle: RouterHandle(peer.clone()),
        },
    }
}

impl Shared {
    fn misbehaving(&self, core: &NetCore, peer: &PeerRef, why: Misbehaviour) {
        let PeerRefInner::Router {
            handle: RouterHandle(handle),
            ..
        } = &peer.handle
        else {
            if !peer.addr.ip().is_unspecified() {
                tracing::debug!(target: "dash_spv::network", "{} report about a legacy connection dropped: {why:?}", peer.addr);
            }
            return;
        };
        tracing::warn!(target: "dash_spv::network", "{} misbehaved: {:?}", peer.addr, why);
        if !why.kicks() {
            if core.discourage(handle) && !handle.addr().service.addr.is_local() {
                core.disconnect_subnet(&SubNet::single(handle.addr().service.addr.clone()));
            }
            core.disconnect(handle.id(), Why::Discouraged);
            return;
        }
        if !exempt(handle) {
            self.kick(core, handle, peer.addr, "kicked");
        }
    }

    /// Disconnects `peer` and backs `addr` off for ten minutes, unless the peer is manual or
    /// local; never discourages (DEC-2645 (2)). Entries that ran out are dropped, and the table
    /// is bounded (C1).
    fn kick(&self, core: &NetCore, peer: &PeerHandle, addr: SocketAddr, why: &'static str) {
        core.disconnect(peer.id(), Why::Processor(why));
        if !exempt(peer) {
            self.back_off(addr, core.clock().steady());
        }
    }

    /// Backs `addr` off for ten minutes, as a kick does.
    fn back_off(&self, addr: SocketAddr, now: Instant) {
        self.back_off_for(addr, now, KICK_BACKOFF);
    }

    /// Backs `addr` off for a day, as `peer` lacks a service legacy requires, unless the peer is
    /// manual or local (D18).
    fn back_off_unserving(&self, core: &NetCore, peer: &PeerHandle, addr: SocketAddr) {
        if !exempt(peer) {
            self.back_off_for(addr, core.clock().steady(), MISBEHAVIOUR_BAN);
        }
    }

    /// Backs `addr` off for `wait`, never less than it waited already.
    fn back_off_for(&self, addr: SocketAddr, now: Instant, wait: Duration) {
        let mut backoff = self.backoff.lock();
        backoff.retain(|_, until| *until > now);
        dial::make_room(&mut backoff, &addr, |until| *until);
        let until = backoff.entry(addr).or_insert(now);
        *until = (*until).max(now + wait);
    }

    /// Whether our own link looks stalled, as legacy's `link_looks_stalled`: a silent flow pass
    /// counts at once, the timer pass sees a stall only after the request timeout.
    fn link_looks_stalled(&self) -> bool {
        self.link_silent.load(Ordering::Relaxed) || self.link_stalled.load(Ordering::Relaxed)
    }

    /// Raises the lag to its first ping's round trip unless judged or past its moved deadline.
    fn pinged(&self, core: &NetCore, peer: &PeerHandle, ping_us: i64, read_us: i64) {
        let flow = self.flow.lock();
        let now = core.clock().steady();
        let mut conns = self.conns.lock();
        let judged = self.supervisor.lock().judged.contains(&peer.id());
        let last = flow.peers.get(&peer.id());
        let moved = |c: &Conn| flow::moves(last, c.blocks, self.ledger.is_blocked(c.id));
        let pending = |c: &Conn| flow.span(now) * u32::from(moved(c));
        let on_time = |c: &&mut Conn| c.judge_at.is_none_or(|at| now < at + pending(c));
        if let Some(conn) = conns.get_mut(&peer.id()).filter(|c| !judged && on_time(c)) {
            let ms = u32::try_from(ping_us / 1000).unwrap_or(u32::MAX);
            (conn.lag_ms, conn.ping_ms) = (conn.lag_ms.max(ms), Some(ms.max(1)));
            conn.pong_us = read_us;
        }
    }

    fn send(&self, event: NetworkEvent) {
        #[cfg(test)]
        self.sent.lock().push((event.clone(), self.disconnects.load(Ordering::Acquire)));
        let _ = self.events.send(event);
    }

    fn inputs(&self, core: &NetCore, our_services: ServiceFlags) -> VersionInputs {
        VersionInputs {
            our_services,
            best_height: self.local_tip.load(Ordering::Relaxed) as i32,
            relay: self.relay,
            now: core.clock().node_now().0,
        }
    }

    /// Announces a connection whose handshake completed, so consumers can route to it, with
    /// the handshake's round trip as its lag until its first ping's. One the router already
    /// closed is skipped (S6b r1 M-1). An outbound one lacking the services legacy requires is
    /// closed unannounced, a failed dial (D18), and backed off for a day. One below the last
    /// checkpoint is closed so too, backed off as a kicked one. Any other ends its dial back-off,
    /// as legacy's `dialed`, is closed if its address was kicked meanwhile, and is kept
    /// unannounced as a reserve if `max_peers` are admitted, which it counts under the same lock
    /// (R-g), unless the fill round named one to swap out that is still admitted and not
    /// read-blocked, with no swap pending and our link not stalled: that one stays, the set
    /// one past `max_peers`, until the supervisor judges this one (R-h).
    fn admit(&self, core: &NetCore, peer: &PeerHandle, height: i32) {
        let mut conns = self.conns.lock();
        let full =
            conns.values().filter(|c| c.admitted.is_some() && !c.closing).count() >= self.max_peers;
        let mut sup = self.supervisor.lock();
        let live = |c: &Conn| c.admitted.is_some() && !c.closing && !self.ledger.is_blocked(c.id);
        let swap = sup
            .swap
            .filter(|_| full && sup.pending.is_none() && !self.link_looks_stalled())
            .filter(|slow| conns.get(slow).is_some_and(live));
        let Some(conn) = (conns.get_mut(&peer.id()))
            .filter(|c| !c.closing && !c.local_close && c.admitted.is_none())
        else {
            return;
        };
        let (now, addr) = (core.clock().steady(), conn.id.addr());
        let services = peer.version_services().get();
        if !peer.is_inbound() && services & self.required.get() != self.required.get() {
            self.back_off_unserving(core, peer, addr);
            return core.disconnect(peer.id(), Why::Processor("missing services"));
        }
        if !peer.is_inbound() && (height.max(0) as u32) < self.min_height {
            tracing::warn!(target: "dash_spv::network", "{addr}: at height {height}, below the last checkpoint {}", self.min_height);
            if !exempt(peer) {
                self.back_off(addr, now);
            }
            return core.disconnect(peer.id(), Why::Processor("below the last checkpoint"));
        }
        self.dialed(conn);
        if self.backoff.lock().get(&addr).is_some_and(|until| *until > now) {
            return core.disconnect(peer.id(), Why::Processor("backed off"));
        }
        (conn.reserve, conn.judge_at) = (Some(height.max(0) as u32), Some(now + HANDSHAKE_TIMEOUT));
        (conn.ping_blocked, conn.blocks) = (self.ledger.is_blocked(conn.id), 0);
        let round_trip = now.saturating_duration_since(conn.opened);
        conn.lag_ms = u32::try_from(round_trip.as_millis()).unwrap_or(u32::MAX);
        if full && swap.is_none() {
            conn.answered = true;
            return;
        }
        conn.admitted = conn.reserve.take();
        self.send(NetworkEvent::PeerConnected(conn.id.addr()));
        self.updated(&conns);
        if let Some(slow) = swap {
            sup.pending = Some((slow, peer.id()));
        }
    }

    /// Announces the admitted connections and the best height any admitted one advertised, which
    /// only rises, as legacy's `PeerSet::raise_best_tip`.
    fn updated(&self, conns: &HashMap<dash_p2p::PeerId, Conn>) {
        let admitted = conns.values().filter_map(|c| Some((c.id.addr(), c.admitted?)));
        let (addresses, heights): (Vec<_>, Vec<_>) = admitted.unzip();
        let best = heights.into_iter().max().unwrap_or(0);
        let best_height = self.peer_tip.fetch_max(best, Ordering::Relaxed).max(best);
        self.send(NetworkEvent::PeersUpdated {
            addresses,
            best_height,
        });
    }
}

impl NetEvents for Shared {
    /// Wakes the drain if it registered; a wake is not kept for later, so the drain registers
    /// before its final scan.
    fn wake(&self) {
        self.wake.notify_waiters();
    }

    fn initialize(&self, core: &NetCore, peer: &PeerHandle, our_services: ServiceFlags) {
        let addr = peer.addr().service.to_socket_addr().unwrap_or(([0, 0, 0, 0], 0).into());
        let conn = Conn {
            id: PeerId::next(addr),
            our_services,
            book: Arc::new(CostLedger::new(self.costs.clone())),
            gate: Arc::default(),
            closing: false,
            dialed: false,
            local_close: false,
            answered: false,
            timed_out: false,
            admitted: None,
            reserve: None,
            opened: core.clock().steady(),
            lag_ms: 0,
            cap: INITIAL_CAP_BYTES,
            serving: 0,
            served: 0,
            blocks: 0,
            ping_ms: None,
            pong_us: i64::MAX,
            judge_at: None,
            round: self.supervisor.lock().round,
            ping_blocked: false,
        };
        self.conns.lock().insert(peer.id(), conn);
        if !peer.is_inbound() {
            let inputs = self.inputs(core, our_services);
            core.push(peer, version_for(core, peer, &self.identity, &inputs));
        }
    }

    /// Takes the connection out of the drain and routing, resolves its requests and charges,
    /// then removes it, counts its loss and announces it in one critical section, so an
    /// admission is announced either wholly before or wholly after the loss (D17). It relies on
    /// dash-p2p marking a peer for disconnect before it removes it: a pass whose table still
    /// lists the connection then reserves nothing on it (`Out::blocked`). An outbound connection
    /// that left before its handshake is a failed dial, unless the peer closed a silent V2 dial
    /// that legacy retries over V1 (R-k): its address falls back to V1 and its dial makes one V1
    /// retry, which counts as any dial. dash-p2p's own close of such a dial before its deadline,
    /// which reads as the peer's, is counted the same way, if that retry fails (DEC-2748 (A)).
    /// Both predicates are read after dash-p2p took the peer out of its table, and stay as read:
    /// `should_reconnect_v1` rests on the transport's mark that a V1 header's worth was sent,
    /// set once and never cleared, and `other_side_disconnected` is set only before the removal
    /// (BL-1176). An admitted one is marked connected in AddrMan, as Core's `FinalizeNode`
    /// (D22), and wakes the dial task if fewer than `max_peers` stay admitted, as legacy's.
    fn finalize(&self, core: &NetCore, peer: &PeerHandle) {
        let Some(id) = self.conns.lock().get_mut(&peer.id()).map(|c| {
            c.closing = true;
            c.id
        }) else {
            return;
        };
        let asked = self.ledger.disconnected(id);
        let released = self.ledger.take_released();
        self.hub.disconnect(id.key());
        #[cfg(test)]
        let pause = self.finalize_pause.lock().clone();
        #[cfg(test)]
        if let Some(pause) = pause {
            pause.wait();
            pause.wait();
        }
        let mut conns = self.conns.lock();
        let Some(gone) = conns.remove(&peer.id()) else {
            return;
        };
        let asked = asked || gone.timed_out;
        for (owner, charge) in released {
            let book = if owner == gone.id {
                Some(&gone.book)
            } else {
                conns.values().find(|c| c.id == owner).map(|c| &c.book)
            };
            if let Some(book) = book {
                book.release_ids(&[charge]);
            }
        }
        self.wake.notify_waiters();
        self.settled.notify_waiters();
        let retry = self.retries_v1
            && !gone.local_close
            && peer.other_side_disconnected()
            && peer.should_reconnect_v1();
        if retry {
            self.fell_back(gone.id.addr(), core.clock().steady());
            self.v1_retries.lock().insert(peer.id(), gone.id.addr());
        } else if !peer.is_inbound() && !gone.dialed {
            self.dial_failed(gone.id.addr(), core.clock().steady());
        }
        if !retry && gone.admitted.map_or(!gone.answered, |_| asked) && !peer.is_inbound() {
            let last = if gone.admitted.is_some() {
                "closed with a request unanswered"
            } else {
                "closed before its admission"
            };
            self.pinned_failed(gone.id.addr(), last);
        }
        if gone.admitted.is_none() {
            return;
        }
        if !peer.is_inbound() {
            core.addrman().connected(&peer.addr().service, core.clock().node_now().0);
        }
        if conns.values().filter(|c| c.admitted.is_some() && !c.closing).count() < self.max_peers {
            self.lost.notify_one();
        }
        let mut remaining = conns.values().filter(|c| c.admitted.is_some());
        if remaining.clone().next().is_none() {
            self.disconnects.fetch_add(1, Ordering::Release);
        }
        if !remaining.any(|c| c.id.addr() == gone.id.addr()) {
            self.send(NetworkEvent::PeerDisconnected(gone.id.addr()));
        }
        self.updated(&conns);
    }
}

/// dash-p2p's events, which keep the router's state only weakly: a hub delivery keeps a
/// connection's handle, whose disconnect wake keeps these (Opus r2 n-1).
struct Events(Weak<Shared>);

impl NetEvents for Events {
    fn wake(&self) {
        self.0.upgrade().inspect(|shared| shared.wake());
    }

    fn initialize(&self, core: &NetCore, peer: &PeerHandle, our_services: ServiceFlags) {
        self.0.upgrade().inspect(|shared| shared.initialize(core, peer, our_services));
    }

    fn finalize(&self, core: &NetCore, peer: &PeerHandle) {
        self.0.upgrade().inspect(|shared| shared.finalize(core, peer));
    }
}

/// What the handshake asks of the router.
struct RouterHost;

impl HandshakeHost for RouterHost {
    /// Only a wrong devnet name scores here, and `on_version` disconnects that peer itself. The
    /// legacy network does nothing more for it, so neither does the router (DEC-2645 (3)).
    fn misbehaving(&mut self, score: i32, msg: &'static str) {
        tracing::debug!(target: "dash_spv::network", "handshake misbehaviour {score}: {msg}");
    }

    /// Decides only `senddsq` and `qwatch`, which the legacy network never sends and nothing here
    /// consumes. The router's gates never reject transactions (B1/R5).
    fn reject_incoming_txs(&self, _peer: &PeerHandle) -> bool {
        true
    }
}
