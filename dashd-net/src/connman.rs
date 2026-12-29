//! `CConnman` for the node (P2a §3.8): `Start` (binds, dial threads, the `DumpAddresses`
//! schedule), the thread half of `Stop`, the RPC back ends `addconnection`, `addnode … onetry`
//! and `setnetworkactive`, and `GetNodeStats`.
//!
//! SB6's [`NetCore`] owns everything stateful: the table, AddrMan, the dial state, anchors and
//! seeds. The host builds the core (with P2a-core's processor as its events), starts the
//! processor, and calls [`ConnMan::start`]; at shutdown it calls [`ConnMan::interrupt`] and
//! [`ConnMan::stop_threads`], stops the processor, then [`NetCore::shutdown`] (Core's
//! `StopNodes`). `stop_threads` returns only once the dial threads, the accept loops and the
//! dump schedule have ended (a dump already running completes first), so the final dump in
//! `shutdown` is the last write.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use dash_p2p::i2p::{KeyFile, Session};
use dash_p2p::{
    ConnectionType, DialLoop, DialPolicy, NetCore, Network, OpenError, OpenRequest, PeerHandle,
    Service, Target,
};
use parking_lot::Mutex;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle as TaskHandle;

use crate::binds::{BindError, BindOptions, PACKAGE_NAME, accept_loop, init_binds};
use crate::driver::{self, OpenFilter};
use crate::i2p;
use crate::relay::get_addresses_filtered;
use crate::stats::{NodeStats, node_stats};

/// Core's `DUMP_PEERS_INTERVAL`: 15 minutes.
pub const DUMP_PEERS_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Core's `ASMAP_HEALTH_CHECK_INTERVAL`: 24 hours.
// Core: net.h:130
pub const ASMAP_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// What [`ConnMan::start`] needs besides the core.
pub struct ConnManOptions {
    /// What to bind when the core's config listens (`-listen`).
    pub binds: BindOptions,
    /// Core's `m_i2p_accept_incoming` with the persistent session's key file: accept I2P
    /// connections when the core has an I2P proxy. `None`: transient sessions only.
    pub i2p_accept: Option<Arc<dyn KeyFile>>,
    /// Core's `m_active_masternode && !IsBlockchainSynced()`, read for each accepted connection
    /// that reaches the check after the eviction loop.
    pub refuse_unsynced: Arc<dyn Fn() -> bool + Send + Sync>,
    /// The `DumpAddresses` period ([`DUMP_PEERS_INTERVAL`]), counted from the end of the
    /// previous dump.
    pub dump_interval: Duration,
    /// The `ASMapHealthCheck` period ([`ASMAP_HEALTH_CHECK_INTERVAL`]), counted from the end of
    /// the previous check.
    pub asmap_health_check_interval: Duration,
    /// The destinations the dial threads and the RPC opens may dial (`None`: any). A host
    /// leaves it unset; a test harness uses it to keep a node on loopback.
    pub open_filter: Option<OpenFilter>,
    /// The product name in the bind errors (Core's `PACKAGE_NAME`).
    pub package_name: &'static str,
    /// Core's `m_masternode_connections`: start the `mncon` thread ([`DialLoop::MnCon`]).
    // Core: net.cpp:4118-4122; init.cpp:2618-2619
    pub masternode_connections: bool,
}

impl Default for ConnManOptions {
    fn default() -> Self {
        Self {
            binds: BindOptions {
                bind_on_any: true,
                ..BindOptions::default()
            },
            i2p_accept: None,
            refuse_unsynced: Arc::new(|| false),
            dump_interval: DUMP_PEERS_INTERVAL,
            asmap_health_check_interval: ASMAP_HEALTH_CHECK_INTERVAL,
            open_filter: None,
            package_name: PACKAGE_NAME,
            masternode_connections: false,
        }
    }
}

/// Why [`ConnMan::start`] failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// `InitBinds` failed.
    Bind(BindError),
    /// A thread could not be spawned.
    Thread(std::io::Error),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bind(e) => e.fmt(f),
            Self::Thread(e) => write!(f, "failed to start a network thread: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// The node's connection manager: the dial threads, the listeners and the dump schedule around
/// SB6's network core.
pub struct ConnMan {
    core: Arc<NetCore>,
    rt: Handle,
    listen_addrs: Vec<std::net::SocketAddr>,
    /// Core's `m_onion_binds`, as [`init_binds`] left them.
    onion_binds: Arc<[Service]>,
    open_filter: Option<OpenFilter>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    tasks: Mutex<Vec<TaskHandle<()>>>,
    i2p_accept: Mutex<Option<TaskHandle<()>>>,
    /// The start of Core's `net` thread is logged, and its exit is not.
    net_started: AtomicBool,
    /// Set by [`ConnMan::interrupt`]: the accept loops and the dump schedule end at their next
    /// await.
    stop: watch::Sender<bool>,
}

impl ConnMan {
    /// Core's `CConnman::Start` after `Init`: `InitBinds` when listening, then the `dnsseed`,
    /// `addcon` and `opencon` threads in Core's order, `mncon` with
    /// [`ConnManOptions::masternode_connections`] and the I2P accept loop with
    /// [`ConnManOptions::i2p_accept`], then `DumpAddresses` every
    /// `opts.dump_interval`. SB6's `NetCore::new` has already queued `-seednode` and started the
    /// socket sweep; `NetCore::start_addresses` reads the anchors once the binds succeed.
    /// `policy` is P2a-core's `Shared::dial_policy()`.
    /// Call it from a plain thread, not a runtime worker: a failed start joins the threads it
    /// spawned.
    ///
    /// # Errors
    ///
    /// [`StartError::Bind`] as Core's `"Failed to listen on any port…"`; the core is
    /// interrupted and nothing keeps running. As in Core, `anchors.dat` is left as it was and
    /// `NetCore::shutdown` dumps nothing.
    // Core: net.cpp:4013-4142 CConnman::Start
    pub fn start(
        core: Arc<NetCore>,
        rt: Handle,
        policy: Arc<dyn DialPolicy>,
        opts: ConnManOptions,
    ) -> Result<Self, StartError> {
        Self::start_with(core, rt, policy, opts, || Ok(()))
    }

    /// [`ConnMan::start`] with `start_message_handler` run where Core creates its `msghand`
    /// thread: after the threads that open connections, before the I2P accept loop.
    ///
    /// # Errors
    ///
    /// As [`ConnMan::start`]; a failure of `start_message_handler` is [`StartError::Thread`].
    // Core: v24.0.7 src/net.cpp:4139-4145
    pub fn start_with(
        core: Arc<NetCore>,
        rt: Handle,
        policy: Arc<dyn DialPolicy>,
        opts: ConnManOptions,
        start_message_handler: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<Self, StartError> {
        let mut cm = Self {
            core,
            rt,
            listen_addrs: Vec::new(),
            onion_binds: opts.binds.onion_binds.as_slice().into(),
            open_filter: opts.open_filter.clone(),
            threads: Mutex::new(Vec::new()),
            tasks: Mutex::new(Vec::new()),
            i2p_accept: Mutex::new(None),
            net_started: AtomicBool::new(false),
            stop: watch::Sender::new(false),
        };
        let listeners = if cm.core.config().listen {
            let listeners = {
                let _guard = cm.rt.enter();
                init_binds(&cm.core, &opts.binds, opts.package_name)
            };
            let listeners = match listeners {
                Ok(bound) => {
                    cm.onion_binds = bound.onion_binds;
                    bound.listeners
                }
                Err(e) => {
                    // `BindListenPort` has logged `e.reported`; the host shows it as Core's
                    // `BF_REPORT_ERROR` message box, then the `Display` text (BL-327 D3).
                    cm.core.interrupt();
                    return Err(StartError::Bind(e));
                }
            };
            cm.listen_addrs = listeners.iter().filter_map(|l| l.socket.local_addr().ok()).collect();
            // Core reads the anchors before `ThreadSocketHandler` accepts.
            cm.core.start_addresses();
            listeners
        } else {
            cm.core.start_addresses();
            Vec::new()
        };
        // Core: net.cpp:4052-4056; the accepting thread starts last, below
        let i2p_session = match (opts.i2p_accept, cm.core.proxy(Network::I2p)) {
            (Some(key_file), Some(sam)) => {
                let timeout = cm.core.config().connect_timeout;
                let session = Arc::new(Session::persistent(key_file, sam, timeout));
                cm.core.set_i2p_session(Arc::clone(&session));
                Some(session)
            }
            _ => None,
        };
        // Core: v24.0.7 src/net.cpp:4071-4110
        cm.core.init_message("Starting network threads…");
        // Core's `net` thread: here the runtime's workers read and write the sockets.
        tracing::info!("net thread start");
        cm.net_started.store(true, Ordering::SeqCst);
        for l in listeners {
            let refuse = Arc::clone(&opts.refuse_unsynced);
            let stop = cm.stop.subscribe();
            let accept = accept_loop(Arc::clone(&cm.core), l, refuse, stop);
            cm.tasks.lock().push(cm.rt.spawn(accept));
        }
        let cfg = cm.core.config();
        if !cfg.dns_seed {
            tracing::info!("DNS seeding disabled");
        }
        let loops = [
            (DialLoop::DnsSeed, cfg.dns_seed),
            (DialLoop::AddCon, true),
            (DialLoop::OpenCon, cfg.connect.as_ref().is_none_or(|to| !to.is_empty())),
            (DialLoop::MnCon, opts.masternode_connections),
        ];
        for (lp, _) in loops.into_iter().filter(|(_, runs)| *runs) {
            let spawned = driver::spawn(
                Arc::clone(&cm.core),
                lp,
                Arc::clone(&policy),
                cm.rt.clone(),
                cm.open_filter.clone(),
            );
            match spawned {
                Ok(h) => cm.threads.lock().push(h),
                Err(e) => {
                    cm.interrupt();
                    cm.stop_threads();
                    return Err(StartError::Thread(e));
                }
            }
        }
        if let Err(e) = start_message_handler() {
            cm.interrupt();
            cm.stop_threads();
            return Err(StartError::Thread(e));
        }
        // Core: net.cpp:4142-4145, its `i2paccept` thread
        if let Some(session) = i2p_session {
            let accept = i2p::accept_loop(
                Arc::clone(&cm.core),
                session,
                Arc::clone(&opts.refuse_unsynced),
                cm.stop.subscribe(),
            );
            *cm.i2p_accept.lock() = Some(cm.rt.spawn(async move {
                tracing::info!("i2paccept thread start");
                accept.await;
                tracing::info!("i2paccept thread exit");
            }));
        }
        let core = Arc::clone(&cm.core);
        let every = opts.dump_interval;
        let mut stop = cm.stop.subscribe();
        // Core: scheduler.cpp:102-111 Repeat (the next run is scheduled after `f()` returns)
        cm.tasks.lock().push(cm.rt.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|stopped| *stopped) => return,
                    () = tokio::time::sleep(every) => {}
                }
                let core = Arc::clone(&core);
                // The store blocks; Core runs this on its scheduler thread. Awaited, never
                // cancelled: `stop_threads` waits for it.
                let _ = tokio::task::spawn_blocking(move || core.dump()).await;
            }
        }));
        // Core: net.cpp:4136-4140
        if cm.core.netgroup().using_asmap() {
            asmap_health_check(&cm.core);
            let core = Arc::clone(&cm.core);
            let every = opts.asmap_health_check_interval;
            let mut stop = cm.stop.subscribe();
            cm.tasks.lock().push(cm.rt.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop.wait_for(|stopped| *stopped) => return,
                        () = tokio::time::sleep(every) => {}
                    }
                    let core = Arc::clone(&core);
                    let _ = tokio::task::spawn_blocking(move || asmap_health_check(&core)).await;
                }
            }));
        }
        Ok(cm)
    }

    /// The addresses the listeners are bound to (a `-bind` port 0 shows the port the system
    /// chose).
    pub fn listen_addrs(&self) -> &[std::net::SocketAddr] {
        &self.listen_addrs
    }

    /// Core's `HasOnionBind`: whether `addr` is still an onion bind after the binds (an
    /// optional default onion bind that failed is not).
    // Core: net.h:1322-1323
    pub fn has_onion_bind(&self, addr: &Service) -> bool {
        self.onion_binds.contains(addr)
    }

    /// The network core.
    pub fn core(&self) -> &Arc<NetCore> {
        &self.core
    }

    /// The names of the dial threads not yet joined, in start order.
    pub fn thread_names(&self) -> Vec<String> {
        self.threads.lock().iter().filter_map(|t| t.thread().name().map(str::to_owned)).collect()
    }

    /// Core's `CConnman::Interrupt`: wakes and stops the dial loops and new connections, and
    /// tells the accept loops and the dump schedule to end.
    pub fn interrupt(&self) {
        self.core.interrupt();
        self.stop.send_replace(true);
    }

    /// The first step of Core's `StopThreads`, after [`ConnMan::interrupt`]: waits for the I2P
    /// accept loop. The host stops the message handler next, then calls
    /// [`ConnMan::stop_threads`].
    // Core: v24.0.7 src/net.cpp:4207-4211
    pub fn stop_i2p_accept(&self) {
        let task = self.i2p_accept.lock().take();
        if let Some(task) = task {
            self.join_task(task);
        }
    }

    fn join_task(&self, task: TaskHandle<()>) {
        if let Err(e) = self.rt.block_on(task)
            && e.is_panic()
        {
            tracing::error!(target: "net", "a network task panicked");
        }
    }

    /// Core's `StopThreads`, after [`ConnMan::interrupt`]: joins the dial threads, then waits
    /// for the accept loops (their listeners closed) and the dump schedule, including a dump
    /// already running. The host must call it before `NetCore::shutdown` (dropping `ConnMan`
    /// only signals). Call it outside any async context, with the runtime multi-threaded.
    // Core: net.cpp:4168-4185 CConnman::StopThreads
    pub fn stop_threads(&self) {
        self.stop_i2p_accept();
        let threads = std::mem::take(&mut *self.threads.lock());
        for t in threads.into_iter().rev() {
            if t.join().is_err() {
                tracing::error!(target: "net", "a network thread panicked");
            }
        }
        let tasks = std::mem::take(&mut *self.tasks.lock());
        for t in tasks {
            self.join_task(t);
        }
        if self.net_started.swap(false, Ordering::SeqCst) {
            tracing::info!("net thread exit");
        }
    }

    /// Whether the open filter ([`ConnManOptions::open_filter`]) lets `req` through.
    fn allowed(&self, req: &OpenRequest) -> bool {
        driver::allowed(self.open_filter.as_ref(), req)
    }

    /// Core's `addnode <node> onetry`: one MANUAL connection attempt to `node` without a slot,
    /// waiting for the connect as Core's RPC thread does.
    ///
    /// # Errors
    ///
    /// Why no connection was added (Core's RPC reports nothing).
    // Core: rpc/net.cpp addnode ("onetry"): OpenNetworkConnection(CAddress(), false, {}, …, MANUAL)
    pub async fn open_one_try(&self, node: &str, use_v2: bool) -> Result<PeerHandle, OpenError> {
        let req = dest_request(node, ConnectionType::Manual, use_v2);
        if !self.allowed(&req) {
            return Err(OpenError::Connect(format!("{node}: refused by the open filter")));
        }
        self.core.open(req).await
    }

    /// [`ConnMan::open_one_try`] from a thread outside the runtime, as Core's RPC thread makes
    /// the attempt: it blocks until the attempt ends.
    ///
    /// # Errors
    ///
    /// As [`ConnMan::open_one_try`].
    pub fn open_one_try_blocking(&self, node: &str, use_v2: bool) -> Result<PeerHandle, OpenError> {
        self.rt.block_on(self.open_one_try(node, use_v2))
    }

    /// Core's `AddConnection` (the test-only `addconnection` RPC): `false` for inbound or manual
    /// types, when the type's limit is reached, or when no outbound slot is free; otherwise one
    /// attempt holding a slot, and `true` whatever its outcome.
    // Core: net.cpp:2030-2065 CConnman::AddConnection
    pub async fn add_connection(
        &self,
        address: &str,
        conn_type: ConnectionType,
        use_v2: bool,
    ) -> bool {
        let cfg = self.core.config();
        let max = match conn_type {
            ConnectionType::Inbound | ConnectionType::Manual => return false,
            ConnectionType::OutboundFullRelay => Some(cfg.max_outbound_full_relay),
            ConnectionType::BlockRelay => Some(cfg.max_outbound_block_relay),
            // No limit for ADDR_FETCH because -seednode has no limit either, and none for
            // FEELER connections since they're short-lived.
            ConnectionType::AddrFetch | ConnectionType::Feeler => None,
        };
        let existing = self.core.peers().iter().filter(|p| p.conn_type() == conn_type).count();
        if max.is_some_and(|m| existing >= m) {
            return false;
        }
        // Max total outbound connections already exist.
        let Some(grant) = self.core.try_grant(DialLoop::OpenCon) else {
            return false;
        };
        let mut req = dest_request(address, conn_type, use_v2);
        req.grant = Some(grant);
        if !self.allowed(&req) {
            return true;
        }
        if let Err(e) = self.core.open(req).await {
            tracing::debug!(target: "net", "addconnection to {address} not opened: {e:?}");
        }
        true
    }

    /// [`ConnMan::add_connection`] from a thread outside the runtime, as Core's RPC thread makes
    /// the attempt: it blocks until the attempt ends.
    // Core: net.cpp:2040-2075 CConnman::AddConnection
    pub fn add_connection_blocking(
        &self,
        address: &str,
        conn_type: ConnectionType,
        use_v2: bool,
    ) -> bool {
        self.rt.block_on(self.add_connection(address, conn_type, use_v2))
    }

    /// Core's `SetNetworkActive`: SB6's sweep drops every connection when inactive, and the dial
    /// loops stop opening new ones.
    // Core: net.cpp CConnman::SetNetworkActive
    pub fn set_network_active(&self, active: bool) {
        self.core.set_network_active(active);
    }

    /// Core's `GetNodeStats`.
    pub fn node_stats(&self) -> Vec<NodeStats> {
        node_stats(&self.core)
    }
}

/// Core's `CConnman::ASMapHealthCheck`: collects all unfiltered IPv4 and IPv6 addresses from
/// AddrMan (minus banned and discouraged entries) and logs `NetGroupManager::ASMapHealthCheck`.
// Core: net.cpp:5035-5046 CConnman::ASMapHealthCheck
pub fn asmap_health_check(core: &NetCore) {
    let v4 = get_addresses_filtered(core, 0, 0, Some(Network::Ipv4), false);
    let v6 = get_addresses_filtered(core, 0, 0, Some(Network::Ipv6), false);
    let mut clearnet_addrs = Vec::with_capacity(v4.len() + v6.len());
    clearnet_addrs.extend(v4.into_iter().map(|a| a.service.addr));
    clearnet_addrs.extend(v6.into_iter().map(|a| a.service.addr));
    core.netgroup().asmap_health_check(&clearnet_addrs);
}

/// An RPC-requested open of `dest` by name, without a grant, not counted as a failure.
fn dest_request(dest: &str, conn_type: ConnectionType, use_v2: bool) -> OpenRequest {
    OpenRequest {
        target: Target::Dest(dest.to_owned()),
        conn_type,
        count_failure: false,
        grant: None,
        use_v2,
        masternode: false,
        masternode_probe: false,
    }
}

impl Drop for ConnMan {
    fn drop(&mut self) {
        self.interrupt();
    }
}
