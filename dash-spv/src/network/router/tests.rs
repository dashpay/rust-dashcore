use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::sync::Barrier;
use std::time::Duration;

use dash_clock::NodeSeconds;
use dash_p2p::handshake::{on_version, PeerNet};
use dash_p2p::store::NoStore;
use dash_p2p::{
    Address, Attach, ConnectionType, MemSocket, NetAddr, Permissions, Service, Step, Why,
};
use dashcore::block::Header;
use dashcore::consensus::{deserialize, serialize};
use dashcore::hashes::sha256d;
use dashcore::network::message::{NetworkMessage, RawNetworkMessage};
use dashcore::network::message_blockdata::{GetHeadersMessage, Inventory};
use dashcore::network::message_filter::{CFilter, GetCFilters};
use dashcore::network::message_headers2::{CompressionState, Headers2Message};
use dashcore::network::message_network::VersionMessage;
use dashcore::{Block, BlockHash, Transaction, Txid};
use futures::FutureExt;

use super::drain::{DRAIN_BUDGET, TIMER_TICK};
use super::*;
use crate::client::devnet::DevnetConfig;
use crate::network::hub::{Offer, HUB_BYTES};
use crate::network::ledger::{AttemptId, BlockReason, Horizon, RoutePeer, SendOutcome};
use crate::network::stall::Observed;
use crate::network::{Inbound, MessageType, Priority, SubCap, Subscription, Tag};
use crate::test_utils::log_lines::LogLines;

const IP: [u8; 4] = [1, 2, 3, 4];
const IP2: [u8; 4] = [5, 6, 7, 8];
const LOCAL: [u8; 4] = [127, 0, 0, 1];
const IPS: [[u8; 4]; 3] = [IP, IP2, [9, 9, 9, 9]];
const KICKS: [Misbehaviour; 2] = [Misbehaviour::InvalidCfHeaders, Misbehaviour::InvalidCfilter];
const OTHERS: [Misbehaviour; 8] = [
    Misbehaviour::InvalidHeader,
    Misbehaviour::InvalidMerkleProof,
    Misbehaviour::InvalidBlock,
    Misbehaviour::InvalidMnListDiff,
    Misbehaviour::InvalidQrInfo,
    Misbehaviour::InvalidClSig,
    Misbehaviour::InvalidIsLock,
    Misbehaviour::Undecodable,
];

mod churn;
mod client;
mod dial;
mod facade;
mod flow;
mod liveness;
mod pinned;
mod replay;
mod resolver;
mod send;
mod supervisor;

/// The routers that keep nothing.
impl Bridge for NoStore {
    fn flush(&self) -> Pin<Box<dyn Future<Output = crate::error::StorageResult<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

struct NoResolver;

impl Resolver for NoResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _max: usize,
        _allow_lookup: bool,
    ) -> Pin<Box<dyn Future<Output = Vec<NetAddr>> + Send + 'a>> {
        Box::pin(async { Vec::new() })
    }
}

/// The drain's test-only hooks.
pub(super) struct Hooks {
    /// Kept by a test to keep every `headers2` decompression pending; `true` fails the task.
    pub(super) headers2: tokio::sync::Mutex<bool>,
    /// Runs in each delivery just before it offers to the hub.
    pub(super) offer: Mutex<Box<dyn FnMut() + Send>>,
    /// Set by a test that routes the ledger's sends itself: the drain's passes route nothing.
    pub(super) manual: AtomicBool,
    /// Whether each timer pass sees a further peer whose bytes grow, so our link works. Cleared
    /// by a test of a stall of our link.
    pub(super) link_up: AtomicBool,
    witnessed: AtomicU64,
    pub(super) send: SendHooks,
}

impl Hooks {
    /// The peer that proves our link works, unless the test cleared `link_up`.
    pub(super) fn witness(&self) -> Option<Observed> {
        self.link_up.load(Ordering::Relaxed).then(|| Observed {
            id: PeerId::synthetic(([0, 0, 0, 0], 1).into()),
            bytes: self.witnessed.fetch_add(1, Ordering::Relaxed),
            partial: false,
            settled: 0,
            answered: None,
            blocked: false,
            pending: false,
            in_flight: 0,
            timeout: TIMEOUT,
        })
    }
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            headers2: tokio::sync::Mutex::default(),
            offer: Mutex::new(Box::new(|| {})),
            manual: AtomicBool::default(),
            link_up: AtomicBool::new(true),
            witnessed: AtomicU64::default(),
            send: SendHooks::default(),
        }
    }
}

/// A test step the send path runs at one point. It is taken out while it runs, so a step that
/// reaches its own point again runs nothing there.
#[derive(Default)]
pub(super) struct Hook(Mutex<Option<Box<dyn FnMut() + Send>>>);

impl Hook {
    pub(super) fn run(&self) {
        let step = self.0.lock().take();
        if let Some(mut step) = step {
            step();
            self.0.lock().get_or_insert(step);
        }
    }

    fn set(&self, step: impl FnMut() + Send + 'static) {
        *self.0.lock() = Some(Box::new(step));
    }

    fn clear(&self) {
        *self.0.lock() = None;
    }
}

/// The send path's test points (D19).
#[derive(Default)]
pub(super) struct SendHooks {
    /// After a reserved send's records are charged, before `attach`.
    pub(super) after_charge: Hook,
    /// After `attach`, before the connection's check and the push.
    pub(super) after_attach: Hook,
    /// After `send_if_live`, with the gate and the ledger lock both dropped.
    pub(super) after_send: Hook,
    /// Between an external push's check and the push, under the gate.
    pub(super) after_check: Hook,
}

/// A ledger route to `0` with room for anything.
struct Route(PeerId);

impl RoutePeer for Route {
    fn id(&self) -> PeerId {
        self.0
    }
    fn in_flight_bytes(&self) -> u64 {
        0
    }
    fn cap(&self) -> u64 {
        u64::MAX
    }
    fn serving_rate(&self) -> u64 {
        1
    }
    fn served(&self) -> u64 {
        1
    }
}

/// Router tests' node time starts here, whatever the system clock says (neon r1 n-2).
const EPOCH: i64 = 1_700_000_000;

/// The Tokio clock for steady time, and a node time from [`EPOCH`]. The test can move either
/// forward without firing timers: the ledger reads the steady time, dash-p2p's ping and
/// inactivity rules the node time.
#[derive(Default)]
struct Shifted {
    node: AtomicI64,
    steady: AtomicU64,
}

impl Shifted {
    /// Moves the steady time `secs` forward.
    fn ahead(&self, secs: u64) {
        self.steady.fetch_add(secs, Ordering::Relaxed);
    }
}

impl Clock for Shifted {
    fn node_now(&self) -> NodeSeconds {
        NodeSeconds(EPOCH + self.node.load(Ordering::Relaxed))
    }
    fn steady(&self) -> std::time::Instant {
        let ahead = Duration::from_secs(self.steady.load(Ordering::Relaxed));
        (tokio::time::Instant::now() + ahead).into_std()
    }
}

impl SpvRouter {
    /// The connection `peer` as consumers see it, while the router tracks it.
    pub(super) fn peer_ref(&self, peer: &PeerHandle) -> Option<PeerRef> {
        let id = self.shared.conns.lock().get(&peer.id()).filter(|c| !c.closing)?.id;
        Some(router_ref(id, peer))
    }
}

fn router_on(config: &ClientConfig, clock: Arc<dyn Clock>) -> SpvRouter {
    let deps = RouterDeps {
        rt: Handle::current(),
        resolver: Arc::new(NoResolver),
        clock,
    };
    SpvRouter::build(config, deps, Arc::new(NoStore)).expect("a router")
}

fn router_with(config: &ClientConfig) -> SpvRouter {
    router_on(config, Arc::new(Shifted::default()))
}

pub(crate) fn router() -> SpvRouter {
    router_with(&ClientConfig::regtest())
}

/// A router on `config` that dials over real sockets, on the system's clock, and keeps nothing.
pub(crate) fn on_sockets(config: &ClientConfig) -> SpvRouter {
    SpvRouter::build(config, RouterDeps::new(), Arc::new(NoStore)).expect("a router")
}

/// A connection to `ip` and its far end, which stays open while the caller keeps it.
fn attach(
    r: &SpvRouter,
    ip: [u8; 4],
    conn_type: ConnectionType,
    permissions: Permissions,
) -> (PeerHandle, MemSocket) {
    let (peer, _ours, theirs) = attach_with(r, ip, conn_type, permissions);
    (peer, theirs)
}

/// As [`attach`], also returning the router's end of the socket.
fn attach_with(
    r: &SpvRouter,
    ip: [u8; 4],
    conn_type: ConnectionType,
    permissions: Permissions,
) -> (PeerHandle, MemSocket, MemSocket) {
    let (ours, theirs) = MemSocket::pair();
    let peer = r.core.attach(Attach {
        sock: Arc::new(ours.clone()),
        addr: Address {
            service: Service::new(NetAddr::ipv4(ip), 19899),
            ..Address::default()
        },
        addr_bind: Service::default(),
        dest: None,
        conn_type,
        inbound_onion: false,
        permissions,
        use_v2: false,
        grant: None,
        masternode: false,
        masternode_probe: false,
    });
    (peer, ours, theirs)
}

fn ordinary(r: &SpvRouter, ip: [u8; 4]) -> (PeerHandle, MemSocket) {
    attach(r, ip, ConnectionType::OutboundFullRelay, Permissions::NONE)
}

fn report(r: &SpvRouter, peer: &PeerHandle) -> PeerRef {
    r.peer_ref(peer).expect("a tracked connection")
}

/// Closes `peer` and waits, on the paused clock, until the router has finalized it. `finalize`
/// removes the connection from `conns` in its last critical section.
async fn finalized(r: &SpvRouter, peer: &PeerHandle) {
    r.core.disconnect(peer.id(), Why::Processor("test"));
    tokio::time::timeout(Duration::from_secs(60), async {
        while r.shared.conns.lock().contains_key(&peer.id()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("finalized");
}

fn discouraged(r: &SpvRouter, ip: [u8; 4]) -> bool {
    r.core.banlist().is_discouraged(&NetAddr::ipv4(ip))
}

#[tokio::test]
async fn build_sets_spv_net_config() {
    let compressed = ServiceFlags::NODE_HEADERS_COMPRESSED;
    for (preference, services) in [
        (TransportPreference::V2Preferred, compressed | ServiceFlags::NODE_P2P_V2),
        (TransportPreference::V2Only, compressed | ServiceFlags::NODE_P2P_V2),
        (TransportPreference::V1Only, compressed),
    ] {
        let mut config = ClientConfig::regtest();
        config.transport_preference = preference;
        let r = router_with(&config);
        let cfg = r.core.config();
        assert_eq!(cfg.local_services, services, "{preference:?}");
        assert!(!cfg.priority_queues);
        assert!(!cfg.v1_retry);
        assert_eq!(cfg.connect_timeout, Duration::from_secs(10));
        assert_eq!(cfg.send_buffer_max, 256 * 1024);
        assert_eq!(cfg.recv_flood_size, 1024 * 1024);
        assert_eq!(cfg.params.network, dash_params::Network::Regtest);
    }
}

/// O7: dash-spv records no messages.
#[tokio::test]
async fn hub_sets_no_capture() {
    assert!(router().core.config().capture.is_none());
}

/// C4: our `version` carries our tip and `enable_mempool_tracking` as its relay flag.
#[tokio::test(start_paused = true)]
async fn initialize_pushes_version_with_tip_and_relay() {
    for relay in [false, true] {
        let mut config = ClientConfig::regtest();
        config.enable_mempool_tracking = relay;
        let r = router_with(&config);
        r.shared.local_tip.store(1234, Ordering::Relaxed);
        let (peer, _far) = ordinary(&r, IP);
        assert!(r.peer_ref(&peer).is_some(), "initialize tracks the connection");
        let sent = peer.queued_sends().msgs;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].command.as_str(), "version");
        let version: VersionMessage = deserialize(&sent[0].payload).expect("a version");
        assert_eq!(version.start_height, 1234);
        assert_eq!(version.relay, relay);
        assert!(RouterHost.reject_incoming_txs(&peer), "no senddsq");
    }
}

/// D17: a finalized connection's requests and charges are resolved and its hub delivery
/// closed, and its loss is counted before the events announcing it.
#[tokio::test(start_paused = true)]
async fn finalize_resolves_ledger_hub_and_charges() {
    let r = router();
    let (peer, _far) = ordinary(&r, IP);
    let from = report(&r, &peer);
    let id = from.id();
    let book = {
        let mut conns = r.shared.conns.lock();
        let conn = conns.get_mut(&peer.id()).expect("tracked");
        conn.admitted = Some(0);
        conn.book.clone()
    };

    let ledger = r.shared.ledger.clone();
    let kinds = [MessageType::Headers];
    let sub =
        Subscription::new(&r.shared.hub, &kinds, SubCap::for_kind(kinds[0]), ledger.clone(), {
            Arc::new(|| {})
        });
    let headers = GetHeadersMessage::new(vec![BlockHash::all_zeros()], BlockHash::all_zeros());
    sub.request(0, NetworkMessage::GetHeaders(headers), Priority::Headers).expect("admitted");
    let [(conn, attempt, msg)] =
        ledger.route(&[Route(id)], &r.shared.costs).try_into().expect("one send");
    let sent = ledger.attach(attempt, conn, book.charge_tracked(&msg)).expect("live");
    assert_eq!(sent.send_if_live(Duration::from_secs(10), |_, _| {}), SendOutcome::Sent);
    assert!(book.in_flight_bytes() > 0);

    let _full = r.shared.hub.subscribe(&[MessageType::Inv], SubCap::from(NonZeroUsize::MIN));
    let offer = || {
        let msg = Arc::new(InboundMessage::new(NetworkMessage::Inv(Vec::new())));
        r.shared.hub.offer(from.clone(), MessageType::Inv, msg, 1, None).ok()
    };
    assert_eq!(offer(), Some(Offer::Delivered));
    assert_eq!(offer(), Some(Offer::Parked));
    assert_eq!(offer(), None, "the connection is parked");

    finalized(&r, &peer).await;
    assert_eq!(book.in_flight_bytes(), 0, "its charges were released");
    let other = Route(PeerId::for_test(id.addr(), u64::MAX - 1));
    assert_eq!(ledger.route(&[other], &r.shared.costs).len(), 1, "requeued");
    assert_eq!(offer(), Some(Offer::Parked), "its parked delivery is closed");
    assert_eq!(r.disconnects(), 1);
    let addr = id.addr();
    assert_eq!(
        *r.shared.sent.lock(),
        [
            (NetworkEvent::PeerDisconnected(addr), 1),
            (
                NetworkEvent::PeersUpdated {
                    addresses: Vec::new(),
                    best_height: 0,
                },
                1
            ),
        ]
    );
}

/// Our `version` carries our own tip, and `PeersUpdated` the peers' best height, never ours.
#[tokio::test(start_paused = true)]
async fn version_carries_local_tip_and_peers_updated_the_peer_tip() {
    let r = router();
    r.shared.local_tip.store(1234, Ordering::Relaxed);
    let (peer, sock) = ordinary(&r, IP);
    let sent = peer.queued_sends().msgs;
    let version: VersionMessage = deserialize(&sent[0].payload).expect("a version");
    assert_eq!(version.start_height, 1234);
    let far = Far::new(&r, sock);
    far.send("version", &version_payload(&r, 1));
    until(|| peer.version_services() == full()).await;
    r.shared.admit(&r.core, &peer, 5678);
    let updated = NetworkEvent::PeersUpdated {
        addresses: vec![addr_of(&r, &peer)],
        best_height: 5678,
    };
    assert_eq!(r.shared.sent.lock().last().map(|(event, _)| event), Some(&updated));
}

/// A wrong devnet name scores 100 in `on_version`, which disconnects the peer itself. The legacy
/// network never checks the name, so the router adds no penalty (D22, DEC-2645 (3)).
#[tokio::test(start_paused = true)]
async fn handshake_misbehaviour_gets_no_penalty() {
    let config = ClientConfig::new(dashcore::Network::Devnet).with_devnet(DevnetConfig::new("a"));
    let r = router_with(&config);
    let (peer, _far) = ordinary(&r, IP);
    let mut payload = Vec::new();
    payload.extend(ProtocolVersion::V24_0.get().to_le_bytes());
    payload.extend(ServiceFlags::NODE_NETWORK.get().to_le_bytes());
    payload.extend(0i64.to_le_bytes());
    // addrMe's services, address and port, then addrFrom's.
    payload.extend([0; 26 + 26]);
    payload.extend(1u64.to_le_bytes());
    payload.push(7);
    payload.extend(b"/other/");
    let inputs = VersionInputs {
        our_services: ServiceFlags::NODE_HEADERS_COMPRESSED,
        best_height: 0,
        relay: false,
        now: 0,
    };
    let identity = &r.shared.identity;
    let mut net = PeerNet::new(0);
    let step = on_version(&r.core, &peer, identity, &inputs, &mut net, &payload, &mut RouterHost);
    assert_eq!(step, Step::Disconnect);
    assert!(peer.disconnect_requested());
    assert!(!discouraged(&r, IP));
}

/// C1: a report about a finalized connection discourages its address through the handle it
/// captured and disconnects the replacement there, as Core's `DisconnectNode(addr)` does. The
/// legacy network bans the address for every one of these kinds, `Undecodable` included.
#[tokio::test(start_paused = true)]
async fn ordinary_late_report_discourages_and_disconnects_replacement() {
    for why in OTHERS {
        let r = router();
        let (first, _a) = ordinary(&r, IP);
        let from = report(&r, &first);
        finalized(&r, &first).await;
        let (replacement, _b) = ordinary(&r, IP);
        r.misbehaving(&from, why);
        assert!(discouraged(&r, IP), "{why:?}");
        assert!(replacement.disconnect_requested(), "{why:?}");
    }
}

/// C1: a manual peer's report, made after a replacement at its address connected, closes only
/// the reported connection: the address is not discouraged and the replacement stays (R8).
#[tokio::test(start_paused = true)]
async fn manual_late_report_leaves_replacement() {
    let r = router();
    let (first, _a) = attach(&r, IP, ConnectionType::Manual, Permissions::NONE);
    let from = report(&r, &first);
    let (replacement, _b) = ordinary(&r, IP);
    r.misbehaving(&from, Misbehaviour::InvalidBlock);
    assert!(first.disconnect_requested());
    assert!(!discouraged(&r, IP));
    assert!(!replacement.disconnect_requested());
}

/// C1: a manual peer reported after its connection left and an ordinary replacement took its
/// address: the stale handle neither discourages the address nor closes the replacement.
#[tokio::test(start_paused = true)]
async fn manual_report_after_its_connection_left_leaves_replacement() {
    let r = router();
    let (first, _a) = attach(&r, IP, ConnectionType::Manual, Permissions::NONE);
    let from = report(&r, &first);
    finalized(&r, &first).await;
    let (replacement, _b) = ordinary(&r, IP);
    r.misbehaving(&from, Misbehaviour::InvalidBlock);
    assert!(!discouraged(&r, IP));
    assert!(!replacement.disconnect_requested());
}

/// C2: a kick reported after its connection left leaves the replacement at its address
/// connected; the address still backs off.
#[tokio::test(start_paused = true)]
async fn kick_report_after_its_connection_left_leaves_replacement() {
    for why in KICKS {
        let r = router();
        let (first, _a) = ordinary(&r, IP);
        let from = report(&r, &first);
        finalized(&r, &first).await;
        let (replacement, _b) = ordinary(&r, IP);
        r.misbehaving(&from, why);
        assert!(!replacement.disconnect_requested(), "{why:?}");
        assert!(!discouraged(&r, IP), "{why:?}");
        assert!(r.shared.backoff.lock().contains_key(&from.addr()), "{why:?}");
    }
}

/// C1: the exemption is the reported connection's: a noban replacement at the address does not
/// exempt an ordinary connection's report.
#[tokio::test(start_paused = true)]
async fn noban_replacement_does_not_exempt_ordinary_report() {
    let r = router();
    let (first, _a) = ordinary(&r, IP);
    let from = report(&r, &first);
    finalized(&r, &first).await;
    let (replacement, _b) = attach(&r, IP, ConnectionType::OutboundFullRelay, Permissions::NO_BAN);
    r.misbehaving(&from, Misbehaviour::InvalidBlock);
    assert!(discouraged(&r, IP));
    assert!(replacement.disconnect_requested());
}

/// A noban or local peer's report closes only the reported connection and discourages nothing
/// (R8).
#[tokio::test(start_paused = true)]
async fn noban_and_local_reports_close_only_their_connection() {
    for (ip, permissions) in [(IP, Permissions::NO_BAN), (LOCAL, Permissions::NONE)] {
        let r = router();
        let (first, _a) = attach(&r, ip, ConnectionType::OutboundFullRelay, permissions);
        let (second, _b) = ordinary(&r, ip);
        r.misbehaving(&report(&r, &first), Misbehaviour::InvalidBlock);
        assert!(first.disconnect_requested(), "{ip:?}");
        assert!(!second.disconnect_requested(), "{ip:?}");
        assert!(!discouraged(&r, ip), "{ip:?}");
    }
}

/// A noban or local peer reported after its connection left and an ordinary connection took its
/// address: the stale handle neither discourages the address nor closes that connection (R8).
#[tokio::test(start_paused = true)]
async fn noban_and_local_reports_after_their_connection_left_leave_replacement() {
    for (ip, permissions) in [(IP, Permissions::NO_BAN), (LOCAL, Permissions::NONE)] {
        let r = router();
        let (first, _a) = attach(&r, ip, ConnectionType::OutboundFullRelay, permissions);
        let from = report(&r, &first);
        finalized(&r, &first).await;
        let (replacement, _b) = ordinary(&r, ip);
        r.misbehaving(&from, Misbehaviour::InvalidBlock);
        assert!(!replacement.disconnect_requested(), "{ip:?}");
        assert!(!discouraged(&r, ip), "{ip:?}");
    }
}

/// D2: a handle compares by its connection, so two connections at one address differ.
#[tokio::test]
async fn router_handle_compares_by_connection() {
    let r = router();
    let (first, _a) = ordinary(&r, IP);
    let (second, _b) = ordinary(&r, IP);
    assert_eq!(first.addr().service, second.addr().service);
    assert_eq!(RouterHandle(first.clone()), RouterHandle(first.clone()));
    assert_ne!(RouterHandle(first), RouterHandle(second));
}

/// C2: a filter kind kicks only its connection and backs its address off for ten minutes,
/// never discouraging it.
#[tokio::test(start_paused = true)]
async fn kick_kind_disconnects_only_its_connection() {
    for why in KICKS {
        let r = router();
        let (first, _a) = ordinary(&r, IP);
        let (second, _b) = ordinary(&r, IP);
        let from = report(&r, &first);
        let until = r.core.clock().steady() + Duration::from_secs(10 * 60);
        r.misbehaving(&from, why);
        assert!(first.disconnect_requested(), "{why:?}");
        assert!(!second.disconnect_requested(), "{why:?}");
        assert!(!discouraged(&r, IP), "{why:?}");
        assert_eq!(r.shared.backoff.lock().get(&from.addr()), Some(&until), "{why:?}");
    }
}

/// C2: a filter kind leaves a manual or local peer connected, with no back-off.
#[tokio::test(start_paused = true)]
async fn kick_kind_spares_manual_and_local() {
    for why in KICKS {
        for (ip, conn_type) in
            [(IP, ConnectionType::Manual), (LOCAL, ConnectionType::OutboundFullRelay)]
        {
            let r = router();
            let (peer, _far) = attach(&r, ip, conn_type, Permissions::NONE);
            r.misbehaving(&report(&r, &peer), why);
            assert!(!peer.disconnect_requested(), "{why:?} {conn_type:?}");
            assert!(r.shared.backoff.lock().is_empty(), "{why:?} {conn_type:?}");
            assert!(!discouraged(&r, ip), "{why:?} {conn_type:?}");
        }
    }
}

/// The far end of a connection, speaking V1 on regtest.
struct Far {
    sock: MemSocket,
    magic: [u8; 4],
    buf: Vec<u8>,
    got: Vec<(String, Vec<u8>)>,
}

impl Far {
    fn new(r: &SpvRouter, sock: MemSocket) -> Self {
        Self {
            sock,
            magic: r.core.config().params.message_start,
            buf: Vec::new(),
            got: Vec::new(),
        }
    }

    fn send(&self, cmd: &str, payload: &[u8]) {
        self.sock.inject(&self.wire(cmd, payload));
    }

    /// The bytes of a message.
    fn wire(&self, cmd: &str, payload: &[u8]) -> Vec<u8> {
        let mut name = [0u8; 12];
        name[..cmd.len()].copy_from_slice(cmd.as_bytes());
        let mut frame = self.magic.to_vec();
        frame.extend(name);
        frame.extend((payload.len() as u32).to_le_bytes());
        frame.extend(&sha256d::Hash::hash(payload).as_byte_array()[..4]);
        frame.extend(payload);
        frame
    }

    /// Every message the router sent so far.
    fn got(&mut self) -> &[(String, Vec<u8>)] {
        self.buf.extend(self.sock.drain());
        while self.buf.len() >= 24 {
            let len = u32::from_le_bytes(self.buf[16..20].try_into().expect("4 bytes")) as usize;
            if self.buf.len() < 24 + len {
                break;
            }
            let cmd = String::from_utf8_lossy(&self.buf[4..16]).trim_end_matches('\0').to_string();
            self.got.push((cmd, self.buf[24..24 + len].to_vec()));
            self.buf.drain(..24 + len);
        }
        &self.got
    }

    fn count(&mut self, cmd: &str) -> usize {
        self.got().iter().filter(|(c, _)| c == cmd).count()
    }

    fn last(&mut self, cmd: &str) -> Option<Vec<u8>> {
        self.got().iter().rev().find(|(c, _)| c == cmd).map(|(_, payload)| payload.clone())
    }

    /// Sends `msg` as dashcore encodes it.
    fn msg(&self, msg: NetworkMessage) {
        let cmd = msg.cmd();
        let raw = serialize(&RawNetworkMessage {
            magic: 0,
            payload: msg,
        });
        self.send(cmd, &raw[24..]);
    }
}

/// Waits up to a minute on the paused clock for `done`, returning whether it came, so the
/// caller's assertion, not a timeout, names what went wrong.
async fn within(mut done: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// Waits on the paused clock until `done`.
#[track_caller]
fn until(done: impl FnMut() -> bool) -> impl Future<Output = ()> {
    awaited("in time", done)
}

/// Waits on the paused clock until `done`, naming `what` and the caller if it never comes.
#[track_caller]
fn awaited(what: &'static str, mut done: impl FnMut() -> bool) -> impl Future<Output = ()> {
    let at = std::panic::Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(600), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}, called at {at}"));
    }
}

/// The services of a full node that serves filters and bloom filters.
fn full() -> ServiceFlags {
    ServiceFlags::NODE_NETWORK
        | ServiceFlags::NODE_HEADERS_COMPRESSED
        | ServiceFlags::NODE_COMPACT_FILTERS
        | ServiceFlags::NODE_BLOOM
}

/// A full node's `version` at `height`.
fn version_payload(r: &SpvRouter, height: i32) -> Vec<u8> {
    version_with(r, height, full())
}

/// A `version` at `height` offering `services`.
fn version_with(r: &SpvRouter, height: i32, services: ServiceFlags) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(ProtocolVersion::V24_0.get().to_le_bytes());
    payload.extend(services.get().to_le_bytes());
    payload.extend(r.core.clock().node_now().0.to_le_bytes());
    payload.extend([0; 26 + 26]);
    payload.extend(7u64.to_le_bytes());
    payload.push(0);
    payload.extend(height.to_le_bytes());
    payload.push(1);
    payload
}

/// An outbound connection to `ip` whose peer sent a full node's `version` and no `verack`, so
/// only the test admits it.
async fn versioned(r: &SpvRouter, ip: [u8; 4]) -> (PeerHandle, Far) {
    let (peer, sock) = ordinary(r, ip);
    let far = Far::new(r, sock);
    far.send("version", &version_payload(r, 1));
    until(|| peer.version_services() == full()).await;
    (peer, far)
}

/// An outbound connection to `ip` whose peer completed the handshake at `height`.
async fn handshaken(r: &SpvRouter, ip: [u8; 4], height: i32) -> (PeerHandle, Far) {
    let (peer, sock) = ordinary(r, ip);
    let far = Far::new(r, sock);
    far.send("version", &version_payload(r, height));
    far.send("verack", &[]);
    until(|| peer.successfully_connected()).await;
    (peer, far)
}

/// How many messages the drain has taken from `peer`.
fn pops(r: &SpvRouter, peer: &PeerHandle) -> usize {
    r.shared.popped.lock().iter().filter(|&&id| id == peer.id()).count()
}

/// Waits until the drain has taken `n` more messages from `peer` and its replies are written.
async fn taken(r: &SpvRouter, peer: &PeerHandle, from: usize, n: usize) {
    until(|| pops(r, peer) >= from + n || peer.disconnect_requested()).await;
    until(|| peer.send_queue_empty() || peer.disconnect_requested()).await;
}

fn addr_of(r: &SpvRouter, peer: &PeerHandle) -> SocketAddr {
    r.shared.conns.lock()[&peer.id()].id.addr()
}

/// The events sent, each `PeersUpdated`'s addresses sorted.
fn events(r: &SpvRouter) -> Vec<(NetworkEvent, u64)> {
    let mut sent = r.shared.sent.lock().clone();
    for (event, _) in &mut sent {
        if let NetworkEvent::PeersUpdated {
            addresses,
            ..
        } = event
        {
            addresses.sort();
        }
    }
    sent
}

fn updated(mut addresses: Vec<SocketAddr>, best_height: u32) -> NetworkEvent {
    addresses.sort();
    NetworkEvent::PeersUpdated {
        addresses,
        best_height,
    }
}

fn counted(n: &AtomicU64) -> u64 {
    n.load(Ordering::Relaxed)
}

/// `n` v1 `addr` entries at routable addresses, stamped `time`.
fn addr_payload(n: u16, time: u32) -> Vec<u8> {
    let mut payload = if n < 0xfd {
        vec![n as u8]
    } else {
        let mut v = vec![0xfd];
        v.extend(n.to_le_bytes());
        v
    };
    for i in 0..n {
        payload.extend(time.to_le_bytes());
        payload.extend(ServiceFlags::NODE_NETWORK.get().to_le_bytes());
        payload.extend([0; 10]);
        payload.extend([0xff, 0xff, 8, 8, (i >> 8) as u8, i as u8]);
        payload.extend(9999u16.to_be_bytes());
    }
    payload
}

/// Blocks `peers` from the drain until their far ends' frames are queued, so a pass finds them
/// all at once.
async fn queued_while_blocked(r: &SpvRouter, peers: &[(&PeerHandle, &Far, usize)]) {
    let now = r.core.clock().steady();
    for (peer, far, n) in peers {
        r.shared.ledger.block(report(r, peer).id(), BlockReason::Park, now);
        for i in 0..*n {
            far.send("ping", &(i as u64).to_le_bytes());
        }
    }
    until(|| {
        peers.iter().all(|(peer, far, _)| far.sock.in_flight() == 0 && !peer.recv_queue_empty())
    })
    .await;
    r.shared.popped.lock().clear();
    for (peer, _, _) in peers {
        r.shared.ledger.unblock(report(r, peer).id(), BlockReason::Park, now);
    }
}

/// The handshake runs through dash-p2p over a socket: the connection is announced at the
/// peer's height, and the router never asks for CoinJoin queues, with mempool tracking or not.
#[tokio::test(start_paused = true)]
async fn handshake_completes_over_memsocket() {
    for relay in [false, true] {
        let mut config = ClientConfig::regtest();
        config.enable_mempool_tracking = relay;
        let r = router_with(&config);
        let (peer, mut far) = handshaken(&r, IP, 100).await;
        until(|| far.count("ping") == 1).await;
        let sent: Vec<_> = far.got().iter().map(|(cmd, _)| cmd.as_str()).collect();
        assert_eq!(&sent[..3], ["version", "sendaddrv2", "verack"], "{relay}");
        assert!(sent.contains(&"sendheaders2"), "{sent:?}");
        assert!(!sent.contains(&"senddsq"), "{sent:?}");
        let addr = addr_of(&r, &peer);
        assert_eq!(r.connected_peers(), [addr]);
        assert_eq!(
            events(&r),
            [(NetworkEvent::PeerConnected(addr), 0), (updated(vec![addr], 100), 0)]
        );
    }
}

/// A connection is announced, counted and listed from its handshake on, not from its attach.
#[tokio::test(start_paused = true)]
async fn admission_follows_the_handshake() {
    let r = router();
    let (peer, sock) = ordinary(&r, IP);
    let mut far = Far::new(&r, sock);
    far.send("version", &version_payload(&r, 5));
    until(|| far.count("verack") == 1).await;
    assert!(r.peer_ref(&peer).is_some(), "tracked");
    assert_eq!(r.connected_count(), 0);
    assert!(r.connected_peers().is_empty());
    assert!(events(&r).is_empty());
    far.send("verack", &[]);
    until(|| r.connected_count() == 1).await;
    let addr = addr_of(&r, &peer);
    assert_eq!(events(&r), [(NetworkEvent::PeerConnected(addr), 0), (updated(vec![addr], 5), 0)]);
}

/// B1/R5: the gates never refuse transactions, so a requested `qrinfo` or `mnlistdiff` reaches
/// the registry with mempool tracking off.
#[tokio::test(start_paused = true)]
async fn requested_qrinfo_admitted_with_mempool_off() {
    let mut config = ClientConfig::regtest();
    config.enable_mempool_tracking = false;
    let r = router_with(&config);
    let (peer, far) = handshaken(&r, IP, 1).await;
    let from = pops(&r, &peer);
    let kinds = [MessageType::QrInfo, MessageType::MnListDiff];
    let mut sub = subscribed(&r, &kinds, SubCap::for_kind(kinds[0]));
    far.send(
        "qrinfo",
        include_bytes!("../../../../dash/tests/data/test_DML_diffs/core_wire/qrinfo_2240504.bin"),
    );
    far.send(
        "mnlistdiff",
        include_bytes!(
            "../../../../dash/tests/data/test_DML_diffs/core_wire/mnlistdiff_2239912_2239936.bin"
        ),
    );
    taken(&r, &peer, from, 2).await;
    assert!(!peer.disconnect_requested());
    for kind in kinds {
        let Some(Some(Ok(Inbound::Message {
            msg,
            ..
        }))) = sub.next().now_or_never()
        else {
            panic!("{kind:?} not delivered");
        };
        assert_eq!(MessageType::from_cmd(msg.cmd()), Some(kind));
    }
}

/// The registry's ignored and unknown commands are counted and dropped, never penalised.
#[tokio::test(start_paused = true)]
async fn sendcmpct_cmpctblock_dsq_ignored_and_counted() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let from = pops(&r, &peer);
    for cmd in ["sendcmpct", "cmpctblock", "dsq", "nonsense"] {
        far.send(cmd, &[1, 2, 3]);
    }
    taken(&r, &peer, from, 4).await;
    let counts = &r.shared.counts;
    assert_eq!((counted(&counts.ignored), counted(&counts.unknown)), (3, 1));
    assert!(!peer.disconnect_requested());
    assert!(!discouraged(&r, IP));
}

/// A peer's ping is answered with its nonce, and the peer's answer to ours is recorded.
#[tokio::test(start_paused = true)]
async fn ping_answered_and_pong_recorded() {
    let r = router();
    let (peer, mut far) = handshaken(&r, IP, 1).await;
    until(|| far.count("ping") == 1).await;
    let from = pops(&r, &peer);
    far.send("ping", &42u64.to_le_bytes());
    taken(&r, &peer, from, 1).await;
    assert_eq!(far.last("pong"), Some(42u64.to_le_bytes().to_vec()));
    assert_eq!(peer.min_ping_us(), i64::MAX);
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    taken(&r, &peer, from, 2).await;
    assert_ne!(peer.min_ping_us(), i64::MAX, "the pong is recorded");
}

/// Pings reach a read-blocked connection, whose input waits until it is unblocked.
#[tokio::test(start_paused = true)]
async fn ping_sent_to_a_read_blocked_connection() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (peer, mut far) = handshaken(&r, IP, 1).await;
    until(|| far.count("ping") == 1).await;
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    until(|| peer.min_ping_us() != i64::MAX).await;

    let id = report(&r, &peer).id();
    r.shared.ledger.block(id, BlockReason::Park, clock.steady());
    far.send("ping", &7u64.to_le_bytes());
    clock.node.store(121, Ordering::Relaxed);
    tokio::time::sleep(TIMER_TICK * 2).await;
    until(|| peer.send_queue_empty()).await;
    assert_eq!(far.count("ping"), 2, "pinged while read-blocked");
    assert_eq!(far.count("pong"), 0, "its input waits");
    r.shared.ledger.unblock(id, BlockReason::Park, clock.steady());
    until(|| far.count("pong") == 1).await;
}

/// One message per connection per round.
#[tokio::test(start_paused = true)]
async fn drain_is_fair_across_connections() {
    let r = router();
    let (a, sa) = ordinary(&r, IP);
    let (b, sb) = ordinary(&r, IP2);
    let (fa, fb) = (Far::new(&r, sa), Far::new(&r, sb));
    queued_while_blocked(&r, &[(&a, &fa, 5), (&b, &fb, 3)]).await;
    NetEvents::wake(&*r.shared);
    until(|| r.shared.popped.lock().len() == 8).await;
    let (a, b) = (a.id(), b.id());
    assert_eq!(*r.shared.popped.lock(), [a, b, a, b, a, b, a, a]);
}

/// A pass takes at most `DRAIN_BUDGET` messages, then the drain yields before the next.
#[tokio::test(start_paused = true)]
async fn drain_yields_after_its_budget() {
    let r = router();
    let (peer, sock) = ordinary(&r, IP);
    let far = Far::new(&r, sock);
    queued_while_blocked(&r, &[(&peer, &far, 100)]).await;
    NetEvents::wake(&*r.shared);
    let mut taken = 0;
    for _ in 0..1000 {
        tokio::task::yield_now().await;
        taken = r.shared.popped.lock().len();
        if taken > 0 {
            break;
        }
    }
    assert_eq!(taken, DRAIN_BUDGET, "the first pass yields at its budget");
    until(|| r.shared.popped.lock().len() == 100).await;
}

/// A message queued after the drain's final scan, before it parks, ends the park at once, with
/// no timer wake.
#[tokio::test(start_paused = true)]
async fn no_wake_is_lost_between_scan_and_park() {
    let r = router();
    let (peer, sock) = ordinary(&r, IP);
    let far = Far::new(&r, sock);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let start = tokio::time::Instant::now();
    NetEvents::wake(&*r.shared);
    far.send("ping", &[0; 8]);
    for _ in 0..1000 {
        if !r.shared.popped.lock().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(*r.shared.popped.lock(), [peer.id()]);
    assert!(start.elapsed() < TIMER_TICK);
}

/// m-3: an admission while a finalize cleans up is announced wholly before the loss, one after
/// it wholly after; each `PeersUpdated` lists the announced set, and a change that leaves no
/// peer counts the loss first.
#[tokio::test(start_paused = true)]
async fn admission_racing_a_finalize_keeps_the_announcements_in_order() {
    for during in [true, false] {
        let r = router();
        let (a, _fa) = versioned(&r, IP).await;
        let (b, _fb) = versioned(&r, IP2).await;
        let (addr_a, addr_b) = (addr_of(&r, &a), addr_of(&r, &b));
        r.shared.admit(&r.core, &a, 10);
        r.shared.sent.lock().clear();
        let pause = Arc::new(Barrier::new(2));
        if during {
            *r.shared.finalize_pause.lock() = Some(pause.clone());
        }
        let (shared, core, gone) = (r.shared.clone(), r.core.clone(), a.clone());
        let finalize = std::thread::spawn(move || shared.finalize(&core, &gone));
        if during {
            pause.wait();
            assert!(r.peer_ref(&a).is_none(), "closing: out of routing");
            r.shared.admit(&r.core, &b, 20);
            pause.wait();
        }
        finalize.join().expect("finalize");
        if during {
            assert_eq!(
                events(&r),
                [
                    (NetworkEvent::PeerConnected(addr_b), 0),
                    (updated(vec![addr_a, addr_b], 20), 0),
                    (NetworkEvent::PeerDisconnected(addr_a), 0),
                    (updated(vec![addr_b], 20), 0),
                ]
            );
        } else {
            r.shared.admit(&r.core, &b, 20);
            assert_eq!(
                events(&r),
                [
                    (NetworkEvent::PeerDisconnected(addr_a), 1),
                    (updated(vec![], 10), 1),
                    (NetworkEvent::PeerConnected(addr_b), 1),
                    (updated(vec![addr_b], 20), 1),
                ]
            );
        }
    }
}

/// n-1: `admit` passes over a connection that a finalize is closing, so it is never counted or
/// announced.
#[tokio::test(start_paused = true)]
async fn admit_skips_a_closing_connection() {
    let r = router();
    let (a, _fa) = versioned(&r, IP).await;
    let pause = Arc::new(Barrier::new(2));
    *r.shared.finalize_pause.lock() = Some(pause.clone());
    let (shared, core, gone) = (r.shared.clone(), r.core.clone(), a.clone());
    let finalize = std::thread::spawn(move || shared.finalize(&core, &gone));
    pause.wait();
    r.shared.admit(&r.core, &a, 5);
    let during = (r.connected_count(), events(&r));
    pause.wait();
    finalize.join().expect("finalize");
    assert_eq!(during, (0, vec![]), "not admitted while closing");
    assert!(events(&r).is_empty(), "nothing announced");
}

/// Yields, never moving the paused clock, until `done` or for a bounded number of turns.
async fn yielded(mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// Neon m-1: a `verack` that ends a pass is followed by the first `ping` in that pass, as
/// Core's `SendMessages` runs after `ProcessMessages`.
#[tokio::test(start_paused = true)]
async fn first_ping_follows_the_verack_in_its_pass() {
    let r = router();
    let (peer, sock) = ordinary(&r, IP);
    let mut far = Far::new(&r, sock);
    far.send("version", &version_payload(&r, 1));
    until(|| far.count("verack") == 1).await;
    let (from, start) = (pops(&r, &peer), tokio::time::Instant::now());
    far.send("verack", &[]);
    yielded(|| far.count("ping") == 1).await;
    assert_eq!(pops(&r, &peer), from + 1);
    assert_eq!(far.count("ping"), 1, "pinged in the verack's pass");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// Neon m-1: a `pong` queued before the pass that runs past the ping deadline is taken first,
/// so it is recorded and the peer is not dropped for a ping timeout.
#[tokio::test(start_paused = true)]
async fn pong_queued_at_the_ping_deadline_is_recorded() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (peer, mut far) = handshaken(&r, IP, 1).await;
    until(|| far.count("ping") == 1).await;
    let id = report(&r, &peer).id();
    r.shared.ledger.block(id, BlockReason::Park, clock.steady());
    let nonce = far.last("ping").expect("our ping");
    far.send("pong", &nonce);
    until(|| far.sock.in_flight() == 0 && !peer.recv_queue_empty()).await;
    let from = pops(&r, &peer);
    clock.node.store(20 * 60 + 1, Ordering::Relaxed);
    r.shared.ledger.unblock(id, BlockReason::Park, clock.steady());
    NetEvents::wake(&*r.shared);
    yielded(|| pops(&r, &peer) > from || peer.disconnect_requested()).await;
    assert!(!peer.disconnect_requested(), "no ping timeout");
    assert_eq!(pops(&r, &peer), from + 1);
    assert_ne!(peer.min_ping_us(), i64::MAX, "the pong is recorded");
}

/// Opus m-1: a dropped router frees its shared state once the drain is aborted, with a
/// handshaken connection or none; the connection table keeps no peer that points back at it.
/// Opus r2 n-1: nor does a message from the connection that a live subscriber has not taken,
/// queued or parked in the hub. Since S7b the drop's fallback shutdown runs first.
#[tokio::test(start_paused = true)]
async fn dropped_router_frees_its_shared_state() {
    for connected in [true, false] {
        let r = router();
        let far = if connected {
            Some(handshaken(&r, IP, 1).await.1)
        } else {
            None
        };
        let shared = Arc::downgrade(&r.shared);
        drop(r);
        until(|| shared.upgrade().is_none()).await;
        assert!(shared.upgrade().is_none(), "freed, connected: {connected}");
        drop(far);
    }
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let invs = parked(&r, &peer, &far, 2).await;
    let shared = Arc::downgrade(&r.shared);
    drop((peer, r));
    until(|| shared.upgrade().is_none()).await;
    assert!(shared.upgrade().is_none(), "freed with a queued and a parked message");
    drop((invs, far));
}

/// `PeersUpdated` carries the best height the admitted peers' versions advertised, kept when that
/// peer leaves.
#[tokio::test(start_paused = true)]
async fn peers_updated_carries_the_best_connected_height() {
    let r = router();
    let (a, _fa) = handshaken(&r, IP, 100).await;
    let (b, _fb) = handshaken(&r, IP2, 300).await;
    let (addr_a, addr_b) = (addr_of(&r, &a), addr_of(&r, &b));
    assert_eq!(events(&r).last().map(|(e, _)| e.clone()), Some(updated(vec![addr_a, addr_b], 300)));
    finalized(&r, &b).await;
    assert_eq!(events(&r).last().map(|(e, _)| e.clone()), Some(updated(vec![addr_a], 300)));
    assert_eq!(r.shared.peer_tip.load(Ordering::Relaxed), 300);
}

/// Q10: `addr` fills AddrMan, its relay list goes nowhere, and an oversized one is only logged.
#[tokio::test(start_paused = true)]
async fn addr_relay_list_is_dropped() {
    let r = router();
    let (a, mut fa) = handshaken(&r, IP, 1).await;
    let (_b, mut fb) = handshaken(&r, IP2, 1).await;
    let now = r.core.clock().node_now().0 as u32;
    fa.send("addr", &addr_payload(1, now));
    fa.send("addr", &addr_payload(3, now));
    fa.send("ping", &9u64.to_le_bytes());
    until(|| fa.count("pong") == 1).await;
    assert!(r.core.addrman().size(None, None) > 0, "AddrMan took the addresses");
    assert_eq!((fa.count("addr"), fb.count("addr")), (0, 0));
    let from = pops(&r, &a);
    fa.send("addr", &addr_payload(1001, now));
    taken(&r, &a, from, 1).await;
    assert!(!a.disconnect_requested());
    assert!(!discouraged(&r, IP));
}

/// The send timeout the tests give `send_if_live`.
const TIMEOUT: Duration = Duration::from_secs(10);

/// A capped subscription on the router's hub and ledger, whose requests the test routes itself.
fn subscribed(r: &SpvRouter, kinds: &[MessageType], cap: SubCap) -> Subscription {
    r.shared.hooks.manual.store(true, Ordering::Relaxed);
    Subscription::new(&r.shared.hub, kinds, cap, r.shared.ledger.clone(), Arc::new(|| {}))
}

fn book_of(r: &SpvRouter, peer: &PeerHandle) -> Arc<CostLedger> {
    r.shared.conns.lock()[&peer.id()].book.clone()
}

/// Routes the ledger's next request to `peer` alone and marks it sent, as S5d's send path will.
fn sent_on(r: &SpvRouter, peer: &PeerHandle) {
    let routed = r.shared.ledger.route(&[Route(report(r, peer).id())], &r.shared.costs);
    sent(r, peer, routed.into_iter().next().expect("one send"));
}

/// Marks a routed or hedged send to `peer` sent, charged to its book.
fn sent(
    r: &SpvRouter,
    peer: &PeerHandle,
    (conn, attempt, msg): (PeerId, AttemptId, NetworkMessage),
) {
    let book = book_of(r, peer);
    let reserved = r.shared.ledger.attach(attempt, conn, book.charge_tracked(&msg)).expect("live");
    assert_eq!(reserved.send_if_live(TIMEOUT, |_, _| {}), SendOutcome::Sent);
}

fn block(n: u32) -> Inventory {
    Inventory::Block(BlockHash::dummy(n))
}

fn filter(height: u32) -> NetworkMessage {
    NetworkMessage::CFilter(CFilter {
        filter_type: 0,
        block_hash: BlockHash::dummy(height),
        filter: vec![0],
    })
}

/// Requests the filters of blocks `start` to `stop`.
fn range(sub: &Subscription, start: u32, stop: u32) {
    let request = GetCFilters {
        filter_type: 0,
        start_height: start,
        stop_hash: BlockHash::dummy(stop),
    };
    sub.request_filters(request, stop - start + 1).expect("admitted");
}

/// Every connection the subscription was handed for an incomplete reply, until nothing is ready.
fn incompletes(sub: &mut Subscription) -> Vec<PeerId> {
    std::iter::from_fn(|| sub.next().now_or_never().flatten())
        .filter_map(|item| item.err())
        .collect()
}

/// `headers2` reaches the subscriber as `headers` with the hashes worked out while decompressing,
/// and the hub charges it the decompressed message's retained bytes, not its wire size. Router
/// twin of the legacy reader's `headers2` arm (peer.rs:817).
#[tokio::test(start_paused = true)]
async fn headers2_decompressed_and_charged_by_retained_bytes() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let headers: Vec<Header> = (1..=10).map(Header::dummy).collect();
    let hashes: Vec<BlockHash> = headers.iter().map(Header::block_hash).collect();
    let mut state = CompressionState::default();
    let headers2 = Headers2Message::new(headers.iter().map(|h| state.compress(h)).collect());
    let decompressed = InboundMessage::decompressed(&headers2).expect("it decompresses");
    let retained = decompressed.retained_bytes().expect("hub-eligible");
    let cap = SubCap {
        msgs: NonZeroUsize::new(4).expect("4"),
        bytes: NonZeroUsize::new(retained + 1).expect("not 0"),
        requests: NonZeroUsize::MIN,
    };
    let mut sub = subscribed(&r, &[MessageType::Headers], cap);
    let from = pops(&r, &peer);
    far.msg(NetworkMessage::Headers2(headers2));
    taken(&r, &peer, from, 1).await;

    let probe = || {
        let msg = Arc::new(InboundMessage::new(NetworkMessage::Headers(Vec::new())));
        let from = PeerRef::mock(addr_of(&r, &peer), 7);
        r.shared.hub.offer(from, MessageType::Headers, msg, 1, None).ok()
    };
    assert_eq!(probe(), Some(Offer::Delivered), "charged more than its retained bytes");
    assert_eq!(probe(), Some(Offer::Parked), "charged less than its retained bytes");
    let Some(Some(Ok(Inbound::Message {
        peer: sender,
        msg,
        request: None,
    }))) = sub.next().now_or_never()
    else {
        panic!("not delivered");
    };
    assert_eq!(sender, report(&r, &peer));
    assert_eq!(msg.sender(), Some(&sender));
    assert_eq!(**msg, NetworkMessage::Headers(headers));
    assert_eq!(msg.header_hashes(), Some(hashes));
}

/// With mempool tracking off a peer's transactions are counted and dropped, never delivered or
/// penalised; with it on they are delivered.
#[tokio::test(start_paused = true)]
async fn mempool_off_tx_dropped_not_discouraged() {
    for relay in [false, true] {
        let mut config = ClientConfig::regtest();
        config.enable_mempool_tracking = relay;
        let r = router_with(&config);
        let mut txs = subscribed(&r, &[MessageType::Tx], SubCap::for_kind(MessageType::Tx));
        let (peer, far) = handshaken(&r, IP, 1).await;
        let from = pops(&r, &peer);
        for _ in 0..2 {
            far.msg(NetworkMessage::Tx(Box::new(Transaction::dummy_empty())));
        }
        taken(&r, &peer, from, 2).await;
        let delivered = std::iter::from_fn(|| txs.next().now_or_never().flatten()).count();
        assert_eq!(
            delivered,
            if relay {
                2
            } else {
                0
            },
            "relay {relay}"
        );
        assert_eq!(
            counted(&r.shared.counts.mempool_off),
            if relay {
                0
            } else {
                2
            }
        );
        assert!(!peer.disconnect_requested(), "relay {relay}");
        assert!(!discouraged(&r, IP), "relay {relay}");
    }
}

/// The legacy reader's error split (peer.rs:811-817, DEC-2645 (3)): a payload whose decode fails
/// with an I/O error, as a truncated one does, only closes its connection; any other decode error,
/// and a `headers2` that does not decompress, reports it as `Undecodable`, which discourages and
/// closes it. The other connection is untouched.
#[tokio::test(start_paused = true)]
async fn undecodable_payload_reports_its_connection() {
    let first = Header::dummy(1);
    let mut second = Header::dummy(2);
    second.prev_blockhash = first.block_hash();
    let mut state = CompressionState::default();
    state.compress(&first);
    let orphan = Headers2Message::new(vec![state.compress(&second)]);
    let headers2 = serialize(&orphan);
    let cases = [
        ("headers", &[0xfd][..], false),
        ("headers", &[0xfd, 0x01, 0x00][..], true),
        ("headers2", &headers2[..], true),
    ];
    for (cmd, payload, reported) in cases {
        let r = router();
        let (a, fa) = handshaken(&r, IP, 1).await;
        let (b, _fb) = handshaken(&r, IP2, 1).await;
        fa.send(cmd, payload);
        assert!(within(|| a.disconnect_requested()).await, "{cmd} {payload:?} left A open");
        assert_eq!(discouraged(&r, IP), reported, "{cmd} {payload:?}");
        assert!(!b.disconnect_requested(), "{cmd} {payload:?}");
        assert!(!discouraged(&r, IP2), "{cmd} {payload:?}");
    }
}

/// The single ledger entry point for `notfound`: one naming the requested block settles its
/// record once, and one naming a transaction settles one of its two untracked records. Router
/// twin of the legacy test of the same name (manager.rs:3722).
#[tokio::test(start_paused = true)]
async fn one_notfound_settles_once_through_the_ledger_arm() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let sub = subscribed(&r, &[MessageType::Block], SubCap::for_kind(MessageType::Block));
    sub.request(1, NetworkMessage::GetData(vec![block(1)]), Priority::Blocks).expect("free");
    sent_on(&r, &peer);
    let book = book_of(&r, &peer);
    let tracked = book.in_flight_bytes();
    let tx = Inventory::Transaction(Txid::from_byte_array([1; 32]));
    for _ in 0..2 {
        book.charge_untracked(&NetworkMessage::GetData(vec![tx]));
    }
    let tx_cost = (book.in_flight_bytes() - tracked) / 2;
    assert!(tx_cost > 0);

    let from = pops(&r, &peer);
    far.msg(NetworkMessage::NotFound(vec![block(1)]));
    taken(&r, &peer, from, 1).await;
    assert_eq!(book.in_flight_bytes(), 2 * tx_cost, "the block record was not settled");
    far.msg(NetworkMessage::NotFound(vec![tx]));
    taken(&r, &peer, from + 1, 1).await;
    assert_eq!(book.in_flight_bytes(), tx_cost, "not exactly one record settled");
}

/// Router twin of `dispatch_local_delivers_to_subscribers` (manager.rs:2898) and
/// `dispatch_local_reports_a_full_queue`: a local message reaches each subscriber of its kind
/// once, from `0.0.0.0:0`, a dropped subscriber included; a message the round trip rejects is
/// refused, and the 65th while the drain has not run.
#[tokio::test(start_paused = true)]
async fn dispatch_local_delivers_to_subscribers() {
    let r = router();
    let inv_cap = SubCap::for_kind(MessageType::Inv);
    let mut invs = [subscribed(&r, &[MessageType::Inv], inv_cap), {
        subscribed(&r, &[MessageType::Inv; 3], inv_cap)
    }];
    drop(subscribed(&r, &[MessageType::Inv], inv_cap));
    let mut headers = subscribed(&r, &[MessageType::Headers], inv_cap);
    let inv = || NetworkMessage::Inv(vec![block(1)]);
    assert!(r.dispatch_local(inv()));
    yielded(|| r.shared.local.lock().is_empty()).await;
    for sub in &mut invs {
        let Some(Some(Ok(Inbound::Message {
            peer,
            msg,
            request: None,
        }))) = sub.next().now_or_never()
        else {
            panic!("not delivered");
        };
        assert!(peer.addr().ip().is_unspecified() && peer.addr().port() == 0);
        assert_eq!(msg.sender(), None);
        assert_eq!(**msg, inv());
        assert!(sub.next().now_or_never().is_none(), "delivered twice");
    }
    assert!(headers.next().now_or_never().is_none(), "another kind's subscriber");

    let too_many = NetworkMessage::Headers(vec![Header::dummy(1); 2001]);
    assert!(!r.dispatch_local(too_many), "the round trip accepted 2001 headers");
    for n in 0..LOCAL_QUEUE_LEN {
        assert!(r.dispatch_local(inv()), "refused message {n}");
    }
    assert!(!r.dispatch_local(inv()), "a full local queue took one more");
    yielded(|| r.shared.local.lock().is_empty()).await;
    assert!(r.dispatch_local(inv()), "the drained queue refused a message");
}

/// O14.1: every reply reaches `ledger.response` whether or not a subscriber takes it, so a peer
/// that keeps delivering the blocks it was asked for first, which nobody subscribes to, is never
/// expired or hedged for the block it still owes, which then answers its request.
#[tokio::test(start_paused = true)]
async fn delivering_peer_is_neither_expired_nor_hedged() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let routes = [Route(report(&r, &a).id()), Route(report(&r, &b).id())];
    let sub = subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let earlier: Vec<_> = (100..116).map(|n| Block::dummy(n, Vec::new())).collect();
    let owed = Block::dummy(1, Vec::new());
    let ask = |height, blocks: &[Block]| {
        let blocks = blocks.iter().map(|b| Inventory::Block(b.block_hash()));
        let request = NetworkMessage::GetData(blocks.collect());
        let id = sub.request(height, request, Priority::Blocks).expect("free");
        sent_on(&r, &a);
        id
    };
    ask(100, &earlier);
    let id = ask(1, std::slice::from_ref(&owed));
    for (n, block) in earlier.into_iter().enumerate() {
        tokio::time::advance(Duration::from_millis(1900)).await;
        let from = pops(&r, &a);
        fa.msg(NetworkMessage::Block(block));
        taken(&r, &a, from, 1).await;
        assert!(r.shared.ledger.hedge(&routes, &r.shared.costs).is_empty(), "hedged at {n}");
        assert_eq!(r.shared.ledger.expire(), Default::default(), "expired at {n}");
    }
    let from = pops(&r, &a);
    fa.msg(NetworkMessage::Block(owed));
    taken(&r, &a, from, 1).await;
    assert!(r.shared.ledger.request_answered(id), "the owed block did not answer the request");
}

/// m-1 on the router (DEC-2613 (3), D23): each connection whose stop-only reply ends a send short
/// is handed to the filters owner once, under the `PeerId` its `PeerRef` carries, and the
/// owner's report kicks only that connection. Router twin of
/// `each_stop_only_sender_is_reported_once` (sync/filters/chain_tests.rs:4191).
#[tokio::test(start_paused = true)]
async fn each_stop_only_sender_is_reported_once() {
    let r = router();
    let mut peers = Vec::new();
    for ip in [IP, IP2, [9, 9, 9, 9]] {
        peers.push(handshaken(&r, ip, 1).await);
    }
    let mut filters =
        subscribed(&r, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter));
    range(&filters, 0, 1);
    let mut reported = Vec::new();
    for (peer, far) in &peers {
        sent_on(&r, peer);
        let from = pops(&r, peer);
        far.msg(filter(1));
        taken(&r, peer, from, 1).await;
        for id in incompletes(&mut filters) {
            let (owner, _) = peers.iter().find(|(p, _)| report(&r, p).id() == id).expect("ours");
            r.misbehaving(&report(&r, owner), Misbehaviour::InvalidCfilter);
            reported.push(owner.id());
        }
        assert_eq!(reported.last(), Some(&peer.id()), "{} not handed over", peer.id());
    }
    assert_eq!(reported, peers.iter().map(|(p, _)| p.id()).collect::<Vec<_>>(), "each once");
    assert!(peers.iter().all(|(p, _)| p.disconnect_requested()), "kicked");
    assert!(IPS.iter().all(|&ip| !discouraged(&r, ip)), "a kick discouraged");
    assert!(r.shared.ledger.is_empty(), "the request ended after its third send");

    let r = router();
    let mut peers = Vec::new();
    for ip in IPS {
        peers.push(handshaken(&r, ip, 1).await);
    }
    let mut filters =
        subscribed(&r, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter));
    range(&filters, 0, 1);
    for (peer, _) in &peers {
        let routes = [Route(report(&r, peer).id())];
        let send = r.shared.ledger.route(&routes, &r.shared.costs).remove(0);
        let attempt = send.1;
        sent(&r, peer, send);
        r.shared.ledger.unmark_sent(attempt);
    }
    assert!(r.shared.ledger.is_empty(), "the range did not fail after its third write");
    assert!(incompletes(&mut filters).is_empty(), "a range that failed with no reply reported");
    assert!(peers.iter().all(|(p, _)| !p.disconnect_requested()));
    assert!(IPS.iter().all(|&ip| !discouraged(&r, ip)));
}

/// DEC-2620 (2) on the router: a reply longer than asked that ends on the stop filter, as an
/// expired orphan's late frames can, is not short, so its sender is not handed over.
#[tokio::test(start_paused = true)]
async fn long_filters_reply_is_not_a_short_stop() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let mut filters =
        subscribed(&r, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter));
    range(&filters, 0, 1);
    sent_on(&r, &peer);
    let from = pops(&r, &peer);
    for height in [0, 0, 1] {
        far.msg(filter(height));
    }
    taken(&r, &peer, from, 3).await;
    assert!(incompletes(&mut filters).is_empty(), "a long reply was handed over");
    assert!(!peer.disconnect_requested());
}

/// BL-1150 on the router, without the overdue step: a filters send's timed-out orphan expires
/// silently on C, so C's late reply that ends the replan short is handed to nobody. Router twin
/// of `a_late_reply_after_a_timed_out_orphan_expires_reports_nobody` (ledger.rs).
#[tokio::test(start_paused = true)]
async fn silent_filters_orphan_suppresses_the_next_short_stop_kick() {
    let r = router();
    let mut peers = Vec::new();
    for ip in [IP, IP2, [9, 9, 9, 9]] {
        peers.push(handshaken(&r, ip, 1).await);
    }
    let mut filters =
        subscribed(&r, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter));
    range(&filters, 2, 3);
    let mut blamed = Vec::new();
    for (peer, _) in &peers {
        sent_on(&r, peer);
        tokio::time::advance(TIMEOUT + Duration::from_secs(1)).await;
        blamed.push(r.shared.ledger.expire().culprits.contains(&report(&r, peer).id()));
    }
    assert_eq!(blamed, [true, true, false], "the third send's timeout blames nobody");
    tokio::time::advance(TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(r.shared.ledger.expire(), Default::default(), "the orphan expires silently");

    range(&filters, 0, 3);
    let (c, fc) = &peers[2];
    sent_on(&r, c);
    let from = pops(&r, c);
    for height in [2, 3] {
        fc.msg(filter(height));
    }
    taken(&r, c, from, 2).await;
    assert!(incompletes(&mut filters).is_empty(), "honest C was handed over");
    assert!(!c.disconnect_requested());
}

fn get_headers() -> NetworkMessage {
    NetworkMessage::GetHeaders(GetHeadersMessage::new(
        vec![BlockHash::all_zeros()],
        BlockHash::all_zeros(),
    ))
}

fn inv(n: u32) -> NetworkMessage {
    NetworkMessage::Inv(vec![block(n)])
}

/// The next message `sub` has ready.
fn ready(sub: &mut Subscription) -> Option<(Arc<InboundMessage>, Option<Tag>)> {
    match sub.next().now_or_never().flatten()? {
        Ok(Inbound::Message {
            msg,
            request,
            ..
        }) => Some((msg, request)),
        _ => None,
    }
}

/// Uses up the hub's budget with one message for a subscriber of its own, which frees the budget
/// when it reads it.
fn filled(r: &SpvRouter) -> Subscription {
    let sub = subscribed(r, &[MessageType::ChainLock], SubCap::from(NonZeroUsize::MIN));
    let msg = Arc::new(InboundMessage::new(inv(100)));
    let from = PeerRef::mock(SocketAddr::from(([9, 9, 9, 9], 1)), 999);
    let offer = r.shared.hub.offer(from, MessageType::ChainLock, msg, HUB_BYTES, None);
    assert_eq!(offer.ok(), Some(Offer::Delivered));
    assert!(!r.shared.hub.may_poll());
    sub
}

/// `peer`'s far end sends `n` `inv`s to a subscriber that takes one at a time: the first is
/// delivered, the second parks and read-blocks `peer`, and the rest wait in dash-p2p.
async fn parked(r: &SpvRouter, peer: &PeerHandle, far: &Far, n: u32) -> Subscription {
    let invs = subscribed(r, &[MessageType::Inv], SubCap::from(NonZeroUsize::MIN));
    let from = pops(r, peer);
    for i in 1..=n {
        far.msg(inv(i));
    }
    taken(r, peer, from, 2).await;
    yielded(|| false).await;
    assert_eq!(pops(r, peer), from + 2, "a parked connection was read");
    assert!(r.shared.ledger.is_blocked(report(r, peer).id()));
    invs
}

/// The drain's wake on unblock (S5b carry): a parked connection the hub resumes, and every
/// connection once the hub's budget has room, are drained at once, not on the next timer wake.
#[tokio::test(start_paused = true)]
async fn unblocked_connection_is_drained_without_the_timer() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let mut invs = parked(&r, &a, &fa, 3).await;
    let (from, start) = (pops(&r, &a), tokio::time::Instant::now());
    assert_eq!(ready(&mut invs).map(|(msg, _)| (**msg).clone()), Some(inv(1)));
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(pops(&r, &a), from + 1, "the resumed connection waited");
    assert_eq!(start.elapsed(), Duration::ZERO);
    while ready(&mut invs).is_some() {}
    yielded(|| !r.shared.ledger.is_blocked(report(&r, &a).id())).await;

    let mut filler = filled(&r);
    let from = pops(&r, &a);
    fa.msg(inv(4));
    let blocked = within(|| r.shared.ledger.is_blocked(report(&r, &a).id())).await;
    assert!(blocked, "the used-up budget did not read-block the connection");
    assert_eq!(pops(&r, &a), from);
    let start = tokio::time::Instant::now();
    assert!(ready(&mut filler).is_some());
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(pops(&r, &a), from + 1, "the budget's room did not wake the drain");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// M24: while the hub's budget is used up the drain takes nothing from any connection, however
/// long it lasts; nothing expires and nobody is blamed, and once the budget has room the sent
/// request's deadline has moved past the wait. Router twin of `budget_blocked_not_scanned`
/// (manager.rs:3542).
#[tokio::test(start_paused = true)]
async fn budget_blocked_not_scanned() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, fb) = handshaken(&r, IP2, 1).await;
    let headers = subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let _invs = subscribed(&r, &[MessageType::Inv], SubCap::for_kind(MessageType::Inv));
    headers.request(1, get_headers(), Priority::Headers).expect("free");
    sent_on(&r, &b);
    let carrier = report(&r, &b).id();
    let mut filler = filled(&r);
    fa.msg(inv(2));
    fb.msg(inv(3));
    let blocked = within(|| r.shared.ledger.is_blocked(carrier)).await;
    assert!(blocked, "the used-up budget did not read-block the carrier");
    let popped = r.shared.popped.lock().len();
    for _ in 0..60 {
        tokio::time::advance(TIMER_TICK).await;
        clock.ahead(60);
        yielded(|| false).await;
    }
    assert_eq!(r.shared.popped.lock().len(), popped, "the drain took from a connection");
    assert_eq!(r.shared.ledger.expire(), Default::default());
    assert_eq!(r.shared.ledger.deadline_horizon(carrier), Horizon::Blocked);
    assert!(!a.disconnect_requested() && !b.disconnect_requested());

    assert!(ready(&mut filler).is_some());
    yielded(|| r.shared.popped.lock().len() == popped + 2).await;
    assert_eq!(r.shared.popped.lock().len(), popped + 2, "the drain did not resume");
    let Horizon::At(deadline) = r.shared.ledger.deadline_horizon(carrier) else {
        panic!("the carrier is still blocked or its request ended");
    };
    assert!(deadline > clock.steady(), "the deadline did not move past the wait");
}

/// M24: B carries a block request and is never parked, but while the hub's budget is used up it
/// is read-blocked with every connection: its reply waits, and however long that lasts it is
/// neither expired nor hedged; once the budget has room its reply answers the request.
#[tokio::test(start_paused = true)]
async fn global_saturation_with_healthy_unparked_peer() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, _fa) = handshaken(&r, IP, 1).await;
    let (b, fb) = handshaken(&r, IP2, 1).await;
    let routes = [Route(report(&r, &a).id()), Route(report(&r, &b).id())];
    let mut blocks = subscribed(&r, &[MessageType::Block], SubCap::for_kind(MessageType::Block));
    let owed = Block::dummy(1, Vec::new());
    let request = NetworkMessage::GetData(vec![Inventory::Block(owed.block_hash())]);
    let id = blocks.request(1, request, Priority::Blocks).expect("free");
    sent_on(&r, &b);
    let mut filler = filled(&r);
    let from = pops(&r, &b);
    fb.msg(NetworkMessage::Block(owed));
    let blocked = within(|| r.shared.ledger.is_blocked(routes[1].0)).await;
    assert!(blocked, "the used-up budget did not read-block the unparked peer");
    clock.ahead(3600);
    assert!(r.shared.ledger.hedge(&routes, &r.shared.costs).is_empty(), "hedged");
    assert_eq!(r.shared.ledger.expire(), Default::default(), "expired");
    assert_eq!(pops(&r, &b), from, "read while the budget was used up");

    assert!(ready(&mut filler).is_some());
    taken(&r, &b, from, 1).await;
    let (_, tag) = ready(&mut blocks).expect("delivered");
    assert_eq!(tag.map(|tag| (tag.id, tag.last)), Some((id, true)), "did not answer the request");
}

/// M24: a cancelled request's orphan on a connection parked for an hour neither expires nor gets
/// its peer blamed, and absorbs the late reply after the park. Router twin of
/// `cancel_orphan_across_long_park` (manager.rs:3575, ledger.rs:5395).
#[tokio::test(start_paused = true)]
async fn cancel_orphan_across_long_park() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, fa) = handshaken(&r, IP, 1).await;
    let mut headers =
        subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let id = headers.request(1, get_headers(), Priority::Headers).expect("free");
    sent_on(&r, &a);
    assert!(r.shared.ledger.cancel(id));
    let mut invs = parked(&r, &a, &fa, 2).await;
    clock.ahead(3600);
    assert_eq!(r.shared.ledger.expire(), Default::default(), "the orphan's silence is ours");

    while ready(&mut invs).is_some() {
        yielded(|| false).await;
    }
    let from = pops(&r, &a);
    fa.msg(NetworkMessage::Headers(Vec::new()));
    taken(&r, &a, from, 1).await;
    let (_, tag) = ready(&mut headers).expect("delivered");
    assert_eq!(tag, None);
    assert_eq!(book_of(&r, &a).in_flight_bytes(), 0, "the orphan did not absorb its reply");
    clock.ahead(2 * TIMEOUT.as_secs());
    assert_eq!(r.shared.ledger.expire(), Default::default());
    assert!(!a.disconnect_requested());
}

/// M24: a hedged block's primary send becomes an orphan on A, parked for an hour: it does not
/// expire while parked, and A's silence after the park counts. Router twin of
/// `hedge_orphan_across_long_park` (ledger.rs:5410).
#[tokio::test(start_paused = true)]
async fn hedge_orphan_across_long_park() {
    let clock = Arc::new(Shifted::default());
    let r = router_on(&ClientConfig::regtest(), clock.clone());
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, fb) = handshaken(&r, IP2, 1).await;
    let (id_a, id_b) = (report(&r, &a).id(), report(&r, &b).id());
    let mut blocks = subscribed(&r, &[MessageType::Block], SubCap::for_kind(MessageType::Block));
    let owed = Block::dummy(1, Vec::new());
    let request = NetworkMessage::GetData(vec![Inventory::Block(owed.block_hash())]);
    blocks.request(1, request, Priority::Blocks).expect("free");
    sent_on(&r, &a);
    clock.ahead(2);
    let mut hedges = r.shared.ledger.hedge(&[Route(id_a), Route(id_b)], &r.shared.costs);
    assert_eq!(hedges.len(), 1, "hedged once");
    let hedge = hedges.remove(0);
    assert_eq!(hedge.0, id_b);
    sent(&r, &b, hedge);
    let from = pops(&r, &b);
    fb.msg(NetworkMessage::Block(owed));
    taken(&r, &b, from, 1).await;
    assert!(ready(&mut blocks).and_then(|(_, tag)| tag).is_some_and(|tag| tag.last));

    let mut invs = parked(&r, &a, &fa, 2).await;
    clock.ahead(3600);
    assert_eq!(r.shared.ledger.expire(), Default::default());
    while ready(&mut invs).is_some() {
        yielded(|| false).await;
    }
    assert!(!r.shared.ledger.is_blocked(id_a), "still parked");
    clock.ahead(TIMEOUT.as_secs());
    assert_eq!(
        r.shared.ledger.expire().unanswered,
        HashSet::from([id_a]),
        "silence after the park counts"
    );
}

/// `count` headers from `first` on, the first a child of the zero hash `get_headers` names, and
/// their `headers2` message.
fn headers2(first: u32, count: u32) -> (Vec<Header>, NetworkMessage) {
    let mut headers: Vec<Header> = (first..first + count).map(Header::dummy).collect();
    headers[0].prev_blockhash = BlockHash::all_zeros();
    let mut state = CompressionState::default();
    let compressed = headers.iter().map(|header| state.compress(header)).collect();
    (headers, NetworkMessage::Headers2(Headers2Message::new(compressed)))
}

/// Neon r1 M-1: while A's `headers2` decompresses on the blocking pool, B's message is
/// delivered and nothing more is taken from A; then A's headers reach the subscriber before A's
/// next message.
#[tokio::test(start_paused = true)]
async fn headers2_decompression_leaves_other_connections_draining() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, fb) = handshaken(&r, IP2, 1).await;
    let kinds = [MessageType::Headers, MessageType::Inv];
    let mut sub = subscribed(&r, &kinds, SubCap::for_kind(MessageType::Headers));
    let (headers, msg) = headers2(1, 3);
    let gate = r.shared.hooks.headers2.lock().await;
    let (from_a, from_b) = (pops(&r, &a), pops(&r, &b));
    fa.msg(msg);
    fa.msg(inv(1));
    fb.msg(inv(2));
    yielded(|| pops(&r, &b) > from_b && pops(&r, &a) > from_a + 1).await;
    assert_eq!(pops(&r, &b), from_b + 1, "B waited for A's decompression");
    assert_eq!(pops(&r, &a), from_a + 1, "A was read while its headers2 was pending");
    let first = ready(&mut sub).map(|(msg, _)| (**msg).clone());
    assert_eq!(first, Some(inv(2)), "B's inv was not delivered first");
    assert!(ready(&mut sub).is_none(), "A's messages were delivered while pending");

    drop(gate);
    taken(&r, &a, from_a, 3).await;
    let (msg, _) = ready(&mut sub).expect("A's headers");
    assert_eq!(**msg, NetworkMessage::Headers(headers.clone()), "A's headers were not next");
    assert_eq!(msg.header_hashes().map(|hashes| hashes.len()), Some(headers.len()));
    assert_eq!(ready(&mut sub).map(|(msg, _)| (**msg).clone()), Some(inv(1)));
}

/// Neon r1 m-3: two `headers2` batches on one connection are each decompressed on their own,
/// the first settling an untracked `getheaders2` record and the second a tracked request's.
#[tokio::test(start_paused = true)]
async fn headers2_batches_settle_their_records() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let mut sub = subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let book = book_of(&r, &peer);
    let locator = GetHeadersMessage::new(vec![BlockHash::all_zeros()], BlockHash::all_zeros());
    book.charge_untracked(&NetworkMessage::GetHeaders2(locator));
    let from = pops(&r, &peer);
    let (first, msg) = headers2(1, 3);
    far.msg(msg);
    taken(&r, &peer, from, 2).await;
    assert_eq!((book.settled(), book.in_flight_bytes()), (1, 0), "untracked record not settled");

    let id = sub.request(1, get_headers(), Priority::Headers).expect("free");
    sent_on(&r, &peer);
    let (second, msg) = headers2(10, 2);
    far.msg(msg);
    taken(&r, &peer, from + 2, 2).await;
    assert_eq!((book.settled(), book.in_flight_bytes()), (2, 0), "tracked record not settled");
    assert!(r.shared.ledger.request_answered(id));
    for batch in [first, second] {
        let (msg, _) = ready(&mut sub).expect("delivered");
        let hashes: Vec<BlockHash> = batch.iter().map(Header::block_hash).collect();
        assert_eq!(**msg, NetworkMessage::Headers(batch));
        assert_eq!(msg.header_hashes(), Some(hashes));
    }
}

/// Neon r1 m-3: a filters reply charges each filter's wire size, its frame header included, as
/// the legacy arms do: `add_bytes` before the stop filter and `settle_id` on it, which the
/// response costs then learn from.
#[tokio::test(start_paused = true)]
async fn filters_reply_charged_by_wire_size() {
    let r = router();
    let (peer, far) = handshaken(&r, IP, 1).await;
    let filters = subscribed(&r, &[MessageType::CFilter], SubCap::for_kind(MessageType::CFilter));
    range(&filters, 0, 1);
    sent_on(&r, &peer);
    let wire = |height| {
        serialize(&RawNetworkMessage {
            magic: 0,
            payload: filter(height),
        })
        .len() as u64
    };
    let from = pops(&r, &peer);
    for height in [0, 1] {
        far.msg(filter(height));
    }
    taken(&r, &peer, from, 2).await;

    let request = NetworkMessage::GetCFilters(GetCFilters {
        filter_type: 0,
        start_height: 0,
        stop_hash: BlockHash::dummy(1),
    });
    let expected = Arc::new(ResponseCosts::new());
    let reference = CostLedger::new(expected.clone());
    let (_, charge) = reference.charge_tracked(&request)[0];
    reference.add_bytes(charge, wire(0));
    reference.settle_id(charge, wire(1));
    assert_ne!(expected.cost(&request), ResponseCosts::new().cost(&request));
    assert_eq!(r.shared.costs.cost(&request), expected.cost(&request));
    assert_eq!(book_of(&r, &peer).in_flight_bytes(), 0);
}

/// Neon r1 m-2: a pass whose last message uses up the hub's budget read-blocks every connection
/// before it ends, so B, popped earlier in that pass, does not wait for the timer to be blocked.
#[tokio::test(start_paused = true)]
async fn budget_used_up_by_a_pass_last_message_blocks_at_once() {
    let r = router();
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let (a, fa) = handshaken(&r, IP, 1).await;
    let _invs = subscribed(&r, &[MessageType::Inv], SubCap::for_kind(MessageType::Inv));
    let room = InboundMessage::new(inv(1)).retained_bytes().expect("hub-eligible");
    let _locks = subscribed(&r, &[MessageType::ChainLock], SubCap::from(NonZeroUsize::MIN));
    let filler = Arc::new(InboundMessage::new(inv(100)));
    let mock = PeerRef::mock(SocketAddr::from(([9, 9, 9, 9], 1)), 999);
    let offer = r.shared.hub.offer(mock, MessageType::ChainLock, filler, HUB_BYTES - room, None);
    assert_eq!(offer.ok(), Some(Offer::Delivered));
    assert!(r.shared.hub.may_poll());
    let (carrier, from, start) = (report(&r, &b).id(), pops(&r, &a), tokio::time::Instant::now());
    fa.msg(inv(1));
    yielded(|| pops(&r, &a) > from && r.shared.ledger.is_blocked(carrier)).await;
    assert_eq!(pops(&r, &a), from + 1);
    assert!(!r.shared.hub.may_poll(), "A's inv did not use up the budget");
    assert!(r.shared.ledger.is_blocked(carrier), "the pass ended with B unblocked");
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// Neon r1 m-3: a delivery that parks while `finalize` closes its connection is closed in the
/// hub, so it never resumes the connection, and leaves the connection unblocked in the ledger,
/// which `finalize` already resolved.
#[tokio::test(start_paused = true)]
async fn parked_delivery_on_a_closing_connection_closes_in_the_hub() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let id = report(&r, &a).id();
    let mut invs = subscribed(&r, &[MessageType::Inv], SubCap::from(NonZeroUsize::MIN));
    let from = pops(&r, &a);
    fa.msg(inv(1));
    taken(&r, &a, from, 1).await;
    let mut closing = Some((Arc::downgrade(&r.shared), r.core.clone(), a.clone()));
    *r.shared.hooks.offer.lock() = Box::new(move || {
        if let Some((shared, core, peer)) = closing.take() {
            shared.upgrade().expect("live").finalize(&core, &peer);
        }
    });
    fa.msg(inv(2));
    taken(&r, &a, from + 1, 1).await;
    assert!(r.peer_ref(&a).is_none(), "finalize did not run");
    assert!(!r.shared.ledger.is_blocked(id), "the closing connection was read-blocked");

    assert_eq!(ready(&mut invs).map(|(msg, _)| (**msg).clone()), Some(inv(1)));
    assert!(r.shared.hub.resumed().is_empty(), "the closed delivery resumed its connection");
    assert_eq!(ready(&mut invs).map(|(msg, _)| (**msg).clone()), Some(inv(2)));
}

/// Opus r1 n-4: a `headers2` task that fails closes its connection with an error log and no
/// penalty, as the legacy reader does (peer.rs:857-864); nothing is delivered for it.
#[tokio::test(start_paused = true)]
async fn failed_headers2_task_closes_only_its_connection() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let (b, _fb) = handshaken(&r, IP2, 1).await;
    let mut sub = subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    *r.shared.hooks.headers2.lock().await = true;
    fa.msg(headers2(1, 3).1);
    assert!(within(|| a.disconnect_requested()).await, "the failed task left A open");
    assert!(!discouraged(&r, IP), "a failed task discouraged A");
    assert!(!b.disconnect_requested());
    assert!(ready(&mut sub).is_none());
}

/// Opus r1 m-1: a connection that closes while its `headers2` decompression is pending drops
/// the result: nothing is delivered for it, the block it had in the ledger goes with it (Opus r2
/// n-2), and the router's shared state frees once the router drops.
#[tokio::test(start_paused = true)]
async fn pending_headers2_of_a_closed_connection_is_dropped() {
    let r = router();
    let (a, fa) = handshaken(&r, IP, 1).await;
    let id = report(&r, &a).id();
    let mut sub = subscribed(&r, &[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let idle = Arc::strong_count(&r.shared);
    let gate = r.shared.hooks.headers2.lock().await;
    let from = pops(&r, &a);
    fa.msg(headers2(1, 3).1);
    yielded(|| pops(&r, &a) > from).await;
    assert_eq!(Arc::strong_count(&r.shared), idle + 1, "no decompression pending");
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    assert!(r.shared.ledger.is_blocked(id));
    r.shared.finalize(&r.core, &a);
    drop(gate);
    until(|| Arc::strong_count(&r.shared) == idle).await;
    assert!(!within(|| ready(&mut sub).is_some()).await, "the closed connection's headers came");
    assert!(!r.shared.ledger.is_blocked(id));

    let shared = Arc::downgrade(&r.shared);
    drop(r);
    until(|| shared.upgrade().is_none()).await;
    assert!(shared.upgrade().is_none(), "the router's shared state outlived it");
    drop(fa);
}

/// Opus r1 n-3: with mempool tracking off, the dropped-transaction line is logged once per
/// connection and the counter counts every transaction.
#[tokio::test(start_paused = true)]
async fn mempool_off_logs_once_per_connection_and_counts_each_tx() {
    let logs = LogLines::capture();
    let mut config = ClientConfig::regtest();
    config.enable_mempool_tracking = false;
    let r = router_with(&config);
    for (ip, txs) in [(IP, 3), (IP2, 2)] {
        let (peer, far) = handshaken(&r, ip, 1).await;
        let from = pops(&r, &peer);
        for _ in 0..txs {
            far.msg(NetworkMessage::Tx(Box::new(Transaction::dummy_empty())));
        }
        taken(&r, &peer, from, txs).await;
    }
    assert_eq!(counted(&r.shared.counts.mempool_off), 5, "not counted per transaction");
    let seen =
        logs.take().iter().filter(|line| line.contains("while mempool tracking is off")).count();
    assert_eq!(seen, 2, "not logged once per connection");
}

#[tokio::test(start_paused = true)]
async fn mempool_inv_for_dstx_and_asset_unlock_requests_the_right_getdata() {
    use crate::client::config::MempoolStrategy;
    use crate::sync::{BroadcastConfig, MempoolManager, SyncManager, SyncState};
    use crate::test_utils::test_asset_unlock_v2;
    use dashcore::network::constants::PROTOCOL_VERSION;
    use key_wallet_manager::test_utils::MockWallet;

    let mut config = ClientConfig::regtest();
    config.enable_mempool_tracking = true;
    let r = Arc::new(router_with(&config));
    let (peer, mut far) = handshaken(&r, IP, 1).await;
    let mut sub =
        r.subscribe(&[MessageType::Inv, MessageType::Tx], SubCap::for_kind(MessageType::Inv));
    let net: Arc<dyn NetworkManager> = r.clone();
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
    let peer_ref = report(&r, &peer);
    assert_eq!(peer_ref.protocol_version(), PROTOCOL_VERSION);
    manager
        .handle_network_event(&NetworkEvent::PeerConnected(peer_ref.addr()), &net)
        .await
        .unwrap();

    let dstx = Transaction::dummy_empty();
    let unlock = test_asset_unlock_v2(801, 500, 0x11);
    far.msg(NetworkMessage::Inv(vec![
        Inventory::Dstx(dstx.txid()),
        Inventory::AssetUnlock(unlock.instance_hash()),
    ]));
    let Inbound::Message {
        peer: from,
        msg,
        ..
    } = sub.recv().await.expect("inv")
    else {
        panic!("expected inv");
    };
    manager.handle_message(from, Arc::unwrap_or_clone(msg), &net).await.unwrap();

    assert!(within(|| far.count("getdata") == 1).await, "expected getdata for dstx and unlock");
    let items: Vec<Inventory> = deserialize(&far.last("getdata").unwrap()).unwrap();
    assert_eq!(
        items,
        vec![Inventory::Transaction(dstx.txid()), Inventory::AssetUnlock(unlock.instance_hash())]
    );
    let book = book_of(&r, &peer);
    assert!(book.in_flight_bytes() > 0);

    far.msg(NetworkMessage::Tx(Box::new(dstx.clone())));
    far.msg(NetworkMessage::Tx(Box::new(unlock.clone())));
    for _ in 0..2 {
        let Inbound::Message {
            peer: from,
            msg,
            ..
        } = sub.recv().await.expect("tx")
        else {
            panic!("expected tx");
        };
        manager.handle_message(from, Arc::unwrap_or_clone(msg), &net).await.unwrap();
    }
    assert_eq!(book.in_flight_bytes(), 0);
    assert_eq!(
        *wallet.read().await.processed_transactions().lock().await,
        vec![dstx.txid(), unlock.txid()]
    );
}

#[tokio::test(start_paused = true)]
async fn handshake_at_70240_captures_negotiated_protocol_version() {
    let r = router();
    let (peer, sock) = ordinary(&r, IP);
    let far = Far::new(&r, sock);
    let mut payload = version_payload(&r, 1);
    payload[..4].copy_from_slice(&70240i32.to_le_bytes());
    far.send("version", &payload);
    far.send("verack", &[]);
    until(|| peer.successfully_connected()).await;

    let refs = r.connected_peer_refs().await;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].protocol_version(), 70240);
}
