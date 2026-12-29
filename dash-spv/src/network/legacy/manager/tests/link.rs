//! The peer set and the byte caps against peers on loopback: who joins, who is swapped out or
//! kicked, and what a stall of our own link changes.

use super::*;
use crate::network::legacy::peer::build_version;
use crate::network::limiter::ByteLimiter;
use crate::network::limits::WRITE_TIMEOUT;
use crate::network::RequestKey;
use dashcore::network::address::{AddrV2Message, Address};
use dashcore::network::message::RawNetworkMessageCodec;
use dashcore::{Block, Header};
use futures::poll;
use std::sync::atomic::AtomicUsize;
use std::time::{SystemTime, UNIX_EPOCH};
use test_case::test_case;
use tokio::net::{TcpListener, TcpStream};
use tokio::pin;
use tokio_util::codec::FramedRead;

/// A subscription whose filter batches and blocks go through the ledger.
async fn requesting(net: &PeerNetworkManager) -> Subscription {
    subscribed(net, &[MessageType::CFilter, MessageType::Block]).await
}

/// Requests the batch of the one filter at `start`, whose block is `BlockHash::dummy(9)`.
fn want_filters(sub: &Subscription, start: u32) -> RequestKey {
    want_batch(sub, start, 1)
}

fn want_batch(sub: &Subscription, start: u32, filters: u32) -> RequestKey {
    let NetworkMessage::GetCFilters(request) = get_cfilters(start) else {
        unreachable!("a filter request");
    };
    sub.request_filters(request, filters).expect("a credit is free");
    RequestKey::CFilters(start)
}

fn want_block(sub: &Subscription, height: u32, hash: BlockHash) -> RequestKey {
    let msg = NetworkMessage::GetData(vec![Inventory::Block(hash)]);
    sub.request(height, msg, Priority::Blocks).expect("a credit is free");
    RequestKey::Block(hash)
}

/// Reports a connection at `addr` that is gone, as a manager does for a bad reply. These nodes
/// are on loopback, which `PeerRef::legacy` would exempt from the ban.
async fn ban_peer(net: &PeerNetworkManager, addr: SocketAddr) {
    let id = PeerId::for_test(addr, u64::MAX);
    let report = PeerRef {
        addr,
        conn: id.key(),
        protocol_version: PROTOCOL_VERSION,
        handle: PeerRefInner::Legacy {
            id,
            manual: false,
            local: false,
        },
    };
    net.state.misbehaving(&report, Misbehaviour::InvalidBlock).await;
}

/// Connects a peer with a silent far end.
async fn admit(net: &PeerNetworkManager, peer: ConnectedPeer) {
    let session = net.session.lock().await.clone();
    let max_peers = net.state.max_peers;
    let admitted =
        net.state.connected.admit(peer, &session, &net.state.bans, max_peers, None).await;
    assert!(matches!(admitted, Admission::Joined));
}

/// Advances the clock `secs` seconds while peer `id` receives a whole `ping` each second
/// through its far end `far`.
async fn advance_receiving(
    net: &PeerNetworkManager,
    id: PeerId,
    far: &mut OwnedWriteHalf,
    secs: u64,
) {
    let ping = serialize(&RawNetworkMessage {
        magic: Network::Regtest.magic(),
        payload: NetworkMessage::Ping(1),
    });
    for _ in 0..secs {
        time::advance(TIMEOUT_CHECK).await;
        deliver(net, id, far, &ping).await;
        settle().await;
    }
}

/// Writes `bytes` to the far end `far` of peer `id` and waits until the peer's reader
/// counted them. Socket readiness does not follow the paused clock, so a tick could
/// otherwise miss bytes already written. A kicked peer's closed socket is skipped.
async fn deliver(net: &PeerNetworkManager, id: PeerId, far: &mut OwnedWriteHalf, bytes: &[u8]) {
    let read = || async {
        net.state.connected.read().await.iter().find(|p| p.id() == id).map(|p| p.bytes_read())
    };
    let Some(before) = read().await else {
        return;
    };
    if far.write_all(bytes).await.is_err() {
        return;
    }
    let target = before + bytes.len() as u64;
    for _ in 0..100_000 {
        match read().await {
            Some(read) if read < target => task::yield_now().await,
            _ => return,
        }
    }
    panic!("the reader of {id:?} never counted {} bytes", bytes.len());
}

/// Advances the clock by `step` until `done`, at most `steps` times.
async fn yield_until_after(step: Duration, steps: u32, done: impl Fn() -> bool) {
    for _ in 0..steps {
        if done() {
            return;
        }
        time::advance(step).await;
        settle().await;
    }
    assert!(done(), "not within {:?}", step * steps);
}

/// Advances the clock `secs` seconds in flow controller ticks, nobody receiving.
async fn advance_silent(secs: u64) {
    for _ in 0..secs * 4 {
        time::advance(FLOW_TICK).await;
        settle().await;
    }
}

/// Rates of peers of which the second is slow next to the first.
const FAST: usize = 128 << 10;
const SLOW: usize = 16 << 10;

/// A connected peer that receives a run of framed `cfilter`s at its own rate.
struct Feeder {
    id: PeerId,
    handle: PeerHandle,
    far: OwnedWriteHalf,
    rate: u64,
    sent: usize,
}

impl Feeder {
    /// Delivers what the peer receives in one [`FLOW_TICK`].
    async fn tick(&mut self, net: &PeerNetworkManager, frame: &[u8]) {
        let mut due = (self.rate as f64 * FLOW_TICK.as_secs_f64()) as usize;
        while due > 0 {
            let at = self.sent % frame.len();
            let piece = &frame[at..frame.len().min(at + due)];
            deliver(net, self.id, &mut self.far, piece).await;
            self.sent += piece.len();
            due -= piece.len();
        }
    }
}

/// A `cfilter` with `bytes` of filter. Its block hash is not the stop hash of
/// [`get_cfilters`], so it settles no charge and the peers' work stays in flight.
fn filter_of(bytes: usize) -> NetworkMessage {
    NetworkMessage::CFilter(CFilter {
        filter_type: 0,
        block_hash: BlockHash::dummy(1),
        filter: vec![0; bytes],
    })
}

/// Connects peer `n + 1` for each of `rates` and feeds it `rates[n]` bytes/s until the
/// flow controller has measured how fast every peer serves.
async fn measured_peers(net: &PeerNetworkManager, rates: &[u64]) -> Vec<Feeder> {
    let session = net.session.lock().await.clone();
    let mut feeders = Vec::new();
    for (n, &rate) in rates.iter().enumerate() {
        let id = conn(n as u8 + 1, 0);
        let (peer, far) = ConnectedPeer::for_test_reading(id, net.state.clone()).await;
        let handle = peer.handle();
        let admitted = net
            .state
            .connected
            .admit(peer, &session, &net.state.bans, net.state.max_peers, None)
            .await;
        assert!(matches!(admitted, Admission::Joined));
        feeders.push(Feeder {
            id,
            handle,
            far,
            rate,
            sent: 0,
        });
    }
    feed(net, &mut feeders, SERVING_SAMPLE_TICKS * 2, |cap| cap).await;
    let measured = net.state.connected.read().await.iter().all(|p| p.serving_rate() > 0);
    assert!(measured, "every peer has a serving rate");
    feeders
}

/// Feeds every peer at its rate for `ticks` flow controller ticks, sending requests while
/// it has less than `work(cap)` in flight. Bulk download keeps it at its cap.
async fn feed(
    net: &PeerNetworkManager,
    feeders: &mut [Feeder],
    ticks: u32,
    work: impl Fn(u64) -> u64,
) {
    let frame = serialize(&RawNetworkMessage {
        magic: Network::Regtest.magic(),
        payload: filter_of(32 * 1024),
    });
    for _ in 0..ticks {
        for feeder in feeders.iter() {
            while feeder.handle.in_flight_bytes() < work(feeder.handle.cap()) {
                let _ = feeder.handle.send(&get_cfilters(0)).await;
            }
        }
        time::advance(FLOW_TICK).await;
        for feeder in feeders.iter_mut() {
            feeder.tick(net, &frame).await;
        }
        settle().await;
    }
}

/// The peers' serving rates, by connection.
async fn serving_rates(net: &PeerNetworkManager) -> Vec<u64> {
    net.state.connected.read().await.iter().map(ConnectedPeer::serving_rate).collect()
}

/// A peer on loopback that answers each version handshake once `go` is notified, then
/// answers pings until the client closes the connection.
#[derive(Clone)]
struct HandshakingPeer {
    addr: SocketAddr,
    go: Arc<Notify>,
    /// How many connections the client opened to it.
    accepted: Arc<AtomicUsize>,
    /// How many pings it received after a handshake.
    pinged: Arc<AtomicUsize>,
    /// How many of its connections the client closed.
    closed: Arc<AtomicUsize>,
    /// Whether it sends neither filters nor pongs for now.
    silent: Arc<AtomicBool>,
    network: Network,
}

impl HandshakingPeer {
    async fn listen() -> Self {
        Self::serving(
            ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM,
            true,
        )
        .await
    }

    /// Like [`HandshakingPeer::listen`], advertising `services` and answering pings only
    /// if `pongs`.
    async fn serving(services: ServiceFlags, pongs: bool) -> Self {
        Self::answering(services, pongs.then_some(Duration::ZERO), 0, Network::Regtest).await
    }

    /// One peer for each of `rates`, serving filters at that many bytes/s.
    async fn filtering(rates: &[usize]) -> Vec<Self> {
        let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
        let mut peers = Vec::new();
        for &rate in rates {
            peers.push(
                Self::answering(services, Some(Duration::ZERO), rate, Network::Regtest).await,
            );
        }
        peers
    }

    /// Like [`HandshakingPeer::serving`] on `network`, answering each ping after `pong_delay`,
    /// or never without one, and, once asked for filters, sending `rate` bytes/s of them.
    async fn answering(
        services: ServiceFlags,
        pong_delay: Option<Duration>,
        rate: usize,
        network: Network,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let peer = HandshakingPeer {
            addr: listener.local_addr().expect("bound address"),
            go: Arc::new(Notify::new()),
            accepted: Arc::new(AtomicUsize::new(0)),
            pinged: Arc::new(AtomicUsize::new(0)),
            closed: Arc::new(AtomicUsize::new(0)),
            silent: Arc::new(AtomicBool::new(false)),
            network,
        };
        let shared = peer.clone();
        tokio::spawn(async move {
            while let Ok((stream, client)) = listener.accept().await {
                shared.accepted.fetch_add(1, Ordering::SeqCst);
                answer_handshake(stream, client, &shared, services, pong_delay, rate).await;
                shared.closed.fetch_add(1, Ordering::SeqCst);
            }
        });
        peer
    }
}

/// Answers the version handshake of `client` on `stream` once `peer.go` is notified, then
/// its pings after `pong_delay` and its filter requests at `rate` unless `peer.silent`.
async fn answer_handshake(
    stream: TcpStream,
    client: SocketAddr,
    peer: &HandshakingPeer,
    services: ServiceFlags,
    pong_delay: Option<Duration>,
    rate: usize,
) {
    stream.set_nodelay(true).expect("loopback nodelay");
    let (read, mut write) = stream.into_split();
    let mut frames = FramedRead::new(read, RawNetworkMessageCodec);
    let framed = |payload| {
        serialize(&RawNetworkMessage {
            magic: peer.network.magic(),
            payload,
        })
    };
    while let Some(Ok(raw)) = frames.next().await {
        if matches!(raw.payload, NetworkMessage::Version(_)) {
            break;
        }
    }
    peer.go.notified().await;
    let mut version = build_version(client, "handshaking");
    version.services = services;
    let mut hello = framed(NetworkMessage::Version(version));
    hello.extend(framed(NetworkMessage::Verack));
    let _ = write.write_all(&hello).await;
    let filters = framed(filter_of(rate / 4));
    let mut asked = false;
    let mut ticker = time::interval(FLOW_TICK);
    loop {
        tokio::select! {
            _ = ticker.tick(), if asked && rate > 0 => {
                if peer.silent.load(Ordering::SeqCst) {
                    continue;
                }
                let _ = write.write_all(&filters).await;
            }
            frame = frames.next() => match frame.and_then(Result::ok).map(|raw| raw.payload) {
                Some(NetworkMessage::Ping(nonce)) => {
                    peer.pinged.fetch_add(1, Ordering::SeqCst);
                    if peer.silent.load(Ordering::SeqCst) {
                        continue;
                    }
                    if let Some(delay) = pong_delay {
                        time::sleep(delay).await;
                        let _ = write.write_all(&framed(NetworkMessage::Pong(nonce))).await;
                    }
                }
                Some(NetworkMessage::GetCFilters(_)) => asked = true,
                Some(_) => {}
                None => break,
            },
        }
    }
}

/// A network that knows only `nodes`, learned from gossip.
async fn gossiped(nodes: &[&HandshakingPeer]) -> PeerNetworkManager {
    let config = ClientConfig::regtest().with_transport_preference(TransportPreference::V1Only);
    let net = PeerNetworkManager::new(&config).await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after epoch").as_secs();
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let addrs = nodes.iter().map(|node| (now as u32, Address::new(&node.addr, services)));
    assert!(net.dispatch_local(NetworkMessage::Addr(addrs.collect())));
    settle().await;
    net
}

/// Lets the spawned tasks run until `done`, with the clock standing still.
async fn yield_until(done: impl Fn() -> bool) {
    for _ in 0..100_000 {
        if done() {
            return;
        }
        task::yield_now().await;
    }
    panic!("the spawned tasks never got there");
}

/// A burst at 20 MB/s lifts a measured peer's cap far above the work it has in flight, then
/// it serves that backlog at 100 KB/s. Its published rate follows the slowdown while the cap
/// is still above the backlog, not only once the cap has decayed enough to bind it.
#[tokio::test(start_paused = true)]
async fn a_backlogged_peer_is_measured_below_its_cap() {
    let net = broker().await;
    let mut feeders = measured_peers(&net, &[1 << 20]).await;
    feeders[0].rate = 20_000_000;
    feed(&net, &mut feeders, 2, |_| 0).await;
    let before = serving_rates(&net).await[0];

    feeders[0].rate = 100_000;
    for _ in 0..SERVING_SAMPLE_TICKS {
        if serving_rates(&net).await[0] != before {
            break;
        }
        feed(&net, &mut feeders, 1, |_| 0).await;
    }
    let (cap, in_flight) = (feeders[0].handle.cap(), feeders[0].handle.in_flight_bytes());
    assert!(serving_rates(&net).await[0] < before, "the rate never followed the slowdown");
    assert!(cap > in_flight, "measured only once bound: cap {cap}, in flight {in_flight}");
}

/// A node that cannot serve compact filters is banned on the spot, not only backed
/// off like a failed dial, so it does not take a candidate slot round after round.
#[tokio::test]
async fn a_node_lacking_required_services_is_banned() {
    let node = HandshakingPeer::serving(ServiceFlags::NETWORK | ServiceFlags::BLOOM, true).await;
    node.go.notify_one();
    let config = ClientConfig::regtest().with_transport_preference(TransportPreference::V1Only);
    let net = PeerNetworkManager::new(&config).await;

    let dialed = DisconnectedPeer::new(node.addr, Network::Regtest)
        .connect(net.state.clone(), CancellationToken::new())
        .await;

    assert!(dialed.is_err());
    assert!(net.state.bans.banned().await.contains(&node.addr));
}

/// A node below the last checkpoint cannot serve the checkpoint segments, so it is banned.
/// `build_version` reports height 0.
#[tokio::test]
async fn a_node_below_the_last_checkpoint_is_banned() {
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let node =
        HandshakingPeer::answering(services, Some(Duration::ZERO), 0, Network::Testnet).await;
    node.go.notify_one();
    let config = ClientConfig::testnet().with_transport_preference(TransportPreference::V1Only);
    let net = PeerNetworkManager::new(&config).await;

    let dialed = DisconnectedPeer::new(node.addr, Network::Testnet)
        .connect(net.state.clone(), CancellationToken::new())
        .await;

    assert!(dialed.is_err());
    assert!(net.state.bans.banned().await.contains(&node.addr));
}

/// The supervisor's candidates leave out the live peers and the banned ones before
/// sampling, so the one address left is picked every round.
#[tokio::test(start_paused = true)]
async fn candidates_skip_live_and_banned_peers() {
    let addrs: Vec<SocketAddr> = (1..=10).map(test_socket_address).collect();
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    for addr in &addrs {
        config.add_peer(*addr);
    }
    let net = PeerNetworkManager::new(&config).await;
    let session = net.session.lock().await.clone();
    let live = ConnectedPeer::for_test(conn(1, 0)).await;
    let admitted =
        net.state.connected.admit(live, &session, &net.state.bans, net.state.max_peers, None).await;
    assert!(matches!(admitted, Admission::Joined));
    // Configured peers are only ever backed off after a failed dial.
    for addr in &addrs[1..9] {
        net.state.bans.ban(*addr, Ban::DialFailed).await;
    }
    let supervisor = Supervisor::new(net.state.clone(), CancellationToken::new());

    for _ in 0..20 {
        let picked: Vec<SocketAddr> =
            supervisor.next_candidates(3, false).await.iter().map(|p| p.addr()).collect();
        assert_eq!(picked, [addrs[9]]);
    }
}

/// A peer banned while its dial is in flight is closed after the handshake instead of
/// joining the set.
#[tokio::test(start_paused = true)]
async fn a_peer_banned_during_its_dial_never_joins() {
    let node = HandshakingPeer::listen().await;
    let net = gossiped(&[&node]).await;

    net.start().await;
    yield_until(|| node.accepted.load(Ordering::SeqCst) > 0).await;
    ban_peer(&net, node.addr).await;
    node.go.notify_one();

    yield_until(|| node.closed.load(Ordering::SeqCst) > 0).await;
    assert_eq!(net.connected_count().await, 0);
}

/// A ban recorded after the round's last ban check, while the report finds the set
/// without the peer, still keeps the peer out.
#[tokio::test(start_paused = true)]
async fn a_peer_banned_just_before_its_admission_never_joins() {
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let node = HandshakingPeer::serving(services, false).await;
    let net = gossiped(&[&node]).await;

    net.start().await;
    node.go.notify_one();
    yield_until(|| node.pinged.load(Ordering::SeqCst) > 0).await;
    // Holding the set stops the round at its last resort, past the leftover ban check.
    let held = net.state.connected.read().await;
    time::advance(Duration::from_secs(5)).await;
    settle().await;
    let ban = ban_peer(&net, node.addr);
    pin!(ban);
    assert!(poll!(&mut ban).is_pending(), "the ban did not wait for the set");
    drop(held);
    ban.await;

    yield_until(|| node.closed.load(Ordering::SeqCst) > 0).await;
    assert_eq!(net.connected_count().await, 0);
}

/// A peer held back for the last resort is closed instead of admitted when its address is
/// banned while the round waits on a slower dial.
#[tokio::test(start_paused = true)]
async fn a_last_resort_peer_banned_while_waiting_never_joins() {
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let banned = HandshakingPeer::serving(services, false).await;
    let other = HandshakingPeer::serving(services, false).await;
    let net = gossiped(&[&banned, &other]).await;

    // An unanswered latency ping holds a peer back as a last resort once it times out
    // after five seconds. The other peer's ping goes out a second later.
    net.start().await;
    banned.go.notify_one();
    yield_until(|| banned.pinged.load(Ordering::SeqCst) > 0).await;
    time::advance(Duration::from_secs(1)).await;
    other.go.notify_one();
    yield_until(|| other.pinged.load(Ordering::SeqCst) > 0).await;
    time::advance(Duration::from_secs(4)).await;
    settle().await;
    ban_peer(&net, banned.addr).await;
    time::advance(Duration::from_secs(1)).await;

    yield_until(|| banned.closed.load(Ordering::SeqCst) > 0).await;
    let joined: Vec<_> = net.state.connected.read().await.iter().map(|p| p.addr()).collect();
    assert_eq!(joined, [other.addr]);
}

/// Gossiped addresses whose service bits lack what the client needs are not learned.
#[test_case(false; "addr")]
#[test_case(true; "addrv2")]
#[tokio::test(start_paused = true)]
async fn gossip_without_required_services_is_not_learned(v2: bool) {
    let net = PeerNetworkManager::new(&ClientConfig::regtest()).await;
    let full = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let partial = ServiceFlags::NETWORK | ServiceFlags::BLOOM;
    let serves = SocketAddr::from(([62, 60, 244, 174], 19999));
    let lacks = SocketAddr::from(([46, 224, 41, 173], 19999));
    let addr = if v2 {
        NetworkMessage::AddrV2(vec![
            AddrV2Message::new(serves, full),
            AddrV2Message::new(lacks, partial),
        ])
    } else {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after epoch").as_secs();
        NetworkMessage::Addr(vec![
            (now as u32, Address::new(&serves, full)),
            (now as u32, Address::new(&lacks, partial)),
        ])
    };
    inject(&net, conn(1, 0), addr);
    settle().await;

    let known = net.state.discoverer.lock().await.get(10, &HashSet::new(), false, u32::MAX).await;
    let known: Vec<SocketAddr> = known.iter().map(|p| p.addr()).collect();
    assert_eq!(known, [serves]);
}

/// A started manager with `slots` slots and the configured `nodes`, and its events.
async fn started(
    nodes: &[HandshakingPeer],
    slots: usize,
) -> (PeerNetworkManager, broadcast::Receiver<NetworkEvent>) {
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    config.peers = nodes.iter().map(|node| node.addr).collect();
    config.max_peers = slots as u32;
    config.transport_preference = TransportPreference::V1Only;
    let net = PeerNetworkManager::new(&config).await;
    let events = net.state.connected.subscribe();
    net.start().await;
    (net, events)
}

/// Runs a [`FLOW_TICK`] with work for every peer and handshakes answered by `nodes`.
/// Returns the peers swapped in it, the one that left first.
async fn work(
    net: &PeerNetworkManager,
    events: &mut broadcast::Receiver<NetworkEvent>,
    nodes: &[HandshakingPeer],
) -> Option<(SocketAddr, SocketAddr)> {
    nodes.iter().for_each(|node| node.go.notify_one());
    let handles: Vec<_> =
        net.state.connected.read().await.iter().map(|peer| peer.handle()).collect();
    for handle in &handles {
        while !handle.is_closed() && handle.in_flight_bytes() < handle.cap() {
            let _ = handle.send(&get_cfilters(0)).await;
        }
    }
    time::advance(FLOW_TICK).await;
    // The nodes answer over real sockets.
    for _ in 0..100 {
        task::yield_now().await;
    }
    let mut left = None;
    while let Ok(event) = events.try_recv() {
        // Only a swap announces an arrival right after a departure.
        match (event, left.take()) {
            (NetworkEvent::PeerDisconnected(addr), _) => left = Some(addr),
            (NetworkEvent::PeerConnected(addr), Some(old)) => return Some((old, addr)),
            _ => {}
        }
    }
    None
}

/// Runs with handshakes answered by `nodes` until a connected peer is slow.
async fn until_one_is_slow(
    net: &PeerNetworkManager,
    events: &mut broadcast::Receiver<NetworkEvent>,
    nodes: &[HandshakingPeer],
) {
    let end = Instant::now() + SWAP_COOLDOWN;
    while underserving_peer(&net.state.connected.read().await, &net.state.inbound).is_none() {
        assert!(Instant::now() < end, "nobody is slow");
        assert_eq!(work(net, events, nodes).await, None);
    }
}

/// Silences `nodes` until the link looks stalled.
async fn stall(
    net: &PeerNetworkManager,
    events: &mut broadcast::Receiver<NetworkEvent>,
    nodes: &[HandshakingPeer],
) {
    nodes.iter().for_each(|node| node.silent.store(true, Ordering::SeqCst));
    let end = Instant::now() + REQUEST_TIMEOUT / 4;
    while !net.state.link_looks_stalled() && Instant::now() < end {
        work(net, events, &[]).await;
    }
    assert!(net.state.link_looks_stalled());
}

fn resume(nodes: &[HandshakingPeer]) {
    nodes.iter().for_each(|node| node.silent.store(false, Ordering::SeqCst));
}

/// The nodes that answer handshakes. The ones past the first set are spares and answer
/// once the set is full.
async fn answering<'a>(
    net: &PeerNetworkManager,
    nodes: &'a [HandshakingPeer],
) -> &'a [HandshakingPeer] {
    let slots = net.state.max_peers;
    if net.state.connected.len().await < slots {
        &nodes[..slots]
    } else {
        nodes
    }
}

/// What happens between the two swaps of a test.
#[derive(PartialEq)]
enum Between {
    Nothing,
    /// The supervisor is woken all the time.
    Wakes,
    /// A fast peer leaves and its slot is filled again.
    Refill,
}

/// Two swaps are `gap` apart, or there is no second one. A slow peer flagged during the
/// cooldown goes at its end without a wake. A swapped out one is back only by a wake after
/// [`SWAP_BACK_AFTER`].
#[test_case(&[FAST, SLOW, SLOW], &[FAST, FAST], Between::Nothing, Some(SWAP_COOLDOWN); "a slow peer flagged during the cooldown goes after it")]
#[test_case(&[FAST, SLOW, SLOW], &[FAST, FAST], Between::Refill, Some(SWAP_COOLDOWN); "so it does after a refill during the cooldown")]
#[test_case(&[FAST, FAST, SLOW], &[SLOW], Between::Wakes, Some(SWAP_BACK_AFTER); "two slow peers do not take turns")]
#[test_case(&[FAST, FAST, SLOW], &[SLOW], Between::Nothing, None; "a round without a candidate waits for a wake")]
#[tokio::test(start_paused = true)]
async fn a_slow_peer_is_swapped_out_again_after(
    rates: &[usize],
    spares: &[usize],
    between: Between,
    gap: Option<Duration>,
) {
    let rates_of = [rates, spares].concat();
    let nodes = HandshakingPeer::filtering(&rates_of).await;
    let (net, mut events) = started(&nodes, rates.len()).await;
    let mut swaps = Vec::new();
    let end = Instant::now() + gap.unwrap_or(SWAP_BACK_AFTER) + SWAP_COOLDOWN * 2;
    while swaps.len() < 2 && Instant::now() < end {
        if between == Between::Wakes {
            net.state.peer_wake.notify_one();
        }
        if let Some((old, _)) = work(&net, &mut events, answering(&net, &nodes).await).await {
            let old = nodes.iter().position(|node| node.addr == old).expect("a node");
            assert_eq!(rates_of[old], SLOW, "node {old} left");
            swaps.push(Instant::now());
            if swaps.len() == 1 && between == Between::Refill {
                // Not at once: the second slow peer has to be flagged before the refill.
                for _ in 0..SWAP_COOLDOWN.as_secs() * 2 {
                    assert_eq!(work(&net, &mut events, &nodes).await, None);
                }
                let first = nodes[0].addr;
                let peers = net.state.connected.read().await;
                peers.iter().find(|p| p.addr() == first).expect("connected").close();
            }
        }
    }

    assert!(!swaps.is_empty(), "no swap");
    let after = swaps.get(1).map(|second| *second - swaps[0]);
    match gap {
        Some(gap) => {
            let in_time = after.is_some_and(|a| (gap..gap + SWAP_COOLDOWN).contains(&a));
            assert!(in_time, "after {after:?}");
        }
        None => assert_eq!(after, None),
    }
    assert_eq!(net.state.connected.len().await, rates.len());
}

/// A short set is filled without a wake, even after a round with every candidate backed off.
#[tokio::test(start_paused = true)]
async fn a_short_set_is_dialed_for_until_full() {
    let nodes = HandshakingPeer::filtering(&[FAST]).await;
    let (net, mut events) = started(&nodes, 1).await;
    // Long enough for two failed dials, the second of which backs off past the next round.
    let silent = Instant::now() + CONNECT_DEADLINE;
    let mut backed_off = false;
    while Instant::now() < silent {
        work(&net, &mut events, &[]).await;
        backed_off |= !net.state.bans.banned().await.is_empty();
    }
    assert!(backed_off, "no dial failed");

    let end = Instant::now() + SWAP_COOLDOWN;
    while net.state.connected.len().await == 0 && Instant::now() < end {
        work(&net, &mut events, &nodes).await;
    }
    assert_eq!(net.state.connected.len().await, 1, "the set stays short");
}

/// A peer found slow while the set is short is swapped out once the set is full.
#[tokio::test(start_paused = true)]
async fn a_peer_slow_in_a_short_set_is_swapped_out_once_full() {
    let nodes = HandshakingPeer::filtering(&[FAST, SLOW, FAST, FAST]).await;
    let (net, mut events) = started(&nodes, 3).await;
    let end = Instant::now() + SWAP_COOLDOWN;
    while Instant::now() < end {
        work(&net, &mut events, &nodes[..2]).await;
    }
    let slow = underserving_peer(&net.state.connected.read().await, &net.state.inbound)
        .map(|slow| slow.addr);
    assert_eq!(slow, Some(nodes[1].addr));
    assert_eq!(net.state.connected.len().await, 2);

    let mut swap = None;
    let end = Instant::now() + SWAP_COOLDOWN;
    while swap.is_none() && Instant::now() < end {
        swap = work(&net, &mut events, &nodes).await;
    }
    assert_eq!(swap.map(|(old, _)| old), slow, "the slow peer is kept");
}

/// A peer found slow during a fill is swapped out, although a departure in the same fill
/// merges with its wake.
#[tokio::test(start_paused = true)]
async fn a_peer_slow_during_a_fill_is_swapped_out_despite_a_departure() {
    let nodes = HandshakingPeer::filtering(&[FAST, SLOW, FAST, FAST]).await;
    let (net, mut events) = started(&nodes, 3).await;
    let close_third = || async {
        let third = |peer: &&ConnectedPeer| peer.addr() == nodes[2].addr;
        net.state.connected.read().await.iter().find(third).expect("connected").close();
        for node in &nodes[2..] {
            node.go.notified().now_or_never();
        }
    };
    // Shortly before the peers are measured. The spare answers the first fill only.
    let end = Instant::now() + FLOW_TICK * (SERVING_SAMPLE_TICKS - 8);
    while Instant::now() < end {
        work(&net, &mut events, answering(&net, &nodes).await).await;
    }
    close_third().await;
    let end = Instant::now() + SWAP_COOLDOWN;
    while underserving_peer(&net.state.connected.read().await, &net.state.inbound).is_none() {
        assert!(Instant::now() < end, "nobody is slow");
        work(&net, &mut events, &nodes[..3]).await;
    }
    close_third().await;
    // The dial of the spare fails and ends the fill, the third peer answers the next one.
    let end = Instant::now() + CONNECT_DEADLINE / 5;
    while Instant::now() < end {
        work(&net, &mut events, &[]).await;
    }
    let end = Instant::now() + REQUEST_TIMEOUT;
    while Instant::now() < end {
        work(&net, &mut events, &nodes).await;
    }
    let peers = net.state.connected.read().await;
    assert_eq!(peers.len(), 3);
    assert!(peers.iter().all(|peer| peer.addr() != nodes[1].addr), "the slow peer is kept");
}

/// What happens to a swap during a stall of our link.
enum InStall {
    /// The candidates answer, then a peer leaves and its slot is filled again.
    Refill,
    DialsFail,
    PongsMissing,
}

/// A swap that a stall of our link gets in the way of is made after it.
#[test_case(InStall::Refill; "a refill")]
#[test_case(InStall::DialsFail; "failed dials")]
#[test_case(InStall::PongsMissing; "missing pongs")]
#[tokio::test(start_paused = true)]
async fn a_swap_is_made_after_a_stall_with(in_stall: InStall) {
    let nodes = HandshakingPeer::filtering(&[FAST, FAST, SLOW, FAST, FAST]).await;
    let (net, mut events) = started(&nodes, 3).await;
    until_one_is_slow(&net, &mut events, &nodes[..3]).await;
    stall(&net, &mut events, &nodes[..3]).await;
    let (set, spares) = nodes.split_at(3);
    if matches!(in_stall, InStall::PongsMissing) {
        spares.iter().for_each(|node| node.silent.store(true, Ordering::SeqCst));
    }
    // Too short for a kick, and for dials that fail also too short for their backoff to end.
    let (answering, secs) = match in_stall {
        InStall::Refill => (spares, 3),
        InStall::DialsFail => (&set[..0], 5),
        InStall::PongsMissing => (spares, 8),
    };
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        assert_eq!(work(&net, &mut events, answering).await, None);
    }
    assert!(net.state.link_looks_stalled());
    if matches!(in_stall, InStall::Refill) {
        let fast = |peer: &&ConnectedPeer| peer.addr() == nodes[0].addr;
        net.state.connected.read().await.iter().find(fast).expect("connected").close();
        let end = Instant::now() + REQUEST_TIMEOUT / 5;
        let spare = |peer: &ConnectedPeer| spares.iter().any(|node| node.addr == peer.addr());
        while !net.state.connected.read().await.iter().any(spare) {
            assert!(Instant::now() < end, "no refill");
            work(&net, &mut events, &nodes).await;
        }
    }
    resume(&nodes);

    let mut swap = None;
    let end = Instant::now() + REQUEST_TIMEOUT;
    while swap.is_none() && Instant::now() < end {
        swap = work(&net, &mut events, &nodes).await;
    }
    assert_eq!(swap.map(|(old, _)| old), Some(nodes[2].addr), "the slow peer is kept");
    assert_eq!(net.state.connected.len().await, 3);
}

/// A swapped out peer is no replacement, but it still fills an empty slot.
#[tokio::test(start_paused = true)]
async fn a_swapped_out_peer_fills_an_empty_slot() {
    let nodes = HandshakingPeer::filtering(&[FAST, FAST, SLOW, FAST]).await;
    let (net, mut events) = started(&nodes, 3).await;
    let mut swapped_out = None;
    let end = Instant::now() + SWAP_COOLDOWN;
    while swapped_out.is_none() && Instant::now() < end {
        swapped_out = work(&net, &mut events, answering(&net, &nodes).await).await;
    }
    assert_eq!(swapped_out, Some((nodes[2].addr, nodes[3].addr)));

    // Only the swapped out peer answers the dials for the slot. The peer that leaves may
    // have a notification left, which would let it answer too.
    nodes[0].go.notified().now_or_never();
    let slot = |peer: &&ConnectedPeer| peer.addr() == nodes[0].addr;
    net.state.connected.read().await.iter().find(slot).expect("connected").close();
    let filled = |peer: &ConnectedPeer| peer.addr() == nodes[2].addr;
    let end = Instant::now() + SWAP_COOLDOWN;
    while !net.state.connected.read().await.iter().any(filled) && Instant::now() < end {
        work(&net, &mut events, &nodes[2..3]).await;
    }
    assert!(net.state.connected.read().await.iter().any(filled), "another peer joined");
}

/// A slow peer whose only candidate answers pings too late to replace it is kept, and the
/// candidate is dialed for it once, whether our link stalls after that or during the dial.
/// Each fill of a slot dials it once too.
#[test_case(false; "before a stall")]
#[test_case(true; "during a stall")]
#[tokio::test(start_paused = true)]
async fn a_rejected_candidate_is_dialed_once_for_a_slow_peer(stalled: bool) {
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let pong_delay = Duration::from_millis(2 * BAD_LAG_FLOOR_MS as u64);
    let mut nodes = HandshakingPeer::filtering(&[FAST, FAST, SLOW]).await;
    nodes
        .push(HandshakingPeer::answering(services, Some(pong_delay), FAST, Network::Regtest).await);
    let (net, mut events) = started(&nodes, 3).await;

    // One dial is for the first fill, the other for the slow peer.
    let dials = || nodes[3].closed.load(Ordering::SeqCst);
    until_one_is_slow(&net, &mut events, &nodes).await;
    if stalled {
        stall(&net, &mut events, &nodes[..3]).await;
        let end = Instant::now() + pong_delay * 2;
        while Instant::now() < end {
            assert_eq!(work(&net, &mut events, &nodes[3..]).await, None);
        }
        assert!(net.state.link_looks_stalled());
        assert_eq!(dials(), 2, "not dialed in the stall");
        resume(&nodes);
    }
    let end = Instant::now() + SWAP_COOLDOWN * 3;
    while Instant::now() < end {
        assert_eq!(work(&net, &mut events, &nodes).await, None);
    }
    assert_eq!(dials(), 2);

    stall(&net, &mut events, &nodes).await;
    resume(&nodes);
    let end = Instant::now() + SWAP_COOLDOWN;
    while Instant::now() < end {
        assert_eq!(work(&net, &mut events, &nodes).await, None);
    }
    assert_eq!(dials(), 2, "dialed again after the stall");

    // The refill dials it, but the slow peer is no reason to dial it again after that.
    let fast = |peer: &&ConnectedPeer| peer.addr() != nodes[2].addr;
    net.state.connected.read().await.iter().find(fast).expect("a fast peer").close();
    let end = Instant::now() + SWAP_COOLDOWN;
    while Instant::now() < end {
        work(&net, &mut events, &nodes).await;
    }
    assert_eq!(net.state.connected.len().await, 3);
    assert_eq!(dials(), 3);
}

/// Candidates turned away for their ping do not keep an untried one from filling a slot.
#[tokio::test(start_paused = true)]
async fn rejected_candidates_do_not_hide_another() {
    let services = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
    let late = Duration::from_millis(2 * BAD_LAG_FLOOR_MS as u64);
    let mut nodes = HandshakingPeer::filtering(&[SLOW; 2]).await;
    for _ in 0..1 + DIAL_MARGIN {
        nodes.push(HandshakingPeer::answering(services, Some(late), SLOW, Network::Regtest).await);
    }
    nodes.extend(HandshakingPeer::filtering(&[SLOW]).await);
    let (net, mut events) = started(&nodes, 3).await;

    // The last node answers no handshake until the late ones have all been turned away.
    let rejected = |node: &HandshakingPeer| node.closed.load(Ordering::SeqCst) > 0;
    let end = Instant::now() + SWAP_COOLDOWN;
    while !nodes[2..5].iter().all(rejected) && Instant::now() < end {
        work(&net, &mut events, &nodes[..5]).await;
    }
    assert_eq!(net.state.connected.len().await, 2);
    assert!(nodes[2..5].iter().all(rejected));

    let end = Instant::now() + SWAP_COOLDOWN * 2;
    while net.state.connected.len().await < 3 && Instant::now() < end {
        work(&net, &mut events, &nodes).await;
    }
    let joined = net.state.connected.read().await.iter().any(|p| p.addr() == nodes[5].addr);
    assert!(joined, "the slot was not refilled by the candidate that answers in time");
}

enum Feed {
    Nothing,
    /// One more filter of the batch from this peer every second.
    Answers(u8),
    /// More bytes of one long message from this peer every second.
    Streams(u8),
    /// Small complete messages, such as pings, from this peer every second.
    Chatters(u8),
}

/// Peer 1 carries a request for `secs` seconds while idle peer 2 keeps receiving.
#[test_case(Feed::Nothing, 12, true; "a silent request")]
#[test_case(Feed::Answers(1), 20, false; "the carrier answering keeps it alive")]
#[test_case(Feed::Answers(2), 12, true; "another peer answering is not progress")]
#[test_case(Feed::Streams(1), 59, false; "the carrier streaming one long answer keeps it alive")]
#[test_case(Feed::Streams(1), 62, true; "the carrier streaming one answer past the bound stalls")]
#[test_case(Feed::Streams(2), 12, true; "another peer streaming is not progress")]
#[test_case(Feed::Chatters(1), 12, true; "the carrier sending only small messages stalls")]
#[tokio::test(start_paused = true)]
async fn the_timeout_monitor_requeues_stalled_requests(feed: Feed, secs: u64, stalls: bool) {
    let net = broker().await;
    let sub = requesting(&net).await;
    let mut far_ends = Vec::new();
    let mut key = None;
    for n in 1..=2 {
        let (_, far) = reading_peer(&net, conn(n, 0)).await;
        far_ends.push(far);
        if n == 1 {
            key = Some(want_batch(&sub, 0, 1000));
            settle().await;
        }
    }
    let key = key.expect("requested");
    assert_eq!(net.state.ledger.live_peer(&key), Some(conn(1, 0)));
    let framed = |payload| {
        serialize(&RawNetworkMessage {
            magic: Network::Regtest.magic(),
            payload,
        })
    };
    let long_answer = framed(NetworkMessage::CFilter(CFilter {
        filter_type: 0,
        block_hash: BlockHash::dummy(1),
        filter: vec![0; 100_000],
    }));
    let ping = framed(NetworkMessage::Ping(1));

    for second in 0..secs as usize {
        tokio::time::advance(TIMEOUT_CHECK).await;
        // Peer 2 proves our link works, unless the feed already sends it bytes.
        if !matches!(feed, Feed::Streams(2) | Feed::Chatters(2)) {
            deliver(&net, conn(2, 0), &mut far_ends[1], &ping).await;
        }
        match feed {
            Feed::Nothing => {}
            Feed::Answers(peer) => {
                let piece = NetworkMessage::CFilter(CFilter {
                    filter_type: 0,
                    block_hash: BlockHash::dummy(1),
                    filter: vec![0u8; 4],
                });
                inject(&net, conn(peer, 0), piece);
            }
            Feed::Streams(peer) => {
                let piece = &long_answer[second * 1000..(second + 1) * 1000];
                deliver(&net, conn(peer, 0), &mut far_ends[peer as usize - 1], piece).await;
            }
            Feed::Chatters(peer) => {
                deliver(&net, conn(peer, 0), &mut far_ends[peer as usize - 1], &ping).await;
            }
        }
        settle().await;
    }

    // A stalled request is re-queued and may already be routed to peer 2, and one answered
    // slowly has a copy there.
    let carriers = net.state.ledger.live_peers(&key);
    assert_eq!(carriers.contains(&conn(1, 0)), !stalls, "carriers {carriers:?}");
    let banned = net.state.bans.banned().await.contains(&conn(1, 0).addr());
    assert_eq!(banned, stalls, "a peer kicked beside a witness is banned");
}

#[tokio::test(start_paused = true)]
async fn a_hedge_waiting_for_its_write_holds_up_no_flow_tick() {
    let net = broker().await;
    let sub = requesting(&net).await;
    let peers =
        [ConnectedPeer::for_test(conn(1, 0)).await, ConnectedPeer::for_test(conn(2, 0)).await];
    let handles = [peers[0].handle(), peers[1].handle()];
    let writes = handles[1].hold_writes().await;
    let [first, second] = peers;
    admit(&net, first).await;
    let key = want_filters(&sub, 0);
    yield_until(|| net.state.ledger.live_peer(&key).is_some()).await;
    admit(&net, second).await;
    assert!(handles[0].in_flight_bytes() > 0, "the first peer holds the batch");
    yield_until_after(FLOW_TICK, 20, || handles[1].in_flight_bytes() > 0).await;

    // A tick replaces the caps it finds.
    for peer in net.state.connected.read().await.iter() {
        peer.set_cap(1);
    }
    time::advance(FLOW_TICK).await;
    yield_until(|| handles.iter().all(|h| h.cap() > 1)).await;
    assert!(!handles[1].is_closed());
    drop(writes);
}

/// The only peer answers the second of two blocks first, or sends `notfound` for the first.
/// The first goes to the peer that joins next, not back to the peer that refused it.
#[test_case(NetworkMessage::Block(Block::dummy(2, Vec::new())); "a later block answered")]
#[test_case(NetworkMessage::NotFound(vec![Inventory::Block(Header::dummy(1).block_hash())]); "a block not found")]
#[tokio::test(start_paused = true)]
async fn a_refused_block_goes_to_another_peer(refusal: NetworkMessage) {
    let net = broker().await;
    let sub = requesting(&net).await;
    let (_, mut far) = reading_peer(&net, conn(1, 0)).await;
    let [key, _] = [1, 2].map(|n| want_block(&sub, n, Header::dummy(n).block_hash()));
    yield_until(|| net.state.ledger.live_peer(&key).is_some()).await;

    let frame = serialize(&RawNetworkMessage {
        magic: Network::Regtest.magic(),
        payload: refusal,
    });
    deliver(&net, conn(1, 0), &mut far, &frame).await;
    yield_until(|| net.state.ledger.live_peer(&key).is_none()).await;
    settle().await;
    assert_eq!(net.state.ledger.live_peer(&key), None, "it went back to the peer that refused it");
    admit(&net, ConnectedPeer::for_test(conn(2, 0)).await).await;
    // The new peer sends nothing that wakes the router early.
    time::advance(FLOW_TICK).await;
    yield_until(|| net.state.ledger.live_peer(&key) == Some(conn(2, 0))).await;
}

/// A write that times out closes the connection, and the block it carried goes to the peer
/// that joins next.
#[tokio::test(start_paused = true)]
async fn a_block_whose_write_failed_goes_to_another_peer() {
    let net = broker().await;
    let sub = requesting(&net).await;
    let (handle, _far) = reading_peer(&net, conn(1, 0)).await;

    let writes = handle.hold_writes().await;
    let key = want_block(&sub, 1, Header::dummy(1).block_hash());
    yield_until(|| net.state.ledger.live_peer(&key).is_some()).await;
    time::advance(WRITE_TIMEOUT).await;
    yield_until(|| handle.is_closed()).await;
    drop(writes);
    yield_until(|| net.state.ledger.live_peer(&key).is_none()).await;

    admit(&net, ConnectedPeer::for_test(conn(2, 0)).await).await;
    time::advance(FLOW_TICK).await;
    yield_until(|| net.state.ledger.live_peer(&key) == Some(conn(2, 0))).await;
}

/// Two silent peers owe four filter batches. The peer that joins idle is asked for more
/// than one of them in the pass that hedges, not for one per pass.
#[tokio::test(start_paused = true)]
async fn a_peer_answering_for_silent_ones_is_asked_for_their_batches_at_once() {
    let net = broker().await;
    let sub = requesting(&net).await;
    let mut handles = joined_for_test(&net, &[conn(1, 0), conn(2, 0)]).await;
    for start in [0, 1000, 2000, 3000] {
        want_filters(&sub, start);
    }
    settle().await;
    assert!(handles.iter().all(|h| h.in_flight_bytes() > 0), "the work is routed");
    handles.extend(joined_for_test(&net, &[conn(3, 0)]).await);

    let answering = &handles[2];
    // Short of a timeout, so the copies cannot be requeued work.
    let ticks = REQUEST_TIMEOUT.as_millis() / FLOW_TICK.as_millis() / 2;
    yield_until_after(FLOW_TICK, ticks as u32, || answering.in_flight_bytes() > 0).await;
    let copies = answering.in_flight_bytes() / net.state.costs.cost(&get_cfilters(0));
    assert!(copies > 1, "{copies} copies in the first pass");
}

/// A kick re-sends what the peer still owes, not a batch that it delivered and that
/// waits for the filters manager.
#[tokio::test(start_paused = true)]
async fn a_kick_requeues_no_delivered_filter_batch() {
    let net = broker().await;
    let mut sub = requesting(&net).await;
    joined_for_test(&net, &[conn(1, 0)]).await;
    let delivered = want_filters(&sub, 0);
    settle().await;
    let owed = want_block(&sub, 1, BlockHash::dummy(1));
    settle().await;
    let (_, mut witness_far) = reading_peer(&net, conn(2, 0)).await;
    let last = NetworkMessage::CFilter(CFilter {
        filter_type: 0,
        block_hash: BlockHash::dummy(9),
        filter: vec![0; 4],
    });
    inject(&net, conn(1, 0), last);
    assert!(answered(sub.recv().await).last);

    // The second peer keeps receiving, so the stall is not blamed on our link.
    advance_receiving(&net, conn(2, 0), &mut witness_far, REQUEST_TIMEOUT.as_secs() + 2).await;

    assert_eq!(net.connected_count().await, 1, "the peer must be kicked");
    assert_eq!(net.state.ledger.live_peer(&owed), Some(conn(2, 0)));
    assert_eq!(net.state.ledger.live_peer(&delivered), None, "a delivered batch was sent again");
}

/// Two peers silent at once go one per timeout, and only once no peer has received anything
/// for the bound. Nobody saw the silence end elsewhere, so neither is banned.
#[tokio::test(start_paused = true)]
async fn peers_silent_at_once_are_held_and_not_banned() {
    let net = broker().await;
    let sub = requesting(&net).await;
    joined_for_test(&net, &[conn(1, 0), conn(2, 0)]).await;
    for start in 0..8 {
        want_filters(&sub, start * 1000);
    }
    let mut left = Vec::new();
    for second in 1..=80 {
        time::advance(TIMEOUT_CHECK).await;
        settle().await;
        let connected = net.connected_count().await;
        if connected < 2 - left.len() as u32 {
            left.push(second);
        }
    }
    assert!(left.first().is_some_and(|at| (60..=64).contains(at)), "{left:?}");
    assert!(left.len() == 2 && left[1] - left[0] > 10, "{left:?}");
    assert!(net.state.bans.banned().await.is_empty(), "a held peer was banned");
}

/// All peers falling silent points at our link, so no rate changes, a round dials nobody
/// and a candidate dialed before replaces nobody until they deliver again. After a `burst`
/// of one peer only the timeout monitor still sees the stall.
#[test_case(REQUEST_TIMEOUT.as_secs() + 2, REQUEST_TIMEOUT.as_secs() + 2, false, 0; "a round during the stall dials nobody")]
#[test_case(REQUEST_TIMEOUT.as_secs() + 2, REQUEST_TIMEOUT.as_secs() + 2, true, 0; "a round after a burst during the stall dials nobody")]
#[test_case(2, 4, false, 0; "a round early in the silence dials nobody")]
#[test_case(0, 2, false, 1; "a silence during the dial keeps the slow peer")]
#[tokio::test(start_paused = true)]
async fn no_slow_peer_is_swapped_out_while_our_link_stalls(
    start_at: u64,
    answered_at: u64,
    burst: bool,
    dials: usize,
) {
    let replacement = HandshakingPeer::listen().await;
    let mut config = ClientConfig::regtest().with_restrict_to_configured_peers(true);
    config.add_peer(replacement.addr);
    config.max_peers = 2;
    config.transport_preference = TransportPreference::V1Only;
    let net = PeerNetworkManager::new(&config).await;
    let mut feeders = measured_peers(&net, &[1 << 20, 200 << 10]).await;
    let slow = feeders[1].handle.clone();
    let measured = serving_rates(&net).await;

    advance_silent(start_at).await;
    if burst {
        // The second tick is the first to see bytes.
        feed(&net, &mut feeders[..1], 2, |cap| cap).await;
    }
    net.start().await;
    settle().await;
    advance_silent(answered_at - start_at).await;
    replacement.go.notify_one();
    for _ in 0..100_000 {
        if replacement.closed.load(Ordering::SeqCst) > 0 || slow.is_closed() {
            break;
        }
        task::yield_now().await;
    }
    assert_eq!(replacement.closed.load(Ordering::SeqCst), dials, "probed and closed");
    assert!(net.state.bans.banned().await.is_empty(), "a handshake failed");
    let held = serving_rates(&net).await;
    assert!(held.iter().zip(&measured).all(|(h, m)| h >= m), "{held:?} vs {measured:?}");
    advance_silent(REQUEST_TIMEOUT.as_secs() * 3).await;
    assert_eq!(serving_rates(&net).await, held);
    assert!(!slow.is_closed(), "the slow peer was swapped out");
    assert_eq!(net.connected_count().await, 2);

    // The peers deliver again, which proves our link works, and the held back swap goes
    // ahead.
    replacement.go.notify_one();
    for _ in 0..8 * 4 {
        feed(&net, &mut feeders, 1, |cap| cap).await;
        if slow.is_closed() {
            break;
        }
    }
    assert!(slow.is_closed(), "the slow peer was kept once our link recovered");
    assert_eq!(net.connected_count().await, 2);
}

/// Returns the initial cap and the cap after every tick of `secs`, while the sender
/// keeps the cap full and the path delivers `serve(second, in_flight)` bytes/s.
fn caps_while_full(secs: u32, serve: impl Fn(f64, f64) -> f64) -> Vec<u64> {
    caps_with_work(secs, |_, cap| cap, serve)
}

/// Like [`caps_while_full`], with `work(second, cap)` bytes in flight.
fn caps_with_work(
    secs: u32,
    work: impl Fn(f64, u64) -> u64,
    serve: impl Fn(f64, f64) -> f64,
) -> Vec<u64> {
    let tick_s = FLOW_TICK.as_secs_f64();
    let mut limiter = ByteLimiter::new(0);
    let mut bytes = 0.0;
    let mut caps = vec![MIN_CAP_BYTES];
    for tick in 0..(secs as f64 / tick_s) as usize {
        let second = tick as f64 * tick_s;
        let in_flight = work(second, caps[caps.len() - 1]);
        bytes += serve(second, in_flight as f64) * tick_s;
        caps.push(limiter.tick(bytes as u64, in_flight, false).0);
    }
    caps
}

fn cap_after(caps: &[u64], secs: u32) -> u64 {
    caps[(secs as f64 / FLOW_TICK.as_secs_f64()) as usize]
}

#[test_case(0.1, 2; "a near link")]
#[test_case(0.8, 5; "a far link")]
#[test_case(1.5, 30; "a link whose round trip nears the target queue")]
fn a_byte_cap_ramps_to_fill_a_fast_link(round_trip: f64, within_secs: u32) {
    let link_rate = 10e6;
    let caps = caps_while_full(60, |_, in_flight| (in_flight / round_trip).min(link_rate));

    let bdp = (link_rate * round_trip) as u64;
    assert!(cap_after(&caps, within_secs) >= bdp, "{}", cap_after(&caps, within_secs));
}

#[test]
fn a_slow_peer_keeps_a_small_cap() {
    let caps = caps_while_full(300, |_, _| 150_000.0);

    let peak = caps.iter().max().copied().unwrap_or_default();
    assert!(peak < MIN_CAP_BYTES + 128 * 1024, "peak cap {peak}");
}

/// After 10 s at 5 MB/s the peer serves 100 KB/s. With 4 MB to serve it stays below the
/// cap that burst earned, yet holds a 40 s queue, so the cap must fall all the same.
#[test_case(false; "kept full")]
#[test_case(true; "below the cap with a backlog")]
fn a_cap_falls_with_the_peer_that_slowed_down(backlog: bool) {
    let work = |second: f64, cap: u64| {
        if backlog && second >= 10.0 {
            4 << 20
        } else {
            cap
        }
    };
    let caps = caps_with_work(60, work, |second, _| {
        if second < 10.0 {
            5e6
        } else {
            100_000.0
        }
    });

    assert!(cap_after(&caps, 10) > 8_000_000, "{}", cap_after(&caps, 10));
    assert!(cap_after(&caps, 30) < MIN_CAP_BYTES + 128 * 1024, "{}", cap_after(&caps, 30));
}

/// The peer alternates a second at 4 MB/s with a silent second. Its cap follows that
/// 2 MB/s average, not each burst, which alone would ask for 8 MB.
#[test]
fn a_bursty_peer_keeps_a_steady_cap() {
    let caps = caps_while_full(60, |second, _| {
        if (second as u32).is_multiple_of(2) {
            4e6
        } else {
            0.0
        }
    });

    let settled = &caps[caps.len() / 2..];
    let (low, high) = (settled.iter().min(), settled.iter().max());
    assert!(
        low.zip(high).is_some_and(|(&low, &high)| low > 2_500_000 && high < 6_000_000),
        "{low:?} to {high:?}"
    );
}

/// A peer that got less work than its cap shows what it was asked for, not what it can
/// serve. Its cap neither falls nor grows then, and bulk work finds it where it was.
#[test_case(4 * 1024, 4 * 1024, 1000; "a trickle of small replies")]
#[test_case(0, 0, 1000; "no work")]
#[test_case(MIN_CAP_BYTES / 2, 0, 40; "one reply in the making")]
#[test_case(32 * 1024, 2 << 20, 40; "bursts faster than it was serving")]
#[test_case(0, 2 << 20, 40; "traffic nobody asked for")]
fn a_peer_below_its_cap_keeps_it(in_flight: u64, per_tick: u64, ticks: usize) {
    let delivered = (5e6 * FLOW_TICK.as_secs_f64()) as u64;
    let mut limiter = ByteLimiter::new(0);
    let mut bytes = 0;
    let mut cap = MIN_CAP_BYTES;
    for _ in 0..40 {
        bytes += delivered;
        cap = limiter.tick(bytes, cap, false).0;
    }
    let earned = cap;

    for _ in 0..ticks {
        bytes += per_tick;
        assert_eq!(limiter.tick(bytes, in_flight, false).0, earned);
    }
    for _ in 0..40 {
        bytes += delivered;
        cap = limiter.tick(bytes, cap, false).0;
        assert!(cap as f64 > earned as f64 * 0.9, "{cap} fell from {earned}");
    }
}

#[test_case(&[(0, 1), (0, 1)] => true; "every peer owing is silent")]
#[test_case(&[(0, 1), (0, 1), (0, 0)] => true; "an idle peer says nothing")]
#[test_case(&[(0, 1), (1, 1)] => false; "another peer delivers")]
#[test_case(&[(0, 1), (1, 0)] => false; "a peer owing nothing delivers")]
#[test_case(&[(0, 1)] => false; "a single silent peer can be slow or bursty")]
#[test_case(&[(0, 1), (0, 0)] => false; "only one peer owes anything")]
fn a_silent_tick_is_a_stall_of_our_link(peers: &[(u64, u64)]) -> bool {
    link_silent(peers.iter().copied())
}

#[test]
fn a_stall_of_our_link_leaves_the_cap_alone() {
    let delivered = (5e6 * FLOW_TICK.as_secs_f64()) as u64;
    let mut limiter = ByteLimiter::new(0);
    let mut bytes = 0;
    let mut cap = MIN_CAP_BYTES;
    for _ in 0..40 {
        bytes += delivered;
        cap = limiter.tick(bytes, cap, false).0;
    }
    let earned = cap;

    for _ in 0..40 {
        cap = limiter.tick(bytes, cap, true).0;
    }
    assert_eq!(cap, earned);
    assert!(limiter.tick(bytes + delivered, cap, false).0 > earned / 2, "the rate is still known");
}

#[tokio::test]
async fn handshake_at_70240_captures_protocol_version_on_peer_and_sender() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("bound address");
    let peer_task = tokio::spawn(async move {
        let (stream, client) = listener.accept().await.expect("accept");
        stream.set_nodelay(true).expect("nodelay");
        let (read, mut write) = stream.into_split();
        let mut frames = FramedRead::new(read, RawNetworkMessageCodec);
        let frame = |payload| {
            serialize(&RawNetworkMessage {
                magic: Network::Regtest.magic(),
                payload,
            })
        };
        while let Some(Ok(raw)) = frames.next().await {
            match raw.payload {
                NetworkMessage::Version(_) => {
                    let mut version = build_version(client, "v23");
                    version.version = 70240;
                    version.services =
                        ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS | ServiceFlags::BLOOM;
                    let mut hello = frame(NetworkMessage::Version(version));
                    hello.extend(frame(NetworkMessage::Verack));
                    write.write_all(&hello).await.unwrap();
                }
                NetworkMessage::Ping(nonce) => {
                    let mut reply = frame(NetworkMessage::Pong(nonce));
                    reply.extend(frame(NetworkMessage::Inv(vec![])));
                    write.write_all(&reply).await.unwrap();
                    break;
                }
                _ => {}
            }
        }
        // Keep the socket open until the client drops.
        while frames.next().await.is_some() {}
    });

    let config = ClientConfig::regtest().with_transport_preference(TransportPreference::V1Only);
    let net = PeerNetworkManager::new(&config).await;
    let mut sub = subscribed(&net, &[MessageType::Inv]).await;
    let connected = DisconnectedPeer::new(addr, Network::Regtest)
        .connect(net.state.clone(), net.shutdown.child_token())
        .await
        .expect("handshake");
    admit(&net, connected).await;

    let refs = net.connected_peer_refs().await;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].protocol_version(), 70240);

    let (from, msg) = time::timeout(Duration::from_secs(5), next_message(&mut sub))
        .await
        .expect("inv timed out")
        .expect("subscribed");
    assert_eq!(from.protocol_version(), 70240);
    assert_eq!(msg.sender().map(PeerRef::protocol_version), Some(70240));
    peer_task.abort();
}
