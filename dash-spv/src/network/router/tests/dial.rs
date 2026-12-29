//! The router's dial policy (SB16 S6b): seeding, AddrMan picks, the dial task, admission and
//! both back-off tables, against a `Dialer` double that attaches MemSockets.

use dash_p2p::addrman::buckets;
use dash_p2p::{OpenError, OpenRequest, Target};

use super::super::dial::{Dialer, BACKOFF_ENTRIES};
use super::*;
use crate::network::limits::{CONNECT_DEADLINE, FILL_TICK};

/// What the double does with an open.
#[derive(Clone, Debug)]
pub(super) enum Cue {
    Attach,
    Fail,
    Stall,
    Refuse(OpenError),
}

/// A `Dialer` that attaches a MemSocket with the request's connection type and transport, and
/// counts the attempt in AddrMan, as `NetCore::open` does; or fails, stalls or refuses on cue.
pub(super) struct Double {
    cues: Mutex<HashMap<SocketAddr, Cue>>,
    pub(super) otherwise: Mutex<Cue>,
    /// Met by the next open before it goes on: it signals the first and waits for the second.
    pause: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    pub(super) opened: Mutex<Vec<(SocketAddr, ConnectionType, bool, tokio::time::Instant)>>,
    pub(super) fars: Mutex<HashMap<SocketAddr, (PeerHandle, MemSocket)>>,
}

impl Default for Double {
    fn default() -> Self {
        Self {
            cues: Mutex::default(),
            otherwise: Mutex::new(Cue::Attach),
            pause: Mutex::default(),
            opened: Mutex::default(),
            fars: Mutex::default(),
        }
    }
}

#[async_trait]
impl Dialer for Double {
    async fn open(&self, core: &NetCore, req: OpenRequest) -> Result<PeerHandle, OpenError> {
        let Target::Addr(addr) = req.target else {
            panic!("a named target");
        };
        let at = addr.service.to_socket_addr().expect("an IP address");
        let now = tokio::time::Instant::now();
        self.opened.lock().push((at, req.conn_type, req.use_v2, now));
        let pause = self.pause.lock().take();
        if let Some((reached, release)) = pause {
            reached.notify_one();
            release.notified().await;
        }
        let cue = self.cues.lock().get(&at).cloned();
        match cue.unwrap_or_else(|| self.otherwise.lock().clone()) {
            Cue::Attach => {}
            Cue::Fail => return Err(OpenError::Connect(format!("no connection to {at}"))),
            Cue::Stall => std::future::pending().await,
            Cue::Refuse(why) => return Err(why),
        }
        core.addrman().attempt(&addr.service, req.count_failure, core.clock().node_now().0);
        let (ours, theirs) = MemSocket::pair();
        let peer = core.attach(Attach {
            sock: Arc::new(ours),
            addr,
            addr_bind: Service::default(),
            dest: None,
            conn_type: req.conn_type,
            inbound_onion: false,
            permissions: Permissions::NONE,
            use_v2: req.use_v2,
            grant: req.grant,
            masternode: req.masternode,
            masternode_probe: req.masternode_probe,
        });
        self.fars.lock().insert(at, (peer.clone(), theirs));
        Ok(peer)
    }
}

impl Double {
    pub(super) fn opened(&self) -> Vec<SocketAddr> {
        self.opened.lock().iter().map(|(at, ..)| *at).collect()
    }

    pub(super) fn opens_of(&self, at: SocketAddr) -> usize {
        self.opened().iter().filter(|a| **a == at).count()
    }

    pub(super) fn cue(&self, at: SocketAddr, cue: Cue) {
        self.cues.lock().insert(at, cue);
    }
}

/// Regtest over V1, so the far ends speak plain `version`.
pub(super) fn v1() -> ClientConfig {
    let mut config = ClientConfig::regtest();
    config.transport_preference = TransportPreference::V1Only;
    config
}

/// A router dialling through a fresh [`Double`], with no masternode list.
pub(super) fn dialling(config: &ClientConfig) -> (SpvRouter, Arc<Double>, Arc<Shifted>) {
    dialling_with(config, Arc::new(NoResolver))
}

fn dialling_with(
    config: &ClientConfig,
    resolver: Arc<dyn Resolver>,
) -> (SpvRouter, Arc<Double>, Arc<Shifted>) {
    let clock = Arc::new(Shifted::default());
    let deps = RouterDeps {
        rt: Handle::current(),
        resolver,
        clock: clock.clone(),
    };
    let mut r = SpvRouter::build(config, deps, Arc::new(NoStore)).expect("a router");
    let double = Arc::new(Double::default());
    let policy = Arc::get_mut(&mut r.dial).expect("not started");
    policy.dialer = double.clone();
    policy.seeds.clear();
    (r, double, clock)
}

/// `n` routable addresses in AddrMan, each in its own /16 and alone in its new bucket, dated
/// `age` seconds ago. `select` scans a bucket from a random position, so an address sharing one
/// is drawn only when that position falls between the two, and one round's draws could miss it.
fn known_aged(r: &SpvRouter, n: usize, age: i64) -> Vec<SocketAddr> {
    let (now, addrman) = (r.core.clock().node_now().0, r.core.addrman());
    let source = NetAddr::internal("test").expect("a name");
    let key: [u8; 32] = addrman.serialize()[6..38].try_into().expect("the key");
    let bucket = |at: &Service| buckets(&key, at, &source, r.core.netgroup()).new_bucket;
    let mut used: HashSet<_> = addrman.get_entries(false).iter().map(|(_, at)| at.bucket).collect();
    let mut added = Vec::new();
    for first in 1..=223u8 {
        if added.len() == n {
            break;
        }
        let addr = Address {
            service: Service::new(NetAddr::ipv4([first, 7, 0, 1]), 19899),
            services: ServiceFlags::NODE_NETWORK,
            time: (now - age) as u32,
        };
        let new_bucket = bucket(&addr.service);
        if !used.contains(&new_bucket) && addrman.add(std::slice::from_ref(&addr), &source, 0, now)
        {
            let at = addrman.find_address_entry(&addr.service).map(|at| at.bucket);
            assert_eq!(at, Some(new_bucket), "read AddrMan's key wrongly");
            used.insert(new_bucket);
            added.push(SocketAddr::from(([first, 7, 0, 1], 19899)));
        }
    }
    assert_eq!(added.len(), n, "AddrMan took too few");
    added
}

pub(super) fn known(r: &SpvRouter, n: usize) -> Vec<SocketAddr> {
    known_aged(r, n, 0)
}

/// Waits for the dial to `at` and answers its handshake offering `services`.
pub(super) async fn answer(
    r: &SpvRouter,
    d: &Double,
    at: SocketAddr,
    services: ServiceFlags,
) -> PeerHandle {
    until(|| d.fars.lock().contains_key(&at)).await;
    let (peer, sock) = d.fars.lock()[&at].clone();
    let far = Far::new(r, sock);
    far.send("version", &version_with(r, 1, services));
    far.send("verack", &[]);
    peer
}

pub(super) async fn admitted(r: &SpvRouter, d: &Double, at: SocketAddr) -> PeerHandle {
    let peer = answer(r, d, at, full()).await;
    until(|| r.connected_peers().contains(&at)).await;
    peer
}

pub(super) async fn gone(r: &SpvRouter, peer: &PeerHandle) {
    until(|| !r.shared.conns.lock().contains_key(&peer.id())).await;
}

pub(super) fn connects(r: &SpvRouter) -> usize {
    let sent = r.shared.sent.lock();
    sent.iter().filter(|(event, _)| matches!(event, NetworkEvent::PeerConnected(_))).count()
}

pub(super) fn dial_fails(r: &SpvRouter, at: SocketAddr) -> Option<u32> {
    r.shared.dial_backoff.lock().get(&at).map(|(fails, _)| *fails)
}

/// Answers any DNS name with one address, and lists the names asked.
#[derive(Default)]
struct Answers(Mutex<Vec<String>>);

impl Resolver for Answers {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _max: usize,
        _allow_lookup: bool,
    ) -> Pin<Box<dyn Future<Output = Vec<NetAddr>> + Send + 'a>> {
        self.0.lock().push(host.to_owned());
        Box::pin(async { vec![NetAddr::ipv4([9, 9, 9, 9])] })
    }
}

/// D16, plan §6: the masternode list goes in first, with `NODE_NETWORK`, then each of the
/// chain's DNS seeds through dash-p2p, once per router.
#[tokio::test(start_paused = true)]
async fn seeds_fill_addrman_from_the_masternode_list_and_dns() {
    let mut config = ClientConfig::testnet();
    config.transport_preference = TransportPreference::V1Only;
    let answers = Arc::new(Answers::default());
    let (mut r, d, _clock) = dialling_with(&config, answers.clone());
    *d.otherwise.lock() = Cue::Stall;
    let port = r.core.config().params.default_port;
    let masternode = SocketAddr::from((IP, port));
    Arc::get_mut(&mut r.dial).expect("not started").seeds = vec![masternode];
    r.start().await;
    until(|| r.core.addrman().size(None, None) == 2).await;
    let service = |at: SocketAddr| Service::new(NetAddr::from_ip(at.ip()), at.port());
    let info = r.core.addrman().get_address_info(&service(masternode)).expect("the masternode");
    assert_eq!(info.services, ServiceFlags::NODE_NETWORK);
    let dns = SocketAddr::from(([9, 9, 9, 9], port));
    assert!(r.core.addrman().get_address_info(&service(dns)).is_some(), "no DNS answer");
    let seeds = r.core.config().params.dns_seeds;
    assert!(!seeds.is_empty());
    let asked = answers.0.lock().clone();
    assert_eq!(asked.len(), seeds.len(), "{asked:?}");
    assert!(seeds.iter().all(|seed| asked.iter().any(|host| host.ends_with(&format!(".{seed}")))));
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    r.start().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(answers.0.lock().len(), seeds.len(), "seeded twice");
}

/// D3: configured peers, or a restriction to them, keep AddrMan out of dialling: nothing is
/// seeded and nothing AddrMan knows is dialled, only the configured peers.
#[tokio::test(start_paused = true)]
async fn configured_peers_skip_seeding_and_addrman() {
    for restrict in [false, true] {
        let mut config = ClientConfig::testnet();
        config.transport_preference = TransportPreference::V1Only;
        config.restrict_to_configured_peers = restrict;
        if !restrict {
            config.peers = vec![SocketAddr::from((IP2, 19999))];
        }
        let answers = Arc::new(Answers::default());
        let (mut r, d, _clock) = dialling_with(&config, answers.clone());
        Arc::get_mut(&mut r.dial).expect("not started").seeds = vec![SocketAddr::from((IP, 1))];
        known(&r, 2);
        r.start().await;
        tokio::time::sleep(Duration::from_secs(70)).await;
        assert_eq!(r.core.addrman().size(None, None), 2, "seeded with restrict {restrict}");
        assert!(answers.0.lock().is_empty(), "a DNS seed was asked");
        let opened = d.opened();
        assert!(opened.iter().all(|at| config.peers.contains(at)), "{opened:?}, {restrict}");
    }
}

/// D17: the chain's fixed seeds go in once AddrMan has stayed empty 60 s after the dial task
/// started, and only once.
#[tokio::test(start_paused = true)]
async fn fixed_seeds_added_once_addrman_stays_empty_sixty_seconds() {
    let mut config = ClientConfig::testnet();
    config.transport_preference = TransportPreference::V1Only;
    let (r, d, _clock) = dialling(&config);
    *d.otherwise.lock() = Cue::Stall;
    r.start().await;
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert_eq!(r.core.addrman().size(None, None), 0, "added before 60 s");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(r.core.addrman().size(None, None) > 0, "no fixed seeds after 60 s");
    r.core.addrman().clear();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(r.core.addrman().size(None, None), 0, "added twice");
}

/// Legacy's round: the deficit plus 2, at most 16, each a distinct outbound full-relay dial.
#[tokio::test(start_paused = true)]
async fn fills_to_max_peers_with_a_margin() {
    for (max_peers, n, want) in [(3, 8, 5), (20, 20, 16)] {
        let mut config = v1();
        config.max_peers = max_peers;
        let (r, d, _clock) = dialling(&config);
        *d.otherwise.lock() = Cue::Stall;
        known(&r, n);
        r.start().await;
        until(|| d.opened().len() == want).await;
        tokio::time::sleep(CONNECT_DEADLINE / 2).await;
        let opened = d.opened.lock().clone();
        assert_eq!(opened.len(), want, "max_peers {max_peers}");
        let distinct: HashSet<_> = opened.iter().map(|(at, ..)| *at).collect();
        assert_eq!(distinct.len(), want);
        let conn_type = ConnectionType::OutboundFullRelay;
        assert!(opened.iter().all(|(_, kind, v2, _)| *kind == conn_type && !v2), "{opened:?}");
    }
}

/// D20: V2 first under `V2Preferred` and `V2Only`, V1 under `V1Only`.
#[tokio::test(start_paused = true)]
async fn dials_v2_first_unless_v1_only() {
    for (preference, v2) in [
        (TransportPreference::V2Preferred, true),
        (TransportPreference::V2Only, true),
        (TransportPreference::V1Only, false),
    ] {
        let mut config = ClientConfig::regtest();
        config.transport_preference = preference;
        let (r, d, _clock) = dialling(&config);
        *d.otherwise.lock() = Cue::Stall;
        known(&r, 1);
        r.start().await;
        until(|| !d.opened().is_empty()).await;
        assert_eq!(d.opened.lock()[0].2, v2, "{preference:?}");
    }
}

/// R-a: a kicked address is not dialled again until its ten minutes run out.
#[tokio::test(start_paused = true)]
async fn skips_a_kicked_address_until_its_back_off_runs_out() {
    let (r, d, clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let peer = admitted(&r, &d, a).await;
    r.misbehaving(&report(&r, &peer), Misbehaviour::InvalidCfHeaders);
    gone(&r, &peer).await;
    clock.ahead(10 * 60 - 10);
    tokio::time::sleep(FILL_TICK * 2).await;
    assert_eq!(d.opens_of(a), 1, "redialled during its back-off");
    clock.ahead(11);
    tokio::time::sleep(FILL_TICK * 2).await;
    assert_eq!(d.opens_of(a), 2, "not redialled once its back-off ran out");
}

/// R-c: a discouraged address is never dialled again.
#[tokio::test(start_paused = true)]
async fn skips_a_discouraged_address() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let peer = admitted(&r, &d, a).await;
    r.misbehaving(&report(&r, &peer), Misbehaviour::InvalidHeader);
    gone(&r, &peer).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(d.opens_of(a), 1, "a discouraged address was dialled");
}

/// R-b: failed dials back an address off as legacy's `Ban::DialFailed` does, 2 s doubling to
/// at most 60 s, and a completed handshake resets it.
#[tokio::test(start_paused = true)]
async fn dial_failure_backs_off_like_legacy() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    d.cue(a, Cue::Fail);
    r.start().await;
    let waits = [2, 4, 8, 16, 32, 60, 60];
    until(|| d.opened().len() == waits.len() + 1).await;
    let opened = d.opened.lock().clone();
    for (n, wait) in waits.into_iter().enumerate() {
        let gap = opened[n + 1].3 - opened[n].3;
        let wait = Duration::from_secs(wait);
        assert!(gap >= wait && gap < wait + FILL_TICK, "failure {}: {gap:?}", n + 1);
    }
    assert_eq!(dial_fails(&r, a), Some(waits.len() as u32 + 1));
    d.cue(a, Cue::Attach);
    admitted(&r, &d, a).await;
    assert_eq!(dial_fails(&r, a), None, "the handshake did not reset it");
}

/// R-b: an open dash-p2p refuses is not a failure: no back-off, dialled again next round.
#[tokio::test(start_paused = true)]
async fn refused_open_is_not_a_failure() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    for why in
        [OpenError::Banned, OpenError::AlreadyConnected, OpenError::Local, OpenError::Interrupted]
    {
        d.cue(a, Cue::Refuse(why.clone()));
        let from = d.opens_of(a);
        until(|| d.opens_of(a) >= from + 2).await;
        assert_eq!(dial_fails(&r, a), None, "{why:?} backed off");
    }
    d.cue(a, Cue::Fail);
    let from = d.opens_of(a);
    until(|| d.opens_of(a) > from).await;
    assert_eq!(dial_fails(&r, a), Some(1), "a failed connect was not backed off");
}

/// D19: a connection not handshaken 20 s after its dial started is closed and backs off.
#[tokio::test(start_paused = true)]
async fn unadmitted_connection_closed_at_the_connect_deadline() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    until(|| d.fars.lock().contains_key(&a)).await;
    let peer = d.fars.lock()[&a].0.clone();
    tokio::time::sleep(CONNECT_DEADLINE - Duration::from_secs(1)).await;
    assert!(!peer.disconnect_requested(), "closed before the deadline");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(peer.disconnect_requested(), "kept past the deadline");
    gone(&r, &peer).await;
    assert_eq!(dial_fails(&r, a), Some(1));
    assert_eq!(connects(&r), 0);
}

/// D18, R-d: an outbound peer lacking a service legacy requires is closed unannounced, a failed
/// dial; with filters and mempool tracking off it needs only `NODE_NETWORK`.
#[tokio::test(start_paused = true)]
async fn peer_lacking_required_services_is_closed_unannounced() {
    let flags =
        [ServiceFlags::NODE_NETWORK, ServiceFlags::NODE_COMPACT_FILTERS, ServiceFlags::NODE_BLOOM];
    for missing in flags {
        let (r, d, _clock) = dialling(&v1());
        let [a] = known(&r, 1)[..] else {
            unreachable!()
        };
        r.start().await;
        let services = ServiceFlags::new(full().get() & !missing.get());
        let peer = answer(&r, &d, a, services).await;
        gone(&r, &peer).await;
        assert_eq!(connects(&r), 0, "lacking {missing:?} announced");
        assert_eq!(dial_fails(&r, a), Some(1), "lacking {missing:?}");
        let until = r.shared.backoff.lock().get(&a).copied().expect("a back-off");
        let day = Duration::from_secs(24 * 60 * 60);
        assert!(until > r.core.clock().steady() + day - CONNECT_DEADLINE, "not kept off for a day");
    }
    let mut config = v1();
    config.enable_filters = false;
    config.enable_mempool_tracking = false;
    let (r, d, _clock) = dialling(&config);
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    answer(&r, &d, a, ServiceFlags::NODE_NETWORK).await;
    until(|| r.connected_peers().contains(&a)).await;
}

/// An outbound peer below our last checkpoint cannot serve the chain: it is closed unannounced
/// and backed off, as legacy's `connect` refuses it.
#[tokio::test(start_paused = true)]
async fn peer_below_the_last_checkpoint_is_closed_unannounced() {
    let mut config = ClientConfig::testnet();
    config.transport_preference = TransportPreference::V1Only;
    let (r, d, _clock) = dialling(&config);
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let peer = answer(&r, &d, a, full()).await;
    gone(&r, &peer).await;
    assert_eq!(connects(&r), 0, "announced");
    assert!(r.shared.backoff.lock().contains_key(&a), "no back-off");
}

/// With nothing connected, a round dials the backups first, the lowest lag first, then untried
/// addresses, and keeps one slot for an address turned away for a bad lag.
#[tokio::test(start_paused = true)]
async fn a_round_dials_backups_then_untried_then_one_turned_away() {
    let mut config = v1();
    config.max_peers = 2;
    let (r, d, _clock) = dialling(&config);
    *d.otherwise.lock() = Cue::Stall;
    let untried = known(&r, 5);
    let probed = |n: u8| SocketAddr::from(([n, 8, 0, 1], 19899));
    for (n, lag) in [(1, 20), (2, 10), (3, u32::MAX), (4, u32::MAX)] {
        r.shared.supervisor.lock().probed.insert(probed(n), lag);
    }
    r.start().await;
    until(|| d.opened().len() == 4).await;
    let opened = d.opened();
    assert_eq!(opened[..2], [probed(2), probed(1)], "the backups did not go first");
    assert!(untried.contains(&opened[2]), "no untried address: {opened:?}");
    let turned_away = [probed(3), probed(4)];
    assert!(turned_away.contains(&opened[3]), "no slot for one turned away: {opened:?}");
    let left: Vec<_> = r.shared.supervisor.lock().probed.keys().copied().collect();
    assert!(left.len() == 1 && turned_away.contains(&left[0]), "{left:?}");
}

/// R-g: a handshake past `max_peers` is closed unannounced with no back-off of either kind.
#[tokio::test(start_paused = true)]
async fn handshake_past_max_peers_is_closed_unannounced() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, _clock) = dialling(&config);
    let [a, b, _] = known(&r, 3)[..] else {
        unreachable!()
    };
    r.start().await;
    until(|| d.opened().len() == 3).await;
    admitted(&r, &d, a).await;
    let extra = answer(&r, &d, b, full()).await;
    gone(&r, &extra).await;
    assert_eq!(r.connected_peers(), [a]);
    assert_eq!(connects(&r), 1);
    assert!(r.shared.backoff.lock().is_empty(), "kicked");
    assert_eq!(dial_fails(&r, b), None, "a full set backed it off");
}

/// Plan §7: of two handshakes completing together, `admit` counts and admits each under one
/// lock, so only `max_peers` are admitted, whether or not both land in one drain pass.
#[tokio::test(start_paused = true)]
async fn two_handshakes_in_one_pass_admit_only_max_peers() {
    let mut config = v1();
    config.max_peers = 1;
    let (r, d, _clock) = dialling(&config);
    let [a, b, _] = known(&r, 3)[..] else {
        unreachable!()
    };
    r.start().await;
    awaited("three dials", || d.fars.lock().len() == 3).await;
    let fars: Vec<_> = [a, b].map(|at| d.fars.lock()[&at].clone()).into();
    for (_, sock) in &fars {
        let far = Far::new(&r, sock.clone());
        far.send("version", &version_payload(&r, 1));
        far.send("verack", &[]);
    }
    awaited("both handshakes", || fars.iter().all(|(peer, _)| peer.successfully_connected())).await;
    awaited("one handshake's disconnect", || {
        fars.iter().any(|(peer, _)| peer.disconnect_requested())
    })
    .await;
    assert_eq!(r.connected_count(), 1);
    assert_eq!(connects(&r), 1);
}

/// D22: an admitted outbound connection is marked connected in AddrMan when it leaves.
#[tokio::test(start_paused = true)]
async fn finalize_marks_addrman_connected() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known_aged(&r, 1, 24 * 60 * 60)[..] else {
        unreachable!()
    };
    let service = Service::new(NetAddr::from_ip(a.ip()), a.port());
    r.start().await;
    let peer = admitted(&r, &d, a).await;
    let time = || r.core.addrman().get_address_info(&service).expect("known").time;
    assert_eq!(time(), EPOCH - 24 * 60 * 60);
    finalized(&r, &peer).await;
    assert_eq!(time(), EPOCH, "not marked connected");
}

/// D4, C4: `stop` ends the dial task before its first scan, so a dial released between its
/// connect and `attach` just before `stop` never attaches, even at the scan's first yield.
#[tokio::test(start_paused = true)]
async fn stop_ends_dials_before_its_scan() {
    let (r, d, _clock) = dialling(&v1());
    known(&r, 1);
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *d.pause.lock() = Some((reached.clone(), release.clone()));
    r.start().await;
    tokio::time::timeout(Duration::from_secs(60), reached.notified()).await.expect("dialled");
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(d.fars.lock().is_empty(), "a dial attached after stop");
    assert!(r.core.peers().is_empty() && r.shared.conns.lock().is_empty());
}

/// DEC-2748 (B): a dial still inside `open` when `stop` aborts it is a failed dial, as legacy's
/// shutdown fails each dial in flight.
#[tokio::test(start_paused = true)]
async fn stop_fails_a_dial_still_inside_open() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    d.cue(a, Cue::Stall);
    r.start().await;
    until(|| d.opens_of(a) == 1).await;
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    assert_eq!(dial_fails(&r, a), Some(1), "an aborted open was not a failure");
}

/// D4: `start` after `stop` dials again.
#[tokio::test(start_paused = true)]
async fn start_resumes_dialling_after_stop() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let peer = admitted(&r, &d, a).await;
    tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
    gone(&r, &peer).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(d.opens_of(a), 1, "dialled while stopped");
    d.fars.lock().clear();
    r.start().await;
    admitted(&r, &d, a).await;
    assert_eq!(d.opens_of(a), 2);
}

/// C1: each back-off table keeps at most `BACKOFF_ENTRIES`; a new address past the bound
/// takes the place of the entry that runs out soonest, and no other entry changes.
#[tokio::test(start_paused = true)]
async fn back_off_tables_stay_bounded_and_evict_the_soonest_expiry() {
    let r = router();
    let (peer, _far) = handshaken(&r, IP, 1).await;
    let at = |n: usize| SocketAddr::from(([10, (n >> 8) as u8, n as u8, 1], 1));
    for n in 0..BACKOFF_ENTRIES {
        r.shared.kick(&r.core, &peer, at(n), "test");
        r.shared.dial_failed(at(n), r.core.clock().steady());
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    let kicks = r.shared.backoff.lock().clone();
    let fails = r.shared.dial_backoff.lock().clone();
    r.shared.kick(&r.core, &peer, at(BACKOFF_ENTRIES), "test");
    r.shared.dial_failed(at(BACKOFF_ENTRIES), r.core.clock().steady());
    let (new_kicks, new_fails) =
        (r.shared.backoff.lock().clone(), r.shared.dial_backoff.lock().clone());
    assert_eq!((new_kicks.len(), new_fails.len()), (BACKOFF_ENTRIES, BACKOFF_ENTRIES));
    assert!(!new_kicks.contains_key(&at(0)) && !new_fails.contains_key(&at(0)), "kept the soonest");
    for n in 1..BACKOFF_ENTRIES {
        assert_eq!(new_kicks[&at(n)], kicks[&at(n)], "kick entry {n} changed");
        assert_eq!(new_fails[&at(n)], fails[&at(n)], "dial entry {n} changed");
    }
    r.shared.dial_failed(at(5), r.core.clock().steady());
    assert_eq!(r.shared.dial_backoff.lock().len(), BACKOFF_ENTRIES, "a known address evicted one");
}

/// C3, D23: a connection lost during a long read block is a plain loss: no back-off of either
/// kind, and the next fill round dials again.
#[tokio::test(start_paused = true)]
async fn loss_during_a_long_read_block_leaves_no_back_off_and_is_replaced() {
    let (r, d, clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    let peer = admitted(&r, &d, a).await;
    let id = report(&r, &peer).id();
    r.shared.ledger.block(id, BlockReason::Park, r.core.clock().steady());
    clock.node.store(21 * 60, Ordering::Relaxed);
    gone(&r, &peer).await;
    assert!(r.shared.backoff.lock().is_empty(), "kicked");
    assert_eq!(dial_fails(&r, a), None, "a dial failure");
    until(|| d.opens_of(a) == 2).await;
}

/// How a silent V2 dial ends.
#[derive(Clone, Copy, Debug)]
enum Close {
    Peer,
    Deadline,
    Stop,
}

/// R-k (DEC-2748): under `V2Preferred`, a silent V2 dial the peer closed is not a failure, as
/// legacy retries it over V1 inside the connect; under `V2Only`, at the connect deadline, or
/// when `stop` closes it, legacy fails it, and so does the router, even when the peer answers
/// `stop`'s close with its own during the linger.
#[tokio::test(start_paused = true)]
async fn silent_v2_dial_closed_by_the_peer_is_not_a_failure_unless_v2_only() {
    for (preference, close, fails) in [
        (TransportPreference::V2Preferred, Close::Peer, None),
        (TransportPreference::V2Only, Close::Peer, Some(1)),
        (TransportPreference::V2Preferred, Close::Deadline, Some(1)),
        (TransportPreference::V2Preferred, Close::Stop, Some(1)),
    ] {
        let mut config = ClientConfig::regtest();
        config.transport_preference = preference;
        let (r, d, _clock) = dialling(&config);
        let [a] = known(&r, 1)[..] else {
            unreachable!()
        };
        r.start().await;
        until(|| d.fars.lock().contains_key(&a)).await;
        let (peer, sock) = d.fars.lock()[&a].clone();
        until(|| peer.send_bytes() >= 24).await;
        assert!(peer.should_reconnect_v1());
        match close {
            Close::Peer => sock.close(),
            Close::Deadline => {}
            Close::Stop => {
                let closing = peer.clone();
                let answer = tokio::spawn(async move {
                    until(|| closing.disconnect_requested()).await;
                    sock.close();
                });
                tokio::time::timeout(Duration::from_secs(60), r.stop()).await.expect("stopped");
                answer.await.expect("answered");
                assert!(peer.other_side_disconnected(), "the peer's close came after ours");
            }
        }
        gone(&r, &peer).await;
        assert_eq!(dial_fails(&r, a), fails, "{preference:?}, {close:?}");
    }
}

/// DEC-2748 (C): a peer below protocol 70221 that dash-p2p closes at `version` is no failed
/// dial when it offers the services legacy requires, as legacy admits it; lacking one, legacy
/// fails it, and so does the router.
#[tokio::test(start_paused = true)]
async fn obsolete_version_close_is_not_a_failure() {
    let lacking = ServiceFlags::new(full().get() & !ServiceFlags::NODE_BLOOM.get());
    for (services, fails) in [(full(), None), (lacking, Some(1))] {
        let (r, d, _clock) = dialling(&v1());
        let [a] = known(&r, 1)[..] else {
            unreachable!()
        };
        r.start().await;
        until(|| d.fars.lock().contains_key(&a)).await;
        let (peer, sock) = d.fars.lock()[&a].clone();
        let mut payload = version_with(&r, 1, services);
        payload[..4].copy_from_slice(&70220i32.to_le_bytes());
        Far::new(&r, sock).send("version", &payload);
        gone(&r, &peer).await;
        assert_eq!(connects(&r), 0);
        assert_eq!(dial_fails(&r, a), fails, "offering {services:?}");
    }
}

/// S6b r1 M-1: a connection its deadline already closed is not admitted when its handshake
/// completes in the same pass; it stays a failed dial.
#[tokio::test(start_paused = true)]
async fn handshake_after_the_deadline_close_is_not_admitted() {
    let (r, d, _clock) = dialling(&v1());
    let [a] = known(&r, 1)[..] else {
        unreachable!()
    };
    r.start().await;
    until(|| d.fars.lock().contains_key(&a)).await;
    let (peer, sock) = d.fars.lock()[&a].clone();
    r.shared.conns.lock().get_mut(&peer.id()).expect("a connection").local_close = true;
    let far = Far::new(&r, sock);
    far.send("version", &version_payload(&r, 1));
    far.send("verack", &[]);
    until(|| peer.successfully_connected()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&r), 0, "admitted after its deadline close");
    assert!(r.connected_peers().is_empty());
    gone(&r, &peer).await;
    assert_eq!(dial_fails(&r, a), Some(1));
}
