//! The dial policy (SB16 S6b): seeds dash-p2p's AddrMan, picks outbound peers from it and dials
//! them on a task the session owns, as the legacy peer supervisor fills its set.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dash_p2p::addrman::Selected;
use dash_p2p::seeds::convert_seeds;
use dash_p2p::{
    Address, ConnectionType, NetAddr, NetCore, OpenError, OpenRequest, PeerHandle, ProtocolVersion,
    Service, ServiceFlags, Target, Why,
};
use futures::future::join_all;
use rand::seq::IteratorRandom;

use super::{NetworkEvent, Shared};
use crate::client::ClientConfig;
use crate::network::limits::{
    CONNECT_CHUNK, CONNECT_DEADLINE, DIAL_MARGIN, FILL_TICK, MAX_DIAL_BACKOFF,
};
use crate::network::TransportPreference;

/// Addresses one DNS seed may add, as Core's `ThreadDNSAddressSeed` asks for.
const DNS_SEED_MAX: usize = 256;
/// AddrMan empty this long after the dial task starts takes the fixed seeds (D17).
const FIXED_SEED_DELAY: Duration = Duration::from_secs(60);
/// `select` calls one fill round makes at most, as Core's `ThreadOpenConnections` gives up
/// after 100 tries.
const SELECT_TRIES: usize = 100;
/// Entries a back-off table keeps at most (C1).
pub(super) const BACKOFF_ENTRIES: usize = 1024;
/// How long an address that fell back to V1 is dialled over V1 first (Q7).
pub(super) const V1_FALLBACK: Duration = Duration::from_secs(24 * 60 * 60);
/// A configured peer's failures in a row that are reported (C8).
const PINNED_FAILING: u32 = 5;
/// The oldest protocol dash-p2p keeps a peer on, Core's `MIN_PEER_PROTO_VERSION`.
const MIN_PEER: i32 = ProtocolVersion::MIN_PEER.get();

/// What the dial task takes from the client's configuration.
pub(super) struct Policy {
    /// Dial from AddrMan: no configured peers and no restriction to them (D3).
    pub(super) addrman: bool,
    /// The configured peers, the only dial targets when there are any (D3, Q2).
    pub(super) pinned: Vec<SocketAddr>,
    /// The masternode list, AddrMan's first source.
    pub(super) seeds: Vec<SocketAddr>,
    preference: TransportPreference,
    pub(super) dialer: Arc<dyn Dialer>,
    seeded: AtomicBool,
    fixed: AtomicBool,
}

impl Policy {
    pub(super) fn new(config: &ClientConfig) -> Self {
        Self {
            addrman: config.peers.is_empty() && !config.restrict_to_configured_peers,
            pinned: pinned(config),
            seeds: dash_network_seeds::addresses(config.network),
            preference: config.transport_preference,
            dialer: Arc::new(CoreDialer),
            seeded: AtomicBool::new(false),
            fixed: AtomicBool::new(false),
        }
    }

    /// Seeds AddrMan once, as legacy's discoverer resolves its sources once: the masternode
    /// list first, with `NODE_NETWORK`, then each DNS seed through dash-p2p (D16).
    pub(super) async fn seed(&self, core: &NetCore) {
        if !self.addrman || self.seeded.load(Ordering::Relaxed) {
            return;
        }
        let now = core.clock().node_now().0;
        let masternodes: Vec<_> = (self.seeds.iter())
            .map(|at| Address {
                service: Service::from_socket_addr(*at),
                services: ServiceFlags::NODE_NETWORK,
                time: now as u32,
            })
            .collect();
        let source = NetAddr::internal("masternodes").expect("a name");
        core.addrman().add(&masternodes, &source, 0, now);
        for seed in core.config().params.dns_seeds {
            core.resolve_seed(seed, DNS_SEED_MAX).await;
        }
        self.seeded.store(true, Ordering::Relaxed);
    }

    /// Adds the chain's IP fixed seeds once, if AddrMan is still empty [`FIXED_SEED_DELAY`]
    /// after `started`, as dash-p2p's dial loop does (D17).
    pub(super) fn fixed_seeds(&self, core: &NetCore, started: Instant) {
        if !self.addrman
            || core.clock().steady() < started + FIXED_SEED_DELAY
            || core.addrman().size(None, None) > 0
            || self.fixed.swap(true, Ordering::Relaxed)
        {
            return;
        }
        let now = core.clock().node_now().0;
        let mut seeds = convert_seeds(core.config().params.fixed_seeds, now, &mut core.new_rng());
        seeds.retain(|seed| seed.service.to_socket_addr().is_some());
        let source = NetAddr::internal("fixedseeds").expect("a name");
        core.addrman().add(&seeds, &source, 0, now);
    }

    /// V2 first unless the preference is V1 only or, under `V2Preferred`, `at` fell back to V1
    /// in the last [`V1_FALLBACK`] (D20, Q7).
    fn use_v2(&self, shared: &Shared, at: SocketAddr, now: Instant) -> bool {
        match self.preference {
            TransportPreference::V1Only => false,
            TransportPreference::V2Only => true,
            TransportPreference::V2Preferred => {
                shared.v1_fallback.lock().get(&at).is_none_or(|until| *until <= now)
            }
        }
    }
}

/// How a dial reaches dash-p2p (D5): [`NetCore::open`], or a test's double.
#[async_trait]
pub(super) trait Dialer: Send + Sync {
    async fn open(&self, core: &NetCore, req: OpenRequest) -> Result<PeerHandle, OpenError>;
}

struct CoreDialer;

#[async_trait]
impl Dialer for CoreDialer {
    async fn open(&self, core: &NetCore, req: OpenRequest) -> Result<PeerHandle, OpenError> {
        core.open(req).await
    }
}

/// The session's dial task: seeds AddrMan, then runs a fill round at once, on each loss, and
/// each [`FILL_TICK`] while the set is short or a swap is wanted, as the legacy supervisor's loop.
pub(super) async fn run(core: Arc<NetCore>, shared: Arc<Shared>, policy: Arc<Policy>) {
    let started = core.clock().steady();
    policy.seed(&core).await;
    loop {
        policy.fixed_seeds(&core, started);
        fill(&core, &shared, &policy).await;
        let short =
            shared.admitted() < shared.max_peers || shared.swap_wanted.load(Ordering::Relaxed);
        tokio::select! {
            () = shared.lost.notified() => {}
            () = tokio::time::sleep(FILL_TICK), if short => {}
        }
    }
}

/// The configured peers, each as dash-p2p names its connections, once each in configuration
/// order, as legacy's rounds dial them (S6c r1 m-1).
pub(super) fn pinned(config: &ClientConfig) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let peers =
        config.peers.iter().filter_map(|at| Service::from_socket_addr(*at).to_socket_addr());
    peers.filter(|at| seen.insert(*at)).collect()
}

/// One round: dials the deficit plus [`DIAL_MARGIN`], at most [`CONNECT_CHUNK`], and waits for
/// each dial to finish, as a legacy round does. Configured peers are dialled as manual
/// connections while not connected or backed off, which only a failed dial does (Q1). A full
/// set dials one more, as legacy, to replace an underserving connection it names for `admit` to
/// swap out (C6), and none swapped out itself in the last [`SWAP_BACK_AFTER`]. The backups go
/// first, then untried addresses, then those turned away for a bad lag, which take turns, with
/// one slot kept for them when nothing is connected, as legacy's discoverer. None starts while an
/// earlier round is deciding, as legacy's rounds run one at a time (BL-1195).
///
/// [`SWAP_BACK_AFTER`]: crate::network::limits::SWAP_BACK_AFTER
async fn fill(core: &NetCore, shared: &Shared, policy: &Policy) {
    let deficit = shared.max_peers.saturating_sub(shared.admitted());
    let now = core.clock().steady();
    let swap = (deficit == 0).then(|| shared.swap_due(now)).flatten();
    if deficit == 0 && swap.is_none() {
        return;
    }
    if shared.deciding(core) {
        shared.swap_wanted.fetch_or(swap.is_some(), Ordering::Relaxed);
        return;
    }
    let want = (deficit.max(1) + DIAL_MARGIN).min(CONNECT_CHUNK);
    let (probed, backups, swapped_out) = {
        let sup = &mut *shared.supervisor.lock();
        (sup.swap, sup.round) = (swap, sup.round + 1);
        sup.rounds.entry(sup.round).or_default().dialling = true;
        let (probed, backups) = sup.probed();
        let swapped_out = swap.map(|_| sup.swapped_out(now)).unwrap_or_default();
        (probed, backups, swapped_out)
    };
    let (connected, now_s) = (connected(core), core.clock().node_now().0);
    let usable = |at: &SocketAddr| {
        let ip = Service::from_socket_addr(*at).addr;
        let banned = policy.addrman
            && (core.banlist().is_discouraged(&ip) || core.banlist().is_banned(&ip, now_s));
        !banned
            && !connected.contains(at)
            && !swapped_out.contains(at)
            && !shared.backed_off(*at, now)
            && (policy.addrman || policy.pinned.contains(at))
    };
    let (backups, turned_away) = probed.split_at(backups);
    let turned_away: Vec<_> = turned_away.iter().filter(|at| usable(at)).collect();
    let reserved = usize::from(shared.admitted() == 0 && !turned_away.is_empty());
    let plain = |at: &SocketAddr| Address {
        service: Service::from_socket_addr(*at),
        ..Address::default()
    };
    let mut picked: Vec<_> =
        backups.iter().filter(|at| usable(at)).take(want - reserved).map(plain).collect();
    let untried = |at: &SocketAddr| !probed.contains(at) && usable(at);
    let room = want - reserved - picked.len();
    if policy.addrman {
        picked.extend(picks(core, room, untried));
    } else {
        picked.extend(policy.pinned.iter().filter(|at| untried(at)).take(room).map(plain));
    }
    let missing = want - picked.len();
    let turn = turned_away.into_iter().choose_multiple(&mut rand::rng(), missing);
    picked.extend(turn.into_iter().map(plain));
    {
        let sup = &mut *shared.supervisor.lock();
        let picked = picked.iter().filter_map(|addr| addr.service.to_socket_addr());
        for at in picked {
            sup.probed.remove(&at);
        }
    }
    let kind = match policy.addrman {
        true => ConnectionType::OutboundFullRelay,
        false => ConnectionType::Manual,
    };
    join_all(picked.into_iter().map(|addr| dial(core, shared, policy, addr, kind))).await;
    shared.supervisor.lock().rounds.values_mut().for_each(|round| round.dialling = false);
}

fn connected(core: &NetCore) -> HashSet<SocketAddr> {
    core.peers().iter().filter_map(|peer| peer.addr().service.to_socket_addr()).collect()
}

/// Up to `want` IP addresses from `select` alone, with no last-try skip or netgroup limit
/// (D21), skipping one not `usable`: connected, backed off (R-a, R-b), discouraged (R-c) or
/// probed. A round ends once every address AddrMan has came up.
fn picks(core: &NetCore, want: usize, usable: impl Fn(&SocketAddr) -> bool) -> Vec<Address> {
    let now_s = core.clock().node_now().0;
    let mut picks = Vec::new();
    let (size, mut seen) = (core.addrman().size(None, None), HashSet::new());
    for _ in 0..SELECT_TRIES {
        if picks.len() == want || seen.len() == size {
            break;
        }
        let Some(Selected {
            addr,
            ..
        }) = core.addrman().select(false, None, now_s)
        else {
            break;
        };
        let usable = addr.service.to_socket_addr().is_some_and(|at| usable(&at));
        if seen.insert(addr.service.clone()) && usable {
            picks.push(addr);
        }
    }
    picks
}

/// Opens `addr` as a `conn_type` connection and waits until its handshake completes or
/// it closes, closing it at [`CONNECT_DEADLINE`] from the dial unless `admit` took it first
/// (S6b r1 M-1). That one deadline replaces legacy's 10 s V2 and 5 s version/verack limits
/// (plan R-e, DEC-2748 (D)). A failed connect, or a dial dropped inside `open`, backs the
/// address off here (DEC-2748 (B)), a connection closed before its handshake in `finalize`; a
/// refused open is not a failure (R-b). A V2 dial `finalize` spares for a V1 retry (R-k) is
/// opened once more over V1 with the same target and type, inside the same deadline, as legacy's
/// connect retries it (S6c r1 M-2), and that dial counts as any other.
async fn dial(
    core: &NetCore,
    shared: &Shared,
    policy: &Policy,
    addr: Address,
    conn_type: ConnectionType,
) {
    let Some(at) = addr.service.to_socket_addr() else {
        return;
    };
    let use_v2 = policy.use_v2(shared, at, core.clock().steady());
    let req = |use_v2, count_failure| OpenRequest {
        use_v2,
        target: Target::Addr(addr.clone()),
        conn_type,
        count_failure,
        grant: None,
        masternode: false,
        masternode_probe: false,
    };
    let deadline = tokio::time::Instant::now() + CONNECT_DEADLINE;
    let first = req(use_v2, conn_type != ConnectionType::Manual);
    let Some(peer) = attempt(core, shared, policy, at, first, deadline).await else {
        return;
    };
    if use_v2 && shared.v1_retries.lock().remove(&peer).is_some() {
        attempt(core, shared, policy, at, req(false, false), deadline).await;
    }
}

/// One open of `req`, settled or closed at the dial's `deadline`, and its connection once opened.
async fn attempt(
    core: &NetCore,
    shared: &Shared,
    policy: &Policy,
    at: SocketAddr,
    req: OpenRequest,
    deadline: tokio::time::Instant,
) -> Option<dash_p2p::PeerId> {
    let mut failing = Failing(Some((shared, core, at)), "stopped inside open".into());
    let open = tokio::time::timeout_at(deadline, policy.dialer.open(core, req)).await;
    let peer = match open.unwrap_or_else(|_| Err(OpenError::Connect("connect deadline".into()))) {
        Ok(peer) => peer,
        Err(e @ (OpenError::Connect(_) | OpenError::Resolve(_))) => {
            failing.1 = format!("{e:?}");
            return None;
        }
        Err(_) => {
            failing.disarm();
            return None;
        }
    };
    failing.disarm();
    let settled = async {
        loop {
            let wake = shared.settled.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if shared.dial_settled(&peer) {
                break;
            }
            wake.await;
        }
    };
    if tokio::time::timeout_at(deadline, settled).await.is_err() {
        shared.dial_expired(core, peer.id());
    }
    Some(peer.id())
}

/// A dial still inside `open`: dropped there, by a failed connect, the deadline or `stop`'s
/// abort, it backs its address off, as legacy fails each dial its round or shutdown cuts short.
struct Failing<'a>(Option<(&'a Shared, &'a NetCore, SocketAddr)>, String);

impl Failing<'_> {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for Failing<'_> {
    fn drop(&mut self) {
        if let Some((shared, core, at)) = self.0.take() {
            shared.dial_failed(at, core.clock().steady());
            shared.pinned_failed(at, &self.1);
        }
    }
}

impl Shared {
    /// The admitted connections not closing: legacy's peer set.
    pub(super) fn admitted(&self) -> usize {
        self.conns.lock().values().filter(|c| c.admitted.is_some() && !c.closing).count()
    }

    /// Whether `peer`'s handshake completed with the services we need, or `finalize` removed
    /// it, which it does in the section that writes its V1 retry (S6c r1 B-1).
    pub(super) fn dial_settled(&self, peer: &PeerHandle) -> bool {
        self.conns.lock().get(&peer.id()).is_none_or(|c| c.dialed)
    }

    /// Ends `peer`'s dial at its deadline unless its handshake completed. A connection already
    /// closing is only marked, so `finalize` counts it failed with no V1 retry; the mark and
    /// `admit`'s check share the `conns` lock (S6b r1 M-1).
    pub(super) fn dial_expired(&self, core: &NetCore, peer: dash_p2p::PeerId) {
        let mut conns = self.conns.lock();
        if let Some(conn) = conns.get_mut(&peer).filter(|c| !c.dialed) {
            conn.local_close = true;
            if !conn.closing {
                core.disconnect(peer, Why::Processor("connect deadline"));
            }
        }
    }

    /// Ends `conn`'s dial as made and its back-off, as legacy's `dialed`.
    pub(super) fn dialed(&self, conn: &mut super::Conn) {
        conn.dialed = true;
        self.dial_backoff.lock().remove(&conn.id.addr());
        self.settled.notify_waiters();
    }

    /// A dial dash-p2p closed at `version`. A peer lacking the services legacy requires is backed
    /// off for a day, as `admit` does for one dash-p2p keeps. One of a protocol below dash-p2p's
    /// minimum, which legacy admits, is made (DEC-2748 (C)). Both are read from the message, as
    /// `Peer::version` is set only after that close. A connection already closing or closed by
    /// the router stays as it is, as in `admit`.
    pub(super) fn turned_away(&self, core: &NetCore, peer: &PeerHandle, payload: &[u8]) {
        let (Some(version), Some(services)) = (payload.get(..4), payload.get(4..12)) else {
            return;
        };
        let version = i32::from_le_bytes(version.try_into().expect("4 bytes"));
        let (services, required) =
            (u64::from_le_bytes(services.try_into().expect("8 bytes")), self.required.get());
        if peer.is_inbound() {
            return;
        }
        let mut conns = self.conns.lock();
        let Some(conn) = conns.get_mut(&peer.id()).filter(|c| !c.closing && !c.local_close) else {
            return;
        };
        if services & required != required {
            self.back_off_unserving(core, peer, conn.id.addr());
        } else if version < MIN_PEER {
            self.dialed(conn);
        }
    }

    /// Dials `addr` over V1 first for [`V1_FALLBACK`], dropping entries that ran out. At most
    /// [`BACKOFF_ENTRIES`] are kept, the oldest evicted first, which costs only one more V2 try.
    pub(super) fn fell_back(&self, addr: SocketAddr, now: Instant) {
        let mut table = self.v1_fallback.lock();
        table.retain(|_, until| *until > now);
        make_room(&mut table, &addr, |until| *until);
        table.insert(addr, now + V1_FALLBACK);
    }

    /// Counts a configured peer's failure in a row, a failed dial, a close before its admission
    /// or one after it with a tagged request unanswered (DEC-2760), and reports the fifth, once
    /// per streak; nothing else changes (C8, Q1).
    pub(super) fn pinned_failed(&self, addr: SocketAddr, last: &str) {
        let mut streaks = self.pinned.lock();
        let Some(failures) = streaks.get_mut(&addr) else {
            return;
        };
        *failures = failures.saturating_add(1);
        if *failures == PINNED_FAILING {
            let (failures, last) = (*failures, last.to_owned());
            self.send(NetworkEvent::PinnedPeerFailing {
                addr,
                failures,
                last,
            });
        }
    }

    /// Ends a configured peer's failing streak at its connection's first tagged response.
    pub(super) fn answered(&self, peer: &PeerHandle) {
        let mut conns = self.conns.lock();
        if let Some(conn) = conns.get_mut(&peer.id()).filter(|c| !c.answered) {
            conn.answered = true;
            self.pinned.lock().entry(conn.id.addr()).and_modify(|failures| *failures = 0);
        }
    }

    /// Whether `addr` has a live kick or dial-failure back-off, or is owed one (m-1).
    fn backed_off(&self, addr: SocketAddr, now: Instant) -> bool {
        self.supervisor.lock().rounds.values().any(|r| r.owed.iter().any(|o| o.1 == Some(addr)))
            || self.backoff.lock().get(&addr).is_some_and(|until| *until > now)
            || self.dial_backoff.lock().get(&addr).is_some_and(|(_, until)| *until > now)
    }

    /// Legacy's `Ban::DialFailed`: the address waits 2 s after its first failure, doubling to
    /// at most 60 s, never less than it waited already, until a handshake resets it. A dial of a
    /// swap round that failed while our link is stalled says nothing about the address: the swap
    /// stays wanted instead.
    pub(super) fn dial_failed(&self, addr: SocketAddr, now: Instant) {
        if self.link_looks_stalled() && self.supervisor.lock().swap.is_some() {
            return self.swap_wanted.store(true, Ordering::Relaxed);
        }
        let mut table = self.dial_backoff.lock();
        make_room(&mut table, &addr, |(_, until)| *until);
        let (fails, until) = table.entry(addr).or_insert((0, now));
        *fails += 1;
        let wait = MAX_DIAL_BACKOFF.min(Duration::from_secs(1 << (*fails).min(6)));
        *until = (*until).max(now + wait);
    }
}

/// Makes room for `addr` in a table of at most [`BACKOFF_ENTRIES`] by dropping the entry that
/// runs out soonest, which only ends that back-off early.
pub(super) fn make_room<V>(
    table: &mut HashMap<SocketAddr, V>,
    addr: &SocketAddr,
    until: impl Fn(&V) -> Instant,
) {
    if table.len() >= BACKOFF_ENTRIES && !table.contains_key(addr) {
        let soonest = table.iter().min_by_key(|(_, v)| until(v)).map(|(addr, _)| *addr);
        soonest.map(|addr| table.remove(&addr));
    }
}
