//! The drain: SPV's message handler over dash-p2p's receive queues (PLAN-r3 §2.5.1, §2.5.2).

use std::collections::{BTreeMap, VecDeque};
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dash_p2p::addr::on_addr;
use dash_p2p::gates::{self, Gate};
use dash_p2p::handshake::{on_sendaddrv2, on_verack, on_version, PeerNet};
use dash_p2p::ping::{maybe_send_ping, on_ping, on_pong};
use dash_p2p::{CommandString, NetCore, PeerHandle, RawMsg, ServiceFlags, Step};
use dashcore::consensus::encode::Error;
use dashcore::network::message::NetworkMessage;
use tokio::sync::oneshot::{self, error::TryRecvError};

use super::timers::Liveness;
use super::{router_ref, RouterHost, Shared};
use crate::bridge::BridgeError;
use crate::network::costs::Ledger as CostLedger;
use crate::network::hub::{Conn as _, Offer};
use crate::network::ledger::BlockReason;
use crate::network::registry::{Registry, SpvRoute};
use crate::network::{InboundMessage, MessageType, Misbehaviour, PeerId, PeerRef};

/// Messages one pass takes, one per connection per round, before the drain yields.
pub(super) const DRAIN_BUDGET: usize = 64;
/// The timer wake: pings fall due and time out on it.
pub(super) const TIMER_TICK: Duration = Duration::from_secs(1);
/// `runnable`'s key for `dispatch_local`'s pseudo-connection; dash-p2p's ids start at 0.
const LOCAL: dash_p2p::PeerId = -1;

/// Messages the drain counted and dropped: the registry's ignored and unknown commands, and
/// transactions while mempool tracking is off.
#[derive(Default)]
pub(super) struct Counts {
    pub ignored: AtomicU64,
    pub unknown: AtomicU64,
    pub mempool_off: AtomicU64,
}

/// A live connection and the per-peer state dash-p2p's handlers keep for SPV.
struct Link {
    peer: PeerHandle,
    id: PeerId,
    our_services: ServiceFlags,
    net: PeerNet,
    book: Arc<CostLedger>,
    /// Nothing more is taken from the connection until its `headers2` here is delivered.
    unpacking: Option<Unpacking>,
    /// Whether a transaction it sent was dropped and logged while mempool tracking is off.
    sent_tx: bool,
}

/// A `headers2`'s X11 work on the blocking pool, as the legacy reader does it, with its kind and
/// wire size.
struct Unpacking(oneshot::Receiver<Unpacked>, MessageType, u64);
type Unpacked = Result<InboundMessage, BridgeError>;

pub(super) struct Drain {
    core: Arc<NetCore>,
    shared: Arc<Shared>,
    registry: Registry,
    links: BTreeMap<dash_p2p::PeerId, Link>,
    /// Connections to take a message from, in round-robin order. While the hub's budget is used
    /// up it is kept as the budget-wait set, and no connection is taken from.
    runnable: VecDeque<dash_p2p::PeerId>,
    /// Every connection is read-blocked for `Budget` until the hub has room again.
    budget: bool,
    liveness: Liveness,
}

impl Drain {
    pub(super) fn new(core: Arc<NetCore>, shared: Arc<Shared>) -> Self {
        let (registry, links, runnable) = Default::default();
        Self {
            core,
            shared,
            registry,
            links,
            runnable,
            budget: false,
            liveness: Liveness::default(),
        }
    }

    /// Runs passes until the router aborts it. It registers for wakes before its final scan, so
    /// a wake that comes between the scan and the park ends the park. The hub's space wake, which
    /// keeps its permit, ends the park when a parked connection resumes or the budget has room.
    /// A park ends by the time the timer pass is due.
    pub(super) async fn run(mut self) {
        let shared = self.shared.clone();
        loop {
            let woken = shared.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            self.resume();
            self.scan();
            while self.pass() == DRAIN_BUDGET {
                tokio::task::yield_now().await;
                self.resume();
                self.scan();
            }
            #[cfg(test)]
            tokio::task::yield_now().await;
            let tick = self.liveness.next_sleep(self.core.clock().steady());
            tokio::select! {
                () = woken => {}
                () = shared.hub.space().notified() => {}
                () = tokio::time::sleep(tick) => {}
            }
        }
    }

    /// Ends the read blocks the hub has lifted: `Park` on each connection it resumed, and `Budget`
    /// on every connection once its budget has room again (§2.2.6).
    fn resume(&mut self) {
        let (ledger, now) = (&self.shared.ledger, self.core.clock().steady());
        for peer in self.shared.hub.resumed() {
            ledger.unblock(peer.id(), BlockReason::Park, now);
        }
        if self.budget && self.shared.hub.may_poll() {
            ledger.unblock_all(BlockReason::Budget, now);
            self.budget = false;
        }
    }

    /// Makes every live connection runnable: a wake does not say which connection it is for.
    fn scan(&mut self) {
        let now_us = self.core.clock().node_now_micros();
        let peers = self.core.peers();
        let conns = self.shared.conns.lock();
        self.links.retain(|key, _| conns.get(key).is_some_and(|c| !c.closing));
        for peer in peers.iter() {
            if let Some(conn) = conns.get(&peer.id()).filter(|c| !c.closing) {
                self.links.entry(peer.id()).or_insert_with(|| Link {
                    peer: peer.clone(),
                    id: conn.id,
                    our_services: conn.our_services,
                    net: PeerNet::new(now_us),
                    book: conn.book.clone(),
                    unpacking: None,
                    sent_tx: false,
                });
            }
        }
        drop(conns);
        let local = (!self.shared.local.lock().is_empty()).then_some(LOCAL);
        for &key in self.links.keys().chain(&local) {
            if !self.runnable.contains(&key) {
                self.runnable.push_back(key);
            }
        }
    }

    /// Takes one message per runnable connection per round until none is runnable, the budget
    /// is spent or the hub's budget is used up, then pings every handshaken connection,
    /// read-blocked ones included, so a first ping goes ahead of the first routed requests, runs
    /// the timer pass when it is due, so the work an expiry frees is routed in this pass, and
    /// routes the ledger's requests, as Core's `SendMessages` follows `ProcessMessages` (per
    /// pass, not per message). Returns how many messages it took.
    fn pass(&mut self) -> usize {
        let mut taken = 0;
        while taken < DRAIN_BUDGET && !self.spent() {
            let Some(key) = self.runnable.pop_front() else {
                break;
            };
            let more = if key == LOCAL {
                self.local()
            } else {
                self.take(key)
            };
            let Some(more) = more else {
                continue;
            };
            taken += 1;
            #[cfg(test)]
            self.shared.popped.lock().push(key);
            if more {
                self.runnable.push_back(key);
            }
        }
        self.spent();
        let now_us = self.core.clock().node_now_micros();
        for link in self.links.values_mut() {
            if link.peer.successfully_connected() && !link.peer.disconnect_requested() {
                maybe_send_ping(&self.core, &link.peer, &mut link.net.ping, now_us);
            }
        }
        #[cfg(test)]
        let manual = self.shared.hooks.manual.load(Ordering::Relaxed);
        #[cfg(not(test))]
        let manual = false;
        if !manual {
            self.liveness.check(&self.core, &self.shared);
            self.shared.route(&self.core);
        }
        taken
    }

    /// Read-blocks every connection for `Budget` once the hub's budget is used up; returns whether.
    fn spent(&mut self) -> bool {
        if !self.budget && !self.shared.hub.may_poll() {
            self.shared.ledger.block_all(BlockReason::Budget, self.core.clock().steady());
            self.shared.conns.lock().values_mut().for_each(|c| {
                c.blocks += 1;
                c.ping_blocked |= c.ping_ms.is_none();
            });
            self.budget = true;
        }
        self.budget
    }

    /// Takes one message from `key` and handles it, returning whether more wait.
    fn take(&mut self, key: dash_p2p::PeerId) -> Option<bool> {
        let link = self.links.get_mut(&key)?;
        let peer = &link.peer;
        if peer.disconnect_requested()
            || peer.pause_send()
            || self.shared.ledger.is_blocked(link.id)
        {
            return None;
        }
        if let Some(Unpacking(mut done, kind, wire)) = link.unpacking.take() {
            match done.try_recv() {
                Err(TryRecvError::Empty) => link.unpacking = Some(Unpacking(done, kind, wire)),
                Ok(msg) => arrived(&self.core, &self.shared, link, kind, wire, msg),
                Err(TryRecvError::Closed) => closed(&self.core, link, "its headers2 task failed"),
            }
            return link.unpacking.is_none().then_some(true);
        }
        let polled = self.core.pop(peer)?;
        dispatch(&self.core, &self.shared, &mut self.registry, link, polled.msg);
        Some(polled.more)
    }

    /// Delivers one `dispatch_local` message as from the pseudo-connection `0.0.0.0:0`.
    fn local(&mut self) -> Option<bool> {
        if self.shared.ledger.is_blocked(local_id()) {
            return None;
        }
        let msg = self.shared.local.lock().pop_front()?;
        let route = self.registry.route(&CommandString::from_static(msg.cmd()));
        if let SpvRoute::LedgerThen(kind) | SpvRoute::Subscribed(kind) = route {
            deliver(&self.core, &self.shared, None, kind, msg);
        }
        Some(!self.shared.local.lock().is_empty())
    }
}

/// Runs one message through Core's gates, never refusing transactions (B1/R5), then the
/// branch the registry names.
fn dispatch(
    core: &NetCore,
    shared: &Arc<Shared>,
    registry: &mut Registry,
    link: &mut Link,
    msg: RawMsg,
) {
    let (peer, now_us) = (&link.peer, core.clock().node_now_micros());
    if gates::admit(peer, &msg.cmd, now_us.div_euclid(1_000_000), false) != Gate::Admit {
        return;
    }
    let counts = &shared.counts;
    let step = match registry.route(&msg.cmd) {
        SpvRoute::Handshake => match msg.cmd.as_str() {
            "version" => {
                let inputs = shared.inputs(core, link.our_services);
                let id = &shared.identity;
                let payload = &msg.payload;
                let step =
                    on_version(core, peer, id, &inputs, &mut link.net, payload, &mut RouterHost);
                if step == Step::Disconnect {
                    shared.turned_away(core, peer, payload);
                }
                step
            }
            "verack" => {
                let step = on_verack(core, peer, &shared.identity, &link.net, &mut RouterHost);
                if step == Step::Done {
                    shared.admit(core, peer, link.net.starting_height);
                }
                step
            }
            _ => on_sendaddrv2(core, peer, &mut link.net),
        },
        SpvRoute::Ping => on_ping(core, peer, &msg.payload),
        SpvRoute::Pong => {
            let first = link.net.ping.last_us.is_none();
            let step = on_pong(peer, &mut link.net.ping, &msg.payload, msg.recv_us);
            if let Some(ping_us) = link.net.ping.last_us.filter(|_| first) {
                shared.pinged(core, peer, ping_us, msg.recv_us);
            }
            step
        }
        SpvRoute::Addr => {
            let v2 = msg.cmd.as_str() == "addrv2";
            let intake = on_addr(core, peer, &mut link.net.addr, &msg.payload, v2, now_us);
            // SPV relays no addresses and keeps no score (DEC-2645 Q10).
            if let Some((score, why)) = intake.misbehaving {
                tracing::debug!(target: "dash_spv::network", "peer={} scored {score}: {why}", peer.id());
            }
            intake.step.unwrap_or(Step::Done)
        }
        SpvRoute::Subscribed(MessageType::Tx) if !shared.relay => {
            if !mem::replace(&mut link.sent_tx, true) {
                tracing::info!(target: "dash_spv::network", "peer={} sent a transaction while mempool tracking is off; dropping its transactions", peer.id());
            }
            count(&counts.mempool_off)
        }
        SpvRoute::LedgerThen(kind) | SpvRoute::Subscribed(kind) => {
            inbound(core, shared, link, kind, msg);
            return;
        }
        SpvRoute::Ignore => count(&counts.ignored),
        SpvRoute::Unknown => count(&counts.unknown),
    };
    if let Step::Throw(throw) = step {
        tracing::debug!(target: "dash_spv::network", "{}", throw.log_line(&msg.cmd, msg.payload.len()));
    }
}

/// Decodes a payload the registry routes to the ledger or a subscriber, copying it once into the
/// V2 contents `consensus_decode_v2` reads: the extended-format byte, the command, the payload
/// (DEC-2645 (7)).
pub(super) fn decode(cmd: &CommandString, payload: &[u8]) -> Result<NetworkMessage, Error> {
    let mut contents = Vec::with_capacity(1 + 12 + payload.len());
    contents.push(0);
    contents.extend_from_slice(cmd.as_bytes());
    contents.extend_from_slice(payload);
    NetworkMessage::consensus_decode_v2(&contents)?.ok_or(Error::ParseFailed("unrouted command"))
}

/// Decodes, settles, then matches and offers a message, a `headers2` once decompressed on the
/// blocking pool; a decode failure is handled as the legacy reader does (DEC-2645 (3)).
fn inbound(core: &NetCore, shared: &Arc<Shared>, link: &mut Link, kind: MessageType, msg: RawMsg) {
    let from = router_ref(link.id, &link.peer);
    let decoded = match decode(&msg.cmd, &msg.payload) {
        Ok(decoded) => decoded,
        Err(Error::Io(e)) => return closed(core, link, e),
        Err(_) => return shared.misbehaving(core, &from, Misbehaviour::Undecodable),
    };
    let wire = msg.raw_size as u64;
    if !matches!(decoded, NetworkMessage::NotFound(_)) {
        link.book.settle_untracked(&decoded, wire);
    }
    let NetworkMessage::Headers2(compressed) = decoded else {
        return arrived(core, shared, link, kind, wire, Ok(InboundMessage::new(decoded)));
    };
    let (sender, done) = oneshot::channel();
    let shared = shared.clone();
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        assert!(!*shared.hooks.headers2.blocking_lock(), "a test failed this task");
        let _ = sender.send(InboundMessage::decompressed(&compressed));
        shared.wake.notify_waiters();
    });
    link.unpacking = Some(Unpacking(done, kind, wire));
}

/// Delivers a decoded message from `link`, or reports a `headers2` that did not decompress.
fn arrived(
    core: &NetCore,
    shared: &Shared,
    link: &Link,
    kind: MessageType,
    wire: u64,
    msg: Result<InboundMessage, BridgeError>,
) {
    let from = router_ref(link.id, &link.peer);
    match msg {
        Ok(mut msg) => {
            msg.wire = wire;
            deliver(core, shared, Some(link), kind, msg.with_sender(from));
        }
        Err(e) => {
            tracing::warn!(target: "dash_spv::network", "headers2 from {} failed to decompress: {e}", from.addr());
            shared.misbehaving(core, &from, Misbehaviour::Undecodable);
        }
    }
}

fn closed(core: &NetCore, link: &Link, why: impl std::fmt::Display) {
    tracing::error!(target: "dash_spv::network", "{} disconnected: {why}", link.id.addr());
    core.disconnect(link.peer.id(), dash_p2p::Why::Processor("unreadable"));
}

pub(super) fn local_id() -> PeerId {
    PeerId::synthetic(([0, 0, 0, 0], 0).into())
}

/// Matches `msg` in the ledger, a `notfound` through its single entry point and every other
/// reply through `response` whether or not it answers anything (O14.1), settles the records it
/// answers, then offers it to the hub if a subscriber takes its kind (§2.5.2). A parked delivery
/// read-blocks its connection; a closing one is closed in the hub instead, as `finalize` already
/// resolved it in the ledger.
fn deliver(
    core: &NetCore,
    shared: &Shared,
    link: Option<&Link>,
    kind: MessageType,
    msg: InboundMessage,
) {
    let (id, book) = link.map_or((local_id(), None), |link| (link.id, Some(&link.book)));
    let (ledger, wire) = (&shared.ledger, msg.wire);
    let (matched, mut settle) = match &*msg {
        NetworkMessage::NotFound(inv) => {
            let settled = ledger.not_found(id, inv);
            if let Some(book) = book.filter(|_| settled.is_empty()) {
                book.settle_untracked(&msg, wire);
            }
            (None, settled)
        }
        reply => (ledger.response(id, reply), Vec::new()),
    };
    let matched = matched.unwrap_or_default();
    if let Some(link) = link.filter(|_| matched.tag.is_some()) {
        shared.answered(&link.peer);
    }
    settle.extend(matched.settle);
    if let Some(book) = book {
        settle.into_iter().for_each(|charge| book.settle_id(charge, wire));
        if let Some(charge) = matched.accrue {
            book.add_bytes(charge, wire);
        }
    }
    let Some(bytes) = msg.retained_bytes().filter(|_| shared.hub.wants(kind)) else {
        return;
    };
    let from = msg.sender().cloned().unwrap_or_else(|| PeerRef::local(id));
    let tag = matched.tag.map(|tag| (tag, ()));
    #[cfg(test)]
    (*shared.hooks.offer.lock())();
    let mut conns = shared.conns.lock();
    let offer = shared.hub.offer(from, kind, Arc::new(msg), bytes, tag);
    if link.is_some_and(|link| conns.get(&link.peer.id()).is_none_or(|c| c.closing)) {
        shared.hub.disconnect(id.key());
    } else if !matches!(offer, Ok(Offer::Delivered)) {
        ledger.block(id, BlockReason::Park, core.clock().steady());
        if let Some(conn) = link.and_then(|link| conns.get_mut(&link.peer.id())) {
            conn.blocks += 1;
            conn.ping_blocked |= conn.ping_ms.is_none();
        }
    }
}

fn count(n: &AtomicU64) -> Step {
    n.fetch_add(1, Ordering::Relaxed);
    Step::Ignored
}
