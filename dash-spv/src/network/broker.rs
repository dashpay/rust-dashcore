use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use dashcore::hash_types::InstantSendLockHash;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::BlockHash;
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;

use crate::network::costs::ResponseCosts;
use crate::network::peer::{PeerHandle, PeerId};

const KICKING_ATTEMPTS: u32 = 2;
/// How many timeouts a request lives on bytes of a message still arriving, without an
/// answer. A big answer on a slow link must fit, but a message that never finishes must
/// not keep its request alive forever.
pub(super) const ANSWER_TIMEOUTS: u32 = 6;
const HEDGE_AFTER: Duration = Duration::from_secs(2);
/// A request on the wire this long gets a second copy even while its peer delivers other
/// replies, unless [`HEDGE_QUEUE_FACTOR`] gives it longer.
const HEDGE_OVERDUE: Duration = Duration::from_secs(10);
/// A request may wait this many times its peer's queue at send before a second copy goes to a
/// peer still delivering. A queue can hold many seconds of work, and a copy sent while the batch
/// merely waits in it is downloaded twice.
const HEDGE_QUEUE_FACTOR: f64 = 2.0;
/// A peer that refused a request is not asked for it again for this long. A refusal can come
/// from a gap the peer closes later, such as a filter index still being built, so it lapses.
const REFUSAL_HELD: Duration = Duration::from_secs(10);
/// How long one routing pass may spend writing bound requests. A peer that stops reading holds
/// each write for up to `WRITE_TIMEOUT`, and the sync requests to every peer wait behind it.
const BOUND_WRITE_TIME: Duration = Duration::from_millis(100);
/// A request bound to its holders that is still queued this long after it was registered is
/// dropped. Each announcing peer's request allowance then bounds the backlog it can build.
const BOUND_QUEUE_TTL: Duration = Duration::from_secs(60);
const MIN_IN_FLIGHT_PER_CLASS: usize = 4;
const MSG_CLASSES: usize = 5;
const DRAIN_PRIORITY: [MsgClass; MSG_CLASSES] =
    [MsgClass::Other, MsgClass::Blocks, MsgClass::CFilters, MsgClass::CfHeaders, MsgClass::Headers];

/// De-dup, timeout and retry key of a request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RequestKey {
    /// Locator's first hash.
    Headers(BlockHash),
    /// Stop hash.
    CfHeaders(BlockHash),
    /// Stop hash.
    CFilters(BlockHash),
    MnListDiff(BlockHash),
    Block(BlockHash),
    InstantLock(InstantSendLockHash),
}

/// Returns the keys of the blocks and InstantLocks among `inv`, the only inventory requests that
/// are keyed.
pub(super) fn inventory_keys(inv: &[Inventory]) -> Vec<RequestKey> {
    inv.iter()
        .filter_map(|i| match i {
            Inventory::Block(h) => Some(RequestKey::Block(*h)),
            Inventory::InstantSendLock(h) => Some(RequestKey::InstantLock(*h)),
            _ => None,
        })
        .collect()
}

pub fn request_keys(msg: &NetworkMessage) -> Vec<RequestKey> {
    match msg {
        NetworkMessage::GetHeaders(m) | NetworkMessage::GetHeaders2(m) => {
            m.locator_hashes.first().map(|h| RequestKey::Headers(*h)).into_iter().collect()
        }
        NetworkMessage::GetCFHeaders(m) => vec![RequestKey::CfHeaders(m.stop_hash)],
        NetworkMessage::GetCFilters(m) => vec![RequestKey::CFilters(m.stop_hash)],
        NetworkMessage::GetMnListD(m) => vec![RequestKey::MnListDiff(m.block_hash)],
        NetworkMessage::GetData(inv) => inventory_keys(inv),
        _ => Vec::new(),
    }
}

enum ReqState {
    Queued(Retry),
    OnWire(Box<OnWire>),
    /// The whole reply was received and waits for its manager to release the key.
    Arrived,
}

struct OnWire {
    /// The connection, not the address: a late close of an old connection must not
    /// pull back the work of a new one to the same address.
    peer: PeerId,
    /// Refreshed by every answer and by bytes of a message still arriving, since a big
    /// answer can take longer than a timeout to arrive.
    last_progress: Instant,
    /// Refreshed only by answers, so a block still arriving slowly can be hedged and a
    /// message that never finishes cannot keep the request alive forever.
    last_answer: Instant,
    sent: Instant,
    /// How long after `sent` the request is overdue although its peer keeps delivering.
    overdue_after: Duration,
    msg: NetworkMessage,
    height: u32,
    /// The peers sent a further copy, any of which can settle the request.
    hedges: Vec<PeerId>,
    retry: Retry,
}

/// Why requests go back to the queue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Requeue {
    /// Their connection closed.
    Lost,
    /// Their peer did not answer in time, skipped them or sent `notfound`.
    Refused,
}

/// What earlier attempts of a request taught.
#[derive(Default)]
struct Retry {
    attempts: u32,
    /// Peers that let the request expire, skipped it or sent `notfound`, and when.
    refused: HashMap<SocketAddr, Instant>,
    /// The peers that announced the reply, the only ones the request is asked of. `None` lets
    /// any peer that did not refuse it be asked.
    holders: Option<Vec<PeerId>>,
    /// When a request bound to its holders was registered.
    registered: Option<Instant>,
}

impl Retry {
    fn refuse(&mut self, addr: SocketAddr) {
        self.refused.retain(|_, at| at.elapsed() < REFUSAL_HELD);
        self.refused.insert(addr, Instant::now());
    }

    /// Whether the peer at `addr` refused the request within [`REFUSAL_HELD`].
    fn refused_by(&self, addr: SocketAddr) -> bool {
        self.refused.get(&addr).is_some_and(|at| at.elapsed() < REFUSAL_HELD)
    }
}

impl OnWire {
    /// Whether the request waited long enough for a second copy: its peer answered nothing
    /// for [`HEDGE_AFTER`], or the request has been on the wire for `overdue_after`.
    fn overdue(&self) -> bool {
        self.last_answer.elapsed() >= HEDGE_AFTER || self.sent.elapsed() >= self.overdue_after
    }

    /// Records `peer` as the holder of a further copy and returns what to send it. Recorded
    /// before the send, so [`Broker::requeue_from`] clears it if `peer` goes meanwhile.
    fn hedge_to(&mut self, peer: &PeerHandle) -> (NetworkMessage, u32, PeerHandle) {
        tracing::debug!(
            target: "dash_spv::network",
            "hedge at {}: on the wire {:.1}s at {} (overdue after {:.1}s, silent {:.1}s), copy to {}",
            self.height,
            self.sent.elapsed().as_secs_f64(),
            self.peer.addr(),
            self.overdue_after.as_secs_f64(),
            self.last_answer.elapsed().as_secs_f64(),
            peer.addr(),
        );
        self.hedges.push(peer.id());
        (self.msg.clone(), self.height, peer.clone())
    }
}

/// The request queue plus the registry of every keyed request in play, queued, on the
/// wire or arrived. A key stays registered until released, so re-declaring it sends nothing.
pub struct Broker {
    queue: MsgQueue,
    requests: Mutex<HashMap<RequestKey, ReqState>>,
}

impl Broker {
    pub fn new() -> Self {
        Self {
            queue: MsgQueue::new(),
            requests: Mutex::new(HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn wake(&self) {
        self.queue.notify.notify_one();
    }

    pub async fn notified(&self) {
        self.queue.notify.notified().await
    }

    pub async fn enqueue(&self, height: u32, msg: NetworkMessage) {
        self.register(height, msg, None).await;
    }

    /// Queues `msg`, a request `peer` announced it can answer. It is asked only of `peer` and
    /// of the peers that announce it while it is registered. Returns `false` if it arrived or
    /// `peer` is already to be asked.
    pub async fn enqueue_from(&self, peer: PeerId, msg: NetworkMessage) -> bool {
        self.register(0, msg, Some(peer)).await
    }

    /// Returns whether `msg` was queued or `holder` newly added to its registered request.
    async fn register(&self, height: u32, msg: NetworkMessage, holder: Option<PeerId>) -> bool {
        let keys = request_keys(&msg);
        if !keys.is_empty() {
            let mut reqs = self.requests.lock().await;
            let mut registered = false;
            let mut added = false;
            for key in &keys {
                let Some(state) = reqs.get_mut(key) else {
                    continue;
                };
                registered = true;
                let holders = match state {
                    ReqState::Queued(retry) => retry.holders.as_mut(),
                    ReqState::OnWire(o) => o.retry.holders.as_mut(),
                    ReqState::Arrived => None,
                };
                if let (Some(holders), Some(peer)) = (holders, holder) {
                    if !holders.contains(&peer) {
                        holders.push(peer);
                        added = true;
                    }
                }
            }
            if registered {
                return added;
            }
            for key in keys {
                let retry = Retry {
                    holders: holder.map(|peer| vec![peer]),
                    registered: holder.map(|_| Instant::now()),
                    ..Retry::default()
                };
                reqs.insert(key, ReqState::Queued(retry));
            }
        }
        self.queue.push(height, msg).await;
        true
    }

    /// Unregisters `key`. If its request was on the wire, wakes the router to send more.
    /// If it was still queued, drops it unless another of its keys is still registered,
    /// since sent later it would go out untracked or under a new request for the same key.
    pub async fn release(&self, key: &RequestKey) {
        let mut reqs = self.requests.lock().await;
        match reqs.remove(key) {
            Some(ReqState::OnWire(_)) => {
                drop(reqs);
                self.wake();
            }
            Some(ReqState::Queued(_)) => self.drop_queued(|k| k == key, &reqs).await,
            Some(ReqState::Arrived) | None => {}
        }
    }

    /// Drops the queued messages carrying a `dropped` key that no other registered key still
    /// needs.
    async fn drop_queued(
        &self,
        dropped: impl Fn(&RequestKey) -> bool,
        reqs: &HashMap<RequestKey, ReqState>,
    ) {
        self.queue
            .remove(|msg| {
                let keys = request_keys(msg);
                keys.iter().any(&dropped) && !keys.iter().any(|k| reqs.contains_key(k))
            })
            .await;
    }

    pub async fn clear(&self) {
        self.requests.lock().await.clear();
        self.queue.pop_n(self.queue.len()).await;
    }

    /// Re-queues the on-wire requests `matches` selects. A request bound to its holders is no
    /// longer asked of its carrier, which is gone, refused it or did not answer.
    async fn requeue(&self, matches: impl Fn(&RequestKey, &OnWire) -> bool, why: Requeue) -> usize {
        let retried: Vec<(u32, NetworkMessage)> = {
            let mut reqs = self.requests.lock().await;
            let keys: Vec<RequestKey> = reqs
                .iter()
                .filter_map(|(k, s)| match s {
                    ReqState::OnWire(o) if matches(k, o) => Some(k.clone()),
                    _ => None,
                })
                .collect();
            keys.into_iter()
                .filter_map(|key| match reqs.remove(&key) {
                    Some(ReqState::OnWire(o)) => {
                        let OnWire {
                            peer,
                            msg,
                            height,
                            mut retry,
                            ..
                        } = *o;
                        if let Some(holders) = retry.holders.as_mut() {
                            holders.retain(|holder| *holder != peer);
                        } else if why != Requeue::Lost {
                            retry.refuse(peer.addr());
                        }
                        reqs.insert(key, ReqState::Queued(retry));
                        Some((height, msg))
                    }
                    _ => None,
                })
                .collect()
        };
        let n = retried.len();
        self.queue.push_front_all(retried).await;
        n
    }

    /// Re-queues the requests of the `gone` peers. A request they only hedged stays with its
    /// peer and may be hedged again, since the copy is lost.
    pub async fn requeue_from(&self, gone: &HashSet<PeerId>) -> usize {
        for state in self.requests.lock().await.values_mut() {
            if let ReqState::OnWire(o) = state {
                o.hedges.retain(|hedge| !gone.contains(hedge));
            }
        }
        self.requeue(|_, o| gone.contains(&o.peer), Requeue::Lost).await
    }

    /// Retries elsewhere the requests among `keys` that `peer` carries and will not answer,
    /// as it sent `notfound` for them or answered a later one first.
    pub(super) async fn refused(&self, peer: PeerId, keys: &[RequestKey]) {
        if !keys.is_empty() {
            let keys: HashSet<&RequestKey> = keys.iter().collect();
            self.requeue(|k, o| o.peer == peer && keys.contains(k), Requeue::Refused).await;
        }
    }

    /// Settles `key` on arrival of its whole reply from `peer`, not when processed, since
    /// the wait for a manager is not the peer's. The first copy of a hedged request settles
    /// it. A request put back in the queue is settled by a copy from any peer, and its message
    /// dropped. The key stays registered until released, so a re-declare before then sends
    /// nothing, and a manager that cannot use the reply must release the key.
    pub async fn arrived(&self, peer: PeerId, key: RequestKey) {
        let mut reqs = self.requests.lock().await;
        match reqs.get(&key) {
            Some(ReqState::OnWire(o)) if o.peer == peer || o.hedges.contains(&peer) => {}
            Some(ReqState::Queued(_)) => {
                reqs.remove(&key);
                self.drop_queued(|k| *k == key, &reqs).await;
            }
            _ => return,
        }
        reqs.insert(key, ReqState::Arrived);
        drop(reqs);
        self.wake();
    }

    /// Peers answer in order, so any answer is progress on all of its requests.
    pub async fn progress(&self, peer: PeerId) {
        self.refresh(&[peer], true).await;
    }

    /// Bytes of a message still arriving from any of `peers` are progress on their requests.
    pub async fn receiving(&self, peers: &[PeerId]) {
        if !peers.is_empty() {
            self.refresh(peers, false).await;
        }
    }

    async fn refresh(&self, peers: &[PeerId], answered: bool) {
        let now = Instant::now();
        for state in self.requests.lock().await.values_mut() {
            if let ReqState::OnWire(o) = state {
                if peers.contains(&o.peer) {
                    o.last_progress = now;
                    if answered {
                        o.last_answer = now;
                    }
                }
            }
        }
    }

    /// Returns the peers of stalled requests, each with the earliest instant it is blamed from. A
    /// stall is a timeout without progress, or [`ANSWER_TIMEOUTS`] timeouts unanswered. Routed
    /// writes count toward [`KICKING_ATTEMPTS`], hedge copies do not. Past it, stalls blame no one.
    pub async fn expire(&self, timeout: impl Fn(&PeerId) -> Duration) -> HashMap<PeerId, Instant> {
        let now = Instant::now();
        self.drop_stale_bound(now).await;
        let mut culprits: HashMap<PeerId, Instant> = HashMap::new();
        let mut unanswerable = HashSet::new();
        for (key, state) in self.requests.lock().await.iter() {
            let ReqState::OnWire(o) = state else {
                continue;
            };
            let timeout = timeout(&o.peer);
            // Answers to other requests must not keep it at a peer that never sends it, and
            // the peer may simply have dropped the lock, so it is not blamed.
            if o.retry.holders.is_some() {
                if now.duration_since(o.sent) > timeout {
                    unanswerable.insert(key.clone());
                }
                continue;
            }
            let silent_since = if now.duration_since(o.last_answer) > timeout * ANSWER_TIMEOUTS {
                // Blamed from the answer, not the later bytes, so those bytes show our
                // link works and the peer is not held as a link stall.
                o.last_answer
            } else if now.duration_since(o.last_progress) > timeout {
                o.last_progress
            } else {
                continue;
            };
            if o.retry.attempts < KICKING_ATTEMPTS {
                let since = culprits.entry(o.peer).or_insert(silent_since);
                *since = (*since).min(silent_since);
            } else {
                tracing::debug!(
                    target: "dash_spv::network",
                    "{key:?} unanswered after {} attempts, retrying without kicking {}",
                    o.retry.attempts,
                    o.peer,
                );
                unanswerable.insert(key.clone());
            }
        }
        if !unanswerable.is_empty() {
            self.requeue(|k, _| unanswerable.contains(k), Requeue::Refused).await;
        }
        culprits
    }

    /// Drops the requests bound to their holders that are still queued [`BOUND_QUEUE_TTL`] after
    /// they were registered. A later announcement registers such a request again.
    async fn drop_stale_bound(&self, now: Instant) {
        let mut reqs = self.requests.lock().await;
        let stale: HashSet<RequestKey> = reqs
            .iter()
            .filter_map(|(key, state)| match state {
                ReqState::Queued(retry)
                    if retry
                        .registered
                        .is_some_and(|at| now.duration_since(at) > BOUND_QUEUE_TTL) =>
                {
                    Some(key.clone())
                }
                _ => None,
            })
            .collect();
        if !stale.is_empty() {
            reqs.retain(|key, _| !stale.contains(key));
            self.drop_queued(|key| stale.contains(key), &reqs).await;
        }
    }

    /// Sends what fits in the peers' byte caps, each message to the peer [`choose_peer`] picks. A
    /// request bound to its holders goes to one of them whatever their caps, up to
    /// [`BOUND_WRITE_TIME`] of such writes per pass, and is forgotten while none is connected.
    pub async fn route(&self, peers: &[PeerHandle], costs: &ResponseCosts) -> usize {
        if peers.is_empty() {
            return 0;
        }
        // A closed peer still listed is sent nothing, so its room would pop work that only
        // goes back to the queue and wakes the router again at once.
        let budget: u64 = peers
            .iter()
            .filter(|p| !p.is_closed())
            .map(|p| p.cap().saturating_sub(p.in_flight_bytes()))
            .sum();

        // A class with almost nothing on the wire goes first, so strict priority
        // never parks a stage.
        let mut guaranteed = [MIN_IN_FLIGHT_PER_CLASS; MSG_CLASSES];
        let (refusers, holders_at_start) = {
            let reqs = self.requests.lock().await;
            for state in reqs.values() {
                if let ReqState::OnWire(o) = state {
                    let slot = &mut guaranteed[classify(&o.msg) as usize];
                    *slot = slot.saturating_sub(1);
                }
            }
            (refusers(&reqs, peers), holders(&reqs))
        };
        if budget == 0 && holders_at_start.is_empty() {
            return 0;
        }
        let refuses = |peer: &PeerHandle, msg: &NetworkMessage| refuses(&refusers, peer, msg);
        let with_room: Vec<&PeerHandle> = peers.iter().filter(|p| has_room(p)).collect();
        // Bound requests wait for no room, so they spend none of the budget.
        let mut msgs = if holders_at_start.is_empty() {
            Vec::new()
        } else {
            let unbound = |m: &NetworkMessage| bound_to(&holders_at_start, m).is_none();
            self.queue.pop_guaranteed(u64::MAX, &[0; MSG_CLASSES], |_| 0, unbound).await
        };
        // A request every peer with room refused stays queued and costs no budget, so the
        // requests behind it still go out.
        if budget > 0 {
            let popped = self
                .queue
                .pop_guaranteed(
                    budget,
                    &guaranteed,
                    |m| costs.cost(m),
                    |m| {
                        bound_to(&holders_at_start, m).is_none()
                            && with_room.iter().all(|p| refuses(p, m))
                    },
                )
                .await;
            msgs.extend(popped);
        }
        // Read again, since a request registered after the first snapshot can be popped too, and
        // must go to its holders.
        let holders = {
            let reqs = self.requests.lock().await;
            msgs.retain(|(_, msg)| still_wanted(&reqs, msg));
            self::holders(&reqs)
        };
        let mut sent = 0;
        // Popped but unsent goes back: its key is registered, so a dropped message
        // would stall its pipeline.
        let mut unsent: Vec<(u32, NetworkMessage)> = Vec::new();
        let mut on_wire: Vec<(NetworkMessage, PeerId, Instant, Duration)> = Vec::new();
        let mut unheld: Vec<(u32, NetworkMessage)> = Vec::new();
        let mut bound_writes = Duration::ZERO;
        let mut msgs = msgs.into_iter();
        for (height, msg) in msgs.by_ref() {
            if let Some(bound) = bound_to(&holders, &msg) {
                if bound_writes >= BOUND_WRITE_TIME {
                    unsent.push((height, msg));
                    continue;
                }
                // Its reply is small and no other peer can be asked, so it waits for no room.
                let holding = peers.iter().filter(|p| !p.is_closed() && bound.contains(&p.id()));
                match choose_peer(holding, classify(&msg)) {
                    Some(peer) => {
                        let start = Instant::now();
                        sent += self.write(peer, height, msg, &mut on_wire, &mut unsent).await;
                        bound_writes += start.elapsed();
                    }
                    None => unheld.push((height, msg)),
                }
                continue;
            }
            // `peers` can be a snapshot taken before the timeout monitor closed one of them.
            let open = peers.iter().filter(|p| has_room(p));
            let willing = open.clone().filter(|p| !refuses(p, &msg));
            let Some(peer) = choose_peer(willing, classify(&msg)) else {
                unsent.push((height, msg));
                // The peers with room left refused this one, so the next may still go out.
                if open.clone().next().is_some() {
                    continue;
                }
                break;
            };
            sent += self.write(peer, height, msg, &mut on_wire, &mut unsent).await;
        }
        unsent.extend(msgs);
        if !unheld.is_empty() {
            let mut reqs = self.requests.lock().await;
            for (height, msg) in unheld {
                let keys = request_keys(&msg);
                // A peer can have announced it during the pass, even one that connected after
                // `peers` was read. The next pass reads the peers again.
                let announced = keys.iter().any(|k| {
                    let holders = reqs.get(k).and_then(|s| match s {
                        ReqState::Queued(retry) => retry.holders.as_ref(),
                        _ => None,
                    });
                    let before = holders_at_start.get(k);
                    holders.is_some_and(|h| {
                        h.iter().any(|id| before.is_none_or(|before| !before.contains(id)))
                    })
                });
                if announced {
                    unsent.push((height, msg));
                    continue;
                }
                // Each peer announces a lock once it holds it, which registers it again.
                for key in keys {
                    if matches!(reqs.get(&key), Some(ReqState::Queued(_))) {
                        reqs.remove(&key);
                    }
                }
            }
        }
        if !unsent.is_empty() {
            // Locked until the push is done, so a key dropped meanwhile takes its message along.
            let reqs = self.requests.lock().await;
            unsent.retain(|(_, msg)| still_wanted(&reqs, msg));
            self.queue.push_front_all(unsent).await;
        }

        // Timed from the end of its write and silent from the end of the pass, not from
        // a later write held up behind it.
        if !on_wire.is_empty() {
            let now = Instant::now();
            let mut reqs = self.requests.lock().await;
            for (msg, peer, sent_at, overdue_after) in on_wire {
                for key in request_keys(&msg) {
                    if let Some(ReqState::OnWire(o)) = reqs.get_mut(&key) {
                        if o.peer == peer {
                            o.sent = sent_at;
                            o.overdue_after = overdue_after;
                            o.last_progress = now;
                            o.last_answer = now;
                        }
                    }
                }
            }
        }

        if sent > 0 {
            tracing::debug!(
                target: "dash_spv::network",
                "router: sent {} | peers={} queue={}",
                sent,
                peers.len(),
                self.queue.len(),
            );
        }
        sent
    }

    /// Writes `msg` to `peer` and returns how many messages went out. A failed write goes back
    /// to the queue. A keyed message none of whose keys still wait for an answer is not sent.
    async fn write(
        &self,
        peer: &PeerHandle,
        height: u32,
        msg: NetworkMessage,
        on_wire: &mut Vec<(NetworkMessage, PeerId, Instant, Duration)>,
        unsent: &mut Vec<(u32, NetworkMessage)>,
    ) -> usize {
        // Recorded before the write, so a reply that proves it skipped finds it on the wire.
        let tracked = self.put_on_wire(&msg, height, peer.id()).await;
        // Its keys can be dropped, answered or released while the pass waits on an earlier write.
        if !tracked && !request_keys(&msg).is_empty() {
            return 0;
        }
        if peer.send(&msg).await.is_ok() {
            // Before the next send, which queues behind this request.
            let overdue_after = overdue_after(peer);
            on_wire.push((msg, peer.id(), Instant::now(), overdue_after));
            return 1;
        }
        tracing::warn!(target: "dash_spv::network", "router: send to {} failed", peer.addr());
        if tracked {
            self.requeue_unsent(&msg, peer.id()).await;
        } else {
            unsent.push((height, msg));
        }
        0
    }

    /// Puts the registered requests of `msg` on the wire at `peer`. Returns whether it had any.
    async fn put_on_wire(&self, msg: &NetworkMessage, height: u32, peer: PeerId) -> bool {
        let mut tracked = false;
        let mut reqs = self.requests.lock().await;
        for key in request_keys(msg) {
            if let Some(slot) = reqs.get_mut(&key) {
                let mut retry = match slot {
                    ReqState::Queued(retry) => mem::take(retry),
                    ReqState::OnWire(o) => mem::take(&mut o.retry),
                    // The reply to a requeued request can arrive before it is resent.
                    ReqState::Arrived => continue,
                };
                retry.attempts += 1;
                *slot = ReqState::OnWire(Box::new(OnWire {
                    peer,
                    msg: msg.clone(),
                    height,
                    last_progress: Instant::now(),
                    last_answer: Instant::now(),
                    sent: Instant::now(),
                    overdue_after: HEDGE_OVERDUE,
                    hedges: Vec::new(),
                    retry,
                }));
                tracked = true;
            }
        }
        tracked
    }

    /// Takes back the attempt [`Broker::put_on_wire`] counted for `msg` at `peer`, as its write
    /// failed, and requeues `msg`. The loss of the peer can be handled before the write, and
    /// then nothing else requeues it.
    async fn requeue_unsent(&self, msg: &NetworkMessage, peer: PeerId) {
        let keys = request_keys(msg);
        {
            let mut reqs = self.requests.lock().await;
            for key in &keys {
                let retry = match reqs.get_mut(key) {
                    Some(ReqState::OnWire(o)) if o.peer == peer => &mut o.retry,
                    Some(ReqState::Queued(retry)) => retry,
                    _ => continue,
                };
                retry.attempts = retry.attempts.saturating_sub(1);
            }
        }
        self.requeue(|k, o| o.peer == peer && keys.contains(k), Requeue::Lost).await;
    }

    /// Whether a queued message would go out now: a peer with room does not refuse it, or it is
    /// bound to its holders and one of them is open.
    pub(super) async fn has_routable(&self, peers: &[PeerHandle]) -> bool {
        let with_room: Vec<&PeerHandle> = peers.iter().filter(|p| has_room(p)).collect();
        let (refusers, holders) = {
            let reqs = self.requests.lock().await;
            (refusers(&reqs, peers), holders(&reqs))
        };
        if with_room.is_empty() && holders.is_empty() {
            return false;
        }
        self.queue
            .any(|msg| match bound_to(&holders, msg) {
                Some(bound) => peers.iter().any(|p| !p.is_closed() && bound.contains(&p.id())),
                None => with_room.iter().any(|p| !refuses(&refusers, p, msg)),
            })
            .await
    }

    /// Endgame: asks a second peer for the lowest block on the wire once it is
    /// [`OnWire::overdue`], and returns its height. Blocks are processed in height
    /// order, so only the lowest one holds up progress and a second copy of any other is wasted.
    pub async fn hedge(&self, peers: &[PeerHandle]) -> Option<u32> {
        let answering = answering(peers).await;
        let (msg, height, peer) = {
            let mut reqs = self.requests.lock().await;
            let o = lowest_on_wire(&mut reqs, |key| matches!(key, RequestKey::Block(_)))?;
            if !o.hedges.is_empty() || !o.overdue() {
                return None;
            }
            let others = answering
                .into_iter()
                .filter(|p| has_room(p) && p.id() != o.peer && !o.retry.refused_by(p.addr()));
            let peer = hedge_peer(others, &o.msg)?;
            o.hedge_to(peer)
        };
        peer.send(&msg).await.ok().map(|()| height)
    }

    /// Asks a second peer for the lowest filter batch due a copy and returns its height. The
    /// lowest on the wire is due once [`OnWire::overdue`], a higher one once its peer sent nothing
    /// for [`HEDGE_AFTER`]. Batches above a lower one still queued wait.
    pub(super) async fn hedge_filters(&self, peers: &[PeerHandle]) -> Option<u32> {
        // Read first, so a held queue does not also hold up every user of the requests lock.
        let lowest_queued = self.queue.lowest_height(MsgClass::CFilters).await;
        let answering = answering(peers).await;
        let (msg, height, peer) = {
            let mut reqs = self.requests.lock().await;
            let mut batches: Vec<&mut OnWire> = reqs
                .iter_mut()
                .filter_map(|(key, state)| match state {
                    ReqState::OnWire(o) if matches!(key, RequestKey::CFilters(_)) => {
                        Some(o.as_mut())
                    }
                    _ => None,
                })
                .collect();
            batches.sort_unstable_by_key(|o| o.height);
            let lowest = batches.first()?.height;
            batches
                .into_iter()
                .take_while(|o| !lowest_queued.is_some_and(|h| h < o.height))
                .filter(|o| {
                    // A peer still receiving a big message answers nothing meanwhile. Only the
                    // lowest batch is worth a copy then, any other would be downloaded twice.
                    let due = if o.height == lowest {
                        o.overdue()
                    } else {
                        o.last_progress.elapsed() >= HEDGE_AFTER
                    };
                    !answering.iter().any(|p| o.hedges.contains(&p.id())) && due
                })
                .find_map(|o| {
                    // Bulk download keeps every peer at its cap, so a cap would rule out all of
                    // them for the lowest batch.
                    let others = answering.iter().copied().filter(|p| {
                        p.id() != o.peer
                            && !p.is_closed()
                            && (o.height == lowest || p.in_flight_bytes() < p.cap())
                            && !o.retry.refused_by(p.addr())
                    });
                    let peer = hedge_peer(others, &o.msg)?;
                    Some(o.hedge_to(peer))
                })?
        };
        peer.send(&msg).await.ok().map(|()| height)
    }

    #[cfg(test)]
    pub async fn mark_on_wire(&self, msg: &NetworkMessage, peer: PeerId) {
        let mut reqs = self.requests.lock().await;
        for key in request_keys(msg) {
            let on_wire = OnWire {
                peer,
                last_progress: Instant::now(),
                last_answer: Instant::now(),
                sent: Instant::now(),
                overdue_after: HEDGE_OVERDUE,
                msg: msg.clone(),
                height: 0,
                hedges: Vec::new(),
                retry: Retry {
                    attempts: 1,
                    ..Retry::default()
                },
            };
            reqs.insert(key, ReqState::OnWire(Box::new(on_wire)));
        }
    }

    #[cfg(test)]
    pub async fn carrier_of(&self, key: &RequestKey) -> Option<PeerId> {
        match self.requests.lock().await.get(key) {
            Some(ReqState::OnWire(o)) => Some(o.peer),
            _ => None,
        }
    }

    #[cfg(test)]
    pub async fn state_of(&self, key: &RequestKey) -> Option<&'static str> {
        self.requests.lock().await.get(key).map(|s| match s {
            ReqState::Queued(_) => "queued",
            ReqState::OnWire(_) => "on_wire",
            ReqState::Arrived => "arrived",
        })
    }

    /// Locks the queue `msg` waits in until the returned guard drops, so a test can stop a
    /// task at the moment it queues such a message.
    #[cfg(test)]
    pub async fn hold_queue_of(&self, msg: &NetworkMessage) -> impl Sized + '_ {
        self.queue.queue(classify(msg)).lock().await
    }
}

/// Returns the peers that may take a second copy. A frozen peer keeps the rate and cap it had,
/// so ranking alone can pick it.
async fn answering(peers: &[PeerHandle]) -> Vec<&PeerHandle> {
    let mut answering = Vec::new();
    for peer in peers {
        if peer.silent_for().await < HEDGE_AFTER {
            answering.push(peer);
        }
    }
    answering
}

/// Returns the on-wire request of the lowest height among the keys `wanted` selects.
fn lowest_on_wire(
    reqs: &mut HashMap<RequestKey, ReqState>,
    wanted: impl Fn(&RequestKey) -> bool,
) -> Option<&mut OnWire> {
    reqs.iter_mut()
        .filter_map(|(key, state)| match state {
            ReqState::OnWire(o) if wanted(key) => Some(o.as_mut()),
            _ => None,
        })
        .min_by_key(|o| o.height)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MsgClass {
    Other,
    Blocks,
    CFilters,
    CfHeaders,
    Headers,
}

fn classify(msg: &NetworkMessage) -> MsgClass {
    match msg {
        NetworkMessage::GetData(inv)
            if !inv.is_empty() && inv.iter().all(|i| matches!(i, Inventory::Block(_))) =>
        {
            MsgClass::Blocks
        }
        NetworkMessage::GetCFilters(_) => MsgClass::CFilters,
        NetworkMessage::GetCFHeaders(_) => MsgClass::CfHeaders,
        NetworkMessage::GetHeaders(_) | NetworkMessage::GetHeaders2(_) => MsgClass::Headers,
        _ => MsgClass::Other,
    }
}

/// Whether `peer` is open and below its byte cap.
fn has_room(peer: &PeerHandle) -> bool {
    !peer.is_closed() && peer.in_flight_bytes() < peer.cap()
}

/// Whether `msg`, popped from the queue, is still to be sent: it has no keys, or one of them is
/// still queued. The keys can be released, settled or dropped while a routing pass holds `msg`.
fn still_wanted(reqs: &HashMap<RequestKey, ReqState>, msg: &NetworkMessage) -> bool {
    let keys = request_keys(msg);
    keys.is_empty() || keys.iter().any(|k| matches!(reqs.get(k), Some(ReqState::Queued(_))))
}

/// Returns, for each queued request some of `peers` refuse, the addresses that refuse it.
fn refusers(
    reqs: &HashMap<RequestKey, ReqState>,
    peers: &[PeerHandle],
) -> HashMap<RequestKey, Vec<SocketAddr>> {
    let mut refusers = HashMap::new();
    for (key, state) in reqs {
        if let ReqState::Queued(retry) = state {
            let addrs = peers.iter().map(|p| p.addr());
            let refused: Vec<SocketAddr> = addrs.filter(|a| retry.refused_by(*a)).collect();
            if !refused.is_empty() {
                refusers.insert(key.clone(), refused);
            }
        }
    }
    refusers
}

/// Returns the holders of each queued request bound to them.
fn holders(reqs: &HashMap<RequestKey, ReqState>) -> HashMap<RequestKey, Vec<PeerId>> {
    reqs.iter()
        .filter_map(|(key, state)| match state {
            ReqState::Queued(retry) => Some((key.clone(), retry.holders.clone()?)),
            _ => None,
        })
        .collect()
}

/// Returns the holders `msg` is bound to, after [`holders`].
fn bound_to<'a>(
    holders: &'a HashMap<RequestKey, Vec<PeerId>>,
    msg: &NetworkMessage,
) -> Option<&'a [PeerId]> {
    request_keys(msg).iter().find_map(|k| holders.get(k)).map(Vec::as_slice)
}

/// Whether `peer` refuses a request of `msg`, after [`refusers`].
fn refuses(
    refusers: &HashMap<RequestKey, Vec<SocketAddr>>,
    peer: &PeerHandle,
    msg: &NetworkMessage,
) -> bool {
    request_keys(msg).iter().any(|k| refusers.get(k).is_some_and(|r| r.contains(&peer.addr())))
}

/// Picks the peer among `open` for a message of `class`. A header or block request goes to
/// the peer that will answer it soonest, since sync waits on each of them in height order.
/// Bulk filter traffic goes to the peer least loaded relative to its own cap, and so does
/// any request while no peer has a rate yet.
fn choose_peer<'a>(
    open: impl Iterator<Item = &'a PeerHandle> + Clone,
    class: MsgClass,
) -> Option<&'a PeerHandle> {
    if matches!(class, MsgClass::Headers | MsgClass::Blocks) && open.clone().any(|p| rate(p) > 0) {
        // A busy peer that has not delivered anything yet has no known queue, so it goes last.
        let wait = |p: &PeerHandle| queued_secs(p).unwrap_or(f64::INFINITY);
        return open.min_by(|a, b| wait(a).total_cmp(&wait(b)));
    }
    open.min_by(|a, b| {
        (a.in_flight_bytes() as u128 * b.cap() as u128)
            .cmp(&(b.in_flight_bytes() as u128 * a.cap() as u128))
    })
}

/// Picks the peer among `others` for the second copy of `msg`: the one that finishes its reply
/// soonest at its rate. A rate not measured yet is less reliable, so such a peer is asked only
/// when no measured peer is among `others`.
fn hedge_peer<'a>(
    others: impl Iterator<Item = &'a PeerHandle> + Clone,
    msg: &NetworkMessage,
) -> Option<&'a PeerHandle> {
    let key = |p: &PeerHandle| {
        let finish = (p.in_flight_bytes() + p.expected_cost(msg)) as f64 / rate(p) as f64;
        (p.serving_rate() == 0, finish)
    };
    others
        .clone()
        .filter(|p| rate(p) > 0)
        .min_by(|a, b| {
            let (a, b) = (key(a), key(b));
            a.0.cmp(&b.0).then(a.1.total_cmp(&b.1))
        })
        .or_else(|| choose_peer(others, MsgClass::Headers))
}

/// Bytes/s the peer serves: its serving rate once measured, its last two seconds before.
fn rate(peer: &PeerHandle) -> u64 {
    match peer.serving_rate() {
        0 => peer.served(),
        rate => rate,
    }
}

/// Returns how long a request just sent to `peer` may stay on the wire while `peer` keeps
/// delivering: [`HEDGE_QUEUE_FACTOR`] times the queue it ends, its own reply included, at least
/// [`HEDGE_OVERDUE`]. Taken at send, as a later rate gives a peer that slows down more time.
fn overdue_after(peer: &PeerHandle) -> Duration {
    // A rate not measured yet starts near zero.
    if peer.serving_rate() == 0 {
        return HEDGE_OVERDUE;
    }
    queued_secs(peer)
        .and_then(|secs| Duration::try_from_secs_f64(secs * HEDGE_QUEUE_FACTOR).ok())
        .map_or(HEDGE_OVERDUE, |queued| queued.max(HEDGE_OVERDUE))
}

/// Seconds the peer needs to serve what it already holds, `None` while it holds work
/// but has no rate. Peers answer in order, so a new request waits that long.
fn queued_secs(peer: &PeerHandle) -> Option<f64> {
    match (peer.in_flight_bytes(), rate(peer)) {
        (0, _) => Some(0.0),
        (_, 0) => None,
        (bytes, rate) => Some(bytes as f64 / rate as f64),
    }
}

/// `(height, seq)`: lowest height first, then FIFO; front inserts take negative seqs.
type QueueKey = (u32, i64);

/// One queue per class, drained by strict [`DRAIN_PRIORITY`].
struct MsgQueue {
    other: Mutex<BTreeMap<QueueKey, NetworkMessage>>,
    blocks: Mutex<BTreeMap<QueueKey, NetworkMessage>>,
    cfilters: Mutex<BTreeMap<QueueKey, NetworkMessage>>,
    cfheaders: Mutex<BTreeMap<QueueKey, NetworkMessage>>,
    headers: Mutex<BTreeMap<QueueKey, NetworkMessage>>,
    back_seq: AtomicI64,
    front_seq: AtomicI64,
    len: AtomicUsize,
    notify: Notify,
}

impl MsgQueue {
    fn new() -> Self {
        Self {
            other: Mutex::new(BTreeMap::new()),
            blocks: Mutex::new(BTreeMap::new()),
            cfilters: Mutex::new(BTreeMap::new()),
            cfheaders: Mutex::new(BTreeMap::new()),
            headers: Mutex::new(BTreeMap::new()),
            back_seq: AtomicI64::new(0),
            front_seq: AtomicI64::new(-1),
            len: AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::SeqCst)
    }

    fn queue(&self, class: MsgClass) -> &Mutex<BTreeMap<QueueKey, NetworkMessage>> {
        match class {
            MsgClass::Other => &self.other,
            MsgClass::Blocks => &self.blocks,
            MsgClass::CFilters => &self.cfilters,
            MsgClass::CfHeaders => &self.cfheaders,
            MsgClass::Headers => &self.headers,
        }
    }

    /// Whether a queued message satisfies `matches`.
    async fn any(&self, matches: impl Fn(&NetworkMessage) -> bool) -> bool {
        for class in DRAIN_PRIORITY {
            if self.queue(class).lock().await.values().any(&matches) {
                return true;
            }
        }
        false
    }

    async fn lowest_height(&self, class: MsgClass) -> Option<u32> {
        self.queue(class).lock().await.first_key_value().map(|(&(height, _), _)| height)
    }

    async fn pop_n(&self, n: usize) -> Vec<(u32, NetworkMessage)> {
        self.pop_guaranteed(n as u64, &[0; MSG_CLASSES], |_| 1, |_| false).await
    }

    /// Pops by `cost` until `budget` (the last may overshoot), first up to
    /// `guaranteed[class]` from each class. Messages `hold` selects stay in place.
    async fn pop_guaranteed(
        &self,
        budget: u64,
        guaranteed: &[usize; MSG_CLASSES],
        cost: impl Fn(&NetworkMessage) -> u64,
        hold: impl Fn(&NetworkMessage) -> bool,
    ) -> Vec<(u32, NetworkMessage)> {
        let mut out: Vec<(u32, NetworkMessage)> = Vec::new();
        let mut spent = 0u64;
        let mut drain = |q: &mut BTreeMap<QueueKey, NetworkMessage>, mut take: usize| {
            let mut held = Vec::new();
            while take > 0 && spent < budget {
                let Some((key, msg)) = q.pop_first() else {
                    break;
                };
                if hold(&msg) {
                    held.push((key, msg));
                    continue;
                }
                spent += cost(&msg);
                out.push((key.0, msg));
                take -= 1;
            }
            q.extend(held);
        };
        for class in DRAIN_PRIORITY {
            drain(&mut *self.queue(class).lock().await, guaranteed[class as usize]);
        }
        for class in DRAIN_PRIORITY {
            drain(&mut *self.queue(class).lock().await, usize::MAX);
        }
        self.len.fetch_sub(out.len(), Ordering::SeqCst);
        out
    }

    async fn remove(&self, matches: impl Fn(&NetworkMessage) -> bool) {
        let mut removed = 0;
        for class in DRAIN_PRIORITY {
            let mut q = self.queue(class).lock().await;
            let before = q.len();
            q.retain(|_, msg| !matches(msg));
            removed += before - q.len();
        }
        self.len.fetch_sub(removed, Ordering::SeqCst);
    }

    async fn push(&self, height: u32, msg: NetworkMessage) {
        let key = (height, self.back_seq.fetch_add(1, Ordering::SeqCst));
        self.queue(classify(&msg)).lock().await.insert(key, msg);
        self.len.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_one();
    }

    async fn push_front_all(&self, msgs: Vec<(u32, NetworkMessage)>) {
        if msgs.is_empty() {
            return;
        }
        let n = msgs.len();
        for (height, msg) in msgs.into_iter().rev() {
            let key = (height, self.front_seq.fetch_sub(1, Ordering::SeqCst));
            self.queue(classify(&msg)).lock().await.insert(key, msg);
        }
        self.len.fetch_add(n, Ordering::SeqCst);
        self.notify.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::peer::{ConnectedPeer, WRITE_TIMEOUT};
    use crate::test_utils::{get_block, get_cfheaders, get_cfilters, test_socket_address};
    use dashcore::network::message_blockdata::GetHeadersMessage;
    use dashcore::network::message_sml::GetMnListDiff;
    use dashcore::Txid;
    use futures::{join, FutureExt};
    use std::pin::pin;
    use std::slice;
    use test_case::test_case;
    use tokio::time;

    fn get_headers(locator: u32) -> NetworkMessage {
        NetworkMessage::GetHeaders(GetHeadersMessage::new(
            vec![BlockHash::dummy(locator)],
            BlockHash::dummy(0),
        ))
    }

    /// Requests the diff from block `base` to block 4.
    fn get_mnlistdiff(base: u32) -> NetworkMessage {
        NetworkMessage::GetMnListD(GetMnListDiff {
            base_block_hash: BlockHash::dummy(base),
            block_hash: BlockHash::dummy(4),
        })
    }

    fn block(n: u32) -> Inventory {
        Inventory::Block(BlockHash::dummy(n))
    }

    async fn hedge_for(
        broker: &Broker,
        request: &NetworkMessage,
        peers: &[PeerHandle],
    ) -> Option<u32> {
        match request {
            NetworkMessage::GetCFilters(_) => broker.hedge_filters(peers).await,
            _ => broker.hedge(peers).await,
        }
    }

    fn tx(n: u8) -> Inventory {
        Inventory::Transaction(Txid::from_byte_array([n; 32]))
    }

    fn lock_hash(n: u8) -> InstantSendLockHash {
        InstantSendLockHash::from_byte_array([n; 32])
    }

    fn lock(n: u8) -> Inventory {
        Inventory::InstantSendLock(lock_hash(n))
    }

    fn conn(addr: u8, n: u64) -> PeerId {
        PeerId::for_test(test_socket_address(addr), n)
    }

    fn start_heights(msgs: &[(u32, NetworkMessage)]) -> Vec<u32> {
        msgs.iter()
            .map(|(_, m)| match m {
                NetworkMessage::GetCFilters(g) => g.start_height,
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[test_case(get_headers(1) => vec![RequestKey::Headers(BlockHash::dummy(1))]; "getheaders")]
    #[test_case(get_cfheaders(2) => vec![RequestKey::CfHeaders(BlockHash::dummy(2))]; "getcfheaders")]
    #[test_case(get_cfilters(100) => vec![RequestKey::CFilters(BlockHash::dummy(100))]; "getcfilters")]
    #[test_case(get_mnlistdiff(3) => vec![RequestKey::MnListDiff(BlockHash::dummy(4))]; "getmnlistd")]
    #[test_case(NetworkMessage::GetData(vec![block(1), tx(7), block(2)])
        => vec![RequestKey::Block(BlockHash::dummy(1)), RequestKey::Block(BlockHash::dummy(2))];
        "getdata splits per block and ignores other inventory")]
    #[test_case(NetworkMessage::GetData(vec![lock(1), lock(2)])
        => vec![RequestKey::InstantLock(lock_hash(1)), RequestKey::InstantLock(lock_hash(2))];
        "getdata splits per InstantLock")]
    #[test_case(NetworkMessage::GetData(vec![tx(1)]) => Vec::<RequestKey>::new(); "getdata tx")]
    #[test_case(NetworkMessage::MemPool => Vec::<RequestKey>::new(); "mempool")]
    fn request_keys_identify_tracked_requests(msg: NetworkMessage) -> Vec<RequestKey> {
        request_keys(&msg)
    }

    #[test_case(conn(1, 0), conn(2, 0), conn(1, 0), &[0]; "another peer's work is untouched")]
    #[test_case(conn(1, 0), conn(1, 1), conn(1, 0), &[0]; "the closed connection gives its work back")]
    #[test_case(conn(1, 1), conn(2, 0), conn(1, 0), &[]; "a late close leaves the replacement's work")]
    #[tokio::test]
    async fn losing_a_connection_requeues_only_its_requests(
        carrier_of_0: PeerId,
        carrier_of_1000: PeerId,
        gone: PeerId,
        expected: &[u32],
    ) {
        let broker = Broker::new();
        broker.mark_on_wire(&get_cfilters(0), carrier_of_0).await;
        broker.mark_on_wire(&get_cfilters(1000), carrier_of_1000).await;

        broker.requeue_from(&HashSet::from([gone])).await;

        assert_eq!(start_heights(&broker.queue.pop_n(2).await), expected);
        for height in [0, 1000] {
            let want = if expected.contains(&height) {
                "queued"
            } else {
                "on_wire"
            };
            assert_eq!(
                broker.state_of(&RequestKey::CFilters(BlockHash::dummy(height))).await,
                Some(want)
            );
        }
    }

    #[tokio::test]
    async fn requeued_work_skips_a_closed_peer_still_listed() {
        let broker = Broker::new();
        let gone = ConnectedPeer::for_test(conn(1, 0)).await;
        let other = ConnectedPeer::for_test(conn(2, 0)).await;
        broker.mark_on_wire(&get_cfilters(0), gone.id()).await;
        gone.close();
        broker.requeue_from(&HashSet::from([gone.id()])).await;
        broker.notified().await;

        // With only the closed peer listed nothing is popped, so the router is not woken
        // again and waits for a real change instead of spinning.
        assert_eq!(broker.route(&[gone.handle()], &ResponseCosts::new()).await, 0);
        assert_eq!(
            broker.state_of(&RequestKey::CFilters(BlockHash::dummy(0))).await,
            Some("queued")
        );
        assert!(broker.notified().now_or_never().is_none(), "the router was woken again");

        // Only the charge matters here: the loopback has no reader to answer it.
        broker.route(&[gone.handle(), other.handle()], &ResponseCosts::new()).await;

        assert_eq!(gone.in_flight_bytes(), 0);
        assert!(other.in_flight_bytes() > 0);
    }

    #[tokio::test]
    async fn a_requeued_request_dedups_until_its_response_arrives() {
        let broker = Broker::new();
        let peer = conn(1, 0);
        broker.mark_on_wire(&get_cfilters(0), peer).await;
        broker.requeue_from(&HashSet::from([peer])).await;
        broker.queue.pop_n(1).await;
        assert_eq!(
            broker.state_of(&RequestKey::CFilters(BlockHash::dummy(0))).await,
            Some("queued")
        );

        broker.enqueue(0, get_cfilters(0)).await;
        assert_eq!(broker.len(), 0);

        broker.release(&RequestKey::CFilters(BlockHash::dummy(0))).await;
        assert_eq!(broker.state_of(&RequestKey::CFilters(BlockHash::dummy(0))).await, None);
        broker.enqueue(0, get_cfilters(0)).await;
        assert_eq!(broker.len(), 1);
    }

    /// A block at a slow peer gets a second copy only once it is the lowest on the wire and
    /// its peer stopped delivering. Peer 3 has the most room but was kicked after the
    /// snapshot of `peers` was taken, so it never gets the copy.
    #[tokio::test(start_paused = true)]
    async fn hedge_asks_another_peer_only_for_the_lowest_stalled_block() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let kicked = ConnectedPeer::for_test(conn(3, 0)).await;
        kicked.set_cap(u64::MAX);
        kicked.close();
        let peers = [
            ConnectedPeer::for_test(conn(1, 0)).await.handle(),
            ConnectedPeer::for_test(conn(2, 0)).await.handle(),
            kicked.handle(),
        ];
        let (slow, idle) = (&peers[..1], peers[1].id());
        let hedged_blocks = || async {
            let mut hedged: Vec<u32> = broker
                .requests
                .lock()
                .await
                .values()
                .filter_map(|state| match state {
                    ReqState::OnWire(o) if o.hedges.contains(&idle) => Some(o.height),
                    _ => None,
                })
                .collect();
            hedged.sort();
            hedged
        };

        for n in [11, 12] {
            broker.enqueue(n, get_block(BlockHash::dummy(n))).await;
        }
        assert_eq!(broker.route(slow, &costs).await, 2);
        tokio::time::advance(HEDGE_AFTER).await;
        broker.enqueue(10, get_block(BlockHash::dummy(10))).await;
        assert_eq!(broker.route(slow, &costs).await, 1);
        assert_eq!(broker.hedge(&peers).await, None, "the lowest block has not waited long enough");

        tokio::time::advance(HEDGE_AFTER / 2).await;
        broker.progress(slow[0].id()).await;
        tokio::time::advance(HEDGE_AFTER / 2).await;
        assert_eq!(broker.hedge(&peers).await, None, "the slow peer is still delivering");

        broker.receiving(&[slow[0].id()]).await;
        tokio::time::advance(HEDGE_AFTER / 2).await;
        assert_eq!(broker.hedge(&peers).await, Some(10), "a block still arriving is hedged");
        assert_eq!(broker.hedge(&peers).await, None, "later blocks wait for the lowest");
        assert_eq!(hedged_blocks().await, [10]);

        broker.arrived(idle, RequestKey::Block(BlockHash::dummy(10))).await;
        assert_eq!(broker.hedge(&peers).await, Some(11));
        assert_eq!(hedged_blocks().await, [11]);
        assert_eq!(broker.hedge(slow).await, None, "no other peer to ask");
    }

    #[tokio::test]
    async fn a_new_peer_holds_two_header_requests() {
        let broker = Broker::new();
        let peer = ConnectedPeer::for_test(conn(1, 0)).await;
        for n in 0..3 {
            broker.enqueue(n, get_headers(n)).await;
        }

        assert_eq!(broker.route(&[peer.handle()], &ResponseCosts::new()).await, 2);
        assert_eq!(broker.len(), 1);
    }

    #[test_case(NetworkMessage::GetData(vec![block(1)]), RequestKey::Block(BlockHash::dummy(1)); "a block")]
    #[test_case(get_cfilters(1), RequestKey::CFilters(BlockHash::dummy(1)); "a filter batch")]
    #[test_case(get_cfheaders(1), RequestKey::CfHeaders(BlockHash::dummy(1)); "a filter header batch")]
    #[test_case(NetworkMessage::GetData(vec![lock(1)]), RequestKey::InstantLock(lock_hash(1)); "an InstantLock")]
    #[tokio::test]
    async fn an_arrived_reply_dedups_until_released(request: NetworkMessage, key: RequestKey) {
        let broker = Broker::new();
        let id = conn(1, 0);
        let peer = ConnectedPeer::for_test(id).await;

        broker.enqueue(0, request.clone()).await;
        assert_eq!(broker.route(&[peer.handle()], &ResponseCosts::new()).await, 1);
        broker.arrived(conn(2, 0), key.clone()).await;
        assert_eq!(broker.state_of(&key).await, Some("on_wire"), "only its carrier settles it");
        broker.arrived(id, key.clone()).await;
        assert_eq!(broker.state_of(&key).await, Some("arrived"));

        broker.enqueue(0, request.clone()).await;
        assert_eq!(broker.len(), 0, "a re-declare before the release must not fetch it again");
        assert_eq!(broker.requeue_from(&HashSet::from([id])).await, 0);
        assert!(broker.expire(|_| Duration::ZERO).await.is_empty());
        assert_eq!(broker.state_of(&key).await, Some("arrived"));

        broker.release(&key).await;
        assert_eq!(broker.state_of(&key).await, None);
        broker.enqueue(0, request).await;
        assert_eq!(broker.len(), 1);
    }

    #[test_case(NetworkMessage::GetData(vec![block(1)]), RequestKey::Block(BlockHash::dummy(1)); "a block")]
    #[test_case(get_cfilters(1), RequestKey::CFilters(BlockHash::dummy(1)); "a filter batch")]
    #[tokio::test]
    async fn a_requeued_request_is_settled_by_a_copy_from_any_peer(
        request: NetworkMessage,
        key: RequestKey,
    ) {
        let broker = Broker::new();
        let carrier = conn(1, 0);

        broker.mark_on_wire(&request, carrier).await;
        assert_eq!(broker.requeue_from(&HashSet::from([carrier])).await, 1);
        assert_eq!(broker.state_of(&key).await, Some("queued"));

        broker.arrived(conn(2, 0), key.clone()).await;
        assert_eq!(broker.state_of(&key).await, Some("arrived"));
        assert_eq!(broker.len(), 0, "the queued request must not go out after its reply arrived");

        broker.enqueue(0, request).await;
        assert_eq!(broker.len(), 0);
    }

    /// An InstantLock is asked only of the peers that announced it, even while every peer is at
    /// its cap, also of one that announces it again after a refusal, and is forgotten once none
    /// of them is left to ask.
    #[tokio::test]
    async fn an_instant_lock_is_asked_only_of_the_peers_that_announced_it() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let first = ConnectedPeer::for_test(conn(1, 0)).await;
        let second = ConnectedPeer::for_test(conn(2, 0)).await;
        let idle = ConnectedPeer::for_test(conn(3, 0)).await;
        let peers = [idle.handle(), first.handle(), second.handle()];
        let key = RequestKey::InstantLock(lock_hash(1));
        let request = || NetworkMessage::GetData(vec![lock(1)]);

        for peer in [&idle, &first, &second] {
            peer.set_cap(0);
        }
        assert!(broker.enqueue_from(first.id(), request()).await);
        broker.notified().await;
        assert!(broker.has_routable(&peers).await);
        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()), "an announcer at its cap");
        assert!(broker.notified().now_or_never().is_none(), "the router was woken again");

        assert!(broker.enqueue_from(second.id(), request()).await);
        assert!(!broker.enqueue_from(second.id(), request()).await, "a repeat");
        assert_eq!(broker.len(), 0, "a second announcement sends nothing");
        broker.refused(idle.id(), &[RequestKey::InstantLock(lock_hash(1))]).await;
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()));

        broker.refused(first.id(), &[RequestKey::InstantLock(lock_hash(1))]).await;
        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(broker.carrier_of(&key).await, Some(second.id()));

        assert!(broker.enqueue_from(first.id(), request()).await);
        broker.refused(second.id(), &[RequestKey::InstantLock(lock_hash(1))]).await;
        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()), "announced after its refusal");

        broker.refused(first.id(), &[RequestKey::InstantLock(lock_hash(1))]).await;
        assert_eq!(broker.route(&peers, &costs).await, 0);
        assert_eq!(broker.state_of(&key).await, None);
        assert_eq!(broker.len(), 0);

        assert!(broker.enqueue_from(second.id(), request()).await);
        assert_eq!(broker.len(), 1, "a later announcement asks again");
        broker.arrived(second.id(), key).await;
        assert!(!broker.enqueue_from(first.id(), request()).await, "it arrived");
    }

    /// A peer slow to take its InstantLock requests holds up a pass only for `BOUND_WRITE_TIME`.
    /// The locks left go out in the next pass, and sync work to another peer in this one.
    #[tokio::test(start_paused = true)]
    async fn instant_lock_writes_hold_up_a_pass_only_for_a_while() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let announcer = ConnectedPeer::for_test(conn(1, 0)).await;
        let other = ConnectedPeer::for_test(conn(2, 0)).await;
        announcer.set_cap(0);
        let peers = [announcer.handle(), other.handle()];
        for n in [1, 2] {
            broker.enqueue_from(announcer.id(), NetworkMessage::GetData(vec![lock(n)])).await;
        }
        broker.enqueue(0, get_headers(1)).await;

        let writes = peers[0].hold_writes().await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the first lock write is held");
        time::advance(BOUND_WRITE_TIME).await;
        drop(writes);
        assert_eq!(route.await, 2);
        assert_eq!(
            broker.carrier_of(&RequestKey::InstantLock(lock_hash(1))).await,
            Some(announcer.id())
        );
        assert_eq!(broker.state_of(&RequestKey::InstantLock(lock_hash(2))).await, Some("queued"));
        assert_eq!(
            broker.carrier_of(&RequestKey::Headers(BlockHash::dummy(1))).await,
            Some(other.id())
        );

        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(
            broker.carrier_of(&RequestKey::InstantLock(lock_hash(2))).await,
            Some(announcer.id())
        );
    }

    /// A `notfound` or an announcement can arrive while the router is still sending. A lock
    /// refused then moves on to the next announcer, and one announced then is not forgotten, even
    /// by a peer that connected during the pass. A `notfound` from a peer never asked for a lock
    /// does not cancel it.
    #[tokio::test]
    async fn a_send_pass_heeds_refusals_and_announcements_that_overtake_it() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let carrier = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let other = ConnectedPeer::for_test(conn(2, 0)).await.handle();
        let newcomer = ConnectedPeer::for_test(conn(4, 0)).await.handle();
        let peers = [carrier.clone(), other.clone()];
        let [refused, announced, announced_by_newcomer] =
            [1, 2, 3].map(|n| RequestKey::InstantLock(lock_hash(n)));
        for peer in &peers {
            broker.enqueue_from(peer.id(), NetworkMessage::GetData(vec![lock(1)])).await;
        }
        for n in [2, 3] {
            broker.enqueue_from(conn(3, 0), NetworkMessage::GetData(vec![lock(n)])).await;
        }
        broker.refused(conn(3, 0), &[RequestKey::InstantLock(lock_hash(1))]).await;
        assert_eq!(broker.state_of(&refused).await, Some("queued"));

        let writes = carrier.hold_writes().await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the write is held");
        broker.refused(carrier.id(), &[RequestKey::InstantLock(lock_hash(1))]).await;
        broker.enqueue_from(other.id(), NetworkMessage::GetData(vec![lock(2)])).await;
        broker.enqueue_from(newcomer.id(), NetworkMessage::GetData(vec![lock(3)])).await;
        drop(writes);
        assert_eq!(route.await, 1);
        assert_eq!(broker.state_of(&refused).await, Some("queued"));
        assert_eq!(broker.state_of(&announced).await, Some("queued"));
        assert_eq!(broker.state_of(&announced_by_newcomer).await, Some("queued"));

        let peers = [carrier, other.clone(), newcomer.clone()];
        assert_eq!(broker.route(&peers, &costs).await, 3);
        assert_eq!(broker.carrier_of(&refused).await, Some(other.id()));
        assert_eq!(broker.carrier_of(&announced).await, Some(other.id()));
        assert_eq!(broker.carrier_of(&announced_by_newcomer).await, Some(newcomer.id()));
    }

    /// A lock announced after a routing pass read the registry, but before it popped the queue, is
    /// asked of its announcer.
    #[tokio::test]
    async fn an_instant_lock_announced_as_a_send_pass_starts_goes_to_its_announcer() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let other = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let announcer = ConnectedPeer::for_test(conn(2, 0)).await.handle();
        let peers = [other, announcer.clone()];
        let request = NetworkMessage::GetData(vec![lock(1)]);

        let queue = broker.hold_queue_of(&request).await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the pass waits for the queue");
        let mut announce = pin!(broker.enqueue_from(announcer.id(), request.clone()));
        assert_eq!(announce.as_mut().now_or_never(), None, "registered, but not queued yet");
        drop(queue);
        assert_eq!(join!(route, announce), (1, true));
        assert_eq!(
            broker.carrier_of(&RequestKey::InstantLock(lock_hash(1))).await,
            Some(announcer.id())
        );
    }

    /// A lock request dropped as stale while a routing pass holds its message is not sent, and
    /// does not return to the queue, where a peer that never announced the lock could be asked
    /// for it.
    #[test_case(Duration::from_millis(1); "with write time left")]
    #[test_case(BOUND_WRITE_TIME; "with the write time spent")]
    #[tokio::test(start_paused = true)]
    async fn an_instant_lock_dropped_during_a_send_pass_is_not_sent_or_queued_again(
        first_write: Duration,
    ) {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let announcer = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let idle = ConnectedPeer::for_test(conn(2, 0)).await.handle();
        let peers = [announcer.clone(), idle];
        for n in [1, 2] {
            broker.enqueue_from(announcer.id(), NetworkMessage::GetData(vec![lock(n)])).await;
        }
        time::advance(BOUND_QUEUE_TTL).await;

        let writes = announcer.hold_writes().await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the first lock write is held");
        time::advance(first_write).await;
        assert!(broker.expire(|_| HEDGE_AFTER).await.is_empty());
        drop(writes);
        assert_eq!(route.await, 1);
        assert_eq!(broker.state_of(&RequestKey::InstantLock(lock_hash(2))).await, None);
        assert_eq!(broker.len(), 0);
        assert_eq!(broker.route(&peers, &costs).await, 0);
    }

    /// An InstantLock not answered a timeout after its send moves on to the next announcer, also
    /// while its peer answers other requests, and its peer is not blamed.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_instant_lock_moves_on_to_the_next_announcer() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let first = ConnectedPeer::for_test(conn(1, 0)).await;
        let second = ConnectedPeer::for_test(conn(2, 0)).await;
        let peers = [first.handle(), second.handle()];
        let key = RequestKey::InstantLock(lock_hash(1));
        let timeout = Duration::from_secs(10);
        for peer in &peers {
            broker.enqueue_from(peer.id(), NetworkMessage::GetData(vec![lock(1)])).await;
        }
        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()));

        time::advance(timeout).await;
        broker.progress(first.id()).await;
        assert!(broker.expire(|_| timeout).await.is_empty());
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()), "not timed out yet");
        time::advance(Duration::from_millis(1)).await;
        assert!(broker.expire(|_| timeout).await.is_empty());
        assert_eq!(broker.route(&peers, &costs).await, 1);
        assert_eq!(broker.carrier_of(&key).await, Some(second.id()));

        time::advance(timeout * 2).await;
        assert!(broker.expire(|_| timeout).await.is_empty());
        assert_eq!(broker.route(&peers, &costs).await, 0);
        assert_eq!(broker.state_of(&key).await, None);
    }

    /// An InstantLock request still queued a minute after it was registered is dropped, and an
    /// unbound request is not.
    #[tokio::test(start_paused = true)]
    async fn a_queued_instant_lock_is_dropped_after_a_minute() {
        let broker = Broker::new();
        let key = RequestKey::InstantLock(lock_hash(1));
        let request = || NetworkMessage::GetData(vec![lock(1)]);
        broker.enqueue_from(conn(1, 0), request()).await;
        broker.enqueue(0, get_block(BlockHash::dummy(1))).await;

        time::advance(BOUND_QUEUE_TTL).await;
        assert!(broker.expire(|_| HEDGE_AFTER).await.is_empty());
        assert_eq!(broker.state_of(&key).await, Some("queued"), "not stale yet");
        time::advance(Duration::from_millis(1)).await;
        assert!(broker.expire(|_| HEDGE_AFTER).await.is_empty());
        assert_eq!(broker.state_of(&key).await, None);
        assert_eq!(broker.len(), 1, "the block stays queued");

        broker.enqueue_from(conn(2, 0), request()).await;
        assert_eq!(broker.state_of(&key).await, Some("queued"), "a later announcement asks again");
        assert_eq!(broker.len(), 2);
    }

    /// Peers at their caps must not stop it: the batch blocks the store, and every bulk
    /// download keeps them there. Peer 2 is at its cap with the batch that completes first.
    #[tokio::test(start_paused = true)]
    async fn hedge_filters_asks_another_peer_once_for_the_lowest_missing_batch() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let slow = ConnectedPeer::for_test(conn(1, 0)).await;
        let idle = ConnectedPeer::for_test(conn(2, 0)).await;
        let peers = [slow.handle(), idle.handle()];
        let lowest = RequestKey::CFilters(BlockHash::dummy(1000));

        slow.set_cap(1 << 30);
        for start in [1000, 2000] {
            broker.enqueue(start, get_cfilters(start)).await;
        }
        assert_eq!(broker.route(&peers[..1], &costs).await, 2);
        assert_eq!(broker.hedge_filters(&peers).await, None, "it has not waited long enough");
        tokio::time::advance(HEDGE_AFTER).await;

        broker.enqueue(3000, get_cfilters(3000)).await;
        assert_eq!(broker.route(&peers[1..], &costs).await, 1);
        broker.arrived(idle.id(), RequestKey::CFilters(BlockHash::dummy(3000))).await;
        idle.set_cap(idle.in_flight_bytes().max(1));

        broker.enqueue(500, get_cfilters(500)).await;
        assert_eq!(broker.hedge_filters(&peers).await, None, "the lowest one is queued");
        broker.release(&RequestKey::CFilters(BlockHash::dummy(500))).await;

        assert_eq!(broker.hedge_filters(&peers).await, Some(1000));
        assert_eq!(broker.hedge_filters(&peers).await, None, "a batch is hedged once");
        assert_eq!(broker.hedge_filters(&peers[..1]).await, None);

        broker.arrived(idle.id(), lowest.clone()).await;
        assert_eq!(broker.state_of(&lowest).await, Some("arrived"), "the first copy settles it");
        assert_eq!(broker.hedge_filters(&peers).await, Some(2000));
        assert_eq!(broker.hedge_filters(&peers[..1]).await, None, "no other peer to ask");
    }

    /// The peer left answering is asked for the batches two silent peers owe, one after another up
    /// to its cap. Bytes still arriving leave all but the lowest batch to their holders, and a
    /// batch its address refused is not offered to it. Returns the copies of each round.
    #[test_case(false, false => vec![vec![1000, 2000], vec![3000], vec![4000]]; "from silent peers")]
    #[test_case(true, false => vec![vec![1000], vec![], vec![]]; "from peers still receiving bytes")]
    #[test_case(false, true => vec![vec![2000, 3000], vec![], vec![4000]]; "but one its address refused")]
    #[tokio::test(start_paused = true)]
    async fn hedge_filters_asks_an_answering_peer_for_batches_of_silent_ones_up_to_its_cap(
        receiving: bool,
        refused: bool,
    ) -> Vec<Vec<u32>> {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let holders =
            [ConnectedPeer::for_test(conn(1, 0)).await, ConnectedPeer::for_test(conn(2, 0)).await];
        let answering = ConnectedPeer::for_test(conn(3, 0)).await;
        let peers = [holders[0].handle(), holders[1].handle(), answering.handle()];
        if refused {
            let earlier = ConnectedPeer::for_test(conn(3, 1)).await.handle();
            broker.enqueue(1000, get_cfilters(1000)).await;
            assert_eq!(broker.route(slice::from_ref(&earlier), &costs).await, 1);
            broker.refused(earlier.id(), &[RequestKey::CFilters(BlockHash::dummy(1000))]).await;
        }
        for (n, peer) in holders.iter().enumerate() {
            peer.set_cap(1 << 30);
            for start in [1000, 3000].map(|start| start + n as u32 * 1000) {
                broker.enqueue(start, get_cfilters(start)).await;
            }
            assert_eq!(broker.route(&peers[n..=n], &costs).await, 2);
        }
        time::advance(HEDGE_AFTER / 2).await;
        if receiving {
            broker.receiving(&[holders[0].id(), holders[1].id()]).await;
        }
        time::advance(HEDGE_AFTER / 2).await;
        broker.enqueue(5000, get_cfilters(5000)).await;
        assert_eq!(broker.route(&peers[2..], &costs).await, 1);
        let hedge_all = || async {
            let mut hedged = Vec::new();
            while let Some(height) = broker.hedge_filters(&peers).await {
                hedged.push(height);
            }
            hedged
        };

        // The lowest goes out past the cap, the next fills it.
        answering.set_cap(answering.in_flight_bytes() * 3);
        let mut rounds = vec![hedge_all().await];
        // A lower batch still queued goes out before any batch above it.
        answering.set_cap(u64::MAX);
        broker.enqueue(3500, get_cfilters(3500)).await;
        rounds.push(hedge_all().await);
        // The answering peer delivers its own batch.
        broker.release(&RequestKey::CFilters(BlockHash::dummy(3500))).await;
        rounds.push(hedge_all().await);
        rounds
    }

    /// The fast peer serves ten times the rate of the slow one. `measured` is whether each rate
    /// is measured yet, `queued` how many copies of the request each already holds, and `full`
    /// puts the slow peer at its cap. Returns whether the second copy goes to the fast peer.
    #[test_case(get_cfilters(0), [true; 2], [0, 1], false => true; "a filter batch to a fast peer with a short queue")]
    #[test_case(get_cfilters(0), [true; 2], [0, 20], false => false; "a filter batch to an idle slow peer")]
    #[test_case(get_cfilters(0), [false; 2], [0, 1], false => true; "a filter batch to a fast peer not measured yet")]
    #[test_case(get_cfilters(0), [true, false], [1, 0], false => false; "a filter batch to a busy measured peer over an idle one not measured yet")]
    #[test_case(get_cfilters(0), [true, false], [1, 0], true => false; "a filter batch to a measured peer at its cap")]
    #[test_case(get_block(BlockHash::dummy(0)), [true; 2], [0, 1], false => true; "a block to a fast peer with a short queue")]
    #[test_case(get_block(BlockHash::dummy(0)), [true; 2], [0, 20], false => false; "a block to an idle slow peer")]
    #[test_case(get_block(BlockHash::dummy(0)), [false; 2], [0, 1], false => true; "a block to a fast peer not measured yet")]
    #[test_case(get_block(BlockHash::dummy(0)), [true, false], [1, 0], false => false; "a block to a busy measured peer over an idle one not measured yet")]
    #[test_case(get_block(BlockHash::dummy(0)), [true, false], [1, 0], true => true; "a block past a measured peer at its cap")]
    #[tokio::test(start_paused = true)]
    async fn a_hedge_goes_to_the_peer_that_finishes_first(
        request: NetworkMessage,
        measured: [bool; 2],
        queued: [usize; 2],
        full: bool,
    ) -> bool {
        let broker = Broker::new();
        let holder = ConnectedPeer::for_test(conn(1, 0)).await;
        let slow = ConnectedPeer::for_test(conn(2, 0)).await;
        let fast = ConnectedPeer::for_test(conn(3, 0)).await;
        broker.enqueue(0, request.clone()).await;
        assert_eq!(broker.route(&[holder.handle()], &ResponseCosts::new()).await, 1);
        time::advance(HEDGE_AFTER).await;
        for (n, (peer, rate)) in [(&slow, 100 << 10), (&fast, 1000 << 10)].into_iter().enumerate() {
            peer.set_cap(1 << 30);
            if measured[n] {
                peer.set_serving_rate(rate);
            } else {
                peer.set_served(rate);
            }
            for _ in 0..queued[n] {
                peer.handle().send(&request).await.expect("loopback send");
            }
        }
        if full {
            slow.set_cap(slow.in_flight_bytes());
        }
        let before = [slow.in_flight_bytes(), fast.in_flight_bytes()];

        let peers = [holder.handle(), slow.handle(), fast.handle()];
        assert_eq!(hedge_for(&broker, &request, &peers).await, Some(0));
        let to_fast = fast.in_flight_bytes() > before[1];
        assert_eq!(slow.in_flight_bytes() > before[0], !to_fast, "one copy is sent");
        to_fast
    }

    /// The holder keeps delivering a 20 s queue it took the request behind, so a second copy
    /// waits for twice that rather than for `HEDGE_OVERDUE`. A later request and a drop in its
    /// rate change nothing.
    #[test_case(get_cfilters(1000); "a filter batch")]
    #[test_case(get_block(BlockHash::dummy(1)); "a block")]
    #[tokio::test(start_paused = true)]
    async fn a_request_queued_at_a_steady_peer_is_hedged_only_past_twice_its_queue(
        request: NetworkMessage,
    ) {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let holder = ConnectedPeer::for_test(conn(1, 0)).await;
        let other = ConnectedPeer::for_test(conn(2, 0)).await;
        for start in [0, 1, 2, 3] {
            holder.handle().send(&get_cfilters(start)).await.expect("loopback send");
        }
        holder.set_cap(1 << 30);
        let queued = holder.in_flight_bytes() + costs.cost(&request);
        holder.set_serving_rate(queued / 20);
        broker.enqueue(1000, request.clone()).await;
        broker.enqueue(2000, get_cfilters(2000)).await;
        assert_eq!(broker.route(&[holder.handle()], &costs).await, 2);
        holder.set_serving_rate(queued / 40);

        let peers = [holder.handle(), other.handle()];
        let step = HEDGE_AFTER / 2;
        let mut waited = Duration::ZERO;
        // The integer rate rounds the queue up a little, so the copy goes just after 40 s.
        for (deadline, hedged) in [(10, None), (39, None), (41, Some(1000))] {
            let deadline = Duration::from_secs(deadline);
            while waited < deadline {
                time::advance(step).await;
                broker.progress(holder.id()).await;
                waited += step;
            }
            assert_eq!(hedge_for(&broker, &request, &peers).await, hedged, "after {deadline:?}");
        }
    }

    #[test_case(false; "after it was sent")]
    #[test_case(true; "while it is sent")]
    #[tokio::test(start_paused = true)]
    async fn a_hedge_lost_with_its_peer_is_sent_again(sending: bool) {
        let broker = Broker::new();
        let holder = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let departing = ConnectedPeer::for_test(conn(2, 0)).await;
        let first = departing.handle();
        let second = ConnectedPeer::for_test(conn(3, 0)).await.handle();
        broker.enqueue(0, get_cfilters(0)).await;
        assert_eq!(broker.route(slice::from_ref(&holder), &ResponseCosts::new()).await, 1);
        tokio::time::advance(HEDGE_AFTER).await;

        let writes = first.hold_writes().await;
        let peers = [holder.clone(), first.clone(), second.clone()];
        let mut hedge = pin!(broker.hedge_filters(&peers[..2]));
        assert_eq!(hedge.as_mut().now_or_never(), None, "the write is held");
        assert_eq!(broker.hedge_filters(&peers).await, None);

        let gone = HashSet::from([first.id()]);
        departing.close();
        if sending {
            assert_eq!(broker.requeue_from(&gone).await, 0);
        }
        drop(writes);
        assert_eq!(hedge.await, Some(0));
        if !sending {
            assert_eq!(broker.requeue_from(&gone).await, 0);
        }
        let key = RequestKey::CFilters(BlockHash::dummy(0));
        assert_eq!(broker.carrier_of(&key).await, Some(holder.id()), "the request stays put");
        let charged = first.in_flight_bytes();
        assert_eq!(broker.hedge_filters(&peers).await, Some(0));
        assert!(second.in_flight_bytes() > 0, "the peer that stays is asked");
        assert_eq!(first.in_flight_bytes(), charged);
    }

    /// `frozen` keeps the rate it had, so ranking prefers it to `busy`, which has none yet.
    #[test_case(get_cfilters(0), Some(0); "a filter batch is hedged again")]
    #[test_case(get_block(BlockHash::dummy(0)), None; "a block is hedged once")]
    #[tokio::test(start_paused = true)]
    async fn a_hedge_asks_no_silent_peer(request: NetworkMessage, again: Option<u32>) {
        let broker = Broker::new();
        let holder = ConnectedPeer::for_test(conn(1, 0)).await;
        let frozen = ConnectedPeer::for_test(conn(2, 0)).await;
        let busy = ConnectedPeer::for_test(conn(3, 0)).await;
        let idle = ConnectedPeer::for_test(conn(4, 0)).await;
        let peers = [holder.handle(), frozen.handle(), busy.handle(), idle.handle()];
        frozen.set_served(1 << 20);
        frozen.handle().send(&get_cfilters(9000)).await.expect("loopback send");
        broker.enqueue(0, request.clone()).await;
        assert_eq!(broker.route(&peers[..1], &ResponseCosts::new()).await, 1);
        tokio::time::advance(HEDGE_AFTER).await;

        assert_eq!(hedge_for(&broker, &request, &peers[..2]).await, None, "both are silent");
        busy.handle().send(&get_cfilters(8000)).await.expect("loopback send");
        let before = (frozen.in_flight_bytes(), busy.in_flight_bytes());
        assert_eq!(hedge_for(&broker, &request, &peers[..3]).await, Some(0));
        assert_eq!(frozen.in_flight_bytes(), before.0);
        assert!(busy.in_flight_bytes() > before.1);
        assert_eq!(
            hedge_for(&broker, &request, &peers).await,
            None,
            "the second peer may still answer"
        );

        tokio::time::advance(HEDGE_AFTER).await;
        assert_eq!(
            hedge_for(&broker, &request, &peers).await,
            again,
            "the second peer is silent too"
        );
        assert_eq!(idle.in_flight_bytes() > 0, again.is_some());

        let key = request_keys(&request).remove(0);
        broker.arrived(frozen.id(), key.clone()).await;
        assert_eq!(broker.state_of(&key).await, Some("on_wire"), "it was sent no copy");
        broker.arrived(busy.id(), key.clone()).await;
        assert_eq!(broker.state_of(&key).await, Some("arrived"), "a late copy settles it too");
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_is_overdue_from_its_own_send_not_the_end_of_the_routing_pass() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let fast = ConnectedPeer::for_test(conn(1, 0)).await;
        // Its queue takes no time, so only the floor keeps the copy back.
        fast.set_serving_rate(1 << 30);
        let holder = fast.handle();
        let stuck = ConnectedPeer::for_test(conn(2, 0)).await.handle();
        let other = ConnectedPeer::for_test(conn(3, 0)).await.handle();
        for n in [0, 1000] {
            broker.enqueue(n, get_cfilters(n)).await;
        }
        let peers = [holder.clone(), stuck.clone()];
        let writes = stuck.hold_writes().await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the second write is held");
        assert!(holder.in_flight_bytes() > 0, "the first request is sent");
        time::advance(HEDGE_AFTER).await;
        drop(writes);
        assert_eq!(route.await, 2);

        let peers = [holder, stuck, other];
        let mut waited = HEDGE_AFTER;
        while waited < HEDGE_OVERDUE {
            assert_eq!(broker.hedge_filters(&peers).await, None, "after {waited:?}");
            time::advance(HEDGE_AFTER / 2).await;
            // Both keep delivering, so only the deadline of the lowest batch can hedge.
            for peer in &peers[..2] {
                broker.progress(peer.id()).await;
            }
            waited += HEDGE_AFTER / 2;
        }
        assert_eq!(broker.hedge_filters(&peers).await, Some(0));
    }

    #[test_case(get_cfilters(0), false, HEDGE_AFTER => Some(0); "a batch at a silent peer")]
    #[test_case(get_cfilters(0), true, HEDGE_OVERDUE - HEDGE_AFTER => None; "a batch at a peer still delivering, short of the deadline")]
    #[test_case(get_cfilters(0), true, HEDGE_OVERDUE => Some(0); "a batch at a peer still delivering, past the deadline")]
    #[test_case(get_block(BlockHash::dummy(0)), false, HEDGE_AFTER => Some(0); "a block at a silent peer")]
    #[test_case(get_block(BlockHash::dummy(0)), true, HEDGE_OVERDUE - HEDGE_AFTER => None; "a block at a peer still delivering, short of the deadline")]
    #[test_case(get_block(BlockHash::dummy(0)), true, HEDGE_OVERDUE => Some(0); "a block at a peer still delivering, past the deadline")]
    #[tokio::test(start_paused = true)]
    async fn hedge_asks_another_peer_only_for_a_request_stuck_at_a_silent_or_slow_one(
        request: NetworkMessage,
        delivering: bool,
        waited: Duration,
    ) -> Option<u32> {
        let broker = Broker::new();
        let slow = ConnectedPeer::for_test(conn(1, 0)).await;
        let idle = ConnectedPeer::for_test(conn(2, 0)).await;
        // A first sample, not a measured rate, so it must not move the deadline.
        slow.set_served(1);
        broker.enqueue(0, request.clone()).await;
        assert_eq!(broker.route(&[slow.handle()], &ResponseCosts::new()).await, 1);

        let step = HEDGE_AFTER / 2;
        for _ in 0..waited.as_millis() / step.as_millis() {
            time::advance(step).await;
            if delivering {
                broker.progress(conn(1, 0)).await;
            }
        }

        hedge_for(&broker, &request, &[slow.handle(), idle.handle()]).await
    }

    #[test_case(get_mnlistdiff(3), vec![RequestKey::MnListDiff(BlockHash::dummy(4))], 0; "its only key")]
    #[test_case(NetworkMessage::GetData(vec![block(1), block(2)]), vec![RequestKey::Block(BlockHash::dummy(1))], 1; "one of its keys")]
    #[test_case(NetworkMessage::GetData(vec![block(1), block(2)]), vec![RequestKey::Block(BlockHash::dummy(1)), RequestKey::Block(BlockHash::dummy(2))], 0; "all of its keys")]
    #[tokio::test]
    async fn a_released_request_is_dropped_once_none_of_its_keys_is_in_play(
        msg: NetworkMessage,
        released: Vec<RequestKey>,
        queued: usize,
    ) {
        let broker = Broker::new();
        broker.enqueue(0, msg).await;
        broker.enqueue(0, get_cfilters(0)).await;
        for key in &released {
            broker.release(key).await;
        }
        assert_eq!(broker.len(), queued + 1, "the other request stays queued");
        assert_eq!(broker.queue.pop_n(broker.len()).await.len(), queued + 1);
    }

    #[tokio::test]
    async fn a_request_released_and_declared_from_another_base_replaces_the_queued_one() {
        let broker = Broker::new();
        broker.enqueue(0, get_mnlistdiff(3)).await;
        broker.release(&RequestKey::MnListDiff(BlockHash::dummy(4))).await;
        broker.enqueue(0, get_mnlistdiff(5)).await;

        let queued: Vec<NetworkMessage> =
            broker.queue.pop_n(broker.len()).await.into_iter().map(|(_, msg)| msg).collect();
        assert_eq!(queued, vec![get_mnlistdiff(5)]);
    }

    #[test_case(vec![get_cfilters(0), get_cfilters(0), get_cfilters(1000)], 2, 2; "a request in play is dropped")]
    #[test_case(vec![NetworkMessage::MemPool, NetworkMessage::MemPool], 2, 0; "untracked traffic is never deduplicated")]
    #[tokio::test]
    async fn enqueue_dedups_by_request_key(
        msgs: Vec<NetworkMessage>,
        queued: usize,
        tracked: usize,
    ) {
        let broker = Broker::new();
        for msg in msgs {
            broker.enqueue(0, msg).await;
        }
        assert_eq!(broker.len(), queued);
        assert_eq!(broker.requests.lock().await.len(), tracked);
    }

    /// `slow` holds 1 MB, a tenth of its cap, served at `slow_rate`. `fast` holds 256 KB, half
    /// its cap, served at `fast_rate`, or at `fast_served` over the last two seconds while its
    /// serving rate is unmeasured. Returns which of them `msg` is routed to.
    #[test_case(get_headers(1), 100 << 10, 1 << 20, 0 => "fast"; "a header request goes to the shortest queue")]
    #[test_case(get_headers(1), 100 << 10, 0, 1 << 20 => "fast"; "a peer still being measured is timed by its last two seconds")]
    #[test_case(get_headers(1), 0, 1 << 20, 0 => "fast"; "a busy peer that delivered nothing yet goes last")]
    #[test_case(get_headers(1), 0, 0, 0 => "slow"; "the cap ratio while no peer has a rate")]
    #[test_case(get_block(BlockHash::dummy(1)), 100 << 10, 1 << 20, 0 => "fast"; "a block request goes to the shortest queue")]
    #[test_case(get_block(BlockHash::dummy(1)), 100 << 10, 0, 1 << 20 => "fast"; "a block request times a peer by its last two seconds")]
    #[test_case(get_cfilters(0), 100 << 10, 1 << 20, 0 => "slow"; "bulk requests keep the cap ratio")]
    #[tokio::test]
    async fn route_picks_the_peer_by_class(
        msg: NetworkMessage,
        slow_rate: u64,
        fast_rate: u64,
        fast_served: u64,
    ) -> &'static str {
        let costs = ResponseCosts::new();
        let slow = ConnectedPeer::for_test(conn(1, 0)).await;
        let fast = ConnectedPeer::for_test(conn(2, 0)).await;
        for start in [0, 1000, 2000, 3000] {
            slow.handle().send(&get_cfilters(start)).await.expect("loopback send");
        }
        fast.handle().send(&get_cfilters(4000)).await.expect("loopback send");
        slow.set_cap(slow.in_flight_bytes() * 10);
        fast.set_cap(fast.in_flight_bytes() * 2);
        slow.set_serving_rate(slow_rate);
        fast.set_serving_rate(fast_rate);
        fast.set_served(fast_served);
        let before = (slow.in_flight_bytes(), fast.in_flight_bytes());

        let broker = Broker::new();
        broker.enqueue(0, msg).await;
        assert_eq!(broker.route(&[slow.handle(), fast.handle()], &costs).await, 1);

        match (slow.in_flight_bytes() > before.0, fast.in_flight_bytes() > before.1) {
            (true, false) => "slow",
            (false, true) => "fast",
            other => panic!("routed to {other:?}"),
        }
    }

    #[test_case(get_headers(1) => MsgClass::Headers)]
    #[test_case(get_cfheaders(1) => MsgClass::CfHeaders)]
    #[test_case(get_cfilters(0) => MsgClass::CFilters)]
    #[test_case(NetworkMessage::GetData(vec![block(1)]) => MsgClass::Blocks; "getdata blocks")]
    #[test_case(NetworkMessage::GetData(vec![tx(1)]) => MsgClass::Other; "getdata tx is control traffic")]
    #[test_case(NetworkMessage::MemPool => MsgClass::Other)]
    fn classify_cases(msg: NetworkMessage) -> MsgClass {
        classify(&msg)
    }

    #[tokio::test]
    async fn queue_drains_in_strict_priority_order() {
        let q = MsgQueue::new();
        q.push(0, get_cfilters(0)).await;
        q.push(0, NetworkMessage::GetData(vec![block(1)])).await;
        q.push(0, get_cfheaders(1)).await;
        q.push(0, get_headers(1)).await;
        q.push(0, NetworkMessage::MemPool).await;

        let drained: Vec<MsgClass> = q.pop_n(5).await.iter().map(|(_, m)| classify(m)).collect();
        assert_eq!(
            drained,
            [
                MsgClass::Other,
                MsgClass::Blocks,
                MsgClass::CFilters,
                MsgClass::CfHeaders,
                MsgClass::Headers
            ]
        );
        assert_eq!(q.len(), 0);
    }

    #[tokio::test]
    async fn pop_n_respects_its_budget_and_unsent_messages_go_back_to_the_front() {
        let q = MsgQueue::new();
        for start in [0, 1000, 2000] {
            q.push(start, get_cfilters(start)).await;
        }

        let popped = q.pop_n(1).await;
        assert_eq!(start_heights(&popped), [0]);
        assert!(q.pop_n(0).await.is_empty());
        assert_eq!(q.len(), 2);

        q.push_front_all(popped).await;
        assert_eq!(start_heights(&q.pop_n(3).await), [0, 1000, 2000]);
    }

    enum Refusal {
        /// The peer skipped the request or sent `notfound` for it.
        Refused,
        /// The request expired at the peer after it was already retried once.
        Expired,
    }

    /// Peer 1 has far more room than the busy peer 2, so only its refusal sends the retry to
    /// peer 2. Once both refused, the request waits until the refusals lapse. `retried` is how
    /// many requests the refusal sends to peer 2.
    #[test_case(Refusal::Refused, 1; "a refused request")]
    #[test_case(Refusal::Expired, 2; "an expired request")]
    #[tokio::test(start_paused = true)]
    async fn a_refused_request_is_retried_at_another_peer(refusal: Refusal, retried: usize) {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let first = ConnectedPeer::for_test(conn(1, 0)).await;
        let second = ConnectedPeer::for_test(conn(2, 0)).await;
        first.set_cap(1 << 30);
        let both = [first.handle(), second.handle()];
        let key = RequestKey::Block(BlockHash::dummy(1));

        broker.enqueue(9, get_block(BlockHash::dummy(9))).await;
        assert_eq!(broker.route(&both[1..], &costs).await, 1);
        for n in [1, 2] {
            broker.enqueue(n, get_block(BlockHash::dummy(n))).await;
        }
        assert_eq!(broker.route(&both[..1], &costs).await, 2);
        match refusal {
            Refusal::Refused => broker.refused(first.id(), slice::from_ref(&key)).await,
            Refusal::Expired => {
                broker.requeue_from(&HashSet::from([first.id()])).await;
                assert_eq!(broker.route(&both[..1], &costs).await, 2);
                time::advance(Duration::from_millis(1)).await;
                let timeout = |p: &PeerId| {
                    if *p == first.id() {
                        Duration::ZERO
                    } else {
                        HEDGE_AFTER
                    }
                };
                assert!(broker.expire(timeout).await.is_empty(), "no kick");
            }
        }
        assert_eq!(broker.state_of(&key).await, Some("queued"));
        assert_eq!(broker.route(&both, &costs).await, retried);
        assert_eq!(broker.carrier_of(&key).await, Some(second.id()));

        let reconnected = ConnectedPeer::for_test(conn(1, 1)).await;
        time::advance(HEDGE_AFTER).await;
        let others = [second.handle(), reconnected.handle()];
        assert_eq!(broker.hedge(&others).await, None, "the refusing address gets no copy");

        broker.refused(second.id(), slice::from_ref(&key)).await;
        broker.enqueue(3, get_block(BlockHash::dummy(3))).await;
        assert_eq!(broker.route(&both, &costs).await, 1, "only the other request goes out");
        assert_eq!(broker.state_of(&key).await, Some("queued"));

        broker.notified().await;
        assert_eq!(broker.route(&both, &costs).await, 0);
        let woken = time::timeout(Duration::from_secs(1), broker.notified()).await;
        assert!(woken.is_err(), "a request no peer will take must not spin the router");

        time::advance(REFUSAL_HELD).await;
        assert_eq!(broker.route(&both[..1], &costs).await, 1, "a lone peer is asked again");
        assert_eq!(broker.carrier_of(&key).await, Some(first.id()));
    }

    /// The carrier answers a later block while the router still writes to the other peer, which
    /// proves it skipped the first block before the routing pass ends. The first block is
    /// retried, not left on the wire at the carrier.
    #[tokio::test(start_paused = true)]
    async fn a_skip_proved_during_the_routing_pass_is_retried() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let carrier = ConnectedPeer::for_test(conn(1, 0)).await;
        let held = ConnectedPeer::for_test(conn(2, 0)).await;
        let peers = [carrier.handle(), held.handle()];
        let cost = costs.cost(&get_block(BlockHash::dummy(0)));
        broker.enqueue(0, get_block(BlockHash::dummy(0))).await;
        assert_eq!(broker.route(&peers[1..], &costs).await, 1);
        // The carrier fills up with the first two blocks, the third goes to the other peer.
        carrier.set_cap(2 * cost);
        held.set_cap(cost * 3 / 2);
        for n in 1..=3 {
            broker.enqueue(n, get_block(BlockHash::dummy(n))).await;
        }

        let writes = peers[1].hold_writes().await;
        let mut route = pin!(broker.route(&peers, &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the write to the other peer is held");
        let skipped = RequestKey::Block(BlockHash::dummy(1));
        broker.refused(carrier.id(), slice::from_ref(&skipped)).await;
        drop(writes);
        assert_eq!(route.await, 3);
        assert_eq!(broker.state_of(&skipped).await, Some("queued"));
        assert_eq!(
            broker.carrier_of(&RequestKey::Block(BlockHash::dummy(2))).await,
            Some(carrier.id())
        );
    }

    /// When the loss of the peer a write fails at is handled.
    enum Loss {
        /// Before the write, while the router still holds the peer in its snapshot.
        BeforeTheWrite,
        WhileItIsWritten,
        AfterTheWriteFailed,
    }

    /// A write that times out never reached its peer, so the request goes back to the queue
    /// and spends no attempt: the next peer it stalls at is still blamed.
    #[test_case(Loss::BeforeTheWrite, 0; "lost before the write")]
    #[test_case(Loss::WhileItIsWritten, 1; "lost while it is written")]
    #[test_case(Loss::AfterTheWriteFailed, 0; "lost after the write failed")]
    #[tokio::test(start_paused = true)]
    async fn a_failed_write_is_retried_without_spending_an_attempt(loss: Loss, requeued: usize) {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let stuck = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let other = ConnectedPeer::for_test(conn(2, 0)).await.handle();
        let gone = HashSet::from([stuck.id()]);
        broker.enqueue(0, get_block(BlockHash::dummy(0))).await;

        if matches!(loss, Loss::BeforeTheWrite) {
            assert_eq!(broker.requeue_from(&gone).await, requeued);
        }
        let writes = stuck.hold_writes().await;
        let mut route = pin!(broker.route(slice::from_ref(&stuck), &costs));
        assert_eq!(route.as_mut().now_or_never(), None, "the write is held");
        if matches!(loss, Loss::WhileItIsWritten) {
            assert_eq!(broker.requeue_from(&gone).await, requeued);
        }
        time::advance(WRITE_TIMEOUT).await;
        assert_eq!(route.await, 0);
        drop(writes);
        if matches!(loss, Loss::AfterTheWriteFailed) {
            assert_eq!(broker.requeue_from(&gone).await, requeued);
        }
        assert_eq!(broker.state_of(&RequestKey::Block(BlockHash::dummy(0))).await, Some("queued"));

        assert_eq!(broker.route(slice::from_ref(&other), &costs).await, 1);
        time::advance(Duration::from_millis(1)).await;
        let culprits = broker.expire(|_| Duration::ZERO).await;
        assert!(culprits.contains_key(&other.id()), "the peer it stalls at is blamed");
    }

    /// The refused batch costs more than the room the peer has left, so it must not use up the
    /// routing budget the next batch fits in.
    #[tokio::test(start_paused = true)]
    async fn a_refused_request_leaves_the_routing_budget_to_the_rest() {
        let broker = Broker::new();
        let costs = ResponseCosts::new();
        let peer = ConnectedPeer::for_test(conn(1, 0)).await.handle();
        let lone = slice::from_ref(&peer);
        for start in [0, 1000] {
            broker.enqueue(start, get_cfilters(start)).await;
        }
        assert_eq!(broker.route(lone, &costs).await, 2);
        let refused = RequestKey::CFilters(BlockHash::dummy(0));
        broker.refused(peer.id(), slice::from_ref(&refused)).await;
        assert_eq!(broker.state_of(&refused).await, Some("queued"));
        assert!(peer.cap().saturating_sub(peer.in_flight_bytes()) < costs.cost(&get_cfilters(0)));

        broker.enqueue(2000, get_cfilters(2000)).await;
        assert_eq!(broker.route(lone, &costs).await, 1);
        assert_eq!(
            broker.carrier_of(&RequestKey::CFilters(BlockHash::dummy(2000))).await,
            Some(peer.id())
        );
        assert_eq!(broker.state_of(&refused).await, Some("queued"));
    }
}
