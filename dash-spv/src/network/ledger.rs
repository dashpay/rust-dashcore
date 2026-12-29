use std::collections::{HashMap, HashSet, VecDeque};
use std::mem;
use std::sync::Arc;
use std::time::{Duration, Instant as SteadyInstant};

use parking_lot::Mutex as LedgerMutex;

pub use dash_clock::Clock;
use dashcore::network::message::NetworkMessage;
use dashcore::network::message_blockdata::Inventory;
use dashcore::network::message_filter::GetCFilters;
use dashcore::BlockHash;

pub use crate::network::conn::PeerId;
pub use crate::network::costs::{ChargeId, ResponseCosts};
use crate::network::hub::SubId;

const KICKING_ATTEMPTS: u32 = 2;
/// How many timeouts a request lives on bytes of a message still arriving, without an
/// answer. A big answer on a slow link must fit, but a message that never finishes must
/// not keep its request alive forever.
pub(crate) const ANSWER_TIMEOUTS: u32 = 6;
/// How long a peer may take to send the filters of one batch, from the first one on. Each filter is
/// progress on all it was asked after that, so without an end one filter per timeout would hold
/// those for hours. A request behind several batches can wait this long for each of them.
const BATCH_TIME: Duration = Duration::from_secs(600);
/// How much of [`BATCH_TIME`] passes before the count of filters has to keep up with it, for a
/// start with large filters or on a line that is slow at first.
const BATCH_START: Duration = Duration::from_secs(60);
const HEDGE_AFTER: Duration = Duration::from_secs(2);
/// A request on the wire this long gets a second copy even while its connection delivers
/// other replies, unless [`HEDGE_QUEUE_FACTOR`] gives it longer.
const HEDGE_OVERDUE: Duration = Duration::from_secs(10);
/// A request may wait this many times its connection's queue at send before a second copy goes
/// out while that connection still delivers. A queue can hold many seconds of work, and a copy
/// sent while the reply merely waits in it is downloaded twice.
const HEDGE_QUEUE_FACTOR: f64 = 2.0;
/// A connection that refused a request is not asked for it again for this long. A refusal can
/// come from a gap the peer closes later, such as a filter index still being built.
const REFUSAL_HELD: Duration = Duration::from_secs(10);
/// How many timed-out replies a connection may still send late and have them count as answers:
/// the first to time out, which it answers first.
const LATE_REPLIES: usize = 256;
const MIN_IN_FLIGHT_PER_CLASS: usize = 4;
const MSG_CLASSES: usize = 5;

/// Identifies a logical request until its owner releases or cancels it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(pub u64);

/// Identifies one send to one connection, including a hedge send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttemptId(pub u64);

/// A member of a request the ledger tracks, and the key its response is matched by.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RequestKey {
    /// Locator's first hash.
    Headers(BlockHash),
    /// Stop hash.
    CfHeaders(BlockHash),
    /// Start height.
    CFilters(u32),
    Block(BlockHash),
}

/// Returns the members of a request the ledger tracks, one per expected reply. A request
/// with no key is `Keyless`; a `getdata` naming anything but blocks is `Unsupported`, and
/// so is one naming a filtered or compact block, whose reply the ledger cannot match.
pub fn ledger_keys(msg: &NetworkMessage) -> Result<Vec<RequestKey>, RequestError> {
    match msg {
        NetworkMessage::GetHeaders(m) | NetworkMessage::GetHeaders2(m) => m
            .locator_hashes
            .first()
            .map(|h| vec![RequestKey::Headers(*h)])
            .ok_or(RequestError::Keyless),
        NetworkMessage::GetCFHeaders(m) => Ok(vec![RequestKey::CfHeaders(m.stop_hash)]),
        NetworkMessage::GetCFilters(m) => Ok(vec![RequestKey::CFilters(m.start_height)]),
        NetworkMessage::GetData(inv) => {
            let tracked = inv.iter().filter(|i| matches!(i, Inventory::Block(_))).count();
            let filtered = inv
                .iter()
                .any(|i| matches!(i, Inventory::FilteredBlock(_) | Inventory::CompactBlock(_)));
            if filtered || (tracked > 0 && tracked < inv.len()) {
                return Err(RequestError::Unsupported);
            }
            if tracked == 0 {
                return Err(RequestError::Keyless);
            }
            Ok(inv
                .iter()
                .filter_map(|i| match i {
                    Inventory::Block(h) => Some(RequestKey::Block(*h)),
                    _ => None,
                })
                .collect())
        }
        _ => Err(RequestError::Keyless),
    }
}

/// Whether the ledger admits `msg`: exactly the requests `ledger_keys` keys.
pub fn ledger_tracked_kind(msg: &NetworkMessage) -> bool {
    ledger_keys(msg).is_ok()
}

/// Whether the untracked send paths must refuse `msg`, because a reply to it could settle
/// a ledger slot. A superset of `ledger_tracked_kind`.
pub fn untracked_refuses(msg: &NetworkMessage) -> bool {
    ledger_tracked_kind(msg) || is_getheaders_any(msg) || getdata_names_a_block(msg)
}

fn is_getheaders_any(msg: &NetworkMessage) -> bool {
    matches!(msg, NetworkMessage::GetHeaders(_) | NetworkMessage::GetHeaders2(_))
}

/// Core may answer a compact-block `getdata` with a full `block`, which is a ledger key.
fn getdata_names_a_block(msg: &NetworkMessage) -> bool {
    matches!(msg, NetworkMessage::GetData(inv) if inv.iter().any(|i| matches!(i, Inventory::Block(_) | Inventory::CompactBlock(_))))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailReason {
    Timeout,
    Disconnected,
    WriteFailed,
    NotFound,
    /// The stop filter arrived before the declared number of filters.
    Incomplete,
}

/// Why the ledger did not admit a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("the request has no key the ledger tracks")]
    Keyless,
    #[error(
        "the request mixes tracked and untracked inventory, asks for filtered blocks, or is a getcfilters without a filter count"
    )]
    Unsupported,
    #[error("no request credit is free; a `CreditAvailable` follows a release")]
    NoCredit,
    #[error("another subscription holds these keys")]
    KeyInUse,
    #[error("the request overlaps the keys of a request in play")]
    Overlap,
    #[error("the request names more than {MAX_MEMBERS} members")]
    TooManyMembers,
}

/// The owner-side credit pool the ledger admits requests against. It is never called with
/// the ledger lock held.
pub trait Credits: Send + Sync {
    /// Takes a credit if one is free; otherwise records that `owner` wants one. One step.
    fn acquire_or_want(&self, owner: SubId) -> bool;
    fn release(&self, owner: SubId);
    /// Hands a terminal failure to its owner; the credit returns when the owner reads it.
    fn failed(&self, owner: SubId, failure: TerminalFailure);
    /// Hands the owner the connection whose incomplete reply ended one of its sends.
    fn incomplete(&self, owner: SubId, peer: PeerId);
}

enum CreditOp {
    Release(SubId),
    Failed(SubId, RequestFailed),
    Incomplete(SubId, PeerId),
}

/// How a request's key set relates to the requests in play.
enum Admission {
    New,
    Existing(RequestId),
    Refused(RequestError),
}

/// Test points inside `request`.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct LedgerHooks {
    /// Runs after `acquire_or_want` refused `owner` and before `request` returns `NoCredit`.
    pub after_no_credit: Option<Box<dyn Fn(SubId) + Send + Sync>>,
}

/// Marks a response that answers a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    pub id: RequestId,
    pub attempt: AttemptId,
    pub member: RequestKey,
    /// Whether this response leaves no member of the request pending.
    pub last: bool,
    /// Whether it is a filter of a send that has ended, by a timeout or with its request. It ends
    /// no request, and `id` may be gone.
    pub late: bool,
}

/// The one terminal outcome of a request that some member could not get.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestFailed {
    pub id: RequestId,
    pub failed: Vec<(RequestKey, FailReason)>,
    pub arrived: Vec<RequestKey>,
    pub sends: u8,
    pub last: FailReason,
}

/// A terminal failure and the connection whose reply ended it, if any.
pub(crate) type TerminalFailure = (RequestFailed, Option<PeerId>);

/// What a response matched on its connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matched {
    /// Set when the response answers a member that a live request still lacks, or is a late filter.
    pub tag: Option<Tag>,
    /// The record the response settles.
    pub settle: Option<ChargeId>,
    /// The record a stream filter's bytes accrue to.
    pub accrue: Option<ChargeId>,
}

/// Whether `send_if_live` pushed the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Sent,
    /// The slot was resolved before the send; nothing was pushed.
    NotLive,
}

/// The latest deadline among a connection's sent, unresolved slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Horizon {
    None,
    /// The connection is read-blocked, so its silence is not the peer's.
    Blocked,
    At(SteadyInstant),
}

/// What `expire` found past its deadline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expired {
    /// Connections blamed for an unanswered first or second send.
    pub culprits: HashSet<PeerId>,
    /// Connections that left an orphaned request unanswered past its deadline.
    pub unanswered: HashSet<PeerId>,
    /// When the silence of each connection named above began.
    pub since: HashMap<PeerId, SteadyInstant>,
}

impl Expired {
    fn blame(&mut self, peer: PeerId, since: SteadyInstant) {
        let earliest = self.since.entry(peer).or_insert(since);
        *earliest = (*earliest).min(since);
    }
}

/// The connection view needed by both the legacy network and the router.
pub trait RoutePeer {
    fn id(&self) -> PeerId;
    /// Whether SPV cannot process this connection's input for a local reason.
    fn blocked(&self) -> bool {
        false
    }
    fn in_flight_bytes(&self) -> u64;
    fn cap(&self) -> u64;
    fn serving_rate(&self) -> u64;
    /// Bytes/s served over the last seconds of serving all it could, 0 before.
    fn served(&self) -> u64;
    /// Bytes/s the peer serves: its serving rate once measured, what it served lately before.
    fn rate(&self) -> u64 {
        match self.serving_rate() {
            0 => self.served(),
            rate => rate,
        }
    }
}

/// Seconds `peer` needs to serve `bytes`, `None` while it has no rate. Peers answer in order,
/// so a new request waits that long.
fn queued_secs<P: RoutePeer>(peer: &P, bytes: u64) -> Option<f64> {
    match (bytes, peer.rate()) {
        (0, _) => Some(0.0),
        (_, 0) => None,
        (bytes, rate) => Some(bytes as f64 / rate as f64),
    }
}

/// Returns how long a request that ends a queue of `queued` bytes on `peer`, its own reply
/// included, may stay on the wire while `peer` keeps delivering. Taken at send, as a later rate
/// gives a peer that slows down more time.
fn overdue_after<P: RoutePeer>(peer: &P, queued: u64) -> Duration {
    // A rate not measured yet starts near zero.
    if peer.serving_rate() == 0 {
        return HEDGE_OVERDUE;
    }
    queued_secs(peer, queued)
        .and_then(|secs| Duration::try_from_secs_f64(secs * HEDGE_QUEUE_FACTOR).ok())
        .map_or(HEDGE_OVERDUE, |queued| queued.max(HEDGE_OVERDUE))
}

/// Sends of one request, counting the first, each retry and each hedge.
pub const MAX_SENDS: u8 = 3;
/// Most members one request may name.
pub const MAX_MEMBERS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Live,
    /// The request left or another send won; the slot only absorbs its own reply.
    Orphaned,
    /// The send timed out; the slot absorbs its late positional reply and expires silently.
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Reserved,
    /// Carries the connection's send order.
    Sent(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotKind {
    Headers,
    CFilters,
    Other,
}

struct SlotMember {
    key: RequestKey,
    charge: Option<ChargeId>,
}

struct Stream {
    stop: BlockHash,
    declared: Option<u32>,
    received: u32,
    /// When its first filter came; later by the time spent blocked since.
    started: Option<SteadyInstant>,
}

impl Stream {
    /// Whether one more filter at `now` is progress: the batch lacks some, and with it has at least
    /// the part that is due by then. That part grows evenly from none at [`BATCH_START`] to all of them at
    /// [`BATCH_TIME`].
    fn on_pace(&self, now: SteadyInstant) -> bool {
        let Some(declared) = self.declared else {
            return true;
        };
        let started = self.started.unwrap_or(now);
        let due = now.saturating_duration_since(started).saturating_sub(BATCH_START);
        let share = due.as_secs_f64() / (BATCH_TIME - BATCH_START).as_secs_f64();
        self.received < declared && f64::from(self.received + 1) >= f64::from(declared) * share
    }
}

/// One send to one connection, holding only its unresolved members.
struct Slot {
    attempt: AttemptId,
    id: RequestId,
    kind: SlotKind,
    state: SlotState,
    phase: Phase,
    members: Vec<SlotMember>,
    stream: Option<Stream>,
    pinned_locator: Option<Box<[BlockHash]>>,
    timeout: Duration,
    /// When the slot was reserved, then pushed, then its deadline last re-based: a block
    /// shifts the slot only by the time it covers after this.
    sent_at: SteadyInstant,
    deadline: SteadyInstant,
    last_progress: SteadyInstant,
    /// When the slot was pushed; later by the time spent blocked since.
    pushed_at: SteadyInstant,
    /// How long after `pushed_at` the slot is overdue although its connection keeps delivering.
    overdue_after: Duration,
    /// How many sends other than hedges the request had before this one.
    index: u8,
    hedge: bool,
    reserved_bytes: u64,
}

impl Slot {
    fn holds(&self, key: &RequestKey) -> bool {
        self.members.iter().any(|m| &m.key == key)
    }

    fn live(&self) -> bool {
        self.state == SlotState::Live
    }

    fn sent(&self) -> bool {
        matches!(self.phase, Phase::Sent(_))
    }

    /// Whether the connection sent no answer for [`HEDGE_AFTER`].
    fn silent(&self, now: SteadyInstant) -> bool {
        now.saturating_duration_since(self.last_progress) >= HEDGE_AFTER
    }

    /// Whether the slot waited long enough for a second copy.
    fn overdue(&self, now: SteadyInstant) -> bool {
        self.silent(now) || now.saturating_duration_since(self.pushed_at) >= self.overdue_after
    }
}

/// A local reason SPV cannot process a connection's input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// The hub parked this connection's next message.
    Park,
    /// The hub's global budget is exhausted.
    Budget,
    /// Its reader waits for queue space. Past [`wait_ceiling`] it no longer suspends expiry.
    Inbox,
}

/// How long a reader may wait with sends of `timeout` unanswered before they move to other
/// connections (BL-1070, DEC-2276).
pub(crate) fn wait_ceiling(timeout: Duration) -> Duration {
    (timeout * ANSWER_TIMEOUTS).max(Duration::from_secs(60))
}

impl BlockReason {
    fn bit(self) -> u8 {
        match self {
            BlockReason::Park => 1,
            BlockReason::Budget => 2,
            BlockReason::Inbox => 4,
        }
    }
}

#[derive(Default)]
struct Conn {
    slots: Vec<Slot>,
    next_seq: u64,
    reasons: u8,
    blocked_since: Option<SteadyInstant>,
    /// When its reader started waiting, or last had a reply settled while it waits.
    inbox_since: Option<SteadyInstant>,
    /// A filters orphan expired blaming nobody, so its late reply may end a later send short.
    filters_dropped: bool,
    /// When it last sent an answer; later by the time spent blocked since.
    last_answer: Option<SteadyInstant>,
    /// The replies whose sends left the ledger before they came, each with its send's order: the
    /// send timed out, or the late reply to an earlier send of the same key settled it. Each may
    /// still come once.
    late: VecDeque<(u64, RequestKey)>,
}

impl Conn {
    /// The order of the send whose reply `matches` tells, if it owed that since a timeout. It
    /// owes it no longer.
    fn take_late(&mut self, matches: impl Fn(&RequestKey) -> bool) -> Option<u64> {
        let found = self.late.iter().position(|(_, key)| matches(key))?;
        self.late.remove(found).map(|(seq, _)| seq)
    }

    /// It answers the send of order `answered`. Peers answer in order, so every live send it got
    /// no earlier only waited behind this one and is not judged stalled for it, as in #902. What
    /// it got earlier keeps its deadline, so a peer cannot hold one request by answering others.
    /// Reserved slots are not on the wire, and an orphan keeps its own deadline.
    fn answered(&mut self, answered: u64, now: SteadyInstant) {
        self.last_answer = Some(now);
        for slot in self.slots.iter_mut().filter(|slot| slot.live()) {
            if matches!(slot.phase, Phase::Sent(seq) if seq >= answered) {
                slot.last_progress = now;
                if now + slot.timeout > slot.deadline {
                    slot.deadline = now + slot.timeout;
                    slot.sent_at = now;
                }
            }
        }
    }

    /// It serves filters, filter headers and blocks in request order, so with an answer to one of
    /// order `answered` it has passed over the late ones it got earlier.
    fn passed_over(&mut self, answered: u64) {
        self.late.retain(|(seq, key)| *seq >= answered || matches!(key, RequestKey::Headers(_)));
    }

    /// Whether its reader has waited past the ceiling of its longest send timeout.
    fn inbox_overdue(&self, now: SteadyInstant) -> bool {
        let timeout = self.slots.iter().map(|slot| slot.timeout).max().unwrap_or_default();
        self.inbox_since
            .is_some_and(|since| now.saturating_duration_since(since) > wait_ceiling(timeout))
    }

    /// Whether it answered nothing for [`HEDGE_AFTER`] while it owed a reply.
    fn silent(&self, now: SteadyInstant) -> bool {
        let owing = self.slots.iter().filter(|slot| slot.sent()).map(|slot| slot.pushed_at).min();
        owing.is_some_and(|owing| {
            let since = self.last_answer.map_or(owing, |answer| answer.max(owing));
            now.saturating_duration_since(since) >= HEDGE_AFTER
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemberState {
    Pending,
    Arrived,
    Failed(FailReason),
}

struct Member {
    key: RequestKey,
    state: MemberState,
    /// The connection that last refused it, and when.
    refused: Option<(PeerId, SteadyInstant)>,
}

#[derive(PartialEq, Eq)]
enum LedgerState {
    Queued,
    OnWire,
    Arrived,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestRoute {
    Any,
    TipLocator,
    PreferOther(PeerId),
    Pinned(PeerId),
}

impl RequestRoute {
    pub(crate) fn peer(self) -> Option<PeerId> {
        match self {
            Self::Pinned(peer) => Some(peer),
            _ => None,
        }
    }
}

struct LedgerEntry {
    owner: SubId,
    members: Vec<Member>,
    msg: NetworkMessage,
    height: u32,
    class: Priority,
    state: LedgerState,
    sends: u8,
    hedges: u8,
    tried: HashSet<PeerId>,
    filters: Option<u32>,
    answered: bool,
    sequence: u64,
    /// The only connection a `request_on` request may go to.
    route: RequestRoute,
}

impl LedgerEntry {
    fn max_sends(&self) -> u8 {
        if self.route.peer().is_some() {
            1
        } else {
            MAX_SENDS
        }
    }

    fn pending(&self) -> impl Iterator<Item = &RequestKey> {
        self.members.iter().filter(|m| m.state == MemberState::Pending).map(|m| &m.key)
    }

    fn is_pending(&self, key: &RequestKey) -> bool {
        self.members.iter().any(|m| &m.key == key && m.state == MemberState::Pending)
    }

    /// Whether `peer` refused a member this request still needs within [`REFUSAL_HELD`].
    fn refused_by(&self, peer: PeerId, now: SteadyInstant) -> bool {
        self.members.iter().any(|m| {
            m.state == MemberState::Pending
                && m.refused.is_some_and(|(by, at)| {
                    by == peer && now.saturating_duration_since(at) < REFUSAL_HELD
                })
        })
    }

    fn has_member(&self, wanted: impl Fn(&RequestKey) -> bool) -> bool {
        self.pending().any(wanted)
    }
}

/// Returns `msg` naming only `keys`. A range or a single-member request is sent whole.
fn message_for(msg: &NetworkMessage, keys: &[RequestKey]) -> NetworkMessage {
    match msg {
        NetworkMessage::GetData(inv) => NetworkMessage::GetData(
            inv.iter()
                .filter(|item| match item {
                    Inventory::Block(hash) => keys.contains(&RequestKey::Block(*hash)),
                    _ => true,
                })
                .copied()
                .collect(),
        ),
        msg => msg.clone(),
    }
}

#[derive(Default)]
struct LedgerInner {
    next_request: u64,
    next_attempt: u64,
    next_sequence: u64,
    entries: HashMap<RequestId, LedgerEntry>,
    by_key: HashMap<RequestKey, RequestId>,
    conns: HashMap<PeerId, Conn>,
    released: Vec<(PeerId, ChargeId)>,
    credit_ops: Vec<CreditOp>,
    /// Reasons that block every connection.
    all_reasons: u8,
}

impl LedgerInner {
    fn blocked(&self, peer: PeerId) -> bool {
        self.all_reasons != 0 || self.conns.get(&peer).is_some_and(|conn| conn.reasons != 0)
    }

    /// Applies a change of block reasons to one connection. Leaving the blocked state
    /// moves every unresolved deadline later by the time spent blocked since its send.
    fn reblock(&mut self, peer: PeerId, change: impl FnOnce(&mut u8), now: SteadyInstant) {
        let all = self.all_reasons;
        let conn = self.conns.entry(peer).or_default();
        let was = conn.reasons | all != 0;
        change(&mut conn.reasons);
        let is = conn.reasons | all != 0;
        shift_on_change(conn, was, is, now);
        if conn.reasons & BlockReason::Inbox.bit() == 0 {
            conn.inbox_since = None;
        } else {
            conn.inbox_since.get_or_insert(now);
        }
    }

    fn reblock_all(&mut self, change: impl FnOnce(&mut u8), now: SteadyInstant) {
        let was_all = self.all_reasons;
        change(&mut self.all_reasons);
        let is_all = self.all_reasons;
        for conn in self.conns.values_mut() {
            shift_on_change(conn, conn.reasons | was_all != 0, conn.reasons | is_all != 0, now);
        }
    }

    /// Classifies a whole key set against the keys live requests hold.
    fn classify(&self, owner: SubId, keys: &[RequestKey]) -> Admission {
        let holders: HashSet<_> = keys.iter().filter_map(|key| self.by_key.get(key)).collect();
        let Some(&&id) = holders.iter().next() else {
            return Admission::New;
        };
        let Some(entry) = self.entries.get(&id) else {
            return Admission::Refused(RequestError::Overlap);
        };
        let held = self.by_key.values().filter(|holder| **holder == id).count();
        if holders.len() > 1
            || held != keys.len()
            || keys.iter().any(|k| !self.by_key.contains_key(k))
        {
            return Admission::Refused(RequestError::Overlap);
        }
        if entry.owner == owner {
            Admission::Existing(id)
        } else {
            Admission::Refused(RequestError::KeyInUse)
        }
    }

    fn slot(&self, attempt: AttemptId) -> Option<(PeerId, &Slot)> {
        self.conns.iter().find_map(|(peer, conn)| {
            conn.slots.iter().find(|slot| slot.attempt == attempt).map(|slot| (*peer, slot))
        })
    }

    fn slot_mut(&mut self, attempt: AttemptId) -> Option<&mut Slot> {
        self.conns
            .values_mut()
            .find_map(|conn| conn.slots.iter_mut().find(|slot| slot.attempt == attempt))
    }

    fn live_slots(&self, id: RequestId) -> impl Iterator<Item = (PeerId, &Slot)> {
        self.conns.iter().flat_map(move |(peer, conn)| {
            conn.slots.iter().filter(move |slot| slot.id == id && slot.live()).map(|s| (*peer, s))
        })
    }

    /// Whether `peer` holds an unresolved slot naming any of `keys`.
    fn holds_any<'a>(&self, peer: PeerId, mut keys: impl Iterator<Item = &'a RequestKey>) -> bool {
        self.conns
            .get(&peer)
            .is_some_and(|conn| keys.any(|key| conn.slots.iter().any(|slot| slot.holds(key))))
    }

    fn reserved_bytes(&self, peer: PeerId) -> u64 {
        self.conns.get(&peer).map_or(0, |conn| {
            conn.slots.iter().fold(0u64, |sum, slot| sum.saturating_add(slot.reserved_bytes))
        })
    }

    /// Removes the slot for `attempt` and releases the charges it still holds.
    fn take_slot(&mut self, attempt: AttemptId) -> Option<(PeerId, Slot)> {
        let (peer, pos) = self.conns.iter().find_map(|(peer, conn)| {
            conn.slots.iter().position(|slot| slot.attempt == attempt).map(|pos| (*peer, pos))
        })?;
        let slot = self.conns.get_mut(&peer)?.slots.remove(pos);
        self.release_slot(peer, &slot);
        Some((peer, slot))
    }

    fn release_slot(&mut self, peer: PeerId, slot: &Slot) {
        self.released.extend(slot.members.iter().filter_map(|m| m.charge.map(|id| (peer, id))));
    }
}

/// Pure request scheduling and response matching. All state transitions use one mutex.
/// A send is reserved by `route` or `hedge`, gets its charge records with `attach` and
/// reaches the wire only inside `Reservation::send_if_live`.
pub struct RequestLedger {
    inner: LedgerMutex<LedgerInner>,
    clock: Arc<dyn Clock>,
    credits: Arc<dyn Credits>,
    #[cfg(test)]
    hooks: LedgerMutex<LedgerHooks>,
}

/// A reserved send with its charges attached. Dropping it unsent withdraws the send.
#[must_use]
pub struct Reservation<'a> {
    ledger: &'a RequestLedger,
    attempt: Option<AttemptId>,
}

impl Reservation<'_> {
    /// Pushes the request if its slot is still unresolved, under the ledger lock. `push`
    /// gets the members still unresolved and the message naming them. The send's deadline
    /// starts here.
    pub fn send_if_live(
        mut self,
        timeout: Duration,
        push: impl FnOnce(&[RequestKey], &NetworkMessage),
    ) -> SendOutcome {
        let Some(attempt) = self.attempt.take() else {
            return SendOutcome::NotLive;
        };
        self.ledger.send_if_live(attempt, timeout, push)
    }

    /// Withdraws the send after a refused push.
    pub fn unreserve(mut self) {
        if let Some(attempt) = self.attempt.take() {
            self.ledger.unreserve(attempt);
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(attempt) = self.attempt.take() {
            self.ledger.unreserve(attempt);
        }
    }
}

impl RequestLedger {
    pub fn new(clock: Arc<dyn Clock>, credits: Arc<dyn Credits>) -> Self {
        Self {
            inner: LedgerMutex::new(LedgerInner::default()),
            clock,
            credits,
            #[cfg(test)]
            hooks: LedgerMutex::new(LedgerHooks::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_hooks(&self, hooks: LedgerHooks) {
        *self.hooks.lock() = hooks;
    }

    /// Runs `step` under the ledger lock, then makes the credit calls it queued.
    fn locked<R>(&self, step: impl FnOnce(&mut LedgerInner) -> R) -> R {
        self.locked_from(None, step)
    }

    fn locked_from<R>(&self, peer: Option<PeerId>, step: impl FnOnce(&mut LedgerInner) -> R) -> R {
        let (out, ops) = {
            let mut inner = self.inner.lock();
            let out = step(&mut inner);
            (out, mem::take(&mut inner.credit_ops))
        };
        for op in ops {
            match op {
                CreditOp::Release(owner) => self.credits.release(owner),
                CreditOp::Failed(owner, failure) => self.credits.failed(owner, (failure, peer)),
                CreditOp::Incomplete(owner, peer) => self.credits.incomplete(owner, peer),
            }
        }
        out
    }

    /// Admits a request against `owner`'s credits. The same key set from the same owner
    /// returns the request in play and takes no credit; another owner's identical set is
    /// `KeyInUse`; any partial overlap is `Overlap`. A rejected admission returns its credit.
    /// A `getcfilters` is `Unsupported` here, because only `request_filters` gives its count.
    pub fn request(
        &self,
        owner: SubId,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
    ) -> Result<RequestId, RequestError> {
        self.request_routed(owner, RequestRoute::Any, height, msg, class)
    }

    /// Admits a request only `peer` may carry: sent once and never hedged. If `peer` is
    /// gone or refuses the send it fails as `Disconnected` (PLAN-r3 O8).
    pub fn request_on(
        &self,
        owner: SubId,
        peer: PeerId,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
    ) -> Result<RequestId, RequestError> {
        self.request_routed(owner, RequestRoute::Pinned(peer), height, msg, class)
    }

    pub(crate) fn request_routed(
        &self,
        owner: SubId,
        route: RequestRoute,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
    ) -> Result<RequestId, RequestError> {
        if matches!(msg, NetworkMessage::GetCFilters(_)) {
            return Err(RequestError::Unsupported);
        }
        self.request_sized(owner, height, msg, class, None, route)
    }

    pub fn request_filters(
        &self,
        owner: SubId,
        route: RequestRoute,
        request: GetCFilters,
        filters: u32,
    ) -> Result<RequestId, RequestError> {
        self.request_sized(
            owner,
            request.start_height,
            NetworkMessage::GetCFilters(request),
            Priority::CFilters,
            Some(filters),
            route,
        )
    }

    fn request_sized(
        &self,
        owner: SubId,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
        filters: Option<u32>,
        route: RequestRoute,
    ) -> Result<RequestId, RequestError> {
        let msg = match msg {
            NetworkMessage::GetData(inv) => {
                let mut seen = HashSet::new();
                NetworkMessage::GetData(inv.into_iter().filter(|item| seen.insert(*item)).collect())
            }
            msg => msg,
        };
        let keys = ledger_keys(&msg)?;
        if keys.len() > MAX_MEMBERS {
            return Err(RequestError::TooManyMembers);
        }
        match self.inner.lock().classify(owner, &keys) {
            Admission::New => {}
            Admission::Existing(id) => return Ok(id),
            Admission::Refused(error) => return Err(error),
        }
        if !self.credits.acquire_or_want(owner) {
            #[cfg(test)]
            if let Some(hook) = &self.hooks.lock().after_no_credit {
                hook(owner);
            }
            return Err(RequestError::NoCredit);
        }
        let admitted = {
            let mut inner = self.inner.lock();
            match inner.classify(owner, &keys) {
                Admission::New => {
                    let id = insert_entry(&mut inner, owner, height, msg, class, filters, keys);
                    if let Some(entry) = inner.entries.get_mut(&id) {
                        entry.route = route;
                        if let RequestRoute::PreferOther(peer) = route {
                            entry.tried.insert(peer);
                        }
                    }
                    Ok(id)
                }
                Admission::Existing(id) => Err(Ok(id)),
                Admission::Refused(error) => Err(Err(error)),
            }
        };
        admitted.or_else(|rejected| {
            self.credits.release(owner);
            rejected
        })
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn pin_for_test(&self, attempt: AttemptId) -> Option<PeerId> {
        let inner = self.inner.lock();
        inner.entries.get(&inner.slot(attempt)?.1.id)?.route.peer()
    }

    #[cfg_attr(
        not(any(test, feature = "test-utils")),
        expect(dead_code, reason = "tests and the test utilities count the entries")
    )]
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().entries.is_empty()
    }

    /// Resolves every slot and drops every request, returning its credit. A reason that
    /// blocks every connection stays until it is lifted. The released charges stay in
    /// `take_released`.
    pub fn clear(&self) {
        self.locked(|inner| {
            let conns = mem::take(&mut inner.conns);
            for (peer, conn) in conns {
                for slot in &conn.slots {
                    inner.release_slot(peer, slot);
                }
            }
            let owners: Vec<_> = inner.entries.drain().map(|(_, entry)| entry.owner).collect();
            inner.credit_ops.extend(owners.into_iter().map(CreditOp::Release));
            inner.by_key.clear();
        })
    }

    /// Reserves sends of queued requests. A reserved send is not on the wire: it matches
    /// no response and never expires until `send_if_live` pushes it. A key is never routed
    /// to a connection that holds an unresolved slot naming it.
    pub fn route<P: RoutePeer>(
        &self,
        peers: &[P],
        costs: &ResponseCosts,
    ) -> Vec<(PeerId, AttemptId, NetworkMessage)> {
        let now = self.clock.steady();
        let mut inner = self.inner.lock();
        let mut reserved: HashMap<PeerId, u64> =
            peers.iter().map(|peer| (peer.id(), inner.reserved_bytes(peer.id()))).collect();
        let mut guaranteed = [MIN_IN_FLIGHT_PER_CLASS; MSG_CLASSES];
        for entry in inner.entries.values() {
            if entry.state == LedgerState::OnWire {
                guaranteed[entry.class as usize] =
                    guaranteed[entry.class as usize].saturating_sub(1);
            }
        }
        let mut queued: Vec<_> = inner
            .entries
            .iter()
            .filter(|(_, entry)| entry.state == LedgerState::Queued)
            .map(|(id, entry)| (*id, entry.class, entry.height, entry.sequence))
            .collect();
        queued.sort_by_key(|(_, class, height, sequence)| (*class as usize, *height, *sequence));
        // Preserve #902's per-class floor before the strict-priority drain.
        let mut preferred = Vec::new();
        let mut rest = Vec::new();
        for (id, class, _, _) in queued {
            if guaranteed[class as usize] > 0 {
                guaranteed[class as usize] -= 1;
                preferred.push(id);
            } else {
                rest.push(id);
            }
        }
        preferred.extend(rest);
        let mut out = Vec::new();
        for id in preferred {
            let Some(entry) = inner.entries.get(&id) else {
                continue;
            };
            let open: Vec<_> = peers
                .iter()
                .filter(|peer| {
                    !peer.blocked()
                        && entry.route.peer().is_none_or(|pin| pin == peer.id())
                        && !inner.blocked(peer.id())
                        && !entry.refused_by(peer.id(), now)
                        && !inner.holds_any(peer.id(), entry.pending())
                        && peer
                            .in_flight_bytes()
                            .saturating_add(*reserved.get(&peer.id()).unwrap_or(&0))
                            < peer.cap()
                })
                .collect();
            let fresh = open.iter().copied().filter(|peer| !entry.tried.contains(&peer.id()));
            let peer = choose_route_peer(fresh, entry.class, &reserved)
                .or_else(|| choose_route_peer(open.into_iter(), entry.class, &reserved));
            let Some(peer) = peer else {
                continue;
            };
            let keys: Vec<_> = entry.pending().cloned().collect();
            let msg = message_for(&entry.msg, &keys);
            let cost = costs.cost(&msg);
            let bytes = reserved.entry(peer.id()).or_default();
            *bytes = bytes.saturating_add(cost);
            let overdue = overdue_after(peer, peer.in_flight_bytes().saturating_add(*bytes));
            if let Some(attempt) =
                reserve_slot(&mut inner, id, peer.id(), keys, cost, now, overdue, false)
            {
                out.push((peer.id(), attempt, msg));
            }
        }
        out
    }

    /// Stores each charge on the member with its key, if the slot is still unresolved.
    /// Charges with no unresolved member, or for a resolved slot, go to `take_released`.
    /// Returns `None` when the slot is resolved.
    pub fn attach(
        &self,
        attempt: AttemptId,
        conn: PeerId,
        charges: Vec<(RequestKey, ChargeId)>,
    ) -> Option<Reservation<'_>> {
        let mut inner = self.inner.lock();
        let inner = &mut *inner;
        let slot = inner.conns.get_mut(&conn).and_then(|c| {
            c.slots.iter_mut().find(|s| s.attempt == attempt && s.phase == Phase::Reserved)
        });
        let Some(slot) = slot else {
            inner.released.extend(charges.into_iter().map(|(_, id)| (conn, id)));
            return None;
        };
        slot.reserved_bytes = 0;
        for (key, id) in charges {
            match slot.members.iter_mut().find(|m| m.key == key && m.charge.is_none()) {
                Some(member) => member.charge = Some(id),
                None => inner.released.push((conn, id)),
            }
        }
        Some(Reservation {
            ledger: self,
            attempt: Some(attempt),
        })
    }

    fn send_if_live(
        &self,
        attempt: AttemptId,
        timeout: Duration,
        push: impl FnOnce(&[RequestKey], &NetworkMessage),
    ) -> SendOutcome {
        let now = self.clock.steady();
        let mut inner = self.inner.lock();
        let inner = &mut *inner;
        let Some((peer, slot)) = inner.slot(attempt) else {
            return SendOutcome::NotLive;
        };
        if slot.phase != Phase::Reserved || slot.members.is_empty() {
            return SendOutcome::NotLive;
        }
        let Some(entry) = inner.entries.get(&slot.id) else {
            return SendOutcome::NotLive;
        };
        let keys: Vec<_> = slot.members.iter().map(|m| m.key.clone()).collect();
        push(&keys, &message_for(&entry.msg, &keys));
        let Some(conn) = inner.conns.get_mut(&peer) else {
            return SendOutcome::NotLive;
        };
        let seq = conn.next_seq;
        conn.next_seq = conn.next_seq.wrapping_add(1);
        if let Some(slot) = conn.slots.iter_mut().find(|slot| slot.attempt == attempt) {
            slot.phase = Phase::Sent(seq);
            slot.timeout = timeout;
            slot.sent_at = now;
            slot.pushed_at = now;
            slot.deadline = now + timeout;
            slot.last_progress = now;
        }
        SendOutcome::Sent
    }

    /// Withdraws a reserved send that never reached the wire: it no longer counts toward
    /// `MAX_SENDS` and its charges are released. A pinned request fails instead. A no-op
    /// once the slot is sent or resolved.
    pub fn unreserve(&self, attempt: AttemptId) {
        self.locked(|inner| {
            if inner.slot(attempt).is_some_and(|(_, slot)| slot.phase == Phase::Reserved) {
                withdraw(inner, attempt);
            }
        })
    }

    /// Ends a sent request whose write failed.
    #[cfg(any(test, feature = "legacy-net"))]
    pub fn unmark_sent(&self, attempt: AttemptId) {
        self.end_attempt(attempt, FailReason::WriteFailed);
    }

    #[cfg(any(test, feature = "legacy-net"))]
    pub fn end_attempt(&self, attempt: AttemptId, reason: FailReason) {
        self.locked(|inner| end_send(inner, attempt, reason));
    }

    /// Resolves every slot on a finalized connection, and returns whether a send to it is still
    /// awaited: a live one, or a headers or filters one kept after its timeout.
    pub fn disconnected(&self, peer: PeerId) -> bool {
        self.locked(|inner| {
            let slots = inner.conns.get(&peer).map_or(&[][..], |conn| &conn.slots);
            let sent = |slot: &Slot| matches!(slot.phase, Phase::Sent(_));
            let unanswered = slots.iter().any(|s| sent(s) && s.state != SlotState::Orphaned);
            let attempts: Vec<_> = slots.iter().map(|slot| slot.attempt).collect();
            for attempt in attempts {
                end_send(inner, attempt, FailReason::Disconnected);
            }
            inner.conns.remove(&peer);
            unanswered
        })
    }

    /// Marks `conn` read-blocked for `reason`. While blocked its slots do not expire, its
    /// sends are not hedged and nothing new is routed to it.
    pub fn block(&self, conn: PeerId, reason: BlockReason, now: SteadyInstant) {
        self.inner.lock().reblock(conn, |reasons| *reasons |= reason.bit(), now);
    }

    /// Clears `reason` on `conn`; a connection the ledger no longer lists stays unlisted.
    pub fn unblock(&self, conn: PeerId, reason: BlockReason, now: SteadyInstant) {
        let mut inner = self.inner.lock();
        if inner.conns.contains_key(&conn) {
            inner.reblock(conn, |reasons| *reasons &= !reason.bit(), now);
        }
    }

    /// Marks every connection read-blocked for `reason`, as when the hub's budget runs out.
    pub fn block_all(&self, reason: BlockReason, now: SteadyInstant) {
        self.inner.lock().reblock_all(|reasons| *reasons |= reason.bit(), now);
    }

    pub fn unblock_all(&self, reason: BlockReason, now: SteadyInstant) {
        self.inner.lock().reblock_all(|reasons| *reasons &= !reason.bit(), now);
    }

    /// Whether `conn` is read-blocked for any reason, its own or every connection's.
    pub(crate) fn is_blocked(&self, conn: PeerId) -> bool {
        self.inner.lock().blocked(conn)
    }

    /// Records whether `conn`'s reader waits for queue space, as the `Inbox` reason.
    #[cfg(any(test, feature = "legacy-net"))]
    pub fn reader_waits(&self, conn: PeerId, waits: bool) {
        let now = self.clock.steady();
        let reason = BlockReason::Inbox;
        if waits {
            self.block(conn, reason, now);
        } else {
            self.unblock(conn, reason, now);
        }
    }

    /// Returns the latest deadline of every sent, unresolved slot on `conn`, live and
    /// orphaned, or `Blocked` while `conn` is read-blocked. A reserved slot has no deadline
    /// yet.
    pub fn deadline_horizon(&self, conn: PeerId) -> Horizon {
        let inner = self.inner.lock();
        if inner.blocked(conn) {
            return Horizon::Blocked;
        }
        inner
            .conns
            .get(&conn)
            .and_then(|c| {
                c.slots
                    .iter()
                    .filter(|slot| slot.phase != Phase::Reserved)
                    .map(|slot| slot.deadline)
                    .max()
            })
            .map_or(Horizon::None, Horizon::At)
    }

    /// When `conn` last sent an answer, to whichever request; later by the time spent blocked
    /// since.
    pub fn last_answer(&self, conn: PeerId) -> Option<SteadyInstant> {
        self.inner.lock().conns.get(&conn)?.last_answer
    }

    /// More bytes of an unfinished message from `peers` are progress on every send they still
    /// owe, since a big answer can take longer than a timeout to arrive. Only an answer lets a
    /// send live past [`ANSWER_TIMEOUTS`] timeouts, and only an answer keeps a hedge away.
    pub fn receiving(&self, peers: &[PeerId]) {
        if peers.is_empty() {
            return;
        }
        let now = self.clock.steady();
        let mut inner = self.inner.lock();
        if inner.all_reasons != 0 {
            return;
        }
        for peer in peers {
            receiving(&mut inner, *peer, now);
        }
    }

    /// Ends every sent slot past its deadline. A timed-out `getheaders` or `getcfilters`
    /// send stays as an orphan, because its late reply is matched by position; that orphan
    /// later expires silently. Only the first two non-hedge sends blame their connection,
    /// as in #902. Any other orphan past its deadline marks its connection for
    /// disconnection under SPV's non-service policy.
    pub fn expire(&self) -> Expired {
        let now = self.clock.steady();
        self.locked(|inner| expire(inner, now))
    }

    /// Reserves extra sends of the requests that hold up sync, each on a connection that still
    /// answers. The lowest block on the wire gets one copy once [`Slot::overdue`]: blocks are
    /// processed in height order, so a copy of any other is wasted. Filter batches get one as
    /// `hedge_filters` says. A send not yet pushed is not stalled. A hedge counts toward
    /// `MAX_SENDS` and is reserved only while a send remains.
    pub fn hedge<P: RoutePeer>(
        &self,
        peers: &[P],
        costs: &ResponseCosts,
    ) -> Vec<(PeerId, AttemptId, NetworkMessage)> {
        let now = self.clock.steady();
        let mut inner = self.inner.lock();
        let mut out = Vec::from_iter(hedge_block(&mut inner, peers, costs, now));
        while let Some(send) = hedge_filters(&mut inner, peers, costs, now) {
            out.push(send);
        }
        out
    }

    /// Matches a response to the oldest sent slot on `peer` that it answers, in send
    /// order. Reserved slots match nothing. A live slot's pending member is tagged; an
    /// orphan absorbs its reply untagged, but for the filters it was asked for, which are tagged
    /// as late. Each send counts its own filters, and a range ends at its stop filter: complete
    /// with the declared count, else that send ends as `Incomplete`. Returns `None` when no slot
    /// matches.
    pub fn response(&self, peer: PeerId, msg: &NetworkMessage) -> Option<Matched> {
        let now = self.clock.steady();
        self.locked_from(Some(peer), |inner| {
            let matched = respond(inner, peer, msg, now)?;
            settled_on(inner, peer, now);
            Some(matched)
        })
    }

    /// Releases the keys of the members that arrived. The request leaves once no member is
    /// pending; until then its pending members stay live.
    pub fn request_answered(&self, id: RequestId) -> bool {
        self.locked(|inner| answer(inner, id))
    }

    /// Drops a request and returns its credit. Its sent slots stay as orphans until
    /// answered or expired.
    pub fn cancel(&self, id: RequestId) -> bool {
        self.locked(|inner| cancel(inner, id))
    }

    /// Cancels every request `owner` holds, as when its subscription is dropped.
    pub fn cancel_owner(&self, owner: SubId) {
        self.locked(|inner| {
            let ids: Vec<_> =
                inner.entries.iter().filter(|(_, e)| e.owner == owner).map(|(id, _)| *id).collect();
            for id in ids {
                cancel(inner, id);
            }
        })
    }

    /// Fails each queued request pinned to a connection `live` says is gone (PLAN-r3 O8).
    pub fn end_pins_off(&self, live: impl Fn(PeerId) -> bool) {
        self.locked(|inner| {
            let off = |e: &LedgerEntry| {
                e.state == LedgerState::Queued && e.route.peer().is_some_and(|p| !live(p))
            };
            let gone: Vec<_> = inner.entries.iter().filter(|e| off(e.1)).map(|e| *e.0).collect();
            gone.into_iter().for_each(|id| fail_pending(inner, id, FailReason::Disconnected));
        })
    }

    /// Returns the charges every resolution without a response released, once.
    pub fn take_released(&self) -> Vec<(PeerId, ChargeId)> {
        mem::take(&mut self.inner.lock().released)
    }

    /// Settles the members of `peer`'s sends that a `notfound` names and returns their
    /// records. A send ends once none of its members is pending. A member refused by a
    /// second connection fails, however many sends remain.
    pub fn not_found(&self, peer: PeerId, inv: &[Inventory]) -> Vec<ChargeId> {
        let now = self.clock.steady();
        self.locked_from(Some(peer), |inner| {
            let keys = inv.iter().filter_map(|item| match item {
                Inventory::Block(hash) => Some(RequestKey::Block(*hash)),
                _ => None,
            });
            let keys: Vec<_> = keys.collect();
            for key in &keys {
                if !answer_late(inner, peer, key, now) {
                    if let Some(attempt) = keyed_slot(inner, peer, key) {
                        refresh_from(inner, peer, attempt, now);
                    }
                }
            }
            let settled = refuse(inner, peer, keys, now);
            if !settled.is_empty() {
                settled_on(inner, peer, now);
            }
            settled
        })
    }
}

/// A settled reply restarts the ceiling of `peer`'s wait (Q2).
fn settled_on(inner: &mut LedgerInner, peer: PeerId, now: SteadyInstant) {
    if let Some(since) = inner.conns.get_mut(&peer).and_then(|conn| conn.inbox_since.as_mut()) {
        *since = now;
    }
}

/// Whether a send of `entry` waits for its push or sits on a blocked connection.
fn unsettled<P: RoutePeer>(inner: &LedgerInner, id: RequestId, peers: &[P]) -> bool {
    inner.live_slots(id).any(|(on, slot)| !slot.sent() || blocked(inner, peers, on))
}

fn blocked<P: RoutePeer>(inner: &LedgerInner, peers: &[P], peer: PeerId) -> bool {
    inner.blocked(peer) || peers.iter().any(|p| p.id() == peer && p.blocked())
}

fn hedge_block<P: RoutePeer>(
    inner: &mut LedgerInner,
    peers: &[P],
    costs: &ResponseCosts,
    now: SteadyInstant,
) -> Option<(PeerId, AttemptId, NetworkMessage)> {
    let (id, entry) = inner
        .entries
        .iter()
        .filter(|(_, entry)| {
            entry.state == LedgerState::OnWire
                && entry.route.peer().is_none()
                && entry.has_member(|key| matches!(key, RequestKey::Block(_)))
        })
        .min_by_key(|(_, entry)| (entry.height, entry.sequence))?;
    let id = *id;
    if entry.hedges > 0
        || entry.sends >= MAX_SENDS
        || unsettled(inner, id, peers)
        || inner.live_slots(id).any(|(_, slot)| !slot.overdue(now))
    {
        return None;
    }
    let peer = hedge_target(inner, peers, id, true, costs, now)?;
    reserve_hedge(inner, id, peer, costs, now)
}

/// Copies the lowest filter batch due one. The lowest on the wire is due once [`Slot::overdue`],
/// at a connection past its cap too, as bulk download keeps every one there. A higher one is due
/// once its connection answered nothing for [`HEDGE_AFTER`]. Batches above a lower one still
/// queued wait, and so does one with a copy at a connection that answers.
fn hedge_filters<P: RoutePeer>(
    inner: &mut LedgerInner,
    peers: &[P],
    costs: &ResponseCosts,
    now: SteadyInstant,
) -> Option<(PeerId, AttemptId, NetworkMessage)> {
    let filters = |entry: &LedgerEntry| matches!(entry.msg, NetworkMessage::GetCFilters(_));
    let queued = inner.entries.values().filter(|e| filters(e) && e.state == LedgerState::Queued);
    let lowest_queued = queued.map(|entry| entry.height).min();
    let mut batches: Vec<_> = inner
        .entries
        .iter()
        .filter(|(_, entry)| filters(entry) && entry.state == LedgerState::OnWire)
        .map(|(id, entry)| (entry.height, entry.sequence, *id))
        .collect();
    batches.sort_unstable_by_key(|(height, sequence, _)| (*height, *sequence));
    let lowest = batches.first()?.0;
    let (peer, id) = batches
        .into_iter()
        .take_while(|(height, ..)| lowest_queued.is_none_or(|queued| queued >= *height))
        .find_map(|(height, _, id)| {
            let entry = inner.entries.get(&id)?;
            let due = |(on, slot): (PeerId, &Slot)| {
                if slot.hedge {
                    inner.conns.get(&on).is_some_and(|conn| conn.silent(now))
                } else if height == lowest {
                    slot.overdue(now)
                } else {
                    slot.silent(now)
                }
            };
            if entry.route.peer().is_some()
                || entry.sends >= MAX_SENDS
                || unsettled(inner, id, peers)
                || !inner.live_slots(id).all(due)
            {
                return None;
            }
            Some((hedge_target(inner, peers, id, height != lowest, costs, now)?, id))
        })?;
    reserve_hedge(inner, id, peer, costs, now)
}

/// Picks the connection for a second copy of `id`: the one that finishes the reply soonest at its
/// rate. A rate not measured yet is less reliable, so such a one is asked only when no measured
/// one can be.
fn hedge_target<'a, P: RoutePeer>(
    inner: &LedgerInner,
    peers: &'a [P],
    id: RequestId,
    capped: bool,
    costs: &ResponseCosts,
    now: SteadyInstant,
) -> Option<&'a P> {
    let entry = inner.entries.get(&id)?;
    let cost = costs.cost(&entry.msg);
    let queue = |peer: &P| peer.in_flight_bytes().saturating_add(inner.reserved_bytes(peer.id()));
    let others: Vec<&P> = peers
        .iter()
        .filter(|peer| {
            let on = peer.id();
            !blocked(inner, peers, on)
                && !inner.conns.get(&on).is_some_and(|conn| conn.silent(now))
                && !(capped && queue(peer) >= peer.cap())
                && !entry.refused_by(on, now)
                && !inner.holds_any(on, entry.pending())
        })
        .collect();
    let rank = |peer: &P| {
        let finish = queue(peer).saturating_add(cost) as f64 / peer.rate() as f64;
        (peer.serving_rate() == 0, finish)
    };
    let rated = others.iter().copied().filter(|peer| peer.rate() > 0).min_by(|a, b| {
        let (a, b) = (rank(a), rank(b));
        a.0.cmp(&b.0).then(a.1.total_cmp(&b.1))
    });
    rated.or_else(|| {
        let reserved = peers.iter().map(|p| (p.id(), inner.reserved_bytes(p.id()))).collect();
        choose_route_peer(others.into_iter(), Priority::Headers, &reserved)
    })
}

fn reserve_hedge<P: RoutePeer>(
    inner: &mut LedgerInner,
    id: RequestId,
    peer: &P,
    costs: &ResponseCosts,
    now: SteadyInstant,
) -> Option<(PeerId, AttemptId, NetworkMessage)> {
    let entry = inner.entries.get(&id)?;
    let keys: Vec<_> = entry.pending().cloned().collect();
    let msg = message_for(&entry.msg, &keys);
    let (on, cost) = (peer.id(), costs.cost(&msg));
    let queued = peer.in_flight_bytes().saturating_add(inner.reserved_bytes(on));
    let overdue = overdue_after(peer, queued.saturating_add(cost));
    let attempt = reserve_slot(inner, id, on, keys, cost, now, overdue, true)?;
    Some((on, attempt, msg))
}

/// Settles the members of `peer`'s sends that `keys` name, which it will not answer: a
/// `notfound` names them, or a later request was answered first. A send ends once none of its
/// members is pending. A member refused by a second connection fails.
fn refuse(
    inner: &mut LedgerInner,
    peer: PeerId,
    keys: Vec<RequestKey>,
    now: SteadyInstant,
) -> Vec<ChargeId> {
    let mut settled = Vec::new();
    let mut touched = Vec::new();
    for key in keys {
        let Some(attempt) = keyed_slot(inner, peer, &key) else {
            continue;
        };
        let Some(slot) = inner.slot_mut(attempt) else {
            continue;
        };
        let (id, live) = (slot.id, slot.live());
        if let Some(pos) = slot.members.iter().position(|m| m.key == key) {
            settled.extend(slot.members.remove(pos).charge);
        }
        if slot.members.is_empty() {
            inner.take_slot(attempt);
        }
        if !live {
            continue;
        }
        let Some(entry) = inner.entries.get_mut(&id) else {
            continue;
        };
        let Some(member) =
            entry.members.iter_mut().find(|m| m.key == key && m.state == MemberState::Pending)
        else {
            continue;
        };
        match member.refused {
            Some((other, _)) if other != peer => {
                member.state = MemberState::Failed(FailReason::NotFound);
                member_resolved(inner, id, &key);
            }
            _ => member.refused = Some((peer, now)),
        }
        if !touched.contains(&(attempt, id)) {
            touched.push((attempt, id));
        }
    }
    for (attempt, id) in touched {
        if inner.slot(attempt).is_none() {
            after_send_end(inner, id, FailReason::NotFound);
        }
        end_drained_sends(inner, id);
    }
    settled
}

/// Ends each sent, live send of `id` with no pending member left. Only a `notfound` takes
/// a pending member off a send, so that is the reason the send ends.
fn end_drained_sends(inner: &mut LedgerInner, id: RequestId) {
    let Some(entry) = inner.entries.get(&id) else {
        return;
    };
    let drained: Vec<_> = inner
        .live_slots(id)
        .filter(|(_, slot)| {
            matches!(slot.phase, Phase::Sent(_))
                && !slot.members.iter().any(|m| entry.is_pending(&m.key))
        })
        .map(|(_, slot)| slot.attempt)
        .collect();
    for attempt in drained {
        end_send(inner, attempt, FailReason::NotFound);
    }
}

fn expire(inner: &mut LedgerInner, now: SteadyInstant) -> Expired {
    let mut expired = Expired::default();
    let mut attempts = Vec::new();
    for (peer, conn) in &mut inner.conns {
        // Past the ceiling a reader's wait no longer suspends expiry, but blames nobody.
        let overdue = conn.inbox_overdue(now);
        let waiting = if overdue {
            BlockReason::Inbox.bit()
        } else {
            0
        };
        if (conn.reasons & !waiting) | inner.all_reasons != 0 {
            continue;
        }
        for slot in &conn.slots {
            let Phase::Sent(seq) = slot.phase else {
                continue;
            };
            if now <= slot.deadline {
                continue;
            }
            match slot.state {
                SlotState::Orphaned if !overdue => {
                    expired.unanswered.insert(*peer);
                    expired.blame(*peer, slot.last_progress);
                }
                SlotState::Live
                    if slot.index < KICKING_ATTEMPTS as u8 && !slot.hedge && !overdue =>
                {
                    expired.culprits.insert(*peer);
                    expired.blame(*peer, slot.last_progress);
                }
                SlotState::Orphaned | SlotState::TimedOut => {
                    conn.filters_dropped |= slot.kind == SlotKind::CFilters;
                }
                SlotState::Live => {}
            }
            let positional = matches!(slot.kind, SlotKind::Headers | SlotKind::CFilters);
            let keep = slot.live() && positional;
            if !keep {
                conn.late.extend(slot.members.iter().map(|member| (seq, member.key.clone())));
            }
            attempts.push((slot.attempt, keep));
        }
        conn.late.truncate(LATE_REPLIES);
    }
    for (attempt, keep) in attempts {
        if keep {
            orphan_on_timeout(inner, attempt, now);
        } else {
            end_send(inner, attempt, FailReason::Timeout);
        }
    }
    expired
}

/// Ends a timed-out send but keeps its slot as an orphan with a fresh deadline. A late
/// positional reply then lands on its own slot, not on the next one on the connection.
/// The timeout already applied #902's blame limit, so the orphan's expiry blames nobody.
fn orphan_on_timeout(inner: &mut LedgerInner, attempt: AttemptId, now: SteadyInstant) {
    let Some(slot) = inner.slot_mut(attempt) else {
        return;
    };
    slot.state = SlotState::TimedOut;
    slot.deadline = now + slot.timeout;
    slot.last_progress = now;
    slot.sent_at = now;
    let id = slot.id;
    after_send_end(inner, id, FailReason::Timeout);
}

fn respond(
    inner: &mut LedgerInner,
    peer: PeerId,
    msg: &NetworkMessage,
    now: SteadyInstant,
) -> Option<Matched> {
    if let Some((attempt, key)) = jumped_to(inner, peer, msg) {
        refresh_from(inner, peer, attempt, now);
        skip_before(inner, peer, attempt, &key, now);
        let mut matched = resolve_on_slot(inner, attempt, &key);
        // The bytes of its filters went to the sends it skipped, so they price nothing.
        inner.released.extend(matched.settle.take().map(|charge| (peer, charge)));
        return Some(matched);
    }
    let attempt = match_slot(inner, peer, msg);
    let key = response_key(msg).filter(|key| !matches!(key, RequestKey::Headers(_)));
    if let Some(key) = key.filter(|key| answer_late(inner, peer, key, now)) {
        return attempt.map(|attempt| resolve_on_slot(inner, attempt, &key));
    }
    let Some(attempt) = attempt else {
        if let Some(conn) = inner.conns.get_mut(&peer) {
            if let Some(seq) = conn.take_late(|key| answers(msg, key)) {
                conn.answered(seq, now);
            }
        }
        return None;
    };
    let blocked = inner.conns.get(&peer).and_then(|conn| conn.blocked_since);
    let read_until = blocked.map_or(now, |since| since.min(now));
    let (_, slot) = inner.slot(attempt)?;
    if slot.stream.as_ref().is_none_or(|stream| stream.on_pace(read_until)) {
        refresh_from(inner, peer, attempt, now);
    }

    let (id, live, first) = {
        let (_, slot) = inner.slot(attempt)?;
        (slot.id, slot.live(), slot.members.first()?.key.clone())
    };
    let NetworkMessage::CFilter(filter) = msg else {
        let key = if matches!(msg, NetworkMessage::Headers(_)) {
            first
        } else {
            response_key(msg).unwrap_or(first)
        };
        if !matches!(key, RequestKey::Headers(_)) {
            skip_before(inner, peer, attempt, &key, now);
        }
        return Some(resolve_on_slot(inner, attempt, &key));
    };
    let entry = inner.entries.get(&id).filter(|_| live);
    let pending = entry.is_some_and(|e| e.is_pending(&first));
    let kick = entry.filter(|e| e.members.len() == 1).map(|e| CreditOp::Incomplete(e.owner, peer));
    let slot = inner.slot_mut(attempt)?;
    let charge = slot.members.first().and_then(|m| m.charge);
    let stream = slot.stream.as_mut()?;
    stream.received = stream.received.saturating_add(1);
    stream.started.get_or_insert(now);
    let (stop, complete) = (
        filter.block_hash == stream.stop,
        stream.declared.is_none_or(|declared| declared == stream.received),
    );
    let asked = stream.declared.is_none_or(|declared| stream.received <= declared);
    let tag = (pending || !live && asked).then(|| Tag {
        id,
        attempt,
        member: first.clone(),
        last: false,
        late: !live,
    });
    if !stop {
        return Some(Matched {
            tag,
            settle: None,
            accrue: charge,
        });
    }
    if !complete {
        let short = stream.declared.is_some_and(|declared| stream.received < declared);
        if let Some(member) = slot.members.first_mut() {
            member.charge = None;
        }
        end_send(inner, attempt, FailReason::Incomplete);
        let dropped = inner.conns.get(&peer).is_some_and(|conn| conn.filters_dropped);
        inner.credit_ops.extend(kick.filter(|_| short && !dropped));
        return Some(Matched {
            tag,
            settle: charge,
            accrue: None,
        });
    }
    if let Some(conn) = inner.conns.get_mut(&peer) {
        conn.filters_dropped = false;
    }
    let matched = resolve_on_slot(inner, attempt, &first);
    Some(Matched {
        tag: matched.tag.or(tag.filter(|tag| tag.late)),
        ..matched
    })
}

/// Returns the send whose last filter `msg` is while filters are still counted for an older
/// one, and its key. The count tells it from a filter inside the older one's range.
fn jumped_to(
    inner: &LedgerInner,
    peer: PeerId,
    msg: &NetworkMessage,
) -> Option<(AttemptId, RequestKey)> {
    let NetworkMessage::CFilter(filter) = msg else {
        return None;
    };
    let (_, oldest) = inner.slot(match_slot(inner, peer, msg)?)?;
    let streamed = oldest.stream.as_ref()?.received.saturating_add(1);
    let ends = |slot: &Slot| {
        slot.stream.as_ref().is_some_and(|stream| {
            stream.stop == filter.block_hash
                && stream.declared == Some(streamed)
                && stream.received == 0
        })
    };
    let (_, slot) = inner.slot(oldest_sent(inner, peer, ends)?)?;
    let key = slot.members.first()?.key.clone();
    (slot.attempt != oldest.attempt).then_some((slot.attempt, key))
}

/// Refuses what `peer` was asked before `key` of `attempt`, which it answers now. It serves
/// filters, filter headers and blocks in request order, so it skipped the ones it still owes.
fn skip_before(
    inner: &mut LedgerInner,
    peer: PeerId,
    attempt: AttemptId,
    key: &RequestKey,
    now: SteadyInstant,
) {
    let Some((_, answered)) = inner.slot(attempt) else {
        return;
    };
    let Phase::Sent(answered_seq) = answered.phase else {
        return;
    };
    let mut skipped: Vec<_> = answered
        .members
        .iter()
        .map(|member| member.key.clone())
        .take_while(|member| member != key)
        .collect();
    let slots = inner.conns.get(&peer).map_or(&[][..], |conn| &conn.slots);
    let earlier = |slot: &&Slot| {
        slot.kind != SlotKind::Headers
            && matches!(slot.phase, Phase::Sent(seq) if seq < answered_seq)
    };
    let earlier = slots.iter().filter(earlier).flat_map(|slot| &slot.members);
    skipped.extend(earlier.map(|member| member.key.clone()));
    if let Some(conn) = inner.conns.get_mut(&peer) {
        conn.passed_over(answered_seq);
    }
    let settled = refuse(inner, peer, skipped, now);
    inner.released.extend(settled.into_iter().map(|charge| (peer, charge)));
}

/// Whether `peer` still owes the reply that names `key` to a send that left, which it answers
/// now. The reply settles a later send of `key` too, but that send's own reply is still to come.
fn answer_late(
    inner: &mut LedgerInner,
    peer: PeerId,
    key: &RequestKey,
    now: SteadyInstant,
) -> bool {
    let later = keyed_slot(inner, peer, key).and_then(|attempt| inner.slot(attempt));
    let later = later.and_then(|(_, slot)| match slot.phase {
        Phase::Sent(seq) => Some((seq, key.clone())),
        _ => None,
    });
    let Some(conn) = inner.conns.get_mut(&peer) else {
        return false;
    };
    let Some(seq) = conn.take_late(|late| late == key) else {
        return false;
    };
    conn.late.extend(later);
    conn.answered(seq, now);
    conn.passed_over(seq);
    true
}

/// Whether `msg` can be the reply `key` names. A filter does not tell of which range it is.
fn answers(msg: &NetworkMessage, key: &RequestKey) -> bool {
    match (msg, key) {
        (NetworkMessage::CFilter(_), RequestKey::CFilters(_)) => true,
        (NetworkMessage::Headers(headers), RequestKey::Headers(_)) if headers.is_empty() => true,
        _ => response_key(msg).as_ref() == Some(key),
    }
}

/// `peer` answers `attempt`: [`Conn::answered`] at its send.
fn refresh_from(inner: &mut LedgerInner, peer: PeerId, attempt: AttemptId, now: SteadyInstant) {
    let Some((_, slot)) = inner.slot(attempt) else {
        return;
    };
    let Phase::Sent(seq) = slot.phase else {
        return;
    };
    if let Some(conn) = inner.conns.get_mut(&peer) {
        conn.answered(seq, now);
    }
}

/// Moves the deadline of what `peer` owes to a timeout from now, at most [`ANSWER_TIMEOUTS`]
/// timeouts after its last progress. While `peer` is read-blocked its deadlines wait anyway.
fn receiving(inner: &mut LedgerInner, peer: PeerId, now: SteadyInstant) {
    let Some(conn) = inner.conns.get_mut(&peer).filter(|conn| conn.reasons == 0) else {
        return;
    };
    for slot in conn.slots.iter_mut().filter(|slot| slot.sent()) {
        let deadline =
            (now + slot.timeout).min(slot.last_progress + slot.timeout * ANSWER_TIMEOUTS);
        slot.deadline = slot.deadline.max(deadline);
    }
}

fn answer(inner: &mut LedgerInner, id: RequestId) -> bool {
    let Some(entry) = inner.entries.get_mut(&id) else {
        return false;
    };
    if entry.pending().next().is_none() {
        let owner = entry.owner;
        leave(inner, id);
        inner.credit_ops.push(CreditOp::Release(owner));
        return true;
    }

    entry.answered = true;
    let arrived: Vec<_> = entry
        .members
        .iter()
        .filter(|m| m.state == MemberState::Arrived)
        .map(|m| m.key.clone())
        .collect();
    for key in arrived {
        if inner.by_key.get(&key) == Some(&id) {
            inner.by_key.remove(&key);
        }
    }
    true
}

fn cancel(inner: &mut LedgerInner, id: RequestId) -> bool {
    let Some(entry) = leave(inner, id) else {
        return false;
    };
    inner.credit_ops.push(CreditOp::Release(entry.owner));
    true
}

fn shift_on_change(conn: &mut Conn, was: bool, is: bool, now: SteadyInstant) {
    if !was && is {
        conn.blocked_since = Some(now);
    }
    if was && !is {
        if let Some(since) = conn.blocked_since.take() {
            for slot in &mut conn.slots {
                let blocked = now.saturating_duration_since(since.max(slot.sent_at));
                slot.deadline += blocked;
                slot.last_progress += blocked;
                slot.pushed_at += now.saturating_duration_since(since.max(slot.pushed_at));
                if let Some(started) = slot.stream.as_mut().and_then(|s| s.started.as_mut()) {
                    *started += now.saturating_duration_since(since.max(*started));
                }
            }
            conn.last_answer = conn
                .last_answer
                .map(|answer| answer + now.saturating_duration_since(since.max(answer)));
        }
    }
}

fn insert_entry(
    inner: &mut LedgerInner,
    owner: SubId,
    height: u32,
    msg: NetworkMessage,
    class: Priority,
    filters: Option<u32>,
    keys: Vec<RequestKey>,
) -> RequestId {
    let id = RequestId(inner.next_request);
    inner.next_request = inner.next_request.wrapping_add(1);
    let sequence = inner.next_sequence;
    inner.next_sequence = inner.next_sequence.wrapping_add(1);
    for key in &keys {
        inner.by_key.insert(key.clone(), id);
    }
    inner.entries.insert(
        id,
        LedgerEntry {
            owner,
            members: keys
                .into_iter()
                .map(|key| Member {
                    key,
                    state: MemberState::Pending,
                    refused: None,
                })
                .collect(),
            msg,
            height,
            class,
            state: LedgerState::Queued,
            sends: 0,
            hedges: 0,
            tried: HashSet::new(),
            filters,
            answered: false,
            sequence,
            route: RequestRoute::Any,
        },
    );
    id
}

#[expect(clippy::too_many_arguments, reason = "one slot's fields")]
fn reserve_slot(
    inner: &mut LedgerInner,
    id: RequestId,
    peer: PeerId,
    keys: Vec<RequestKey>,
    cost: u64,
    now: SteadyInstant,
    overdue_after: Duration,
    hedge: bool,
) -> Option<AttemptId> {
    let entry = inner.entries.get_mut(&id)?;
    let attempt = AttemptId(inner.next_attempt);
    inner.next_attempt = inner.next_attempt.wrapping_add(1);
    entry.tried.insert(peer);
    entry.state = LedgerState::OnWire;
    let index = entry.sends.saturating_sub(entry.hedges);
    entry.sends = entry.sends.saturating_add(1);
    entry.hedges = entry.hedges.saturating_add(hedge.into());
    let (kind, stream) = match &entry.msg {
        NetworkMessage::GetHeaders(_) | NetworkMessage::GetHeaders2(_) => (SlotKind::Headers, None),
        NetworkMessage::GetCFilters(request) => (
            SlotKind::CFilters,
            Some(Stream {
                stop: request.stop_hash,
                declared: entry.filters,
                received: 0,
                started: None,
            }),
        ),
        _ => (SlotKind::Other, None),
    };
    inner.conns.entry(peer).or_default().slots.push(Slot {
        attempt,
        id,
        kind,
        state: SlotState::Live,
        phase: Phase::Reserved,
        members: keys
            .into_iter()
            .map(|key| SlotMember {
                key,
                charge: None,
            })
            .collect(),
        stream,
        pinned_locator: match &entry.msg {
            NetworkMessage::GetHeaders(m) | NetworkMessage::GetHeaders2(m)
                if entry.route != RequestRoute::Any =>
            {
                Some(m.locator_hashes.clone().into_boxed_slice())
            }
            _ => None,
        },
        timeout: Duration::ZERO,
        sent_at: now,
        deadline: now,
        last_progress: now,
        pushed_at: now,
        overdue_after,
        index,
        hedge,
        reserved_bytes: cost,
    });
    Some(attempt)
}

/// Returns the oldest sent slot on `peer` holding `key`, in send order.
fn keyed_slot(inner: &LedgerInner, peer: PeerId, key: &RequestKey) -> Option<AttemptId> {
    oldest_sent(inner, peer, |slot| slot.holds(key))
}

fn oldest_sent(
    inner: &LedgerInner,
    peer: PeerId,
    matches: impl Fn(&Slot) -> bool,
) -> Option<AttemptId> {
    inner
        .conns
        .get(&peer)?
        .slots
        .iter()
        .filter_map(|slot| match slot.phase {
            Phase::Sent(seq) if matches(slot) => Some((seq, slot.attempt)),
            _ => None,
        })
        .min_by_key(|(seq, _)| *seq)
        .map(|(_, attempt)| attempt)
}

fn response_key(msg: &NetworkMessage) -> Option<RequestKey> {
    match msg {
        NetworkMessage::Block(block) => Some(RequestKey::Block(block.block_hash())),
        NetworkMessage::CFHeaders(headers) => Some(RequestKey::CfHeaders(headers.stop_hash)),
        NetworkMessage::Headers(headers) => {
            headers.first().map(|header| RequestKey::Headers(header.prev_blockhash))
        }
        _ => None,
    }
}

fn match_slot(inner: &LedgerInner, peer: PeerId, msg: &NetworkMessage) -> Option<AttemptId> {
    if let Some(key) = response_key(msg) {
        let keyed = keyed_slot(inner, peer, &key);
        if let (None, RequestKey::Headers(parent)) = (keyed, &key) {
            let attempt = oldest_sent(inner, peer, |slot| slot.kind == SlotKind::Headers)?;
            let (_, slot) = inner.slot(attempt)?;
            return slot.pinned_locator.as_ref()?.contains(parent).then_some(attempt);
        }
        return keyed;
    }
    match msg {
        NetworkMessage::Headers(_) => {
            oldest_sent(inner, peer, |slot| slot.kind == SlotKind::Headers)
        }
        NetworkMessage::CFilter(_) => {
            oldest_sent(inner, peer, |slot| slot.kind == SlotKind::CFilters)
        }
        _ => None,
    }
}

/// Settles `key` on its slot. A live slot's pending member arrives and is tagged.
fn resolve_on_slot(inner: &mut LedgerInner, attempt: AttemptId, key: &RequestKey) -> Matched {
    let Some(slot) = inner.slot_mut(attempt) else {
        return Matched::default();
    };
    let (id, live) = (slot.id, slot.live());
    let settle = slot
        .members
        .iter()
        .position(|m| &m.key == key)
        .and_then(|pos| slot.members.remove(pos).charge);
    let emptied = slot.members.is_empty();
    if emptied {
        inner.take_slot(attempt);
    }
    let mut matched = Matched {
        tag: None,
        settle,
        accrue: None,
    };
    if !live {
        return matched;
    }
    let member = inner.entries.get_mut(&id).and_then(|entry| {
        let member =
            entry.members.iter_mut().find(|m| &m.key == key && m.state == MemberState::Pending)?;
        member.state = MemberState::Arrived;
        Some(entry.pending().next().is_none())
    });
    if let Some(last) = member {
        matched.tag = Some(Tag {
            id,
            attempt,
            member: key.clone(),
            last,
            late: false,
        });
        member_resolved(inner, id, key);
        if last {
            settle_entry(inner, id, None);
            return matched;
        }
    }
    if emptied {
        after_send_end(inner, id, FailReason::NotFound);
    }
    end_drained_sends(inner, id);
    matched
}

/// Drops a member that is no longer pending from the request's reserved slots, which
/// have not reached the wire. A reserved slot left with no member is withdrawn.
fn member_resolved(inner: &mut LedgerInner, id: RequestId, key: &RequestKey) {
    let mut emptied = Vec::new();
    for (peer, conn) in inner.conns.iter_mut() {
        for slot in conn.slots.iter_mut() {
            if slot.id != id || !slot.live() || slot.phase != Phase::Reserved {
                continue;
            }
            if let Some(pos) = slot.members.iter().position(|m| &m.key == key) {
                if let Some(charge) = slot.members.remove(pos).charge {
                    inner.released.push((*peer, charge));
                }
            }
            if slot.members.is_empty() {
                emptied.push(slot.attempt);
            }
        }
    }
    for attempt in emptied {
        withdraw(inner, attempt);
    }
}

/// Removes a reserved slot as if it was never made.
fn withdraw(inner: &mut LedgerInner, attempt: AttemptId) {
    let Some((_, slot)) = inner.take_slot(attempt) else {
        return;
    };
    if !slot.live() {
        return;
    }
    let live_left = inner.live_slots(slot.id).next().is_some();
    let Some(entry) = inner.entries.get_mut(&slot.id) else {
        return;
    };
    if entry.route.peer().is_some() {
        return after_send_end(inner, slot.id, FailReason::Disconnected);
    }
    entry.sends = entry.sends.saturating_sub(1);
    if slot.hedge {
        entry.hedges = entry.hedges.saturating_sub(1);
    }
    if entry.state == LedgerState::OnWire && !live_left {
        entry.state = LedgerState::Queued;
    }
}

/// Resolves a slot without a response for its remaining members. A live slot's send ends.
fn end_send(inner: &mut LedgerInner, attempt: AttemptId, reason: FailReason) {
    let Some((_, slot)) = inner.take_slot(attempt) else {
        return;
    };
    if slot.live() {
        after_send_end(inner, slot.id, reason);
    }
}

fn after_send_end(inner: &mut LedgerInner, id: RequestId, reason: FailReason) {
    let live_left = inner.live_slots(id).next().is_some();
    let Some(entry) = inner.entries.get_mut(&id) else {
        return;
    };
    if entry.pending().next().is_none() {
        settle_entry(inner, id, Some(reason));
        return;
    }
    // Another live send can still answer, so nothing is requeued until the last one ends.
    if live_left {
        return;
    }
    if entry.sends >= entry.max_sends() {
        fail_pending(inner, id, reason);
    } else {
        entry.state = LedgerState::Queued;
    }
}

fn fail_pending(inner: &mut LedgerInner, id: RequestId, reason: FailReason) {
    if let Some(entry) = inner.entries.get_mut(&id) {
        for member in entry.members.iter_mut().filter(|m| m.state == MemberState::Pending) {
            member.state = MemberState::Failed(reason);
        }
    }
    settle_entry(inner, id, Some(reason));
}

/// Ends a request with no pending member: a failure if some member failed, else arrived.
/// An arrived request the owner already answered leaves. `ended` is the reason of the send
/// end that settled it; when an arrival settled it, the failed members give the reason.
fn settle_entry(inner: &mut LedgerInner, id: RequestId, ended: Option<FailReason>) {
    let Some(entry) = inner.entries.get_mut(&id) else {
        return;
    };
    let failed = entry.members.iter().find_map(|m| match m.state {
        MemberState::Failed(reason) => Some(reason),
        _ => None,
    });
    let Some(failed) = failed else {
        entry.state = LedgerState::Arrived;
        let answered = entry.answered;
        retire_slots(inner, id);
        if answered {
            let owner = entry_owner(inner, id);
            leave(inner, id);
            inner.credit_ops.extend(owner.map(CreditOp::Release));
        }
        return;
    };
    let Some(entry) = leave(inner, id) else {
        return;
    };
    let mut failure = RequestFailed {
        id,
        failed: Vec::new(),
        arrived: Vec::new(),
        sends: entry.sends,
        last: ended.unwrap_or(failed),
    };
    for member in entry.members {
        match member.state {
            MemberState::Failed(reason) => failure.failed.push((member.key, reason)),
            MemberState::Arrived => failure.arrived.push(member.key),
            MemberState::Pending => {}
        }
    }
    inner.credit_ops.push(CreditOp::Failed(entry.owner, failure));
}

/// Orphans the request's sent live slots and removes its reserved ones.
fn retire_slots(inner: &mut LedgerInner, id: RequestId) {
    let mut reserved = Vec::new();
    for conn in inner.conns.values_mut() {
        for slot in conn.slots.iter_mut().filter(|slot| slot.id == id && slot.live()) {
            match slot.phase {
                Phase::Reserved => reserved.push(slot.attempt),
                Phase::Sent(_) => slot.state = SlotState::Orphaned,
            }
        }
    }
    for attempt in reserved {
        inner.take_slot(attempt);
    }
}

fn entry_owner(inner: &LedgerInner, id: RequestId) -> Option<SubId> {
    inner.entries.get(&id).map(|entry| entry.owner)
}

fn leave(inner: &mut LedgerInner, id: RequestId) -> Option<LedgerEntry> {
    retire_slots(inner, id);
    let entry = inner.entries.remove(&id)?;
    for member in &entry.members {
        if inner.by_key.get(&member.key) == Some(&id) {
            inner.by_key.remove(&member.key);
        }
    }
    Some(entry)
}

fn choose_route_peer<'a, P: RoutePeer>(
    peers: impl Iterator<Item = &'a P> + Clone,
    class: Priority,
    reserved: &HashMap<PeerId, u64>,
) -> Option<&'a P> {
    if matches!(class, Priority::Headers | Priority::Blocks)
        && peers.clone().any(|peer| peer.rate() > 0)
    {
        // A busy peer that has not delivered anything yet has no known queue, so it goes last.
        let wait = |peer: &P| {
            let bytes =
                peer.in_flight_bytes().saturating_add(*reserved.get(&peer.id()).unwrap_or(&0));
            queued_secs(peer, bytes).unwrap_or(f64::INFINITY)
        };
        return peers.min_by(|a, b| wait(a).total_cmp(&wait(b)));
    }
    peers.min_by(|a, b| {
        let a_bytes = a.in_flight_bytes().saturating_add(*reserved.get(&a.id()).unwrap_or(&0));
        let b_bytes = b.in_flight_bytes().saturating_add(*reserved.get(&b.id()).unwrap_or(&0));
        (a_bytes as u128 * b.cap() as u128).cmp(&(b_bytes as u128 * a.cap() as u128))
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Priority {
    Other,
    Blocks,
    CFilters,
    CfHeaders,
    Headers,
}

type MsgClass = Priority;

pub fn classify(msg: &NetworkMessage) -> Priority {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::costs::Ledger as CostLedger;
    use crate::test_utils::test_socket_address;
    use dash_clock::NodeSeconds;
    use dashcore::hash_types::FilterHeader;
    use dashcore::hash_types::{ChainLockHash, InstantSendLockHash};
    use dashcore::network::message_blockdata::GetHeadersMessage;
    use dashcore::network::message_bloom::BloomFlags;
    use dashcore::network::message_bloom::FilterLoad;
    use dashcore::network::message_filter::{CFHeaders, CFilter, GetCFHeaders, GetCFilters};
    use dashcore::network::message_qrinfo::{GetQRInfo, QRInfo};
    use dashcore::network::message_sml::{GetMnListDiff, MnListDiff};
    use dashcore::{Block, Header, Transaction, Txid};
    use std::cell::RefCell;
    use std::ops::{Deref, RangeInclusive};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use test_case::test_case;

    impl RequestLedger {
        pub(crate) fn filter_entry(&self, start: u32) -> Option<(RequestId, u32, Option<PeerId>)> {
            let inner = self.inner.lock();
            let id = *inner.by_key.get(&RequestKey::CFilters(start))?;
            let peer = inner.live_slots(id).next().map(|(peer, _)| peer);
            Some((id, inner.entries.get(&id)?.filters?, peer))
        }

        pub(crate) fn live_peer(&self, key: &RequestKey) -> Option<PeerId> {
            let inner = self.inner.lock();
            let id = *inner.by_key.get(key)?;
            let peer = inner.live_slots(id).next().map(|(peer, _)| peer);
            peer
        }

        /// The connections a live send of `key`'s request is on.
        #[cfg(feature = "legacy-net")]
        pub(crate) fn live_peers(&self, key: &RequestKey) -> Vec<PeerId> {
            let inner = self.inner.lock();
            let id = inner.by_key.get(key).copied();
            id.map(|id| inner.live_slots(id).map(|(peer, _)| peer).collect()).unwrap_or_default()
        }

        pub(crate) fn fail_write_for_test(&self, id: RequestId) {
            let attempt = self.inner.lock().live_slots(id).next().map(|(_, slot)| slot.attempt);
            self.unmark_sent(attempt.expect("a sent request"));
        }
    }

    #[derive(Clone)]
    struct ManualClock(Arc<LedgerMutex<SteadyInstant>>);

    impl ManualClock {
        fn new() -> Self {
            Self(Arc::new(LedgerMutex::new(SteadyInstant::now())))
        }
        fn advance(&self, duration: Duration) {
            let mut now = self.0.lock();
            *now += duration;
        }
    }

    impl Clock for ManualClock {
        fn node_now(&self) -> NodeSeconds {
            NodeSeconds(0)
        }
        fn steady(&self) -> SteadyInstant {
            *self.0.lock()
        }
    }

    struct TestRoutePeer {
        id: PeerId,
        bytes: u64,
        cap: u64,
        rate: u64,
        served: u64,
        blocked: bool,
    }

    impl TestRoutePeer {
        fn new(n: u8) -> Self {
            Self {
                id: conn(n, 0),
                bytes: 0,
                cap: 1 << 30,
                rate: 0,
                served: 0,
                blocked: false,
            }
        }
    }

    impl RoutePeer for TestRoutePeer {
        fn id(&self) -> PeerId {
            self.id
        }
        fn blocked(&self) -> bool {
            self.blocked
        }
        fn in_flight_bytes(&self) -> u64 {
            self.bytes
        }
        fn cap(&self) -> u64 {
            self.cap
        }
        fn serving_rate(&self) -> u64 {
            self.rate
        }
        fn served(&self) -> u64 {
            self.served
        }
    }

    #[derive(Default)]
    struct CreditState {
        free: usize,
        held: HashMap<SubId, usize>,
        wants: HashSet<SubId>,
        marker_queued: HashSet<SubId>,
        markers: HashMap<SubId, usize>,
        failures: Vec<(SubId, TerminalFailure)>,
        incompletes: Vec<(SubId, PeerId)>,
        /// "failed" and "incomplete", in the order the ledger handed them over.
        order: Vec<&'static str>,
    }

    /// The hub's credit contract under one mutex: a want is recorded in the same step as a
    /// refused acquire, and a release queues at most one marker per wanting owner.
    #[derive(Default)]
    struct TestCredits {
        state: LedgerMutex<CreditState>,
        /// Runs inside the next successful `acquire_or_want`, without the credit lock.
        on_acquire: LedgerMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl TestCredits {
        fn new(free: usize) -> Arc<Self> {
            let credits = Self::default();
            credits.state.lock().free = free;
            Arc::new(credits)
        }

        fn free(&self) -> usize {
            self.state.lock().free
        }

        fn held(&self, owner: SubId) -> usize {
            self.state.lock().held.get(&owner).copied().unwrap_or(0)
        }

        fn markers(&self, owner: SubId) -> usize {
            self.state.lock().markers.get(&owner).copied().unwrap_or(0)
        }

        /// Reads the owner's queued marker, as `recv` does.
        fn recv_marker(&self, owner: SubId) {
            let mut state = self.state.lock();
            state.marker_queued.remove(&owner);
            state.markers.remove(&owner);
        }

        /// Reads the owner's failures, as `recv` does, which returns their credits.
        fn take_failures(&self, owner: SubId) -> Vec<TerminalFailure> {
            let failures: Vec<_> = {
                let mut state = self.state.lock();
                let (mine, rest) =
                    mem::take(&mut state.failures).into_iter().partition(|(o, _)| *o == owner);
                state.failures = rest;
                mine
            };
            for _ in &failures {
                self.release(owner);
            }
            failures.into_iter().map(|(_, f)| f).collect()
        }
    }

    impl Credits for TestCredits {
        fn acquire_or_want(&self, owner: SubId) -> bool {
            let acquired = {
                let mut state = self.state.lock();
                if state.free == 0 {
                    state.wants.insert(owner);
                    false
                } else {
                    state.free -= 1;
                    *state.held.entry(owner).or_default() += 1;
                    true
                }
            };
            let hook = if acquired {
                self.on_acquire.lock().take()
            } else {
                None
            };
            if let Some(hook) = hook {
                hook();
            }
            acquired
        }

        fn release(&self, owner: SubId) {
            let mut state = self.state.lock();
            state.free += 1;
            if let Some(held) = state.held.get_mut(&owner) {
                *held -= 1;
            }
            for wanting in mem::take(&mut state.wants) {
                if state.marker_queued.insert(wanting) {
                    *state.markers.entry(wanting).or_default() += 1;
                }
            }
        }

        fn failed(&self, owner: SubId, failure: TerminalFailure) {
            let mut state = self.state.lock();
            state.failures.push((owner, failure));
            state.order.push("failed");
        }

        fn incomplete(&self, owner: SubId, peer: PeerId) {
            let mut state = self.state.lock();
            state.incompletes.push((owner, peer));
            state.order.push("incomplete");
        }
    }

    /// A ledger over a `TestCredits` pool.
    struct TestLedger {
        ledger: RequestLedger,
        credits: Arc<TestCredits>,
    }

    impl Deref for TestLedger {
        type Target = RequestLedger;

        fn deref(&self) -> &RequestLedger {
            &self.ledger
        }
    }

    impl TestLedger {
        fn take_failures(&self, owner: SubId) -> Vec<RequestFailed> {
            self.credits.take_failures(owner).into_iter().map(|(failure, _)| failure).collect()
        }

        /// The connections handed to owners as incomplete send ends, in order, since the last call.
        fn take_incompletes(&self) -> Vec<(SubId, PeerId)> {
            mem::take(&mut self.credits.state.lock().incompletes)
        }
    }

    fn ledger_with(free: usize) -> (TestLedger, ManualClock) {
        let clock = ManualClock::new();
        let credits = TestCredits::new(free);
        let ledger = RequestLedger::new(Arc::new(clock.clone()), credits.clone());
        (
            TestLedger {
                ledger,
                credits,
            },
            clock,
        )
    }

    fn pure_ledger() -> (TestLedger, ManualClock) {
        ledger_with(1 << 20)
    }

    const TIMEOUT: Duration = Duration::from_secs(10);

    /// Reserves one send without pushing it.
    fn reserve_one(
        ledger: &RequestLedger,
        peers: &[TestRoutePeer],
    ) -> (PeerId, AttemptId, NetworkMessage) {
        let mut routes = ledger.route(peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 1);
        routes.remove(0)
    }

    /// Pushes a reserved send with no charge records and returns whether it went out.
    fn send(ledger: &RequestLedger, peer: PeerId, attempt: AttemptId) -> bool {
        ledger.attach(attempt, peer, Vec::new()).is_some_and(|reservation| {
            reservation.send_if_live(TIMEOUT, |_, _| {}) == SendOutcome::Sent
        })
    }

    fn send_all(ledger: &RequestLedger, routes: &[(PeerId, AttemptId, NetworkMessage)]) {
        for (peer, attempt, _) in routes {
            assert!(send(ledger, *peer, *attempt));
        }
    }

    /// Reserves and pushes one send.
    fn route_one(
        ledger: &RequestLedger,
        peers: &[TestRoutePeer],
    ) -> (PeerId, AttemptId, NetworkMessage) {
        let route = reserve_one(ledger, peers);
        assert!(send(ledger, route.0, route.1));
        route
    }

    fn hedge_one(
        ledger: &RequestLedger,
        peers: &[TestRoutePeer],
    ) -> Option<(PeerId, AttemptId, NetworkMessage)> {
        let route = ledger.hedge(peers, &ResponseCosts::new()).into_iter().next()?;
        assert!(send(ledger, route.0, route.1));
        Some(route)
    }

    fn culprits(ledger: &RequestLedger) -> HashSet<PeerId> {
        ledger.expire().culprits
    }

    fn req(
        ledger: &RequestLedger,
        owner: SubId,
        height: u32,
        msg: NetworkMessage,
        class: Priority,
    ) -> RequestId {
        match msg {
            NetworkMessage::GetCFilters(range) => req_filters(ledger, owner, range, 1),
            msg => ledger.request(owner, height, msg, class).unwrap(),
        }
    }

    fn req_filters(
        ledger: &RequestLedger,
        owner: SubId,
        request: GetCFilters,
        filters: u32,
    ) -> RequestId {
        ledger.request_filters(owner, RequestRoute::Any, request, filters).unwrap()
    }

    /// Returns the request and send a response is tagged with.
    fn hit(
        ledger: &RequestLedger,
        peer: PeerId,
        msg: &NetworkMessage,
    ) -> Option<(RequestId, AttemptId)> {
        tag_of(ledger, peer, msg).map(|tag| (tag.id, tag.attempt))
    }

    fn tag_of(ledger: &RequestLedger, peer: PeerId, msg: &NetworkMessage) -> Option<Tag> {
        ledger.response(peer, msg)?.tag
    }

    /// Whether a response is tagged as a late filter, which ends nothing.
    fn is_late(ledger: &RequestLedger, peer: PeerId, msg: &NetworkMessage) -> bool {
        tag_of(ledger, peer, msg).is_some_and(|tag| tag.late && !tag.last)
    }

    fn filter_reply(hash: u32) -> NetworkMessage {
        NetworkMessage::CFilter(CFilter {
            filter_type: 0,
            block_hash: BlockHash::dummy(hash),
            filter: vec![0],
        })
    }

    #[test]
    fn request_ids_dedup_until_answered_and_attempt_ids_change_on_retry() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(7);
        let id = req(&ledger, owner, 0, get_headers(1), Priority::Headers);
        assert_eq!(req(&ledger, owner, 99, get_headers(1), Priority::Other), id);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(req(&ledger, owner, 0, get_headers(1), Priority::Headers), id);
        ledger.disconnected(first);
        let (second, retry, _) = reserve_one(&ledger, &peers);
        assert_ne!(first, second);
        assert_ne!(attempt, retry);
        assert!(!send(&ledger, first, attempt));
        assert!(send(&ledger, second, retry));
        assert_eq!(hit(&ledger, second, &NetworkMessage::Headers(vec![])), Some((id, retry)));
        assert_eq!(req(&ledger, owner, 0, get_headers(1), Priority::Headers), id);
        assert!(ledger.request_answered(id));
        assert_ne!(req(&ledger, owner, 0, get_headers(1), Priority::Headers), id);
    }

    /// A pinned request goes only to its connection, once: a lost send or a refused one
    /// ends it as `Disconnected`, with no retry anywhere else (PLAN-r3 O8).
    #[test]
    fn a_pinned_request_goes_only_to_its_connection_once() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let pin = peers[1].id;
        let lost = ledger.request_on(owner, pin, 0, get_headers(1), Priority::Headers).unwrap();
        let (on, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(on, pin);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
        ledger.disconnected(pin);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        let refused = ledger.request_on(owner, pin, 0, get_headers(2), Priority::Headers).unwrap();
        let (on, refusal, _) = reserve_one(&ledger, &peers);
        assert_eq!(on, pin);
        ledger.unreserve(refusal);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert!(ledger.is_empty());
        let failures = ledger.take_failures(owner);
        let ended: Vec<_> = failures.iter().map(|f| (f.id, f.sends, f.last)).collect();
        assert_eq!(
            ended,
            [(lost, 1, FailReason::Disconnected), (refused, 1, FailReason::Disconnected)]
        );
        assert_ne!(attempt, refusal);
    }

    #[test]
    fn route_reservations_bound_each_peer() {
        let (ledger, _) = pure_ledger();
        let costs = ResponseCosts::new();
        let cost = costs.cost(&get_cfilters(0));
        let mut peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        for peer in &mut peers {
            peer.cap = cost;
        }
        for n in 0..4 {
            req_filters(&ledger, SubId::for_test(1), range(n, 9), 1);
        }
        let routes = ledger.route(&peers, &costs);
        assert_eq!(routes.len(), 2);
        assert_ne!(routes[0].0, routes[1].0, "a pending write uses its connection's capacity");
        assert!(ledger.route(&peers, &costs).is_empty());
        assert!(ledger.attach(routes[0].1, routes[0].0, Vec::new()).is_some());
        peers[0].bytes = cost;
        assert!(ledger.route(&peers, &costs).is_empty());
    }

    #[test]
    fn a_new_connection_holds_two_header_requests() {
        let (ledger, _) = pure_ledger();
        for n in 0..3 {
            req(&ledger, SubId::for_test(1), n, get_headers(n), Priority::Headers);
        }
        let peer = TestRoutePeer {
            cap: crate::network::INITIAL_CAP_BYTES,
            ..TestRoutePeer::new(1)
        };
        assert_eq!(ledger.route(&[peer], &ResponseCosts::new()).len(), 2);
    }

    #[test]
    fn pure_routes_keep_class_floors_priority_height_and_fifo() {
        let (ledger, _) = pure_ledger();
        let costs = ResponseCosts::new();
        for n in (0..6).rev() {
            req(&ledger, SubId::for_test(1), n, get_headers(n), Priority::Headers);
        }
        req(&ledger, SubId::for_test(1), 10, get_cfheaders(10), Priority::Other);
        let routes = ledger.route(&[TestRoutePeer::new(1)], &costs);
        assert_eq!(routes.len(), 7);
        assert_eq!(routes[0].2, get_cfheaders(10), "the explicit class controls routing");
        for n in 0..6 {
            assert_eq!(routes[n + 1].2, get_headers(n as u32));
        }
        assert!(ledger.route(&[TestRoutePeer::new(1)], &costs).is_empty());
    }

    #[test]
    fn response_tags_cover_only_ledger_replies() {
        let (ledger, _) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let block = Block::dummy(1, vec![]);
        let mut header = Header::dummy(3);
        header.prev_blockhash = BlockHash::dummy(8);
        let cases = [
            (
                NetworkMessage::GetData(vec![Inventory::Block(block.block_hash())]),
                NetworkMessage::Block(block),
            ),
            (
                get_cfheaders(2),
                NetworkMessage::CFHeaders(CFHeaders {
                    filter_type: 0,
                    stop_hash: BlockHash::dummy(2),
                    previous_filter_header: FilterHeader::all_zeros(),
                    filter_hashes: vec![],
                }),
            ),
            (get_headers(8), NetworkMessage::Headers(vec![header])),
        ];
        for (request, response) in cases {
            let id = req(&ledger, SubId::for_test(1), 0, request.clone(), classify(&request));
            let (peer, attempt, _) = route_one(&ledger, &peers);
            for other in [
                NetworkMessage::MnListDiff(Box::new(MnListDiff::dummy_between(1, 2))),
                NetworkMessage::QRInfo(Box::new(QRInfo::dummy(5))),
            ] {
                assert_eq!(response_key(&other), None);
                assert!(ledger.response(peer, &other).is_none());
            }
            assert_eq!(hit(&ledger, conn(2, 0), &response), None);
            assert_eq!(hit(&ledger, peer, &response), Some((id, attempt)));
            assert_eq!(hit(&ledger, peer, &response), None);
            assert!(ledger.request_answered(id));
        }
        assert!(ledger.is_empty());
    }

    fn pinned_fork(ledger: &RequestLedger, peer: PeerId) -> (SubId, RequestId) {
        let owner = SubId::for_test(1);
        let locator = vec![BlockHash::dummy(10), BlockHash::dummy(9)];
        let ask = NetworkMessage::GetHeaders(get_headers_with(locator));
        (owner, ledger.request_on(owner, peer, 0, ask, Priority::Headers).unwrap())
    }

    fn fork_reply(parent: u32) -> NetworkMessage {
        let mut header = Header::dummy(3);
        header.prev_blockhash = BlockHash::dummy(parent);
        NetworkMessage::Headers(vec![header])
    }

    #[test]
    fn later_locator_reply_returns_pinned_credit() {
        let (ledger, _) = ledger_with(1);
        let peers = [TestRoutePeer::new(1)];
        let (owner, id) = pinned_fork(&ledger, peers[0].id);
        let (peer, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), Some((id, attempt)));
        assert!(ledger.request_answered(id));
        assert_eq!(ledger.credits.free(), 1);
        assert!(ledger.request(owner, 0, get_headers(11), Priority::Headers).is_ok());
    }

    #[test]
    fn keyed_segment_precedes_pinned_locator_fallback() {
        let (ledger, _) = ledger_with(2);
        let peers = [TestRoutePeer::new(1)];
        let (owner, pin) = pinned_fork(&ledger, peers[0].id);
        let (peer, first, _) = route_one(&ledger, &peers);
        let segment = req(&ledger, owner, 9, get_headers(9), Priority::Headers);
        let (_, second, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), Some((segment, second)));
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), Some((pin, first)));
    }

    #[test]
    fn older_segment_prevents_later_pin_from_matching_its_reply() {
        let (ledger, _) = ledger_with(2);
        let peers = [TestRoutePeer::new(1)];
        let owner = SubId::for_test(1);
        let segment = req(&ledger, owner, 0, get_headers(5), Priority::Headers);
        let (peer, first, _) = route_one(&ledger, &peers);
        let (_, pin) = pinned_fork(&ledger, peer);
        let (_, second, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), None);
        assert_eq!(hit(&ledger, peer, &fork_reply(5)), Some((segment, first)));
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), Some((pin, second)));
    }

    #[test]
    fn unpinned_multi_entry_locator_does_not_match_a_fork_reply() {
        let (ledger, _) = ledger_with(1);
        let peers = [TestRoutePeer::new(1)];
        let ask = get_headers_with(vec![BlockHash::dummy(10), BlockHash::dummy(9)]);
        let id =
            req(&ledger, SubId::for_test(1), 0, NetworkMessage::GetHeaders(ask), Priority::Headers);
        let (peer, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), None);
        assert!(ledger.inner.lock().slot(attempt).unwrap().1.pinned_locator.is_none());
        assert_eq!(hit(&ledger, peer, &fork_reply(10)), Some((id, attempt)));
    }

    #[test]
    fn unrelated_headers_leave_pinned_locator_unsettled() {
        let (ledger, _) = ledger_with(1);
        let peers = [TestRoutePeer::new(1)];
        let (_, id) = pinned_fork(&ledger, peers[0].id);
        let (peer, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &fork_reply(8)), None);
        assert_eq!(ledger.credits.free(), 0);
        assert_eq!(hit(&ledger, peer, &fork_reply(9)), Some((id, attempt)));
    }

    #[test]
    fn empty_headers_match_the_connections_oldest_attempt_in_send_order() {
        let (ledger, _) = pure_ledger();
        let peer = TestRoutePeer::new(1);
        let first = req(&ledger, SubId::for_test(1), 20, get_headers(1), Priority::Headers);
        let second = req(&ledger, SubId::for_test(1), 10, get_headers(2), Priority::Headers);
        let routes = ledger.route(&[peer], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        let empty = NetworkMessage::Headers(vec![]);
        assert_eq!(
            hit(&ledger, conn(1, 1), &empty),
            None,
            "replacement connections cannot answer old attempts"
        );
        assert_eq!(hit(&ledger, conn(1, 0), &empty), Some((second, routes[0].1)));
        assert_eq!(hit(&ledger, conn(1, 0), &empty), Some((first, routes[1].1)));
        assert_eq!(hit(&ledger, conn(1, 0), &empty), None);
    }

    #[test]
    fn streaming_filters_match_the_oldest_range_and_complete_only_the_whole_batch() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let second = req_filters(
            &ledger,
            owner,
            GetCFilters {
                filter_type: 0,
                start_height: 2,
                stop_hash: BlockHash::dummy(3),
            },
            2,
        );
        let first = req_filters(
            &ledger,
            owner,
            GetCFilters {
                filter_type: 0,
                start_height: 0,
                stop_hash: BlockHash::dummy(1),
            },
            2,
        );
        let routes = ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        assert_eq!(hit(&ledger, conn(2, 0), &filter_reply(0)), None);
        for n in 0..4 {
            let (id, attempt) = if n < 2 {
                (first, routes[0].1)
            } else {
                (second, routes[1].1)
            };
            assert_eq!(hit(&ledger, conn(1, 0), &filter_reply(n)), Some((id, attempt)));
        }
        assert_eq!(hit(&ledger, conn(1, 0), &filter_reply(3)), None);
        assert_eq!(req_filters(&ledger, owner, range(0, 1), 2), first);
    }

    #[test]
    fn multiple_block_keys_complete_individually_under_one_request_id() {
        let (ledger, _) = pure_ledger();
        let first = Block::dummy(1, vec![]);
        let second = Block::dummy(2, vec![]);
        let msg = NetworkMessage::GetData(vec![
            Inventory::Block(first.block_hash()),
            Inventory::Block(second.block_hash()),
        ]);
        let id = req(&ledger, SubId::for_test(1), 0, msg.clone(), Priority::Blocks);
        let (peer, attempt, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        assert_eq!(hit(&ledger, peer, &NetworkMessage::Block(first.clone())), Some((id, attempt)));
        assert_eq!(hit(&ledger, peer, &NetworkMessage::Block(first)), None);
        assert_eq!(req(&ledger, SubId::for_test(1), 0, msg, Priority::Blocks), id);
        assert_eq!(hit(&ledger, peer, &NetworkMessage::Block(second)), Some((id, attempt)));
        assert!(ledger.request_answered(id));
        assert!(ledger.is_empty());
    }

    #[test]
    fn hedge_has_a_distinct_attempt_id_and_the_first_response_wins() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        let msg = NetworkMessage::GetData(vec![Inventory::Block(block.block_hash())]);
        let id = req(&ledger, SubId::for_test(1), 0, msg, Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (peer, first, _) = route_one(&ledger, &peers[..1]);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
        clock.advance(HEDGE_AFTER);
        let (other, hedge, _) =
            hedge_one(&ledger, &peers).expect("stalled lowest block can be hedged");
        assert_ne!(peer, other);
        assert_ne!(first, hedge);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
        assert_eq!(hit(&ledger, other, &NetworkMessage::Block(block.clone())), Some((id, hedge)));
        assert_eq!(hit(&ledger, peer, &NetworkMessage::Block(block)), None);
    }

    fn get_blocks(hashes: &[u32]) -> NetworkMessage {
        NetworkMessage::GetData(hashes.iter().map(|n| block(*n)).collect())
    }

    #[test]
    fn duplicate_at_exhausted_credit_returns_id() {
        let (ledger, _) = ledger_with(1);
        let id = req(&ledger, SubId::for_test(1), 0, get_blocks(&[1, 2]), Priority::Blocks);
        assert_eq!(ledger.credits.free(), 0);
        assert_eq!(
            ledger.request(SubId::for_test(1), 5, get_blocks(&[1, 2]), Priority::Other),
            Ok(id)
        );
        assert_eq!(
            ledger.request(SubId::for_test(1), 0, get_blocks(&[3]), Priority::Blocks),
            Err(RequestError::NoCredit)
        );
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 1);
    }

    #[test]
    fn same_owner_partial_overlap_is_overlap() {
        let (ledger, _) = ledger_with(8);
        req(&ledger, SubId::for_test(1), 0, get_blocks(&[1, 2]), Priority::Blocks);
        for keys in [&[1][..], &[1, 3], &[1, 2, 3], &[2, 1, 3]] {
            assert_eq!(
                ledger.request(SubId::for_test(1), 0, get_blocks(keys), Priority::Blocks),
                Err(RequestError::Overlap),
                "{keys:?}"
            );
        }
        assert_eq!(ledger.credits.free(), 7);
    }

    #[test]
    fn mixed_owner_overlap_is_overlap() {
        let (ledger, _) = ledger_with(8);
        req(&ledger, SubId::for_test(1), 0, get_blocks(&[1]), Priority::Blocks);
        req(&ledger, SubId::for_test(2), 0, get_blocks(&[2]), Priority::Blocks);
        for (owner, keys) in [
            (SubId::for_test(2), &[1, 3][..]),
            (SubId::for_test(3), &[1, 2]),
            (SubId::for_test(1), &[1, 2]),
        ] {
            assert_eq!(
                ledger.request(owner, 0, get_blocks(keys), Priority::Blocks),
                Err(RequestError::Overlap),
                "{owner:?} {keys:?}"
            );
        }
        assert_eq!(ledger.credits.free(), 6);
    }

    #[test]
    fn other_owner_identical_is_key_in_use() {
        let (ledger, _) = ledger_with(8);
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        assert_eq!(
            ledger.request(SubId::for_test(2), 0, get_headers(1), Priority::Headers),
            Err(RequestError::KeyInUse)
        );
        assert_eq!(ledger.credits.held(SubId::for_test(2)), 0);
    }

    #[test]
    fn rejected_admission_returns_credit() {
        let (ledger, _) = ledger_with(2);
        req(&ledger, SubId::for_test(1), 0, get_blocks(&[1, 2]), Priority::Blocks);
        for _ in 0..4 {
            let _ = ledger.request(SubId::for_test(1), 0, get_blocks(&[2, 3]), Priority::Blocks);
            let _ = ledger.request(SubId::for_test(2), 0, get_blocks(&[1, 2]), Priority::Blocks);
            let too_many = NetworkMessage::GetData((10..27).map(block).collect());
            let _ = ledger.request(SubId::for_test(1), 0, too_many, Priority::Blocks);
        }
        assert_eq!(ledger.credits.free(), 1);
    }

    #[test]
    fn racing_admission_rolls_back() {
        let clock = ManualClock::new();
        let credits = TestCredits::new(4);
        let ledger = Arc::new(RequestLedger::new(Arc::new(clock), credits.clone()));
        let racer = ledger.clone();
        *credits.on_acquire.lock() = Some(Box::new(move || {
            racer.request(SubId::for_test(2), 0, get_headers(1), Priority::Headers).unwrap();
        }));
        assert_eq!(
            ledger.request(SubId::for_test(1), 0, get_headers(1), Priority::Headers),
            Err(RequestError::KeyInUse)
        );
        assert_eq!(credits.free(), 3, "only the racing request holds a credit");
        assert_eq!(credits.held(SubId::for_test(1)), 0);
        assert_eq!(ledger.len(), 1);

        let racer = ledger.clone();
        *credits.on_acquire.lock() = Some(Box::new(move || {
            racer.request(SubId::for_test(1), 0, get_headers(2), Priority::Headers).unwrap();
        }));
        let first =
            ledger.request(SubId::for_test(1), 0, get_headers(2), Priority::Headers).unwrap();
        assert_eq!(credits.free(), 2, "a same-owner race returns the winner's id and one credit");
        assert_eq!(
            ledger.request(SubId::for_test(1), 0, get_headers(2), Priority::Headers),
            Ok(first)
        );
    }

    #[test]
    fn no_credit_window_release_wakes_once() {
        let clock = ManualClock::new();
        let credits = TestCredits::new(1);
        let ledger = Arc::new(RequestLedger::new(Arc::new(clock), credits.clone()));
        let held =
            ledger.request(SubId::for_test(1), 0, get_headers(1), Priority::Headers).unwrap();
        let window = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        let (w, r) = (window.clone(), resume.clone());
        ledger.set_hooks(LedgerHooks {
            after_no_credit: Some(Box::new(move |_| {
                w.wait();
                r.wait();
            })),
        });
        let requester = ledger.clone();
        let deferred = thread::spawn(move || {
            requester.request(SubId::for_test(2), 0, get_headers(2), Priority::Headers)
        });
        window.wait();
        assert!(ledger.cancel(held));
        resume.wait();
        assert_eq!(deferred.join().unwrap(), Err(RequestError::NoCredit));
        assert_eq!(
            credits.markers(SubId::for_test(2)),
            1,
            "the release in the window woke the owner once"
        );
    }

    #[test]
    fn repeated_defer_release_one_marker() {
        let (ledger, _) = ledger_with(1);
        for n in 0..5 {
            let id = req(&ledger, SubId::for_test(1), 0, get_headers(n), Priority::Headers);
            assert_eq!(
                ledger.request(SubId::for_test(2), 0, get_headers(100), Priority::Headers),
                Err(RequestError::NoCredit)
            );
            assert!(ledger.cancel(id));
            assert_eq!(ledger.credits.markers(SubId::for_test(2)), 1);
        }
        ledger.credits.recv_marker(SubId::for_test(2));
        let id = req(&ledger, SubId::for_test(1), 0, get_headers(9), Priority::Headers);
        assert_eq!(
            ledger.request(SubId::for_test(2), 0, get_headers(100), Priority::Headers),
            Err(RequestError::NoCredit)
        );
        ledger.cancel(id);
        assert_eq!(
            ledger.credits.markers(SubId::for_test(2)),
            1,
            "a later want and release queue a new one"
        );
    }

    #[test]
    fn credits_return_on_every_exit() {
        let (ledger, clock) = ledger_with(8);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let answered = req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, _, _) = route_one(&ledger, &peers);
        assert!(tag_of(&ledger, peer, &NetworkMessage::Headers(vec![])).unwrap().last);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 1, "held until the owner answers");
        ledger.request_answered(answered);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 0);

        let (blocks, msg) = dummy_blocks(2);
        let late = req(&ledger, SubId::for_test(1), 0, msg, Priority::Blocks);
        let (peer, _, _) = route_one(&ledger, &peers);
        tag_of(&ledger, peer, &NetworkMessage::Block(blocks[0].clone()));
        ledger.request_answered(late);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 1, "a member is still pending");
        tag_of(&ledger, peer, &NetworkMessage::Block(blocks[1].clone()));
        assert_eq!(
            ledger.credits.held(SubId::for_test(1)),
            0,
            "the last member's arrival returns it"
        );

        let cancelled = req(&ledger, SubId::for_test(1), 0, get_headers(3), Priority::Headers);
        ledger.cancel(cancelled);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 0);

        let failed = req(&ledger, SubId::for_test(1), 0, get_headers(4), Priority::Headers);
        for _ in 0..3 {
            route_one(&ledger, &peers);
            clock.advance(TIMEOUT * 2);
            ledger.expire();
        }
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 1, "held while the failure is unread");
        assert_eq!(ledger.take_failures(SubId::for_test(1))[0].id, failed);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 0);
        assert!(ledger.is_empty());
        assert_eq!(ledger.credits.free(), 8);
    }

    #[test]
    fn owner_gone_cancels_every_entry() {
        let (ledger, _) = ledger_with(8);
        for n in 0..3 {
            req(&ledger, SubId::for_test(1), 0, get_headers(n), Priority::Headers);
        }
        let kept = req(&ledger, SubId::for_test(2), 0, get_headers(9), Priority::Headers);
        let routes = ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
        send_all(&ledger, &routes);
        ledger.cancel_owner(SubId::for_test(1));
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger.credits.held(SubId::for_test(1)), 0);
        assert_eq!(
            ledger.request(SubId::for_test(2), 0, get_headers(9), Priority::Headers),
            Ok(kept)
        );
    }

    #[test]
    fn three_attempts_then_one_failure() {
        for peer_count in [1, 3] {
            let (ledger, clock) = pure_ledger();
            let owner = SubId::for_test(7);
            let id = req(&ledger, owner, 0, get_headers(1), Priority::Headers);
            let peers: Vec<_> = (1..=peer_count).map(TestRoutePeer::new).collect();
            let mut tried = HashSet::new();
            for n in 0..3 {
                let (peer, _, _) = route_one(&ledger, &peers);
                tried.insert(peer);
                clock.advance(Duration::from_secs(11));
                let culprits = culprits(&ledger);
                assert_eq!(
                    culprits,
                    if n < 2 {
                        HashSet::from([peer])
                    } else {
                        HashSet::new()
                    }
                );
                if peer_count == 1 {
                    assert!(
                        ledger.route(&peers, &ResponseCosts::new()).is_empty(),
                        "the timed-out send holds its key until its orphan expires"
                    );
                    clock.advance(Duration::from_secs(11));
                    assert_eq!(ledger.expire(), Expired::default(), "the orphan expires silently");
                }
                assert!(ledger.take_failures(SubId::for_test(8)).is_empty());
                if n < 2 {
                    assert!(ledger.take_failures(owner).is_empty());
                }
            }
            assert_eq!(tried.len(), peer_count as usize, "fresh connections are preferred");
            assert_eq!(
                ledger.take_failures(owner),
                vec![RequestFailed {
                    id,
                    failed: vec![(RequestKey::Headers(BlockHash::dummy(1)), FailReason::Timeout)],
                    arrived: vec![],
                    sends: 3,
                    last: FailReason::Timeout
                }]
            );
            assert!(ledger.is_empty());
            clock.advance(Duration::from_secs(60));
            ledger.expire();
            for peer in &peers {
                ledger.disconnected(peer.id());
            }
            assert!(ledger.take_failures(owner).is_empty());
            assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
            assert_ne!(req(&ledger, owner, 0, get_headers(1), Priority::Headers), id);
        }
    }

    #[test]
    fn disconnects_and_failed_writes_share_the_attempt_cap() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(7);
        let id = req(&ledger, owner, 0, get_headers(1), Priority::Headers);
        let peers = [TestRoutePeer::new(1)];
        let (peer, first, _) = route_one(&ledger, &peers);
        ledger.disconnected(conn(1, 1));
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        ledger.disconnected(peer);
        ledger.disconnected(peer);
        let (_, second, _) = route_one(&ledger, &peers);
        ledger.unmark_sent(first);
        ledger.unmark_sent(second);
        ledger.unmark_sent(second);
        let (_, third, _) = route_one(&ledger, &peers);
        ledger.unmark_sent(third);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Headers(BlockHash::dummy(1)), FailReason::WriteFailed)],
                arrived: vec![],
                sends: 3,
                last: FailReason::WriteFailed
            }]
        );
        assert!(ledger.take_failures(owner).is_empty());
    }

    #[test]
    fn a_hedge_counts_toward_the_send_cap() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(7);
        let id = req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(1)]), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (peer, first, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (other, hedge, _) =
            ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        ledger.disconnected(peer);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        ledger.disconnected(other);
        assert_ne!(first, hedge);
        let (_, attempt, _) = route_one(&ledger, &peers);
        assert!(ledger.take_failures(owner).is_empty());
        ledger.unmark_sent(attempt);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Block(BlockHash::dummy(1)), FailReason::WriteFailed)],
                arrived: vec![],
                sends: 3,
                last: FailReason::WriteFailed
            }]
        );
    }

    #[test]
    fn an_answered_range_is_never_resent() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req_filters(
            &ledger,
            owner,
            GetCFilters {
                filter_type: 0,
                start_height: 0,
                stop_hash: BlockHash::dummy(1),
            },
            2,
        );
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, _) = route_one(&ledger, &peers);
        hit(&ledger, peer, &filter_reply(0));
        assert_eq!(hit(&ledger, peer, &filter_reply(1)), Some((id, attempt)));
        clock.advance(Duration::from_secs(60));
        assert!(culprits(&ledger).is_empty());
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert!(ledger.take_failures(owner).is_empty());
    }

    #[test]
    fn a_withdrawn_reservation_is_not_a_send() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req(&ledger, owner, 0, get_headers(1), Priority::Headers);
        let peers = [TestRoutePeer::new(1)];
        for _ in 0..5 {
            let (_, attempt, _) = reserve_one(&ledger, &peers);
            ledger.unreserve(attempt);
            ledger.unreserve(attempt);
        }
        for _ in 0..3 {
            let (_, attempt, _) = route_one(&ledger, &peers);
            assert!(ledger.take_failures(owner).is_empty());
            ledger.unmark_sent(attempt);
        }
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Headers(BlockHash::dummy(1)), FailReason::WriteFailed)],
                arrived: vec![],
                sends: 3,
                last: FailReason::WriteFailed
            }]
        );
    }

    #[test]
    fn unreserve_after_the_send_ended_keeps_it_counted() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        req(&ledger, owner, 0, get_headers(1), Priority::Headers);
        let peers = [TestRoutePeer::new(1)];
        let (peer, first, _) = route_one(&ledger, &peers);
        ledger.disconnected(peer);
        ledger.unreserve(first);
        let (_, second, _) = route_one(&ledger, &peers);
        ledger.unreserve(second);
        ledger.unmark_sent(second);
        let (_, third, _) = route_one(&ledger, &peers);
        ledger.unmark_sent(third);
        assert_eq!(ledger.take_failures(owner)[0].sends, 3);
    }

    #[test]
    fn a_withdrawn_hedge_can_be_reserved_again() {
        let (ledger, clock) = pure_ledger();
        req(
            &ledger,
            SubId::for_test(1),
            0,
            NetworkMessage::GetData(vec![block(1)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (_, hedge, _) = ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        ledger.unreserve(hedge);
        let (_, again, _) = ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        assert_ne!(hedge, again);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
    }

    #[test]
    fn terminal_filters_report_only_the_ending_reply() {
        let owner = SubId::for_test(1);
        for last in [FailReason::Incomplete, FailReason::Timeout] {
            let (ledger, clock) = pure_ledger();
            let id = req_filters(&ledger, owner, range(0, 1), 2);
            for n in 1..=MAX_SENDS {
                let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(n)]);
                if n == MAX_SENDS && last == FailReason::Timeout {
                    clock.advance(TIMEOUT * 2);
                    ledger.expire();
                } else {
                    ledger.response(peer, &filter_reply(1));
                }
            }
            let failures = ledger.credits.take_failures(owner);
            let expected = (last == FailReason::Incomplete).then(|| conn(MAX_SENDS, 0));
            assert!(
                matches!(failures.as_slice(), [(f, peer)] if f.id == id && f.last == last && *peer == expected),
                "unexpected terminal outcome {failures:?}"
            );
        }
    }

    #[test]
    fn terminal_notfound_reports_the_reply_connection() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(9)]), Priority::Blocks);
        for n in [1, 2] {
            let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(n)]);
            ledger.not_found(peer, &[block(9)]);
        }
        let failures = ledger.credits.take_failures(owner);
        assert!(
            matches!(failures.as_slice(), [(f, Some(peer))] if f.last == FailReason::NotFound && *peer == conn(2, 0)),
            "unexpected terminal outcome {failures:?}"
        );
    }

    #[test]
    fn counted_filters_prefer_another_eligible_connection() {
        let owner = SubId::for_test(1);
        for count in [1, 2] {
            let (ledger, _) = pure_ledger();
            let peers: Vec<_> = (1..=count).map(TestRoutePeer::new).collect();
            let route = RequestRoute::PreferOther(peers[0].id);
            ledger.request_filters(owner, route, range(0, 1), 2).unwrap();
            let (peer, _, _) = route_one(&ledger, &peers);
            assert_eq!(peer, peers.last().unwrap().id);
        }
    }

    #[test]
    fn stop_filter_with_wrong_count_ends_send() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req_filters(&ledger, owner, range(0, 1), 2);
        let peers = [TestRoutePeer::new(1)];
        for n in 0..3 {
            let (peer, attempt, _) = route_one(&ledger, &peers);
            let tag = tag_of(&ledger, peer, &filter_reply(1)).unwrap();
            assert_eq!((tag.id, tag.attempt, tag.last), (id, attempt, false));
            assert_eq!(hit(&ledger, peer, &filter_reply(0)), None, "the send has ended");
            clock.advance(Duration::from_secs(11));
            assert!(culprits(&ledger).is_empty());
            if n < 2 {
                assert!(ledger.take_failures(owner).is_empty());
            }
        }
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::CFilters(0), FailReason::Incomplete)],
                arrived: vec![],
                sends: 3,
                last: FailReason::Incomplete
            }]
        );
    }

    #[test]
    fn partial_primary_then_complete_retry() {
        let (ledger, clock) = pure_ledger();
        let id = req_filters(&ledger, SubId::for_test(1), range(0, 2), 3);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (primary, first, _) = route_one(&ledger, &peers[..1]);
        assert_eq!(hit(&ledger, primary, &filter_reply(0)), Some((id, first)));
        clock.advance(Duration::from_secs(11));
        assert_eq!(culprits(&ledger), HashSet::from([primary]));
        let (retry_peer, retry, msg) = route_one(&ledger, &peers);
        assert_ne!(retry_peer, primary);
        assert_eq!(msg, NetworkMessage::GetCFilters(range(0, 2)), "a range is re-sent whole");
        for n in 0..2 {
            let tag = tag_of(&ledger, retry_peer, &filter_reply(n)).unwrap();
            assert_eq!((tag.attempt, tag.last), (retry, false));
        }
        let tag = tag_of(&ledger, retry_peer, &filter_reply(2)).unwrap();
        assert_eq!(
            tag,
            Tag {
                id,
                attempt: retry,
                member: RequestKey::CFilters(0),
                last: true,
                late: false,
            },
            "the retry's own three filters complete the range"
        );
    }

    #[test]
    fn a_timed_out_headers_send_absorbs_its_late_empty_reply() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let first = req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let second = req(&ledger, SubId::for_test(1), 1, get_headers(2), Priority::Headers);
        let routes = ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        let ((peer, timed_out, msg), (_, later, _)) = (&routes[0], &routes[1]);
        assert_eq!(msg, &get_headers(1));
        assert!(send(&ledger, *peer, *timed_out));
        clock.advance(Duration::from_secs(5));
        assert!(send(&ledger, *peer, *later));
        clock.advance(Duration::from_secs(6));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]));
        assert!(
            ledger.route(&peers, &ResponseCosts::new()).is_empty(),
            "the orphan still holds its key"
        );
        let empty = NetworkMessage::Headers(vec![]);
        assert_eq!(ledger.response(*peer, &empty), Some(Matched::default()), "absorbed");
        assert_eq!(
            tag_of(&ledger, *peer, &empty),
            Some(Tag {
                id: second,
                attempt: *later,
                member: RequestKey::Headers(BlockHash::dummy(2)),
                last: true,
                late: false,
            })
        );
        let (retry_peer, _, msg) = reserve_one(&ledger, &peers);
        assert_eq!((retry_peer, msg), (*peer, get_headers(1)));
        assert_eq!(req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers), first);
    }

    /// M21 one orphan expiry later: K's reader waits past the ceiling, K moves to B and
    /// completes, and K's timeout orphan on A expires while A's reader still waits. Once A
    /// resumes, R2 goes to A, and A's late K filters land on R2 ahead of R2's own. R2's stop
    /// then ends it long, as our misattribution, so A is not handed to the owner.
    #[test]
    fn late_filters_after_an_orphan_expires_report_nobody() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let k = req_filters(&ledger, owner, range(0, 1), 2);
        let (a, _, _) = route_one(&ledger, &peers[..1]);
        ledger.reader_waits(a, true);
        clock.advance(wait_ceiling(TIMEOUT) + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default());
        let (b, k_on_b, _) = route_one(&ledger, &peers);
        assert_eq!(b, peers[1].id());
        assert_eq!(hit(&ledger, b, &filter_reply(0)), Some((k, k_on_b)));
        assert!(tag_of(&ledger, b, &filter_reply(1)).unwrap().last);
        assert!(ledger.request_answered(k));
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "the orphan expires silently");
        ledger.reader_waits(a, false);

        req_filters(&ledger, owner, range(2, 3), 2);
        assert_eq!(route_one(&ledger, &peers[..1]).0, a);
        for height in 0..4 {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.take_incompletes().is_empty(), "A was reported for our misattribution");
        assert!(ledger.take_failures(owner).is_empty());
    }

    /// A stop-only reply on a timed-out orphan hands nobody over; one ending a live send that
    /// leaves sends hands over its connection; one ending the last send does too, after the
    /// entry's `RequestFailed`.
    #[test]
    fn only_a_live_stop_only_send_end_is_handed_over() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2), TestRoutePeer::new(3)];
        req_filters(&ledger, owner, range(0, 1), 2);
        let (x, _, _) = route_one(&ledger, &peers[..1]);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([x]));
        let _ = ledger.response(x, &filter_reply(1));
        assert!(ledger.take_incompletes().is_empty(), "a reply on a timed-out orphan");

        let (y, _, _) = route_one(&ledger, &peers[1..2]);
        let _ = ledger.response(y, &filter_reply(1));
        assert_eq!(ledger.take_incompletes(), [(owner, y)]);
        assert!(ledger.take_failures(owner).is_empty());

        let (z, _, _) = route_one(&ledger, &peers[2..]);
        ledger.credits.state.lock().order.clear();
        let _ = ledger.response(z, &filter_reply(1));
        assert_eq!(ledger.take_failures(owner).len(), 1);
        assert_eq!(ledger.take_incompletes(), [(owner, z)]);
        assert_eq!(ledger.credits.state.lock().order, ["failed", "incomplete"]);
    }

    /// Plays the BL-1150 replan on connection A: the cancelled batch (2..3) waits behind an
    /// overdue reader, its orphan expires silently, and the replan (0..3) with the same stop
    /// goes to A. Returns A and the replan.
    fn replan_after_a_silent_expiry(
        ledger: &TestLedger,
        clock: &ManualClock,
        owner: SubId,
        peers: &[TestRoutePeer],
    ) -> (PeerId, RequestId) {
        let k = req_filters(ledger, owner, range(2, 3), 2);
        let (a, _, _) = route_one(ledger, peers);
        ledger.reader_waits(a, true);
        assert!(ledger.cancel(k));
        clock.advance(wait_ceiling(TIMEOUT) + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "the cancelled orphan expires silently");
        ledger.reader_waits(a, false);
        let r2 = req_filters(ledger, owner, range(0, 3), 4);
        assert_eq!(route_one(ledger, peers).0, a);
        (a, r2)
    }

    /// BL-1150: A's honest late reply to the cancelled batch lands on the replan and its stop
    /// frame ends the replan short. The replan is sent again, and nobody is handed over.
    #[test]
    fn a_late_reply_to_a_cancelled_batch_after_a_silent_expiry_reports_nobody() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1)];
        let (a, _) = replan_after_a_silent_expiry(&ledger, &clock, owner, &peers);
        assert!(tag_of(&ledger, a, &filter_reply(2)).is_some());
        assert!(tag_of(&ledger, a, &filter_reply(3)).is_some());
        assert!(ledger.take_incompletes().is_empty(), "honest A was handed over");
        assert!(ledger.take_failures(owner).is_empty());
        assert_eq!(route_one(&ledger, &peers).2, NetworkMessage::GetCFilters(range(0, 3)));
    }

    /// Once a send on the marked connection completes, a short stop-only reply on it is
    /// handed over again.
    #[test]
    fn a_completed_filters_send_clears_the_silent_expiry_mark() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1)];
        let (a, r2) = replan_after_a_silent_expiry(&ledger, &clock, owner, &peers);
        for height in [2, 3] {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.take_incompletes().is_empty());
        assert_eq!(route_one(&ledger, &peers).0, a);
        for height in 0..4 {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.request_answered(r2));

        req_filters(&ledger, owner, range(4, 5), 2);
        assert_eq!(route_one(&ledger, &peers).0, a);
        let _ = ledger.response(a, &filter_reply(5));
        assert_eq!(ledger.take_incompletes(), [(owner, a)], "the mark outlived a completed send");
    }

    /// The mark is per connection: a short stop-only reply on unmarked B is still handed
    /// over while marked A's is not.
    #[test]
    fn a_short_reply_on_an_unmarked_connection_is_still_handed_over() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (a, _) = replan_after_a_silent_expiry(&ledger, &clock, owner, &peers[..1]);
        req_filters(&ledger, owner, range(4, 5), 2);
        let (b, _, _) = route_one(&ledger, &peers[1..]);
        assert_eq!(b, peers[1].id());
        let _ = ledger.response(b, &filter_reply(5));
        assert_eq!(ledger.take_incompletes(), [(owner, b)], "unmarked B was not handed over");
        for height in [2, 3] {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.take_incompletes().is_empty(), "marked A was handed over");
    }

    /// BL-1150's second path, by the third-send route: the third send of a batch times out on
    /// A, blaming nobody, and its timed-out orphan expires silently. A replan with the same
    /// stop then goes to A and A's late reply to the third send ends it short; nobody is
    /// handed over.
    #[test]
    fn a_late_reply_after_a_timed_out_orphan_expires_reports_nobody() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2), TestRoutePeer::new(3)];
        req_filters(&ledger, owner, range(2, 3), 2);
        let mut blamed = Vec::new();
        for peer in &peers {
            let (on, _, _) = route_one(&ledger, std::slice::from_ref(peer));
            clock.advance(TIMEOUT + Duration::from_secs(1));
            blamed.push(culprits(&ledger).contains(&on));
        }
        assert_eq!(blamed, [true, true, false], "the third send's timeout blames nobody");
        assert_eq!(ledger.take_failures(owner).len(), 1);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "the timed-out orphan expires silently");

        req_filters(&ledger, owner, range(0, 3), 4);
        let (a, _, _) = route_one(&ledger, &peers[2..]);
        assert_eq!(a, peers[2].id());
        for height in [2, 3] {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.take_incompletes().is_empty(), "honest A was handed over");
        assert!(ledger.take_failures(owner).is_empty());
    }

    /// BL-1150's second path, by the overdue-wait route: a live send on A times out during an
    /// overdue reader wait, blaming nobody, and its orphan expires while the wait is still
    /// overdue. After a cancel and a replan with the same stop, A's late reply ends the replan
    /// short; nobody is handed over.
    #[test]
    fn a_late_reply_after_an_overdue_send_times_out_and_expires_reports_nobody() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1)];
        let k = req_filters(&ledger, owner, range(2, 3), 2);
        let (a, _, _) = route_one(&ledger, &peers);
        ledger.reader_waits(a, true);
        clock.advance(wait_ceiling(TIMEOUT) + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "the overdue send times out silently");
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "the timed-out orphan expires silently");
        let _ = ledger.cancel(k);
        ledger.reader_waits(a, false);
        req_filters(&ledger, owner, range(0, 3), 4);
        assert_eq!(route_one(&ledger, &peers).0, a);
        for height in [2, 3] {
            let _ = ledger.response(a, &filter_reply(height));
        }
        assert!(ledger.take_incompletes().is_empty(), "honest A was handed over");
    }

    #[test]
    fn a_timed_out_filter_stream_absorbs_its_late_tail() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let first = req_filters(&ledger, SubId::for_test(1), range(0, 1), 2);
        let second = req_filters(&ledger, SubId::for_test(1), range(2, 3), 2);
        let routes = ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        let ((peer, timed_out, msg), (_, later, _)) = (&routes[0], &routes[1]);
        assert_eq!(msg, &NetworkMessage::GetCFilters(range(0, 1)));
        assert!(send(&ledger, *peer, *timed_out));
        assert_eq!(hit(&ledger, *peer, &filter_reply(0)), Some((first, *timed_out)));
        clock.advance(Duration::from_secs(5));
        assert!(send(&ledger, *peer, *later));
        clock.advance(Duration::from_secs(6));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]));
        let late = tag_of(&ledger, *peer, &filter_reply(1)).unwrap();
        assert_eq!((late.attempt, late.last, late.late), (*timed_out, false, true));
        assert_eq!(hit(&ledger, *peer, &filter_reply(2)), Some((second, *later)));
        assert_eq!(
            tag_of(&ledger, *peer, &filter_reply(3)),
            Some(Tag {
                id: second,
                attempt: *later,
                member: RequestKey::CFilters(2),
                last: true,
                late: false,
            }),
            "the later range counts only its own filters"
        );
    }

    /// M21 on the ledger. K moves from A, whose reader waited past the ceiling, to B. A's
    /// late K filters land on K's orphan, not on R2 sent to A after the wait, so R2 and B's
    /// K each complete on their own filters and nobody is blamed.
    #[test]
    fn late_filters_of_a_moved_range_count_for_neither_send() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let k = req_filters(&ledger, owner, range(0, 1), 2);
        let (a, k_on_a, _) = route_one(&ledger, &peers[..1]);
        ledger.reader_waits(a, true);
        clock.advance(wait_ceiling(TIMEOUT) + Duration::from_secs(1));
        assert_eq!(ledger.expire(), Expired::default(), "an overdue wait blames nobody");
        let (b, k_on_b, msg) = route_one(&ledger, &peers);
        assert_eq!((b, msg), (peers[1].id(), NetworkMessage::GetCFilters(range(0, 1))));
        ledger.reader_waits(a, false);
        let orphan_ends = clock.steady() + TIMEOUT;
        assert_eq!(ledger.deadline_horizon(a), Horizon::At(orphan_ends), "K's orphan ends on time");
        let r2 = req_filters(&ledger, owner, range(2, 3), 2);
        let (_, r2_on_a, _) = route_one(&ledger, &peers[..1]);

        for n in [0, 1] {
            let late = tag_of(&ledger, a, &filter_reply(n)).unwrap();
            assert_eq!((late.attempt, late.last, late.late), (k_on_a, false, true), "K {n}");
        }
        assert_eq!(hit(&ledger, a, &filter_reply(2)), Some((r2, r2_on_a)));
        let tag = tag_of(&ledger, a, &filter_reply(3)).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (r2, r2_on_a, true));
        assert_eq!(hit(&ledger, b, &filter_reply(0)), Some((k, k_on_b)));
        let tag = tag_of(&ledger, b, &filter_reply(1)).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (k, k_on_b, true));

        clock.advance(wait_ceiling(TIMEOUT) * 4);
        assert_eq!(ledger.expire(), Expired::default());
        assert!(ledger.take_failures(owner).is_empty());
        assert!(ledger.request_answered(k) && ledger.request_answered(r2));
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_timeout_orphan_expires_silently_and_a_cancel_orphan_does_not() {
        for kind in [get_headers(1), NetworkMessage::GetCFilters(range(0, 1))] {
            let (ledger, clock) = pure_ledger();
            let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2), TestRoutePeer::new(3)];
            let admit = || match &kind {
                NetworkMessage::GetCFilters(range) => {
                    req_filters(&ledger, SubId::for_test(1), range.clone(), 2)
                }
                msg => req(&ledger, SubId::for_test(1), 0, msg.clone(), Priority::Headers),
            };
            let id = admit();
            let mut sent_on = Vec::new();
            for n in 0..3 {
                sent_on.push(route_one(&ledger, &peers).0);
                clock.advance(TIMEOUT + Duration::from_secs(1));
                let expired = ledger.expire();
                assert!(expired.unanswered.is_empty(), "{kind:?}: send {n}");
                assert_eq!(expired.culprits.len(), usize::from(n < 2), "{kind:?}: send {n}");
            }
            assert_eq!(ledger.take_failures(SubId::for_test(1)).len(), 1);
            clock.advance(TIMEOUT + Duration::from_secs(1));
            assert_eq!(
                ledger.expire(),
                Expired::default(),
                "{kind:?}: no orphan of a timeout is unanswered, the third send's included"
            );
            for peer in &sent_on {
                assert_eq!(ledger.deadline_horizon(*peer), Horizon::None, "{kind:?}: released");
            }
            let id2 = admit();
            assert_ne!(id, id2);
            let (peer, _, _) = route_one(&ledger, &peers);
            ledger.cancel(id2);
            clock.advance(TIMEOUT + Duration::from_secs(1));
            assert_eq!(
                ledger.expire().unanswered,
                HashSet::from([peer]),
                "{kind:?}: a cancel orphan keeps the rule"
            );
        }
    }

    #[test]
    fn a_skipped_range_expires_on_time_while_later_filters_arrive() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let skipped = req_filters(&ledger, SubId::for_test(1), range(0, 1), 2);
        let (peer, _, _) = route_one(&ledger, &peers);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([peer]));
        assert!(ledger.cancel(skipped), "the owner gives up; the orphan stays");
        for n in [2, 3] {
            clock.advance(Duration::from_secs(4));
            assert!(
                is_late(&ledger, peer, &filter_reply(n)),
                "the orphan absorbs a later range's filter {n}"
            );
        }
        clock.advance(Duration::from_secs(3));
        assert_eq!(ledger.expire(), Expired::default(), "the orphan expired at its deadline");
        let later = req_filters(&ledger, SubId::for_test(1), range(2, 3), 2);
        let (_, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &filter_reply(2)), Some((later, attempt)));
        assert!(tag_of(&ledger, peer, &filter_reply(3)).unwrap().last, "the later range completes");
    }

    #[test]
    fn a_range_pipelined_behind_a_flowing_stream_does_not_expire() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let first = req_filters(&ledger, SubId::for_test(1), range(0, 6), 7);
        let second = req_filters(&ledger, SubId::for_test(1), range(7, 8), 2);
        let routes = ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        let ((peer, streaming, _), (_, behind, _)) = (&routes[0], &routes[1]);
        for n in 0..7 {
            clock.advance(Duration::from_secs(5));
            assert!(culprits(&ledger).is_empty(), "the queued range is alive at filter {n}");
            assert_eq!(hit(&ledger, *peer, &filter_reply(n)), Some((first, *streaming)));
        }
        clock.advance(Duration::from_secs(5));
        assert!(culprits(&ledger).is_empty());
        assert_eq!(hit(&ledger, *peer, &filter_reply(7)), Some((second, *behind)));
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]), "a silent peer still expires");
    }

    #[test]
    fn a_block_batch_still_receiving_blocks_does_not_expire() {
        let (ledger, clock) = pure_ledger();
        let (blocks, msg) = dummy_blocks(MAX_MEMBERS as u32);
        let id = req(&ledger, SubId::for_test(1), 0, msg, Priority::Blocks);
        req(&ledger, SubId::for_test(1), 1, get_headers(1), Priority::Headers);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let routes = ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        assert_ne!(routes[0].0, routes[1].0);
        send_all(&ledger, &routes);
        let batch = routes.iter().find(|r| matches!(r.2, NetworkMessage::GetData(_))).unwrap();
        let silent = routes.iter().find(|r| matches!(r.2, NetworkMessage::GetHeaders(_))).unwrap();
        for (n, block) in blocks.iter().enumerate() {
            clock.advance(Duration::from_secs(5));
            let culprits = culprits(&ledger);
            assert!(!culprits.contains(&batch.0), "the batch is alive at block {n}");
            if n == 2 {
                assert_eq!(
                    culprits,
                    HashSet::from([silent.0]),
                    "another peer's answers do not count"
                );
            }
            let tag = tag_of(&ledger, batch.0, &NetworkMessage::Block(block.clone())).unwrap();
            assert_eq!((tag.id, tag.attempt, tag.last), (id, batch.1, n + 1 == blocks.len()));
        }
    }

    #[test]
    fn the_lowest_block_is_not_hedged_while_its_peer_delivers_other_answers() {
        let (ledger, clock) = pure_ledger();
        let (blocks, msg) = dummy_blocks(3);
        let lowest = NetworkMessage::GetData(vec![block(90)]);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        req(&ledger, SubId::for_test(1), 1, msg, Priority::Blocks);
        let (peer, ..) = route_one(&ledger, &peers[..1]);
        req(&ledger, SubId::for_test(1), 0, lowest.clone(), Priority::Blocks);
        assert_eq!(route_one(&ledger, &peers[..1]).0, peer);
        for block in &blocks {
            clock.advance(HEDGE_AFTER);
            assert!(ledger.response(peer, &NetworkMessage::Block(block.clone())).is_some());
            assert!(
                ledger.hedge(&peers, &ResponseCosts::new()).is_empty(),
                "the peer is delivering"
            );
        }
        clock.advance(HEDGE_AFTER);
        let (hedged_on, _, msg) =
            ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        assert_eq!((hedged_on, msg), (peers[1].id(), lowest), "a stalled peer is hedged");
    }

    /// The lowest block on the wire is hedged first, once its peer stopped delivering. Later
    /// stalled blocks wait for it, the next-lowest goes once it arrives, and with no other
    /// peer listed nothing is hedged.
    #[test]
    fn hedge_asks_another_peer_only_for_the_lowest_stalled_block() {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (slow, idle) = (&peers[..1], peers[1].id());
        let blocks: Vec<Block> = (10..=12).map(|n| Block::dummy(n, vec![])).collect();
        let get_block = |n: u32| {
            let hash = blocks[(n - 10) as usize].block_hash();
            NetworkMessage::GetData(vec![Inventory::Block(hash)])
        };
        let arrives = |peer, n: u32| {
            let reply = NetworkMessage::Block(blocks[(n - 10) as usize].clone());
            assert!(ledger.response(peer, &reply).is_some(), "block {n}");
        };

        for n in [11, 12] {
            req(&ledger, owner, n, get_block(n), Priority::Blocks);
        }
        let routes = ledger.route(slow, &costs);
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        clock.advance(HEDGE_AFTER);
        req(&ledger, owner, 10, get_block(10), Priority::Blocks);
        let routes = ledger.route(slow, &costs);
        assert_eq!(routes.len(), 1);
        send_all(&ledger, &routes);
        assert!(
            ledger.hedge(&peers, &costs).is_empty(),
            "the lowest block has not waited long enough"
        );

        clock.advance(HEDGE_AFTER / 2);
        arrives(slow[0].id(), 11);
        clock.advance(HEDGE_AFTER / 2);
        assert!(ledger.hedge(&peers, &costs).is_empty(), "the slow peer is still delivering");

        clock.advance(HEDGE_AFTER / 2);
        let (on, _, msg) = hedge_one(&ledger, &peers).expect("the lowest stalled block");
        assert_eq!((on, msg), (idle, get_block(10)));
        assert!(ledger.hedge(&peers, &costs).is_empty(), "later blocks wait for the lowest");

        arrives(idle, 10);
        assert!(ledger.hedge(slow, &costs).is_empty(), "no other peer to ask");
        let (on, _, msg) = hedge_one(&ledger, &peers).expect("the next-lowest stalled block");
        assert_eq!((on, msg), (idle, get_block(12)));
    }

    #[test]
    fn late_primary_filters_interleaved_with_live_retry() {
        let (ledger, clock) = pure_ledger();
        let id = req_filters(&ledger, SubId::for_test(1), range(0, 2), 3);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (primary, sent, _) = route_one(&ledger, &peers[..1]);
        hit(&ledger, primary, &filter_reply(0));
        clock.advance(Duration::from_secs(11));
        culprits(&ledger);
        let (retry_peer, retry, _) = route_one(&ledger, &peers[1..]);
        for n in 0..3 {
            // The primary goes on after the filter it has sent, then sends one more than it owes.
            let late = tag_of(&ledger, primary, &filter_reply([1, 1, 2][n as usize]));
            let late = late.map(|late| (late.attempt, late.last, late.late));
            assert_eq!(late, (n < 2).then_some((sent, false, true)), "late filter {n}");
            let tag = tag_of(&ledger, retry_peer, &filter_reply(n)).unwrap();
            assert_eq!((tag.id, tag.attempt, tag.last), (id, retry, n == 2));
        }
    }

    #[test]
    fn partial_range_then_disconnect() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req_filters(&ledger, owner, range(0, 1), 2);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (primary, _, _) = route_one(&ledger, &peers[..1]);
        hit(&ledger, primary, &filter_reply(0));
        ledger.disconnected(primary);
        let (retry_peer, retry, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, retry_peer, &filter_reply(0)), Some((id, retry)));
        assert!(tag_of(&ledger, retry_peer, &filter_reply(1)).unwrap().last);
        assert!(ledger.take_failures(owner).is_empty());
        assert!(ledger.request_answered(id));
        assert!(ledger.is_empty());
    }

    #[test]
    fn members_resolve_one_by_one_and_a_retry_names_only_the_pending_ones() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let blocks: Vec<_> = (1..=3).map(|n| Block::dummy(n, vec![])).collect();
        let inv: Vec<_> = blocks.iter().map(|b| Inventory::Block(b.block_hash())).collect();
        let id = req(&ledger, owner, 0, NetworkMessage::GetData(inv.clone()), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (peer, attempt, _) = route_one(&ledger, &peers[..1]);
        let tag = tag_of(&ledger, peer, &NetworkMessage::Block(blocks[1].clone())).unwrap();
        assert_eq!(
            tag,
            Tag {
                id,
                attempt,
                member: RequestKey::Block(blocks[1].block_hash()),
                last: false,
                late: false,
            }
        );
        ledger.disconnected(peer);
        let (other, retry, msg) = route_one(&ledger, &peers);
        assert_eq!(msg, NetworkMessage::GetData(vec![inv[0], inv[2]]));
        assert!(!tag_of(&ledger, other, &NetworkMessage::Block(blocks[0].clone())).unwrap().last);
        assert_eq!(hit(&ledger, other, &NetworkMessage::Block(blocks[1].clone())), None);
        let tag = tag_of(&ledger, other, &NetworkMessage::Block(blocks[2].clone())).unwrap();
        assert_eq!((tag.attempt, tag.last), (retry, true));
    }

    #[test]
    fn request_answered_releases_only_arrived_members() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let first = Block::dummy(1, vec![]);
        let second = Block::dummy(2, vec![]);
        let both = NetworkMessage::GetData(vec![
            Inventory::Block(first.block_hash()),
            Inventory::Block(second.block_hash()),
        ]);
        let id = req(&ledger, owner, 0, both, Priority::Blocks);
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, _) = route_one(&ledger, &peers);
        hit(&ledger, peer, &NetworkMessage::Block(first.clone()));
        assert!(ledger.request_answered(id));
        let only_first = NetworkMessage::GetData(vec![Inventory::Block(first.block_hash())]);
        let only_second = NetworkMessage::GetData(vec![Inventory::Block(second.block_hash())]);
        assert_ne!(req(&ledger, owner, 0, only_first, Priority::Blocks), id);
        assert_eq!(req(&ledger, owner, 0, only_second, Priority::Blocks), id);
        assert_eq!(ledger.len(), 2);
        let tag = tag_of(&ledger, peer, &NetworkMessage::Block(second)).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (id, attempt, true));
        assert_eq!(ledger.len(), 1, "an answered request leaves with its last member");
    }

    #[test]
    fn a_member_refused_by_two_connections_fails_and_the_failure_lists_both_sets() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let found = Block::dummy(1, vec![]);
        let id = req(
            &ledger,
            owner,
            0,
            NetworkMessage::GetData(vec![Inventory::Block(found.block_hash()), block(9)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers);
        hit(&ledger, first, &NetworkMessage::Block(found.clone()));
        ledger.not_found(first, &[block(9)]);
        assert!(ledger.take_failures(owner).is_empty());
        let (second, _, msg) = route_one(&ledger, &peers);
        assert_ne!(first, second, "never the connection that said notfound");
        assert_eq!(msg, NetworkMessage::GetData(vec![block(9)]));
        ledger.not_found(second, &[block(9)]);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Block(BlockHash::dummy(9)), FailReason::NotFound)],
                arrived: vec![RequestKey::Block(found.block_hash())],
                sends: 2,
                last: FailReason::NotFound
            }]
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn an_arrival_that_ends_a_failed_request_reports_the_failed_members_reason() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let found = Block::dummy(1, vec![]);
        let id = req(
            &ledger,
            owner,
            0,
            NetworkMessage::GetData(vec![Inventory::Block(found.block_hash()), block(9)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (second, _, _) = hedge_one(&ledger, &peers).unwrap();
        ledger.not_found(first, &[block(9)]);
        ledger.not_found(second, &[block(9)]);
        assert!(ledger.take_failures(owner).is_empty(), "a member is still pending");
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert!(tag_of(&ledger, first, &NetworkMessage::Block(found.clone())).unwrap().last);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Block(BlockHash::dummy(9)), FailReason::NotFound)],
                arrived: vec![RequestKey::Block(found.block_hash())],
                sends: 2,
                last: FailReason::NotFound
            }]
        );
    }

    #[test]
    fn a_getdata_is_stored_and_pushed_without_duplicate_invs() {
        let (ledger, _) = pure_ledger();
        let request = NetworkMessage::GetData(vec![block(1), block(2), block(1), block(2)]);
        req(&ledger, SubId::for_test(1), 0, request, Priority::Blocks);
        let (peer, attempt, msg) = reserve_one(&ledger, &[TestRoutePeer::new(1)]);
        let deduplicated = NetworkMessage::GetData(vec![block(1), block(2)]);
        assert_eq!(msg, deduplicated);
        let mut pushed = None;
        let reservation = ledger.attach(attempt, peer, Vec::new()).unwrap();
        reservation.send_if_live(TIMEOUT, |_, msg| pushed = Some(msg.clone()));
        assert_eq!(pushed, Some(deduplicated));
    }

    #[test]
    fn a_request_names_at_most_max_members() {
        let (ledger, _) = pure_ledger();
        let inv = |n: u32| NetworkMessage::GetData((0..n).map(block).collect());
        assert_eq!(
            ledger.request(SubId::for_test(1), 0, inv(MAX_MEMBERS as u32 + 1), Priority::Blocks),
            Err(RequestError::TooManyMembers)
        );
        assert!(ledger.is_empty());
        assert!(ledger
            .request(SubId::for_test(1), 0, inv(MAX_MEMBERS as u32), Priority::Blocks)
            .is_ok());
    }

    #[test]
    fn a_deadline_starts_at_the_send_and_a_filter_refreshes_it() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        req_filters(&ledger, SubId::for_test(1), range(0, 2), 3);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let routes = ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        clock.advance(Duration::from_secs(9));
        send_all(&ledger, &routes);
        clock.advance(Duration::from_secs(9));
        let stream = routes.iter().find(|r| matches!(r.2, NetworkMessage::GetCFilters(_))).unwrap();
        assert!(tag_of(&ledger, stream.0, &filter_reply(0)).is_some());
        assert!(culprits(&ledger).is_empty());
        clock.advance(Duration::from_secs(2));
        let headers = routes.iter().find(|r| matches!(r.2, NetworkMessage::GetHeaders(_))).unwrap();
        assert_eq!(culprits(&ledger), HashSet::from([headers.0]));
        clock.advance(Duration::from_secs(9));
        assert_eq!(culprits(&ledger), HashSet::from([stream.0]));
    }

    #[test]
    fn late_response_after_cancel_is_untagged() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let block = Block::dummy(1, vec![]);
        let request = NetworkMessage::GetData(vec![Inventory::Block(block.block_hash())]);
        let id = req(&ledger, owner, 0, request.clone(), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (peer, attempt, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (other, hedge, _) = hedge_one(&ledger, &peers).unwrap();
        assert!(ledger.cancel(id));
        assert!(!ledger.cancel(id));
        let response = NetworkMessage::Block(block);
        for peer in [peer, other, conn(3, 0)] {
            assert_eq!(hit(&ledger, peer, &response), None);
        }
        assert!(!send(&ledger, peer, attempt));
        assert!(!send(&ledger, other, hedge));
        ledger.unmark_sent(attempt);
        ledger.disconnected(peer);
        clock.advance(Duration::from_secs(60));
        assert_eq!(ledger.expire(), Expired::default());
        assert!(ledger.is_empty());
        assert!(ledger.take_failures(owner).is_empty());
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert_ne!(req(&ledger, owner, 0, request, Priority::Blocks), id);
    }

    #[test]
    fn late_response_after_completion_is_untagged() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req(&ledger, owner, 0, get_headers(1), Priority::Headers);
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, _) = route_one(&ledger, &peers);
        let response = NetworkMessage::Headers(vec![]);
        assert_eq!(hit(&ledger, peer, &response), Some((id, attempt)));
        assert_eq!(hit(&ledger, peer, &response), None);
        ledger.unmark_sent(attempt);
        assert!(ledger.request_answered(id));
        assert_eq!(hit(&ledger, peer, &response), None);
        clock.advance(Duration::from_secs(60));
        assert_eq!(ledger.expire(), Expired::default());
        assert!(ledger.is_empty());
        assert!(ledger.take_failures(owner).is_empty());
    }

    /// The budget's owner lifts its block, which `clear` keeps; a connection's own reasons
    /// go with its slots.
    #[test]
    fn clear_keeps_the_budget_block_until_it_is_lifted() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        ledger.block_all(BlockReason::Budget, clock.steady());
        ledger.block(peers[0].id(), BlockReason::Park, clock.steady());
        ledger.clear();
        assert_eq!(ledger.deadline_horizon(peers[0].id()), Horizon::Blocked);
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        ledger.unblock_all(BlockReason::Budget, clock.steady());
        assert_eq!(ledger.deadline_horizon(peers[0].id()), Horizon::None);
        let (peer, _, _) = route_one(&ledger, &peers);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([peer]), "expire reaches the connection");
    }

    #[test]
    fn cancel_queued_and_clear_remove_every_key_and_pending_write() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let request = NetworkMessage::GetData(vec![block(1), block(2)]);
        let id = req(&ledger, owner, 0, request.clone(), Priority::Blocks);
        assert!(ledger.cancel(id));
        assert!(ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new()).is_empty());
        let fresh = req(&ledger, owner, 0, request, Priority::Blocks);
        assert_ne!(fresh, id);
        let (peer, attempt, _) = reserve_one(&ledger, &[TestRoutePeer::new(1)]);
        ledger.clear();
        assert!(ledger.is_empty());
        assert!(ledger.attach(attempt, peer, Vec::new()).is_none());
        assert!(!ledger.request_answered(fresh));
        let first =
            req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(1)]), Priority::Blocks);
        let second =
            req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(2)]), Priority::Blocks);
        assert_ne!(first, second);
        assert_ne!(fresh, first);
    }

    #[test]
    fn a_response_from_an_ended_send_is_untagged() {
        for retry_first in [false, true] {
            let (ledger, _) = pure_ledger();
            let owner = SubId::for_test(1);
            let block = Block::dummy(1, vec![]);
            let id = req(
                &ledger,
                owner,
                0,
                NetworkMessage::GetData(vec![Inventory::Block(block.block_hash())]),
                Priority::Blocks,
            );
            let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
            let (peer, _, _) = route_one(&ledger, &peers[..1]);
            ledger.disconnected(peer);
            let retry = retry_first.then(|| route_one(&ledger, &peers));
            let response = NetworkMessage::Block(block);
            assert_eq!(hit(&ledger, peer, &response), None);
            let (other, new_attempt, _) = retry.unwrap_or_else(|| route_one(&ledger, &peers));
            assert_eq!(hit(&ledger, other, &response), Some((id, new_attempt)));
            assert!(ledger.take_failures(owner).is_empty());
        }
    }

    #[test]
    fn notfound_reroutes_once() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let request = NetworkMessage::GetData(vec![block(1)]);
        let id = req(&ledger, owner, 0, request, Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2), TestRoutePeer::new(3)];
        let (first, attempt, _) = route_one(&ledger, &peers);
        ledger.not_found(conn(9, 0), &[block(1)]);
        ledger.not_found(first, &[block(2), tx(1)]);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        ledger.not_found(first, &[block(1), block(1)]);
        assert!(ledger.take_failures(owner).is_empty());
        assert!(!send(&ledger, first, attempt));
        let (second, retry, _) = route_one(&ledger, &peers);
        assert_ne!(first, second);
        ledger.not_found(first, &[block(1)]);
        ledger.not_found(second, &[block(1)]);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Block(BlockHash::dummy(1)), FailReason::NotFound)],
                arrived: vec![],
                sends: 2,
                last: FailReason::NotFound
            }]
        );
        ledger.unmark_sent(retry);
        ledger.not_found(second, &[block(1)]);
        assert!(ledger.take_failures(owner).is_empty());
        assert!(ledger.is_empty());
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
    }

    #[test]
    fn a_partial_notfound_settles_only_the_members_it_names() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let blocks: Vec<_> = (1..=4).map(|n| Block::dummy(n, vec![])).collect();
        let id =
            req(&ledger, owner, 0, getdata(&blocks.iter().collect::<Vec<_>>()), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, attempt, _) = route_one(&ledger, &peers);
        let named = |n: usize| Inventory::Block(blocks[n].block_hash());
        ledger.not_found(first, &[named(0), named(1)]);
        assert!(
            ledger.route(&peers, &ResponseCosts::new()).is_empty(),
            "the send stays live while its other members are pending"
        );
        let tag = tag_of(&ledger, first, &NetworkMessage::Block(blocks[2].clone())).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (id, attempt, false));
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        let tag = tag_of(&ledger, first, &NetworkMessage::Block(blocks[3].clone())).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (id, attempt, false));
        let (second, _, msg) = route_one(&ledger, &peers);
        assert_eq!(
            (second, msg),
            (peers[1].id(), NetworkMessage::GetData(vec![named(0), named(1)])),
            "the send ended with its last pending member, and the named ones reroute once"
        );
        assert!(ledger.response(first, &NetworkMessage::Block(blocks[0].clone())).is_none());
        assert!(tag_of(&ledger, second, &NetworkMessage::Block(blocks[0].clone())).is_some());
        assert!(tag_of(&ledger, second, &NetworkMessage::Block(blocks[1].clone())).unwrap().last);
        assert!(ledger.take_failures(owner).is_empty());
    }

    #[test]
    fn a_send_a_notfound_drained_ends_when_its_last_member_arrives_elsewhere() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        let (blocks, msg) = dummy_blocks(2);
        let id = req(&ledger, owner, 0, msg, Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (second, hedge, _) = hedge_one(&ledger, &peers).unwrap();
        ledger.not_found(first, &[Inventory::Block(blocks[1].block_hash())]);
        let tag = tag_of(&ledger, second, &NetworkMessage::Block(blocks[0].clone())).unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (id, hedge, false));
        assert!(
            ledger.response(first, &NetworkMessage::Block(blocks[0].clone())).is_none(),
            "the first send ended once none of its members was pending"
        );
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty(), "the hedge is live");
        assert!(tag_of(&ledger, second, &NetworkMessage::Block(blocks[1].clone())).unwrap().last);
        assert!(ledger.take_failures(owner).is_empty());
    }

    #[test]
    fn a_notfound_naming_every_member_ends_the_send_once() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req(
            &ledger,
            owner,
            0,
            NetworkMessage::GetData(vec![block(1), block(2)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers);
        ledger.not_found(first, &[block(1), block(2), block(1)]);
        let (second, _, msg) = route_one(&ledger, &peers);
        assert_eq!(
            (second, msg),
            (peers[1].id(), NetworkMessage::GetData(vec![block(1), block(2)]))
        );
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        ledger.not_found(second, &[block(2), block(1)]);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![
                    (RequestKey::Block(BlockHash::dummy(1)), FailReason::NotFound),
                    (RequestKey::Block(BlockHash::dummy(2)), FailReason::NotFound)
                ],
                arrived: vec![],
                sends: 2,
                last: FailReason::NotFound
            }],
            "one failure for the whole request"
        );
        assert!(ledger.is_empty());
    }

    #[test]
    fn notfound_waits_for_a_different_connection() {
        let (ledger, _) = pure_ledger();
        req(
            &ledger,
            SubId::for_test(1),
            0,
            NetworkMessage::GetData(vec![block(1)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1)];
        let (peer, _, _) = route_one(&ledger, &peers);
        ledger.not_found(peer, &[block(1)]);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        let replacement = TestRoutePeer {
            id: conn(1, 1),
            ..TestRoutePeer::new(1)
        };
        assert_eq!(route_one(&ledger, &[replacement]).0, conn(1, 1));
    }

    #[test]
    fn notfound_does_not_revive_arrived_or_cancelled_requests() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let block = Block::dummy(1, vec![]);
        let hash = block.block_hash();
        let request = NetworkMessage::GetData(vec![Inventory::Block(hash)]);
        let id = req(&ledger, owner, 0, request.clone(), Priority::Blocks);
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(hit(&ledger, peer, &NetworkMessage::Block(block)), Some((id, attempt)));
        ledger.not_found(peer, &[Inventory::Block(hash)]);
        assert!(ledger.route(&peers, &ResponseCosts::new()).is_empty());
        assert!(ledger.take_failures(owner).is_empty());
        ledger.cancel(id);
        ledger.not_found(peer, &[Inventory::Block(hash)]);
        assert!(ledger.is_empty());
        assert_ne!(req(&ledger, owner, 0, request, Priority::Blocks), id);
    }

    #[test]
    fn hedge_respects_pending_write_capacity() {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        req(
            &ledger,
            SubId::for_test(1),
            1,
            NetworkMessage::GetData(vec![block(1)]),
            Priority::Blocks,
        );
        let mut peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        route_one(&ledger, &peers[..1]);
        req(
            &ledger,
            SubId::for_test(1),
            2,
            NetworkMessage::GetData(vec![block(2)]),
            Priority::Blocks,
        );
        peers[1].cap = costs.cost(&NetworkMessage::GetData(vec![block(2)]));
        reserve_one(&ledger, &peers[1..]);
        clock.advance(HEDGE_AFTER);
        assert!(ledger.hedge(&peers, &costs).is_empty());
    }

    #[test]
    fn a_reserved_primary_is_not_hedged() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        req(
            &ledger,
            SubId::for_test(1),
            1,
            NetworkMessage::GetData(vec![block(1)]),
            Priority::Blocks,
        );
        let (peer, attempt, _) = reserve_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER * 2);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty(), "the primary is unsent");
        assert!(send(&ledger, peer, attempt));
        clock.advance(HEDGE_AFTER);
        assert!(hedge_one(&ledger, &peers).is_some(), "a sent primary stalls");
    }

    #[test]
    fn a_notfound_reroute_can_retry_timeouts_on_its_remaining_connection() {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let id = req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(1)]), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers);
        ledger.not_found(first, &[block(1)]);
        let (second, attempt, _) = route_one(&ledger, &peers);
        assert_ne!(first, second);
        ledger.unmark_sent(attempt);
        let (third, attempt, _) = route_one(&ledger, &peers);
        assert_eq!(second, third);
        ledger.unmark_sent(attempt);
        assert_eq!(
            ledger.take_failures(owner),
            vec![RequestFailed {
                id,
                failed: vec![(RequestKey::Block(BlockHash::dummy(1)), FailReason::WriteFailed)],
                arrived: vec![],
                sends: 3,
                last: FailReason::WriteFailed
            }]
        );
    }

    #[test]
    fn two_notfound_responses_to_a_hedged_request_are_terminal() {
        let (ledger, clock) = pure_ledger();
        let owner = SubId::for_test(1);
        req(&ledger, owner, 0, NetworkMessage::GetData(vec![block(1)]), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (first, _, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (second, _, _) = hedge_one(&ledger, &peers).unwrap();
        ledger.not_found(first, &[block(1)]);
        ledger.not_found(second, &[block(1)]);
        let failures = ledger.take_failures(owner);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].last, FailReason::NotFound);
        assert!(ledger.is_empty());
    }

    #[test]
    fn a_failed_hedge_is_not_replaced_and_no_hedge_exceeds_the_cap() {
        let (ledger, clock) = pure_ledger();
        req(
            &ledger,
            SubId::for_test(1),
            0,
            NetworkMessage::GetData(vec![block(1)]),
            Priority::Blocks,
        );
        req(
            &ledger,
            SubId::for_test(1),
            1,
            NetworkMessage::GetData(vec![block(2)]),
            Priority::Blocks,
        );
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2), TestRoutePeer::new(3)];
        let routes = ledger.route(&peers[..1], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        clock.advance(HEDGE_AFTER);
        let (hedge, _, msg) =
            ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        assert_eq!(msg, NetworkMessage::GetData(vec![block(1)]));
        ledger.disconnected(hedge);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
        ledger.unmark_sent(routes[0].1);
        route_one(&ledger, &peers);
        clock.advance(HEDGE_AFTER);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty(), "three sends were made");
    }

    /// A ledger with one cost ledger per connection, counting how often each charge record
    /// is settled or released and recording every pushed message.
    struct Rig {
        ledger: TestLedger,
        clock: ManualClock,
        books: RefCell<HashMap<PeerId, Arc<CostLedger>>>,
        charged: RefCell<Vec<(PeerId, ChargeId)>>,
        seen: RefCell<HashMap<(PeerId, ChargeId), u32>>,
        pushed: RefCell<Vec<(PeerId, NetworkMessage)>>,
    }

    impl Rig {
        fn new() -> Self {
            let (ledger, clock) = pure_ledger();
            Self {
                ledger,
                clock,
                books: RefCell::default(),
                charged: RefCell::default(),
                seen: RefCell::default(),
                pushed: RefCell::default(),
            }
        }

        fn book(&self, peer: PeerId) -> Arc<CostLedger> {
            self.books
                .borrow_mut()
                .entry(peer)
                .or_insert_with(|| Arc::new(CostLedger::new(Arc::new(ResponseCosts::new()))))
                .clone()
        }

        fn in_flight(&self, peer: PeerId) -> u64 {
            self.book(peer).in_flight_bytes()
        }

        /// Admits `msg`; a `getcfilters` declares two filters.
        fn request(&self, msg: NetworkMessage) -> RequestId {
            if let NetworkMessage::GetCFilters(range) = msg {
                return req_filters(&self.ledger, SubId::for_test(1), range, 2);
            }
            let class = classify(&msg);
            req(&self.ledger, SubId::for_test(1), 0, msg, class)
        }

        fn reserve_on(&self, n: u8) -> (PeerId, AttemptId, NetworkMessage) {
            reserve_one(&self.ledger, &[TestRoutePeer::new(n)])
        }

        fn charge(&self, peer: PeerId, msg: &NetworkMessage) -> Vec<(RequestKey, ChargeId)> {
            let charges = self.book(peer).charge_tracked(msg);
            self.charged.borrow_mut().extend(charges.iter().map(|(_, id)| (peer, *id)));
            charges
        }

        fn send(&self, route: &(PeerId, AttemptId, NetworkMessage)) -> SendOutcome {
            self.send_with(route, |_| {}, |_| {})
        }

        /// Charges, attaches and pushes a reserved send, running `after_charge` and
        /// `after_attach` at those points of the router's send order.
        fn send_with(
            &self,
            (peer, attempt, msg): &(PeerId, AttemptId, NetworkMessage),
            after_charge: impl FnOnce(&Rig),
            after_attach: impl FnOnce(&Rig),
        ) -> SendOutcome {
            let charges = self.charge(*peer, msg);
            after_charge(self);
            let reservation = self.ledger.attach(*attempt, *peer, charges);
            self.drain();
            let Some(reservation) = reservation else {
                return SendOutcome::NotLive;
            };
            after_attach(self);
            let outcome = reservation.send_if_live(TIMEOUT, |_, msg| {
                self.pushed.borrow_mut().push((*peer, msg.clone()));
            });
            self.drain();
            outcome
        }

        fn count(&self, peer: PeerId, id: ChargeId) {
            *self.seen.borrow_mut().entry((peer, id)).or_default() += 1;
        }

        fn deliver(&self, peer: PeerId, msg: &NetworkMessage) -> Option<Matched> {
            let matched = self.ledger.response(peer, msg);
            let book = self.book(peer);
            match &matched {
                Some(m) => {
                    if let Some(id) = m.accrue {
                        book.add_bytes(id, 10);
                    }
                    if let Some(id) = m.settle {
                        self.count(peer, id);
                        book.settle_id(id, 10);
                    }
                }
                None => book.settle_untracked(msg, 10),
            }
            self.drain();
            matched
        }

        fn not_found(&self, peer: PeerId, inv: &[Inventory]) {
            for id in self.ledger.not_found(peer, inv) {
                self.count(peer, id);
                self.book(peer).settle_id(id, 0);
            }
            self.drain();
        }

        fn drain(&self) {
            for (peer, id) in self.ledger.take_released() {
                self.count(peer, id);
                self.book(peer).release_ids(&[id]);
            }
        }

        /// Every record charged so far was settled or released exactly once.
        fn assert_once(&self) {
            let seen = self.seen.borrow();
            for key in self.charged.borrow().iter() {
                assert_eq!(seen.get(key), Some(&1), "record {key:?}");
            }
            assert_eq!(seen.len(), self.charged.borrow().len());
        }

        fn pushed_to(&self, peer: PeerId) -> Vec<NetworkMessage> {
            self.pushed
                .borrow()
                .iter()
                .filter(|(p, _)| *p == peer)
                .map(|(_, m)| m.clone())
                .collect()
        }
    }

    fn dummy_blocks(n: u32) -> (Vec<Block>, NetworkMessage) {
        let blocks: Vec<_> = (1..=n).map(|h| Block::dummy(h, vec![])).collect();
        let inv = blocks.iter().map(|b| Inventory::Block(b.block_hash())).collect();
        (blocks, NetworkMessage::GetData(inv))
    }

    fn getdata(blocks: &[&Block]) -> NetworkMessage {
        NetworkMessage::GetData(blocks.iter().map(|b| Inventory::Block(b.block_hash())).collect())
    }

    /// An untracked request charged on `peer`, which no ledger step may touch.
    fn charge_other(rig: &Rig, peer: PeerId) -> u64 {
        rig.book(peer).charge_untracked(&NetworkMessage::GetData(vec![tx(5)]));
        rig.in_flight(peer)
    }

    /// Sends a block request on connection 2 and reserves its hedge on connection 1.
    fn primary_and_reserved_hedge(
        rig: &Rig,
        msg: NetworkMessage,
    ) -> [(PeerId, AttemptId, NetworkMessage); 2] {
        rig.request(msg);
        let primary = rig.reserve_on(2);
        assert_eq!(rig.send(&primary), SendOutcome::Sent);
        rig.clock.advance(HEDGE_AFTER);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let hedge = rig.ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        assert_eq!(hedge.0, conn(1, 0));
        [primary, hedge]
    }

    #[test]
    fn a_key_is_never_routed_to_a_connection_holding_it() {
        let rig = Rig::new();
        let id = rig.request(get_headers(1));
        let first = rig.reserve_on(1);
        rig.send(&first);
        assert!(rig.ledger.cancel(id));
        rig.request(get_headers(1));
        assert!(rig.ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new()).is_empty());
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        assert_eq!(reserve_one(&rig.ledger, &peers).0, conn(2, 0));
    }

    #[test]
    fn partial_batch_then_disconnect() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        rig.request(msg);
        let route = rig.reserve_on(1);
        let other = charge_other(&rig, route.0);
        rig.send(&route);
        assert!(rig
            .deliver(route.0, &NetworkMessage::Block(blocks[0].clone()))
            .unwrap()
            .tag
            .is_some());
        rig.ledger.disconnected(route.0);
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), other, "only the remaining record is released");
    }

    #[test]
    fn partial_batch_then_cancel_then_orphan_expiry() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        let id = rig.request(msg);
        let route = rig.reserve_on(1);
        let other = charge_other(&rig, route.0);
        rig.send(&route);
        rig.deliver(route.0, &NetworkMessage::Block(blocks[0].clone()));
        assert!(rig.ledger.cancel(id));
        rig.drain();
        assert!(rig.in_flight(route.0) > other, "the orphan keeps its record until it resolves");
        rig.clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(
            rig.ledger.expire(),
            Expired {
                culprits: HashSet::new(),
                unanswered: HashSet::from([route.0]),
                since: HashMap::from([(
                    route.0,
                    rig.clock.steady() - TIMEOUT - Duration::from_secs(1)
                )]),
            }
        );
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), other);
    }

    #[test]
    fn attach_after_disconnect_releases_ids() {
        let rig = Rig::new();
        rig.request(get_headers(1));
        let route = rig.reserve_on(1);
        let other = charge_other(&rig, route.0);
        let outcome = rig.send_with(&route, |rig| _ = rig.ledger.disconnected(route.0), |_| {});
        assert_eq!(outcome, SendOutcome::NotLive);
        assert!(rig.pushed_to(route.0).is_empty());
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), other);
    }

    #[test]
    fn send_if_live_after_resolution_is_not_live() {
        let rig = Rig::new();
        rig.request(get_headers(1));
        let route = rig.reserve_on(1);
        let outcome = rig.send_with(&route, |_| {}, |rig| _ = rig.ledger.disconnected(route.0));
        assert_eq!(outcome, SendOutcome::NotLive);
        assert!(rig.pushed_to(route.0).is_empty());
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), 0);
    }

    #[test]
    fn unreserve_after_disconnect_is_noop() {
        let rig = Rig::new();
        rig.request(get_headers(1));
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, msg) = reserve_one(&rig.ledger, &peers);
        let reservation = rig.ledger.attach(attempt, peer, rig.charge(peer, &msg)).unwrap();
        rig.ledger.disconnected(peer);
        reservation.unreserve();
        rig.drain();
        rig.assert_once();
        for _ in 0..2 {
            let (_, attempt, _) = route_one(&rig.ledger, &peers);
            rig.ledger.unmark_sent(attempt);
        }
        assert_eq!(
            rig.ledger.take_failures(SubId::for_test(1))[0].sends,
            3,
            "the disconnected send counts"
        );
    }

    #[test]
    fn unreserve_releases_attached_ids() {
        let rig = Rig::new();
        rig.request(get_headers(1));
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, msg) = reserve_one(&rig.ledger, &peers);
        let other = charge_other(&rig, peer);
        let reservation = rig.ledger.attach(attempt, peer, rig.charge(peer, &msg)).unwrap();
        reservation.unreserve();
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(peer), other);
        for _ in 0..3 {
            let (_, attempt, _) = route_one(&rig.ledger, &peers);
            rig.ledger.unmark_sent(attempt);
        }
        assert_eq!(
            rig.ledger.take_failures(SubId::for_test(1))[0].sends,
            3,
            "the withdrawn send did not count"
        );
    }

    #[test]
    fn dropped_reservation_unreserves() {
        let rig = Rig::new();
        let id = rig.request(get_headers(1));
        let peers = [TestRoutePeer::new(1)];
        let (peer, attempt, msg) = reserve_one(&rig.ledger, &peers);
        drop(rig.ledger.attach(attempt, peer, rig.charge(peer, &msg)));
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(peer), 0);
        let (_, retry, _) = route_one(&rig.ledger, &peers);
        assert_ne!(retry, attempt, "the request was queued again");
        assert_eq!(hit(&rig.ledger, peer, &NetworkMessage::Headers(vec![])), Some((id, retry)));

        let rig = Rig::new();
        rig.request(get_headers(1));
        let (peer, attempt, msg) = reserve_one(&rig.ledger, &peers);
        drop(rig.ledger.attach(attempt, peer, rig.charge(peer, &msg)));
        for _ in 0..3 {
            let (_, attempt, _) = route_one(&rig.ledger, &peers);
            rig.ledger.unmark_sent(attempt);
        }
        assert_eq!(
            rig.ledger.take_failures(SubId::for_test(1))[0].sends,
            3,
            "the dropped send did not count"
        );
    }

    #[test]
    fn response_for_one_member_before_attach() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        let [primary, hedge] = primary_and_reserved_hedge(&rig, msg);
        let other = charge_other(&rig, hedge.0);
        let outcome = rig.send_with(
            &hedge,
            |rig| {
                rig.deliver(primary.0, &NetworkMessage::Block(blocks[0].clone()));
            },
            |_| {},
        );
        assert_eq!(outcome, SendOutcome::Sent);
        assert_eq!(rig.pushed_to(hedge.0), vec![getdata(&[&blocks[1]])]);
        let second = rig.deliver(hedge.0, &NetworkMessage::Block(blocks[1].clone())).unwrap();
        assert!(second.settle.is_some() && second.tag.unwrap().last);
        rig.ledger.disconnected(primary.0);
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(hedge.0), other);
    }

    #[test]
    fn responses_for_every_member_before_attach() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        let [primary, hedge] = primary_and_reserved_hedge(&rig, msg);
        let outcome = rig.send_with(
            &hedge,
            |rig| {
                for block in &blocks {
                    rig.deliver(primary.0, &NetworkMessage::Block(block.clone()));
                }
            },
            |_| {},
        );
        assert_eq!(outcome, SendOutcome::NotLive);
        assert!(rig.pushed_to(hedge.0).is_empty());
        rig.assert_once();
        assert_eq!(rig.in_flight(hedge.0), 0);
        assert_eq!(rig.in_flight(primary.0), 0);
    }

    #[test]
    fn attach_by_key_not_position() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        rig.request(msg.clone());
        let (peer, attempt, _) = rig.reserve_on(1);
        let mut charges = rig.charge(peer, &msg);
        charges.reverse();
        let reservation = rig.ledger.attach(attempt, peer, charges.clone()).unwrap();
        assert_eq!(reservation.send_if_live(TIMEOUT, |_, _| {}), SendOutcome::Sent);
        for block in &blocks {
            let settled = rig.deliver(peer, &NetworkMessage::Block(block.clone())).unwrap().settle;
            let expected =
                charges.iter().find(|(k, _)| *k == RequestKey::Block(block.block_hash()));
            assert_eq!(settled, expected.map(|(_, id)| *id));
        }
        rig.assert_once();
    }

    #[test]
    fn attach_sends_only_unresolved_members() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(3);
        let [primary, hedge] = primary_and_reserved_hedge(&rig, msg);
        rig.send_with(
            &hedge,
            |rig| {
                rig.deliver(primary.0, &NetworkMessage::Block(blocks[1].clone()));
            },
            |_| {},
        );
        assert_eq!(rig.pushed_to(hedge.0), vec![getdata(&[&blocks[0], &blocks[2]])]);
    }

    #[test]
    fn partial_block_resolution_rebuilds_at_send() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(2);
        let [primary, hedge] = primary_and_reserved_hedge(&rig, msg);
        let outcome = rig.send_with(
            &hedge,
            |_| {},
            |rig| {
                rig.deliver(primary.0, &NetworkMessage::Block(blocks[0].clone()));
            },
        );
        assert_eq!(outcome, SendOutcome::Sent);
        assert_eq!(rig.pushed_to(hedge.0), vec![getdata(&[&blocks[1]])]);
        for block in &blocks {
            rig.deliver(primary.0, &NetworkMessage::Block(block.clone()));
            rig.deliver(hedge.0, &NetworkMessage::Block(block.clone()));
        }
        rig.assert_once();
        assert_eq!(rig.in_flight(hedge.0), 0);
    }

    #[derive(Clone, Copy, Debug)]
    enum Resolution {
        Finalize,
        Clear,
        Cancel,
        Elsewhere,
    }

    /// Resolves a reserved send between `attach` and `send_if_live` and checks that
    /// nothing reaches the wire and every record leaves once.
    fn resolved_before_send(request: NetworkMessage, resolution: Resolution, replies: &[Block]) {
        let rig = Rig::new();
        let (route, outside, id) = if matches!(resolution, Resolution::Elsewhere) {
            let [primary, hedge] = primary_and_reserved_hedge(&rig, request.clone());
            (hedge, Some(primary), None)
        } else {
            let id = rig.request(request.clone());
            (rig.reserve_on(1), None, Some(id))
        };
        let outcome = rig.send_with(
            &route,
            |_| {},
            |rig| match resolution {
                Resolution::Finalize => _ = rig.ledger.disconnected(route.0),
                Resolution::Clear => rig.ledger.clear(),
                Resolution::Cancel => assert!(rig.ledger.cancel(id.unwrap())),
                Resolution::Elsewhere => {
                    for block in replies {
                        rig.deliver(
                            outside.as_ref().unwrap().0,
                            &NetworkMessage::Block(block.clone()),
                        );
                    }
                }
            },
        );
        assert_eq!(outcome, SendOutcome::NotLive, "{request:?} {resolution:?}");
        assert!(rig.pushed_to(route.0).is_empty());
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), 0);
    }

    #[test]
    fn resolved_or_keyless_requests_are_not_pushed() {
        let (ledger, _) = pure_ledger();
        for msg in [get_mnlistdiff(1), get_qrinfo(5)] {
            assert_eq!(
                ledger.request(SubId::for_test(1), 0, msg, Priority::Other),
                Err(RequestError::Keyless)
            );
        }
        assert!(ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new()).is_empty());
        let (blocks1, one) = dummy_blocks(1);
        let (blocks2, two) = dummy_blocks(2);
        for request in [
            get_headers(1),
            NetworkMessage::GetCFilters(range(0, 1)),
            get_cfheaders(2),
            one.clone(),
            two.clone(),
        ] {
            for resolution in [Resolution::Finalize, Resolution::Clear, Resolution::Cancel] {
                resolved_before_send(request.clone(), resolution, &[]);
            }
        }
        resolved_before_send(one, Resolution::Elsewhere, &blocks1);
        resolved_before_send(two, Resolution::Elsewhere, &blocks2);
    }

    #[test]
    fn finalize_before_send_is_not_pushed() {
        resolved_before_send(get_headers(1), Resolution::Finalize, &[]);
    }

    #[test]
    fn clear_before_send_is_not_pushed() {
        resolved_before_send(get_headers(1), Resolution::Clear, &[]);
    }

    #[test]
    fn response_after_send_is_a_normal_reply() {
        let rig = Rig::new();
        let first = rig.request(get_headers(1));
        let s = rig.reserve_on(1);
        assert_eq!(rig.send(&s), SendOutcome::Sent);
        let tag = rig.deliver(s.0, &NetworkMessage::Headers(vec![])).unwrap().tag.unwrap();
        assert_eq!((tag.id, tag.attempt, tag.last), (first, s.1, true));
        let second = rig.request(get_headers(2));
        let t = rig.reserve_on(1);
        rig.send(&t);
        let tag = rig.deliver(t.0, &NetworkMessage::Headers(vec![])).unwrap().tag.unwrap();
        assert_eq!((tag.id, tag.attempt), (second, t.1));
        rig.assert_once();
    }

    #[test]
    fn reserved_slots_do_not_expire() {
        let rig = Rig::new();
        let first = rig.request(get_headers(1));
        let route = rig.reserve_on(1);
        let reservation = rig.ledger.attach(route.1, route.0, Vec::new()).unwrap();
        rig.clock.advance(TIMEOUT * 3);
        assert_eq!(rig.ledger.expire(), Expired::default());
        assert_eq!(reservation.send_if_live(TIMEOUT, |_, _| {}), SendOutcome::Sent);
        rig.clock.advance(TIMEOUT);
        assert_eq!(rig.ledger.expire(), Expired::default());
        rig.clock.advance(Duration::from_secs(1));
        assert_eq!(rig.ledger.expire().culprits, HashSet::from([route.0]));
        assert!(rig.ledger.cancel(first));
        let late = NetworkMessage::Headers(vec![]);
        assert_eq!(rig.ledger.response(route.0, &late), Some(Matched::default()));

        let id = rig.request(get_headers(2));
        let route = rig.reserve_on(1);
        let outcome = rig.send_with(
            &route,
            |_| {},
            |rig| {
                rig.clock.advance(TIMEOUT * 3);
                assert!(rig.ledger.cancel(id));
            },
        );
        assert_eq!(outcome, SendOutcome::NotLive);
        assert_eq!(
            rig.ledger.expire(),
            Expired::default(),
            "the cancel removed it, nobody is blamed"
        );
    }

    #[test]
    fn cancel_removes_reserved_slot() {
        let reroutes_to_one = |rig: &Rig, msg: NetworkMessage| {
            rig.request(msg);
            assert_eq!(rig.reserve_on(1).0, conn(1, 0), "connection 1 no longer holds the key");
        };
        let rig = Rig::new();
        let id = rig.request(get_headers(1));
        let route = rig.reserve_on(1);
        let outcome = rig.send_with(&route, |_| {}, |rig| assert!(rig.ledger.cancel(id)));
        assert_eq!(outcome, SendOutcome::NotLive);
        rig.assert_once();
        reroutes_to_one(&rig, get_headers(1));

        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(1);
        let [primary, hedge] = primary_and_reserved_hedge(&rig, msg.clone());
        let outcome = rig.send_with(
            &hedge,
            |_| {},
            |rig| {
                let tag = rig.deliver(primary.0, &NetworkMessage::Block(blocks[0].clone()));
                assert!(rig.ledger.request_answered(tag.unwrap().tag.unwrap().id));
            },
        );
        assert_eq!(outcome, SendOutcome::NotLive, "a losing hedge that was never sent");
        rig.assert_once();
        reroutes_to_one(&rig, msg);

        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(1);
        let hash = blocks[0].block_hash();
        rig.request(msg.clone());
        let first = rig.reserve_on(3);
        rig.send(&first);
        rig.not_found(first.0, &[Inventory::Block(hash)]);
        let second = reserve_one(&rig.ledger, &[TestRoutePeer::new(2)]);
        rig.send(&second);
        rig.clock.advance(HEDGE_AFTER);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let hedge = rig.ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap();
        let outcome = rig.send_with(
            &hedge,
            |_| {},
            |rig| {
                rig.not_found(second.0, &[Inventory::Block(hash)]);
            },
        );
        assert_eq!(outcome, SendOutcome::NotLive, "a terminal failure removes the reservation");
        assert_eq!(rig.ledger.take_failures(SubId::for_test(1)).len(), 1);
        rig.assert_once();
        reroutes_to_one(&rig, msg);
    }

    #[test]
    fn cancel_orphans_sent_slot() {
        for answered in [true, false] {
            let rig = Rig::new();
            let id = rig.request(get_headers(1));
            let route = rig.reserve_on(1);
            rig.send(&route);
            assert!(rig.ledger.cancel(id));
            assert!(rig.ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new()).is_empty());
            rig.request(get_headers(1));
            assert!(
                rig.ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new()).is_empty(),
                "the orphan still holds its key"
            );
            if answered {
                let matched = rig.deliver(route.0, &NetworkMessage::Headers(vec![])).unwrap();
                assert!(matched.tag.is_none() && matched.settle.is_some());
                assert_eq!(rig.reserve_on(1).0, route.0);
            } else {
                rig.clock.advance(TIMEOUT + Duration::from_secs(1));
                assert_eq!(rig.ledger.expire().unanswered, HashSet::from([route.0]));
            }
            rig.drain();
            rig.assert_once();
        }
    }

    #[test]
    fn orphan_answered_within_deadline_keeps_conn() {
        let rig = Rig::new();
        let (blocks, msg) = dummy_blocks(1);
        let id = rig.request(msg);
        let route = rig.reserve_on(1);
        rig.send(&route);
        rig.ledger.cancel(id);
        rig.clock.advance(TIMEOUT);
        assert!(rig.deliver(route.0, &NetworkMessage::Block(blocks[0].clone())).is_some());
        rig.clock.advance(TIMEOUT * 2);
        assert_eq!(rig.ledger.expire(), Expired::default());
        rig.assert_once();
    }

    #[test]
    fn orphan_expiry_disconnects() {
        let rig = Rig::new();
        let id = rig.request(get_headers(1));
        let route = rig.reserve_on(1);
        rig.send(&route);
        rig.ledger.cancel(id);
        rig.clock.advance(TIMEOUT + Duration::from_secs(1));
        let expired = rig.ledger.expire();
        assert_eq!(expired.unanswered, HashSet::from([route.0]));
        assert!(expired.culprits.is_empty(), "an orphan is not a culprit");
        rig.drain();
        rig.assert_once();
        assert_eq!(rig.in_flight(route.0), 0);
    }

    #[test]
    fn reserved_slot_matches_nothing() {
        let (blocks, getdata_ab) = dummy_blocks(2);
        let filters = NetworkMessage::GetCFilters(range(0, 1));
        for request in [getdata_ab, get_headers(1), filters] {
            let rig = Rig::new();
            let declared = matches!(request, NetworkMessage::GetCFilters(_));
            let id = if declared {
                req_filters(&rig.ledger, SubId::for_test(1), range(0, 1), 2)
            } else {
                rig.request(request.clone())
            };
            let route = rig.reserve_on(1);
            let outcome = rig.send_with(
                &route,
                |_| {},
                |rig| {
                    let strays = [
                        NetworkMessage::Block(blocks[0].clone()),
                        NetworkMessage::Headers(vec![]),
                        filter_reply(0),
                        filter_reply(7),
                    ];
                    for stray in &strays {
                        assert_eq!(rig.ledger.response(route.0, stray), None);
                    }
                    rig.not_found(route.0, &[Inventory::Block(blocks[0].block_hash())]);
                },
            );
            assert_eq!(outcome, SendOutcome::Sent);
            assert_eq!(rig.pushed_to(route.0), vec![request.clone()], "nothing was resolved");
            let replies = match &request {
                NetworkMessage::GetData(_) => {
                    blocks.iter().map(|b| NetworkMessage::Block(b.clone())).collect()
                }
                NetworkMessage::GetCFilters(_) => vec![filter_reply(0), filter_reply(1)],
                _ => vec![NetworkMessage::Headers(vec![])],
            };
            let mut last = None;
            for reply in &replies {
                last = rig.deliver(route.0, reply).unwrap().tag;
                assert_eq!(last.as_ref().map(|t| t.id), Some(id));
            }
            assert!(last.unwrap().last);
            rig.assert_once();
        }
    }

    #[test]
    fn fifo_is_send_order() {
        for filters in [false, true] {
            let rig = Rig::new();
            let (s_id, t_id) = if filters {
                (
                    req_filters(&rig.ledger, SubId::for_test(1), range(0, 0), 1),
                    req_filters(&rig.ledger, SubId::for_test(1), range(1, 1), 1),
                )
            } else {
                (rig.request(get_headers(1)), rig.request(get_headers(2)))
            };
            let routes = rig.ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
            assert_eq!(routes.len(), 2);
            let (s, t) = (&routes[0], &routes[1]);
            let reply = |id: u32| {
                if filters {
                    filter_reply(id)
                } else {
                    NetworkMessage::Headers(vec![])
                }
            };
            let outcome =
                rig.send_with(s, |_| {}, |rig| assert_eq!(rig.send(t), SendOutcome::Sent));
            assert_eq!(outcome, SendOutcome::Sent);
            let tag = rig.deliver(t.0, &reply(1)).unwrap().tag.unwrap();
            assert_eq!(tag.id, t_id, "the first reply goes to the slot sent first");
            assert_eq!(rig.deliver(s.0, &reply(0)).unwrap().tag.unwrap().id, s_id);
            rig.assert_once();
        }
    }

    #[test]
    fn every_path_settles_or_releases_once() {
        let rig = Rig::new();
        let peers = |n: u8| [TestRoutePeer::new(n)];
        let mut n = 0;
        let mut next_conn = || {
            n += 1;
            n
        };
        let (blocks, _) = dummy_blocks(9);
        let mut checks = Vec::new();
        let mut check = |rig: &Rig, peer: PeerId, base: u64| {
            rig.drain();
            checks.push((peer, base));
        };

        // A response, after the push.
        let c = next_conn();
        rig.request(getdata(&[&blocks[0]]));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send(&route);
        rig.deliver(route.0, &NetworkMessage::Block(blocks[0].clone()));
        check(&rig, route.0, base);

        // A notfound, after the push.
        let c = next_conn();
        let id = rig.request(getdata(&[&blocks[1]]));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send(&route);
        rig.not_found(route.0, &[Inventory::Block(blocks[1].block_hash())]);
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // A stop filter with the wrong count.
        let c = next_conn();
        let id = req_filters(&rig.ledger, SubId::for_test(1), range(0, 1), 2);
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send(&route);
        rig.deliver(route.0, &filter_reply(1));
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // Finalize after the push.
        let c = next_conn();
        let id = rig.request(getdata(&[&blocks[2], &blocks[3]]));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send(&route);
        rig.ledger.disconnected(route.0);
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // A stale attach.
        let c = next_conn();
        let id = rig.request(get_headers(7));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send_with(&route, |rig| _ = rig.ledger.disconnected(route.0), |_| {});
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // A keyed live-slot expiry.
        let c = next_conn();
        let id = rig.request(getdata(&[&blocks[8]]));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send(&route);
        rig.clock.advance(TIMEOUT + Duration::from_secs(1));
        rig.ledger.expire();
        assert_eq!(rig.ledger.deadline_horizon(route.0), Horizon::None, "no orphan");
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // A positional timeout, then its orphan's expiry; a cancel orphan's expiry.
        for cancelled in [false, true] {
            let c = next_conn();
            let id = rig.request(get_headers(10 + c as u32));
            let route = reserve_one(&rig.ledger, &peers(c));
            let base = charge_other(&rig, route.0);
            rig.send(&route);
            if cancelled {
                rig.ledger.cancel(id);
            } else {
                rig.clock.advance(TIMEOUT + Duration::from_secs(1));
                rig.ledger.expire();
                rig.ledger.cancel(id);
            }
            rig.clock.advance(TIMEOUT + Duration::from_secs(1));
            rig.ledger.expire();
            check(&rig, route.0, base);
        }

        // A losing hedge, answered late.
        let c = next_conn();
        rig.request(getdata(&[&blocks[4]]));
        let primary = reserve_one(&rig.ledger, &peers(c));
        rig.send(&primary);
        rig.clock.advance(HEDGE_AFTER);
        let h = next_conn();
        let both = [TestRoutePeer::new(c), TestRoutePeer::new(h)];
        let hedge = rig.ledger.hedge(&both, &ResponseCosts::new()).into_iter().next().unwrap();
        let base = charge_other(&rig, hedge.0);
        rig.send(&hedge);
        rig.deliver(primary.0, &NetworkMessage::Block(blocks[4].clone()));
        rig.deliver(hedge.0, &NetworkMessage::Block(blocks[4].clone()));
        check(&rig, primary.0, 0);
        check(&rig, hedge.0, base);

        // A gate refusal.
        let c = next_conn();
        let id = rig.request(getdata(&[&blocks[5]]));
        let (peer, attempt, msg) = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, peer);
        rig.ledger.attach(attempt, peer, rig.charge(peer, &msg)).unwrap().unreserve();
        rig.ledger.cancel(id);
        check(&rig, peer, base);

        // The connection gone before the push.
        let c = next_conn();
        let id = rig.request(getdata(&[&blocks[6]]));
        let route = reserve_one(&rig.ledger, &peers(c));
        let base = charge_other(&rig, route.0);
        rig.send_with(&route, |_| {}, |rig| _ = rig.ledger.disconnected(route.0));
        rig.ledger.cancel(id);
        check(&rig, route.0, base);

        // `clear` with a sent and a reserved slot.
        let c = next_conn();
        rig.request(getdata(&[&blocks[7]]));
        rig.request(get_headers(99));
        let routes = rig.ledger.route(&peers(c), &ResponseCosts::new());
        let base = charge_other(&rig, routes[0].0);
        rig.send(&routes[0]);
        let reservation =
            rig.ledger.attach(routes[1].1, routes[1].0, rig.charge(routes[1].0, &routes[1].2));
        rig.ledger.clear();
        drop(reservation);
        check(&rig, routes[0].0, base);

        rig.assert_once();
        for (peer, base) in checks {
            assert_eq!(rig.in_flight(peer), base, "{peer:?}");
        }
    }

    fn get_qrinfo(tip: u8) -> NetworkMessage {
        NetworkMessage::GetQRInfo(GetQRInfo {
            base_block_hashes: vec![],
            block_request_hash: QRInfo::dummy(tip).mn_list_diff_tip.block_hash,
            extra_share: false,
        })
    }

    fn get_headers_with(locator: Vec<BlockHash>) -> GetHeadersMessage {
        GetHeadersMessage::new(locator, BlockHash::dummy(0))
    }

    fn filtered(n: u32) -> Inventory {
        Inventory::FilteredBlock(BlockHash::dummy(n))
    }

    fn compact(n: u32) -> Inventory {
        Inventory::CompactBlock(BlockHash::dummy(n))
    }

    #[test_case(get_headers(1), Ok(vec![RequestKey::Headers(BlockHash::dummy(1))]), true, None; "getheaders")]
    #[test_case(NetworkMessage::GetHeaders2(get_headers_with(vec![BlockHash::dummy(1)])), Ok(vec![RequestKey::Headers(BlockHash::dummy(1))]), true, None; "getheaders2")]
    #[test_case(NetworkMessage::GetHeaders(get_headers_with(vec![])), Err(RequestError::Keyless), true, None; "getheaders with an empty locator")]
    #[test_case(NetworkMessage::GetHeaders2(get_headers_with(vec![])), Err(RequestError::Keyless), true, None; "getheaders2 with an empty locator")]
    #[test_case(get_cfheaders(2), Ok(vec![RequestKey::CfHeaders(BlockHash::dummy(2))]), true, None; "getcfheaders")]
    #[test_case(get_cfilters(100), Ok(vec![RequestKey::CFilters(100)]), true, Some(RequestError::Unsupported); "getcfilters")]
    #[test_case(get_mnlistdiff(3), Err(RequestError::Keyless), false, None; "getmnlistd")]
    #[test_case(get_qrinfo(5), Err(RequestError::Keyless), false, None; "getqrinfo")]
    #[test_case(get_blocks(&[1, 2]), Ok(vec![RequestKey::Block(BlockHash::dummy(1)), RequestKey::Block(BlockHash::dummy(2))]), true, None; "getdata of blocks")]
    #[test_case(NetworkMessage::GetData(vec![block(1), tx(7)]), Err(RequestError::Unsupported), true, None; "getdata mixing a block and a tx")]
    #[test_case(NetworkMessage::GetData(vec![block(1), filtered(2)]), Err(RequestError::Unsupported), true, None; "getdata mixing a block and a filtered block")]
    #[test_case(NetworkMessage::GetData(vec![filtered(1)]), Err(RequestError::Unsupported), false, None; "getdata of a filtered block")]
    #[test_case(NetworkMessage::GetData(vec![compact(1)]), Err(RequestError::Unsupported), true, None; "getdata of a compact block")]
    #[test_case(NetworkMessage::GetData(vec![block(1), compact(2)]), Err(RequestError::Unsupported), true, None; "getdata mixing a block and a compact block")]
    #[test_case(NetworkMessage::GetData(vec![]), Err(RequestError::Keyless), false, None; "empty getdata")]
    #[test_case(NetworkMessage::GetData(vec![tx(1)]), Err(RequestError::Keyless), false, None; "getdata of a tx")]
    #[test_case(NetworkMessage::GetData(vec![Inventory::InstantSendLock(InstantSendLockHash::from_byte_array([1; 32]))]), Err(RequestError::Keyless), false, None; "getdata of an islock")]
    #[test_case(NetworkMessage::GetData(vec![Inventory::ChainLock(ChainLockHash::from_byte_array([1; 32]))]), Err(RequestError::Keyless), false, None; "getdata of a clsig")]
    #[test_case(NetworkMessage::FilterLoad(FilterLoad { filter: vec![], hash_funcs: 1, tweak: 0, flags: BloomFlags::None }), Err(RequestError::Keyless), false, None; "filterload")]
    #[test_case(NetworkMessage::FilterClear, Err(RequestError::Keyless), false, None; "filterclear")]
    #[test_case(NetworkMessage::MemPool, Err(RequestError::Keyless), false, None; "mempool")]
    #[test_case(NetworkMessage::Tx(Box::new(Transaction::dummy_empty())), Err(RequestError::Keyless), false, None; "tx")]
    fn tracked_kind_and_untracked_refusal_tables(
        msg: NetworkMessage,
        keys: Result<Vec<RequestKey>, RequestError>,
        refused: bool,
        request_refusal: Option<RequestError>,
    ) {
        assert_eq!(ledger_keys(&msg), keys);
        assert_eq!(ledger_tracked_kind(&msg), keys.is_ok());
        assert_eq!(untracked_refuses(&msg), refused);
        let (ledger, _) = ledger_with(1);
        let error = request_refusal.or(keys.err());
        let class = classify(&msg);
        assert_eq!(ledger.request(SubId::for_test(1), 0, msg, class).err(), error);
        assert_eq!(ledger.credits.free(), usize::from(error.is_some()));
    }

    #[test]
    fn keyless_and_unsupported_requests_take_no_credit() {
        let (ledger, _) = ledger_with(1);
        for msg in [NetworkMessage::MemPool, NetworkMessage::GetData(vec![block(1), tx(1)])] {
            assert!(ledger.request(SubId::for_test(1), 0, msg, Priority::Other).is_err());
        }
        assert_eq!(ledger.credits.free(), 1);
        assert!(ledger.is_empty());
    }

    #[test]
    fn deadline_horizon_is_the_latest_unresolved_deadline() {
        let (ledger, clock) = pure_ledger();
        let peers = [TestRoutePeer::new(1)];
        let peer = peers[0].id();
        assert_eq!(ledger.deadline_horizon(peer), Horizon::None);
        let first = req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let start = clock.steady();
        route_one(&ledger, &peers);
        clock.advance(Duration::from_secs(5));
        req(&ledger, SubId::for_test(1), 0, get_headers(2), Priority::Headers);
        let (_, attempt, _) = reserve_one(&ledger, &peers);
        assert_eq!(
            ledger.deadline_horizon(peer),
            Horizon::At(start + TIMEOUT),
            "a reservation has none"
        );
        assert!(send(&ledger, peer, attempt));
        assert_eq!(
            ledger.deadline_horizon(peer),
            Horizon::At(start + Duration::from_secs(5) + TIMEOUT)
        );
        ledger.cancel(first);
        tag_of(&ledger, peer, &NetworkMessage::Headers(vec![]));
        assert_eq!(
            ledger.deadline_horizon(peer),
            Horizon::At(start + Duration::from_secs(5) + TIMEOUT),
            "the orphan answered, the live slot remains"
        );
        tag_of(&ledger, peer, &NetworkMessage::Headers(vec![]));
        assert_eq!(ledger.deadline_horizon(peer), Horizon::None);
    }

    /// Neon r1 m-1 (SB16 S5c): the router's drain can lift a park after `finalize` resolved the
    /// connection, which leaves the connection unlisted. The legacy network never does: the
    /// reader's last `reader_waits(false)` runs in `Inbox::push` before it queues `Disconnected`,
    /// the pump calls `disconnected` only when it pops that event, and the pump lifts parks on
    /// the same task as `disconnected`, after which the hub no longer returns the connection.
    #[test]
    fn unblock_after_disconnected_lists_nothing() {
        let (ledger, clock) = pure_ledger();
        let peer = conn(1, 1);
        ledger.block(peer, BlockReason::Park, clock.steady());
        ledger.disconnected(peer);
        ledger.unblock(peer, BlockReason::Park, clock.steady());
        assert!(!ledger.inner.lock().conns.contains_key(&peer), "unblock listed {peer:?}");
    }

    #[test]
    fn park_suspends_expiry_and_shifts_deadlines() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        let sent = clock.steady();
        clock.advance(Duration::from_secs(5));
        ledger.block(peer, BlockReason::Park, clock.steady());
        clock.advance(Duration::from_secs(95));
        assert_eq!(ledger.expire(), Expired::default());
        assert_eq!(ledger.deadline_horizon(peer), Horizon::Blocked);
        ledger.unblock(peer, BlockReason::Park, clock.steady());
        assert_eq!(
            ledger.deadline_horizon(peer),
            Horizon::At(sent + TIMEOUT + Duration::from_secs(95))
        );
        clock.advance(Duration::from_secs(5));
        assert_eq!(ledger.expire(), Expired::default());
        clock.advance(Duration::from_secs(1));
        assert_eq!(ledger.expire().culprits, HashSet::from([peer]));
    }

    #[test]
    fn a_send_during_a_park_shifts_only_by_the_blocked_time_after_it() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        req(&ledger, SubId::for_test(1), 1, get_headers(2), Priority::Headers);
        let routes = ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        let ((peer, before, _), (_, during, _)) = (&routes[0], &routes[1]);
        let start = clock.steady();
        let at = |secs| start + Duration::from_secs(secs);
        assert!(send(&ledger, *peer, *before));
        ledger.block(*peer, BlockReason::Park, at(1));
        clock.advance(Duration::from_secs(599));
        assert!(send(&ledger, *peer, *during), "a reservation made before the park is sent");
        clock.advance(Duration::from_secs(1));
        ledger.unblock(*peer, BlockReason::Park, at(600));
        assert_eq!(
            ledger.deadline_horizon(*peer),
            Horizon::At(at(599) + TIMEOUT + Duration::from_secs(1)),
            "one blocked second after its send"
        );
        clock.advance(Duration::from_secs(9));
        assert!(culprits(&ledger).is_empty());
        clock.advance(Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]), "the earlier send moved by 599 s");
        clock.advance(Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]), "the send during the park");
    }

    /// DEC-2230 with O14.3: when a reader stops waiting, each slot's deadline moves by
    /// exactly the time it waited after that slot's send, not by whole ticks.
    #[test]
    fn inbox_block_shifts_each_slot_by_its_blocked_time() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_blocks(&[1]), Priority::Blocks);
        req(&ledger, SubId::for_test(1), 1, get_blocks(&[2]), Priority::Blocks);
        let routes = ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        let ((peer, early, _), (_, late, _)) = (&routes[0], &routes[1]);
        let start = clock.steady();
        let at = |ms| start + Duration::from_millis(ms);
        assert!(send(&ledger, *peer, *early));
        clock.advance(Duration::from_millis(300));
        ledger.reader_waits(*peer, true);
        clock.advance(Duration::from_millis(1200));
        assert!(send(&ledger, *peer, *late), "a reservation made before the wait is sent");
        clock.advance(Duration::from_millis(1250));
        ledger.reader_waits(*peer, false);
        assert_eq!(ledger.deadline_horizon(*peer), Horizon::At(at(1500 + 10_000 + 1250)));
        clock.advance(at(10_000 + 2450) - clock.steady());
        assert!(culprits(&ledger).is_empty(), "the early send moved by less than 2.45 s");
        clock.advance(Duration::from_millis(1));
        assert_eq!(culprits(&ledger), HashSet::from([*peer]));
        assert_eq!(ledger.deadline_horizon(*peer), Horizon::At(at(12_750)), "the late send left");
    }

    /// Review r1's minor 1. A deadline re-based while the reader waits, by the ceiling's
    /// orphan or by an in-order answer, moves only by the wait after that re-base.
    #[test]
    fn a_deadline_rebased_during_a_wait_shifts_only_from_the_rebase() {
        let (ledger, clock) = pure_ledger();
        req_filters(&ledger, SubId::for_test(1), range(0, 1), 2);
        let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        let start = clock.steady();
        let at = |secs| start + Duration::from_secs(secs);
        ledger.reader_waits(peer, true);
        clock.advance(Duration::from_secs(61));
        assert_eq!(ledger.expire(), Expired::default(), "the ceiling orphans the send");
        ledger.reader_waits(peer, false);
        assert_eq!(ledger.deadline_horizon(peer), Horizon::At(at(71)), "the orphan's deadline");
        clock.advance(Duration::from_secs(11));
        assert_eq!(ledger.expire(), Expired::default());
        assert_eq!(ledger.deadline_horizon(peer), Horizon::None, "the orphan expired at 71 s");

        let (ledger, clock) = pure_ledger();
        let [answered, refreshed] = [1, 2].map(|n| Block::dummy(n, vec![]));
        for block in [&answered, &refreshed] {
            let msg = NetworkMessage::GetData(vec![Inventory::Block(block.block_hash())]);
            req(&ledger, SubId::for_test(1), 0, msg, Priority::Blocks);
        }
        let routes = ledger.route(&[TestRoutePeer::new(1)], &ResponseCosts::new());
        assert_eq!(routes.len(), 2);
        send_all(&ledger, &routes);
        let (peer, start) = (routes[0].0, clock.steady());
        let at = |secs| start + Duration::from_secs(secs);
        clock.advance(Duration::from_secs(1));
        ledger.reader_waits(peer, true);
        clock.advance(Duration::from_secs(299));
        assert!(tag_of(&ledger, peer, &NetworkMessage::Block(answered)).is_some());
        clock.advance(Duration::from_secs(1));
        ledger.reader_waits(peer, false);
        assert_eq!(ledger.deadline_horizon(peer), Horizon::At(at(311)), "refreshed at 300 s");
        clock.advance(Duration::from_secs(10));
        assert!(culprits(&ledger).is_empty());
        clock.advance(Duration::from_secs(1));
        assert_eq!(culprits(&ledger), HashSet::from([peer]), "timed out at 311 s, not 610 s");
    }

    #[test]
    fn budget_blocks_every_connection_orphans_included() {
        let (ledger, clock) = pure_ledger();
        let orphaned = req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (first, _, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        req(&ledger, SubId::for_test(1), 0, get_headers(2), Priority::Headers);
        let (second, _, _) = route_one(&ledger, &[TestRoutePeer::new(2)]);
        ledger.cancel(orphaned);
        ledger.block_all(BlockReason::Budget, clock.steady());
        clock.advance(Duration::from_secs(600));
        assert_eq!(ledger.expire(), Expired::default());
        for peer in [first, second, conn(3, 0)] {
            assert_eq!(ledger.deadline_horizon(peer), Horizon::Blocked);
        }
        ledger.unblock_all(BlockReason::Budget, clock.steady());
        assert_eq!(ledger.expire(), Expired::default(), "every deadline moved by the blocked time");
        clock.advance(TIMEOUT + Duration::from_secs(1));
        let expired = ledger.expire();
        assert_eq!(expired.unanswered, HashSet::from([first]));
        assert_eq!(expired.culprits, HashSet::from([second]));
    }

    #[test]
    fn overlapping_reasons_shift_once() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        let sent = clock.steady();
        let at = |secs| sent + Duration::from_secs(secs);
        ledger.block(peer, BlockReason::Park, at(1));
        ledger.block_all(BlockReason::Budget, at(3));
        ledger.unblock(peer, BlockReason::Park, at(5));
        assert_eq!(ledger.deadline_horizon(peer), Horizon::Blocked, "the budget still blocks it");
        ledger.unblock_all(BlockReason::Budget, at(9));
        assert_eq!(
            ledger.deadline_horizon(peer),
            Horizon::At(sent + TIMEOUT + Duration::from_secs(8))
        );
    }

    #[test]
    fn read_blocked_connections_get_no_route_and_no_hedge() {
        let (ledger, clock) = pure_ledger();
        let mut peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        ledger.block(peers[0].id(), BlockReason::Park, clock.steady());
        req(&ledger, SubId::for_test(1), 0, get_blocks(&[1]), Priority::Blocks);
        let (primary, _, _) = route_one(&ledger, &peers);
        assert_eq!(primary, peers[1].id(), "nothing new to a parked connection");
        clock.advance(HEDGE_AFTER * 4);
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty(), "no hedge onto it");
        ledger.unblock(peers[0].id(), BlockReason::Park, clock.steady());
        peers[1].blocked = true;
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty(), "no hedge of a send on it");
        peers[1].blocked = false;
        ledger.block(primary, BlockReason::Park, clock.steady());
        assert!(ledger.hedge(&peers, &ResponseCosts::new()).is_empty());
        ledger.unblock(primary, BlockReason::Park, clock.steady());
        assert_eq!(
            ledger.hedge(&peers, &ResponseCosts::new()).into_iter().next().unwrap().0,
            peers[0].id()
        );
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        peers[0].blocked = true;
        assert_eq!(route_one(&ledger, &peers).0, peers[1].id());
    }

    /// Sends `peer` a batch that it then answers filter by filter, one with each [`delivers`].
    /// The batch is cancelled, so nothing else about it counts.
    fn busy(ledger: &RequestLedger, id: PeerId) {
        let batch = req_filters(ledger, SubId::for_test(9), range(900_000, 900_100), 101);
        let peer = TestRoutePeer {
            id,
            ..TestRoutePeer::new(1)
        };
        route_one(ledger, &[peer]);
        ledger.cancel(batch);
    }

    /// `peer` sends a filter of its [`busy`] batch, which shows it still delivers.
    fn delivers(ledger: &RequestLedger, peer: PeerId) {
        assert!(is_late(ledger, peer, &filter_reply(77)));
    }

    fn batch(start: u32) -> GetCFilters {
        range(start, start + 9)
    }

    /// The heights of the batches `routes` name.
    fn starts(routes: &[(PeerId, AttemptId, NetworkMessage)]) -> Vec<u32> {
        let start = |msg: &NetworkMessage| match msg {
            NetworkMessage::GetCFilters(batch) => batch.start_height,
            other => panic!("unexpected {other:?}"),
        };
        routes.iter().map(|(.., msg)| start(msg)).collect()
    }

    /// The connection left answering is asked for the batches two silent ones owe, up to its cap,
    /// the lowest one past it. A lower batch still queued holds up the copies of those above.
    #[test]
    fn an_answering_connection_is_asked_for_the_batches_of_silent_ones() {
        let (ledger, clock) = pure_ledger();
        let (costs, owner) = (ResponseCosts::new(), SubId::for_test(1));
        let mut peers = [1, 2, 3].map(TestRoutePeer::new);
        for n in 0..2 {
            busy(&ledger, peers[n].id);
            for start in [1000, 3000].map(|start| start + n as u32 * 1000) {
                req_filters(&ledger, owner, batch(start), 10);
            }
            send_all(&ledger, &ledger.route(&peers[n..=n], &costs));
        }
        clock.advance(HEDGE_AFTER / 2);
        delivers(&ledger, peers[0].id);
        delivers(&ledger, peers[1].id);
        clock.advance(HEDGE_AFTER / 2);
        assert!(ledger.hedge(&peers, &costs).is_empty(), "both still deliver");
        clock.advance(HEDGE_AFTER / 2);
        let cost = costs.cost(&NetworkMessage::GetCFilters(batch(1000)));
        (peers[2].bytes, peers[2].cap) = (cost, cost * 3);
        let copies = ledger.hedge(&peers, &costs);
        assert!(copies.iter().all(|(on, ..)| *on == peers[2].id));
        assert_eq!(starts(&copies), [1000, 2000], "the lowest, then one more fills its cap");
        send_all(&ledger, &copies);
        peers[2].cap = 1 << 30;
        let queued = req_filters(&ledger, owner, batch(2500), 10);
        assert!(ledger.hedge(&peers, &costs).is_empty(), "a lower batch is still queued");
        assert!(ledger.cancel(queued));
        assert_eq!(starts(&ledger.hedge(&peers, &costs)), [3000, 4000]);
        peers[2].cap = 0;
        assert!(ledger.hedge(&peers, &costs).is_empty(), "each has its copy");
    }

    /// The lowest batch is asked for past a cap, a block never. The fast connection serves ten
    /// times the rate of the slow one; `measured` is whether each rate is measured yet, `queued`
    /// how many copies of the request each already holds, and `full` puts the slow one at its
    /// cap. Returns whether the second copy goes to the fast one.
    #[test_case(get_cfilters(0), [true; 2], [0, 1], false => true; "a filter batch to a fast one with a short queue")]
    #[test_case(get_cfilters(0), [true; 2], [0, 20], false => false; "a filter batch to an idle slow one")]
    #[test_case(get_cfilters(0), [false; 2], [0, 1], false => true; "a filter batch to a fast one not measured yet")]
    #[test_case(get_cfilters(0), [true, false], [1, 0], false => false; "a filter batch to a busy measured one over an idle one not measured yet")]
    #[test_case(get_cfilters(0), [true, false], [1, 0], true => false; "a filter batch to a measured one at its cap")]
    #[test_case(get_blocks(&[0]), [true; 2], [0, 1], false => true; "a block to a fast one with a short queue")]
    #[test_case(get_blocks(&[0]), [true; 2], [0, 20], false => false; "a block to an idle slow one")]
    #[test_case(get_blocks(&[0]), [false; 2], [0, 1], false => true; "a block to a fast one not measured yet")]
    #[test_case(get_blocks(&[0]), [true, false], [1, 0], false => false; "a block to a busy measured one over an idle one not measured yet")]
    #[test_case(get_blocks(&[0]), [true, false], [1, 0], true => true; "a block past a measured one at its cap")]
    fn a_hedge_goes_to_the_connection_that_finishes_first(
        request: NetworkMessage,
        measured: [bool; 2],
        queued: [u64; 2],
        full: bool,
    ) -> bool {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        let mut peers = [1, 2, 3].map(TestRoutePeer::new);
        req(&ledger, SubId::for_test(1), 0, request.clone(), classify(&request));
        route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        for (n, rate) in [100 << 10, 1000 << 10].into_iter().enumerate() {
            let peer = &mut peers[n + 1];
            peer.bytes = queued[n] * costs.cost(&request);
            match measured[n] {
                true => peer.rate = rate,
                false => peer.served = rate,
            }
        }
        if full {
            peers[1].cap = peers[1].bytes;
        }
        let copies = ledger.hedge(&peers, &costs);
        assert_eq!(copies.len(), 1);
        copies[0].0 == peers[2].id
    }

    /// The holder keeps delivering a 20 s queue it took the request behind, so a second copy
    /// waits for twice that rather than for `HEDGE_OVERDUE`. A later drop in its rate changes
    /// nothing.
    #[test_case(get_cfilters(1000); "a filter batch")]
    #[test_case(get_blocks(&[1]); "a block")]
    fn a_request_queued_at_a_steady_connection_is_hedged_past_twice_its_queue(
        request: NetworkMessage,
    ) {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        let mut peers = [1, 2].map(TestRoutePeer::new);
        peers[0].bytes = 1 << 30;
        peers[0].cap = 1 << 40;
        let queued = peers[0].bytes + costs.cost(&request);
        peers[0].rate = queued / 20;
        busy(&ledger, peers[0].id);
        req(&ledger, SubId::for_test(1), 1000, request.clone(), classify(&request));
        route_one(&ledger, &peers[..1]);
        peers[0].rate = queued / 40;
        let (step, mut waited) = (HEDGE_AFTER / 2, Duration::ZERO);
        for (deadline, hedged) in [(10, false), (39, false), (42, true)] {
            while waited < Duration::from_secs(deadline) {
                clock.advance(step);
                delivers(&ledger, peers[0].id);
                waited += step;
            }
            assert_eq!(!ledger.hedge(&peers, &costs).is_empty(), hedged, "after {deadline} s");
        }
    }

    #[test_case(get_cfilters(0), false, HEDGE_AFTER => true; "a batch at a silent one")]
    #[test_case(get_cfilters(0), true, HEDGE_OVERDUE - HEDGE_AFTER => false; "a batch at one still delivering, short of the deadline")]
    #[test_case(get_cfilters(0), true, HEDGE_OVERDUE => true; "a batch at one still delivering, past the deadline")]
    #[test_case(get_blocks(&[0]), false, HEDGE_AFTER => true; "a block at a silent one")]
    #[test_case(get_blocks(&[0]), true, HEDGE_OVERDUE - HEDGE_AFTER => false; "a block at one still delivering, short of the deadline")]
    #[test_case(get_blocks(&[0]), true, HEDGE_OVERDUE => true; "a block at one still delivering, past the deadline")]
    fn only_a_request_stuck_at_a_silent_or_slow_connection_is_hedged(
        request: NetworkMessage,
        delivering: bool,
        waited: Duration,
    ) -> bool {
        let (ledger, clock) = pure_ledger();
        let mut peers = [1, 2].map(TestRoutePeer::new);
        // A first sample, not a measured rate, so it must not move the deadline.
        peers[0].served = 1;
        busy(&ledger, peers[0].id);
        req(&ledger, SubId::for_test(1), 0, request.clone(), classify(&request));
        route_one(&ledger, &peers[..1]);
        let step = HEDGE_AFTER / 2;
        for _ in 0..waited.as_millis() / step.as_millis() {
            clock.advance(step);
            if delivering {
                delivers(&ledger, peers[0].id);
            }
        }
        !ledger.hedge(&peers, &ResponseCosts::new()).is_empty()
    }

    /// A connection that owes an answer and sends none gets no copy, whatever its rate. A filter
    /// batch whose copy went silent too is asked for again, a block is copied once.
    #[test_case(get_cfilters(0), true; "a filter batch is hedged again")]
    #[test_case(get_blocks(&[0]), false; "a block is hedged once")]
    fn a_hedge_asks_no_silent_connection(request: NetworkMessage, again: bool) {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        let owner = SubId::for_test(1);
        let mut peers = [1, 2, 3, 4].map(TestRoutePeer::new);
        peers[1].served = 1 << 20;
        req(&ledger, owner, 0, request.clone(), classify(&request));
        route_one(&ledger, &peers[..1]);
        req(&ledger, owner, 1, get_headers(8), Priority::Headers);
        route_one(&ledger, &peers[1..2]);
        clock.advance(HEDGE_AFTER);
        assert!(ledger.hedge(&peers[..2], &costs).is_empty(), "both are silent");
        let (first, ..) = hedge_one(&ledger, &peers[..3]).expect("a copy");
        assert_eq!(first, peers[2].id);
        assert!(ledger.hedge(&peers, &costs).is_empty(), "the second may still answer");
        clock.advance(HEDGE_AFTER);
        let more: Vec<_> = ledger.hedge(&peers, &costs).iter().map(|copy| copy.0).collect();
        assert_eq!(
            more,
            if again {
                vec![peers[3].id]
            } else {
                vec![]
            }
        );
    }

    /// A copy whose connection is lost is asked for again at another connection.
    #[test_case(false; "after it was sent")]
    #[test_case(true; "before it was sent")]
    fn a_hedge_lost_with_its_connection_is_sent_again(reserved: bool) {
        let (ledger, clock) = pure_ledger();
        let costs = ResponseCosts::new();
        let peers = |ids: &[u8]| ids.iter().copied().map(TestRoutePeer::new).collect::<Vec<_>>();
        req(&ledger, SubId::for_test(1), 0, get_cfilters(0), Priority::CFilters);
        let (holder, ..) = route_one(&ledger, &peers(&[1]));
        clock.advance(HEDGE_AFTER);
        let (lost, attempt, _) = ledger.hedge(&peers(&[1, 2]), &costs).pop().expect("a copy");
        assert_ne!(lost, holder);
        if !reserved {
            assert!(send(&ledger, lost, attempt));
        }
        assert!(ledger.hedge(&peers(&[1, 2, 3]), &costs).is_empty(), "one copy at a time");

        ledger.disconnected(lost);

        assert!(ledger.route(&peers(&[1, 3]), &costs).is_empty(), "the request stays put");
        let (next, ..) = hedge_one(&ledger, &peers(&[1, 3])).expect("a second copy");
        assert_eq!(next, TestRoutePeer::new(3).id);
    }

    /// The refusing connection is not asked again until the refusal lapses, and what no
    /// connection will take meanwhile neither uses the room of the rest nor holds up their copies.
    #[test]
    fn a_refused_request_waits_for_another_connection_or_the_lapse() {
        let (ledger, clock) = pure_ledger();
        let (costs, owner) = (ResponseCosts::new(), SubId::for_test(1));
        let mut peers = [1, 2].map(TestRoutePeer::new);
        for n in [1, 2] {
            req(&ledger, owner, n, get_blocks(&[n]), Priority::Blocks);
        }
        let routes = ledger.route(&peers[..1], &costs);
        send_all(&ledger, &routes);
        ledger.not_found(peers[0].id, &[block(1)]);
        assert!(ledger.route(&peers[..1], &costs).is_empty(), "asked where it was refused");
        peers[0].cap = costs.cost(&get_blocks(&[3]));
        req(&ledger, owner, 3, get_blocks(&[3]), Priority::Blocks);
        let more = ledger.route(&peers[..1], &costs);
        assert_eq!(more.len(), 1, "the refused one used up the room");
        assert_eq!(more[0].2, get_blocks(&[3]));
        ledger.unreserve(more[0].1);
        clock.advance(HEDGE_AFTER);
        let copies = ledger.hedge(&peers, &costs);
        assert_eq!(copies.len(), 1, "a queued refusal held up the copy");
        assert_eq!(copies[0].2, get_blocks(&[2]));
        ledger.unreserve(copies[0].1);
        clock.advance(REFUSAL_HELD);
        peers[0].cap = 1 << 30;
        let again = ledger.route(&peers[..1], &costs);
        assert!(
            again.iter().any(|(.., msg)| *msg == get_blocks(&[1])),
            "a lone one is asked again"
        );
    }

    /// A request for the filter of block `n`.
    fn one_filter(n: u32) -> NetworkMessage {
        NetworkMessage::GetCFilters(range(n, n))
    }

    fn cfheaders(stop: u32) -> NetworkMessage {
        NetworkMessage::CFHeaders(CFHeaders {
            filter_type: 0,
            stop_hash: BlockHash::dummy(stop),
            previous_filter_header: FilterHeader::all_zeros(),
            filter_hashes: vec![],
        })
    }

    fn dummy(n: u32) -> Block {
        Block::dummy(n, vec![])
    }

    /// Peers answer filters, filter headers and blocks in order, so an answer to a later request
    /// ends the earlier ones, which go to another connection and release their charges. Returns
    /// what the other connection is asked for.
    #[test_case(vec![one_filter(1), one_filter(2)], filter_reply(2) => one_filter(1); "filters")]
    #[test_case(vec![get_cfheaders(1), get_cfheaders(2)], cfheaders(2) => get_cfheaders(1); "filter headers")]
    #[test_case(vec![getdata(&[&dummy(1)]), getdata(&[&dummy(2)])], NetworkMessage::Block(dummy(2)) => getdata(&[&dummy(1)]); "blocks")]
    #[test_case(vec![getdata(&[&dummy(1), &dummy(2)])], NetworkMessage::Block(dummy(2)) => getdata(&[&dummy(1)]); "blocks of one request")]
    #[test_case(vec![one_filter(1), getdata(&[&dummy(2)])], NetworkMessage::Block(dummy(2)) => one_filter(1); "a filter batch before a block")]
    fn an_answer_ends_the_requests_the_peer_skipped(
        asked: Vec<NetworkMessage>,
        reply: NetworkMessage,
    ) -> NetworkMessage {
        let rig = Rig::new();
        let owner = SubId::for_test(1);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        // One at a time: routed together, blocks go before filters.
        for (n, msg) in asked.iter().enumerate() {
            req(&rig.ledger, owner, n as u32, msg.clone(), classify(msg));
            let route = reserve_one(&rig.ledger, &peers[..1]);
            assert_eq!(&route.2, msg);
            assert_eq!(rig.send(&route), SendOutcome::Sent);
        }
        let tag = rig.deliver(peers[0].id, &reply).and_then(|matched| matched.tag);
        assert_eq!(tag.expect("the answered one's").last, asked.len() > 1);
        assert_eq!(rig.in_flight(peers[0].id), 0, "a skipped charge stayed");
        assert!(rig.ledger.route(&peers[..1], &ResponseCosts::new()).is_empty(), "asked again");
        let mut retry = rig.ledger.route(&peers, &ResponseCosts::new());
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].0, peers[1].id);
        retry.remove(0).2
    }

    /// The filters after a skipped batch are counted for it until the last one of the batch
    /// that was served, so neither says how big a reply is.
    #[test]
    fn a_skipped_batch_prices_nothing() {
        let rig = Rig::new();
        let (owner, peers) = (SubId::for_test(1), [TestRoutePeer::new(1)]);
        let peer = peers[0].id;
        let costs = Arc::new(ResponseCosts::new());
        rig.books.borrow_mut().insert(peer, Arc::new(CostLedger::new(costs.clone())));
        let ask = |batch: GetCFilters, filters: u32| {
            req_filters(&rig.ledger, owner, batch, filters);
            assert_eq!(rig.send(&reserve_one(&rig.ledger, &peers)), SendOutcome::Sent);
        };
        let last = |n: u32| rig.deliver(peer, &filter_reply(n)).unwrap().tag.unwrap().last;
        let expected = costs.cost(&one_filter(1));
        ask(range(1, 1), 1);
        ask(range(2, 3), 2);
        assert!(!last(2));
        assert!(last(3), "the served batch did not end");
        assert_eq!((costs.cost(&one_filter(1)), rig.in_flight(peer)), (expected, 0));
        ask(range(4, 4), 1);
        assert!(last(4));
        assert_ne!(costs.cost(&one_filter(1)), expected, "a served batch sizes the estimate");
    }

    /// A rescan cancels a batch whose reply still streams and asks for one that ends inside it.
    /// The old reply passes the new batch's last filter without ending it.
    #[test]
    fn an_old_reply_does_not_end_a_batch_of_the_rescan() {
        let (ledger, _) = pure_ledger();
        let (owner, peers) = (SubId::for_test(1), [TestRoutePeer::new(1)]);
        let old = req_filters(&ledger, owner, range(0, 3), 4);
        route_one(&ledger, &peers);
        assert!(ledger.cancel(old));
        let new = req_filters(&ledger, owner, range(1, 2), 2);
        let (peer, attempt, _) = route_one(&ledger, &peers);
        for n in 0..4 {
            assert!(is_late(&ledger, peer, &filter_reply(n)), "{n}");
        }
        assert_eq!(hit(&ledger, peer, &filter_reply(1)), Some((new, attempt)));
        assert!(tag_of(&ledger, peer, &filter_reply(2)).unwrap().last);
    }

    /// `slow` holds 1 MB, a tenth of its cap, and `fast` 256 KB, half its cap. Returns whether
    /// `msg` goes to `fast`.
    #[test_case(get_headers(1), 100 << 10, 1 << 20, 0 => true; "a header request goes to the shortest queue")]
    #[test_case(get_headers(1), 100 << 10, 0, 1 << 20 => true; "one still being measured is timed by its last two seconds")]
    #[test_case(get_headers(1), 0, 1 << 20, 0 => true; "a busy one that delivered nothing yet goes last")]
    #[test_case(get_headers(1), 0, 0, 0 => false; "the cap ratio while none has a rate")]
    #[test_case(get_blocks(&[1]), 100 << 10, 1 << 20, 0 => true; "a block request goes to the shortest queue")]
    #[test_case(get_blocks(&[1]), 100 << 10, 0, 1 << 20 => true; "a block request times one by its last two seconds")]
    #[test_case(get_cfilters(0), 100 << 10, 1 << 20, 0 => false; "bulk requests keep the cap ratio")]
    fn route_picks_the_connection_by_class(
        msg: NetworkMessage,
        slow_rate: u64,
        fast_rate: u64,
        fast_served: u64,
    ) -> bool {
        let (ledger, _) = pure_ledger();
        let mut peers = [1, 2].map(TestRoutePeer::new);
        (peers[0].bytes, peers[0].cap, peers[0].rate) = (1 << 20, 10 << 20, slow_rate);
        (peers[1].bytes, peers[1].cap, peers[1].rate) = (256 << 10, 512 << 10, fast_rate);
        peers[1].served = fast_served;
        req(&ledger, SubId::for_test(1), 0, msg.clone(), classify(&msg));
        reserve_one(&ledger, &peers).0 == peers[1].id
    }

    /// `expire` dates the silence it blames from the last answer the expired send waited behind.
    #[test]
    fn a_culprits_silence_began_at_its_last_answer() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        let peers = [TestRoutePeer::new(1)];
        req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        route_one(&ledger, &peers);
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, ..) = route_one(&ledger, &peers);
        clock.advance(Duration::from_secs(4));
        assert!(tag_of(&ledger, peer, &NetworkMessage::Block(block)).is_some());
        let answered = clock.steady();
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, answered)]));
    }

    /// A `notfound` for a block is an answer, after the send's timeout too, as a late block is.
    /// One for a transaction is not: the ledger tracks none.
    #[test]
    fn a_late_notfound_is_an_answer() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        let (peer, ..) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        assert!(ledger.expire().since.contains_key(&peer));
        ledger.not_found(peer, &[Inventory::Transaction(Txid::from_byte_array([1; 32]))]);
        assert_eq!(ledger.last_answer(peer), None);
        ledger.not_found(peer, &[Inventory::Block(block.block_hash())]);
        assert_eq!(ledger.last_answer(peer), Some(clock.steady()));
    }

    /// A reply that no request of its connection asked for is no answer, whatever its kind: it
    /// moves no deadline, and the request goes to another connection on time (BL-1439).
    #[test_case(NetworkMessage::Headers(vec![Header::dummy(90)]); "headers")]
    #[test_case(NetworkMessage::Block(Block::dummy(77, vec![])); "a block")]
    #[test_case(cfheaders(77); "filter headers")]
    #[test_case(filter_reply(77); "a filter")]
    #[test_case(NetworkMessage::NotFound(vec![Inventory::Block(Header::dummy(77).block_hash())]); "a block not found")]
    fn an_unasked_reply_is_no_answer(reply: NetworkMessage) {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (peer, ..) = route_one(&ledger, &peers[..1]);
        let sent = clock.steady();
        for _ in 0..TIMEOUT.as_secs() {
            clock.advance(Duration::from_secs(1));
            match &reply {
                NetworkMessage::NotFound(inv) => assert!(ledger.not_found(peer, inv).is_empty()),
                reply => assert!(ledger.response(peer, reply).is_none()),
            }
            assert_eq!(ledger.expire(), Expired::default());
        }
        assert_eq!(ledger.last_answer(peer), None);
        assert_eq!(ledger.deadline_horizon(peer), Horizon::At(sent + TIMEOUT));
        clock.advance(Duration::from_secs(1));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, sent)]));
        assert_eq!(route_one(&ledger, &peers).0, peers[1].id());
    }

    /// Sends `peer` a batch of 1000 filters and a request for filter headers after it, and returns
    /// the batch's request.
    fn batch_then_cfheaders(ledger: &RequestLedger, peer: &TestRoutePeer) -> RequestId {
        let owner = SubId::for_test(1);
        let peers = std::slice::from_ref(peer);
        let batch = req_filters(ledger, owner, range(1000, 1999), 1000);
        route_one(ledger, peers);
        req(ledger, owner, 0, get_cfheaders(5), Priority::CfHeaders);
        route_one(ledger, peers);
        batch
    }

    /// Sends one filter of `peer` per timeout, almost, until what it was asked expires, and returns
    /// how long that took and what expired.
    fn trickle(ledger: &RequestLedger, clock: &ManualClock, peer: PeerId) -> (Duration, Expired) {
        let since = clock.steady();
        loop {
            clock.advance(TIMEOUT - Duration::from_secs(1));
            ledger.response(peer, &filter_reply(77));
            let expired = ledger.expire();
            let held = clock.steady() - since;
            if expired != Expired::default() {
                return (held, expired);
            }
            assert!(held < BATCH_TIME * 2, "still held");
        }
    }

    /// One filter per timeout does not hold what the peer was asked after the batch: once the batch
    /// falls behind [`BATCH_TIME`], its filters are no answers, and another peer is asked.
    #[test_case(0, 82..=91; "from the start")]
    #[test_case(500, 361..=370; "after a fast half")]
    fn a_trickle_of_filters_holds_no_later_request(at_once: usize, end: RangeInclusive<u64>) {
        let (ledger, clock) = pure_ledger();
        let mut peers = [1, 2].map(TestRoutePeer::new);
        peers[0].cap = 1 << 40;
        batch_then_cfheaders(&ledger, &peers[0]);
        for _ in 0..at_once {
            ledger.response(peers[0].id, &filter_reply(77));
        }
        let (held, expired) = trickle(&ledger, &clock, peers[0].id);
        assert!(end.contains(&held.as_secs()), "held for {held:?}");
        assert_eq!(expired.culprits, HashSet::from([peers[0].id]));
        let answered = ledger.last_answer(peers[0].id).unwrap();
        assert_eq!(expired.since, HashMap::from([(peers[0].id, answered)]));
        let moved = ledger.route(&peers[1..], &ResponseCosts::new());
        assert!(moved.iter().any(|(.., msg)| *msg == get_cfheaders(5)), "{moved:?}");
    }

    /// The slowest line that finishes a batch within [`BATCH_TIME`] keeps it and what it was asked
    /// after it, also with a start that is as slow as a timeout allows. Its filters come `first`
    /// apart for [`BATCH_START`], then evenly.
    #[test_case(Duration::from_millis(600); "evenly")]
    #[test_case(TIMEOUT - Duration::from_secs(1); "a slow start")]
    fn the_slowest_line_that_finishes_a_batch_keeps_its_requests(first: Duration) {
        let (ledger, clock) = pure_ledger();
        let mut peer = TestRoutePeer::new(1);
        peer.cap = 1 << 40;
        let batch = batch_then_cfheaders(&ledger, &peer);
        let started = clock.steady();
        let elapsed = || clock.steady() - started;
        for n in 1..1000 {
            assert_eq!(ledger.response(peer.id, &filter_reply(77)).unwrap().tag.unwrap().id, batch);
            assert_eq!(ledger.last_answer(peer.id), Some(clock.steady()), "filter {n}");
            assert_eq!(ledger.expire(), Expired::default(), "filter {n}");
            clock.advance(match elapsed() < BATCH_START {
                true => first,
                false => (BATCH_TIME - elapsed()) / (1000 - n),
            });
        }
        assert!(elapsed() > BATCH_TIME - Duration::from_secs(2), "{:?}", elapsed());
        assert!(tag_of(&ledger, peer.id, &filter_reply(1999)).unwrap().last);
        clock.advance(TIMEOUT);
        assert_eq!(ledger.expire(), Expired::default());
        assert!(tag_of(&ledger, peer.id, &cfheaders(5)).unwrap().last);
    }

    /// The time our own reader is blocked is not the peer's, whether the batch's first filter came
    /// before it or was read meanwhile.
    #[test_case(true; "after the first filter")]
    #[test_case(false; "before the first filter")]
    fn a_batch_keeps_its_pace_while_its_reader_is_blocked(started: bool) {
        let (ledger, clock) = pure_ledger();
        let mut peer = TestRoutePeer::new(1);
        peer.cap = 1 << 40;
        batch_then_cfheaders(&ledger, &peer);
        let filter = || {
            ledger.response(peer.id, &filter_reply(77));
            assert_eq!(ledger.last_answer(peer.id), Some(clock.steady()));
        };
        if started {
            filter();
        }
        clock.advance(Duration::from_secs(1));
        ledger.block(peer.id, BlockReason::Park, clock.steady());
        clock.advance(BATCH_TIME * 2);
        filter();
        clock.advance(BATCH_TIME * 2);
        ledger.unblock(peer.id, BlockReason::Park, clock.steady());
        filter();
        clock.advance(TIMEOUT);
        assert_eq!(ledger.expire(), Expired::default());
        filter();
    }

    /// A batch has its own time, however long the one before it took.
    #[test]
    fn the_time_of_a_batch_starts_at_its_first_filter() {
        let (ledger, clock) = pure_ledger();
        let mut peer = TestRoutePeer::new(1);
        peer.cap = 1 << 40;
        let peers = std::slice::from_ref(&peer);
        for start in [1000, 2000] {
            req_filters(&ledger, SubId::for_test(1), range(start, start + 999), 1000);
            route_one(&ledger, peers);
        }
        for _ in 1..1000 {
            ledger.response(peer.id, &filter_reply(77));
            clock.advance(BATCH_TIME / 1000);
        }
        assert!(tag_of(&ledger, peer.id, &filter_reply(1999)).unwrap().last);
        for _ in 0..BATCH_START.as_secs() / 9 {
            clock.advance(TIMEOUT - Duration::from_secs(1));
            ledger.response(peer.id, &filter_reply(77));
            assert_eq!(ledger.last_answer(peer.id), Some(clock.steady()));
        }
    }

    /// Filters past the count a batch asked for are no answer to it either.
    #[test]
    fn filters_past_the_count_are_no_answer() {
        let (ledger, clock) = pure_ledger();
        req_filters(&ledger, SubId::for_test(1), range(0, 2), 3);
        let (peer, ..) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        for _ in 0..3 {
            clock.advance(Duration::from_secs(1));
            assert!(tag_of(&ledger, peer, &filter_reply(77)).is_some());
        }
        let last = clock.steady();
        for _ in 0..TIMEOUT.as_secs() {
            clock.advance(Duration::from_secs(1));
            ledger.response(peer, &filter_reply(77));
            assert_eq!(ledger.expire(), Expired::default());
        }
        clock.advance(Duration::from_secs(1));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, last)]));
    }

    /// An answer moves the deadlines of what was sent after its request, which waited behind it,
    /// and not of what was sent before, which the connection passed over.
    #[test_case(NetworkMessage::Block; "a block")]
    #[test_case(|block| NetworkMessage::NotFound(vec![Inventory::Block(block.block_hash())]); "a block not found")]
    fn an_answer_is_progress_for_later_sends_only(reply: fn(Block) -> NetworkMessage) {
        let (ledger, clock) = pure_ledger();
        let blocks = [1, 2].map(|n| Block::dummy(n, vec![]));
        let peers = [TestRoutePeer::new(1)];
        let send = |msg: NetworkMessage| {
            let priority = classify(&msg);
            req(&ledger, SubId::for_test(1), 0, msg, priority);
            route_one(&ledger, &peers).0
        };
        let peer = send(get_headers(1));
        send(getdata(&[&blocks[0]]));
        send(getdata(&[&blocks[1]]));
        let sent = clock.steady();
        clock.advance(TIMEOUT - Duration::from_secs(1));
        let [first, _] = blocks;
        match reply(first) {
            NetworkMessage::NotFound(inv) => _ = ledger.not_found(peer, &inv),
            block => assert!(tag_of(&ledger, peer, &block).is_some()),
        }
        let answered = clock.steady();
        clock.advance(Duration::from_secs(2));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, sent)]), "the headers");
        clock.advance(TIMEOUT - Duration::from_secs(2));
        assert_eq!(ledger.expire(), Expired::default());
        clock.advance(Duration::from_secs(1));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, answered)]), "the second block");
    }

    /// The reply to a send that timed out and left is an answer, once.
    #[test]
    fn a_late_reply_is_an_answer_once() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        let (peer, ..) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.expire();
        let reply = NetworkMessage::Block(block);
        let came = clock.steady();
        for _ in 0..2 {
            assert!(ledger.response(peer, &reply).is_none());
            assert_eq!(ledger.last_answer(peer), Some(came));
            clock.advance(Duration::from_secs(1));
        }
    }

    /// What was sent after a send that timed out and left waited behind its reply, so that reply,
    /// or a `notfound` for it, moves the deadlines of those sends.
    #[test_case(NetworkMessage::Block; "a block")]
    #[test_case(|block| NetworkMessage::NotFound(vec![Inventory::Block(block.block_hash())]); "a block not found")]
    fn a_late_reply_is_progress_for_later_sends(reply: fn(Block) -> NetworkMessage) {
        let (ledger, clock) = pure_ledger();
        let blocks = [1, 2].map(|n| Block::dummy(n, vec![]));
        let peers = [TestRoutePeer::new(1)];
        let mut on = None;
        for block in &blocks {
            req(&ledger, SubId::for_test(1), 0, getdata(&[block]), Priority::Blocks);
            on = Some(route_one(&ledger, &peers).0);
            clock.advance(Duration::from_secs(4));
        }
        let peer = on.expect("sent");
        clock.advance(TIMEOUT - Duration::from_secs(7));
        assert!(ledger.expire().since.contains_key(&peer), "the first block");
        let [first, _] = blocks;
        match reply(first) {
            NetworkMessage::NotFound(inv) => _ = ledger.not_found(peer, &inv),
            block => assert!(ledger.response(peer, &block).is_none()),
        }
        let came = clock.steady();
        clock.advance(TIMEOUT);
        assert_eq!(ledger.expire(), Expired::default());
        clock.advance(Duration::from_secs(1));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, came)]), "the second block");
    }

    /// A block that timed out on a connection and was sent to it again settles with the first
    /// reply. That one answers the first send: the replies to what was sent in between still
    /// count, and so does the reply to the second.
    #[test]
    fn a_late_reply_answers_the_first_send_of_its_block() {
        let (ledger, clock) = pure_ledger();
        let [again, between, behind] = [1, 2, 3].map(|n| Block::dummy(n, vec![]));
        let peers = [TestRoutePeer::new(1)];
        let send = |block: &Block| {
            let id = req(&ledger, SubId::for_test(1), 0, getdata(&[block]), Priority::Blocks);
            (id, route_one(&ledger, &peers).0)
        };
        send(&again);
        let (dropped, peer) = send(&between);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.expire();
        ledger.cancel(dropped);
        route_one(&ledger, &peers);
        send(&behind);
        let step = TIMEOUT - Duration::from_secs(1);
        clock.advance(step);
        assert!(tag_of(&ledger, peer, &NetworkMessage::Block(again.clone())).is_some());
        for late in [between, again.clone()] {
            clock.advance(step);
            assert!(ledger.response(peer, &NetworkMessage::Block(late)).is_none());
            assert_eq!(ledger.last_answer(peer), Some(clock.steady()));
            assert_eq!(ledger.expire(), Expired::default());
        }
        let last = clock.steady();
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.response(peer, &NetworkMessage::Block(again));
        assert_eq!(ledger.expire().since, HashMap::from([(peer, last)]), "each send counts once");
    }

    /// Headers say nothing of the blocks asked for before them, so a block that timed out still
    /// counts after them.
    #[test]
    fn headers_pass_no_late_block_over() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        let peers = [TestRoutePeer::new(1)];
        let id = req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        route_one(&ledger, &peers);
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.expire();
        ledger.cancel(id);
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, ..) = route_one(&ledger, &peers);
        assert!(ledger.response(peer, &NetworkMessage::Headers(vec![])).is_some());
        clock.advance(Duration::from_secs(1));
        ledger.response(peer, &NetworkMessage::Block(block));
        assert_eq!(ledger.last_answer(peer), Some(clock.steady()));
    }

    /// A connection that answers has passed over what it was sent earlier and has not answered,
    /// timed out or not, so a reply to that is no answer any more.
    #[test]
    fn a_reply_passed_over_is_no_answer() {
        let (ledger, clock) = pure_ledger();
        let blocks = [1, 2].map(|n| Block::dummy(n, vec![]));
        for block in &blocks {
            req(&ledger, SubId::for_test(1), 0, getdata(&[block]), Priority::Blocks);
            route_one(&ledger, &[TestRoutePeer::new(1)]);
        }
        let peer = TestRoutePeer::new(1).id;
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.expire();
        let came = clock.steady();
        for block in blocks.into_iter().rev() {
            assert!(ledger.response(peer, &NetworkMessage::Block(block)).is_none());
            assert_eq!(ledger.last_answer(peer), Some(came));
            clock.advance(Duration::from_secs(1));
        }
    }

    /// A connection that owes more late replies than are kept is still heard at the first of them,
    /// and not at one past the limit.
    #[test]
    fn the_first_late_replies_are_the_ones_kept() {
        let (ledger, clock) = pure_ledger();
        let blocks: Vec<_> =
            (0..LATE_REPLIES as u32 + 1).map(|n| Block::dummy(n, vec![])).collect();
        let peer = TestRoutePeer::new(1).id;
        for few in blocks.chunks(5) {
            let few: Vec<_> = few.iter().collect();
            req(&ledger, SubId::for_test(1), 0, getdata(&few), Priority::Blocks);
            route_one(&ledger, &[TestRoutePeer::new(1)]);
        }
        clock.advance(TIMEOUT + Duration::from_secs(1));
        ledger.expire();
        let hears = |block: &Block| {
            clock.advance(Duration::from_secs(1));
            ledger.response(peer, &NetworkMessage::Block(block.clone()));
            ledger.last_answer(peer) == Some(clock.steady())
        };
        assert!(hears(&blocks[0]));
        assert!(!hears(&blocks[LATE_REPLIES]));
    }

    /// Bytes of a message still arriving keep what the connection owes alive, a cancelled
    /// request too, for six timeouts after its last answer. They keep no hedge away.
    #[test]
    fn a_message_still_arriving_is_progress_up_to_a_bound() {
        for cancelled in [false, true] {
            let (ledger, clock) = pure_ledger();
            let block = Block::dummy(1, vec![]);
            let id = req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
            let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
            let (peer, ..) = route_one(&ledger, &peers[..1]);
            let sent = clock.steady();
            if cancelled {
                ledger.cancel(id);
            }
            for _ in 0..TIMEOUT.as_secs() * u64::from(ANSWER_TIMEOUTS) {
                clock.advance(Duration::from_secs(1));
                ledger.receiving(&[peer]);
                assert_eq!(ledger.expire(), Expired::default());
            }
            assert_eq!(hedge_one(&ledger, &peers).is_some(), !cancelled);
            clock.advance(Duration::from_secs(1));
            ledger.receiving(&[peer]);
            assert_eq!(ledger.expire().since, HashMap::from([(peer, sent)]), "{cancelled}");
        }
    }

    /// Only the connection the bytes come from makes progress, and none while its deadlines wait
    /// for us: they move by the time blocked alone.
    #[test]
    fn bytes_are_progress_on_their_own_connection_only() {
        let (ledger, clock) = pure_ledger();
        req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, ..) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        let start = clock.steady();
        let at = |secs| Horizon::At(start + TIMEOUT + Duration::from_secs(secs));
        clock.advance(Duration::from_secs(4));
        ledger.receiving(&[conn(2, 0)]);
        assert_eq!(ledger.deadline_horizon(peer), at(0));
        for all in [false, true] {
            let before = ledger.deadline_horizon(peer);
            if all {
                ledger.block_all(BlockReason::Budget, clock.steady());
                ledger.receiving(&[peer]);
                ledger.unblock_all(BlockReason::Budget, clock.steady());
            } else {
                ledger.block(peer, BlockReason::Park, clock.steady());
                ledger.receiving(&[peer]);
                ledger.unblock(peer, BlockReason::Park, clock.steady());
            }
            assert_eq!(ledger.deadline_horizon(peer), before, "all {all}");
        }
        ledger.receiving(&[peer]);
        assert_eq!(ledger.deadline_horizon(peer), at(4));
    }

    #[test]
    fn cancel_orphan_across_long_park() {
        let (ledger, clock) = pure_ledger();
        let id = req(&ledger, SubId::for_test(1), 0, get_headers(1), Priority::Headers);
        let (peer, _, _) = route_one(&ledger, &[TestRoutePeer::new(1)]);
        ledger.cancel(id);
        ledger.block(peer, BlockReason::Park, clock.steady());
        clock.advance(Duration::from_secs(3600));
        assert_eq!(ledger.expire(), Expired::default(), "the orphan's silence is ours");
        ledger.unblock(peer, BlockReason::Park, clock.steady());
        assert!(ledger.response(peer, &NetworkMessage::Headers(vec![])).is_some());
        clock.advance(TIMEOUT * 2);
        assert_eq!(ledger.expire(), Expired::default());
    }

    #[test]
    fn hedge_orphan_across_long_park() {
        let (ledger, clock) = pure_ledger();
        let block = Block::dummy(1, vec![]);
        req(&ledger, SubId::for_test(1), 0, getdata(&[&block]), Priority::Blocks);
        let peers = [TestRoutePeer::new(1), TestRoutePeer::new(2)];
        let (primary, _, _) = route_one(&ledger, &peers[..1]);
        clock.advance(HEDGE_AFTER);
        let (hedge, _, _) = hedge_one(&ledger, &peers).unwrap();
        assert!(tag_of(&ledger, hedge, &NetworkMessage::Block(block.clone())).unwrap().last);
        ledger.block(primary, BlockReason::Park, clock.steady());
        clock.advance(Duration::from_secs(3600));
        assert_eq!(ledger.expire(), Expired::default());
        ledger.unblock(primary, BlockReason::Park, clock.steady());
        clock.advance(TIMEOUT);
        assert_eq!(
            ledger.expire().unanswered,
            HashSet::from([primary]),
            "silence after the park counts"
        );
    }

    /// Requests the filters of blocks `start` to `stop`.
    fn range(start: u32, stop: u32) -> GetCFilters {
        GetCFilters {
            filter_type: 0,
            start_height: start,
            stop_hash: BlockHash::dummy(stop),
        }
    }

    fn get_headers(locator: u32) -> NetworkMessage {
        NetworkMessage::GetHeaders(GetHeadersMessage::new(
            vec![BlockHash::dummy(locator)],
            BlockHash::dummy(0),
        ))
    }

    fn get_cfilters(start: u32) -> NetworkMessage {
        NetworkMessage::GetCFilters(GetCFilters {
            filter_type: 0,
            start_height: start,
            stop_hash: BlockHash::dummy(9),
        })
    }

    fn get_cfheaders(stop: u32) -> NetworkMessage {
        NetworkMessage::GetCFHeaders(GetCFHeaders {
            filter_type: 0,
            start_height: 0,
            stop_hash: BlockHash::dummy(stop),
        })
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

    fn tx(n: u8) -> Inventory {
        Inventory::Transaction(Txid::from_byte_array([n; 32]))
    }

    fn conn(addr: u8, n: u64) -> PeerId {
        PeerId::for_test(test_socket_address(addr), n)
    }

    /// Losing a connection returns only its own sends to the queue. A late close of an old
    /// connection leaves the work of its replacement at the same address.
    #[test_case(conn(1, 0), conn(2, 0), conn(1, 0), &[0]; "another peer's work is untouched")]
    #[test_case(conn(1, 0), conn(1, 1), conn(1, 0), &[0]; "the closed connection gives its work back")]
    #[test_case(conn(1, 1), conn(2, 0), conn(1, 0), &[]; "a late close leaves the replacement's work")]
    fn losing_a_connection_requeues_only_its_requests(
        carrier_of_0: PeerId,
        carrier_of_1000: PeerId,
        gone: PeerId,
        expected: &[u32],
    ) {
        let (ledger, _) = pure_ledger();
        let owner = SubId::for_test(1);
        let peer = |id| TestRoutePeer {
            id,
            ..TestRoutePeer::new(0)
        };
        for (start, carrier) in [(0, carrier_of_0), (1000, carrier_of_1000)] {
            req_filters(&ledger, owner, range(start, start + 1), 2);
            route_one(&ledger, &[peer(carrier)]);
        }

        ledger.disconnected(gone);

        let requeued: Vec<u32> = ledger
            .route(&[peer(conn(9, 0))], &ResponseCosts::new())
            .into_iter()
            .map(|(_, _, msg)| match msg {
                NetworkMessage::GetCFilters(g) => g.start_height,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(requeued, expected);
        for (height, carrier) in [(0, carrier_of_0), (1000, carrier_of_1000)] {
            let on_wire = tag_of(&ledger, carrier, &filter_reply(height + 1)).is_some();
            assert_eq!(on_wire, !expected.contains(&height), "range {height} on its carrier");
        }
    }

    /// `slow` holds 1 MB at 100 KB/s, a 10 s queue at a tenth of its cap. `fast` holds
    /// 256 KB at `fast_rate`, half its cap. Returns which of them `msg` is routed to.
    #[test_case(get_headers(1), 1 << 20 => "fast"; "a header request goes to the shortest queue")]
    #[test_case(get_headers(1), 0 => "slow"; "a header request falls back to the cap ratio while a busy peer is unmeasured")]
    #[test_case(NetworkMessage::GetData(vec![block(1)]), 1 << 20 => "fast"; "a block request goes to the shortest queue")]
    #[test_case(NetworkMessage::GetData(vec![block(1)]), 0 => "slow"; "a block request falls back to the cap ratio while a busy peer is unmeasured")]
    #[test_case(get_cfilters(0), 1 << 20 => "slow"; "bulk requests keep the cap ratio")]
    fn route_picks_the_peer_by_class(msg: NetworkMessage, fast_rate: u64) -> &'static str {
        let (ledger, _) = pure_ledger();
        let slow = TestRoutePeer {
            bytes: 1 << 20,
            cap: 10 << 20,
            rate: 100 << 10,
            ..TestRoutePeer::new(1)
        };
        let fast = TestRoutePeer {
            bytes: 256 << 10,
            cap: 512 << 10,
            rate: fast_rate,
            ..TestRoutePeer::new(2)
        };
        let owner = SubId::for_test(1);
        match msg {
            NetworkMessage::GetCFilters(request) => req_filters(&ledger, owner, request, 1),
            msg => req(&ledger, owner, 0, msg.clone(), classify(&msg)),
        };
        match reserve_one(&ledger, &[slow, fast]).0 {
            id if id == conn(1, 0) => "slow",
            id if id == conn(2, 0) => "fast",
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
}
