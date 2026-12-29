//! mnxcheck (`-mnxcheck`): a `dash-mnlist` engine follows the masternode lists and quorums the
//! node's peers serve, as an SPV client does, and compares them with the node's own state at the
//! same block. It runs on its own thread over an engine kept in memory, and nothing but the log
//! and [`Counts`] sees what it finds.
//!
//! `Checker` picks a block every `CHECK_INTERVAL` blocks, asks for its list and for what the
//! engine then needs, and compares once nothing is outstanding. `Route` joins it to the message
//! thread: [`MnXCheckHandler`] passes on an `mnlistdiff` or `qrinfo` only from a peer the checker
//! has a request out to, and scores every other as the M2 stub does.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use dash_args::{ArgsManager, RuntimeError};
use dash_chain::{AncestryError, AnchoredAncestry, BlockRef, ChainError, ChainReader};
use dash_consensus::primitives::{P2pMnListDiff, P2pQrInfo};
use dash_consensus::validation::BlockValidationError;
use dash_consensus::{BlockId, HeaderCtx};
use dash_dml::mnlistdiff::QuorumKey;
use dash_dml::{MnList, StoreError};
use dash_evo::llmq::{MemberError, WORK_DIFF_DEPTH};
use dash_evo::sml::{SmlEntry, SmlList};
use dash_kv::{ErrorKind, GlobalFailStop};
use dash_mnlist::{
    Blame, ConfigError, LlmqConfig, MasternodeListEngine, MnChain, MnRequest, MnViewError, Mode,
    RequestKey,
};
use dash_num::CompactTarget;
use dash_p2p::policy::{self, Throw};
use dash_p2p::read::PeerCtx;
use dash_p2p::{CommandString, NetCore, OutMsg, PeerId};
use dash_p2p_core::{GetMnListDiff, GetQrInfo};
use dash_params::{ChainSetup, LlmqType, Network};
use dash_primitives::{BlockHash, MerkleRoot, QuorumHash};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::{ChainHandle, WaitError};
use dashd_chainstate::llmq::shadow::{MembersObservation, NotComparable};
use dashd_chainstate::store::AbortSink;
use dashd_chainstate::store::sites::UNCAUGHT_SITE;
use dashd_p2p::processing::eviction::fully_connected;
use dashd_p2p::processing::seams::ChainAccess;
use dashd_p2p::processing::stubs::{UNREQUESTED_REPLY_SCORE, unrequested_reply};
use dashd_p2p::{HandlerCx, NetHandler, Shared};

use super::chain::lock;
use crate::host::trace_thread;
use crate::instantsend::trip_and_abort;
use crate::rpc::evo::sml::{active_quorums, store_error};

/// Blocks between two checked blocks (SB0 §5.4).
const CHECK_INTERVAL: u32 = 16;

const COMMANDS: [CommandString; 2] = [CommandString::MNLISTDIFF, CommandString::QRINFO];

/// `-mnxcheck`: on unless the chain is mainnet's.
pub fn enabled(args: &ArgsManager, chain: &ChainSetup) -> Result<bool, RuntimeError> {
    args.get_bool_arg("-mnxcheck", chain.network != Network::Main)
}

/// How long the checker waits, and for what.
#[derive(Clone, Copy, Debug)]
struct Timing {
    /// Between two looks at the chain while no reply comes.
    tick: Duration,
    /// From first seeing a block to asking for its list, so that peers have it too.
    settle: Duration,
    /// For a reply.
    timeout: Duration,
    /// From a request that got no reply to asking that peer again. Core answers one it cannot
    /// serve with silence. A peer is pinged every 2 minutes and disconnected 20 minutes after a
    /// ping it has not answered (`net_processing.cpp` `PING_INTERVAL`, `net.h`
    /// `TIMEOUT_INTERVAL`), so no honest reply comes later.
    forget: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            tick: Duration::from_secs(1),
            settle: Duration::from_secs(10),
            timeout: Duration::from_secs(60),
            forget: Duration::from_secs(23 * 60),
        }
    }
}

/// What the comparisons found since the node started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub equal: u64,
    pub mismatch: u64,
    /// One side has no answer for that block.
    pub not_comparable: u64,
    /// The node could not read data that it should hold.
    pub failed: u64,
}

/// An `mnlistdiff` or `qrinfo` from a peer that was asked for one, not yet read.
struct Reply {
    from: PeerId,
    payload: Vec<u8>,
    ctx: PeerCtx,
}

enum Event {
    Reply(Reply),
    Stop,
}

/// What the message thread and the checker share.
struct Route {
    /// The reply each peer asked owes, at most one, kept until the peer answers, goes or has
    /// had [`Timing::forget`].
    owed: Mutex<HashMap<PeerId, CommandString>>,
    /// At most one reply per peer waits here, so the queue needs no bound of its own.
    events: Sender<Event>,
    stopped: AtomicBool,
}

impl Route {
    fn new() -> (Arc<Route>, Receiver<Event>) {
        let (events, received) = channel();
        let route = Route {
            owed: Mutex::default(),
            events,
            stopped: AtomicBool::new(false),
        };
        (Arc::new(route), received)
    }

    /// Whether `from` owed this reply, which it has now given.
    fn answered(&self, from: PeerId, cmd: &CommandString) -> bool {
        let mut owed = lock(&self.owed);
        let owes = owed.get(&from) == Some(cmd);
        if owes {
            owed.remove(&from);
        }
        owes
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        let _ = self.events.send(Event::Stop);
    }

    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
}

/// The owner of `mnlistdiff` and `qrinfo` while mnxcheck runs.
pub struct MnXCheckHandler(Arc<Route>);

impl NetHandler for MnXCheckHandler {
    fn commands(&self) -> &'static [CommandString] {
        &COMMANDS
    }

    /// The checker reads the reply on its own thread: a whole list's quorums hold hundreds of BLS
    /// points, which would keep the message thread from its other peers.
    // Core: v24.0.7 net_processing.cpp:5684-5686, :5769-5771 (never requested)
    fn process_message(
        &mut self,
        cx: &mut HandlerCx<'_>,
        cmd: &CommandString,
        payload: &[u8],
    ) -> Result<(), Throw> {
        if !self.0.answered(cx.id(), cmd) {
            cx.misbehaving(UNREQUESTED_REPLY_SCORE, &unrequested_reply(cmd, cx.id()));
            return Ok(());
        }
        // A checker that has stopped needs no reply.
        let _ = self.0.events.send(Event::Reply(Reply {
            from: cx.id(),
            payload: payload.to_vec(),
            ctx: cx.ctx,
        }));
        Ok(())
    }
}

/// The peers the checker asks.
trait CheckPeers: Send {
    /// The peers that may be asked for data up to `at`.
    fn usable(&self, at: &BlockRef) -> Vec<PeerId>;
    /// Whether `id` takes a `getqrinfo`: Core under `-blocksonly` disconnects who sends it one,
    /// and says in its `version` that it wants no transactions.
    // Core: net_processing.cpp:1582, :4411-4416; protocol.cpp:184-207
    fn takes_qrinfo(&self, id: PeerId) -> bool;
    fn connected(&self, id: PeerId) -> bool;
    /// `false` when the peer is gone.
    fn push(&self, id: PeerId, msg: OutMsg) -> bool;
}

struct NodePeers {
    core: Arc<NetCore>,
    shared: Arc<Shared>,
    chain: Arc<dyn ChainAccess>,
}

impl NodePeers {
    /// Whether `id` has announced a block on `at`'s chain, at or above it: Core scores a request
    /// for a block it does not have (`net_processing.cpp:5657`).
    fn has_block(&self, id: PeerId, at: &BlockRef) -> bool {
        let known = self.shared.peek_headers(id).and_then(|h| h.best_known_block);
        known.is_some_and(|known| self.chain.ancestor(known, at.height) == Some(at.id))
    }
}

impl CheckPeers for NodePeers {
    fn usable(&self, at: &BlockRef) -> Vec<PeerId> {
        let peers = self.core.peers();
        let usable = peers.iter().filter(|p| {
            p.conn_type().is_manual_or_full_outbound()
                && fully_connected(p)
                && !p.masternode_connection()
                && !p.masternode_probe()
                && self.has_block(p.id(), at)
        });
        usable.map(|p| p.id()).collect()
    }

    fn takes_qrinfo(&self, id: PeerId) -> bool {
        self.core.peer(id).is_some_and(|p| p.version_relay_txs())
    }

    fn connected(&self, id: PeerId) -> bool {
        self.core.peer(id).is_some()
    }

    fn push(&self, id: PeerId, msg: OutMsg) -> bool {
        self.shared.push_to(id, msg)
    }
}

/// The node's header chain as it stood when `tip` was its tip.
struct ChainAt<'a> {
    reader: &'a ChainReader,
    tip: BlockRef,
}

fn chain_error(e: ChainError) -> AncestryError {
    match e {
        ChainError::Storage(e) => AncestryError::Storage(e),
        e => AncestryError::Storage(dash_chain::StoreError::Corrupt(e.to_string())),
    }
}

impl ChainAt<'_> {
    fn entry(&self, id: BlockId) -> Result<dash_chain::EntryView, AncestryError> {
        self.reader.try_entry(id).map_err(chain_error)?.ok_or(AncestryError::Retired)
    }
}

impl AnchoredAncestry for ChainAt<'_> {
    fn floor(&self) -> u32 {
        self.reader.floor()
    }

    fn header(&self, id: BlockId) -> Result<HeaderCtx, AncestryError> {
        let e = self.entry(id)?;
        Ok(HeaderCtx {
            height: e.height,
            hash: e.hash,
            time: e.header.time(),
            bits: CompactTarget::new(e.header.bits()),
            version: e.header.version(),
            mtp: e.mtp,
            chain_work: e.chain_work,
        })
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Result<Option<BlockId>, AncestryError> {
        self.reader.try_ancestor(id, height).map_err(chain_error)
    }

    fn prev(&self, id: BlockId) -> Result<Option<BlockId>, AncestryError> {
        Ok(self.entry(id)?.prev)
    }
}

impl MnChain for ChainAt<'_> {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        let Some(id) = self.reader.try_lookup(hash).map_err(chain_error)? else {
            return Ok(None);
        };
        Ok((self.entry(id)?.height <= self.tip.height).then_some(id))
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        Ok(self.tip)
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        let entry = self.reader.try_entry(id).map_err(chain_error)?;
        Ok(entry.map(|e| e.header.merkle_root()))
    }
}

/// Why the checker ended before it was stopped.
#[derive(Debug)]
enum Ended {
    /// It was stopped between two reads, or V was, which reports its own reason.
    Stopped,
    /// A store read failed.
    Fault(String),
}

impl From<WaitError> for Ended {
    fn from(_: WaitError) -> Self {
        Ended::Stopped
    }
}

fn fault(e: impl fmt::Display) -> Ended {
    Ended::Fault(e.to_string())
}

/// The node's answer, `None` where it has none to compare.
fn node_answer<T>(answer: Result<Option<T>, StoreError>) -> Result<Option<T>, Ended> {
    match answer {
        Ok(answer) => Ok(answer),
        Err(StoreError::NotBuilt(_) | StoreError::ListUnavailable(_)) => Ok(None),
        Err(e) => Err(fault(e)),
    }
}

/// The engine's roster, `None` where it has none or lacks an input, such as a list it has dropped.
fn engine_roster(
    roster: Result<Option<Vec<SmlEntry>>, MemberError<MnViewError>>,
) -> Result<Option<Vec<SmlEntry>>, Ended> {
    match roster {
        Ok(roster) => Ok(roster),
        Err(MemberError::View(MnViewError::Storage(e))) => Err(fault(e)),
        Err(MemberError::Ehf(e)) => Err(fault(e)),
        Err(MemberError::Missing(_) | MemberError::View(_) | MemberError::UnknownLlmqType(_)) => {
            Ok(None)
        }
    }
}

/// The block being checked.
struct Target {
    at: BlockRef,
    ask_from: Instant,
    /// Not yet compared or given up.
    open: bool,
}

/// A request out to a peer.
struct Asked {
    request: MnRequest,
    /// The block a `getqrinfo`'s cycle diff targets.
    work: Option<BlockHash>,
    /// `None` once the checker no longer waits for it.
    deadline: Option<Instant>,
    /// When the peer may be asked again without a reply.
    forget: Instant,
}

/// Test-only changes to the node's side of a comparison.
#[cfg(test)]
#[derive(Default)]
struct Plant {
    list: Option<fn(&mut SmlList)>,
    quorums: Option<fn(&mut BTreeSet<QuorumKey>)>,
    roster: Option<fn(&mut NodeRoster)>,
}

#[cfg(test)]
fn planted<T>(mut value: T, plant: Option<fn(&mut T)>) -> T {
    if let Some(plant) = plant {
        plant(&mut value);
    }
    value
}

/// The node's state after one block.
struct NodeState {
    list: Arc<MnList>,
    quorums: BTreeSet<QuorumKey>,
}

/// The node's members of one quorum.
enum NodeRoster {
    Known(Vec<SmlEntry>),
    /// The block left the chain, or pruning took a block the roster is computed from.
    Unknown,
    /// A block the roster is computed from did not read, in a node that never pruned one.
    Unreadable,
}

impl NodeRoster {
    fn of(observed: MembersObservation, have_pruned: bool) -> NodeRoster {
        match observed {
            MembersObservation::Comparable {
                roster,
                ..
            } => NodeRoster::Known(roster),
            MembersObservation::NotComparable(NotComparable::PrunedWorkBlock) if have_pruned => {
                NodeRoster::Unknown
            }
            MembersObservation::NotComparable(NotComparable::PrunedWorkBlock) => {
                NodeRoster::Unreadable
            }
        }
    }
}

struct Checker {
    engine: MasternodeListEngine,
    cfg: LlmqConfig,
    v: ChainHandle,
    peers: Box<dyn CheckPeers>,
    /// `-blocksonly`, under which a `qrinfo` ends the connection that brings it.
    blocks_only: bool,
    route: Arc<Route>,
    timing: Timing,
    counts: Arc<Mutex<Counts>>,
    target: Option<Target>,
    /// What has been asked for, and its block's height: nothing is asked for twice.
    asked: HashMap<RequestKey, u32>,
    out: HashMap<PeerId, Asked>,
    #[cfg(test)]
    plant: Plant,
}

impl Checker {
    fn run(mut self, events: &Receiver<Event>) -> Result<(), Ended> {
        loop {
            match events.recv_timeout(self.timing.tick) {
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
                Ok(Event::Reply(reply)) => self.reply(&reply)?,
                Err(RecvTimeoutError::Timeout) => {}
            }
            // The stop may wait behind other peers' replies.
            if self.route.stopped() {
                return Ok(());
            }
            self.tick(Instant::now())?;
        }
    }

    fn tick(&mut self, now: Instant) -> Result<(), Ended> {
        self.expire(now);
        if self.v.view_handle().ibd_service_cache() {
            return Ok(());
        }
        if let Some(at) = self.target.as_ref().filter(|t| t.open && t.ask_from <= now).map(|t| t.at)
        {
            self.advance(at, now)?;
        }
        self.retarget(now);
        Ok(())
    }

    fn waiting(&self) -> bool {
        self.out.values().any(|a| a.deadline.is_some())
    }

    fn close(&mut self) {
        if let Some(target) = &mut self.target {
            target.open = false;
        }
    }

    /// Counts the list and the quorum set of a block that is not compared.
    fn not_compared(&self, at: BlockRef, why: &str) {
        lock(&self.counts).not_comparable += 2;
        tracing::debug!(target: "llmq", "masternode cross-check: block {} not compared: {why}", at.hash);
    }

    /// Gives up on overdue requests and on those of peers that have gone.
    fn expire(&mut self, now: Instant) {
        let mut failed = Vec::new();
        let (peers, route) = (&self.peers, &self.route);
        self.out.retain(|peer, asked| {
            let connected = peers.connected(*peer);
            if (!connected || asked.deadline.is_some_and(|d| d <= now))
                && asked.deadline.take().is_some()
            {
                failed.push((*peer, asked.request.key()));
            }
            let keep = connected && now < asked.forget;
            if !keep {
                lock(&route.owed).remove(peer);
            }
            keep
        });
        for (peer, key) in failed {
            tracing::debug!(target: "llmq", "masternode cross-check: no reply to {key:?} from peer={peer}");
            self.engine.request_failed(key);
        }
    }

    /// Applies a reply, or drops it when the checker has stopped waiting for it or it does not
    /// answer the request. The peer was asked, so it is not scored.
    fn reply(&mut self, reply: &Reply) -> Result<(), Ended> {
        let Some(asked) = self.out.remove(&reply.from) else {
            return Ok(());
        };
        let key = asked.request.key();
        let mut data = reply.payload.as_slice();
        let read = match &asked.request {
            MnRequest::MnListDiff {
                base,
                target,
                ..
            } => policy::read::<P2pMnListDiff>(&mut data, &reply.ctx)
                .ok()
                .filter(|d| {
                    d.block_hash() == *target && d.base_block_hash() == base.unwrap_or(null())
                })
                .map(|d| Payload::Diff(Box::new(d))),
            MnRequest::QrInfo {
                ..
            } => policy::read::<P2pQrInfo>(&mut data, &reply.ctx)
                .ok()
                .filter(|q| Some(q.diff_h().block_hash()) == asked.work)
                .map(|q| Payload::QrInfo(Box::new(q))),
        };
        let Some(at) = self.target.as_ref().filter(|_| asked.deadline.is_some()).map(|t| t.at)
        else {
            return Ok(());
        };
        let Some(read) = read else {
            tracing::debug!(target: "llmq", "masternode cross-check: peer={} sent something else for {key:?}", reply.from);
            self.engine.request_failed(key);
            return Ok(());
        };
        let reader = self.v.reader().clone();
        let chain = ChainAt {
            reader: &reader,
            tip: at,
        };
        let applied = match &read {
            Payload::Diff(d) => self.engine.apply_diff(d, &chain, &self.cfg),
            Payload::QrInfo(q) => self.engine.apply_qrinfo(q, &chain, &self.cfg),
        };
        if let Err(e) = applied {
            if e.blame() == Blame::Storage {
                return Err(fault(e));
            }
            tracing::debug!(target: "llmq", "masternode cross-check: {key:?} from peer={} refused: {e}", reply.from);
            self.engine.request_failed(key);
        }
        Ok(())
    }

    /// Asks for what the engine still needs at `at`, or compares when it needs nothing more.
    fn advance(&mut self, at: BlockRef, now: Instant) -> Result<(), Ended> {
        let view = self.v.view_handle();
        if !view.contains(&view.view(), at.id) {
            self.not_compared(at, "it left the chain");
            let gone = RequestKey::MnListDiff(at.hash);
            for asked in self.out.values_mut().filter(|a| a.request.key() == gone) {
                asked.deadline = None;
            }
            self.close();
            return Ok(());
        }
        let wants = self.wants(at)?;
        if !wants.is_empty() {
            let mut free = self.peers.usable(&at);
            free.retain(|id| !self.out.contains_key(id));
            // A different peer first each time, so that one bad peer does not answer for every
            // block.
            if !free.is_empty() {
                let first = self.asked.len() % free.len();
                free.rotate_left(first);
            }
            for request in wants {
                let qrinfo = matches!(request, MnRequest::QrInfo { .. });
                let suits = |id: &PeerId| !qrinfo || self.peers.takes_qrinfo(*id);
                if let Some(i) = free.iter().position(suits) {
                    self.ask(free.remove(i), request, at, now)?;
                }
            }
        } else if !self.waiting() {
            self.compare(at)?;
            self.close();
        }
        Ok(())
    }

    /// The requests not yet made: the list at `at`, then what the engine asks for over it.
    fn wants(&mut self, at: BlockRef) -> Result<Vec<MnRequest>, Ended> {
        let reader = self.v.reader().clone();
        let chain = ChainAt {
            reader: &reader,
            tip: at,
        };
        if self.engine.list(at.id).is_none() {
            if self.asked.contains_key(&RequestKey::MnListDiff(at.hash)) {
                return Ok(Vec::new());
            }
            let base = self.engine.tip_diff_base(&chain).map_err(fault)?;
            return Ok(vec![MnRequest::MnListDiff {
                base: base.map(|(_, hash)| hash),
                target: at.hash,
                target_height: at.height,
            }]);
        }
        let peers = self.peers.usable(&at);
        let no_qrinfo = self.blocks_only
            || !peers.is_empty() && !peers.iter().any(|id| self.peers.takes_qrinfo(*id));
        let mut wants = Vec::new();
        for request in self.engine.requests() {
            let key = request.key();
            if self.out.values().any(|a| a.deadline.is_some() && a.request.key() == key) {
                continue;
            }
            let barred = no_qrinfo && matches!(request, MnRequest::QrInfo { .. });
            if barred || self.asked.contains_key(&key) {
                self.engine.request_failed(key);
            } else {
                wants.push(request);
            }
        }
        // The `getqrinfo`s choose first, as not every peer takes one.
        wants.sort_by_key(|w| !matches!(w, MnRequest::QrInfo { .. }));
        Ok(wants)
    }

    fn ask(
        &mut self,
        peer: PeerId,
        request: MnRequest,
        at: BlockRef,
        now: Instant,
    ) -> Result<(), Ended> {
        let mut payload = Vec::new();
        let (cmd, owed, height, work) = match &request {
            MnRequest::MnListDiff {
                base,
                target,
                target_height,
            } => {
                GetMnListDiff::new(base.unwrap_or(null()), *target).encode(&mut payload);
                (CommandString::GETMNLISTD, CommandString::MNLISTDIFF, *target_height, None)
            }
            MnRequest::QrInfo {
                request,
                request_height,
                bases,
            } => {
                GetQrInfo::new(bases.clone(), *request, false).encode(&mut payload);
                let height = request_height.saturating_sub(WORK_DIFF_DEPTH);
                let reader = self.v.reader();
                let work = reader.try_ancestor(at.id, height).map_err(fault)?;
                let work = work.and_then(|id| reader.entry(id)).map(|e| e.hash);
                (CommandString::GETQRINFO, CommandString::QRINFO, *request_height, work)
            }
        };
        lock(&self.route.owed).insert(peer, owed);
        if !self.peers.push(peer, OutMsg::new(cmd, payload)) {
            lock(&self.route.owed).remove(&peer);
            return Ok(());
        }
        self.asked.insert(request.key(), height);
        let asked = Asked {
            request,
            work,
            deadline: Some(now + self.timing.timeout),
            forget: now + self.timing.forget,
        };
        self.out.insert(peer, asked);
        Ok(())
    }

    /// Takes the newest block to check once the last one is done with. One whose requests found no
    /// peer gives way too.
    fn retarget(&mut self, now: Instant) {
        if self.waiting() && self.target.as_ref().is_some_and(|t| t.open) {
            return;
        }
        let handle = self.v.view_handle();
        let view = handle.view();
        if !view.snap.has_tip() {
            return;
        }
        let height = view.snap.tip.tip_height / CHECK_INTERVAL * CHECK_INTERVAL;
        if height == 0 || height < self.cfg.dip3_height() {
            return;
        }
        let Some(entry) = handle.at(&view, height).and_then(|id| handle.entry(id)) else {
            return;
        };
        if self.target.as_ref().is_some_and(|t| t.at.id == entry.id) {
            return;
        }
        if let Some(old) = self.target.as_ref().filter(|t| t.open) {
            self.not_compared(old.at, "a newer block came before its data");
        }
        self.target = Some(Target {
            at: BlockRef {
                id: entry.id,
                hash: entry.hash,
                height,
            },
            ask_from: now + self.timing.settle,
            open: true,
        });
        let history = self.cfg.history_blocks();
        self.asked.retain(|_, asked| asked.saturating_add(history) >= height);
    }

    /// Compares the engine's list, quorum set and rosters at `at` with the node's.
    fn compare(&mut self, at: BlockRef) -> Result<(), Ended> {
        let Some(theirs) = self.engine.shadow_list(at.id) else {
            self.not_compared(at, "no peer gave a list that verified");
            return Ok(());
        };
        let Some(node) = self.node_state(at)? else {
            self.not_compared(at, "the node has no state for it");
            return Ok(());
        };
        let list = node.list.project_sml();
        #[cfg(test)]
        let list = planted(list, self.plant.list);
        self.compare_lists(at, list, SmlList::clone(&theirs.sml));

        // Before the CbTx commits to the quorums, a peer's set proves nothing.
        if !self.engine.has_authenticated_set(at.id) {
            lock(&self.counts).not_comparable += 1;
            return Ok(());
        }
        let ours = node.quorums;
        #[cfg(test)]
        let ours = planted(ours, self.plant.quorums);
        let keys = theirs
            .quorums
            .iter()
            .map(|(qc, _)| (qc.llmq_type().to_base(), *qc.quorum_hash().as_bytes()));
        let theirs: BTreeSet<QuorumKey> = keys.collect();
        self.compared(ours == theirs);
        if ours != theirs {
            mismatch(
                at,
                "quorum set",
                format_args!("{}", Quorums(ours.difference(&theirs))),
                format_args!("{}", Quorums(theirs.difference(&ours))),
            );
        }
        for key in ours.intersection(&theirs) {
            if self.route.stopped() {
                return Err(Ended::Stopped);
            }
            self.compare_members(at, key)?;
        }
        let Counts {
            equal,
            mismatch,
            not_comparable,
            failed,
        } = *lock(&self.counts);
        tracing::info!(
            "Masternode cross-check: compared block {} height {}; so far {equal} equal, \
             {mismatch} mismatched, {not_comparable} not comparable, {failed} failed",
            at.hash,
            at.height
        );
        Ok(())
    }

    fn compared(&self, equal: bool) {
        let mut counts = lock(&self.counts);
        if equal {
            counts.equal += 1;
        } else {
            counts.mismatch += 1;
        }
    }

    fn compare_lists(&self, at: BlockRef, mut ours: SmlList, mut theirs: SmlList) {
        let roots = (ours.merkle_root(), theirs.merkle_root());
        self.compared(roots.0 == roots.1);
        if roots.0 == roots.1 {
            return;
        }
        let root = |root: Result<MerkleRoot, BlockValidationError>| {
            root.map_or_else(|e| format!("none ({e:?})"), |root| root.to_string())
        };
        let differs = |a: &SmlList, b: &SmlList| {
            let found = a
                .entries()
                .iter()
                .find(|e| b.get(&e.pro_reg_tx_hash).is_none_or(|other| other.hash() != e.hash()));
            found.cloned()
        };
        mismatch(
            at,
            "masternode list root",
            format_args!("{}, first entry of its own {:?}", root(roots.0), differs(&ours, &theirs)),
            format_args!("{}, first entry of its own {:?}", root(roots.1), differs(&theirs, &ours)),
        );
    }

    /// Compares one quorum's members, when SPV uses its type.
    fn compare_members(&self, at: BlockRef, key: &QuorumKey) -> Result<(), Ended> {
        let llmq_type = LlmqType::from_base(key.0);
        if !self.cfg.is_used(llmq_type) {
            return Ok(());
        }
        let reader = self.v.reader();
        let chain = ChainAt {
            reader,
            tip: at,
        };
        let Some(base) = reader.try_lookup(&BlockHash::from(key.1)).map_err(fault)? else {
            lock(&self.counts).not_comparable += 1;
            return Ok(());
        };
        let params = self.cfg.params().consensus.llmq(llmq_type);
        let rotated = params.is_some_and(|p| p.use_rotation);
        let theirs = if rotated {
            // Of a rotated quorum SPV has the roster its commitment verified under, over the
            // rows peers sent.
            self.engine.shadow_verified_members(at.id, llmq_type, base, &chain, &self.cfg)
        } else {
            self.engine.shadow_members(llmq_type, base, &chain, &self.cfg).map(Some)
        };
        let Some(theirs) = engine_roster(theirs)? else {
            lock(&self.counts).not_comparable += 1;
            return Ok(());
        };
        let ours = self.node_roster(at, llmq_type, base)?;
        #[cfg(test)]
        let ours = planted(ours, self.plant.roster);
        // A commitment confirms its signers only, so the other members rest on the peer's word,
        // unless the engine has Core's own rows.
        let rows = if rotated {
            " (perhaps by one peer's rows)"
        } else {
            ""
        };
        let quorum = format!("quorum {}:{}{rows}", key.0, QuorumHash::from(key.1));
        let ours = match ours {
            NodeRoster::Known(ours) => ours,
            NodeRoster::Unknown => {
                lock(&self.counts).not_comparable += 1;
                return Ok(());
            }
            NodeRoster::Unreadable => {
                lock(&self.counts).failed += 1;
                tracing::warn!(
                    "Masternode cross-check failed for the members of {quorum} at block {}: a \
                     block they are computed from could not be read",
                    at.hash
                );
                return Ok(());
            }
        };
        // By the hashes the root commits to: a reply leaves out fields its version has no use for.
        let leaves = |roster: &[SmlEntry]| roster.iter().map(SmlEntry::hash).collect::<Vec<_>>();
        let (our_leaves, their_leaves) = (leaves(&ours), leaves(&theirs));
        self.compared(our_leaves == their_leaves);
        if our_leaves != their_leaves {
            let first = our_leaves.iter().zip(&their_leaves).take_while(|(a, b)| a == b).count();
            mismatch(
                at,
                format_args!("member {first} of {quorum}"),
                format_args!("{:?} of {}", ours.get(first), ours.len()),
                format_args!("{:?} of {}", theirs.get(first), theirs.len()),
            );
        }
        Ok(())
    }

    /// The node's list and active quorums after `at`, read in one V turn; `None` once `at` has
    /// left the chain, or where the node cannot answer.
    fn node_state(&self, at: BlockRef) -> Result<Option<NodeState>, Ended> {
        let read = self.v.on_v(move |on_v, q| -> Result<Option<NodeState>, StoreError> {
            if !q.chain.active_contains_private(at.id) {
                return Ok(None);
            }
            let Some(list) = q.bind(on_v).observe_list(at.id).map_err(store_error)? else {
                return Ok(None);
            };
            let quorums = q.evo_view().with_qc(q.bls(), |qc| active_quorums(qc, at.id));
            Ok(Some(NodeState {
                list,
                quorums: quorums.map_err(store_error)??,
            }))
        });
        node_answer(read.recv()?)
    }

    /// The members consensus uses for the quorum at `base`, as [`Self::node_state`] answers. Each
    /// quorum has a V turn of its own, so that V's other work runs between them.
    fn node_roster(
        &self,
        at: BlockRef,
        llmq_type: LlmqType,
        base: BlockId,
    ) -> Result<NodeRoster, Ended> {
        let read = self.v.on_v(move |on_v, q| -> Result<Option<NodeRoster>, StoreError> {
            if !q.chain.active_contains_private(at.id) {
                return Ok(None);
            }
            let observed = q.bind(on_v).observe_members(llmq_type, base).map_err(store_error)?;
            Ok(Some(NodeRoster::of(observed, q.have_pruned)))
        });
        Ok(node_answer(read.recv()?)?.unwrap_or(NodeRoster::Unknown))
    }
}

/// A reply that names what was asked for.
enum Payload {
    Diff(Box<P2pMnListDiff>),
    QrInfo(Box<P2pQrInfo>),
}

fn null() -> BlockHash {
    BlockHash::from([0; 32])
}

/// The one line a mismatch logs, the only one that starts with `mnxcheck`.
fn mismatch(
    at: BlockRef,
    part: impl fmt::Display,
    node: fmt::Arguments<'_>,
    peers: fmt::Arguments<'_>,
) {
    tracing::info!(
        "mnxcheck: block {} height {}: {part} differs: node {node}; peers {peers}",
        at.hash,
        at.height
    );
}

/// Quorums as `type:hash`, for a mismatch.
struct Quorums<I>(I);

impl<'a, I: Iterator<Item = &'a QuorumKey> + Clone> fmt::Display for Quorums<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("only [")?;
        for (i, (llmq_type, hash)) in self.0.clone().enumerate() {
            let comma = if i == 0 {
                ""
            } else {
                ", "
            };
            write!(f, "{comma}{llmq_type}:{}", QuorumHash::from(*hash))?;
        }
        f.write_str("]")
    }
}

/// The checker's thread, from the attach that builds it to the shutdown that joins it.
pub struct MnXCheck {
    route: Arc<Route>,
    counts: Arc<Mutex<Counts>>,
    /// Until [`Self::start`].
    parts: Option<(Checker, Receiver<Event>)>,
    thread: Option<JoinHandle<()>>,
}

impl MnXCheck {
    /// The checker over `v`, asking `core`'s peers through `shared`, not started; and the handler
    /// its replies come through.
    ///
    /// # Errors
    ///
    /// The chain's quorum types are not ones the engine takes.
    pub fn new(
        v: &ChainHandle,
        core: &Arc<NetCore>,
        shared: &Arc<Shared>,
        chain: Arc<dyn ChainAccess>,
    ) -> Result<(MnXCheck, MnXCheckHandler), ConfigError> {
        let peers = NodePeers {
            core: Arc::clone(core),
            shared: Arc::clone(shared),
            chain,
        };
        let config = core.config();
        let checker = Self::over(v, &config.params, Box::new(peers), config.blocks_only)?;
        let handler = MnXCheckHandler(Arc::clone(&checker.route));
        Ok((checker, handler))
    }

    fn over(
        v: &ChainHandle,
        params: &Arc<ChainSetup>,
        peers: Box<dyn CheckPeers>,
        blocks_only: bool,
    ) -> Result<MnXCheck, ConfigError> {
        let cfg = LlmqConfig::new(Arc::clone(params))?;
        let (route, events) = Route::new();
        let counts = Arc::<Mutex<Counts>>::default();
        let checker = Checker {
            engine: MasternodeListEngine::new(Mode::Shadow),
            cfg,
            v: v.clone(),
            peers,
            blocks_only,
            route: Arc::clone(&route),
            timing: Timing::default(),
            counts: Arc::clone(&counts),
            target: None,
            asked: HashMap::new(),
            out: HashMap::new(),
            #[cfg(test)]
            plant: Plant::default(),
        };
        Ok(MnXCheck {
            route,
            counts,
            parts: Some((checker, events)),
            thread: None,
        })
    }

    pub fn counts(&self) -> Counts {
        *lock(&self.counts)
    }

    /// Tells the checker to end, without waiting for it.
    pub fn interrupter(&self) -> Arc<dyn Fn() + Send + Sync> {
        let route = Arc::clone(&self.route);
        Arc::new(move || route.stop())
    }

    /// Starts the thread; a second start does nothing. A failed store read trips `latch` and
    /// aborts the node once through `abort`, as the node's other workers do.
    ///
    /// # Errors
    ///
    /// The thread could not be spawned.
    pub fn start(
        &mut self,
        latch: GlobalFailStop,
        abort: Arc<dyn AbortSink>,
    ) -> std::io::Result<()> {
        let Some((checker, events)) = self.parts.take() else {
            return Ok(());
        };
        self.thread = Some(trace_thread("mnshadow", move || {
            if let Err(Ended::Fault(e)) = checker.run(&events) {
                let message = format!("masternode cross-check: {e}");
                trip_and_abort(&latch, &*abort, UNCAUGHT_SITE, ErrorKind::Other, message);
            }
        })?);
        Ok(())
    }
}

/// Ends the checker and joins it: at most one V turn or one reply's checks away.
impl Drop for MnXCheck {
    fn drop(&mut self) {
        self.route.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
