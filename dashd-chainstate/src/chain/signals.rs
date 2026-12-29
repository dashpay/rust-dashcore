//! `ValidationSignals`: Core's `CMainSignals` (CH1-node §8.2, DEC-153).
//!
//! - **Queued** signals go to a FIFO run on the signals thread, Core's
//!   `SingleThreadedSchedulerClient`: [`ValidationSignals::enqueue`] is O(1) under a leaf and
//!   never waits for the consumer (DEC-152); V, inside a hold, stages them in [`Staged`] and
//!   [`ValidationSignals::splice`]s the whole list at the release. Each runs over the listeners
//!   current at dispatch, as Core's `Iterate` does.
//! - **Synchronous** signals iterate the listeners inline on the caller (V), with V-evaluated
//!   facts as arguments (LO-5, §2.5).
//! - **Backpressure** is only [`ValidationSignals::limit_queue`] and
//!   [`ValidationSignals::sync`], Core's `LimitValidationInterfaceQueue` and
//!   `SyncWithValidationInterfaceQueue`; both wait through a [`ServiceWait`], which on V services
//!   class R and M commands (§2.4). A marked task never waits (LO-9).
//!
//! - **Holds** (LK1a F): a queued `BlockConnected` listener may hand work to its own thread and
//!   answer [`Cont::Pending`]; the signals thread then runs nothing else until that work's
//!   [`Ticket`] completes, and resumes the event's remaining listeners. Core runs the coinbase
//!   ChainLock inside `PeerManagerImpl::BlockConnected` (`net_processing.cpp:2167-2169` at
//!   v24.0.0), before every later callback. A held event counts as running, so
//!   [`ValidationSignals::callbacks_pending`] excludes it, as Core's does for the running
//!   callback (`scheduler.cpp:145-155`, `:196-199` at v24.0.0).
//!
//! The signals thread carries the no-wait marker: listeners post, they never await a reply.

mod fifo;
mod flight;
mod lines;

use std::collections::LinkedList;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use arc_swap::ArcSwap;
use dash_chain::EntryView;
use dash_consensus::{Block, BlockId, TxRef};
use dash_dml::{MnList, MnListDiff};
use dash_evo::locks::RecoveredSig;
use dash_p2p_core::IsdLock;
use dash_primitives::BlockHash;

use super::command::BlockState;
use super::locks::ChainLockSig;
use super::reply::{
    NoWaitGuard, NodeJoinHandle, WaitError, no_wait_marked, panic_message, spawn_thread,
};
use super::seams::{AbortSink, RemovalReason, ShutdownFlag};
#[cfg(all(test, feature = "alloc-tag", not(loom), not(miri)))]
pub(crate) use fifo::LEAF_ALLOCS;
pub use fifo::Outcome;
use fifo::{Fifo, Refused, Step, Work};
use flight::FlightSlot;
use lines::Entry;

/// A `CValidationInterface` listener. Every method defaults to nothing, as in Core. Synchronous
/// methods run on V: they never send a `ChainCommand` and await it, and never take the tip lock
/// (LO-5).
pub trait ValidationInterface: Send + Sync {
    fn transaction_added_to_mempool(&self, tx: &TxRef, accept_time: i64, sequence: u64) {
        let _ = (tx, accept_time, sequence);
    }

    fn transaction_removed_from_mempool(&self, tx: &TxRef, reason: RemovalReason, sequence: u64) {
        let _ = (tx, reason, sequence);
    }

    fn notify_instant_send_double_spend_attempt(&self, tx: &TxRef, conflict: &TxRef) {
        let _ = (tx, conflict);
    }
    /// `BlockChecked(block, state)` (`validationinterface.cpp:258`). `ibd` is V's
    /// `IsInitialBlockDownload()` at the call (rev3: P2b's gate).
    fn block_checked(&self, block: &Block, state: &BlockState, ibd: bool) {
        let _ = (block, state, ibd);
    }

    /// `NewPoWValidBlock(pindex, block)` (`validationinterface.cpp:264-267` at v24.0.0), inline in
    /// `AcceptBlock` (`v:4841-4843` at v24.0.0): C8 (CH1-node §8.4). V calls it only while a
    /// listener is registered.
    fn new_pow_valid_block(&self, nb: &NewBlock<'_>) {
        let _ = nb;
    }

    /// `AcceptedBlockHeader(pindexNew)` (`validationinterface.cpp:269` at v24.0.0).
    fn accepted_block_header(&self, id: BlockId) {
        let _ = id;
    }

    /// `NotifyHeaderTip(pindexNew, fInitialDownload)` (`validationinterface.cpp:274` at
    /// v24.0.0).
    fn notify_header_tip(&self, id: BlockId, ibd: bool) {
        let _ = (id, ibd);
    }

    /// `SynchronousUpdatedBlockTip(pindexNew, pindexFork, fInitialDownload)`
    /// (`validationinterface.cpp:211` at v24.0.0).
    fn synchronous_updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        let _ = (new, fork, ibd);
    }

    /// `InitializeCurrentBlockTip(tip, ibd)` (`validationinterface.cpp:207` at v24.0.0). On a
    /// masternode startup sends it to every listener twice, before and after the active
    /// masternode's `Init`, where Core sends the first only to `CDSNotificationInterface`
    /// (`init.cpp:2456-2466` at v24.0.0): a listener that implements it must expect both.
    fn initialize_current_block_tip(&self, tip: Option<BlockId>, ibd: bool) {
        let _ = (tip, ibd);
    }

    /// `NotifyMasternodeListChanged(undo, oldMNList, diff)` (`validationinterface.cpp:327-329`),
    /// inside the attempt that changed the list (CH7 D15): after its best-block write, before its
    /// commit. Only Core-equivalent listeners take it, as Core's one listener is
    /// `CDSNotificationInterface` (`dsnotificationinterface.cpp:90-96`): it must not dispatch to
    /// or wait on V, and must not read an effect target for this block. The rest take the
    /// asynchronous MN-list event (CH7 §5.2), which comes with its first consumer (D61).
    fn notify_masternode_list_changed(
        &self,
        undo: bool,
        old: &Arc<MnList>,
        diff: &Arc<MnListDiff>,
    ) {
        let _ = (undo, old, diff);
    }

    /// Queued `UpdatedBlockTip(pindexNew, pindexFork, fInitialDownload)`
    /// (`validationinterface.cpp:193` at v24.0.0).
    fn updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        let _ = (new, fork, ibd);
    }

    /// Queued `BlockConnected(pblock, pindex)` (`validationinterface.cpp:232` at v24.0.0).
    /// [`Cont::Pending`] holds the signals thread until its [`Ticket`] completes; the listener
    /// itself never waits.
    fn block_connected(&self, block: &Arc<Block>, id: BlockId) -> Cont {
        let _ = (block, id);
        Cont::Done
    }

    /// Queued `BlockDisconnected(pblock, pindex)`.
    fn block_disconnected(&self, block: &Arc<Block>, id: BlockId) {
        let _ = (block, id);
    }

    /// Queued `ChainStateFlushed(locator)`.
    fn chain_state_flushed(&self, locator: &[BlockHash]) {
        let _ = locator;
    }

    /// Queued `NotifyChainLock(pindex, clsig)` (`validationinterface.cpp:287` at v24.0.0).
    fn notify_chain_lock(&self, id: BlockId, sig: &Arc<ChainLockSig>) {
        let _ = (id, sig);
    }

    /// Queued `NotifyTransactionLock(tx, islock)` (`validationinterface.cpp:279-285` at
    /// v24.0.3): InstantSend's lock for a transaction it has.
    fn notify_transaction_lock(&self, tx: &TxRef, islock: &Arc<IsdLock>) {
        let _ = (tx, islock);
    }

    /// Queued `NotifyRecoveredSig(sig, proactive_relay)` (`validationinterface.cpp:319-325` at
    /// v24.0.3), without `proactive_relay`: its one reader is `PeerManager`'s relay, which the
    /// node calls directly before it queues this.
    fn notify_recovered_sig(&self, sig: &Arc<RecoveredSig>) {
        let _ = sig;
    }

    /// Queued `NotifyGovernanceObject(object)` (`validationinterface.cpp:303-308` at v24.0.3),
    /// as [`Queued::NotifyGovernanceObject`] carries it.
    fn notify_governance_object(&self, hash: &[u8; 32], object: &Arc<[u8]>) {
        let _ = (hash, object);
    }

    /// Queued `NotifyGovernanceVote(tip_mn_list, vote)` (`validationinterface.cpp:296-301` at
    /// v24.0.3), as [`Queued::NotifyGovernanceVote`] carries it.
    fn notify_governance_vote(&self, hash: &[u8; 32], vote: &Arc<[u8]>) {
        let _ = (hash, vote);
    }

    /// C5 (A-1b (1), DEC-229, D67): V is at a release point, where Core would run
    /// `LimitValidationInterfaceQueue` (`v:3771`, `v:3951` at v24.0.0), or at its idle point. The
    /// listener may wait through `wait`, which serves V's class R and M commands meanwhile. Never
    /// called while V holds commands (D38) or from inside another such wait.
    ///
    /// Re-entry (D67 N2): a command served in the wait may call this listener's own inline
    /// methods (`block_checked`, `accepted_block_header`, `notify_header_tip`) on V, inside the
    /// wait, so the listener holds no lock across `wait`/`wait_until` that those take, and
    /// `wait_until`'s `done` takes and releases its own. `done`'s lock is one V waits behind
    /// (LO-5): no holder of it waits on V. `new_pow_valid_block` and these two hooks are never
    /// re-entered (D67 r2 R2-1): V nests no hook (`in_wait`); outside IBD it defers a
    /// `ProcessBlock` met in the wait whole (R3); in IBD it does run the accept (its ABC tail
    /// deferred), but C8 needs `!is_ibd()`, which only an ABC moving the tip can clear, and
    /// ABC is class C, which the wait defers. So in IBD the wait can see headers inserted,
    /// `HAVE_DATA` set and `block_checked` for a rejected block, but no new tip. An `Err` from
    /// the wait is V's stop or an `AbortNode` a served command raised (D67 N1): return it, and
    /// do not wait again; a wait after it serves nothing and returns `Err` at once.
    fn release_point(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        let _ = wait;
        Ok(())
    }

    /// C5′ (DEC-240, D67): V is about to run a `ProcessBlock` accept outside IBD. The listener
    /// may wait through `wait` as at [`Self::release_point`]; V runs the accept after it returns.
    fn before_accept(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        let _ = wait;
        Ok(())
    }
}

/// `NewPoWValidBlock`'s arguments (C8, CH1-node §8.4, D67): what Core's callback reads under
/// `cs_main` (np:2257-2263 at v24.0.0), from V's own tree.
pub struct NewBlock<'a> {
    pub id: BlockId,
    /// The entry as V reads it after `AcceptBlock`'s checks.
    pub entry: EntryView,
    pub block: &'a Arc<Block>,
    /// The `view_seq` of the `ChainView` the accept's `scope_end` stores: nothing publishes
    /// between the call and it (P3 C7 (a)). If V stops or aborts after the call, before
    /// `scope_end`, no view carries the stamp (D67 N8): a C7 wait for it ends on V's stop too.
    pub stamp: u64,
    /// V's in-scope block tree, which sees the header this accept inserted. Valid only for the
    /// call.
    pub tree: &'a dyn TreeRead,
}

/// V's block tree as a `NewPoWValidBlock` listener reads it during the call (C8): the arena V
/// writes, not a published view.
pub trait TreeRead {
    /// Core `LookupBlockIndex`, over the entries in memory, as `ChainViewHandle::lookup` (D67
    /// R6).
    fn lookup(&self, hash: &BlockHash) -> Option<BlockId>;
    fn entry(&self, id: BlockId) -> Option<EntryView>;
    /// Core `GetAncestor`.
    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId>;
}

/// A queued signal (§8.2). The mempool, InstantSend, governance and recovered-sig signals join
/// with their producers (MP1, IS, governance, LLMQ; D23), on the one FIFO with V's.
pub enum Queued {
    TransactionAddedToMempool {
        tx: TxRef,
        accept_time: i64,
        sequence: u64,
    },
    TransactionRemovedFromMempool {
        tx: TxRef,
        reason: RemovalReason,
        sequence: u64,
    },
    NotifyInstantSendDoubleSpendAttempt {
        tx: TxRef,
        conflict: TxRef,
    },
    UpdatedBlockTip {
        new: BlockId,
        fork: Option<BlockId>,
        ibd: bool,
    },
    BlockConnected {
        block: Arc<Block>,
        id: BlockId,
    },
    BlockDisconnected {
        block: Arc<Block>,
        id: BlockId,
    },
    ChainStateFlushed(Vec<BlockHash>),
    /// `ClEnforce`'s notification, with the signature it captured (§5.2).
    NotifyChainLock {
        id: BlockId,
        sig: Arc<ChainLockSig>,
    },
    /// `NotifyTransactionLock`: the transaction and its lock, as `ProcessInstantSendLock` holds
    /// them.
    NotifyTransactionLock {
        tx: TxRef,
        islock: Arc<IsdLock>,
    },
    /// `NotifyRecoveredSig`: the signature the signing runtime processed.
    NotifyRecoveredSig {
        sig: Arc<RecoveredSig>,
    },
    /// `NotifyGovernanceObject`: `hash` is `Governance::Object::GetHash()` in internal byte order,
    /// not a hash of the bytes; `object` is the network (not disk) `core_serialize` of
    /// `Governance::Object`, Core's `CDataStream(SER_NETWORK) << *object` (DEC-2256). The
    /// producer makes both; listeners publish them as they are.
    NotifyGovernanceObject {
        hash: [u8; 32],
        object: Arc<[u8]>,
    },
    /// `NotifyGovernanceVote`: `hash` is `CGovernanceVote::GetHash()` in internal byte order;
    /// `vote` is the network `core_serialize` of the vote, Core's
    /// `CDataStream(SER_NETWORK) << *vote` (DEC-2256). The producer makes both; listeners publish
    /// them as they are. Core's `tip_mn_list` argument is not carried: Core reads it only in a
    /// debug log line.
    NotifyGovernanceVote {
        hash: [u8; 32],
        vote: Arc<[u8]>,
    },
    /// `SyncWithValidationInterfaceQueue`'s function (`validationinterface.cpp:160-174` at
    /// v24.0.0): signalled when reached, so after every earlier entry.
    Barrier(crossbeam_channel::Sender<()>),
}

/// The events that wake the signals thread in the initial sync: `BlockConnected` and
/// `UpdatedBlockTip` of four blocks connected one by one. It is below the 10 at which
/// [`ValidationSignals::limit_queue`] makes V wait.
const SYNC_GROUP: usize = 8;

/// Signals V produces inside a hold (rev3, N1): V-local, no lock; the release splices the whole
/// list into the queue at once.
#[derive(Default)]
pub struct Staged(LinkedList<Entry>);

impl Staged {
    pub fn push(&mut self, e: Queued) {
        self.push_named(e, |_| None);
    }

    /// As [`Self::push`]; `block` reads the blocks of `e`, for its log lines.
    pub(crate) fn push_named(&mut self, e: Queued, block: impl Fn(BlockId) -> Option<EntryView>) {
        self.0.push_back(Entry::new(e, block));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A queued `BlockConnected` listener's answer.
#[must_use]
pub enum Cont {
    /// The listener is done.
    Done,
    /// The listener handed work to another thread: the signals thread runs nothing else until
    /// the hold's [`Ticket`] completes, then the event's remaining listeners.
    Pending(Hold),
}

/// A [`Ticket`]'s hold, which a listener returns as [`Cont::Pending`].
#[derive(Debug)]
pub struct Hold(u64);

/// The completion of a held `BlockConnected`: whoever does the work completes it once.
/// Dropped uncompleted, it completes [`Outcome::Aborted`].
pub struct Ticket {
    fifo: Arc<Fifo<Entry>>,
    id: Option<u64>,
}

impl Ticket {
    /// Hands `outcome` to the signals thread, which resumes the held event on
    /// [`Outcome::Done`], and on [`Outcome::Stopped`] after a fatal stop of V; any other outcome
    /// is a listener's failure (`AbortNode`). Ignored once the signals thread has ended.
    pub fn complete(mut self, outcome: Outcome) {
        if let Some(id) = self.id.take() {
            self.fifo.complete(id, outcome);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.fifo.complete(id, Outcome::Aborted);
        }
    }
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket").field("id", &self.id).finish_non_exhaustive()
    }
}

/// Issues [`Ticket`]s on one node's signals: a listener keeps one without keeping the signals'
/// listeners alive.
#[derive(Clone)]
pub struct Tickets(Arc<Fifo<Entry>>);

impl Tickets {
    /// A new ticket and its hold.
    pub fn issue(&self) -> (Ticket, Hold) {
        let id = self.0.ticket();
        (
            Ticket {
                fifo: Arc::clone(&self.0),
                id: Some(id),
            },
            Hold(id),
        )
    }
}

/// A held `BlockConnected`'s rest: the listeners after the one that holds, from the snapshot
/// its dispatch took.
pub(crate) struct Resume {
    block: Arc<Block>,
    id: BlockId,
    listeners: Listeners,
    next: usize,
    _flight: Flight,
}

type Listeners = Arc<Vec<Arc<dyn ValidationInterface>>>;

/// The `BlockConnected` dispatch the signals thread is running or holding: its listener snapshot,
/// and a receiver that disconnects when the dispatch ends.
#[expect(clippy::disallowed_types, reason = "read only through the fence's LO-9 check")]
type InFlight = FlightSlot<Listeners, crossbeam_channel::Receiver<()>>;

/// Ends a `BlockConnected` dispatch's [`InFlight`] record when dropped with its [`Resume`]: after
/// the last listener, or when a refused hold or a panic drops the rest. The thread runs one
/// dispatch at a time, so the record it clears is its own.
struct Flight {
    slot: Arc<InFlight>,
    _ended: crossbeam_channel::Sender<()>,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.slot.land();
    }
}

/// A `sync` caller's barrier: reached when the signals thread has run every earlier entry;
/// disconnected if the thread stopped first.
pub struct Barrier {
    #[expect(clippy::disallowed_types, reason = "read only through `sync`'s LO-9 check")]
    done: crossbeam_channel::Receiver<()>,
}

impl Barrier {
    /// Blocks until the barrier is reached.
    pub fn wait(&self) -> Result<(), WaitError> {
        #[expect(clippy::disallowed_methods, reason = "`sync` checked the marker")]
        let reached = self.done.recv();
        reached.map_err(|_| WaitError::Disconnected)
    }

    /// Whether it is reached (`Some(Ok)`) or can no longer be (`Some(Err)`).
    pub fn poll(&self) -> Option<Result<(), WaitError>> {
        match self.done.try_recv() {
            Ok(()) => Some(Ok(())),
            Err(crossbeam_channel::TryRecvError::Empty) => None,
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                Some(Err(WaitError::Disconnected))
            }
        }
    }

    /// For a waiter that selects over its own channels too (V).
    #[expect(clippy::disallowed_types, reason = "V's select; V carries no marker")]
    pub(crate) fn receiver(&self) -> &crossbeam_channel::Receiver<()> {
        &self.done
    }
}

/// How a `sync` caller waits for its barrier. On V it is a release-point wait that services
/// class R and M commands meanwhile (§8.2); elsewhere [`Blocking`].
pub trait ServiceWait {
    fn wait(&mut self, barrier: &Barrier) -> Result<(), WaitError>;

    /// C5's condition wait (A-1b (2), D67): serves as [`Self::wait`] does until `done()`, which
    /// is checked first and after every ring of `wake`. `Err` once `wake`'s sender is gone with
    /// `done()` still false, or when the waiter must stop.
    ///
    /// `wake`'s contract (D67 N3): unbounded, or bounded with capacity at least 1, never a
    /// rendezvous channel (a full one already carries a ring, so the ringer may `try_send` and
    /// drop it), rung after the change `done`
    /// reads is visible to `done` (made under `done`'s lock, or with Release before the ring),
    /// and read by this waiter alone while it waits: another reader can take the ring V needs.
    /// Dropping every sender means closed: the wait ends `Ok` if `done()`, else `Err`.
    #[expect(clippy::disallowed_types, reason = "a listener's wake, never a reply from V")]
    fn wait_until(
        &mut self,
        wake: &crossbeam_channel::Receiver<()>,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError>;
}

/// A plain blocking wait, for callers that serve nothing (RPC, wallet loading).
pub struct Blocking;

impl ServiceWait for Blocking {
    fn wait(&mut self, barrier: &Barrier) -> Result<(), WaitError> {
        barrier.wait()
    }

    #[expect(clippy::disallowed_types, reason = "a listener's wake, never a reply from V")]
    fn wait_until(
        &mut self,
        wake: &crossbeam_channel::Receiver<()>,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError> {
        loop {
            if done() {
                return Ok(());
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "a listener's wake, never a reply from V"
            )]
            if wake.recv().is_err() {
                return if done() {
                    Ok(())
                } else {
                    Err(WaitError::Disconnected)
                };
            }
        }
    }
}

/// Core's `CMainSignals`: one per node, owned by ND1; V, MP1, LK1a, IS and governance hold
/// clones.
#[derive(Clone, Default)]
pub struct ValidationSignals {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    queue: Arc<Fifo<Entry>>,
    listeners: ArcSwap<Vec<Arc<dyn ValidationInterface>>>,
    /// `listeners` is not empty: V's gate for the signals it builds arguments for (D67).
    registered: AtomicBool,
    /// Serializes register/unregister's copy-and-swap (Core's `m_mutex` around the list).
    edit: Mutex<()>,
    started: AtomicBool,
    /// Core's `CDeterministicMNManager::tipIndex` (CH7 D16): set only by V, through the
    /// synchronous tip dispatchers and the reorg drain.
    dmn_tip: Mutex<Option<BlockId>>,
    /// Each [`ValidationSignals::move_dmn_tip`], counted for tests.
    #[cfg(test)]
    dmn_moves: std::sync::atomic::AtomicUsize,
    /// The node's shutdown flags a listener's panic sets (`StartShutdown`, D52) after the
    /// `AbortNode` sink runs, as Core's `AbortNode` calls `StartShutdown` last
    /// (`shutdown.cpp:35-36`), and even if the sink panics too: V's, linked when V spawns.
    shutdown: Mutex<Vec<Arc<dyn ShutdownFlag>>>,
    /// V has stopped on a `Fatal` (an `AbortNode` or a panic), set before any reply it dropped
    /// disconnects: a held event's [`Outcome::Stopped`] is then accepted.
    v_fatal: AtomicBool,
    /// The running or held `BlockConnected` dispatch, set as its snapshot is taken.
    in_flight: Arc<InFlight>,
}

/// [`ValidationSignals`] held without keeping its listeners alive: V's reaper holds one, as a
/// listener holding a `ChainHandle` would otherwise keep the reaper's lanes open (CH7-notes D72),
/// and so do producers that a listener may hold.
pub struct WeakSignals(Weak<Inner>);

impl WeakSignals {
    pub fn upgrade(&self) -> Option<ValidationSignals> {
        self.0.upgrade().map(|inner| ValidationSignals {
            inner,
        })
    }
}

/// The running signals thread ([`ValidationSignals::start`]). Dropping it asks the thread to
/// stop without waiting for it.
pub struct SignalsThread {
    signals: ValidationSignals,
    join: Option<NodeJoinHandle<()>>,
}

impl SignalsThread {
    /// Core's `FlushBackgroundCallbacks` then the scheduler's stop: runs what is queued, exits;
    /// later entries are dropped (a later `sync` returns `Disconnected`). As
    /// [`NodeJoinHandle::join`]: `Ok(Err(_))` is a listener's panic, or the `AbortNode` sink's
    /// if that panicked in turn.
    pub fn stop(mut self) -> Result<std::thread::Result<()>, WaitError> {
        self.signals.inner.queue.stop();
        self.join.take().expect("joined once").join()
    }
}

impl Drop for SignalsThread {
    fn drop(&mut self) {
        if self.join.is_some() {
            self.signals.inner.queue.stop();
        }
    }
}

/// `StartShutdown()` on the linked flags once a listener's panic has been reported, or as a
/// panicking sink unwinds.
struct ShutdownOnDrop<'a>(&'a ValidationSignals);

impl Drop for ShutdownOnDrop<'_> {
    fn drop(&mut self) {
        self.0.request_shutdown();
    }
}

impl ValidationSignals {
    /// Starts the thread that runs queued signals, marked no-wait (LO-9); at most once per
    /// instance, as one consumer keeps the FIFO order. A listener's panic is `AbortNode`, as an
    /// exception escaping Core's scheduler thread ends the process: `abort` hears it, then the
    /// linked shutdown flags are set (Core's order, `shutdown.cpp:35-36`), the queue closes
    /// (pending barriers disconnect) and the thread ends, each even if `abort` panicked. A held
    /// event whose [`Ticket`] ends [`Outcome::Aborted`], or [`Outcome::Stopped`] while V has not
    /// stopped fatally, takes the same path without the unwind. After V's fatal stop a
    /// [`Outcome::Stopped`] is logged and the event resumes: the node is already aborting, so
    /// no second `AbortNode` is raised.
    pub fn start(&self, abort: Arc<dyn AbortSink>) -> std::io::Result<SignalsThread> {
        if self.inner.started.swap(true, Ordering::SeqCst) {
            return Err(std::io::Error::other("the validation signals thread already started"));
        }
        let signals = self.clone();
        let join = spawn_thread("dashd-signals", move || {
            let _marked = NoWaitGuard::set();
            signals.inner.queue.serve(
                |w| signals.dispatch(w),
                |outcome| signals.accept(outcome),
                |p| {
                    let _flags = ShutdownOnDrop(&signals);
                    let msg = match p.downcast_ref::<Refused>() {
                        Some(Refused(outcome)) => format!(
                            "a validation interface listener's pending work ended {outcome:?}"
                        ),
                        None => format!(
                            "a validation interface listener panicked: {}",
                            panic_message(p)
                        ),
                    };
                    abort.abort_node(&msg, None);
                },
            );
        })?;
        Ok(SignalsThread {
            signals: self.clone(),
            join: Some(join),
        })
    }

    /// A handle that does not keep the listeners alive (CH7-notes D72).
    pub fn downgrade(&self) -> WeakSignals {
        WeakSignals(Arc::downgrade(&self.inner))
    }

    /// Runs `dispatch` off V's thread and off the signals thread (V's reaper, CH7-notes D72): a
    /// listener's panic is `AbortNode`, as on the signals thread ([`Self::start`]): `abort`
    /// hears it, then the linked shutdown flags are set, even if `abort` panics too. `false`
    /// after a panic.
    pub(crate) fn caught(&self, abort: &dyn AbortSink, dispatch: impl FnOnce()) -> bool {
        let Err(p) = panic::catch_unwind(AssertUnwindSafe(dispatch)) else {
            return true;
        };
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            let _flags = ShutdownOnDrop(self);
            let what = panic_message(p.as_ref());
            abort.abort_node(&format!("a validation interface listener panicked: {what}"), None);
        }));
        false
    }

    /// Links a shutdown flag that a listener's panic sets ([`ValidationSignals::start`]).
    pub(crate) fn link_shutdown(&self, flag: Arc<dyn ShutdownFlag>) {
        self.inner.shutdown.lock().unwrap_or_else(|p| p.into_inner()).push(flag);
    }

    /// `StartShutdown()` on every linked flag.
    fn request_shutdown(&self) {
        let flags = self.inner.shutdown.lock().unwrap_or_else(|p| p.into_inner());
        for flag in flags.iter() {
            flag.start_shutdown();
        }
    }

    fn dispatch(&self, w: Work<Entry, Resume>) -> Step<Resume> {
        let e = match w {
            Work::Resume(rest) => return self.connected(rest),
            Work::Entry(e) => e,
        };
        e.delivered();
        match e.queued {
            Queued::TransactionAddedToMempool {
                tx,
                accept_time,
                sequence,
            } => {
                self.each(|l| l.transaction_added_to_mempool(&tx, accept_time, sequence));
            }
            Queued::TransactionRemovedFromMempool {
                tx,
                reason,
                sequence,
            } => {
                self.each(|l| l.transaction_removed_from_mempool(&tx, reason, sequence));
            }
            Queued::NotifyInstantSendDoubleSpendAttempt {
                tx,
                conflict,
            } => {
                self.each(|l| l.notify_instant_send_double_spend_attempt(&tx, &conflict));
            }
            Queued::UpdatedBlockTip {
                new,
                fork,
                ibd,
            } => self.each(|l| l.updated_block_tip(new, fork, ibd)),
            Queued::BlockConnected {
                block,
                id,
            } => {
                let (listeners, flight) = self.take_off();
                return self.connected(Resume {
                    block,
                    id,
                    listeners,
                    next: 0,
                    _flight: flight,
                });
            }
            Queued::BlockDisconnected {
                block,
                id,
            } => self.each(|l| l.block_disconnected(&block, id)),
            Queued::ChainStateFlushed(locator) => self.each(|l| l.chain_state_flushed(&locator)),
            Queued::NotifyChainLock {
                id,
                sig,
            } => self.each(|l| l.notify_chain_lock(id, &sig)),
            Queued::NotifyTransactionLock {
                tx,
                islock,
            } => self.each(|l| l.notify_transaction_lock(&tx, &islock)),
            Queued::NotifyRecoveredSig {
                sig,
            } => self.each(|l| l.notify_recovered_sig(&sig)),
            Queued::NotifyGovernanceObject {
                hash,
                object,
            } => self.each(|l| l.notify_governance_object(&hash, &object)),
            Queued::NotifyGovernanceVote {
                hash,
                vote,
            } => self.each(|l| l.notify_governance_vote(&hash, &vote)),
            Queued::Barrier(done) => {
                let _ = done.send(());
            }
        }
        Step::Done
    }

    /// A `BlockConnected` dispatch's snapshot, taken under the [`InFlight`] slot's lock that
    /// records it: a [`fence_connected`](Self::fence_connected) after an `unregister` either sees
    /// the record or its dispatch takes the list without the listener.
    fn take_off(&self) -> (Listeners, Flight) {
        let (ended_tx, ended) = crossbeam_channel::bounded(1);
        let listeners = self.inner.in_flight.take_off(|| self.inner.listeners.load_full(), ended);
        let flight = Flight {
            slot: Arc::clone(&self.inner.in_flight),
            _ended: ended_tx,
        };
        (listeners, flight)
    }

    /// `BlockConnected`'s listeners from `rest.next` on, until one holds.
    fn connected(&self, mut rest: Resume) -> Step<Resume> {
        while let Some(l) = rest.listeners.get(rest.next) {
            rest.next += 1;
            if let Cont::Pending(Hold(ticket)) = l.block_connected(&rest.block, rest.id) {
                return Step::Hold {
                    ticket,
                    resume: rest,
                };
            }
        }
        Step::Done
    }

    /// Whether a held event resumes after `outcome`.
    fn accept(&self, outcome: Outcome) -> bool {
        match outcome {
            Outcome::Done => true,
            Outcome::Stopped if self.inner.v_fatal.load(Ordering::SeqCst) => {
                tracing::info!(
                    "a validation interface listener's pending work stopped with V; resuming"
                );
                true
            }
            Outcome::Stopped | Outcome::Aborted => false,
        }
    }

    /// [`Ticket`]s for a listener's held `BlockConnected`.
    pub fn tickets(&self) -> Tickets {
        Tickets(Arc::clone(&self.inner.queue))
    }

    /// V has stopped on a `Fatal`: called by V before the replies it dropped disconnect.
    pub(crate) fn mark_v_fatal(&self) {
        self.inner.v_fatal.store(true, Ordering::SeqCst);
    }

    /// Whether V has stopped on a `Fatal`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn v_fatal(&self) -> bool {
        self.inner.v_fatal.load(Ordering::SeqCst)
    }

    /// Queues `e` in O(1) and wakes the thread; never waits for it. After the thread stopped
    /// the entry is dropped.
    pub fn enqueue(&self, e: Queued) {
        let _ = self.inner.queue.push(Entry::new(e, |_| None));
    }

    /// `CMainSignals::NotifyTransactionLock`: [`Self::enqueue`]s it, from any thread.
    pub fn notify_transaction_lock(&self, tx: TxRef, islock: Arc<IsdLock>) {
        self.enqueue(Queued::NotifyTransactionLock {
            tx,
            islock,
        });
    }

    /// `CMainSignals::NotifyRecoveredSig`: [`Self::enqueue`]s it, from any thread.
    pub fn notify_recovered_sig(&self, sig: Arc<RecoveredSig>) {
        self.enqueue(Queued::NotifyRecoveredSig {
            sig,
        });
    }

    /// `CMainSignals::NotifyGovernanceObject`: [`Self::enqueue`]s it, from any thread. `object`
    /// is the object's `core_serialize` ([`Queued::NotifyGovernanceObject`]).
    pub fn notify_governance_object(&self, hash: [u8; 32], object: Arc<[u8]>) {
        self.enqueue(Queued::NotifyGovernanceObject {
            hash,
            object,
        });
    }

    /// `CMainSignals::NotifyGovernanceVote`: [`Self::enqueue`]s it, from any thread. `vote` is
    /// the vote's `core_serialize` ([`Queued::NotifyGovernanceVote`]).
    pub fn notify_governance_vote(&self, hash: [u8; 32], vote: Arc<[u8]>) {
        self.enqueue(Queued::NotifyGovernanceVote {
            hash,
            vote,
        });
    }

    /// Appends the whole staged list in one O(1) section and one wake (rev3, N1).
    pub fn splice(&self, staged: &mut Staged) {
        if self.inner.queue.append(&mut staged.0).is_err() {
            staged.0.clear();
        }
    }

    /// [`Self::splice`] for a block of the initial sync: the thread is woken once per
    /// [`SYNC_GROUP`] events, and V [rings](Self::ring) before it waits for a listener, a subscriber
    /// or the flush thread, and once an event has waited a moment while V took commands. Core's
    /// scheduler thread may run a callback any time after it was queued, and in Core too up to 10
    /// wait there before validation does (`LimitValidationInterfaceQueue`).
    pub(crate) fn splice_grouped(&self, staged: &mut Staged) {
        if self.inner.queue.append_grouped(&mut staged.0, SYNC_GROUP).is_err() {
            staged.0.clear();
        }
    }

    /// Whether the signals thread waits for an event.
    #[cfg(test)]
    pub(crate) fn parked(&self) -> bool {
        self.inner.queue.parked()
    }

    /// Whether [`Self::splice_grouped`] may have left a wake to [`Self::ring`].
    pub(crate) fn owes_ring(&self) -> bool {
        self.inner.queue.owes_ring()
    }

    /// Wakes the thread if [`Self::splice_grouped`] left it asleep with events queued.
    pub(crate) fn ring(&self) {
        self.inner.queue.ring();
    }

    /// Core's `CallbacksPending()`: queued or detached and not yet started.
    pub fn callbacks_pending(&self) -> usize {
        self.inner.queue.pending()
    }

    /// `SyncWithValidationInterfaceQueue` (`validationinterface.cpp:165-174` at v24.0.0): a
    /// barrier, then `wait` until the thread reaches it. A marked task is refused at once (LO-9)
    /// and queues nothing.
    pub fn sync(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        if no_wait_marked() {
            return Err(WaitError::WaitOnVFromNoWaitTask);
        }
        let (tx, done) = crossbeam_channel::bounded(1);
        self.enqueue(Queued::Barrier(tx));
        wait.wait(&Barrier {
            done,
        })
    }

    /// Waits through `wait` while a `BlockConnected` dispatch whose snapshot holds `l` runs or
    /// is held; queued signals are not waited for. After `unregister(l)`, `l`'s last
    /// `BlockConnected` call, the work it holds and the event's later listeners have ended when
    /// this returns. Core's shutdown has no sync there: `scheduler->stop()` joins the thread after
    /// its running callback, and the queued ones run later (`init.cpp:347-361` at v24.0.0). A
    /// marked task is refused at once (LO-9).
    pub fn fence_connected(
        &self,
        l: &Arc<dyn ValidationInterface>,
        wait: &mut dyn ServiceWait,
    ) -> Result<(), WaitError> {
        if no_wait_marked() {
            return Err(WaitError::WaitOnVFromNoWaitTask);
        }
        let holding = |taken: &Listeners| taken.iter().any(|x| Arc::ptr_eq(x, l));
        let Some(done) = self.inner.in_flight.holding(holding) else {
            return Ok(());
        };
        match wait.wait(&Barrier {
            done,
        }) {
            Ok(()) | Err(WaitError::Disconnected) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `LimitValidationInterfaceQueue` (`validation.cpp:3727-3733` at v24.0.0).
    pub fn limit_queue(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        if self.callbacks_pending() > 10 {
            self.sync(wait)?;
        }
        Ok(())
    }

    /// `RegisterSharedValidationInterface`. Core keys its listeners by pointer
    /// (`validationinterface.cpp:50-55`): registering one again keeps its one place in the order.
    pub fn register(&self, l: Arc<dyn ValidationInterface>) {
        let _edit = self.inner.edit.lock().unwrap_or_else(|p| p.into_inner());
        let listeners = self.inner.listeners.load();
        if listeners.iter().any(|x| Arc::ptr_eq(x, &l)) {
            return;
        }
        let mut next = Vec::clone(&listeners);
        next.push(l);
        // The flag first: a V that loads the new list then sees it, so no hook skips a listener
        // that already receives signals (Opus r1 N4). `unregister` clears it after the list: a
        // stale `true` costs one empty iteration.
        self.inner.registered.store(true, Ordering::Relaxed);
        self.inner.listeners.store(Arc::new(next));
    }

    /// `UnregisterSharedValidationInterface` (`validationinterface.cpp:140-150` at v24.0.0). As
    /// in Core, a queued signal already dispatching may still reach `l`; quiescence needs a
    /// following `sync`.
    pub fn unregister(&self, l: &Arc<dyn ValidationInterface>) {
        let _edit = self.inner.edit.lock().unwrap_or_else(|p| p.into_inner());
        let next: Vec<_> =
            self.inner.listeners.load().iter().filter(|x| !Arc::ptr_eq(x, l)).cloned().collect();
        let registered = !next.is_empty();
        self.inner.listeners.store(Arc::new(next));
        self.inner.registered.store(registered, Ordering::Relaxed);
    }

    /// Whether a listener is registered: one relaxed load. V builds no [`NewBlock`] while there
    /// is none (D67). A listener registered concurrently with a signal may miss it, as in Core.
    pub fn has_listeners(&self) -> bool {
        self.inner.registered.load(Ordering::Relaxed)
    }

    /// Whether `l` is registered, keyed by pointer as [`register`](Self::register) keys it. A
    /// read: the registered set is left as it is.
    pub fn is_registered(&self, l: &Arc<dyn ValidationInterface>) -> bool {
        self.inner.listeners.load().iter().any(|x| Arc::ptr_eq(x, l))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn listener_count(&self) -> usize {
        self.inner.listeners.load().len()
    }

    fn each(&self, f: impl Fn(&dyn ValidationInterface)) {
        for l in self.inner.listeners.load().iter() {
            f(l.as_ref());
        }
    }

    pub fn block_checked(&self, block: &Block, state: &BlockState, ibd: bool) {
        if lines::enabled() {
            let hash = block.hash();
            tracing::debug!(target: "validation", "BlockChecked: block hash={hash} state={state}");
        }
        self.each(|l| l.block_checked(block, state, ibd));
    }

    pub fn new_pow_valid_block(&self, nb: &NewBlock<'_>) {
        tracing::debug!(target: "validation", "NewPoWValidBlock: block hash={}", nb.entry.hash);
        self.each(|l| l.new_pow_valid_block(nb));
    }

    /// C5's hook (D67) on each listener in order; the first `Err` ends it. The list is cloned,
    /// as a listener may wait here.
    pub fn release_point(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        self.inner.listeners.load_full().iter().try_for_each(|l| l.release_point(wait))
    }

    /// C5′'s hook (D67), as [`Self::release_point`].
    pub fn before_accept(&self, wait: &mut dyn ServiceWait) -> Result<(), WaitError> {
        self.inner.listeners.load_full().iter().try_for_each(|l| l.before_accept(wait))
    }

    pub fn accepted_block_header(&self, id: BlockId) {
        self.each(|l| l.accepted_block_header(id));
    }

    pub fn notify_header_tip(&self, id: BlockId, ibd: bool) {
        self.each(|l| l.notify_header_tip(id, ibd));
    }

    /// `SynchronousUpdatedBlockTip`: the DMN tip moves first, under Core's guard, so every
    /// listener sees the new list (D16).
    // Core: dsnotificationinterface.cpp:47-53, evo/deterministicmns.cpp:819-823 at v24.0.0
    pub(crate) fn sync_updated_block_tip(&self, new: BlockId, fork: Option<BlockId>, ibd: bool) {
        if fork != Some(new) {
            self.move_dmn_tip(new);
        }
        self.each(|l| l.synchronous_updated_block_tip(new, fork, ibd));
    }

    /// `InitializeCurrentBlockTip`'s DMN tip: the fork is null, so it moves whenever there is a
    /// tip (D16), before the listeners run ([`Self::initialize_current_block_tip`]).
    // Core: dsnotificationinterface.cpp:31-35
    pub(crate) fn initialize_dmn_tip(&self, tip: Option<BlockId>) {
        if let Some(tip) = tip {
            self.move_dmn_tip(tip);
        }
    }

    /// `InitializeCurrentBlockTip`'s listeners, after [`Self::initialize_dmn_tip`].
    pub(crate) fn initialize_current_block_tip(&self, tip: Option<BlockId>, ibd: bool) {
        self.each(|l| l.initialize_current_block_tip(tip, ibd));
    }

    pub(crate) fn notify_masternode_list_changed(
        &self,
        undo: bool,
        old: &Arc<MnList>,
        diff: &Arc<MnListDiff>,
    ) {
        tracing::debug!(
            target: "validation",
            "NotifyMasternodeListChanged: notify mn list changed undo={}",
            u8::from(undo)
        );
        self.each(|l| l.notify_masternode_list_changed(undo, old, diff));
    }

    /// Core's DMN tip, `tipIndex` (D16): `None` until the first move. V's own, ahead of the
    /// published `ChainView::dmn_tip` within a step.
    pub(crate) fn dmn_tip(&self) -> Option<BlockId> {
        *self.inner.dmn_tip.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// V's own DMN tip, for dependent crates' tests: the block `GetListAtChainTip()` answers
    /// for on V now, ahead of the published view within a step.
    #[cfg(feature = "test-support")]
    pub fn dmn_tip_now(&self) -> Option<BlockId> {
        self.dmn_tip()
    }

    /// `CDeterministicMNManager::UpdatedBlockTip(pindex)`: V's only write of the DMN tip.
    // Core: evo/deterministicmns.cpp:819-823 at v24.0.0
    pub(crate) fn move_dmn_tip(&self, to: BlockId) {
        #[cfg(test)]
        self.inner.dmn_moves.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.inner.dmn_tip.lock().unwrap_or_else(|p| p.into_inner()) = Some(to);
    }

    /// How many times the DMN tip has moved: a test's count of [`Self::move_dmn_tip`].
    #[cfg(test)]
    pub(crate) fn dmn_moves(&self) -> usize {
        self.inner.dmn_moves.load(std::sync::atomic::Ordering::SeqCst)
    }
}
