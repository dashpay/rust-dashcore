//! V: one thread owning `&mut HeaderChain` and [`NodeBlockIndex`] (§2), serving [`ChainCommand`]s
//! by Core lock class.
//!
//! - **Two lanes** (DEC-192): unmarked senders use the bounded lane and its backpressure; a
//!   sender carrying LO-9's no-wait marker uses the unbounded marked lane, so its post never
//!   blocks on V. V serves both under the same rules, FIFO within each lane, with no order
//!   between them (as between `cs_main` waiters).
//! - **Idle**, V runs `deferred` first, then the lanes, one command at a time.
//! - **Release points** are where Core releases `cs_main` inside an `m_chainstate_mutex`
//!   operation (the top of each ABC outer iteration and `InvalidateBlock` iteration). V takes the
//!   commands queued at that moment (each lane's `len()`), runs class R and M ones to
//!   completion, and sends class C commands and class C tails to the back of `deferred` (§2.4,
//!   R6). V's waits for the signals queue are release-point waits (`VWait`).
//! - **After DEC-196 (2) or BL-1425** (D38), V holds every command but startup's own until
//!   startup's ABC completes, then serves the held ones first, in arrival order. A startup driver
//!   must send that ABC without waiting on any other command; the bounded lane's backpressure is
//!   off until then.
//! - **Every class M scope ends with `V::scope_end`**, success or failure, before its reply.
//! - A [`Fatal`] is Core's `AbortNode`: V reports it to the [`AbortSink`], sets the shutdown
//!   flag and stops; outstanding replies disconnect. A panic on V does the same, then unwinds.
//!   V's reaper drops what is still queued and whatever is sent later, so no caller waits on a
//!   stopped V, but serves a `SetLoading` (CH3b D220) and, unless V panicked or failed an
//!   assert, init's `InitializeCurrentBlockTip` (CH7-notes D72), and after an `AbortNode`-class
//!   stop but an SB4 contract failure an `ActivateBestChain`, answered `Ok` (D240, D241); V does
//!   not start without it.
//!   A reply V sent before the abort stays readable: its command completed and its effects
//!   stand, as a call that returned before Core's `AbortNode` keeps its result. V stops where
//!   Core's `AbortNode` reports (CH3b D213): as the `Fatal` leaves ABC, `InvalidateBlock` or a
//!   ChainLock's mark (D214), before their callers log, and as a command run at a release point
//!   fails, after which the class C operation it interrupted ends as Core's does.
//! - **Admission** (BL-678): before each command or deferred work it serves, V reads the store
//!   latch, waiting for W's report (CH3b D222). V serves no command it takes after W's failure
//!   has been reported: the refusal stops V as its own failure. `Shutdown` is not gated, and a
//!   command admitted before the report runs to its own latch reads.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use crossbeam_channel::{RecvError, Sender, TryRecvError};
use dash_chain::{
    ChainReader, FlatFilePos, HeaderBatch, HeaderChain, HeadersResult, Notify, Parker, PeerId,
};
use dash_clock::{Clock, NodeTime};
use dash_consensus::coins::stats::CoinStatsHashType;
use dash_consensus::{Block, BlockId, BlsCtx};
use dash_dml::creditpool::PoolState;
use dash_dml::{DmlMemo, MnList};
use dash_num::Hash256;
use dash_params::ChainSetup;
use dash_primitives::BlockHash;

use super::check::check_block_index_holding;
use super::command::{
    AttachCoins, BlockReply, BlockResult, BlockRpcError, BlockRpcReply, BlockState, ChainCommand,
    ChainQuery, Class, EvoQuery, ImportKind, Imported, IsResolution, NetAbcError, NotTested,
    OnVCommand, OnVMembersError, Proposal, QueryDeployments,
};
use super::deployments::ChainDeployments;
use super::dmn::dmn_list;
#[cfg(feature = "test-support")]
use super::flush::Quiet;
use super::flush::{AbortCause, Bell, FlushBell, FlushHost, FlushSite, FlushStateMode, take_ring};
use super::index::NodeBlockIndex;
use super::load::LoadFailure;
use super::locks::{ChainLockSig, ClIntakeReply, ClReply, ClSigs, ClState, ClTrigger};
use super::mempool_turn::MempoolCommand;
use super::read_ahead::{ReadAhead, ReadAheadSetup};
use super::reply::{
    ActorReply, NodeJoinHandle, ParkDrops, ReleaseParked, ReplySender, WaitError, no_wait_marked,
    panic_message, release_parked, reply, spawn_thread,
};
use super::seams::{
    AbortSink, BlockChecks, BlockConnector, BlockFiles, EvoReadCx, EvoReads, Fatal, GuardScope,
    IsConflicts, MempoolSink, ShutdownFlag, UiNotifications,
};
use super::signals::{Barrier, ServiceWait, ValidationSignals, WeakSignals};
use super::verify::{VerifyDbArgs, VerifyDbResult, VerifyLoadError, VerifyLoadOptions};
use super::view::{ChainView, ChainViewHandle, LoadingFlags, TipWatch};
use crate::coins::{CoinsDump, CoinsScan, CoinsScanJob, CoinsStatsJob};
use crate::llmq::facade::{ExternalToken, MembersFacade};
use crate::llmq::quorum::{QuorumBuilds, TurnBuilds};

thread_local! {
    /// Set on V's thread as it starts: V never sends itself an `OnV` command (X15).
    static V_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// A lane's receiving end: only V and its reaper hold one.
#[expect(clippy::disallowed_types, reason = "V's own lanes; V carries no marker")]
type Lane = crossbeam_channel::Receiver<ChainCommand>;

/// What V's idle select took.
enum Next {
    Command(ChainCommand),
    /// W rang: its events wait for V's flush side (BL-123).
    Bell,
}

/// V's two lanes, bounded then marked (DEC-192), each served until its senders are gone and it
/// is empty: a disconnected lane can still hold commands, and must not end the other's.
#[derive(Clone)]
struct Lanes {
    rx: [Lane; 2],
    live: [bool; 2],
}

/// What [`Lanes::select`] took.
enum Selected {
    /// A waiter's receiver.
    Until(Result<(), RecvError>),
    /// A ring of W's bell.
    Bell,
    /// A command from either lane.
    Command(ChainCommand),
    /// A lane found disconnected and empty, now no longer live, or W's bell found disconnected,
    /// now dropped.
    Closed,
    /// Nothing within the time given.
    Idle,
}

/// How long an event of the initial sync may wait for its group while V takes commands: longer than
/// a group of blocks usually takes to arrive.
const SYNC_WAIT: Duration = Duration::from_millis(50);

impl Lanes {
    /// Blocks until a waiter's receiver, W's `bell` (if any) or a live lane is ready, and takes
    /// it. `select!` keeps its operations in an array on V's stack (BL-453): on a channel V has
    /// parked on before, a wait allocates nothing (its waker's list keeps its capacity), while a
    /// new one (a `sync` barrier's) grows that list on V's first park. An absent receiver and a
    /// lane no longer live are each `never()`, which is never ready: a disconnected receiver is
    /// always ready, so one left in would spin. Like `Select::select`, it picks at random among
    /// the ready operations.
    #[expect(clippy::disallowed_types, reason = "a waiter's receiver, read by V")]
    fn select(
        &mut self,
        until: Option<&crossbeam_channel::Receiver<()>>,
        bell: &mut Option<Bell>,
    ) -> Selected {
        self.select_within(until, bell, Duration::MAX)
    }

    /// [`select`](Self::select), or [`Selected::Idle`] once nothing was ready for `within`.
    #[expect(clippy::disallowed_types, reason = "a waiter's receiver, read by V")]
    #[expect(
        clippy::disallowed_methods,
        reason = "V's wait on its lanes, W's bell and a waiter's receiver"
    )]
    fn select_within(
        &mut self,
        until: Option<&crossbeam_channel::Receiver<()>>,
        bell: &mut Option<Bell>,
        within: Duration,
    ) -> Selected {
        #[cfg(test)]
        tests::LANE_SELECTS.with(|n| n.set(n.get() + 1));
        let (absent, dead) = (crossbeam_channel::never(), crossbeam_channel::never());
        let [rx0, rx1] = [0, 1].map(|i| {
            if self.live[i] {
                &self.rx[i]
            } else {
                &dead
            }
        });
        let (i, r) = crossbeam_channel::select! {
            recv(until.unwrap_or(&absent)) -> r => return Selected::Until(r),
            recv(bell.as_ref().unwrap_or(&absent)) -> r => {
                if r.is_ok() {
                    return Selected::Bell;
                }
                *bell = None;
                return Selected::Closed;
            }
            recv(rx0) -> r => (0, r),
            recv(rx1) -> r => (1, r),
            default(within) => return Selected::Idle,
        };
        match r {
            Ok(cmd) => Selected::Command(cmd),
            Err(_) => {
                self.live[i] = false;
                Selected::Closed
            }
        }
    }

    /// The next command from either lane, or a ring of `bell`; `None` once both lanes are
    /// disconnected and empty. A bell whose sender is gone (no W, or W has ended) is dropped:
    /// a disconnected receiver is always ready.
    fn recv(&mut self, bell: &mut Option<Bell>) -> Option<Next> {
        while self.live.contains(&true) {
            match self.select(None, bell) {
                Selected::Command(cmd) => return Some(Next::Command(cmd)),
                Selected::Bell => return Some(Next::Bell),
                Selected::Closed | Selected::Idle => {}
                Selected::Until(_) => unreachable!("no waiter's receiver is in the select"),
            }
        }
        None
    }
}

/// V's affinity proof (EV addendum §2.6; CH3 §3.2, D19): zero-sized and stateless, `!Send` and
/// `!Sync`. V's command loop makes exactly one, on V's thread as it starts, and lends it only
/// into the connector's calls; it is never handed out. Its constructor is private to this
/// module, with no test or feature-gated twin, so nothing else can make one:
///
/// ```compile_fail,E0624
/// let v = dashd_chainstate::chain::VContext::new(); // private to V's loop module
/// ```
///
/// ```compile_fail,E0451
/// let v = dashd_chainstate::chain::VContext { _v_only: std::marker::PhantomData };
/// ```
///
/// Nor can one, or a borrow of one, leave V's thread:
///
/// ```compile_fail,E0277
/// fn on_another_thread<T: Send>() {}
/// on_another_thread::<&mut dashd_chainstate::chain::VContext>();
/// ```
///
/// ```compile_fail,E0277
/// fn shared<T: Sync>() {}
/// shared::<dashd_chainstate::chain::VContext>();
/// ```
///
/// Code outside V takes it only as a borrow V lends. This passing twin keeps the four cases
/// above honest: stable rustdoc checks only that they fail, not their error codes, so it shows
/// that the path and the scaffolding compile and each case fails on its one marked line:
///
/// ```
/// fn on_another_thread<T: Send>() {}
/// fn shared<T: Sync>() {}
/// on_another_thread::<&mut u8>();
/// shared::<u8>();
/// fn connect(v: &mut dashd_chainstate::chain::VContext) {
///     let _ = v;
/// }
/// ```
#[derive(Debug)]
pub struct VContext {
    _v_only: PhantomData<*const ()>,
}

impl VContext {
    /// V's one context. Only [`spawn_v`]'s thread calls it, before V's loop starts.
    fn new() -> VContext {
        VContext {
            _v_only: PhantomData,
        }
    }

    /// Route B's capability over `facade`, for one [`ChainCommand::OnV`]: the gate, shared, then
    /// the latch check (D74). It borrows V's context for as long as it lives, so no attempt
    /// opens meanwhile.
    fn on_v<'v>(&'v mut self, facade: &'v MembersFacade) -> Result<OnV<'v>, Fatal> {
        Ok(OnV {
            token: facade.external()?,
            deferring: Cell::new(false),
            turn: RefCell::default(),
            _v_only: PhantomData,
        })
    }
}

// The context's borrow inside V's own module (CH7b-1 PLAN F2; `llmq/cap_probes.rs` has the
// rules): route B's capability and an attempt's handle each borrow V's context, so neither opens
// while the other lives. Each twin releases the first before the second opens.

#[cfg(cap_probe = "on_v_then_attempt")]
#[rustfmt::skip]
fn on_v_then_attempt(v: &mut VContext, facade: &MembersFacade) -> Result<(), Fatal> {
    let o = v.on_v(facade)?;
    let h = facade.begin_attempt(v, crate::connect::AttemptId::next()); // probe: on_v_then_attempt
    drop((o, h));
    Ok(())
}

#[cfg(cap_probe = "on_v_then_attempt_twin")]
#[rustfmt::skip]
fn on_v_then_attempt_twin(v: &mut VContext, facade: &MembersFacade) -> Result<(), Fatal> {
    let o = v.on_v(facade)?;
    drop(o); // twin: on_v_then_attempt
    let h = facade.begin_attempt(v, crate::connect::AttemptId::next());
    drop(h);
    Ok(())
}

#[cfg(cap_probe = "attempt_then_on_v")]
#[rustfmt::skip]
fn attempt_then_on_v(v: &mut VContext, facade: &MembersFacade) {
    let h = facade.begin_attempt(v, crate::connect::AttemptId::next());
    let o = v.on_v(facade); // probe: attempt_then_on_v
    drop((o, h));
}

#[cfg(cap_probe = "attempt_then_on_v_twin")]
#[rustfmt::skip]
fn attempt_then_on_v_twin(v: &mut VContext, facade: &MembersFacade) {
    let h = facade.begin_attempt(v, crate::connect::AttemptId::next());
    drop(h); // twin: attempt_then_on_v
    let o = v.on_v(facade);
    drop(o);
}

/// Route B's capability (EV addendum §2.6): proof that a call runs on V, between attempts, with
/// the members facade's gate held shared. Only V's loop mints one, through its own context, for
/// one [`ChainCommand::OnV`]; like the context, it never leaves V's thread.
pub struct OnV<'v> {
    token: ExternalToken<'v>,
    /// Whether the turn leaves its quorum builds to the caller ([`ChainHandle::on_v_built`]).
    deferring: Cell<bool>,
    turn: RefCell<TurnBuilds>,
    _v_only: PhantomData<*const ()>,
}

impl<'v> OnV<'v> {
    /// The facade's gate, held shared.
    pub(crate) fn token(&self) -> &ExternalToken<'v> {
        &self.token
    }

    /// The turn's deferred quorum builds, when it defers them.
    pub(crate) fn turn_builds(&self) -> Option<&RefCell<TurnBuilds>> {
        self.deferring.get().then_some(&self.turn)
    }

    /// The deferred builds the turn has left so far, for the caller's thread to finish.
    fn take_builds(&self) -> QuorumBuilds {
        use crate::llmq::capability::Capability as _;
        self.turn.take().into_builds(self.facade())
    }

    /// Installs `hook` on route B's facade unless one is installed
    /// ([`MembersFacade::install_quorum_hook`]); whether it was.
    #[cfg(feature = "test-support")]
    pub fn install_quorum_hook(&self, hook: crate::llmq::quorum::SharedQuorumHook) -> bool {
        use crate::llmq::capability::Capability as _;
        self.facade().install_quorum_hook(hook)
    }
}

/// [`ChainHandle::on_v_built`]'s reply: `f`'s answer, its quorums built on the receiving thread.
#[must_use]
pub struct BuiltReply<T>(ActorReply<(T, QuorumBuilds)>);

impl<T> BuiltReply<T> {
    /// Blocks until V answers, then runs the turn's builds and cache writes here. A build's
    /// error is the answer, as it was when the build ran inside `f`: the members error a route-B
    /// call answers for its hook's store error.
    ///
    /// # Errors
    ///
    /// [`ActorReply::recv`]'s.
    pub fn recv(self) -> Result<Result<T, OnVMembersError>, WaitError> {
        let (value, builds) = self.0.recv()?;
        debug_assert!(!V_THREAD.with(Cell::get), "a route-B build on V");
        Ok(builds
            .finish()
            .map(|()| value)
            .map_err(|e| OnVMembersError::Members(dash_evo::llmq::MemberError::View(e))))
    }
}

/// V's bounded lane's capacity (A1 §2.10).
pub const COMMAND_CAPACITY: usize = 1_024;

/// What V is built from: the loaded (or genesis) chain, its rebuilt tables and the seams.
pub struct VParts {
    pub params: Arc<ChainSetup>,
    pub chain: HeaderChain,
    /// [`NodeBlockIndex::load`] of `chain`, or new tables for a fresh genesis chain.
    pub idx: NodeBlockIndex,
    pub checks: Box<dyn BlockChecks>,
    pub files: Box<dyn BlockFiles>,
    /// `ConnectTip`'s read-ahead over `files` (CH4-4).
    pub read_ahead: ReadAheadSetup,
    pub connector: Box<dyn BlockConnector>,
    /// The members facade route B runs under (EV addendum §2.6), the connector's: `None` for a
    /// node without evo state, whose [`ChainCommand::OnV`]s are dropped unrun (D77). A coins
    /// attach replaces it with the connector.
    pub facade: Option<Arc<MembersFacade>>,
    pub mempool: Box<dyn MempoolSink>,
    pub flush: Box<dyn FlushSite>,
    /// InstantSend's half of its block conflicts (D42).
    pub is: Box<dyn IsConflicts>,
    pub ui: Arc<dyn UiNotifications>,
    pub abort: Arc<dyn AbortSink>,
    /// The node's shutdown flag (D52): ND1's `ShutdownState`, or a
    /// [`LocalShutdown`](super::LocalShutdown).
    pub shutdown: Arc<dyn ShutdownFlag>,
    pub signals: ValidationSignals,
    /// The node clock (mockable): `IsInitialBlockDownload`'s and the checks' `now`.
    pub clock: Arc<dyn Clock>,
    /// Core `-checkblockindex`.
    pub check_block_index: bool,
    /// Core `m_blockman.m_have_pruned` as `LoadBlockIndexDB` reads it from the block index's
    /// `prunedblockfiles` flag (`node/blockstorage.cpp:396` at v24.0.0): false for a new chain. CH8
    /// loads it for the node (CH3a D170).
    pub have_pruned: bool,
    /// Core `-stopatheight` as `GetIntArg` returns it (0: off; -1 stops at genesis).
    pub stop_at_height: i64,
    /// Core's `fReindex` as the index load leaves it (`node/blockstorage.cpp:401-404` at v24.0.0):
    /// `-reindex`, or a reindex the block tree records. V starts with it set, so the loading flags
    /// carry it before V serves anything (CH5); the reindex's clear resets it.
    pub reindex: bool,
    /// The readiness guard's scope (CH3 §2.17): [`GuardScope::of`] the network, except where a
    /// test injects it. Never [`GuardScope::Startup`].
    pub guard: GuardScope,
}

impl VParts {
    /// Whether V starts on a devnet's pending genesis step (D18): `LoadGenesisBlock` made this
    /// chain new. A stored chain has none, so its load runs `LoadChainTip` as on any network
    /// (ND1 2b-D8, DEC-613).
    pub fn devnet_pending(&self) -> bool {
        self.idx.devnet_pending()
    }
}

/// Which of Core's two shutdown flushes [`VExit::force_flush`] runs.
// Core: init.cpp:380-386, :450-457 at v24.0.0
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownFlush {
    /// Before `FlushBackgroundCallbacks`: its `ChainStateFlushed` reaches the listeners.
    First,
    /// After the indexes stop: its `ChainStateFlushed` is dropped, as Core's lands in a queue
    /// that never runs again (ND1 2b-D3).
    Second,
}

/// What V hands back when it stops: its state, for the shutdown flushes and for tests. Its flush
/// side comes with it, the coins cache and W included, until it drops (Core's
/// `ResetCoinsViews`), unless the store latch had tripped, one of Core's asserts stopped V or an
/// SB4 contract failure did: then nothing more is written, and the flush side dropped on V's
/// thread.
pub struct VExit {
    pub chain: HeaderChain,
    pub idx: NodeBlockIndex,
    /// Core `m_blockman.m_have_pruned`.
    pub have_pruned: bool,
    /// The `AbortNode` that stopped V, if one did.
    pub fatal: Option<Fatal>,
    /// Whether V's versionbits cache and warning cache were each empty as V stopped.
    #[cfg(test)]
    pub deployment_caches: (bool, bool),
    /// The entries of V's versionbits cache and warning cache as V stopped.
    #[cfg(test)]
    pub deployment_cache_entries: (String, String),
    flush: Option<Box<dyn FlushSite>>,
    mempool: Box<dyn MempoolSink>,
    reader: ChainReader,
    signals: ValidationSignals,
    clock: Arc<dyn Clock>,
    loading: Arc<LoadingFlags>,
    abort: Arc<dyn AbortSink>,
}

impl VExit {
    /// Core's `ForceFlushStateToDisk` at shutdown (BL-271, DEC-613): an ALWAYS flush of V's
    /// state, waited for, with V stopped, as `PrepareShutdown` runs it with `m_load_block`
    /// joined, after an `AbortNode` too (DEC-241). Its `ChainStateFlushed` goes to the signals
    /// queue for the [first](ShutdownFlush::First) only. A failure is reported as V reports one
    /// (L-3), then returned, after W's report if it tripped the latch: the flush side then drops,
    /// W's thread joined. Without the flush side nothing is flushed: after one of Core's asserts
    /// (D62a) Core's process has ended, after an SB4 contract failure nothing past V's last flush
    /// is written (BL-271 r1 m-2), and a tripped latch fails every write with its first failure,
    /// which the caller reports.
    ///
    /// # Errors
    ///
    /// The flush's [`Fatal`], reported.
    // Core: init.cpp:380-386, :450-457; validation.cpp:3128 at v24.0.0
    pub fn force_flush(&mut self, which: ShutdownFlush) -> Result<(), Fatal> {
        let Some(flush) = self.flush.as_deref_mut() else {
            return Ok(());
        };
        let (now, loading) = (self.clock.node_time(), self.loading.any());
        let usage = {
            let _order =
                super::mempool_turn::LockOrderGuard::enter(super::mempool_turn::LockRank::Mempool);
            self.mempool.dynamic_memory_usage()
        };
        let host = FlushHost::new(
            &mut self.chain,
            &mut self.idx,
            &mut self.have_pruned,
            now,
            loading,
            &self.signals,
        )
        .with_mempool_usage(usage);
        let signals = &self.signals;
        let lent = panic::catch_unwind(AssertUnwindSafe(|| {
            host.lend(
                flush,
                &self.reader,
                |q| {
                    if which == ShutdownFlush::First {
                        signals.enqueue(q);
                    }
                },
                |f, host| f.flush(FlushStateMode::Always, None, host),
            )
        }));
        let flushed = match lent {
            Ok(flushed) => flushed,
            Err(p) => {
                // V's flush-side code panicked on the caller's thread: one of Core's asserts
                // inside `FlushStateToDisk` (CH1-node D62a). As V's own panic: the latch trips at
                // V's site, V reports unless a failure came first (L-3), and the flush side drops
                // after the trip, so W's next guarded step or mutation is refused; one it had
                // admitted may still finish (BL-674). A failure that came first is returned as
                // its reporter raised it, as the flush side returns it (CH3b D221).
                let text = format!("V panicked: {}", panic_message(p.as_ref()));
                let latched = flush.abort(
                    AbortCause::Panic,
                    &mut FlushHost::new(
                        &mut self.chain,
                        &mut self.idx,
                        &mut self.have_pruned,
                        now,
                        loading,
                        &self.signals,
                    ),
                );
                if !latched {
                    self.abort.abort_node(&text, None);
                }
                let first = flush.latched().filter(|_| latched);
                let flush = self.flush.take();
                let _ = panic::catch_unwind(AssertUnwindSafe(|| drop(flush)));
                return Err(first.unwrap_or_else(|| Fatal::assert(text).into_reported()));
            }
        };
        let Err(f) = flushed else {
            return Ok(());
        };
        let latched = flush.abort(
            AbortCause::AbortNode,
            &mut FlushHost::new(
                &mut self.chain,
                &mut self.idx,
                &mut self.have_pruned,
                now,
                loading,
                &self.signals,
            ),
        );
        f.report_to(&*self.abort, latched);
        if latched {
            // Nothing more is written. W may have tripped the latch and not yet reported, so the
            // flush side drops here, W's thread joined: its report comes before the caller's
            // line, as Core's `AbortNode` precedes "failed to flush state". W's panic was
            // reported as its thread ended (M2); here it ends as V's does at its join.
            let flush = self.flush.take();
            let _ = panic::catch_unwind(AssertUnwindSafe(|| drop(flush)));
        }
        Err(f)
    }

    /// Has W panic before its next step ([`FlushSite::panic_w_at_next_step`]): a test's W panic
    /// inside [`force_flush`](Self::force_flush) (BL-586). Nothing without the flush side.
    #[cfg(feature = "test-support")]
    pub fn panic_w_at_next_step(&mut self) {
        if let Some(flush) = self.flush.as_deref_mut() {
            flush.panic_w_at_next_step();
        }
    }

    /// Has V's flush-side code panic in the next [`force_flush`](Self::force_flush), at `at`
    /// ([`FlushSite::panic_at_next_flush`], BL-674). Nothing without the flush side.
    #[cfg(feature = "test-support")]
    pub fn panic_at_next_flush(&mut self, at: super::flush::FlushPanic) {
        if let Some(flush) = self.flush.as_deref_mut() {
            flush.panic_at_next_flush(at);
        }
    }
}

/// The block a [`ChainHandle::create_new_block`] build hands `TestBlockValidity`, with its list
/// build (A1 §2.13).
pub type ToTest = (Arc<Block>, Option<Arc<DmlMemo>>);

/// `TestBlockValidity`'s verdict on a [`ToTest`] block.
pub type Tested = Result<BlockState, NotTested>;

/// The handle every other thread holds.
#[derive(Clone)]
pub struct ChainHandle {
    tx: Sender<ChainCommand>,
    /// DEC-192's unbounded marked lane.
    marked: Sender<ChainCommand>,
    marked_peak: Arc<AtomicUsize>,
    view: Arc<ArcSwap<ChainView>>,
    tip_watch: Arc<TipWatch>,
    reader: ChainReader,
    loading: Arc<LoadingFlags>,
    /// V's own stop latch (D52), which [`ChainHandle::shutdown`] sets for ABC's check.
    stopping: Arc<AtomicBool>,
    /// [`ChainHandle::holds_for_startup_abc`]'s latch.
    startup_hold: Arc<AtomicBool>,
    /// The node's flag.
    node_shutdown: Arc<dyn ShutdownFlag>,
    clock: Arc<dyn Clock>,
    /// [`ChainHandle::set_between_stores`]'s hook, which V runs.
    #[cfg(feature = "test-support")]
    between_stores: Arc<Mutex<Option<BetweenStores>>>,
    /// [`ChainHandle::set_before_block_tail`]'s hook, which V runs.
    #[cfg(feature = "test-support")]
    before_block_tail: Arc<Mutex<Option<BeforeBlockTail>>>,
    /// [`ChainHandle::set_cl_schedule`]'s schedule, which V reads.
    #[cfg(feature = "test-support")]
    cl_schedule: Arc<Mutex<super::locks::ClSchedule>>,
    /// [`ChainHandle::commands_sent`]'s count.
    #[cfg(debug_assertions)]
    sent: Arc<AtomicUsize>,
    /// [`ChainHandle::plant`]'s bug, which V reads as each hold is made.
    #[cfg(feature = "planted-bugs")]
    planted: Arc<std::sync::Mutex<Option<crate::Planted>>>,
}

/// A hook V runs between a release's two stores (CH1-node D70, P3-notes D122 (3)).
#[cfg(feature = "test-support")]
pub type BetweenStores = Arc<dyn Fn() + Send + Sync>;

/// A hook V runs as a submitted block's ABC tail starts (CH3 D39, CH3b D223): after
/// `ProcessNewBlock`'s `cs_main` scope and `NotifyHeaderTip` (`v:4889-4908` at v24.0.0), before its
/// `ActivateBestChain` (`v:4911` at v24.0.0), on V's thread, outside any class C operation.
#[cfg(feature = "test-support")]
pub type BeforeBlockTail = Arc<dyn Fn(&mut super::stage::BlockTailStage<'_>) + Send + Sync>;

/// V has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("V has stopped")]
pub struct Stopped;

impl ChainHandle {
    /// Has V run `hook` between each release's two stores, or nothing with `None` (CH1-node
    /// D70, P3-notes D122 (3)): after SB4's snapshot store, `Hold::release`'s or
    /// `enforce_block`'s, and before the `ChainView` store, on V's thread. A reader there sees the
    /// new tip in SB4's tip cell and the old one in the view. V waits while `hook` runs.
    #[cfg(feature = "test-support")]
    pub fn set_between_stores(&self, hook: Option<BetweenStores>) {
        *self.between_stores.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Arms planted bug `bug` in V's own code, or none with `None` (O2b-4 P3b, `InvalidateBlock`'s
    /// iterations). An `InvalidateBlock` reads it once at its start, so one already running keeps
    /// what it read for all its iterations. A new V (a reopen) starts unarmed.
    #[cfg(feature = "planted-bugs")]
    pub fn plant(&self, bug: Option<crate::Planted>) {
        *self.planted.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = bug;
    }

    /// Has V run `hook` at the start of each submitted block's ABC tail, the immediate one and
    /// one deferred at a release point alike, or nothing with `None` (CH3 D39, CH3b D223): after
    /// `ProcessNewBlock`'s `cs_main` scope and `NotifyHeaderTip` (`v:4889-4908` at v24.0.0), before
    /// its `ActivateBestChain` (`v:4911` at v24.0.0), on V's thread. V waits while `hook` runs, so
    /// `hook` must never wait on V.
    #[cfg(feature = "test-support")]
    pub fn set_before_block_tail(&self, hook: Option<BeforeBlockTail>) {
        *self.before_block_tail.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Has V queue its ChainLock enforcement as `schedule` says from its next command on (O2b
    /// §2.6, D2): [`ClSchedule::OnEnforceOnly`] queues none, so V enforces at a test's own
    /// `ClEnforce` only. Set it before V connects a block.
    ///
    /// [`ClSchedule::OnEnforceOnly`]: super::locks::ClSchedule::OnEnforceOnly
    #[cfg(feature = "test-support")]
    pub fn set_cl_schedule(&self, schedule: super::locks::ClSchedule) {
        *self.cl_schedule.lock().unwrap_or_else(PoisonError::into_inner) = schedule;
    }

    /// Sends a command. From a marked task it goes to the marked lane and never blocks
    /// (DEC-192); otherwise it blocks while the bounded lane is full.
    pub fn send(&self, cmd: ChainCommand) -> Result<(), Stopped> {
        #[cfg(debug_assertions)]
        self.sent.fetch_add(1, Ordering::Relaxed);
        self.send_uncounted(cmd)
    }

    /// [`send`](Self::send), not counted in [`commands_sent`](Self::commands_sent).
    fn send_uncounted(&self, cmd: ChainCommand) -> Result<(), Stopped> {
        if !no_wait_marked() {
            return self.tx.send(cmd).map_err(|_| Stopped);
        }
        self.marked.send(cmd).map_err(|_| Stopped)?;
        self.marked_peak.fetch_max(self.marked.len(), Ordering::Relaxed);
        Ok(())
    }

    /// Sends a mempool turn on the bounded lane without waiting, or returns it: the lane is full, V
    /// has stopped, or the sender carries the no-wait marker, whose lane a turn never takes.
    pub fn try_mempool(&self, turn: MempoolCommand) -> Result<(), MempoolCommand> {
        if no_wait_marked() {
            return Err(turn);
        }
        match self.tx.try_send(ChainCommand::Mempool(turn)) {
            Ok(()) => {
                #[cfg(debug_assertions)]
                self.sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => match e.into_inner() {
                ChainCommand::Mempool(turn) => Err(turn),
                _ => unreachable!("the command sent comes back"),
            },
        }
    }

    /// The commands sent through this handle and its clones (debug builds), but the ChainLock
    /// handler's 5 s task, which Core also arms before `ThreadImport`: a startup driver's check
    /// that V was sent nothing before startup's ABC but the commands it awaited (DEC-1381).
    #[cfg(debug_assertions)]
    pub fn commands_sent(&self) -> usize {
        self.sent.load(Ordering::Relaxed)
    }

    /// The marked lane's depth now (DEC-192 (4): the metric).
    pub fn marked_lane_depth(&self) -> usize {
        self.marked.len()
    }

    /// The marked lane's greatest depth seen by a send since V started.
    pub fn marked_lane_peak(&self) -> usize {
        self.marked_peak.load(Ordering::Relaxed)
    }

    /// The bounded lane, whatever the marker: DEC-192's negative control.
    #[cfg(all(test, not(loom)))]
    pub(crate) fn bounded_lane(&self) -> &Sender<ChainCommand> {
        &self.tx
    }

    /// `ProcessNewBlockHeaders`.
    pub fn process_headers(
        &self,
        batch: HeaderBatch,
        from: Option<PeerId>,
    ) -> ActorReply<HeadersResult> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ProcessHeaders {
            batch,
            from,
            reply: tx,
        });
        rx
    }

    /// `ProcessNewBlock`, replying after the block's ABC (Core's return) or, with
    /// `activated = false`, when the accept scope ends.
    pub fn process_block(
        &self,
        block: Arc<Block>,
        force: bool,
        from: Option<PeerId>,
        activated: bool,
    ) -> ActorReply<BlockResult> {
        self.submit_block(block, force, from, activated, false)
    }

    /// [`Self::process_block`] for a block whose merkle root the caller has checked
    /// (`merkle_checked`, A-4b): V's `CheckBlock` skips that pass, as Core's does for
    /// `m_checked_merkle_root`.
    pub fn submit_block(
        &self,
        block: Arc<Block>,
        force: bool,
        from: Option<PeerId>,
        activated: bool,
        merkle_checked: bool,
    ) -> ActorReply<BlockResult> {
        let (tx, rx) = reply();
        let hash = block.hash();
        let reply = if activated {
            BlockReply::Activated(tx)
        } else {
            BlockReply::Accepted(tx)
        };
        let _ = self.send(ChainCommand::ProcessBlock {
            block,
            hash,
            force,
            from,
            merkle_checked,
            reply: Some(reply),
        });
        rx
    }

    /// A class R read on V.
    pub fn query<T: Send + 'static>(
        &self,
        f: impl FnOnce(&ChainQuery<'_>) -> T + Send + 'static,
    ) -> ActorReply<T> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::Query(Box::new(move |q| tx.send(f(q)))));
        rx
    }

    /// [`Self::query`] for init before startup's ABC: Core's wallets read the chain as they load.
    /// V serves it under the startup hold too, so its sender may wait for the answer, and it does
    /// not count as [sent](Self::commands_sent).
    pub fn startup_query<T: Send + 'static>(
        &self,
        f: impl FnOnce(&ChainQuery<'_>) -> T + Send + 'static,
    ) -> ActorReply<T> {
        let (tx, rx) = reply();
        let _ = self.send_uncounted(ChainCommand::StartupQuery(Box::new(move |q| tx.send(f(q)))));
        rx
    }

    /// [`Self::query`] for a read whose `Err` is a fault of V's own reads in the turn, under the
    /// class policy connect has for it (D5): V answers the `Err`, then reports it unless the latch
    /// shows it reported (D52, CH3a D60) and stops, as after a command's `Fatal`. Never for a
    /// refusal, a readiness answer or a caller's error, which go in `T`. An `Ok` turn is
    /// [`Self::query`]'s.
    pub fn query_or_stop<T: Send + 'static>(
        &self,
        f: impl FnOnce(&ChainQuery<'_>) -> Result<T, Fatal> + Send + 'static,
    ) -> ActorReply<Result<T, Fatal>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::QueryOrStop(Box::new(move |q| {
            let answer = f(q);
            let fault = answer.as_ref().err().cloned();
            tx.send(answer);
            fault.map_or(Ok(()), Err)
        })));
        rx
    }

    /// Route B (EV addendum §2.6): `f` on V between attempts, under the members facade's gate
    /// held shared, with V's tip state; FIFO with the lane's other commands. `f` is dropped
    /// unrun, and the reply disconnects, when V has no facade (D77) or the node latch has
    /// tripped (D74). Code on V calls through its own capability instead: one sent from V would
    /// wait behind the operation that sent it (X15).
    pub fn on_v<T: Send + 'static>(
        &self,
        f: impl for<'v> FnOnce(&OnV<'v>, &ChainQuery<'_>) -> T + Send + 'static,
    ) -> ActorReply<T> {
        debug_assert!(!V_THREAD.with(Cell::get), "V sent itself an OnV command");
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::OnV(OnVCommand::new(move |o, q| tx.send(f(o, q)))));
        rx
    }

    /// [`Self::on_v`] with the turn's quorum builds off V (BL-1072): a route-B lookup or scan in
    /// `f` that meets an uncached quorum answers the object V made from the mined commitment and
    /// the members, and leaves its build and object-cache insert, and the scan-cache writes after
    /// them, to [`BuiltReply::recv`] on the caller's thread. So V never runs a build for route B,
    /// as Core's tip-path callers build under no validation lock (`quorumsman.cpp:67-112`,
    /// `:164-169` at v24.0.2). An object `f` meets is unbuilt until then, so `f` reads nothing the
    /// build fills in: `NodeQuorum::keys` (the verification vector and the key shares). Values
    /// that exist before the build, such as the commitment's quorum public key or a member's
    /// operator key, may be read in `f`; the caller reads the built keys after `recv` (DEC-2441).
    pub fn on_v_built<T: Send + 'static>(
        &self,
        f: impl for<'v> FnOnce(&OnV<'v>, &ChainQuery<'_>) -> T + Send + 'static,
    ) -> BuiltReply<T> {
        debug_assert!(!V_THREAD.with(Cell::get), "V sent itself an OnV command");
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::OnV(OnVCommand::new(move |o, q| {
            o.deferring.set(true);
            let value = f(o, q);
            tx.send((value, o.take_builds()));
        })));
        BuiltReply(rx)
    }

    /// Core `ActivateBestChain(state)` with no block, for every sender: the startup import, the
    /// reindex genesis activation and the oracle's `ACTIVATE`. `Err` with Core's
    /// `state.ToString()` after an `AbortNode` (BL-472) or an error state, except one before the
    /// ABC takes a step, which answers `Ok`: an `Own` failure met at its first pre-search
    /// boundary, including its closing read (D240, D245), or any `AbortNode`-class stop but an
    /// SB4 contract failure with the ABC still queued (D241). A throw out of its step stops V
    /// with one report, the `"loadblk"` thread's exception, the reply dropped.
    pub fn activate_best_chain(&self) -> ActorReply<Result<(), String>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ActivateBestChain {
            reply: Some(tx),
        });
        rx
    }

    /// Core `ActivateBestChain(state, a_recent_block)` sent from net processing
    /// ([`ChainCommand::NetActivateBestChain`]): held during the startup hold, which it leaves
    /// alone. `Err` is the ABC's `false` with its `state.ToString()`, or its throw's text, with V
    /// running; after an `AbortNode` V has stopped and the reply disconnects.
    pub fn net_activate_best_chain(&self) -> ActorReply<Result<(), NetAbcError>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::NetActivateBestChain {
            reply: tx,
        });
        rx
    }

    /// One block of an external block file (`LoadExternalBlockFile`), at its scanned position
    /// `dbp` under `-reindex`, and with `notify` the `NotifyHeaderTip` after it
    /// ([`ChainCommand::ImportBlock`]).
    pub fn import_block(
        &self,
        block: Arc<Block>,
        dbp: Option<FlatFilePos>,
        kind: ImportKind,
        notify: bool,
    ) -> ActorReply<Result<Imported, String>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ImportBlock {
            hash: block.hash(),
            block,
            dbp,
            kind,
            notify,
            reply: tx,
        });
        rx
    }

    /// `ThreadImport`'s `LoadGenesisBlock` after a reindex's scan
    /// ([`ChainCommand::LoadGenesisBlock`]).
    pub fn load_genesis_block(&self) -> ActorReply<bool> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::LoadGenesisBlock {
            reply: tx,
        });
        rx
    }

    /// `ThreadImport`'s clear after a reindex's scan ([`ChainCommand::FinishReindex`]).
    pub fn finish_reindex(&self) -> ActorReply<Result<(), String>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::FinishReindex {
            reply: tx,
        });
        rx
    }

    /// `NotifyHeaderTip` where the block import calls it ([`ChainCommand::NotifyHeaderTip`]).
    pub fn notify_header_tip(&self) -> ActorReply<bool> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::NotifyHeaderTip {
            reply: tx,
        });
        rx
    }

    /// The coins side, once the coins open after `LoadGenesisBlock` and before init's ABC (D51).
    /// V spawns on [`NullConnector`](super::NullConnector) and [`NoFlush`](super::NoFlush) for
    /// it, and drops them unstopped. A second attach, or one after a class C operation, is an
    /// `AbortNode`, and the reply disconnects.
    pub fn attach_coins(&self, coins: AttachCoins) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::AttachCoins {
            coins,
            reply: tx,
        });
        rx
    }

    /// Core `VerifyLoadedChainstate` (CH1-node-LR, D64): startup sends it after
    /// [`attach_coins`](Self::attach_coins) and before init's `ActivateBestChain`. It is exempt from
    /// D38's hold, as that ABC is.
    pub fn verify_loaded(
        &self,
        options: VerifyLoadOptions,
    ) -> ActorReply<Result<(), VerifyLoadError>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::VerifyLoaded {
            options,
            reply: tx,
        });
        rx
    }

    /// Core's startup `InitializeCurrentBlockTip` (CH7 §6.3 step 6): init's `loadblk` thread
    /// sends it once startup's `ActivateBestChain` has replied and `fImporting` is cleared (and,
    /// with MP1, after the mempool load). The reply comes once the listeners have run. After V
    /// stops on an `AbortNode` or a shutdown, V's reaper answers it with V's tip (D72).
    pub fn initialize_current_block_tip(&self) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::InitializeCurrentBlockTip {
            reply: tx,
        });
        rx
    }

    /// Core `CVerifyDB::VerifyDB(level, depth)` on the active chainstate under `cs_main`
    /// (`verifychain`, `rpc/blockchain.cpp:1436-1440` at v24.0.0).
    pub fn verify_db(&self, args: VerifyDbArgs) -> ActorReply<VerifyDbResult> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::VerifyDb {
            args,
            reply: tx,
        });
        rx
    }

    /// Core `TestBlockValidity` on the tip (`validation.cpp:4934-4985` at v24.0.0; CH3 §2.14), as
    /// `generateblock` calls it (`rpc/mining.cpp:397` at v24.0.2): Core's `BlockValidationState`,
    /// or [`NotTested::NotBestPrev`] when `block`'s parent is not the tip.
    pub fn test_block_validity(
        &self,
        block: Arc<Block>,
        check_pow: bool,
        check_merkle: bool,
    ) -> ActorReply<Result<BlockState, NotTested>> {
        self.send_test_block_validity(block, check_pow, check_merkle, false, None)
    }

    /// [`Self::test_block_validity`] with a list build of `block` (A1 §2.13): the attempt uses
    /// its list in place of its own build of the same block at the same tip, and builds the list
    /// itself otherwise. [`Self::create_new_block`] passes its build's in its own turn.
    pub fn test_block_validity_memo(
        &self,
        block: Arc<Block>,
        check_pow: bool,
        check_merkle: bool,
        dml_memo: Option<Arc<DmlMemo>>,
    ) -> ActorReply<Result<BlockState, NotTested>> {
        self.send_test_block_validity(block, check_pow, check_merkle, false, dml_memo)
    }

    /// `CreateNewBlock` (`node/miner.cpp:176-363` at v24.0.2) in one class M turn: `build` over
    /// V's state as [`Self::query_or_stop`]'s, then, for the block it returns, `TestBlockValidity`
    /// on the tip with PoW and merkle off and its list build. `build` gets route B's capability,
    /// `None` on a node without the members facade; it is released before the test's attempt
    /// opens. Its `Err` is V's fault, as [`Self::query_or_stop`]'s. `build` is dropped unrun, and
    /// the reply disconnects, when the node latch has tripped (D74).
    pub fn create_new_block<T: Send + 'static>(
        &self,
        build: impl for<'v> FnOnce(
            Option<&OnV<'v>>,
            &ChainQuery<'_>,
        ) -> Result<(T, Option<ToTest>), Fatal>
        + Send
        + 'static,
    ) -> ActorReply<Result<(T, Option<Tested>), Fatal>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::CreateNewBlock(Box::new(move |on_v, q| {
            match build(on_v, q) {
                Err(f) => {
                    tx.send(Err(f.clone()));
                    Err(f)
                }
                Ok((built, None)) => {
                    tx.send(Ok((built, None)));
                    Ok(None)
                }
                Ok((built, Some((block, dml_memo)))) => Ok(Some(Proposal {
                    block,
                    dml_memo,
                    tested: Box::new(move |state| tx.send(Ok((built, Some(state))))),
                })),
            }
        })));
        rx
    }

    /// RP's `getblocktemplate` proposal mode (`rpc/mining.cpp:707-724`) under one V hold: GBT's
    /// duplicate answers, then [`NotTested::NotBestPrev`], then `TestBlockValidity` with PoW off
    /// and merkle on.
    pub fn propose_block(&self, block: Arc<Block>) -> ActorReply<Result<BlockState, NotTested>> {
        self.send_test_block_validity(block, false, true, true, None)
    }

    fn send_test_block_validity(
        &self,
        block: Arc<Block>,
        check_pow: bool,
        check_merkle: bool,
        lookup: bool,
        dml_memo: Option<Arc<DmlMemo>>,
    ) -> ActorReply<Result<BlockState, NotTested>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::TestBlockValidity {
            block,
            check_pow,
            check_merkle,
            lookup,
            dml_memo,
            reply: tx,
        });
        rx
    }

    /// Core `FlushStateToDisk(state, mode)` with no tip step ([`ChainCommand::Flush`]): the reply
    /// once V's flush returns (an ALWAYS write done), or disconnected if it failed and V stopped.
    pub fn flush(&self, mode: FlushStateMode) -> ActorReply<()> {
        self.send_flush(mode, None)
    }

    // Core: v24.0.2 src/validation.cpp:4991-4997 PruneBlockFilesManual
    /// Core `PruneBlockFilesManual(height)`, `pruneblockchain`'s `FlushStateToDisk(NONE, height)`
    /// ([`ChainCommand::Flush`]): the reply once V's flush returns, after the files it pruned
    /// are cleared in V's index and unlinked. Height 0 is no manual prune; the flush is still
    /// Core's call, so an armed automatic check runs in it, as in Core's (`validation.cpp:3001`,
    /// `:3021-3028`). For a V with a tip, as `pruneblockchain` is served once init has connected
    /// genesis.
    pub fn prune_block_files_manual(&self, height: u32) -> ActorReply<()> {
        self.send_flush(FlushStateMode::None, Some(height))
    }

    // Core: v24.0.2 src/init.cpp:2338-2347, src/validation.cpp:3152-3159
    /// Init step 10's `PruneAndFlush()` ([`ChainCommand::PruneAndFlush`]): the reply once V's
    /// flush returns, the files it pruned cleared in V's index and unlinked, or disconnected if
    /// it failed and V stopped.
    pub fn prune_and_flush(&self) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::PruneAndFlush {
            reply: tx,
        });
        rx
    }

    fn send_flush(&self, mode: FlushStateMode, manual_prune_height: Option<u32>) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::Flush {
            mode,
            manual_prune_height,
            #[cfg(feature = "test-support")]
            label: None,
            reply: tx,
        });
        rx
    }

    /// [`flush`](Self::flush) as a test's FLUSH op runs it (CH3a a10-2): the jobs it submits are
    /// booked under `label`, if any, in place of their causes ([`FlushSite::label`]).
    // Core: src/test/oracle/oracle_chain.cpp:1009-1027 at the pin
    #[cfg(feature = "test-support")]
    pub fn flush_labelled(&self, mode: FlushStateMode, label: Option<Arc<str>>) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::Flush {
            mode,
            manual_prune_height: None,
            label,
            reply: tx,
        });
        rx
    }

    /// A step's end in a test (CH3a a10 Q2, [`ChainCommand::Settle`]): once the class C work
    /// queued ahead of it has run, V waits for W's release of the job in flight and decides what
    /// that release leaves, until nothing is in flight. The reply is what is left, empty but for
    /// `rounds` once V has settled; it disconnects if V stopped.
    #[cfg(feature = "test-support")]
    pub fn settle(&self) -> ActorReply<Quiet> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::Settle {
            reply: tx,
        });
        rx
    }

    /// Arms one of leg B's flush seams on V's flush side, after the class C work queued ahead
    /// of it (O2b-4 §2.2): W-B4's forced index-only write, W-B5's held release.
    #[cfg(feature = "test-support")]
    pub fn arm_flush(&self, arm: super::FlushArm) -> ActorReply<()> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ArmFlush {
            arm,
            reply: tx,
        });
        rx
    }

    /// The chain's index writes since this V's chain was built (dash-chain's `mutation_seq`), a
    /// class R read: the op-end half of leg B's stamp (O2b-4 §2.2 item 5). Disconnects once V
    /// has stopped.
    #[cfg(feature = "test-support")]
    pub fn mutation_seq(&self) -> ActorReply<u64> {
        self.query(|q| q.chain.mutation_seq())
    }

    /// `gettxoutsetinfo`'s and `dumptxoutset`'s flush and coins snapshot
    /// ([`ChainCommand::CoinsStats`]): the scan, started on the coins at the flushed tip, which
    /// writes `dump` after its statistics.
    pub fn coins_stats(
        &self,
        hash_type: CoinStatsHashType,
        interrupted: Arc<dyn Fn() -> bool + Send + Sync>,
        dump: Option<CoinsDump>,
    ) -> ActorReply<Option<CoinsStatsJob>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::CoinsStats {
            hash_type,
            interrupted,
            dump,
            reply: tx,
        });
        rx
    }

    /// `scantxoutset`'s flush and coins snapshot ([`ChainCommand::CoinsScan`]): the walk,
    /// started on the coins at the flushed tip.
    pub fn coins_scan(&self, scan: CoinsScan) -> ActorReply<Option<CoinsScanJob>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::CoinsScan {
            scan,
            reply: tx,
        });
        rx
    }

    /// `invalidateblock`: Core `InvalidateBlock`, then `ActivateBestChain`.
    pub fn invalidate_block(&self, hash: BlockHash) -> ActorReply<Result<(), BlockRpcError>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::InvalidateBlock {
            hash,
            reply: tx,
        });
        rx
    }

    /// `reconsiderblock`: Core `ResetBlockFailureFlags`, then `ActivateBestChain`.
    pub fn reconsider_block(
        &self,
        hash: BlockHash,
        ignore_chainlocks: bool,
    ) -> ActorReply<Result<(), BlockRpcError>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ReconsiderBlock {
            hash,
            ignore_chainlocks,
            reply: tx,
        });
        rx
    }

    /// `preciousblock`: Core `PreciousBlock`.
    pub fn precious_block(&self, hash: BlockHash) -> ActorReply<Result<(), BlockRpcError>> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::PreciousBlock {
            hash,
            reply: tx,
        });
        rx
    }

    /// `ProcessNewChainLock`'s `CheckActiveState`, before LK1a's checks (§5.1, step 1).
    pub fn cl_intake(&self) -> ActorReply<ClIntakeReply> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::ClIntake {
            reply: tx,
        });
        rx
    }

    /// `UpdateBestChainlock` for a lock LK1a has verified (§5.1, step 5): the reply says
    /// whether to relay it.
    pub fn record_chainlock(
        &self,
        sig: Arc<ChainLockSig>,
        sig_hash: Hash256,
        from: Option<PeerId>,
    ) -> ActorReply<ClReply> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::RecordChainLock {
            sig,
            sig_hash,
            from,
            reply: tx,
        });
        rx
    }

    /// CH5-5 §6.2's `flush` hook (OD-CH5-22 (a)): one scripted flush, and its `JobDone`. The call
    /// publishes a request with a ticket; V's next `FlushStateToDisk` call ([`flush`](Self::flush),
    /// `NONE`) takes it into its decision, an ordinary full flush with the SCRIPTED cause, and the
    /// job frozen for that cause carries the ticket to its `JobDone`. A job in flight keeps the
    /// cause pending, so the call is repeated while the ticket is untaken or its cause pending, and
    /// never once its job is frozen: one call adds exactly one job, and it returns only the job
    /// that carried its own ticket.
    ///
    /// V's take claims the request and records it as taken in one step (Sol r2 C-3). At the
    /// deadline an untaken ticket is withdrawn; a taken one stays outstanding until its job is
    /// done, and every call first waits until no ticket is outstanding, so it never shares a job
    /// with an earlier call's ticket or leaves its own job unawaited.
    ///
    /// `patience` bounds the whole call: each wait for V's reply and each polling pause takes at
    /// most the time left, the deadline is checked before the request is published and after
    /// every blocking step before a job is accepted, so a busy or parked V makes the call fail at
    /// the deadline rather than wait for V (Sol r1 C-1, r2 C-5).
    ///
    /// # Errors
    ///
    /// V stopped, V refused the request because its coins had no best block (Opus r1 O-3), or
    /// `patience` ran out before the job was frozen or done.
    #[cfg(feature = "test-hooks")]
    pub fn scripted_flush(
        &self,
        patience: std::time::Duration,
    ) -> Result<dashd_store::livecopy::JobDone, String> {
        use dashd_store::livecopy::{COUNTERS, TicketState};

        let deadline = std::time::Instant::now() + patience;
        let left = || deadline.saturating_duration_since(std::time::Instant::now());
        let expired = || left().is_zero();
        let pause = || std::thread::sleep(left().min(std::time::Duration::from_millis(5)));
        // One `FlushStateToDisk(NONE)` call, its reply waited for at most the time left.
        let poke = |late: &str| -> Result<(), String> {
            match self.flush(FlushStateMode::None).recv_timeout(left()) {
                Some(Ok(())) => Ok(()),
                Some(Err(_)) => Err("the chainstate stopped".into()),
                None => Err(late.into()),
            }
        };
        const OUTSTANDING: &str = "an earlier scripted flush is still outstanding";
        const NOT_FROZEN: &str = "no scripted job was frozen";
        const NO_BEST_BLOCK: &str = "no best block: no scripted flush";
        while COUNTERS.scripted_outstanding() {
            if expired() {
                return Err(OUTSTANDING.into());
            }
            poke(OUTSTANDING)?;
            pause();
        }
        if expired() {
            return Err(OUTSTANDING.into());
        }
        let ticket = COUNTERS.request_scripted_flush();
        let unfrozen =
            || matches!(COUNTERS.ticket_state(ticket), TicketState::Requested | TicketState::Taken);
        while unfrozen() {
            if expired() {
                COUNTERS.withdraw_scripted_flush(ticket);
                return Err(NOT_FROZEN.into());
            }
            if let Err(e) = poke(NOT_FROZEN) {
                COUNTERS.withdraw_scripted_flush(ticket);
                return Err(e);
            }
            if unfrozen() {
                pause();
            }
        }
        loop {
            if expired() {
                return Err("the scripted job did not finish".into());
            }
            match COUNTERS.ticket_state(ticket) {
                TicketState::Done => {
                    return COUNTERS
                        .scripted_job(ticket)
                        .ok_or_else(|| format!("ticket {ticket} done, its JobDone not kept"));
                }
                TicketState::Refused => return Err(NO_BEST_BLOCK.into()),
                _ => pause(),
            }
        }
    }

    /// The ChainLock handler's 5 s task (`h:63-72`): rdashd's `cl-schdlr` thread posts it.
    pub fn chainlock_timer(&self) -> Result<(), Stopped> {
        self.send_uncounted(ChainCommand::ClEnforce {
            source: ClTrigger::Timer,
        })
    }

    /// `NetInstantSend::ResolveBlockConflicts` for an InstantSend lock (§5.6).
    pub fn is_conflict_invalidate(&self, lock: Hash256, txid: Hash256) -> ActorReply<IsResolution> {
        let (tx, rx) = reply();
        let _ = self.send(ChainCommand::IsConflictInvalidate {
            lock,
            txid,
            reply: tx,
        });
        rx
    }

    /// Asks V to stop after its current command, as ND1's shutdown does once the node's flag is
    /// set (Core's `Interrupt`, then `Shutdown`); it does not set that flag itself (D52).
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let _ = self.send(ChainCommand::Shutdown);
    }

    /// Core `ShutdownRequested()`: the node's flag, which `-stopatheight`, a listener's panic and
    /// the `AbortNode` sink set (D52).
    pub fn shutdown_requested(&self) -> bool {
        self.node_shutdown.shutdown_requested()
    }

    /// V's own stop latch (D52).
    #[cfg(test)]
    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Whether V still holds commands for startup's ABC (D38). Set as V starts holding and
    /// cleared once, when that ABC completes, before V serves any held command; read without
    /// waiting (LO-9).
    pub fn holds_for_startup_abc(&self) -> bool {
        self.startup_hold.load(Ordering::SeqCst)
    }

    /// The last published [`ChainView`].
    pub fn view(&self) -> Arc<ChainView> {
        self.view.load_full()
    }

    pub fn reader(&self) -> &ChainReader {
        &self.reader
    }

    /// Core `g_best_block` (§4.11).
    pub fn tip_watch(&self) -> &Arc<TipWatch> {
        &self.tip_watch
    }

    pub fn loading(&self) -> &Arc<LoadingFlags> {
        &self.loading
    }

    /// The read side for other components (§6.3).
    pub fn view_handle(&self) -> ChainViewHandle {
        ChainViewHandle {
            chain: self.clone(),
        }
    }

    /// The node clock's `now` (mockable).
    pub(crate) fn node_time(&self) -> NodeTime {
        self.clock.node_time()
    }
}

/// Work V defers to after the running class C operation (§2.4).
pub(crate) enum Deferred {
    /// A class C command that arrived at a release point.
    Command(ChainCommand),
    /// `ProcessNewBlock`'s ABC tail, after its accept scope ran at a release point.
    BlockTail {
        block: Arc<Block>,
        result: BlockResult,
        reply: Option<ReplySender<BlockResult>>,
    },
    /// The ABC tail of `reconsiderblock` or `preciousblock`; the reply carries the ABC's failure.
    RpcTail {
        reply: BlockRpcReply,
    },
}

/// C++'s `int x = int64_value` on Core's platforms: the low 32 bits, two's complement.
#[expect(clippy::cast_possible_truncation, reason = "Core's narrowing, ported as it is")]
pub(super) fn core_int(v: i64) -> i32 {
    v as i32
}

/// D51's `AbortNode` for an attach V no longer takes.
pub(crate) const COINS_ATTACH_MISUSE: &str =
    "The coins were attached twice, or after a class C operation (D51)";

/// D64's `AbortNode` for a `VerifyLoaded` outside Core's init: a second one, or one after a
/// class C operation such as startup's ABC.
pub(crate) const VERIFY_LOADED_MISUSE: &str =
    "The loaded chainstate was verified twice, or after a class C operation (D64)";

/// V's state (§2.3).
pub(crate) struct V {
    pub(crate) params: Arc<ChainSetup>,
    pub(crate) chain: HeaderChain,
    pub(crate) reader: ChainReader,
    pub(crate) idx: NodeBlockIndex,
    pub(crate) checks: Box<dyn BlockChecks>,
    pub(crate) files: Box<dyn BlockFiles>,
    /// `ConnectTip`'s read-ahead (CH4-4).
    pub(crate) read_ahead: ReadAhead,
    pub(crate) connector: Box<dyn BlockConnector>,
    pub(crate) mempool: Box<dyn MempoolSink>,
    pub(crate) flush: Box<dyn FlushSite>,
    pub(crate) is: Box<dyn IsConflicts>,
    pub(crate) ui: Arc<dyn UiNotifications>,
    pub(crate) abort: Arc<dyn AbortSink>,
    pub(crate) signals: ValidationSignals,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) loading: Arc<LoadingFlags>,
    /// The feeds' producer wake: V's in-hold drain parks on it (§2.5). W's bell rings it too.
    pub(crate) wake: Arc<Parker>,
    /// W's bell (BL-123): V's idle and barrier selects take it, and release points poll it.
    /// `None` once its sender is gone.
    bell: Option<Bell>,
    pub(crate) tip_watch: Arc<TipWatch>,
    /// The ChainLock mirror, `lastNotify` and the tip task's flag (§5.5).
    pub(crate) cl: ClState,
    /// ChainLock divergence tripwire state.
    pub(crate) tripwire: super::tripwire::Tripwire,
    /// G2's last wait (DEC-1874).
    pub(crate) g2_wait: Option<super::abc::G2Wait>,
    view: Arc<ArcSwap<ChainView>>,
    view_seq: u64,
    /// The last publication found its evo fields unreadable (`AbortNode`) and stored nothing, so
    /// the view lags the snapshot until one succeeds (CH7-notes D65).
    view_withheld: bool,
    /// The view still has the spawn's evo fields (D51), which the next publication reads anew.
    view_before_attach: bool,
    lanes: Lanes,
    /// The started reaper, until V hands it the lanes as it stops.
    reaper: Option<Sender<Reaped>>,
    /// The command an admission refused (BL-678), which V hands its reaper as if never taken.
    refused: Option<ChainCommand>,
    /// Where V tells its reaper, once V's loop has ended, how to answer init's
    /// `InitializeCurrentBlockTip` (D72). Dropped unsent as V unwinds.
    stopped: Sender<AfterStop>,
    deferred: VecDeque<Deferred>,
    /// D38: V holds commands until startup's ABC completes (the load left candidates ranked below
    /// the invalid tip: DEC-196 (2), BL-1425).
    holding: bool,
    /// `holding`, published: [`ChainHandle::holds_for_startup_abc`].
    startup_hold: Arc<AtomicBool>,
    /// V is in a [`VWait`]: C5's and C5′'s waits never nest, and a `ProcessBlock` reaching V
    /// meanwhile is deferred whole when C5′ applies (D67 R3).
    pub(super) in_wait: bool,
    /// The held commands in arrival order: once `holding` ends, an oldest lane, served first.
    held: VecDeque<ChainCommand>,
    /// A class C operation is running: commands at release points are serviced, class C work
    /// is deferred.
    in_composite: bool,
    /// D51: `AttachCoins` is still accepted (no attach yet, and no class C operation).
    coins_attachable: bool,
    /// D64: `VerifyLoaded` is still accepted (none yet, and no class C operation).
    pub(super) verify_loadable: bool,
    /// BL-787: a read failed in `VerifyLoaded`'s walk, so it tripped the latch: its throw
    /// ([`VerifyLoadError::Read`]), or one an evo hook's `try` caught, whose walk ends in
    /// `CORRUPTED_BLOCK_DB` (CH5 D23). V then holds W's bell ([`V::answer_flush`]) until init's
    /// `Shutdown`, so it does not read the latch that read tripped and stop, which would request
    /// a shutdown ahead of init's gate and leave init no error to show (CH7 D103's race). Any
    /// other command meanwhile is refused at its admission on that latch (BL-678), as V's own
    /// stop, whose reaper answers it; init sends none before its gate.
    pub(super) read_failed_at_load: bool,
    /// V's own stop latch (D52): a `Shutdown` command, an init error and `stop_serving` set it,
    /// never the node's flag, so init still sees its own errors as errors.
    stopping: Arc<AtomicBool>,
    /// Core `StartShutdown()`/`ShutdownRequested()`: the node's flag.
    node_shutdown: Arc<dyn ShutdownFlag>,
    /// Core `-stopatheight` in Core's `int nStopAtHeight` (`validation.cpp:3763` at v24.0.0).
    pub(crate) stop_at_height: i32,
    /// A `Shutdown` command was taken, or V stopped where an `AbortNode` arose (D213): V stops
    /// once the running operation ends.
    pub(super) stop: bool,
    /// The `AbortNode` V carried past ([`V::carry_past`]), which V has stopped on: a command's
    /// run at a release point (D213), or one Core's caller ignores or answers with (BL-279). The
    /// running operation goes on to Core's `ShutdownRequested()` check, and V's loop then ends on
    /// it.
    pub(super) interrupted: Option<Fatal>,
    /// The store latch had tripped at a stop V carried past ([`Self::interrupted`]'s or a later
    /// one), as that stop read it: the carried tails and the accept after C5′'s wait then run
    /// unadmitted (BL-535, BL-678).
    latched_at_carry: bool,
    /// The last ABC met an `Own` failure at its first pre-search boundary, before any search or
    /// step (D240, D245): its command answers `Ok`. Set by `abc()`, read once by the command's handler.
    pub(super) abc_unstarted: bool,
    /// How the last ABC failed on a missing MNHF row (dashpay/dash#8098). Set by `abc()`, read
    /// once by `ProcessNewBlock`'s tail.
    pub(super) abc_failed: Option<super::abc::AbcFailure>,
    pub(crate) check_index: bool,
    /// Core `m_blockman.m_have_pruned`: [`VParts::have_pruned`] at start; step 7's clears set it
    /// (§7.2).
    pub(crate) have_pruned: bool,
    /// Core's `IsPruneMode()`, from [`VerifyLoadOptions::prune_mode`]: false until VerifyLoaded.
    pub(crate) prune_mode: bool,
    /// [`start`]'s wait for V's first act, the devnet step (D48).
    started: Option<ReplySender<Result<(), LoadFailure>>>,
    /// The readiness guard's scope, for the connector's context (CH3 §2.17).
    pub(crate) guard: GuardScope,
    /// CS4's deployments over `chain` with Core's two caches (CH3 §2.16): the connector's
    /// context and `UpdateTip`'s warning.
    pub(super) deployments: ChainDeployments,
    /// `DoWarning`'s `static bool fWarned` (`validation.cpp:3163` at v24.0.0): V has run
    /// `AlertNotify`.
    pub(super) warned: bool,
    /// V's one context (EV addendum §2.6): lent only into the connector's calls, through a hold,
    /// and to route B's capability.
    pub(super) vcx: VContext,
    /// [`VParts::facade`], or the coins attach's.
    facade: Option<Arc<MembersFacade>>,
    /// When [`V::next`] first found an event waiting for its group, until it rings.
    owed_since: Option<Instant>,
    /// Runs on V at each stage of a hold's release: §9.4's adversarial schedule.
    #[cfg(test)]
    pub(crate) release_hook: Option<tests::Hook>,
    /// The VerifyDB point's result, set by a test that runs `VerifyLoaded` without a chain to
    /// verify.
    #[cfg(test)]
    pub(crate) verify_db_result: Option<super::VerifyDbResult>,
    /// [`ChainHandle::set_between_stores`]'s hook.
    #[cfg(feature = "test-support")]
    pub(super) between_stores: Arc<Mutex<Option<BetweenStores>>>,
    /// [`ChainHandle::set_before_block_tail`]'s hook.
    #[cfg(feature = "test-support")]
    pub(super) before_block_tail: Arc<Mutex<Option<BeforeBlockTail>>>,
    /// [`ChainHandle::set_cl_schedule`]'s schedule.
    #[cfg(feature = "test-support")]
    pub(super) cl_schedule: Arc<Mutex<super::locks::ClSchedule>>,
    /// [`ChainHandle::plant`]'s bug, shared with the handle.
    #[cfg(feature = "planted-bugs")]
    pub(super) planted: Arc<std::sync::Mutex<Option<crate::Planted>>>,
    /// The failure of the hook's flush, which the block's tail returns once the hook does.
    #[cfg(feature = "test-support")]
    pub(super) stage_fatal: Option<Fatal>,
}

/// Init's `InitializeCurrentBlockTip` once V has stopped (CH7-notes D72), which V sends its
/// reaper as its loop ends: after the steps it carries past an `AbortNode` (D213), so the tip is
/// Core's `ActiveTip()` once `ThreadImport` returns.
#[derive(Clone, Copy, Debug)]
enum AfterStop {
    /// After an `AbortNode` or a shutdown: Core's `loadblk` still calls it, with V's tip.
    /// `listeners` is `false` when V's last publication was withheld (D65), as V's own handler
    /// then runs none. `aborted` when V's loop ended on a [`Fatal`], not on a shutdown: the
    /// reaper then answers a startup `ActivateBestChain` `Ok` (D241). A shutdown whose exit
    /// flush fails stays `false`.
    Serve {
        tip: Option<BlockId>,
        listeners: bool,
        aborted: bool,
    },
    /// After a panic or one of Core's `assert`s, which end Core's process first, also one in
    /// the flush side's stop (D62); or after an SB4 contract failure, whose half-taken step V
    /// no longer trusts (BL-271): dropped. V unwinding without sending reads as this.
    Drop,
}

/// What the reaper reads to answer init's `InitializeCurrentBlockTip` (D72): V's reader over the
/// shared index, the node clock, V's signals and the `AbortNode` sink. None of them waits on V.
/// The signals are held weakly: a listener may hold a [`ChainHandle`], which keeps the lanes, and
/// so the reaper, alive.
struct ReaperCx {
    reader: ChainReader,
    clock: Arc<dyn Clock>,
    signals: WeakSignals,
    abort: Arc<dyn AbortSink>,
}

impl ReaperCx {
    /// V's handler with V stopped: `ibd` read now, after the `SetLoading` the lane served first,
    /// then the DMN tip, then the listeners. No view is published; it keeps V's last one (D72).
    /// `false` if a listener panicked, which is `AbortNode` as on the signals thread.
    // Core: init.cpp:2453-2466, node/blockstorage.cpp:886-890 at v24.0.0,
    // dsnotificationinterface.cpp:31-35
    fn initialize_current_block_tip(
        &self,
        tip: Option<BlockId>,
        listeners: bool,
        loading: bool,
    ) -> bool {
        // V's tip is in the node's index, which keeps every entry it loads or accepts.
        let at = tip.and_then(|id| self.reader.entry(id)).map(|e| (e.chain_work, e.header.time()));
        let ibd = self.reader.is_initial_block_download_at(at, self.clock.node_time(), loading);
        let Some(signals) = self.signals.upgrade() else {
            // The node has dropped its signals: no DMN tip and no listener is left.
            return true;
        };
        signals.initialize_dmn_tip(tip);
        !listeners
            || signals.caught(&*self.abort, || signals.initialize_current_block_tip(tip, ibd))
    }
}

/// What V hands its reaper as it stops: the lanes, and the command an admission refused
/// (BL-678).
struct Reaped {
    refused: Option<ChainCommand>,
    lanes: Lanes,
}

/// Starts V's reaper, which waits for V's lanes and then drops every command still queued or
/// sent after V stopped, so their replies disconnect: a bounded crossbeam channel keeps its
/// buffer while any sender lives, even with no receiver left. It ends when the last
/// [`ChainHandle`] is dropped (both lanes' senders go with it), or at once if V never hands the
/// lanes over (V's own thread failed to start). Returns the lanes' sender and the
/// [`AfterStop`] one.
fn spawn_reaper(
    loading: Arc<LoadingFlags>,
    cx: ReaperCx,
) -> std::io::Result<(Sender<Reaped>, Sender<AfterStop>)> {
    #[cfg(test)]
    if tests::FAIL_REAPER_SPAWN.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("the reaper's spawn failed (injected)"));
    }
    let (to_reaper, from_v) = crossbeam_channel::bounded::<Reaped>(1);
    let (stopped, at_stop) = crossbeam_channel::bounded::<AfterStop>(1);
    spawn_thread("dashd-v-reaper", move || reaper(&from_v, &at_stop, &loading, &cx))?;
    Ok((to_reaper, stopped))
}

/// The reaper's loop, over the command an admission refused, then the lanes. Three commands it
/// serves instead of dropping, in that order. A `SetLoading`: Core's `CImportingNow` clears
/// `fImporting` as `ThreadImport` returns, after an `AbortNode` too (CH3b D220); V has stopped
/// serving, so it is the flags' only writer. Init's `InitializeCurrentBlockTip`, as
/// [`AfterStop`] says once V's loop has ended (D72). And after an `AbortNode`-class stop, an
/// admission's refusal (D240) or any other (D241), an `ActivateBestChain`, answered `Ok` under
/// [`AfterStop::Serve`]'s `aborted`: it never ran, as Core's `ThreadImport` ABC after another
/// thread's `AbortNode` returns `true` with no step taken. After a shutdown, or under
/// [`AfterStop::Drop`], it is dropped.
// Core: node/blockstorage.cpp:886-890, :950-962, :963, init.cpp:2451-2468 at v24.0.0
#[expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the reaper is unmarked and waits on V"
)]
fn reaper(
    from_v: &crossbeam_channel::Receiver<Reaped>,
    at_stop: &crossbeam_channel::Receiver<AfterStop>,
    loading: &LoadingFlags,
    cx: &ReaperCx,
) {
    let Ok(Reaped {
        refused,
        mut lanes,
    }) = from_v.recv()
    else {
        return;
    };
    let mut init = None;
    let mut after_stop = || *init.get_or_insert_with(|| at_stop.recv().unwrap_or(AfterStop::Drop));
    let queued = std::iter::from_fn(|| lanes.recv(&mut None));
    for next in refused.map(Next::Command).into_iter().chain(queued) {
        match next {
            Next::Command(ChainCommand::SetLoading {
                importing,
                reindex,
            }) => loading.set(importing, reindex),
            Next::Command(ChainCommand::InitializeCurrentBlockTip {
                reply,
            }) => {
                if let AfterStop::Serve {
                    tip,
                    listeners,
                    ..
                } = after_stop()
                    && cx.initialize_current_block_tip(tip, listeners, loading.any())
                {
                    reply.send(());
                }
            }
            Next::Command(ChainCommand::ActivateBestChain {
                reply: Some(reply),
            }) => {
                // Core: v24.0.0 validation.cpp:3789-3791, :3823; node/blockstorage.cpp:950-962
                if let AfterStop::Serve {
                    aborted: true,
                    ..
                } = after_stop()
                {
                    reply.send(Ok(()));
                }
            }
            _ => {}
        }
    }
}

/// Hands the lanes and the refused command to the reaper, if it still waits for them.
fn reap(reaper: Option<Sender<Reaped>>, refused: Option<ChainCommand>, lanes: &Lanes) {
    if let Some(reaper) = reaper {
        // Its one slot is free, and the reaper waits on it until it is filled.
        let _ = reaper.try_send(Reaped {
            refused,
            lanes: lanes.clone(),
        });
    }
}

/// The end of [`V::stop_serving`], run when it is dropped: after the `AbortNode` sink, or as a
/// panicking sink unwinds. V's latch, then the node's `StartShutdown()`, which ND1's sink has
/// already called unless it panicked (Core's `AbortNode` ends with it, `shutdown.cpp:36`; it is
/// idempotent), so the node never waits on a V that has stopped.
struct StopTail<'a> {
    stopping: &'a AtomicBool,
    node: &'a dyn ShutdownFlag,
    reaper: Option<Sender<Reaped>>,
    refused: Option<ChainCommand>,
    lanes: &'a Lanes,
}

impl Drop for StopTail<'_> {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.node.start_shutdown();
        reap(self.reaper.take(), self.refused.take(), self.lanes);
    }
}

/// Why [`start`] has no V.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// V's thread or its reaper could not start.
    #[error(transparent)]
    Spawn(#[from] std::io::Error),
    /// `LoadGenesisBlock`'s devnet step failed, Core's init error (N-5): V has stopped.
    #[error(transparent)]
    Load(LoadFailure),
}

/// [`spawn`], then V's first act awaited: on a fresh devnet index, `LoadGenesisBlock`'s devnet
/// step (D48). ND1's step 7 calls it after [`open_block_index`]; it waits on V, so its caller
/// is unmarked (LO-9).
///
/// [`open_block_index`]: super::open_block_index
///
/// # Errors
///
/// [`StartError::Load`] when the step fails: init's error, not `AbortNode` (V's sink has an
/// `AbortNode` only if `AcceptBlock` raised one). V has stopped and been joined.
///
/// # Panics
///
/// As Core's `assert` on the devnet genesis block's `CheckBlock`: V's panic, resumed here.
pub fn start(parts: VParts) -> Result<(ChainHandle, NodeJoinHandle<VExit>), StartError> {
    let (handle, join, started) = spawn_v(parts)?;
    let loaded = started.recv();
    if let Ok(Ok(())) = loaded {
        return Ok((handle, join));
    }
    let joined = join.join().expect("start's caller is unmarked");
    match (loaded, joined) {
        (Ok(Err(f)), _) => Err(StartError::Load(f)),
        (_, Err(p)) => panic::resume_unwind(p),
        (r, Ok(_)) => unreachable!("V reports its first act before it stops: {r:?}"),
    }
}

/// Starts V on its own thread. Fails, and V never starts, if its reaper cannot start (Sol cp1
/// #3): a stop must disconnect every queued reply whatever spawns fail by then. After
/// DEC-196 (2) or BL-1425, V holds other commands until its first `ActivateBestChain` completes
/// (D38).
/// [`start`] also waits for V's first act: under `spawn` a rejected devnet step stops V with no
/// `AbortNode` and no init error (D50).
pub fn spawn(parts: VParts) -> std::io::Result<(ChainHandle, NodeJoinHandle<VExit>)> {
    let (handle, join, _) = spawn_v(parts)?;
    Ok((handle, join))
}

#[cfg(test)]
thread_local! {
    /// Set by tests on the thread that spawns V: V starts with its tripwire disabled (`true`) or
    /// armed (`false`), whatever `DASHD_TEST_TRIPWIRE_DISABLED` says.
    pub(crate) static TRIPWIRE_DISARMED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// The disabled tripwires started on this thread.
    pub(crate) static TRIPWIRES_DISARMED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// V's tripwire at start, on the spawning thread, its monotonic base the clock's `steady()`,
/// seeded with the node's restored episodes. Test builds can start every V with it disabled
/// (`DASHD_TEST_TRIPWIRE_DISABLED`, or [`TRIPWIRE_DISARMED`] on the spawning thread), to run the
/// suites as the tripwire's differential.
fn initial_tripwire(clock: &dyn Clock, ui: &dyn UiNotifications) -> super::tripwire::Tripwire {
    #[cfg(test)]
    if TRIPWIRE_DISARMED
        .with(std::cell::Cell::get)
        .unwrap_or_else(|| std::env::var_os("DASHD_TEST_TRIPWIRE_DISABLED").is_some())
    {
        TRIPWIRES_DISARMED.with(|n| n.set(n.get() + 1));
        return super::tripwire::Tripwire::disabled_tripwire();
    }
    let mut tripwire = super::tripwire::Tripwire::armed();
    tripwire.set_started(clock.steady());
    for info in ui.restored_divergences() {
        tripwire.restore(info);
    }
    tripwire
}

/// [`spawn`], with the wait for V's first act.
#[expect(clippy::type_complexity, reason = "spawn's pair and start's wait")]
fn spawn_v(
    mut parts: VParts,
) -> std::io::Result<(ChainHandle, NodeJoinHandle<VExit>, ActorReply<Result<(), LoadFailure>>)> {
    let loading = Arc::new(LoadingFlags::default());
    loading.set(None, Some(parts.reindex));
    let reader = parts.chain.reader();
    let tripwire = initial_tripwire(parts.clock.as_ref(), parts.ui.as_ref());
    let (reaper, stopped) = spawn_reaper(
        loading.clone(),
        ReaperCx {
            reader: reader.clone(),
            clock: parts.clock.clone(),
            signals: parts.signals.downgrade(),
            abort: parts.abort.clone(),
        },
    )?;
    let (tx, rx) = crossbeam_channel::bounded(COMMAND_CAPACITY);
    let (marked, rx_marked) = crossbeam_channel::unbounded();
    let stopping = Arc::new(AtomicBool::new(false));
    parts.signals.link_shutdown(parts.shutdown.clone());
    // Before any subscriber registers (SB5: set once, first).
    let wake = Parker::new();
    parts.chain.set_producer_wake(Notify::Thread(wake.clone()));
    let (bell, bell_rx) = FlushBell::new(wake.clone());
    parts.flush.attach(bell);
    let tip_watch = Arc::new(TipWatch::default());
    let holding = parts.idx.take_tied_fallback();
    let startup_hold = Arc::new(AtomicBool::new(holding));
    // Core starts with no lock (`cl:37-41`); a fresh `HeaderChain` carries none.
    debug_assert!(
        parts.chain.cl_state().best.is_none() && parts.chain.cl_floor().is_none(),
        "V's mirror starts empty"
    );
    let cl = ClState::new(parts.chain.cl_enabled_observed());
    debug_assert!(
        parts.guard != GuardScope::Startup,
        "startup's scope is VerifyDB's walk over the database, never V's"
    );
    let (started_tx, started) = reply();
    let mut deployments = ChainDeployments::new(parts.params.clone(), &parts.chain);
    deployments.set_ehf_rows(parts.connector.ehf_rows());
    // V's first `publish_view`, stored before the handle exists: no DMN tip yet (§6.3 step 4).
    let view_seq = 1;
    let snap = parts.chain.snapshot();
    let evo = EvoFields::read(
        parts.connector.evo_reads(),
        EvoReadCx {
            reader: &reader,
            deployments: &deployments.view(),
        },
        parts.signals.dmn_tip(),
        snap.has_tip().then_some(snap.tip.tip),
    )
    .map_err(|f| std::io::Error::other(f.0))?;
    let view = Arc::new(ArcSwap::from_pointee(chain_view(
        &parts.chain,
        &reader,
        &parts.idx,
        &cl.sigs,
        parts.connector.published_bls(),
        evo,
        view_seq,
    )));
    let handle = ChainHandle {
        tx,
        marked,
        marked_peak: Arc::new(AtomicUsize::new(0)),
        view: view.clone(),
        tip_watch: tip_watch.clone(),
        reader: reader.clone(),
        loading: loading.clone(),
        stopping: stopping.clone(),
        startup_hold: startup_hold.clone(),
        node_shutdown: parts.shutdown.clone(),
        clock: parts.clock.clone(),
        #[cfg(feature = "test-support")]
        between_stores: Arc::default(),
        #[cfg(feature = "test-support")]
        before_block_tail: Arc::default(),
        #[cfg(feature = "test-support")]
        cl_schedule: Arc::default(),
        #[cfg(debug_assertions)]
        sent: Arc::default(),
        #[cfg(feature = "planted-bugs")]
        planted: Arc::default(),
    };
    let read_ahead = ReadAhead::new(parts.read_ahead, parts.files.read_ahead(), &parts.params);
    #[cfg(feature = "test-support")]
    let between_stores = handle.between_stores.clone();
    #[cfg(feature = "test-support")]
    let before_block_tail = handle.before_block_tail.clone();
    #[cfg(feature = "test-support")]
    let cl_schedule = handle.cl_schedule.clone();
    #[cfg(feature = "planted-bugs")]
    let planted = handle.planted.clone();
    let join = spawn_thread("dashd-v", move || {
        V_THREAD.with(|v| v.set(true));
        // V is built on its own thread, so its one context is made where V's loop runs (EV
        // addendum §2.6) and V itself never crosses a thread.
        let v = V {
            params: parts.params,
            reader,
            chain: parts.chain,
            idx: parts.idx,
            checks: parts.checks,
            files: parts.files,
            read_ahead,
            connector: parts.connector,
            mempool: parts.mempool,
            flush: parts.flush,
            is: parts.is,
            ui: parts.ui,
            abort: parts.abort,
            signals: parts.signals,
            clock: parts.clock,
            loading,
            wake,
            bell: Some(bell_rx),
            tip_watch,
            view,
            cl,
            tripwire,
            g2_wait: None,
            view_seq,
            view_withheld: false,
            view_before_attach: false,
            lanes: Lanes {
                rx: [rx, rx_marked],
                live: [true; 2],
            },
            reaper: Some(reaper),
            refused: None,
            stopped,
            deferred: VecDeque::new(),
            holding,
            startup_hold,
            held: VecDeque::new(),
            in_composite: false,
            in_wait: false,
            coins_attachable: true,
            verify_loadable: true,
            read_failed_at_load: false,
            stopping,
            node_shutdown: parts.shutdown,
            // `v:3763` at v24.0.0: the C++ `int` narrows the int64 argument, keeping its low 32
            // bits.
            stop_at_height: core_int(parts.stop_at_height),
            stop: false,
            interrupted: None,
            latched_at_carry: false,
            abc_unstarted: false,
            abc_failed: None,
            check_index: parts.check_block_index,
            have_pruned: parts.have_pruned,
            prune_mode: false,
            started: Some(started_tx),
            guard: parts.guard,
            deployments,
            warned: false,
            vcx: VContext::new(),
            facade: parts.facade,
            #[cfg(test)]
            release_hook: None,
            owed_since: None,
            #[cfg(test)]
            verify_db_result: None,
            #[cfg(feature = "test-support")]
            between_stores,
            #[cfg(feature = "test-support")]
            before_block_tail,
            #[cfg(feature = "test-support")]
            cl_schedule,
            #[cfg(feature = "test-support")]
            stage_fatal: None,
            #[cfg(feature = "planted-bugs")]
            planted,
        };
        v.run()
    })?;
    Ok((handle, join, started))
}

/// V's waits outside a hold (§8.2, D67): for a signals barrier, or a listener's condition (C5,
/// C5′). Each serves the commands queued meanwhile, one at a time, as a release point would:
/// class R and M run, class C is deferred, and under C5′ a `ProcessBlock` accept outside IBD is
/// deferred whole (R3). Inside a class C operation and at the idle point (A-1b (3)) it is the
/// same wait.
pub(crate) struct VWait<'a> {
    v: &'a mut V,
    /// The first failure of a serviced command that V does not carry on past (D213): the wait
    /// ends, serves nothing more, and V stops. One V carries on past has stopped V all the same,
    /// so the wait ends `Disconnected`.
    fatal: Option<Fatal>,
}

/// What a [`VWait`] waits for.
#[expect(clippy::disallowed_types, reason = "a listener's wake, never a reply from V")]
enum Until<'w> {
    Barrier(&'w Barrier),
    /// A-1b (2): `done` decides; `wake` rings when it may have changed.
    Cond {
        wake: &'w crossbeam_channel::Receiver<()>,
        done: &'w mut dyn FnMut() -> bool,
    },
}

impl Until<'_> {
    /// `Some` once the wait is over.
    fn over(&mut self) -> Option<Result<(), WaitError>> {
        match self {
            Until::Barrier(b) => b.poll(),
            Until::Cond {
                done,
                ..
            } => done().then_some(Ok(())),
        }
    }

    #[expect(clippy::disallowed_types, reason = "a barrier's or a listener's wake, read by V")]
    fn receiver(&self) -> &crossbeam_channel::Receiver<()> {
        match self {
            Until::Barrier(b) => b.receiver(),
            Until::Cond {
                wake,
                ..
            } => wake,
        }
    }

    /// After a receipt on [`Self::receiver`]: `Some` once the wait is over.
    fn received(&mut self, r: Result<(), RecvError>) -> Option<Result<(), WaitError>> {
        match self {
            Until::Barrier(_) => Some(r.map_err(|_| WaitError::Disconnected)),
            // `wake`'s sender is gone: the wait ends unless `done` holds.
            Until::Cond {
                done,
                ..
            } => r.is_err().then(|| {
                if done() {
                    Ok(())
                } else {
                    Err(WaitError::Disconnected)
                }
            }),
        }
    }
}

impl VWait<'_> {
    /// A release point each time a lane has commands, until `until` is over or V must stop.
    fn serve(&mut self, mut until: Until<'_>) -> Result<(), WaitError> {
        // A listener that waits again after an `Err` gets the same `Err` and nothing served
        // (Opus r1 N1).
        if self.fatal.is_some() {
            return Err(WaitError::Disconnected);
        }
        loop {
            if let Some(r) = until.over() {
                return r;
            }
            if self.v.stop {
                return Err(WaitError::Disconnected);
            }
            // D38, D67 R2: a held command is older than any in the lanes.
            if let Some(cmd) = self.v.take_held() {
                if let Err(f) = self.v.admit(cmd).and_then(|cmd| self.v.dispatch_at_release(cmd)) {
                    return self.fail(f);
                }
                continue;
            }
            self.v.signals.ring();
            if !self.v.lanes.live.contains(&true) && self.v.bell.is_none() {
                // The handles and W are gone, and the lanes empty: nothing is left to service.
                #[expect(clippy::disallowed_methods, reason = "V, unmarked, with nothing to serve")]
                let r = until.receiver().recv();
                if let Some(r) = until.received(r) {
                    return r;
                }
                continue;
            }
            match self.v.lanes.select(Some(until.receiver()), &mut self.v.bell) {
                Selected::Until(r) => {
                    if let Some(r) = until.received(r) {
                        return r;
                    }
                }
                // H3 (BL-123): the wait answers W, and a subscriber's `FlushDue` (D47 item 10).
                // W's failure read here is V's own, as at an admission (BL-678): never carried
                // past by an outer `carry_past`, which would take its step after it.
                Selected::Bell => {
                    if let Err(f) = self.v.answer_flush().map_err(Fatal::own) {
                        return self.fail(f);
                    }
                }
                // The command was queued: a release point takes it. The loop then rechecks
                // `until`, `stop`, `held` and the bell before the next one (Opus r1 N7).
                Selected::Command(cmd) => {
                    if let Err(f) =
                        self.v.admit(cmd).and_then(|cmd| self.v.dispatch_at_release(cmd))
                    {
                        return self.fail(f);
                    }
                }
                Selected::Closed | Selected::Idle => {}
            }
        }
    }

    /// Keeps the first failure: V's stop path branches on its cause (D62).
    fn fail(&mut self, f: Fatal) -> Result<(), WaitError> {
        self.fatal.get_or_insert(f);
        Err(WaitError::Disconnected)
    }
}

impl ServiceWait for VWait<'_> {
    fn wait(&mut self, barrier: &Barrier) -> Result<(), WaitError> {
        self.serve(Until::Barrier(barrier))
    }

    #[expect(clippy::disallowed_types, reason = "a listener's wake, never a reply from V")]
    fn wait_until(
        &mut self,
        wake: &crossbeam_channel::Receiver<()>,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError> {
        self.serve(Until::Cond {
            wake,
            done,
        })
    }
}

/// C5's and C5′'s hooks (D67).
#[derive(Clone, Copy)]
enum QueueHook {
    /// [`ValidationInterface::release_point`](super::signals::ValidationInterface::release_point).
    Release,
    /// [`ValidationInterface::before_accept`](super::signals::ValidationInterface::before_accept).
    BeforeAccept,
}

/// `ChainView`'s evo fields (CH7 D16): the DMN tip, its list and the tip's credit pool.
struct EvoFields {
    dmn_tip: Option<BlockId>,
    mn_list: Arc<MnList>,
    credit_pool: Option<Arc<PoolState>>,
}

impl EvoFields {
    /// The fields at `dmn_tip` and the chain tip `tip`, read through `reads` now.
    fn read(
        reads: &dyn EvoReads,
        cx: EvoReadCx<'_>,
        dmn_tip: Option<BlockId>,
        tip: Option<BlockId>,
    ) -> Result<EvoFields, Fatal> {
        let credit_pool = match tip {
            Some(tip) => reads
                .credit_pool_after(cx, tip)
                .map_err(|e| crate::evo::node::store_fault("GetCreditPool", &e))?,
            None => None,
        };
        Ok(EvoFields {
            dmn_tip,
            mn_list: dmn_list(reads, cx, dmn_tip)?,
            credit_pool,
        })
    }
}

/// The `ChainView` of `chain`'s current snapshot (§6.2), as [`V::publish_view`] stores it.
fn chain_view(
    chain: &HeaderChain,
    reader: &ChainReader,
    idx: &NodeBlockIndex,
    cl: &Arc<ClSigs>,
    bls: Option<BlsCtx>,
    evo: EvoFields,
    view_seq: u64,
) -> ChainView {
    let snap = chain.snapshot();
    let (mtp, tip_chain_tx) = if snap.has_tip() {
        (reader.entry(snap.tip.tip).map_or(0, |e| e.mtp), idx.n_chain_tx(snap.tip.tip))
    } else {
        (0, 0)
    };
    ChainView {
        bls: bls.unwrap_or(snap.bls),
        snap,
        cl: cl.clone(),
        mtp,
        tip_chain_tx,
        large_work_invalid_chain: idx.large_work_invalid_chain(),
        dmn_tip: evo.dmn_tip,
        mn_list: evo.mn_list,
        credit_pool: evo.credit_pool,
        view_seq,
    }
}

impl V {
    fn run(mut self) -> VExit {
        // D55: a reply V drops unsent disconnects after the step that dropped it, or, when the
        // step goes Fatal, after `stop_serving` has set the node's flag.
        let _parked = ParkDrops::start();
        let served = panic::catch_unwind(AssertUnwindSafe(|| self.serve()));
        self.signals.ring();
        // CH4-4: no block is read ahead for a V that has stopped serving.
        self.read_ahead.stop();
        let fatal = match served {
            Ok(fatal) => fatal,
            Err(p) => {
                // Core's `assert` aborts the process; V reports and stops the node instead of
                // leaving it running without a validation thread.
                let what = panic_message(p.as_ref());
                self.stop_serving(&Fatal::new(format!("V panicked: {what}")), AbortCause::Panic);
                panic::resume_unwind(p);
            }
        };
        // D72: V's tip is final once its loop has ended, past any step it carried after an
        // `AbortNode` (D213). After a shutdown or an `AbortNode` the reaper answers init's
        // command with it. After one of Core's asserts it drops it, and after an SB4 contract
        // failure too, as V no longer trusts its state (BL-271).
        let init = match &fatal {
            Some(f) if f.cause() == AbortCause::Panic || f.is_contract() => AfterStop::Drop,
            _ => AfterStop::Serve {
                tip: self.tip(),
                listeners: !self.view_withheld,
                aborted: fatal.is_some(),
            },
        };
        // Whether the shutdown flushes can still write: the store latch is open.
        let (fatal, open) = match fatal {
            None => match self.stop_flush_at_exit(false) {
                Ok(()) => {
                    self.reap();
                    (None, true)
                }
                Err(f) => {
                    self.stop_serving(&f, f.cause());
                    (Some(f), false)
                }
            },
            Some(f) => {
                // D62 (DEC-241): an `AbortNode` leaves the store open, and the flush side still
                // stops in order after the sink, as Core's shutdown flushes run after one. A
                // failure there is the flush side's, which it has reported (L-3). One of Core's
                // asserts trips the latch and stops nothing (D62a). An SB4 contract failure stops
                // the flush side too, but keeps nothing for the shutdown flushes: SB4 refused a
                // step V may have half taken, so nothing past V's last flush is written (BL-271
                // r1 m-2).
                let cause = f.cause();
                let open = !self.stop_serving(&f, cause)
                    && cause == AbortCause::AbortNode
                    && self.stop_flush_at_exit(true).is_ok()
                    && !f.is_contract();
                (Some(f), open)
            }
        };
        // Otherwise the flush side drops here, on V's thread, so a W panic reaches V's joiner as
        // W's driver drops (Sol r1 N2).
        let flush = open.then_some(self.flush);
        // Sent once the flush side's stop has returned and a flush side not kept has dropped: a
        // panic in either is V's (D62; W's driver re-raises W's panic as it drops), and V
        // unwinding with the answer unsent reads as `AfterStop::Drop`. A stop that returns a
        // failure still serves it, as Core's `loadblk` calls `InitializeCurrentBlockTip` after
        // `AbortNode` (`init.cpp:2451-2466` at v24.0.0). The node's shutdown flushes still come
        // later, as `Chain::stop` joins `loadblk` before them (`init.cpp:356` at v24.0.0).
        let _ = self.stopped.try_send(init);
        VExit {
            #[cfg(test)]
            deployment_caches: self.deployments.caches_empty(),
            #[cfg(test)]
            deployment_cache_entries: self.deployments.cache_entries(),
            chain: self.chain,
            idx: self.idx,
            have_pruned: self.have_pruned,
            fatal,
            flush,
            mempool: self.mempool,
            reader: self.reader,
            signals: self.signals,
            clock: self.clock,
            loading: self.loading,
            abort: self.abort,
        }
    }

    /// The stop order (§7.1, D45): W's pending events are answered, then the flush side's stop
    /// waits for a job in flight, answering what W sends meanwhile. The flush side, and W with it,
    /// goes to [`VExit`] for the shutdown flushes (BL-271).
    fn stop_flush(&mut self) -> Result<(), Fatal> {
        self.with_flush(|f, host| {
            f.service(host)?;
            f.stop(host)
        })
    }

    /// [`stop_flush`](Self::stop_flush) at V's end, outside `serve`'s `catch_unwind`. A panic
    /// there is V's panic (D62): the store latch trips, and V reports and stops serving unless
    /// its sink has already reported (`reported`); then the panic resumes.
    fn stop_flush_at_exit(&mut self, reported: bool) -> Result<(), Fatal> {
        let stopped = panic::catch_unwind(AssertUnwindSafe(|| self.stop_flush()));
        stopped.unwrap_or_else(|p| {
            if reported {
                let (now, loading) = (self.now(), self.loading.any());
                self.flush.abort(
                    AbortCause::Panic,
                    &mut FlushHost::new(
                        &mut self.chain,
                        &mut self.idx,
                        &mut self.have_pruned,
                        now,
                        loading,
                        &self.signals,
                    ),
                );
            } else {
                let what = panic_message(p.as_ref());
                self.stop_serving(&Fatal::new(format!("V panicked: {what}")), AbortCause::Panic);
            }
            panic::resume_unwind(p)
        })
    }

    /// Hands the lanes to the reaper, once.
    fn reap(&mut self) {
        reap(self.reaper.take(), None, &self.lanes);
    }

    /// V's idle select: a held command first (D38), then a command from either lane, or W's
    /// bell; `None` once both lanes are disconnected and empty.
    fn next(&mut self) -> Option<Next> {
        if let Some(cmd) = self.take_held() {
            return Some(Next::Command(cmd));
        }
        if self.signals.owes_ring() {
            let since = *self.owed_since.get_or_insert_with(Instant::now);
            let left = SYNC_WAIT.saturating_sub(since.elapsed());
            if !left.is_zero() {
                match self.lanes.select_within(None, &mut self.bell, left) {
                    Selected::Command(cmd) => return Some(Next::Command(cmd)),
                    Selected::Bell => return Some(Next::Bell),
                    Selected::Closed | Selected::Idle => {}
                    Selected::Until(_) => unreachable!("no waiter's receiver is in the select"),
                }
            }
            self.signals.ring();
        }
        self.owed_since = None;
        self.lanes.recv(&mut self.bell)
    }

    /// Runs `f` on the flush side with V's chain lent, outside any hold (§7.1): the
    /// `ChainStateFlushed` signals W released meanwhile are queued (DEC-166).
    pub(super) fn with_flush<T>(
        &mut self,
        f: impl FnOnce(&mut dyn FlushSite, &mut FlushHost<'_>) -> Result<T, Fatal>,
    ) -> Result<T, Fatal> {
        let (now, loading) = (self.now(), self.loading.any());
        let usage = {
            let _order =
                super::mempool_turn::LockOrderGuard::enter(super::mempool_turn::LockRank::Mempool);
            self.mempool.dynamic_memory_usage()
        };
        let host = FlushHost::new(
            &mut self.chain,
            &mut self.idx,
            &mut self.have_pruned,
            now,
            loading,
            &self.signals,
        )
        .with_mempool_usage(usage);
        host.lend(&mut *self.flush, &self.reader, |q| self.signals.enqueue(q), f)
    }

    /// W's events at a service point of V's that is not one of D45's waits: a coins attach.
    fn service_flush(&mut self) -> Result<(), Fatal> {
        self.with_flush(|f, host| f.service(host))
    }

    /// W's events, and a subscriber's `FlushDue`, at one of V's waits outside a hold (H3,
    /// BL-123, D47 item 10).
    ///
    /// Held after a read failed in startup's walk ([`V::read_failed_at_load`]): the ring is taken
    /// and nothing is answered.
    fn answer_flush(&mut self) -> Result<(), Fatal> {
        if self.read_failed_at_load {
            return Ok(());
        }
        self.with_flush(|f, host| f.answer_due(host))
    }

    /// A flush site with no tip step (`AcceptBlock`'s NONE, ABC's PERIODIC): the decision and
    /// its freeze at once, at `(V's tip, the last seq)`.
    pub(crate) fn flush_now(&mut self, mode: FlushStateMode) -> Result<(), Fatal> {
        self.with_flush(|f, host| {
            let decided = f.at_site(mode, host)?;
            f.after_step(decided, host)
        })
    }

    /// [`ChainCommand::Flush`]'s `FlushStateToDisk(mode, height)` on V, for a test that reads
    /// V's state inside the call's turn.
    #[cfg(test)]
    pub(crate) fn flush_at_site(
        &mut self,
        mode: FlushStateMode,
        manual_prune_height: Option<u32>,
    ) -> Result<(), Fatal> {
        self.with_flush(|f, host| f.flush(mode, manual_prune_height, host))
    }

    /// The tests' stand-in for M3's init step 10 (`PruneAndFlush`, CH2b b4 D57).
    #[cfg(test)]
    pub(crate) fn prune_and_flush_at_site(&mut self) -> Result<(), Fatal> {
        self.with_flush(|f, host| f.prune_and_flush(host))
    }

    /// V's loop: `deferred` first, then the lanes. `Some` is the `AbortNode` that stopped it.
    fn serve(&mut self) -> Option<Fatal> {
        // D18 (D48): the devnet step finishes Core's `LoadGenesisBlock` before V serves anything;
        // init hears how it went (N-5).
        let loaded = self.load_devnet_genesis();
        if let Some(started) = self.started.take() {
            started.send(match &loaded {
                Ok(r) => r.clone(),
                // AcceptBlock's `AbortNode`, which logs; Core's init error follows it.
                Err(_) => Err(LoadFailure::Failure {
                    cause: None,
                }),
            });
        }
        match loaded {
            Err(f) => return Some(f),
            // Init's error, with no `AbortNode`: V stops as init's shutdown stops it.
            Ok(Err(_)) => {
                self.stopping.store(true, Ordering::SeqCst);
                return None;
            }
            Ok(Ok(())) => {}
        }
        loop {
            if self.stop {
                return None;
            }
            let r = match self.deferred.pop_front() {
                Some(d) => self.admit_deferred().and_then(|()| self.run_deferred(d)),
                None => match self.idle_point() {
                    // The wait deferred commands, or took a `Shutdown`: those come first.
                    Ok(()) if !self.deferred.is_empty() || self.stop => Ok(()),
                    // D38's hold holds commands, never W's events.
                    Ok(()) => match self.next()? {
                        Next::Command(cmd) => {
                            self.admit(cmd).and_then(|cmd| self.dispatch(cmd, false))
                        }
                        Next::Bell => self.answer_flush(),
                    },
                    Err(f) => Err(f),
                },
            };
            if let Err(f) = r.and_then(|()| self.debug_invariants()) {
                return Some(f);
            }
            // D213: V stopped on a command at a release point, and the operation it interrupted
            // has ended. What that operation parked is released by `run`'s stop.
            if let Some(f) = self.interrupted.take() {
                return Some(self.run_carried_tails(f));
            }
            release_parked();
        }
    }

    /// The block tails left once V has stopped on `f`, an `AbortNode` it carried past (BL-535). A
    /// `ProcessBlock` served at a release point whose `AcceptBlock` carried one past (its NONE
    /// flush, BL-279) deferred its ABC tail after `stop_serving` had cleared `deferred`. Core's
    /// thread for that block waits on `m_chainstate_mutex` (`validation.cpp:3749` at v24.0.0) and
    /// runs its ABC once the interrupted one has broken at `ShutdownRequested()` (`:3852`): one
    /// step, the same check, then `ProcessNewBlock`'s answer (`:4910-4916`). So V runs each tail
    /// now, and it stops at that check as Core's does. V serves nothing once stopped. The only
    /// other work a step after the stop can defer is the ChainLock tip task its `UpdatedBlockTip`
    /// queued, which V drops: Core's order where `PrepareShutdown` stops the handler's scheduler
    /// (`init.cpp:336` at v24.0.0) before that task runs (D238). A tail that fails is the operation
    /// failing on its own, which V stops on instead (D213). While every carried stop read the latch
    /// open, a failure W latched since is W's own, after those stops: each tail is admitted first,
    /// and a refusal is the stop instead (BL-678). Once any of them read it tripped, a carried
    /// failure is that trip or came after it, and the tails run as BL-535 designs.
    fn run_carried_tails(&mut self, f: Fatal) -> Fatal {
        for d in std::mem::take(&mut self.deferred) {
            debug_assert!(
                matches!(
                    d,
                    Deferred::BlockTail { .. }
                        | Deferred::Command(ChainCommand::ClEnforce {
                            source: ClTrigger::TipScheduled
                        })
                ),
                "V serves nothing once stopped"
            );
            if let tail @ Deferred::BlockTail {
                ..
            } = d
            {
                if !self.latched_at_carry
                    && let Err(e) = self.admit_deferred()
                {
                    return e;
                }
                if let Err(e) = self.run_deferred(tail) {
                    return e;
                }
            }
        }
        f
    }

    /// `AbortNode`: the flush side's `abort` (D45, D62), the sink, V's latch and the node's
    /// flag, and every outstanding reply disconnected. The latch, the flag and the reaper's lanes
    /// follow the sink even if it panics, and the replies follow the flag (D55): the failed
    /// command's, parked as it unwound, and the deferred and held commands'. `true` if the store
    /// latch had already tripped, its failure reported (L-3).
    fn stop_serving(&mut self, f: &Fatal, cause: AbortCause) -> bool {
        // Before any parked reply disconnects: a held event's worker that sees V stopped then
        // finds it fatal.
        self.signals.mark_v_fatal();
        let _replies = ReleaseParked;
        let _tail = StopTail {
            stopping: &self.stopping,
            node: &*self.node_shutdown,
            reaper: self.reaper.take(),
            refused: self.refused.take(),
            lanes: &self.lanes,
        };
        // Before the sink: on a panic or an assert, W writes nothing more and its queued jobs do
        // not run (D62, D62a). A failure that tripped the latch first has been reported (L-3),
        // and one the connector or a store reported is not reported again; one Core reports
        // after another is (D52, CH3a D60).
        let (now, loading) = (self.now(), self.loading.any());
        let latched = self.flush.abort(
            cause,
            &mut FlushHost::new(
                &mut self.chain,
                &mut self.idx,
                &mut self.have_pruned,
                now,
                loading,
                &self.signals,
            ),
        );
        f.report_to(&*self.abort, latched);
        self.deferred.clear();
        self.held.clear();
        latched
    }

    /// Core's `AbortNode` where it arises (D213): V stops now, so its report comes before
    /// anything the failed operation's callers log, and serves no more commands; the lanes are
    /// the reaper's. The `Fatal` returned is marked reported, so `run`'s stop only reads the
    /// latch again (an `AbortNode`'s `abort`, D62) and stops the flush side as before. One of
    /// Core's asserts is returned as it is: Core's ends the process at once, and V stops in `run`
    /// (D62a). A `Fatal` from `ConnectBlock` was reported in `connect_tip` (BL-710); V stops here.
    pub(crate) fn abort_at_fault<T>(&mut self, r: Result<T, Fatal>) -> Result<T, Fatal> {
        r.map_err(|f| self.stop_at_fault(f).0)
    }

    /// [`Self::abort_at_fault`]'s stop, with its read of the store latch (`stop_serving`'s):
    /// whether it had tripped.
    fn stop_at_fault(&mut self, f: Fatal) -> (Fatal, bool) {
        if !f.is_abort_node() {
            return (f, false);
        }
        let latched = self.stop_serving(&f, AbortCause::AbortNode);
        self.stop = true;
        (f.into_reported(), latched)
    }

    /// A command at a release point (§2.4). Core runs it on another thread: its `AbortNode`
    /// reports and requests shutdown there, and the class C operation goes on to its
    /// `ShutdownRequested()` check (`v:3852`, `v:3948` at v24.0.0) (D213). So V stops on it at
    /// once, and its loop ends on the first such failure once that operation has. An SB4 contract
    /// failure stops V there too but unwinds the operation, as V's own; so does one of Core's
    /// asserts, with V's stop in `run`. Outside a class C operation a failure is V's own.
    fn dispatch_at_release(&mut self, cmd: ChainCommand) -> Result<(), Fatal> {
        let r = self.dispatch(cmd, true);
        if !self.in_composite {
            return r;
        }
        self.carry_past(r)
    }

    /// An `AbortNode` whose caller carries on, as Core's does past another thread's (D213) or
    /// past a result it ignores (`AcceptBlock`'s flush, BL-279): V stops at the fault, the running
    /// operation goes on to Core's `ShutdownRequested()` check, and V's loop then ends on it. One
    /// of Core's asserts, an SB4 contract failure or an admission's refusal is returned, as V
    /// never carries on past it. Every carried stop's latch read counts for the tails and the
    /// accept after C5′'s wait (BL-678): once one of them has read the latch tripped, they run
    /// as at the base; while each read it open, a failure W latched since is W's own.
    pub(crate) fn carry_past(&mut self, r: Result<(), Fatal>) -> Result<(), Fatal> {
        let Err(f) = r else {
            return Ok(());
        };
        match self.stop_at_fault(f) {
            (f, latched) if f.carried_past() => {
                self.latched_at_carry |= latched;
                if self.interrupted.is_none() {
                    self.interrupted = Some(f);
                }
                Ok(())
            }
            (f, _) => Err(f),
        }
    }

    /// BL-678: the store latch's waiting read before V serves `cmd` ([`FlushSite::admit`]), so
    /// no command V takes after W's failure has been reported runs its handler (CH3b D222).
    /// Refused, `cmd` is kept for the reaper, as if V had never taken it, and the failure is V's
    /// own, never carried on past (D213). `Shutdown` is not gated.
    fn admit(&mut self, cmd: ChainCommand) -> Result<ChainCommand, Fatal> {
        if cmd.class() == Class::Control {
            return Ok(cmd);
        }
        if let Err(f) = self.admit_deferred() {
            debug_assert!(self.refused.is_none(), "V stops on its first refusal");
            self.refused = Some(cmd);
            return Err(f);
        }
        Ok(cmd)
    }

    /// [`Self::admit`]'s read before deferred work, which a refusal drops on V's thread, so its
    /// reply parks until V's stop releases it (CH1-node D55). Also closes the ABC command's
    /// first pre-search boundary (D245).
    pub(super) fn admit_deferred(&mut self) -> Result<(), Fatal> {
        self.flush.admit().map_err(Fatal::own)
    }

    /// Runs `cmd` now, or defers its class C part when `at_release` (§2.4).
    fn dispatch(&mut self, cmd: ChainCommand, at_release: bool) -> Result<(), Fatal> {
        if self.holding && !cmd.exempt_from_hold() {
            if self.held.is_empty() {
                tracing::info!(
                    "Holding commands until the startup ActivateBestChain completes (invalid \
                     chainstate tip)"
                );
            }
            self.held.push_back(cmd);
            return Ok(());
        }
        match cmd.class() {
            Class::Control => {
                self.stopping.store(true, Ordering::SeqCst);
                self.stop = true;
                Ok(())
            }
            Class::C if at_release => {
                self.deferred.push_back(Deferred::Command(cmd));
                Ok(())
            }
            Class::R | Class::M | Class::C => self.handle(cmd, at_release),
        }
    }

    fn handle(&mut self, cmd: ChainCommand, at_release: bool) -> Result<(), Fatal> {
        let _order = super::mempool_turn::LockOrderGuard::enter(super::mempool_turn::LockRank::V);
        // C5′ (DEC-240, D67): outside IBD an accept waits until P3's queue holds nothing
        // outstanding. Inside another wait it is deferred whole and comes back here (R3).
        let cmd = if matches!(cmd, ChainCommand::ProcessBlock { .. })
            && self.signals.has_listeners()
            && !self.is_ibd()
        {
            if self.in_wait {
                self.deferred.push_back(Deferred::Command(cmd));
                return Ok(());
            }
            self.queue_hook(QueueHook::BeforeAccept)?;
            // BL-678: W's failure may have been reported during the wait. Once a stop V carried
            // past has read the latch tripped, the accept runs as at the base, as carried tails
            // do; while each read it open, the admission runs.
            if self.interrupted.is_some() && self.latched_at_carry {
                cmd
            } else {
                self.admit(cmd)?
            }
        } else {
            cmd
        };
        match cmd {
            ChainCommand::MempoolRead(run) => {
                self.with_mempool_turn(run).transpose()?;
                Ok(())
            }
            ChainCommand::Mempool(run) => {
                let Some(completion) = self.with_mempool_turn(run).transpose()? else {
                    return Ok(());
                };
                if !completion.uncache.is_empty()
                    && self
                        .connector
                        .with_atmp_coins(&mut |coins| {
                            for outpoint in &completion.uncache {
                                coins.uncache(outpoint);
                            }
                            Ok(())
                        })?
                        .is_none()
                {
                    return Ok(());
                }
                self.flush_now(FlushStateMode::Periodic)?;
                if !self.view_is_current() && !self.scope_end() {
                    return Ok(());
                }
                (completion.reply)();
                Ok(())
            }
            ChainCommand::ProcessHeaders {
                batch,
                from,
                reply,
            } => self.process_headers(batch, from, reply),
            ChainCommand::ProcessBlock {
                block,
                hash,
                force,
                from: _,
                merkle_checked,
                reply,
            } => {
                let Some((result, reply)) =
                    self.process_block_accept(&block, hash, force, merkle_checked, reply)?
                else {
                    return Ok(());
                };
                let tail = Deferred::BlockTail {
                    block,
                    result,
                    reply,
                };
                self.run_tail(tail, at_release)
            }
            ChainCommand::ActivateBestChain {
                reply,
            } => {
                // An `AbortNode` has stopped V where it arose (D213), so the node's flag is set
                // before its state goes out (D55).
                self.abc_unstarted = false;
                if let Err(f) = self.composite(|v| v.activate_best_chain_command()) {
                    if let Some(r) = reply.filter(|_| f.is_abort_node()) {
                        // D240, D245: an `Own` failure before a step, answered as the reaper does.
                        // Core: validation.cpp:3789-3791, :3823 at v24.0.0;
                        // node/blockstorage.cpp:952-953 at v24.0.0
                        r.send(if std::mem::take(&mut self.abc_unstarted) {
                            Ok(())
                        } else {
                            Err(f.0.clone())
                        });
                    }
                    return Err(f);
                }
                // Core: node/blockstorage.cpp:951-955, util/thread.cpp:23-26 at v24.0.3
                match self.abc_failed.take() {
                    Some(super::abc::AbcFailure::Error(state)) => {
                        if let Some(r) = reply {
                            r.send(Err(state));
                        }
                        return Ok(());
                    }
                    Some(super::abc::AbcFailure::Thrown(what)) => {
                        return Err(Fatal::assert(format!(
                            "\"loadblk\" raised an exception\n{what}"
                        )));
                    }
                    None => {}
                }
                self.holding = false;
                self.startup_hold.store(false, Ordering::SeqCst);
                self.idx.clear_tied_kept();
                if let Some(r) = reply {
                    r.send(Ok(()));
                }
                Ok(())
            }
            // Core: net_processing.cpp:2766-2770, :4669-4682, :5958-5962 at v24.0.2
            ChainCommand::NetActivateBestChain {
                reply,
            } => {
                self.composite(|v| v.activate_best_chain_command())?;
                reply.send(match self.abc_failed.take() {
                    None => Ok(()),
                    Some(super::abc::AbcFailure::Error(state)) => Err(NetAbcError::Failed(state)),
                    Some(super::abc::AbcFailure::Thrown(what)) => Err(NetAbcError::Thrown(what)),
                });
                Ok(())
            }
            ChainCommand::ImportBlock {
                block,
                hash,
                dbp,
                kind,
                notify,
                reply,
            } => self.import_block(&block, hash, dbp, kind, notify, reply),
            ChainCommand::LoadGenesisBlock {
                reply,
            } => self.load_genesis_retry(reply),
            ChainCommand::NotifyHeaderTip {
                reply,
            } => {
                reply.send(self.notify_header_tip_import());
                Ok(())
            }
            ChainCommand::FinishReindex {
                reply,
            } => self.finish_reindex(reply),
            ChainCommand::SetLoading {
                importing,
                reindex,
            } => {
                self.loading.set(importing, reindex);
                Ok(())
            }
            ChainCommand::AttachCoins {
                coins,
                reply,
            } => {
                self.attach_coins(coins)?;
                reply.send(());
                Ok(())
            }
            ChainCommand::VerifyLoaded {
                options,
                reply,
            } => {
                reply.send(self.verify_loaded(&options)?);
                Ok(())
            }
            ChainCommand::VerifyDb {
                args,
                reply,
            } => {
                reply.send(self.verify_db(args, super::ScratchParent::Tip)?);
                Ok(())
            }
            ChainCommand::InvalidateBlock {
                hash,
                reply,
            } => {
                let Some(id) = self.reader.lookup(&hash) else {
                    reply.send(Err(BlockRpcError::NotFound));
                    return Ok(());
                };
                // rpc:2015-2018 at v24.0.0: the state stays valid unless an AbortNode stops V, so
                // ABC runs whatever InvalidateBlock returned. Its throw skips ABC and reaches the
                // server's catch-all (BL-987).
                // Core: rpc/blockchain.cpp:2011-2019; rpc/server.cpp:540-541 at v24.0.3
                let thrown = self.composite(|v| match v.invalidate_block(id, &mut false)? {
                    Err(what) => Ok(Some(what)),
                    Ok(_) => v.activate_best_chain(None).map(|()| None),
                })?;
                reply.send(match thrown {
                    Some(what) => Err(BlockRpcError::AbcThrown(what)),
                    None => self.abc_answer(),
                });
                Ok(())
            }
            ChainCommand::ReconsiderBlock {
                hash,
                ignore_chainlocks,
                reply,
            } => {
                let Some(id) = self.reader.lookup(&hash) else {
                    reply.send(Err(BlockRpcError::NotFound));
                    return Ok(());
                };
                self.reconsider_block(id, ignore_chainlocks)?;
                self.run_tail(
                    Deferred::RpcTail {
                        reply,
                    },
                    at_release,
                )
            }
            ChainCommand::PreciousBlock {
                hash,
                reply,
            } => {
                let Some(id) = self.reader.lookup(&hash) else {
                    reply.send(Err(BlockRpcError::NotFound));
                    return Ok(());
                };
                if self.precious_block(id) {
                    self.run_tail(
                        Deferred::RpcTail {
                            reply,
                        },
                        at_release,
                    )
                } else {
                    reply.send(Ok(()));
                    Ok(())
                }
            }
            ChainCommand::ClIntake {
                reply,
            } => {
                self.cl_intake(reply);
                Ok(())
            }
            ChainCommand::RecordChainLock {
                sig,
                sig_hash,
                from,
                reply,
            } => self.record_chainlock(sig, sig_hash, from, reply),
            ChainCommand::TestBlockValidity {
                block,
                check_pow,
                check_merkle,
                lookup,
                dml_memo,
                reply,
            } => {
                let memo = dml_memo.as_deref();
                let r = self.test_block_validity(&block, check_pow, check_merkle, lookup, memo)?;
                // CH1-node §4.12: a class M scope ends with `scope_end` before the reply.
                self.scope_end();
                reply.send(r);
                Ok(())
            }
            ChainCommand::CreateNewBlock(build) => {
                let facade = self.facade.clone();
                let built = self.with_query(|vcx, q| match &facade {
                    Some(facade) => build(Some(&vcx.on_v(facade)?), q),
                    None => build(None, q),
                })?;
                let Some(p) = built else {
                    return Ok(());
                };
                let memo = p.dml_memo.as_deref();
                let r = self.test_block_validity(&p.block, false, false, false, memo)?;
                self.scope_end();
                (p.tested)(r);
                Ok(())
            }
            ChainCommand::Flush {
                mode,
                manual_prune_height,
                #[cfg(feature = "test-support")]
                label,
                reply,
            } => {
                self.with_flush(|f, host| {
                    #[cfg(feature = "test-support")]
                    f.label(label);
                    let flushed = f.flush(mode, manual_prune_height, host);
                    #[cfg(feature = "test-support")]
                    f.label(None);
                    flushed
                })?;
                self.scope_end();
                reply.send(());
                Ok(())
            }
            ChainCommand::PruneAndFlush {
                reply,
            } => {
                self.with_flush(|f, host| f.prune_and_flush(host))?;
                self.scope_end();
                reply.send(());
                Ok(())
            }
            ChainCommand::CoinsStats {
                hash_type,
                interrupted,
                dump,
                reply,
            } => {
                let job =
                    self.with_flush(|f, host| f.coins_stats(hash_type, interrupted, dump, host))?;
                self.scope_end();
                reply.send(job);
                Ok(())
            }
            ChainCommand::CoinsScan {
                scan,
                reply,
            } => {
                let job = self.with_flush(|f, host| f.coins_scan(scan, host))?;
                self.scope_end();
                reply.send(job);
                Ok(())
            }
            ChainCommand::ClEnforce {
                source,
            } => self.cl_enforce(source),
            ChainCommand::IsConflictInvalidate {
                lock,
                txid,
                reply,
            } => {
                let r = self.composite(|v| v.resolve_block_conflicts(&lock, &txid))?;
                reply.send(r);
                Ok(())
            }
            ChainCommand::Query(f) | ChainCommand::StartupQuery(f) => {
                self.with_query(|_, q| f(q));
                Ok(())
            }
            ChainCommand::QueryOrStop(f) => self.with_query(|_, q| f(q)),
            ChainCommand::OnV(cmd) => {
                if let Some(facade) = self.facade.clone() {
                    #[cfg(test)]
                    facade.hooks.on_v_started.fetch_add(1, Ordering::SeqCst);
                    self.with_query(|vcx, q| {
                        if let Ok(on_v) = vcx.on_v(&facade) {
                            cmd.run(&on_v, q);
                        }
                    });
                }
                Ok(())
            }
            ChainCommand::InitializeCurrentBlockTip {
                reply,
            } => {
                self.initialize_current_block_tip();
                reply.send(());
                Ok(())
            }
            #[cfg(feature = "test-support")]
            ChainCommand::Settle {
                reply,
            } => {
                let quiet = self.with_flush(|f, host| f.settle(host))?;
                reply.send(Quiet {
                    deferred: self.deferred.len(),
                    ..quiet
                });
                Ok(())
            }
            #[cfg(feature = "test-support")]
            ChainCommand::ArmFlush {
                arm,
                reply,
            } => {
                self.flush.arm(arm);
                reply.send(());
                Ok(())
            }
            ChainCommand::Shutdown => unreachable!("dispatched as control"),
            // A test's probe is no class C operation of Core's init: it leaves D64's latch.
            #[cfg(test)]
            ChainCommand::TestUnderV(f) => {
                let loadable = self.verify_loadable;
                let r = self.composite(f);
                self.verify_loadable = loadable;
                r
            }
            #[cfg(test)]
            ChainCommand::TestUnderMain(f) => {
                let r = f(self);
                self.scope_end();
                r
            }
        }
    }

    /// `f` over V's state as a class R read sees it, with V's context lent alongside.
    fn with_query<R>(&mut self, f: impl FnOnce(&mut VContext, &ChainQuery<'_>) -> R) -> R {
        let tip = self.tip();
        let deployments = self.deployments.view();
        let now = self.now();
        let loading = self.loading.any();
        let query = ChainQuery {
            chain: &self.chain,
            idx: &self.idx,
            cl: &self.cl.sigs,
            have_pruned: self.have_pruned,
            prune_mode: self.prune_mode,
            check_block_index: self.check_index,
            deployments: QueryDeployments::new(&deployments),
            evo: EvoQuery {
                reads: self.connector.evo_reads(),
                reader: &self.reader,
                tip,
                dmn_tip: self.signals.dmn_tip(),
                bls: self.view.load().bls,
                credit_window: self.params.credit_pool_period_blocks,
                facade: self.facade.as_deref(),
                connector: &*self.connector,
            },
            chain_deployments: &self.deployments,
            now,
            loading,
        };
        f(&mut self.vcx, &query)
    }

    /// `f` with the mempool's view of V, or `None` with `f` dropped unrun while the view is
    /// withheld.
    fn with_mempool_turn<R>(
        &mut self,
        f: impl FnOnce(&mut super::mempool_turn::MempoolTurn<'_>) -> R,
    ) -> Option<R> {
        if self.view_withheld {
            return None;
        }
        let tip = self.tip();
        let view = self.view.load();
        let deployments = self.deployments.view();
        let mut turn = super::mempool_turn::MempoolTurn {
            reorg: super::mempool_turn::ReorgTurn {
                tip,
                ancestry: self.chain.complete_ancestry().expect("V has complete ancestry"),
                connector: &mut *self.connector,
            },
            reader: &self.reader,
            deployments: &deployments,
            params: &self.params,
            mn_list: view.mn_list.clone(),
            credit_pool: view.credit_pool.clone(),
            bls: view.bls,
            best_header: self.chain.best_header(),
            ibd: self.chain.is_ibd_private(self.clock.node_time(), self.loading.any()),
            clock: &*self.clock,
            signals: &self.signals,
            hold_flush: None,
        };
        Some(f(&mut turn))
    }

    /// The block RPCs' answer to the `ActivateBestChain` that just ran: its failure, if any.
    // Core: rpc/blockchain.cpp:1972-1976, :2014-2019, :2059-2063 at v24.0.3
    fn abc_answer(&mut self) -> Result<(), BlockRpcError> {
        match self.abc_failed.take() {
            None => Ok(()),
            Some(super::abc::AbcFailure::Error(state)) => Err(BlockRpcError::AbcFailed(state)),
            Some(super::abc::AbcFailure::Thrown(what)) => Err(BlockRpcError::AbcThrown(what)),
        }
    }

    fn run_deferred(&mut self, d: Deferred) -> Result<(), Fatal> {
        match d {
            Deferred::Command(cmd) => self.handle(cmd, false),
            Deferred::BlockTail {
                block,
                result,
                reply,
            } => self.process_block_tail(&block, result, reply),
            Deferred::RpcTail {
                reply,
            } => {
                self.composite(|v| v.activate_best_chain(None))?;
                reply.send(self.abc_answer());
                Ok(())
            }
        }
    }

    /// A command's ABC tail: now, or deferred at a release point (§2.4).
    fn run_tail(&mut self, tail: Deferred, at_release: bool) -> Result<(), Fatal> {
        if at_release {
            self.deferred.push_back(tail);
            Ok(())
        } else {
            self.run_deferred(tail)
        }
    }

    /// A release point (§2.4): the commands queued now, in either lane, run; class C work is
    /// deferred.
    pub(crate) fn release_point(&mut self) -> Result<(), Fatal> {
        debug_assert!(self.in_composite, "release points exist only inside class C operations");
        // H3 (BL-123): a release point answers W, and a subscriber's `FlushDue` (D47 item 10).
        let rang = self.bell.as_ref().map_or(Err(TryRecvError::Empty), Bell::try_recv);
        // W's failure read here is V's own, as at a `VWait`'s bell (D240).
        if take_ring(&mut self.bell, rang) {
            self.answer_flush().map_err(Fatal::own)?;
        }
        // D38: held commands are older than any in the lanes.
        while let Some(cmd) = self.take_held() {
            if self.stop {
                return Ok(());
            }
            let cmd = self.admit(cmd)?;
            self.dispatch_at_release(cmd)?;
        }
        let queued = self.lanes.rx.each_ref().map(Lane::len);
        for (i, n) in queued.into_iter().enumerate() {
            for _ in 0..n {
                if self.stop {
                    return Ok(());
                }
                match self.lanes.rx[i].try_recv() {
                    Ok(cmd) => {
                        let cmd = self.admit(cmd)?;
                        self.dispatch_at_release(cmd)?;
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(())
    }

    /// Queues `d` behind the work already deferred: it runs when V is next idle, or after the
    /// running class C operation (§2.4).
    pub(crate) fn defer(&mut self, d: Deferred) {
        self.deferred.push_back(d);
    }

    /// How much work is deferred.
    #[cfg(all(test, not(loom)))]
    pub(crate) fn deferred_len(&self) -> usize {
        self.deferred.len()
    }

    /// The oldest held command, once startup's ABC has completed (D38).
    fn take_held(&mut self) -> Option<ChainCommand> {
        if self.holding {
            return None;
        }
        self.held.pop_front()
    }

    /// Stages `cmd` as a command held before startup's ABC completed (D38's regression).
    #[cfg(all(test, not(loom)))]
    pub(crate) fn stage_held(&mut self, cmd: ChainCommand) {
        self.held.push_back(cmd);
    }

    /// Treats both lanes as closed, as when every handle is gone (D45's lanes-closed wait).
    #[cfg(all(test, not(loom)))]
    pub(crate) fn forget_lanes(&mut self) {
        self.lanes.live = [false; 2];
    }

    /// Core's `LimitValidationInterfaceQueue` (`v:3727-3733` at v24.0.0), called where Core does
    /// (`v:3771`, `v:3951` at v24.0.0): a release-point wait while the queue is over 10. Then C5's
    /// hook, at the same point (D67 R4).
    pub(crate) fn limit_queue(&mut self) -> Result<(), Fatal> {
        // `Disconnected`: the signals thread has stopped (the node's shutdown, or a listener's
        // panic, which sets the node's flag before the queue closes), or a `Shutdown` command ran
        // at the wait, which sets V's latch, or V stopped on a command's `AbortNode` there (D213),
        // which sets both. Either way ABC takes its step, unless it is the command's first
        // boundary and the stop's failure latched (D245), and stops at its `ShutdownRequested`
        // check (:3852 at v24.0.0), which reads both (D52), as Core's does.
        self.wait_with(|signals, wait| signals.limit_queue(wait))?;
        self.queue_hook(QueueHook::Release)
    }

    /// C5's idle point (A-1b (1), (3)): before V takes its next command, once `held` is empty
    /// (D67 R2).
    fn idle_point(&mut self) -> Result<(), Fatal> {
        if !self.held.is_empty() {
            return Ok(());
        }
        self.queue_hook(QueueHook::Release)
    }

    /// P3's hook, when one is due: a listener is registered, and V is neither holding commands
    /// (D38), inside another wait (they never nest), nor stopping. With no listener this is one
    /// relaxed load.
    fn queue_hook(&mut self, hook: QueueHook) -> Result<(), Fatal> {
        if !self.signals.has_listeners() || self.holding || self.in_wait || self.stop {
            return Ok(());
        }
        self.wait_with(|signals, wait| match hook {
            QueueHook::Release => signals.release_point(wait),
            QueueHook::BeforeAccept => signals.before_accept(wait),
        })
    }

    /// Runs `f` with a [`VWait`], inside a class C operation or at the idle point (A-1b (3)). A
    /// wait that ends `Disconnected` is V's or the node's stop, which V reads at its next check;
    /// `Err` is a served command's failure that V does not carry on past (D213), whatever `f`
    /// returned.
    pub(super) fn wait_with(
        &mut self,
        f: impl FnOnce(&ValidationSignals, &mut VWait<'_>) -> Result<(), WaitError>,
    ) -> Result<(), Fatal> {
        debug_assert!(!self.in_wait, "V's waits never nest");
        let signals = self.signals.clone();
        self.in_wait = true;
        let mut wait = VWait {
            v: self,
            fatal: None,
        };
        let r = f(&signals, &mut wait);
        let fatal = wait.fatal;
        self.in_wait = false;
        debug_assert_ne!(r, Err(WaitError::WaitOnVFromNoWaitTask), "V carries no marker");
        fatal.map_or(Ok(()), Err)
    }

    /// Runs `f` as a class C operation: release points inside it service R/M commands.
    pub(crate) fn composite<T>(
        &mut self,
        f: impl FnOnce(&mut V) -> Result<T, Fatal>,
    ) -> Result<T, Fatal> {
        debug_assert!(!self.in_composite, "class C operations never overlap");
        self.in_composite = true;
        self.coins_attachable = false;
        self.verify_loadable = false;
        let r = f(self);
        self.in_composite = false;
        // After an `Err` V stops, and no index commits for an operation that failed half-way.
        if let (Ok(_), Some((tip, seq))) = (&r, self.chain.private_tip()) {
            self.flush.settled(tip, seq);
        }
        r
    }

    /// D51: the coins side replaces the spawn's, which stops in D45's order first (a no-op for
    /// the `NoFlush` ND1 spawns with), and W's bell is V's anew (that `NoFlush` dropped the
    /// first). V then services the new side once, for any event W queued before it had a bell,
    /// and republishes the current view with the new connector's scheme (RP1a D68) under a new
    /// `view_seq`, so no reader keeps a snapshot it built from the spawn's view. Only `bls`
    /// changes: the evo fields are not read again, the tip does not move and no watcher wakes.
    /// The view keeps the spawn's evo fields until the first scope end publishes the attached
    /// connector's.
    // Core: node/chainstate.cpp:429-431
    fn attach_coins(&mut self, coins: AttachCoins) -> Result<(), Fatal> {
        let AttachCoins {
            connector,
            flush,
            facade,
        } = coins;
        if !self.coins_attachable {
            // It drops with its store open (D62): it was given no job (D51's precondition), and V
            // answers it nothing.
            return Err(Fatal::new(COINS_ATTACH_MISUSE));
        }
        self.coins_attachable = false;
        // If the spawn's side fails to stop, the new side never became V's: it drops, as above
        // (D51, D62).
        self.stop_flush()?;
        self.connector = connector;
        self.deployments.set_ehf_rows(self.connector.ehf_rows());
        self.facade = facade;
        self.flush = flush;
        let (bell, rx) = FlushBell::new(self.wake.clone());
        self.bell = Some(rx);
        self.flush.attach(bell);
        self.service_flush()?;
        let mut view = ChainView::clone(&self.view.load());
        view.bls = self.connector.published_bls().unwrap_or(view.snap.bls);
        self.view_seq += 1;
        view.view_seq = self.view_seq;
        debug_assert!(!self.view_withheld, "the attach runs before any class C operation");
        self.view.store(Arc::new(view));
        self.view_before_attach = true;
        Ok(())
    }

    /// A class C operation is running.
    pub(crate) fn in_composite(&self) -> bool {
        self.in_composite
    }

    /// Core `ShutdownRequested()` at its sites on V (`v:3852`, `v:3948` at v24.0.0): the node's
    /// flag, or V's own stop latch (D52).
    pub(crate) fn shutdown_requested(&self) -> bool {
        self.stopping.load(Ordering::SeqCst) || self.node_shutdown.shutdown_requested()
    }

    /// Core `StartShutdown()`: the node's flag, which wakes ND1's main wait (D52).
    pub(crate) fn request_shutdown(&self) {
        self.node_shutdown.start_shutdown();
    }

    /// The node clock's `now`.
    pub(crate) fn now(&self) -> NodeTime {
        self.clock.node_time()
    }

    /// `now` in seconds (`GetTime()`).
    pub(crate) fn now_secs(&self) -> i64 {
        self.clock.node_now().secs()
    }

    /// Core `IsInitialBlockDownload()` under `cs_main`: on V's private tip (CH1-A8).
    pub(crate) fn is_ibd(&self) -> bool {
        #[cfg(test)]
        super::tripwire::probe_latching_ibd();
        self.chain.is_ibd_private(self.now(), self.loading.any())
    }

    /// V's private tip (Core `m_chain.Tip()`): `None` before genesis.
    pub(crate) fn tip(&self) -> Option<BlockId> {
        self.chain.private_tip().map(|(t, _)| t.id)
    }

    /// §4.12: every class M scope's and hold release's end, before the reply: the status
    /// snapshot, then the `ChainView` with the ChainLock mirror, which V reconciles at each SB4
    /// call that moves it (§5.3). Emits no signal. `false` when the view was not published
    /// ([`Self::publish_view`]). An admission that changed nothing skips it
    /// ([`Self::view_is_current`]).
    pub(crate) fn scope_end(&mut self) -> bool {
        self.chain.publish_status();
        self.publish_view()
    }

    /// Whether [`Self::scope_end`] now would only repeat the last view under a new `view_seq`, as
    /// after an admission whose flush wrote nothing to the index. The list and the credit pool
    /// are those of the DMN tip and the tip.
    fn view_is_current(&self) -> bool {
        let view = self.view.load();
        let current = !self.view_before_attach
            && self.chain.snapshot_is_current()
            && view.snap.epoch == self.chain.snapshot().epoch
            && view.dmn_tip == self.signals.dmn_tip()
            && Arc::ptr_eq(&view.cl, &self.cl.sigs)
            && view.bls == self.connector.published_bls().unwrap_or(view.snap.bls)
            && view.large_work_invalid_chain == self.idx.large_work_invalid_chain();
        #[cfg(debug_assertions)]
        if current {
            self.assert_view_repeats(&view);
        }
        current
    }

    /// The view that [`Self::view_is_current`] keeps is the one a build would give now.
    #[cfg(debug_assertions)]
    fn assert_view_repeats(&self, view: &ChainView) {
        if let Some(tip) = self.tip() {
            assert_eq!(view.snap.tip.tip, tip);
            assert_eq!(view.tip_chain_tx, self.idx.n_chain_tx(tip));
            assert_eq!(Some(view.mtp), self.reader.entry(tip).map(|e| e.mtp));
        }
        if let Ok(evo) = self.evo_fields() {
            assert_eq!(view.mn_list.height(), evo.mn_list.height());
            assert_eq!(view.mn_list.block_hash(), evo.mn_list.block_hash());
            assert_eq!(view.credit_pool, evo.credit_pool);
        }
    }

    /// The `view_seq` the next [`Self::publish_view`] stores: C8's stamp.
    pub(crate) fn next_view_seq(&self) -> u64 {
        self.view_seq + 1
    }

    /// Stores a `ChainView` over SB4's current snapshot (§6.2), with the list at V's DMN tip
    /// (CH7 D16), and returns `true`. A store fault reading the evo fields is `AbortNode`: nothing
    /// is stored and `view_seq` stays, so readers keep the whole last view, never one tip's chain
    /// with another's evo fields, until the node stops; the caller then emits nothing that would
    /// name the new tip.
    pub(crate) fn publish_view(&mut self) -> bool {
        let evo = match self.evo_fields() {
            Ok(evo) => evo,
            Err(f) => {
                self.abort.abort_node(&f.0, None);
                self.view_withheld = true;
                return false;
            }
        };
        self.view_withheld = false;
        self.view_before_attach = false;
        self.view_seq += 1;
        let bls = self.connector.published_bls();
        let view = chain_view(
            &self.chain,
            &self.reader,
            &self.idx,
            &self.cl.sigs,
            bls,
            evo,
            self.view_seq,
        );
        self.view.store(Arc::new(view));
        true
    }

    /// Core's startup `InitializeCurrentBlockTip(tip, ibd)` (CH7 §6.3 step 6): the DMN tip moves
    /// to V's tip when there is one, the view publishes it, then the listeners run with the fork
    /// null, as `CDSNotificationInterface`'s call of `SynchronousUpdatedBlockTip(tip, nullptr)`.
    /// Once V has stopped, its reaper answers instead (D72).
    // Core: init.cpp:2453-2466 at v24.0.0, dsnotificationinterface.cpp:31-35
    fn initialize_current_block_tip(&mut self) {
        let (tip, ibd) = (self.tip(), self.is_ibd());
        self.signals.initialize_dmn_tip(tip);
        if self.scope_end() {
            self.signals.initialize_current_block_tip(tip, ibd);
        }
    }

    /// The evo fields at V's DMN tip and chain tip, as the next view publishes them.
    fn evo_fields(&self) -> Result<EvoFields, Fatal> {
        let deployments = self.deployments.view();
        let cx = EvoReadCx {
            reader: &self.reader,
            deployments: &deployments,
        };
        EvoFields::read(self.connector.evo_reads(), cx, self.signals.dmn_tip(), self.tip())
    }

    /// Core `CheckBlockIndex()` where Core calls it, under `-checkblockindex`; during the startup
    /// hold, with the recorded candidate set exempt from its candidate rule (DEC-1620).
    pub(crate) fn check_block_index(&self) -> Result<(), Fatal> {
        if !self.check_index {
            return Ok(());
        }
        check_block_index_holding(&self.chain, &self.idx, self.have_pruned, self.holding)
            .map_err(|e| Fatal::assert(format!("CheckBlockIndex: {} at entry {}", e.what, e.id.0)))
    }

    /// Invariants C1 (§4.8) and M1 (§5.3) after every command in debug builds (C1 walks the
    /// whole set, so past 1,000 entries only under `-checkblockindex`), and D65's: V's
    /// view is the last build, as every publication is followed by [`Self::publish_view`] with
    /// no status write between, so a view read again after [`dash_chain::SnapshotExpired`] is the newest
    /// snapshot, which never expires (Opus BL-224 r1 N2). A view withheld after `AbortNode` lags
    /// it by design (CH7-notes D65) until a publication succeeds.
    fn debug_invariants(&self) -> Result<(), Fatal> {
        if cfg!(debug_assertions) {
            if self.check_index || self.idx.candidates().nth(1000).is_none() {
                self.idx.check_c1().map_err(Fatal::assert)?;
            }
            self.check_m1().map_err(Fatal::assert)?;
            let (view, tip) = (self.view.load().snap.epoch, self.chain.snapshot().epoch);
            if view != tip && !self.view_withheld {
                return Err(Fatal::assert(format!(
                    "D65: V's view at epoch {view}, the tip cell's at {tip}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A class C operation's body, run inside [`V::composite`].
    pub(crate) type UnderV = Box<dyn FnOnce(&mut V) -> Result<(), Fatal> + Send>;

    /// A [`VWait`] on `v` that a served command has already failed with `f` (Opus r1 N1).
    pub(crate) fn failed_wait(v: &mut V, f: Fatal) -> VWait<'_> {
        VWait {
            v,
            fatal: Some(f),
        }
    }

    thread_local! {
        /// Fails [`spawn_reaper`] on this thread (Sol cp1 #3's regression).
        pub(crate) static FAIL_REAPER_SPAWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// How many times [`Lanes::ready`] has selected on this thread (BL-453).
        pub(crate) static LANE_SELECTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// V's two lanes as [`spawn`] makes them, both live, and their senders.
    fn lanes() -> (Lanes, [Sender<ChainCommand>; 2]) {
        let ((tx, rx), (marked, rx_marked)) =
            (crossbeam_channel::bounded(COMMAND_CAPACITY), crossbeam_channel::unbounded());
        let lanes = Lanes {
            rx: [rx, rx_marked],
            live: [true; 2],
        };
        (lanes, [tx, marked])
    }

    /// Sends `msg` on `tx` 100 ms on, from a thread of `s`, so a select parks first.
    #[cfg(all(feature = "alloc-tag", not(miri)))]
    fn send_later<'s, T: Send + 's>(s: &'s std::thread::Scope<'s, '_>, tx: &'s Sender<T>, msg: T) {
        s.spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            tx.send(msg).expect("the select's receiver");
        });
    }

    /// BL-453 (DEC-614): a disconnected lane or bell is taken once, then left out of V's select
    /// (the lane as `never()`, the bell dropped); left in, it would be ready on every select, a
    /// spin. A lane and the bell are closed here, and the other lane closes 100 ms on: V selects
    /// once for each, whichever closes first, then finds no lane live.
    #[test]
    fn a_closed_lane_or_bell_leaves_vs_select() {
        let (mut lanes, [tx0, tx1]) = lanes();
        drop(tx0);
        let (ring, bell) = crossbeam_channel::bounded::<()>(1);
        drop(ring);
        let mut bell = Some(bell);
        LANE_SELECTS.with(|n| n.set(0));
        let next = std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                drop(tx1);
            });
            lanes.recv(&mut bell)
        });
        assert!(next.is_none(), "both lanes are closed");
        let selects = LANE_SELECTS.with(std::cell::Cell::get);
        assert_eq!(selects, 3, "a closed receiver was selected again");
        assert_eq!(lanes.live, [false, false]);
        assert!(bell.is_none(), "the closed bell is dropped");
    }

    /// BL-453: V's lane select allocates nothing on channels it has parked on before (its lanes,
    /// W's bell, a listener's wake), ready at once or parked, in V's idle loop or a release
    /// point's wait. A first park grows each channel's waker list ([`Lanes::select`]), so the
    /// test parks until one select has (a select its sender beats parks nowhere; a send landing
    /// while the select registers would leave a later list to grow, which at 100 ms on is not
    /// seen). Counted with the tagging allocator, so it runs with `alloc-tag` (the gate's feature
    /// run).
    #[cfg(all(feature = "alloc-tag", not(miri)))]
    #[test]
    fn vs_lane_select_allocates_nothing() {
        use crate::alloc_tag::thread_alloc_events;

        // The counter counts (its positive control).
        let before = thread_alloc_events();
        drop(std::hint::black_box(Box::new(0u8)));
        assert_eq!(thread_alloc_events(), before + 2, "one allocation and one free");

        let (mut lanes, [tx0, tx1]) = lanes();
        let (ring, bell) = crossbeam_channel::bounded(1);
        let mut bell = Some(bell);
        let (wake, until) = crossbeam_channel::bounded(1);
        // A select, with the allocations and frees it made.
        let mut select = |waiter: bool| {
            let before = thread_alloc_events();
            let r = lanes.select(waiter.then_some(&until), &mut bell);
            (r, thread_alloc_events() - before)
        };
        std::thread::scope(|s| {
            let mut warm = false;
            for _ in 0..20 {
                send_later(s, &tx0, ChainCommand::Shutdown);
                let (r, events) = select(true);
                assert!(matches!(r, Selected::Command(ChainCommand::Shutdown)));
                if events > 0 {
                    warm = true;
                    break;
                }
            }
            assert!(warm, "no warm-up select parked");

            tx1.send(ChainCommand::Shutdown).expect("lane 1");
            let (r, events) = select(false);
            assert!(matches!(r, Selected::Command(ChainCommand::Shutdown)));
            assert_eq!(events, 0, "at once");

            send_later(s, &tx0, ChainCommand::Shutdown);
            let (r, events) = select(false);
            assert!(matches!(r, Selected::Command(ChainCommand::Shutdown)));
            assert_eq!(events, 0, "parked, idle");

            send_later(s, &ring, ());
            let (r, events) = select(true);
            assert!(matches!(r, Selected::Bell));
            assert_eq!(events, 0, "parked, rung");

            send_later(s, &wake, ());
            let (r, events) = select(true);
            assert!(matches!(r, Selected::Until(Ok(()))));
            assert_eq!(events, 0, "parked, woken");
        });
    }

    /// [`V::release_hook`]'s hook.
    pub(crate) type Hook = Arc<dyn Fn(Stage) + Send + Sync>;

    /// Where in a release (N1) the hook runs: inside the hold, then after each of the release's
    /// actions in turn.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Stage {
        /// Inside the hold, before its snapshot.
        Release,
        /// After `Hold::release`'s snapshot.
        Snapshot,
        /// After `publish_view`.
        Published,
        /// After the signals' splice.
        Spliced,
        /// After `TipWatch::set`, when the hold moved the tip.
        Watched,
        /// After each `NotifyBlockTip`.
        Ui,
        /// Inside the hold, as V parks in its fanout drain (b4 D81).
        Drain,
    }
}
