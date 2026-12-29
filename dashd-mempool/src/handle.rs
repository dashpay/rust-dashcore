//! The [`MempoolHandle`] on the [`Mempool`], with stage B's production seams: [`AcceptPool`] (the
//! pool write guard) and [`AcceptSignals`] (the pool's clone of V's queue).
//!
//! Admissions are serial, as Core's `ProcessTransaction` runs under `cs_main`: each is one class-M
//! V turn, in arrival order, and V's lane holds one at a time, so a block waits for no more than
//! that. When no earlier request is unfinished, the submitter hands its turn to V itself (BL-1401).
//! Otherwise the request joins a FIFO, from which one worker thread submits each turn once V has
//! run (or dropped) the one before it. A request carries its stage A, the stateless checks its
//! submitter ran before it asked, off V and without a lock; every check that reads a tip or the
//! pool is stage B's, in the turn. `prioritise` and `post_prioritise` always join the FIFO and run
//! on the worker between turns, under the pool write lock alone; only `prioritise`'s caller waits
//! for it.
//!
//! The worker exists from [`Mempool::attach_chain`], which the node calls once V's evo state is
//! attached, to [`Mempool::detach_chain`], which it calls once V has stopped; outside that span
//! an admission replies [`WaitError::Disconnected`] without reaching V.
//!
//! Lock order (§3: V turn → pool write → IS → coins): the worker holds no lock while it waits for
//! V, and takes the pool lock only for `prioritise`, never across a wait; V never waits for the
//! worker. A submitter holds the attachment's lock while it hands over its turn, which never waits:
//! with V's lane full, or from a no-wait task (LO-9), the worker takes the turn. The IS path
//! (`remove_conflicts_for_lock`) and the relay reads take the pool lock alone, off V. A turn takes
//! the pool write guard under V, as Core takes `m_pool.cs` under `cs_main`.

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak, mpsc};
use std::time::Instant;

use dash_consensus::{Amount, Tx, TxRef};
use dash_primitives::{OutPoint, TxHash};
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_chainstate::chain::{
    ActorReply, ChainCommand, ChainHandle, Fatal, MempoolCommand, MempoolCompletion,
    NodeJoinHandle, Queued, ReplySender, ValidationSignals, WaitError, reply,
    spawn_unmarked_thread,
};
use dashd_chainstate::sigcache::VerifiedSigs;
use parking_lot::Mutex;

use crate::accept::{
    AcceptArgs, AcceptChain, AcceptPool, AcceptSignals, StatelessRecord, accept_to_memory_pool,
    process_new_package, with_coins,
};
use crate::api::{MempoolHandle, RelayRead, TurnStart};
use crate::events;
use crate::is::IsReadFault;
use crate::pool::{Mempool, PendingEvent, PoolState};
use crate::sink::sampled;
use crate::types::{
    Broadcast, MempoolAcceptResult, Package, PackageMempoolAcceptResult, PackageValidationResult,
};

/// One request in the admission FIFO.
enum Request {
    /// An admission's turn, and the end of its [`Unfinished`].
    Turn(MempoolCommand, mpsc::Receiver<()>),
    Prioritise {
        txid: TxHash,
        fee_delta: Amount,
        done: ReplySender<()>,
    },
    /// A test's fault: the worker panics as it takes this.
    #[cfg(feature = "test-support")]
    Panic,
    /// A test's pause: the worker waits here until the sender is dropped.
    #[cfg(feature = "test-support")]
    Pause(mpsc::Receiver<()>),
}

#[cfg(feature = "test-support")]
std::thread_local! {
    static LAST_TICKET: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The place in the FIFO of this thread's last request, for a test: numbers rise in queue order.
#[cfg(feature = "test-support")]
pub fn last_ticket() -> u64 {
    LAST_TICKET.get()
}

/// `ProcessTransaction`'s arguments, or with `accept_time` `LoadMempool`'s.
struct Admission {
    tx: TxRef,
    bypass_limits: bool,
    test_accept: bool,
    accept_time: Option<i64>,
    is_reads: IsReadFault,
    record: StatelessRecord,
    submitted: Instant,
    reply: Reply,
}

/// Who asked for an [`Admission`].
enum Reply {
    Process {
        max_tx_fee: Option<Amount>,
        done: ReplySender<MempoolAcceptResult>,
    },
    /// A caller's part of the turn comes first, which can end it.
    After {
        first: TurnStart,
        done: ReplySender<Option<MempoolAcceptResult>>,
    },
    /// `BroadcastTransaction`, whose chain and pool checks come first in the turn.
    Broadcast {
        max_tx_fee: Option<Amount>,
        done: ReplySender<Broadcast>,
    },
}

/// `ProcessNewPackage`'s arguments, with each transaction's stateless record.
struct PackageAdmission {
    txns: Package,
    test_accept: bool,
    is_reads: IsReadFault,
    records: Vec<StatelessRecord>,
    submitted: Instant,
    reply: ReplySender<PackageMempoolAcceptResult>,
}

/// A request in the FIFO. One queued right behind a turn that its submitter handed to V brings that
/// turn's end, which the worker waits for first.
type Waiting = (Option<mpsc::Receiver<()>>, Request);

/// A turn that V has neither run nor dropped. Its end uncounts it before it wakes the worker.
struct Unfinished {
    count: Arc<AtomicUsize>,
    _ended: mpsc::Sender<()>,
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Release);
    }
}

/// The admission worker: none until [`Mempool::attach_chain`], then its FIFO and thread until
/// [`Mempool::detach_chain`] takes both for good.
#[derive(Default)]
pub(crate) struct Admissions(Mutex<Attachment>);

#[derive(Default)]
enum Attachment {
    #[default]
    Unattached,
    Attached(Box<Attached>),
    Detached,
}

struct Attached {
    queue: mpsc::Sender<Waiting>,
    worker: NodeJoinHandle<()>,
    chain: ChainHandle,
    pool: Weak<Mempool>,
    /// The requests that have not finished, and the worker's panic: after it every admission meets
    /// the closed FIFO.
    unfinished: Arc<AtomicUsize>,
    /// The end of the last turn a submitter handed to V, until a request is queued behind it.
    direct: Option<mpsc::Receiver<()>>,
}

impl Attached {
    /// Queues `request` behind every earlier one, or returns it: the worker panicked.
    fn queue(&mut self, request: Request) -> Option<Request> {
        self.queue.send((self.direct.take(), request)).err().map(|e| e.0.1)
    }
}

/// Stage B's events, queued onto the pool's queue as they occur, under the guard; listeners run
/// later on the signals thread, never under the guard.
struct Enqueue<'a>(&'a ValidationSignals);

impl AcceptSignals for Enqueue<'_> {
    // Core: txmempool.cpp:710-717 at v24.0.0
    fn removed(&mut self, event: PendingEvent) {
        self.0.enqueue(events::queued(event));
    }

    // Core: validation.cpp:1423, :1455 at v24.0.0
    fn added(&mut self, tx: TxRef, accept_time: i64, sequence: u64) {
        self.0.enqueue(Queued::TransactionAddedToMempool {
            tx,
            accept_time,
            sequence,
        });
    }

    // Core: validation.cpp:902-907 at v24.0.0
    fn double_spend_attempt(&mut self, tx: TxRef, conflict: TxRef) {
        self.0.enqueue(Queued::NotifyInstantSendDoubleSpendAttempt {
            tx,
            conflict,
        });
    }

    fn flushed(&mut self, event: Queued) {
        self.0.enqueue(event);
    }
}

impl AcceptPool for Mempool {
    /// `LOCK(m_pool.cs)` for one `AcceptSingleTransaction`; the usage telemetry is published
    /// before the guard is released.
    // Core: validation.cpp:1432 at v24.0.0
    fn with_write(&self, f: &mut dyn FnMut(&mut PoolState, &mut dyn AcceptSignals)) {
        let _order = LockOrderGuard::enter(LockRank::Mempool);
        let mut state = self.write();
        f(&mut state, &mut Enqueue(self.signals()));
        events::enqueue(&mut state, self.signals());
        self.publish_usage(&state);
    }
}

impl Mempool {
    /// Starts the admission worker, which submits this pool's admissions to `chain` (V) one
    /// turn at a time. Call it only once V's evo state is attached (DEC-1867): a turn's readiness
    /// refusals are `Fatal`. Until then an admission replies [`WaitError::Disconnected`] and never
    /// reaches V.
    /// Core v24.0.0 `src/validation.cpp:4920-4932`, `ProcessTransaction` under `cs_main`.
    ///
    /// # Errors
    ///
    /// The worker thread did not start, or this pool already had one.
    pub fn attach_chain(self: &Arc<Self>, chain: ChainHandle) -> std::io::Result<()> {
        let mut attachment = self.admissions.0.lock();
        if !matches!(*attachment, Attachment::Unattached) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "the mempool's admission worker is already attached",
            ));
        }
        let (queue, requests) = mpsc::channel();
        let pool = Arc::downgrade(self);
        let unfinished = Arc::new(AtomicUsize::new(0));
        let worker = Worker {
            pool: Weak::clone(&pool),
            chain: chain.clone(),
            unfinished: Arc::clone(&unfinished),
        };
        // Unmarked whatever the caller is: a marked worker's turns would take V's marked lane.
        let worker =
            spawn_unmarked_thread("mempool-accept", move || worker.serve_logged(&requests))?;
        *attachment = Attachment::Attached(Box::new(Attached {
            queue,
            worker,
            chain,
            pool,
            unfinished,
            direct: None,
        }));
        Ok(())
    }

    /// Stops the admission worker for good, once V has stopped: the FIFO closes, the worker
    /// hands V's stopped handle what it already took (each such admission replies
    /// [`WaitError::Disconnected`]), ends, and is joined. A turn its submitter handed to V is
    /// waited for too. The pool has no chain handle left: later admissions reply `Disconnected`.
    /// A pool never attached has nothing to stop.
    /// Core v24.0.0 `src/init.cpp:460`, `node.mempool.reset()` after the chainstate stops.
    ///
    /// # Errors
    ///
    /// The worker's panic, which it logged as it unwound, or a caller marked no-wait (LO-9),
    /// which cannot join it.
    pub fn detach_chain(&self) -> Result<(), String> {
        let attachment = std::mem::replace(&mut *self.admissions.0.lock(), Attachment::Detached);
        let Attachment::Attached(attached) = attachment else {
            return Ok(());
        };
        let Attached {
            queue,
            worker,
            chain,
            direct,
            ..
        } = *attached;
        drop((queue, chain));
        let joined = worker.join();
        if joined.is_ok()
            && let Some(end) = direct
        {
            let _ = end.recv();
        }
        self.accept_stats().log();
        match joined {
            Ok(Ok(())) => Ok(()),
            Ok(Err(panic)) => {
                Err(format!("the mempool admission worker panicked: {}", panic_message(&*panic)))
            }
            Err(e) => Err(format!("the mempool admission worker was not joined: {e}")),
        }
    }

    /// A test's fault: the worker panics at this request, behind every earlier one.
    #[cfg(feature = "test-support")]
    pub fn panic_admission_worker(&self) {
        self.request(Request::Panic);
    }

    /// [`MempoolHandle::test_accept`] without the wait, for a test.
    #[cfg(feature = "test-support")]
    pub fn test_accept_async(&self, tx: TxRef) -> ActorReply<MempoolAcceptResult> {
        self.admit(tx, false, true, None, IsReadFault::Report)
    }

    /// A test's pause: the worker stops behind every earlier request until the sender is dropped.
    #[cfg(feature = "test-support")]
    pub fn pause_admission_worker(&self) -> mpsc::Sender<()> {
        let (resume, paused) = mpsc::channel();
        self.request(Request::Pause(paused));
        resume
    }

    /// Numbers a request in arrival order, for a test. Call it under the attachment's lock.
    fn ticket(_attachment: &Attachment) {
        #[cfg(feature = "test-support")]
        {
            static TICKETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            LAST_TICKET.set(TICKETS.fetch_add(1, Ordering::Relaxed));
        }
    }

    /// Submits the turn that `turn` makes: to V at once when no earlier request is unfinished,
    /// else behind them. Without a worker it is dropped (`Disconnected`).
    fn submit_turn(&self, turn: impl FnOnce(Arc<Mempool>, Unfinished) -> MempoolCommand) {
        let mut attachment = self.admissions.0.lock();
        Self::ticket(&attachment);
        let Attachment::Attached(attached) = &mut *attachment else {
            drop(attachment);
            return;
        };
        let Some(pool) = attached.pool.upgrade() else {
            drop(attachment);
            return;
        };
        let (ended, end) = mpsc::channel();
        let idle = attached.unfinished.fetch_add(1, Ordering::Acquire) == 0;
        let mut turn = turn(
            pool,
            Unfinished {
                count: Arc::clone(&attached.unfinished),
                _ended: ended,
            },
        );
        if idle {
            match attached.chain.try_mempool(turn) {
                Ok(()) => {
                    attached.direct = Some(end);
                    self.counters.direct();
                    return;
                }
                Err(unsent) => turn = unsent,
            }
        }
        let unsent = attached.queue(Request::Turn(turn, end));
        drop(attachment);
        drop(unsent);
    }

    /// Queues `request` behind every earlier one. Without a worker a prioritisation applies at
    /// once: no turn can precede it.
    fn request(&self, request: Request) {
        let mut attachment = self.admissions.0.lock();
        Self::ticket(&attachment);
        let unsent = match &mut *attachment {
            Attachment::Attached(attached) => {
                attached.unfinished.fetch_add(1, Ordering::Acquire);
                attached.queue(request)
            }
            Attachment::Unattached | Attachment::Detached => Some(request),
        };
        drop(attachment);
        if let Some(Request::Prioritise {
            txid,
            fee_delta,
            done,
        }) = unsent
        {
            self.prioritise_now(&txid, fee_delta);
            done.send(());
        }
    }

    fn queue_prioritise(&self, txid: &TxHash, fee_delta: Amount) -> ActorReply<()> {
        let (done, applied) = reply();
        self.request(Request::Prioritise {
            txid: *txid,
            fee_delta,
            done,
        });
        applied
    }

    /// Stage A of one transaction, on the submitting thread.
    fn stateless(&self, tx: &Tx) -> StatelessRecord {
        let started = Instant::now();
        let record = StatelessRecord::new(tx, &self.options);
        self.counters.stage_a(started);
        record
    }

    fn admit(
        &self,
        tx: TxRef,
        bypass_limits: bool,
        test_accept: bool,
        accept_time: Option<i64>,
        is_reads: IsReadFault,
    ) -> ActorReply<MempoolAcceptResult> {
        let (done, answer) = reply();
        let reply = Reply::Process {
            max_tx_fee: None,
            done,
        };
        self.submit(tx, bypass_limits, test_accept, accept_time, is_reads, reply);
        answer
    }

    /// [`MempoolHandle::accept_verified_async`].
    fn admit_verified(
        &self,
        tx: TxRef,
        verified: VerifiedSigs,
        is_reads: IsReadFault,
    ) -> ActorReply<MempoolAcceptResult> {
        let (done, answer) = reply();
        let admission = Admission {
            record: self.stateless(&tx).with_verified(verified),
            tx,
            bypass_limits: false,
            test_accept: false,
            accept_time: None,
            is_reads,
            submitted: Instant::now(),
            reply: Reply::Process {
                max_tx_fee: None,
                done,
            },
        };
        self.submit_turn(|pool, unfinished| process_transaction(pool, admission, unfinished));
        answer
    }

    fn test_after(
        &self,
        tx: TxRef,
        first: TurnStart,
        is_reads: IsReadFault,
    ) -> ActorReply<Option<MempoolAcceptResult>> {
        let (done, answer) = reply();
        let reply = Reply::After {
            first,
            done,
        };
        self.submit(tx, false, true, None, is_reads, reply);
        answer
    }

    fn admit_capped(
        &self,
        tx: TxRef,
        max_tx_fee: Amount,
        is_reads: IsReadFault,
    ) -> ActorReply<MempoolAcceptResult> {
        let (done, answer) = reply();
        let reply = Reply::Process {
            max_tx_fee: Some(max_tx_fee),
            done,
        };
        self.submit(tx, false, false, None, is_reads, reply);
        answer
    }

    fn submit(
        &self,
        tx: TxRef,
        bypass_limits: bool,
        test_accept: bool,
        accept_time: Option<i64>,
        is_reads: IsReadFault,
        reply: Reply,
    ) {
        let record = self.stateless(&tx);
        let admission = Admission {
            tx,
            bypass_limits,
            test_accept,
            accept_time,
            is_reads,
            record,
            submitted: Instant::now(),
            reply,
        };
        self.submit_turn(|pool, unfinished| process_transaction(pool, admission, unfinished));
    }

    // Core: txmempool.cpp:1878-1903 at v24.0.0
    fn prioritise_now(&self, txid: &TxHash, fee_delta: Amount) {
        {
            let _order = LockOrderGuard::enter(LockRank::Mempool);
            let mut state = self.write();
            state.prioritise_transaction(*txid, fee_delta);
            self.publish_usage(&state);
        }
        tracing::debug!(target: "mempool", "PrioritiseTransaction: {txid} fee += {fee_delta}");
    }

    fn with_short_write(&self, f: impl FnOnce(&mut PoolState)) {
        let _order = LockOrderGuard::enter(LockRank::Mempool);
        f(&mut self.write());
    }

    /// `ProcessTransaction`'s `check(CoinsTip(), height + 1)`, sampled by `-checkmempool`; the
    /// coins half is not run (as in the sink's `check`).
    // Core: validation.cpp:4930, txmempool.cpp:1371-1380 at v24.0.0
    fn check_sampled(&self) {
        self.short_read(|state| {
            if !sampled(state.options().check_ratio) {
                return;
            }
            tracing::debug!(
                target: "mempool",
                "Checking mempool with {} transactions and {} inputs",
                state.size(),
                state.next_tx().len()
            );
            state.check();
        });
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|m| (*m).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a non-string payload".to_owned())
}

/// What the admission worker works with.
struct Worker {
    pool: Weak<Mempool>,
    chain: ChainHandle,
    unfinished: Arc<AtomicUsize>,
}

impl Worker {
    /// [`Self::serve`], whose panic is logged as it unwinds, so it is never only a `Disconnected`
    /// reply; [`Mempool::detach_chain`] returns it too.
    fn serve_logged(&self, requests: &mpsc::Receiver<Waiting>) {
        if let Err(panic) = panic::catch_unwind(AssertUnwindSafe(|| self.serve(requests))) {
            self.unfinished.fetch_add(1, Ordering::Release);
            tracing::error!(
                target: "mempool",
                "the mempool admission worker panicked: {}",
                panic_message(&*panic)
            );
            panic::resume_unwind(panic);
        }
    }

    /// Each request in arrival order, an admission's turn finished before the next.
    fn serve(&self, requests: &mpsc::Receiver<Waiting>) {
        while let Ok((direct, request)) = requests.recv() {
            if let Some(end) = direct {
                let _ = end.recv();
            }
            match request {
                // A stopped V drops the turn here and its reply disconnects.
                Request::Turn(turn, end) => {
                    if self.chain.send(ChainCommand::Mempool(turn)).is_ok() {
                        let _ = end.recv();
                    }
                }
                Request::Prioritise {
                    txid,
                    fee_delta,
                    done,
                } => {
                    let Some(pool) = self.pool.upgrade() else {
                        return;
                    };
                    pool.prioritise_now(&txid, fee_delta);
                    self.unfinished.fetch_sub(1, Ordering::Release);
                    done.send(());
                }
                #[cfg(feature = "test-support")]
                Request::Panic => panic!("injected mempool admission worker panic"),
                #[cfg(feature = "test-support")]
                Request::Pause(paused) => {
                    let _ = paused.recv();
                    self.unfinished.fetch_sub(1, Ordering::Release);
                }
            }
        }
    }
}

/// `ProcessNewPackage(txns, test_accept)` as one class-M turn at `GetTime()`. Dropping the turn,
/// run or not, finishes the request.
// Core: validation.cpp:1763-1790 at v24.0.2
fn process_package(
    pool: Arc<Mempool>,
    admission: PackageAdmission,
    unfinished: Unfinished,
) -> MempoolCommand {
    Box::new(move |turn| {
        let _unfinished = unfinished;
        let started = Instant::now();
        let PackageAdmission {
            txns,
            test_accept,
            is_reads,
            records,
            submitted,
            reply,
        } = admission;
        let accept_time = turn.clock().node_now().secs();
        let outcome = process_new_package(
            &*pool,
            turn,
            &txns,
            &records,
            accept_time,
            test_accept,
            is_reads,
            Box::new(move |r| reply.send(r)),
        );
        pool.counters.turn(true, submitted, started);
        outcome
    })
}

/// `ProcessTransaction(tx, test_accept, bypass_limits)` as one class-M turn: `AcceptToMemoryPool`
/// at `GetTime()`, then the sampled `check`. With `accept_time`, `LoadMempool`'s bare
/// `AcceptToMemoryPool` at that time, with no `check`. For a broadcast, `BroadcastTransaction`'s
/// chain and pool checks first, or a caller's own part, either of which can end the turn. V's PERIODIC flush follows then too, where
/// Core has none before its next `AcceptToMemoryPool` or block. With `max_tx_fee`, one `check` and
/// one flush stand for those of Core's two calls. Dropping the turn, run or not, finishes the
/// request.
// Core: validation.cpp:4920-4932 at v24.0.0; v24.0.2 src/kernel/mempool_persist.cpp:91; v24.0.7
// src/node/transaction.cpp:46-83
fn process_transaction(
    pool: Arc<Mempool>,
    admission: Admission,
    unfinished: Unfinished,
) -> MempoolCommand {
    Box::new(move |turn| {
        let _unfinished = unfinished;
        let started = Instant::now();
        let Admission {
            tx,
            bypass_limits,
            test_accept,
            accept_time,
            is_reads,
            record,
            submitted,
            reply,
        } = admission;
        let verified = matches!(
            &reply,
            Reply::Process {
                max_tx_fee: Some(_),
                ..
            }
        );
        let (max_tx_fee, reply): (_, Box<dyn FnOnce(MempoolAcceptResult) + Send>) = match reply {
            Reply::Process {
                max_tx_fee,
                done,
            } => (max_tx_fee, Box::new(move |r| done.send(r))),
            Reply::After {
                first,
                done,
            } => {
                if !first() {
                    pool.counters.turn(false, submitted, started);
                    return Ok(MempoolCompletion {
                        uncache: Vec::new(),
                        reply: Box::new(move || done.send(None)),
                    });
                }
                (None, Box::new(move |r| done.send(Some(r))))
            }
            Reply::Broadcast {
                max_tx_fee,
                done,
            } => {
                if let Some(known) = known(&pool, turn, &tx)? {
                    pool.counters.turn(false, submitted, started);
                    return Ok(MempoolCompletion {
                        uncache: Vec::new(),
                        reply: Box::new(move || done.send(known)),
                    });
                }
                (max_tx_fee, Box::new(move |r| done.send(Broadcast::Processed(r))))
            }
        };
        let counters = Arc::clone(&pool.counters);
        let args = AcceptArgs::single_accept(
            accept_time.unwrap_or_else(|| turn.clock().node_now().secs()),
            bypass_limits,
            test_accept,
        )
        .with_is_reads(is_reads)
        .with_max_tx_fee(max_tx_fee)
        .with_verified(verified);
        let outcome = accept_to_memory_pool(
            &*pool,
            turn,
            &tx,
            &record,
            args,
            Box::new(move |r| {
                // A fee over the cap leaves the test accept's result.
                let over_cap = max_tx_fee.zip(r.base_fee).is_some_and(|(max, fee)| fee > max);
                counters.result(&r, test_accept || over_cap);
                reply(r);
            }),
        );
        if accept_time.is_none() && outcome.is_ok() {
            pool.check_sampled();
        }
        pool.counters.turn(false, submitted, started);
        outcome
    })
}

/// `BroadcastTransaction`'s checks before it processes `tx`: an unspent output of its txid in
/// `CoinsTip()`, then the pool.
///
/// # Errors
///
/// A coins read fault, or a connector without coins.
// Core: v24.0.7 src/node/transaction.cpp:48-69
fn known(pool: &Mempool, chain: &mut dyn AcceptChain, tx: &Tx) -> Result<Option<Broadcast>, Fatal> {
    let txid = tx.txid();
    let in_chain = with_coins(chain, |coins| {
        for n in 0..tx.outputs().len() as u32 {
            if coins.access(&OutPoint::new(txid, n))?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    })?;
    if in_chain {
        return Ok(Some(Broadcast::InChain));
    }
    let held = pool.short_read(|state| state.get(&txid));
    Ok(holds_instance(tx, held.as_deref()).then_some(Broadcast::InPool))
}

/// `mempool->get(txid)` is held, and `tx` is not a version-2 asset unlock re-signed from it.
// Core: v24.0.7 src/node/transaction.cpp:56-63
fn holds_instance(tx: &Tx, held: Option<&Tx>) -> bool {
    held.is_some_and(|held| {
        !(tx.is_asset_unlock_with_stable_txid() && held.instance_hash() != tx.instance_hash())
    })
}

impl MempoolHandle for Mempool {
    fn accept_async(&self, tx: TxRef, _from: Option<u64>) -> ActorReply<MempoolAcceptResult> {
        self.admit(tx, false, false, None, IsReadFault::Report)
    }

    fn accept_verified_async(
        &self,
        tx: TxRef,
        _from: Option<u64>,
        verified: VerifiedSigs,
    ) -> ActorReply<MempoolAcceptResult> {
        self.admit_verified(tx, verified, IsReadFault::Report)
    }

    fn try_exists(&self, txid: &TxHash) -> Option<bool> {
        self.try_short_read(|state| state.exists(txid))
    }

    fn accept(&self, tx: TxRef, bypass_limits: bool) -> Result<MempoolAcceptResult, WaitError> {
        self.admit(tx, bypass_limits, false, None, IsReadFault::Report).recv()
    }

    fn test_accept(
        &self,
        tx: TxRef,
        bypass_limits: bool,
    ) -> Result<MempoolAcceptResult, WaitError> {
        self.admit(tx, bypass_limits, true, None, IsReadFault::Report).recv()
    }

    fn test_accept_after(
        &self,
        tx: TxRef,
        first: TurnStart,
    ) -> ActorReply<Option<MempoolAcceptResult>> {
        self.test_after(tx, first, IsReadFault::Report)
    }

    fn accept_capped_async(
        &self,
        tx: TxRef,
        max_tx_fee: Amount,
    ) -> ActorReply<MempoolAcceptResult> {
        self.admit_capped(tx, max_tx_fee, IsReadFault::Report)
    }

    /// An empty package is a `PCKG_POLICY` refusal before it is queued: it never reaches Core's
    /// `assert(!package.empty())` (`validation.cpp:1767`), which stops V.
    fn process_new_package(
        &self,
        txns: Package,
        test_accept: bool,
    ) -> Result<PackageMempoolAcceptResult, WaitError> {
        self.package(txns, test_accept, IsReadFault::Report)
    }

    /// Queued behind earlier admissions; the caller waits until it applied. A caller marked
    /// no-wait (LO-9) is refused the wait and returns at once, before the delta applies, as with
    /// [`MempoolHandle::post_prioritise`], which it should use. Never from V: see
    /// [`MempoolHandle::prioritise`].
    fn prioritise(&self, txid: &TxHash, fee_delta: Amount) {
        let _ = self.queue_prioritise(txid, fee_delta).recv();
    }

    /// Queued behind earlier admissions as [`MempoolHandle::prioritise`] is; nobody waits for it.
    fn post_prioritise(&self, txid: &TxHash, fee_delta: Amount) {
        drop(self.queue_prioritise(txid, fee_delta));
    }

    fn add_unbroadcast(&self, txid: &TxHash) {
        self.with_short_write(|state| state.add_unbroadcast_tx(*txid));
    }

    fn remove_unbroadcast(&self, txid: &TxHash, unchecked: bool) {
        self.with_short_write(|state| state.remove_unbroadcast_tx(txid, unchecked));
    }

    fn with_relay_read(&self, f: &mut dyn FnMut(&dyn RelayRead)) {
        self.short_read(|state| f(state));
    }
}

impl Mempool {
    /// Queues a persisted transaction with its original time and the usual limits.
    /// The caller waits under the same rules as [`MempoolHandle::accept`].
    // Core: v24.0.2 src/kernel/mempool_persist.cpp:91
    pub fn accept_at(&self, tx: TxRef, accept_time: i64) -> Result<MempoolAcceptResult, WaitError> {
        self.admit(tx, false, false, Some(accept_time), IsReadFault::Report).recv()
    }

    fn package(
        &self,
        txns: Package,
        test_accept: bool,
        is_reads: IsReadFault,
    ) -> Result<PackageMempoolAcceptResult, WaitError> {
        if txns.is_empty() {
            let mut refused = PackageMempoolAcceptResult::default();
            refused.state.invalid(PackageValidationResult::Policy, "package-empty", "");
            return Ok(refused);
        }
        let (send, reply) = reply();
        let records = txns.iter().map(|tx| self.stateless(tx)).collect();
        let admission = PackageAdmission {
            txns,
            test_accept,
            is_reads,
            records,
            submitted: Instant::now(),
            reply: send,
        };
        self.submit_turn(|pool, unfinished| process_package(pool, admission, unfinished));
        reply.recv()
    }
}

/// The pool for P2P's `tx` message and orphan reconsideration and for the RPC, whose own catch
/// takes a failed InstantSend read's `dbwrapper_error`: its admissions throw it
/// ([`IsReadFault::Throw`]). [`Mempool`]'s own report it (BL-1026).
// Core: v24.0.6 src/net_processing.cpp:4959, :5904, :5958; src/rpc/server.cpp:540-541
pub struct CallerCatches(pub Arc<Mempool>);

impl CallerCatches {
    /// [`Mempool::accept_at`] for the load, whose catch takes the throw (BL-1198).
    // Core: v24.0.6 src/kernel/mempool_persist.cpp:58, :126-129
    pub fn accept_at(&self, tx: TxRef, accept_time: i64) -> Result<MempoolAcceptResult, WaitError> {
        self.0.admit(tx, false, false, Some(accept_time), IsReadFault::Throw).recv()
    }

    /// What `BroadcastTransaction` does under its one `cs_main` lock, as one admission: the chain
    /// check, the pool check, then the accept with [`AcceptArgs::with_max_tx_fee`]'s `max_tx_fee`.
    // Core: v24.0.7 src/node/transaction.cpp:45-83
    pub fn broadcast(
        &self,
        tx: TxRef,
        bypass_limits: bool,
        max_tx_fee: Option<Amount>,
    ) -> Result<Broadcast, WaitError> {
        let (done, outcome) = reply();
        let reply = Reply::Broadcast {
            max_tx_fee,
            done,
        };
        self.0.submit(tx, bypass_limits, false, None, IsReadFault::Throw, reply);
        outcome.recv()
    }
}

impl MempoolHandle for CallerCatches {
    fn accept_async(&self, tx: TxRef, _from: Option<u64>) -> ActorReply<MempoolAcceptResult> {
        self.0.admit(tx, false, false, None, IsReadFault::Throw)
    }

    fn accept_verified_async(
        &self,
        tx: TxRef,
        _from: Option<u64>,
        verified: VerifiedSigs,
    ) -> ActorReply<MempoolAcceptResult> {
        self.0.admit_verified(tx, verified, IsReadFault::Throw)
    }

    fn try_exists(&self, txid: &TxHash) -> Option<bool> {
        self.0.try_exists(txid)
    }

    fn accept(&self, tx: TxRef, bypass_limits: bool) -> Result<MempoolAcceptResult, WaitError> {
        self.0.admit(tx, bypass_limits, false, None, IsReadFault::Throw).recv()
    }

    fn test_accept(
        &self,
        tx: TxRef,
        bypass_limits: bool,
    ) -> Result<MempoolAcceptResult, WaitError> {
        self.0.admit(tx, bypass_limits, true, None, IsReadFault::Throw).recv()
    }

    fn test_accept_after(
        &self,
        tx: TxRef,
        first: TurnStart,
    ) -> ActorReply<Option<MempoolAcceptResult>> {
        self.0.test_after(tx, first, IsReadFault::Throw)
    }

    fn accept_capped_async(
        &self,
        tx: TxRef,
        max_tx_fee: Amount,
    ) -> ActorReply<MempoolAcceptResult> {
        self.0.admit_capped(tx, max_tx_fee, IsReadFault::Throw)
    }

    fn process_new_package(
        &self,
        txns: Package,
        test_accept: bool,
    ) -> Result<PackageMempoolAcceptResult, WaitError> {
        self.0.package(txns, test_accept, IsReadFault::Throw)
    }

    fn prioritise(&self, txid: &TxHash, fee_delta: Amount) {
        self.0.prioritise(txid, fee_delta);
    }

    fn post_prioritise(&self, txid: &TxHash, fee_delta: Amount) {
        self.0.post_prioritise(txid, fee_delta);
    }

    fn add_unbroadcast(&self, txid: &TxHash) {
        self.0.add_unbroadcast(txid);
    }

    fn remove_unbroadcast(&self, txid: &TxHash, unchecked: bool) {
        self.0.remove_unbroadcast(txid, unchecked);
    }

    fn with_relay_read(&self, f: &mut dyn FnMut(&dyn RelayRead)) {
        self.0.with_relay_read(f);
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::holds_instance;
    use crate::accept::stage_b_tests::unlock;

    /// A pooled txid is held, unless the pooled entry is another instance of a version-2 asset
    /// unlock: that resend reaches the pool, which refreshes the entry in place.
    // Core: v24.0.7 src/node/transaction.cpp:56-69
    #[test]
    fn a_resigned_stable_unlock_is_not_held() {
        let (held, resigned) = (unlock(2, 7, 1_000, 1), unlock(2, 7, 1_000, 2));
        assert!(held.is_asset_unlock_with_stable_txid());
        assert_eq!(held.txid(), resigned.txid());
        assert_ne!(held.instance_hash(), resigned.instance_hash());
        assert!(!holds_instance(&held, None));
        assert!(holds_instance(&held, Some(&held)), "the same instance is only relayed");
        assert!(!holds_instance(&resigned, Some(&held)), "another instance reaches the pool");

        let (v1, v1_resigned) = (unlock(1, 7, 1_000, 1), unlock(1, 7, 1_000, 2));
        assert!(!v1.is_asset_unlock_with_stable_txid());
        assert!(holds_instance(&v1, Some(&v1_resigned)), "a version-1 unlock has no exception");
    }
}
