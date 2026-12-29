//! The [`MempoolHandle`] on a live pool under a real V: admissions as class-M turns in arrival
//! order (`ProcessTransaction` under `cs_main`, `validation.cpp:4920-4932` at v24.0.0), the relay
//! reads and the writes beside them.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use dash_consensus::TxRef;
use dash_consensus::primitives::{OutPoint, Transaction, Tx, TxHash, TxIn, TxType};
use dash_consensus::validation::TxValidationResult;
use dashd_chainstate::chain::{
    ActorReply, Blocking, COMMAND_CAPACITY, ChainCommand, ChainHandle, MempoolCompletion,
    NoWaitGuard, RecordingAbort, RemovalReason, SignalsThread, ValidationInterface,
    ValidationSignals, WaitError,
};
use dashd_mempool::PoolSink;
use dashd_mempool::api::MempoolHandle;
use dashd_mempool::options::MemPoolOptions;
use dashd_mempool::pool::Mempool;
use dashd_mempool::types::{
    Broadcast, MempoolAcceptResult, MempoolAcceptResultType, PackageMempoolAcceptResult,
    PackageValidationResult, PackageValidationState,
};
use support::{MATURITY, Matured, OUTPUT_VALUE, V, child, op_true, params, spend};

/// Mature coinbases at heights `1..=SPENDABLE` once the rig is up.
const SPENDABLE: u32 = 8;

/// What the listener saw, in order, and whether each added entry was resident when its
/// `TransactionAddedToMempool` ran.
#[derive(Default)]
struct Events {
    seen: Mutex<Vec<String>>,
    pool: OnceLock<Weak<Mempool>>,
}

impl Events {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().expect("events"))
    }
}

impl ValidationInterface for Events {
    fn transaction_added_to_mempool(&self, tx: &TxRef, accept_time: i64, sequence: u64) {
        let pool = self.pool.get().and_then(Weak::upgrade).expect("the pool");
        let resident = pool.read().exists(&tx.txid());
        self.seen
            .lock()
            .expect("events")
            .push(format!("added {} at {accept_time} #{sequence} resident={resident}", tx.txid()));
    }
    fn transaction_removed_from_mempool(&self, tx: &TxRef, reason: RemovalReason, _: u64) {
        self.seen.lock().expect("events").push(format!("remove {reason:?} {}", tx.txid()));
    }
}

/// V with the real pool as its sink, the pool's admission worker attached, and coinbases at
/// heights `1..=SPENDABLE` mature for the next block.
struct Rig {
    v: V,
    m: Matured,
    pool: Arc<Mempool>,
    handle: Arc<dyn MempoolHandle>,
    events: Arc<Events>,
    signals: ValidationSignals,
    thread: SignalsThread,
}

impl Rig {
    fn start() -> Rig {
        Rig::start_with(|pool, chain| pool.attach_chain(chain))
    }

    fn start_with(attach: impl FnOnce(&Arc<Mempool>, ChainHandle) -> std::io::Result<()>) -> Rig {
        let p = params();
        let abort = Arc::new(RecordingAbort::default());
        let signals = ValidationSignals::default();
        let events = Arc::new(Events::default());
        signals.register(events.clone());
        let thread = signals.start(abort.clone()).expect("the signals thread");
        let options = MemPoolOptions {
            require_standard: false,
            check_ratio: 1,
            ..MemPoolOptions::default()
        };
        let pool = Arc::new(Mempool::with_signals(options, signals.clone()));
        events.pool.set(Arc::downgrade(&pool)).expect("set once");
        let sink = Box::new(PoolSink::new(pool.clone(), p.clone()));
        let v = V::start(false, &p, sink, &signals, &abort);
        pool.set_clock(v.clock.clone());
        attach(&pool, v.v.clone()).expect("the admission worker");
        let mut m = Matured::new();
        for h in MATURITY + 1..MATURITY + SPENDABLE {
            let block = m.on(m.tip(), h, 0, &[]);
            m.chain.push(block);
        }
        v.connect(&m.chain[1..]);
        let handle: Arc<dyn MempoolHandle> = pool.clone();
        Rig {
            v,
            m,
            pool,
            handle,
            events,
            signals,
            thread,
        }
    }

    /// A spend of the coinbase at height `h` paying `fee`.
    fn spend_coinbase(&self, h: usize, fee: i64) -> TxRef {
        spend(&[(self.m.coin_at(h), u32::MAX)], 0, (OUTPUT_VALUE - fee) / 2)
    }

    /// What the listener saw since the last call, every earlier signal run.
    fn seen(&self) -> Vec<String> {
        self.signals.sync(&mut Blocking).expect("signals");
        self.events.take()
    }

    fn resident(&self, tx: &Tx) -> bool {
        self.pool.read().exists(&tx.txid())
    }

    fn stop(self) -> Arc<Mempool> {
        self.v.v.shutdown();
        let exit = self.v.join.join().expect("an unmarked joiner").expect("V does not panic");
        assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
        assert!(self.v.abort.messages().is_empty(), "{:?}", self.v.abort.messages());
        let _ = self.thread.stop();
        self.pool
    }
}

fn wait(reply: ActorReply<MempoolAcceptResult>) -> MempoolAcceptResult {
    reply.recv().expect("the turn replies")
}

fn assert_valid(result: &MempoolAcceptResult, fee: i64) {
    assert_eq!(result.result_type, MempoolAcceptResultType::Valid, "{result:?}");
    assert_eq!(result.base_fee, Some(fee), "{result:?}");
}

fn assert_invalid(result: &MempoolAcceptResult, class: TxValidationResult, reason: &str) {
    assert_eq!(result.result_type, MempoolAcceptResultType::Invalid, "{result:?}");
    assert_eq!((result.validation_result, result.reason.as_str()), (class, reason), "{result:?}");
}

fn added(tx: &Tx, at: i64, sequence: u64) -> String {
    format!("added {} at {at} #{sequence} resident=true", tx.txid())
}

/// `ProcessTransaction` (`validation.cpp:4920-4932`) round trips: `accept` and `accept_async`
/// admit at `GetTime()` with `TransactionAddedToMempool` and its sequence (`:1455`) published
/// before the reply resolves; the listener runs off the guard and sees the entry; a second
/// submission is `txn-already-in-mempool` (`:896-900`); the relay reads see what was admitted,
/// parents by admission time (`net_processing.cpp:2996-3010`).
#[test]
fn handle_round_trips_through_v_turns_and_the_relay_reads_see_them() {
    let rig = Rig::start();
    let at = rig.v.clock.mocktime();
    let parent = rig.spend_coinbase(1, 2_000);
    let result = rig.handle.accept(parent.clone(), false).expect("V replies");
    assert_valid(&result, 2_000);
    assert_eq!(rig.seen(), [added(&parent, at, 1)]);

    rig.v.clock.set_mocktime(at + 10);
    let kid = child(&parent, 10_000);
    let result = wait(rig.handle.accept_async(kid.clone(), Some(7)));
    assert_valid(&result, 4_000);
    assert_eq!(rig.seen(), [added(&kid, at + 10, 2)]);

    let again = rig.handle.accept(parent.clone(), false).expect("V replies");
    assert_invalid(&again, TxValidationResult::Conflict, "txn-already-in-mempool");
    assert!(rig.seen().is_empty());

    let (infos, newer, older) = rig.handle.read(|read| {
        (
            read.info_all().iter().map(|info| (info.tx.txid(), info.time_s)).collect::<Vec<_>>(),
            read.parents_entered_after(&kid.txid(), at - 1),
            read.parents_entered_after(&kid.txid(), at),
        )
    });
    assert_eq!(infos, [(parent.txid(), at), (kid.txid(), at + 10)]);
    assert_eq!((newer, older), (vec![parent.txid()], vec![]));
    rig.stop();
}

/// Missing inputs are `Invalid` with `TX_MISSING_INPUTS` and
/// `bad-txns-inputs-missingorspent` (`validation.cpp:972-990`), and the pool is unchanged.
#[test]
fn missing_inputs_are_invalid_with_tx_missing_inputs() {
    let rig = Rig::start();
    let orphan = spend(&[(OutPoint::new(TxHash::from([0x77; 32]), 0), u32::MAX)], 0, 1_000);
    let result = rig.handle.accept(orphan.clone(), false).expect("V replies");
    assert_invalid(&result, TxValidationResult::MissingInputs, "bad-txns-inputs-missingorspent");
    assert!(!rig.resident(&orphan));
    assert!(rig.seen().is_empty());
    rig.stop();
}

/// Arrival order is admission order (`ProcessTransaction` serialised by `cs_main`): a parent
/// submitted before its child admits both; a child submitted first is missing its inputs
/// (`validation.cpp:972-990`) and the parent after it still admits.
#[test]
fn arrival_order_decides_whether_a_child_finds_its_parent() {
    let rig = Rig::start();
    let parent = rig.spend_coinbase(1, 2_000);
    let kid = child(&parent, 10_000);
    let first = rig.handle.accept_async(parent.clone(), None);
    let second = rig.handle.accept_async(kid.clone(), None);
    assert_eq!(wait(second).result_type, MempoolAcceptResultType::Valid);
    assert_eq!(wait(first).result_type, MempoolAcceptResultType::Valid);

    let parent = rig.spend_coinbase(2, 2_000);
    let kid = child(&parent, 10_000);
    let first = rig.handle.accept_async(kid.clone(), None);
    let second = rig.handle.accept_async(parent.clone(), None);
    assert_invalid(
        &wait(first),
        TxValidationResult::MissingInputs,
        "bad-txns-inputs-missingorspent",
    );
    assert_eq!(wait(second).result_type, MempoolAcceptResultType::Valid);
    assert!(!rig.resident(&kid) && rig.resident(&parent));
    rig.stop();
}

/// A dropped `accept_async` reply (a peer gone) never wedges the queue: its turn completes
/// unobserved and later admissions complete.
#[test]
fn a_dropped_accept_async_reply_lets_later_accepts_complete() {
    let rig = Rig::start();
    let dropped = rig.spend_coinbase(1, 2_000);
    let later = rig.spend_coinbase(2, 3_000);
    drop(rig.handle.accept_async(dropped.clone(), None));
    let result = rig.handle.accept(later.clone(), false).expect("V replies");
    assert_valid(&result, 3_000);
    assert!(rig.resident(&dropped), "the dropped turn completed unobserved");
    assert_eq!(rig.seen().len(), 2);
    rig.stop();
}

/// `test_accept` returns before `Finalize` (`validation.cpp:1446-1451`): the result is a valid
/// one with the fee, and the pool, its sequence and the queue are unchanged.
#[test]
fn test_accept_leaves_the_pool_and_events_unchanged() {
    let rig = Rig::start();
    let resident = rig.spend_coinbase(1, 2_000);
    rig.handle.accept(resident.clone(), false).expect("V replies");
    let _ = rig.seen();
    let snapshot = |pool: &Mempool| {
        let state = pool.read();
        (state.size(), state.dynamic_memory_usage(), state.sequence(), state.transactions_updated())
    };
    let before = snapshot(&rig.pool);
    let probe = rig.spend_coinbase(2, 4_000);
    let result = rig.handle.test_accept(probe.clone(), false).expect("V replies");
    assert_valid(&result, 4_000);
    let missing = child(&probe, 1_000);
    let result = rig.handle.test_accept(missing, false).expect("V replies");
    assert_eq!(result.validation_result, TxValidationResult::MissingInputs);
    assert_eq!(snapshot(&rig.pool), before);
    assert!(!rig.resident(&probe));
    assert!(rig.seen().is_empty());
    rig.stop();
}

/// `ProcessNewPackage` (`validation.cpp:1763-1790` at v24.0.2) through the handle: an empty
/// package is a `PCKG_POLICY` refusal that is never queued, so it reaches neither V nor Core's
/// `assert(!package.empty())`, even unattached or for a no-wait caller; a test accept of a parent
/// and its child leaves the pool and the events unchanged; the submission admits both, signalled
/// in package order; a caller marked no-wait (LO-9) is refused the wait; an unattached pool
/// replies `Disconnected`.
#[test]
fn a_package_through_the_handle() {
    let empty = PackageMempoolAcceptResult {
        unavailable: None,
        state: PackageValidationState {
            result: PackageValidationResult::Policy,
            reason: "package-empty".to_owned(),
            debug_message: String::new(),
        },
        tx_results: BTreeMap::new(),
    };
    let rig = Rig::start();
    for test_accept in [true, false] {
        assert_eq!(rig.handle.process_new_package(vec![], test_accept), Ok(empty.clone()));
    }
    let parent = rig.spend_coinbase(1, 2_000);
    let kid = child(&parent, 10_000);
    let package = vec![parent.clone(), kid.clone()];
    let tested = rig.handle.process_new_package(package.clone(), true).expect("V replies");
    assert_eq!(tested.state, PackageValidationState::default());
    assert_valid(&tested.tx_results[&parent.txid()], 2_000);
    assert_valid(&tested.tx_results[&kid.txid()], 4_000);
    assert!(!rig.resident(&parent) && rig.seen().is_empty());

    let (at, sequence) = (rig.v.clock.mocktime(), rig.pool.read().sequence());
    let submitted = rig.handle.process_new_package(package.clone(), false).expect("V replies");
    assert_eq!(submitted.state.result, PackageValidationResult::Unset);
    assert!(rig.resident(&parent) && rig.resident(&kid));
    assert_eq!(rig.seen(), [added(&parent, at, sequence), added(&kid, at, sequence + 1)]);

    {
        let _marked = NoWaitGuard::set();
        assert_eq!(
            rig.handle.process_new_package(package.clone(), true),
            Err(WaitError::WaitOnVFromNoWaitTask)
        );
        assert_eq!(rig.handle.process_new_package(vec![], true), Ok(empty.clone()));
    }
    let pool = rig.stop();
    let handle: Arc<dyn MempoolHandle> = pool;
    assert_eq!(handle.process_new_package(package.clone(), true), Err(WaitError::Disconnected));
    let unattached: Arc<dyn MempoolHandle> = Arc::new(Mempool::default());
    assert_eq!(unattached.process_new_package(package, false), Err(WaitError::Disconnected));
    assert_eq!(unattached.process_new_package(vec![], false), Ok(empty));
}

/// `PrioritiseTransaction` (`txmempool.cpp:1878-1903`) joins the admission order: a delta for an
/// absent txid is kept and applied at admission (`ApplyDelta`, `:1905-1912`); one queued behind an
/// admission finds the entry and moves its descendants' ancestor fees; deltas saturate
/// (`SaturatingAdd`, `:1882`).
#[test]
fn prioritise_applies_in_arrival_order_and_saturates() {
    let rig = Rig::start();
    let parent = rig.spend_coinbase(1, 2_000);
    rig.handle.prioritise(&parent.txid(), 500);
    let pending = rig.handle.accept_async(parent.clone(), None);
    rig.handle.prioritise(&parent.txid(), 100);
    assert_valid(&wait(pending), 2_000);
    let fee = |tx: &Tx| rig.pool.read().get_iter(&tx.txid()).expect("resident").modified_fee();
    assert_eq!(fee(&parent), 2_600);

    let kid = child(&parent, 10_000);
    rig.handle.accept(kid.clone(), false).expect("V replies");
    rig.handle.prioritise(&parent.txid(), -1_000);
    let state = rig.pool.read();
    let entry = state.get_iter(&kid.txid()).expect("resident");
    assert_eq!(entry.ancestors().modified_fees, 1_600 + 4_000);
    drop(state);

    let absent = TxHash::from([0x99; 32]);
    rig.handle.prioritise(&absent, i64::MAX);
    rig.handle.prioritise(&absent, i64::MAX);
    rig.handle.prioritise(&parent.txid(), i64::MIN);
    rig.handle.prioritise(&parent.txid(), i64::MIN);
    let state = rig.pool.read();
    assert_eq!(state.deltas().get(&absent), Some(&i64::MAX));
    assert_eq!(state.deltas().get(&parent.txid()), Some(&i64::MIN));
    assert_eq!(state.get_iter(&parent.txid()).expect("resident").modified_fee(), i64::MIN);
    drop(state);
    rig.stop();
}

/// `ValidateDSTX`'s fee delta, `0.1*COIN`.
// Core: net_processing.cpp:3716 at v24.0.2
const DSTX_DELTA: i64 = 10_000_000;

/// V held in a class-M turn until the returned sender is dropped or sent to.
fn hold_v(rig: &Rig) -> mpsc::Sender<()> {
    let (release, held) = mpsc::channel::<()>();
    let (entered, inside) = mpsc::channel();
    rig.v
        .v
        .send(ChainCommand::Mempool(Box::new(move |_| {
            entered.send(()).expect("the test waits");
            let _ = held.recv();
            Ok(MempoolCompletion {
                uncache: vec![],
                reply: Box::new(|| {}),
            })
        })))
        .expect("V runs");
    inside.recv().expect("V runs the hold");
    release
}

/// `ValidateDSTX` before `ProcessTransaction` (`net_processing.cpp:3716`, `:4959`): a delta
/// posted ahead of a zero-fee transaction's admission is applied first, so the admission's
/// `ApplyDelta` (`validation.cpp:1040` at v24.0.2) clears the min relay fee, with modified fee
/// base + delta. The post returns while the worker still waits on V for the admission ahead of
/// it, and its delta lands only in its FIFO turn.
#[test]
fn a_posted_delta_lands_before_the_admission_queued_after_it_without_waiting() {
    let rig = Rig::start();
    let ahead = rig.spend_coinbase(1, 2_000);
    let zero = rig.spend_coinbase(2, 0);
    let release = hold_v(&rig);
    let first = rig.handle.accept_async(ahead.clone(), None);
    let (posted, returned) = mpsc::channel();
    let handle = Arc::clone(&rig.handle);
    let txid = zero.txid();
    std::thread::spawn(move || {
        handle.post_prioritise(&txid, DSTX_DELTA);
        let _ = posted.send(());
    });
    returned.recv_timeout(Duration::from_secs(60)).expect("the post returns with V held");
    let second = rig.handle.accept_async(zero.clone(), None);
    assert_eq!(rig.pool.read().deltas().get(&zero.txid()), None, "queued behind the admission");
    drop(release);
    assert_valid(&wait(first), 2_000);
    assert_valid(&wait(second), 0);
    let state = rig.pool.read();
    assert_eq!(state.deltas().get(&zero.txid()), Some(&DSTX_DELTA));
    assert_eq!(state.get_iter(&zero.txid()).expect("resident").modified_fee(), DSTX_DELTA);
    drop(state);
    rig.stop();
}

/// A refused admission leaves the posted delta in `mapDeltas` (`PrioritiseTransaction`,
/// `txmempool.cpp:1878-1903`; only `ClearPrioritisation`, `:1915-1919`, erases it), so a later
/// post adds to it and the next admission applies the sum.
#[test]
fn a_refused_admission_keeps_its_posted_delta_for_a_later_accept() {
    let rig = Rig::start();
    let zero = rig.spend_coinbase(1, 0);
    rig.handle.post_prioritise(&zero.txid(), 10);
    let refused = rig.handle.accept(zero.clone(), false).expect("V replies");
    assert_eq!(refused.validation_result, TxValidationResult::MempoolPolicy, "{refused:?}");
    assert_eq!(refused.reason, "min relay fee not met", "{refused:?}");
    assert_eq!(rig.pool.read().deltas().get(&zero.txid()), Some(&10));
    rig.handle.post_prioritise(&zero.txid(), DSTX_DELTA);
    assert_valid(&rig.handle.accept(zero.clone(), false).expect("V replies"), 0);
    let fee = rig.pool.read().get_iter(&zero.txid()).expect("resident").modified_fee();
    assert_eq!(fee, 10 + DSTX_DELTA);
    rig.stop();
}

/// With no admission worker, before `attach_chain` or after `detach_chain`, a post applies at
/// once, as `prioritise` does.
#[test]
fn a_post_without_an_admission_worker_applies_at_once() {
    let unattached = Mempool::default();
    let txid = TxHash::from([0x42; 32]);
    unattached.post_prioritise(&txid, DSTX_DELTA);
    assert_eq!(unattached.read().deltas().get(&txid), Some(&DSTX_DELTA));

    let rig = Rig::start();
    let pool = rig.stop();
    assert_eq!(pool.detach_chain(), Ok(()));
    pool.post_prioritise(&txid, 7);
    assert_eq!(pool.read().deltas().get(&txid), Some(&7));
}

/// Shutdown: once V has stopped every admission replies `Disconnected`, as does one on a pool
/// whose worker was never attached; a prioritisation needs no V and still applies.
#[test]
fn shutdown_and_an_unattached_pool_give_disconnected() {
    let rig = Rig::start();
    let tx = rig.spend_coinbase(1, 2_000);
    let pool = rig.stop();
    let handle: Arc<dyn MempoolHandle> = pool.clone();
    assert_eq!(handle.accept(tx.clone(), false), Err(WaitError::Disconnected));
    assert_eq!(handle.accept_async(tx.clone(), None).recv(), Err(WaitError::Disconnected));
    assert_eq!(handle.test_accept(tx.clone(), false), Err(WaitError::Disconnected));
    handle.prioritise(&tx.txid(), 5);
    assert_eq!(pool.read().deltas().get(&tx.txid()), Some(&5));

    let unattached: Arc<dyn MempoolHandle> = Arc::new(Mempool::default());
    assert_eq!(unattached.accept(tx.clone(), false), Err(WaitError::Disconnected));
    unattached.prioritise(&tx.txid(), 5);
}

/// A second worker is refused: one FIFO per pool.
#[test]
fn a_pool_attaches_one_admission_worker() {
    let rig = Rig::start();
    assert!(rig.pool.attach_chain(rig.v.v.clone()).is_err());
    let tx = rig.spend_coinbase(1, 2_000);
    assert_valid(&rig.handle.accept(tx, false).expect("V replies"), 2_000);
    rig.stop();
}

/// Once V stops, `detach_chain` closes the FIFO and joins the worker, which drops its chain
/// handle: later admissions reply `Disconnected`, prioritisation applies at once, and the pool
/// never attaches again. A pool never attached has nothing to detach.
// Core: init.cpp:355-356, :460 at v24.0.0
#[test]
fn detach_joins_the_worker_once_v_has_stopped() {
    let rig = Rig::start();
    let tx = rig.spend_coinbase(1, 2_000);
    let chain = rig.v.v.clone();
    let pool = rig.stop();
    assert_eq!(pool.detach_chain(), Ok(()));
    assert_eq!(pool.accept(tx.clone(), false), Err(WaitError::Disconnected));
    pool.prioritise(&tx.txid(), 5);
    assert_eq!(pool.read().deltas().get(&tx.txid()), Some(&5));
    assert!(pool.attach_chain(chain).is_err(), "detached for good");
    assert_eq!(pool.detach_chain(), Ok(()));
    assert_eq!(Mempool::default().detach_chain(), Ok(()));
}

/// A worker panic is not only a `Disconnected` reply: `detach_chain` returns it, with the
/// admissions queued behind it disconnected.
#[cfg(feature = "test-support")]
#[test]
fn a_worker_panic_surfaces_at_detach() {
    let rig = Rig::start();
    let tx = rig.spend_coinbase(1, 2_000);
    rig.pool.panic_admission_worker();
    for _ in 0..3 {
        assert_eq!(rig.handle.accept(tx.clone(), false), Err(WaitError::Disconnected));
        std::thread::sleep(Duration::from_millis(5));
    }
    let pool = rig.stop();
    assert_eq!(
        pool.detach_chain(),
        Err("the mempool admission worker panicked: injected mempool admission worker panic"
            .to_owned())
    );
}

/// An admission a fee cap stops, a test accept and a refusal each count once, and only what
/// entered the pool counts as valid; the scripts run twice per pass.
#[test]
fn the_counters_count_each_result_once() {
    let rig = Rig::start();
    let catches = dashd_mempool::CallerCatches(Arc::clone(&rig.pool));
    let tx = rig.spend_coinbase(1, 2_000);
    let broadcast = |max| match catches.broadcast(tx.clone(), false, Some(max)).expect("V") {
        Broadcast::Processed(result) => assert_valid(&result, 2_000),
        known => panic!("{known:?}"),
    };
    let counts = || {
        let s = rig.pool.accept_stats();
        (s.transactions, s.valid, s.tested, s.refused.values().sum::<u64>(), s.script_runs)
    };
    broadcast(1_999);
    assert!(!rig.resident(&tx));
    assert_eq!(counts(), (1, 0, 1, 0, 2));
    assert_valid(&rig.handle.test_accept(tx.clone(), false).expect("V"), 2_000);
    assert_eq!(counts(), (2, 0, 2, 0, 4));
    broadcast(2_000);
    assert!(rig.resident(&tx));
    assert_eq!(counts(), (3, 1, 2, 0, 8));
    rig.handle.accept(tx.clone(), false).expect("V");
    assert_eq!(counts(), (4, 1, 2, 1, 8));
    assert_eq!(catches.broadcast(tx.clone(), false, None), Ok(Broadcast::InPool));
    assert_eq!(counts(), (5, 1, 2, 1, 8), "a turn without a result");
    assert_eq!(rig.pool.accept_stats().fanned, 0);
    rig.stop();
}

/// A turn that its caller's part ends answers `None`, sent and not dropped: V holds a dropped reply
/// back until its step ends. The scripts do not run, and nothing counts as tested.
#[test]
fn a_turn_its_caller_ends_answers_none() {
    let rig = Rig::start();
    let tx = rig.spend_coinbase(1, 2_000);
    let counts = || {
        let s = rig.pool.accept_stats();
        (s.transactions, s.tested, s.script_runs)
    };
    assert_eq!(rig.handle.test_accept_after(tx.clone(), Box::new(|| false)).recv(), Ok(None));
    assert_eq!(counts(), (1, 0, 0));
    let tested = rig.handle.test_accept_after(tx, Box::new(|| true)).recv().expect("V");
    assert_valid(&tested.expect("tested"), 2_000);
    assert_eq!(counts(), (2, 1, 2));
    rig.stop();
}

/// A broadcast's turn looks for the transaction in the chain, then in the pool, and admits it only
/// if neither has it: a copy queued before it is in the pool by then, and once a block has the
/// transaction one unspent output is enough. With none left it is processed as a new one.
// Core: v24.0.7 src/node/transaction.cpp:45-83
#[test]
fn a_broadcast_finds_the_transaction_before_it_admits_it() {
    let mut rig = Rig::start();
    let catches = dashd_mempool::CallerCatches(Arc::clone(&rig.pool));
    let broadcast = |tx: &TxRef| catches.broadcast(tx.clone(), false, None).expect("V");
    let tx = rig.spend_coinbase(1, 2_000);
    let rival = spend(&[(rig.m.coin_at(1), u32::MAX)], 0, (OUTPUT_VALUE - 4_000) / 2);

    let copy = rig.handle.accept_async(tx.clone(), None);
    assert_eq!(broadcast(&tx), Broadcast::InPool);
    assert_valid(&wait(copy), 2_000);
    assert_eq!(rig.seen().len(), 1, "the copy's event only");
    let Broadcast::Processed(refused) = broadcast(&rival) else {
        panic!("the rival is new");
    };
    assert_eq!(refused.reason, "txn-mempool-conflict");

    let spend_output = |n| spend(&[(OutPoint::new(tx.txid(), n), u32::MAX)], 0, 1_000);
    for (txs, unspent) in
        [(vec![tx.clone()], 2), (vec![spend_output(0)], 1), (vec![spend_output(1)], 0)]
    {
        let block = rig.m.on(rig.m.tip(), rig.m.chain.len() as u32, 0, &txs);
        rig.v.connect(std::slice::from_ref(&block));
        rig.m.chain.push(block);
        assert!(!rig.resident(&tx));
        match broadcast(&tx) {
            Broadcast::InChain => assert!(unspent > 0),
            Broadcast::Processed(refused) => {
                assert_eq!(unspent, 0);
                assert_eq!(refused.validation_result, TxValidationResult::MissingInputs);
            }
            Broadcast::InPool => panic!("a block removed it"),
        }
    }
    rig.stop();
}

/// BL-1026: a failed InstantSend conflict read throws only through [`CallerCatches`], whose
/// admissions, test accepts and packages answer `DbError` or `unavailable` with its `what` and
/// admit nothing; the pool's own handle and `accept_at` report it and admit as before.
// Core: v24.0.6 src/validation.cpp:902; src/dbwrapper.cpp:261-269
#[cfg(feature = "test-support")]
#[test]
fn only_the_caller_catches_handle_throws_a_failed_instant_send_read() {
    use dashd_mempool::CallerCatches;
    use dashd_mempool::testkit::FakeIsHooks;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let what = "Database I/O error";
    let rig = Rig::start();
    let [a, b, c, d] = [1, 2, 3, 4].map(|h| rig.spend_coinbase(h, 2_000));
    let reported = Arc::new(AtomicUsize::new(0));
    rig.pool.set_is_hooks(Arc::new(FakeIsHooks {
        failing_conflict: [&a, &b, &c, &d].map(|tx| (tx.txid(), what.to_owned())).into(),
        reported: reported.clone(),
        ..FakeIsHooks::default()
    }));

    let catches = CallerCatches(Arc::clone(&rig.pool));
    let thrown = |result: MempoolAcceptResult| {
        assert_eq!(result.result_type, MempoolAcceptResultType::DbError, "{result:?}");
        assert_eq!(result.reason, what);
    };
    thrown(catches.test_accept(a.clone(), false).expect("V replies"));
    thrown(catches.accept(a.clone(), false).expect("V replies"));
    thrown(wait(catches.accept_async(a.clone(), None)));
    let package = vec![a.clone(), child(&a, 10_000)];
    let unavailable = catches.process_new_package(package, false).expect("V replies");
    assert_eq!(unavailable.unavailable.as_deref(), Some(what), "{unavailable:?}");
    assert_eq!(reported.load(Ordering::SeqCst), 0);
    assert!(!rig.resident(&a) && rig.seen().is_empty());

    assert_valid(&rig.handle.test_accept(b.clone(), false).expect("V replies"), 2_000);
    assert_valid(&rig.handle.accept(b.clone(), false).expect("V replies"), 2_000);
    assert_valid(&wait(rig.handle.accept_async(c.clone(), None)), 2_000);
    let at = rig.v.clock.mocktime();
    assert_valid(&rig.pool.accept_at(d.clone(), at).expect("V replies"), 2_000);
    assert_eq!(reported.load(Ordering::SeqCst), 4);
    assert!(rig.resident(&b) && rig.resident(&c) && rig.resident(&d));
    rig.stop();
}

/// How many turns their submitter handed to V itself, of how many.
fn handed_over(rig: &Rig) -> (u64, u64) {
    let stats = rig.pool.accept_stats();
    (stats.direct, stats.transactions + stats.packages)
}

/// The pool's size as a turn sent to V now finds it.
fn size_at_a_turn(rig: &Rig) -> mpsc::Receiver<usize> {
    let (seen, size) = mpsc::channel();
    let pool = Arc::clone(&rig.pool);
    rig.v
        .v
        .send(ChainCommand::Mempool(Box::new(move |_| {
            seen.send(pool.read().size()).expect("the test waits");
            Ok(MempoolCompletion {
                uncache: vec![],
                reply: Box::new(|| {}),
            })
        })))
        .expect("V runs");
    size
}

/// BL-1401: with nothing before it an admission goes to V without the worker, single or package,
/// and so does the next once it is through.
#[test]
fn an_admission_with_nothing_before_it_skips_the_worker() {
    let rig = Rig::start();
    for h in 1..=3 {
        let tx = rig.spend_coinbase(h, 2_000);
        assert_valid(&rig.handle.accept(tx, false).expect("V replies"), 2_000);
        assert_eq!(handed_over(&rig), (h as u64, h as u64));
    }
    let parent = rig.spend_coinbase(4, 2_000);
    let package = vec![parent.clone(), child(&parent, 10_000)];
    rig.handle.process_new_package(package, false).expect("V replies");
    assert_eq!(handed_over(&rig), (4, 4));
    let catches = dashd_mempool::CallerCatches(Arc::clone(&rig.pool));
    assert_eq!(catches.broadcast(parent, false, None), Ok(Broadcast::InPool));
    assert_eq!(handed_over(&rig), (5, 5));
    rig.stop();
}

/// Behind an admission a package goes through the worker.
#[test]
fn a_package_behind_an_admission_goes_through_the_worker() {
    let rig = Rig::start();
    let (ahead, parent) = (rig.spend_coinbase(1, 2_000), rig.spend_coinbase(2, 2_000));
    let release = hold_v(&rig);
    let first = rig.handle.accept_async(ahead, None);
    let package = vec![parent.clone(), child(&parent, 10_000)];
    {
        let _marked = NoWaitGuard::set();
        let refused = rig.handle.process_new_package(package, false);
        assert_eq!(refused, Err(WaitError::WaitOnVFromNoWaitTask), "queued all the same");
    }
    drop(release);
    assert_valid(&wait(first), 2_000);
    rig.handle.prioritise(&parent.txid(), 5);
    let fee = rig.pool.read().get_iter(&parent.txid()).expect("resident").modified_fee();
    assert_eq!(fee, 2_005);
    assert_eq!(handed_over(&rig), (1, 2));
    rig.stop();
}

/// `detach_chain` returns once the turn its submitter handed to V is through.
#[test]
fn detach_waits_for_the_turn_handed_to_v() {
    let rig = Rig::start();
    let tx = rig.spend_coinbase(1, 2_000);
    let release = hold_v(&rig);
    let reply = rig.handle.accept_async(tx.clone(), None);
    let pool = Arc::clone(&rig.pool);
    let detach = std::thread::spawn(move || pool.detach_chain());
    std::thread::sleep(Duration::from_millis(50));
    assert!(!detach.is_finished());
    drop(release);
    assert_eq!(detach.join().expect("detaches"), Ok(()));
    assert!(rig.resident(&tx));
    assert_valid(&wait(reply), 2_000);
    rig.stop();
}

/// V's lane holds one admission at a time, however many wait: a command sent after them runs once
/// the first is through.
#[test]
fn a_command_waits_for_one_admission_only() {
    let rig = Rig::start();
    let release = hold_v(&rig);
    let pending: Vec<_> =
        (1..=4).map(|h| rig.handle.accept_async(rig.spend_coinbase(h, 2_000), None)).collect();
    let size = size_at_a_turn(&rig);
    drop(release);
    assert_eq!(size.recv(), Ok(1), "the admission sent before it, no other");
    pending.into_iter().for_each(|reply| assert_valid(&wait(reply), 2_000));
    assert_eq!(handed_over(&rig), (1, 4));
    rig.stop();
}

/// With V's lane full an admission waits with the worker: neither its submitter nor a later post
/// waits for room, and both keep their order.
#[test]
fn a_full_lane_never_makes_a_submitter_wait() {
    let rig = Rig::start();
    let release = hold_v(&rig);
    let filler: Vec<_> = (0..COMMAND_CAPACITY).map(|_| size_at_a_turn(&rig)).collect();
    let zero = rig.spend_coinbase(1, 0);
    let (submitted, returned) = mpsc::channel();
    let (handle, tx) = (Arc::clone(&rig.handle), zero.clone());
    std::thread::spawn(move || {
        let first = handle.accept_async(tx.clone(), None);
        handle.post_prioritise(&tx.txid(), DSTX_DELTA);
        let _ = submitted.send((first, handle.accept_async(tx, None)));
    });
    let (first, second) =
        returned.recv_timeout(Duration::from_secs(60)).expect("both return with the lane full");
    drop(release);
    assert!(filler.into_iter().all(|size| size.recv() == Ok(0)));
    let first = wait(first);
    assert_invalid(&first, TxValidationResult::MempoolPolicy, "min relay fee not met");
    assert_valid(&wait(second), 0);
    assert_eq!(handed_over(&rig), (0, 2));
    rig.stop();
}

/// A no-wait task's admission (LO-9) never takes V's marked lane: the worker submits it, unmarked
/// even when a no-wait task attached it.
#[test]
fn a_no_wait_submitter_leaves_its_turn_to_the_worker() {
    let rig = Rig::start_with(|pool, chain| {
        let _marked = NoWaitGuard::set();
        pool.attach_chain(chain)
    });
    let tx = rig.spend_coinbase(1, 2_000);
    let reply = {
        let _marked = NoWaitGuard::set();
        rig.handle.accept_async(tx, None)
    };
    assert_valid(&wait(reply), 2_000);
    assert_eq!((handed_over(&rig), rig.v.v.marked_lane_peak()), ((0, 1), 0));
    rig.stop();
}

/// A prioritisation behind a turn its submitter handed to V applies once that turn is through,
/// and the admission behind both finds it applied.
#[test]
fn a_prioritisation_waits_for_the_turn_handed_to_v() {
    let rig = Rig::start();
    for h in 1..=SPENDABLE as usize {
        let zero = rig.spend_coinbase(h, 0);
        let release = hold_v(&rig);
        let first = rig.handle.accept_async(zero.clone(), None);
        rig.handle.post_prioritise(&zero.txid(), DSTX_DELTA);
        let second = rig.handle.accept_async(zero.clone(), None);
        drop(release);
        assert_eq!(wait(first).reason, "min relay fee not met");
        assert_valid(&wait(second), 0);
        assert_eq!(handed_over(&rig), (h as u64, 2 * h as u64), "the first of each two");
    }
    rig.stop();
}

/// Submitters that race each other, with prioritisations between and blocks connecting, are
/// admitted in the order they arrived: each finds every earlier one through.
#[cfg(feature = "test-support")]
#[test]
fn racing_submitters_are_admitted_in_arrival_order_while_blocks_connect() {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};

    const SUBMITTERS: usize = 4;
    const EACH: usize = 40;
    let mut rig = Rig::start();
    let outputs = vec![op_true(250); SUBMITTERS * EACH];
    let input = TxIn::new(rig.m.coin_at(1), Vec::new().into(), u32::MAX);
    let fan =
        Arc::new(Tx::new(Transaction::new(2, TxType::new(0), vec![input], outputs, 0, Vec::new())));
    let block = rig.m.on(rig.m.tip(), rig.m.chain.len() as u32, 0, std::slice::from_ref(&fan));
    rig.v.connect(std::slice::from_ref(&block));
    rig.m.chain.push(block);
    let txs: Vec<TxRef> = (0..SUBMITTERS * EACH)
        .map(|n| spend(&[(OutPoint::new(fan.txid(), n as u32), u32::MAX)], 0, 50))
        .collect();

    let start = Barrier::new(SUBMITTERS + 1);
    let done = AtomicBool::new(false);
    let mut order = Vec::new();
    let mut blocks = 0;
    std::thread::scope(|scope| {
        let (handle, start, done) = (&rig.handle, &start, &done);
        let submitters: Vec<_> = txs
            .chunks(EACH)
            .map(|mine| {
                scope.spawn(move || {
                    start.wait();
                    let mut submitted = Vec::new();
                    for (n, tx) in mine.iter().enumerate() {
                        if n % 5 == 4 {
                            handle.post_prioritise(&tx.txid(), 1);
                        }
                        let reply = handle.accept_async(tx.clone(), None);
                        submitted.push((dashd_mempool::last_ticket(), tx.txid(), reply));
                        if n % 3 == 2 {
                            std::thread::sleep(Duration::from_micros(200));
                        }
                    }
                    submitted
                })
            })
            .collect();
        let (v, m, connected) = (&rig.v, &mut rig.m, &mut blocks);
        scope.spawn(move || {
            start.wait();
            loop {
                let block = m.on(m.tip(), m.chain.len() as u32, 0, &[]);
                v.connect(std::slice::from_ref(&block));
                m.chain.push(block);
                *connected += 1;
                if done.load(Ordering::Acquire) {
                    break;
                }
            }
        });
        for submitter in submitters {
            order.extend(submitter.join().expect("a submitter"));
        }
        done.store(true, Ordering::Release);
    });
    order.sort_by_key(|(ticket, ..)| *ticket);
    let mut expected = Vec::new();
    for (_, txid, reply) in order {
        assert_valid(&wait(reply), 150);
        expected.push(txid);
    }
    assert!(blocks > 0);
    let seen = rig.seen();
    let admitted: Vec<_> = seen.iter().filter(|event| event.starts_with("added")).collect();
    assert_eq!(admitted.len(), expected.len());
    for (event, txid) in admitted.iter().zip(&expected) {
        assert!(event.starts_with(&format!("added {txid} ")), "{event} where {txid} arrived");
    }
    let (direct, turns) = handed_over(&rig);
    println!("{direct} of {turns} turns handed over, {blocks} blocks");
    assert_eq!(turns, (SUBMITTERS * EACH) as u64);
    rig.stop();
}

/// Submitters that race V's stop each get an answer, `Disconnected` once V is gone, and the
/// worker ends.
#[test]
fn submitters_racing_the_stop_all_get_an_answer() {
    for round in 0..8 {
        let rig = Rig::start();
        let txs: Vec<TxRef> = (1..=4).map(|h| rig.spend_coinbase(h, 2_000)).collect();
        let submitters: Vec<_> = txs
            .into_iter()
            .map(|tx| {
                let handle = Arc::clone(&rig.handle);
                std::thread::spawn(move || {
                    let mut answered = 0;
                    loop {
                        match handle.accept(tx.clone(), false) {
                            Ok(_) => answered += 1,
                            Err(e) => {
                                assert_eq!(e, WaitError::Disconnected);
                                return answered;
                            }
                        }
                        handle.post_prioritise(&tx.txid(), 1);
                    }
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(round));
        let pool = rig.stop();
        assert_eq!(pool.detach_chain(), Ok(()));
        let deadline = Instant::now() + Duration::from_secs(60);
        while !submitters.iter().all(std::thread::JoinHandle::is_finished) {
            assert!(Instant::now() < deadline, "an admission is never answered");
            std::thread::sleep(Duration::from_millis(1));
        }
        for submitter in submitters {
            submitter.join().expect("every admission is answered");
        }
    }
}
