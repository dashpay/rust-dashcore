//! BL-1072: route B's quorum builds run on the caller's thread after V's turn
//! ([`ChainHandle::on_v_built`](crate::chain::ChainHandle::on_v_built)), as Core's tip-path
//! callers build under no validation lock (`llmq/quorumsman.cpp:67-112`, `:164-169` at v24.0.2).
//! V stays free while a build runs, two callers of one quorum share one build and one object, a
//! build takes the scheme of the V view that met the quorum, a failed build caches nothing and
//! answers the inline path's error, and the scan cache never holds an object before its build.

use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dash_consensus::BlsCtx;
use dash_dml::StoreError;
use dash_evo::llmq::ScanCacheStore as _;
use dash_params::LlmqType;
use dash_pkc::bls::BlsSchemeKind;
use dash_primitives::{BlockHash, QuorumHash};

use super::llmq_members::{Fixture, TEST, in_attempt, on_v, world};
use super::on_v_binding::{BASE, CYCLE, Setup, TIP, bases};
use crate::chain::{BuiltReply, OnVMembersError};
use crate::llmq::quorum::{FacadeScans, QuorumBuildHook, QuorumPtr, TurnBuilds};

/// A build hook that records each call as it enters, then holds it until released.
#[derive(Default)]
struct HeldHook {
    calls: Mutex<Vec<(BlockHash, BlsSchemeKind)>>,
    entered: AtomicUsize,
    released: Mutex<bool>,
    wake: Condvar,
    hold: AtomicBool,
}

impl HeldHook {
    fn holding() -> Arc<Self> {
        let hook = Arc::new(Self::default());
        hook.hold.store(true, SeqCst);
        hook
    }

    fn release(&self) {
        *self.released.lock().expect("released") = true;
        self.wake.notify_all();
    }

    fn calls(&self) -> Vec<(BlockHash, BlsSchemeKind)> {
        self.calls.lock().expect("calls").clone()
    }
}

impl QuorumBuildHook for HeldHook {
    fn built(&self, quorum: &QuorumPtr, _: bool, scheme: BlsSchemeKind) -> Result<(), StoreError> {
        self.calls.lock().expect("calls").push((quorum.base_hash, scheme));
        self.entered.fetch_add(1, SeqCst);
        if self.hold.load(SeqCst) {
            let released = self.released.lock().expect("released");
            drop(self.wake.wait_while(released, |r| !*r).expect("released"));
        }
        Ok(())
    }
}

/// A build hook whose every build fails with a store read error.
#[derive(Default)]
struct FailingHook(AtomicUsize);

impl QuorumBuildHook for FailingHook {
    fn built(&self, _: &QuorumPtr, _: bool, _: BlsSchemeKind) -> Result<(), StoreError> {
        self.0.fetch_add(1, SeqCst);
        Err(StoreError::read("contributions read failed"))
    }
}

type Answer<T> = Result<T, String>;

fn flat<T>(got: Result<Result<T, OnVMembersError>, OnVMembersError>) -> Answer<T> {
    got.and_then(|r| r).map_err(|e| e.to_string())
}

/// Route B's `GetQuorum(t, hash)`, its build off V.
fn quorum(s: &Setup, t: LlmqType, hash: QuorumHash) -> BuiltReply<QuorumAnswer> {
    s.rig.v.on_v_built(move |o, q| q.bind(o).quorum(t, &hash))
}

/// Route B's `ScanQuorums(t, start, count)` from the tip, its builds off V.
fn scan(s: &Setup, t: LlmqType, count: usize) -> BuiltReply<ScanAnswer> {
    let tip = s.at(TIP);
    s.rig.v.on_v_built(move |o, q| q.bind(o).scan_quorums(t, tip, count))
}

type QuorumAnswer = Result<Option<QuorumPtr>, OnVMembersError>;
type ScanAnswer = Result<Vec<QuorumPtr>, OnVMembersError>;

/// Whether V answers a cheap read within a few seconds.
fn v_answers(s: &Setup) -> bool {
    s.rig.v.query(|_| ()).recv_timeout(Duration::from_secs(5)).is_some()
}

fn hooked(hook: Arc<dyn QuorumBuildHook + Send + Sync>) -> Setup {
    Setup::hooked(Some(hook))
}

/// While a route-B scan's build is held in its hook, V answers another command: the build runs
/// on the scan's caller, not on V. The scan then answers both quorums, built once each. Fails
/// with the builds back on V, where V cannot answer until the hook returns.
#[test]
fn v_answers_while_a_route_b_scan_builds() {
    let hook = HeldHook::holding();
    let s = hooked(hook.clone());
    let reply = scan(&s, TEST, 2);
    let (served, scanned) = std::thread::scope(|scope| {
        let scanning = scope.spawn(|| flat(reply.recv().expect("served")));
        let entered = wait_for(|| hook.entered.load(SeqCst) == 1);
        let served = entered && v_answers(&s);
        hook.release();
        (served, scanning.join().expect("the scan"))
    });
    assert!(served, "V answered while the build was held");
    assert_eq!(bases(&scanned.expect("no fault")), [s.at(BASE), s.at(CYCLE)]);
    assert_eq!(hook.calls().len(), 2, "one build per quorum");
}

/// Two route-B lookups of one quorum, the second while the first's build is held: one build,
/// one object, which both callers get and the cache holds. Fails with each turn building its
/// own object, or with the second object replacing the first in the cache.
#[test]
fn concurrent_route_b_lookups_share_one_build_and_one_object() {
    let hook = HeldHook::holding();
    let s = hooked(hook.clone());
    let hash = s.quorum_hash(BASE);
    let first = quorum(&s, TEST, hash);
    let (q1, q2) = std::thread::scope(|scope| {
        let one = scope.spawn(|| flat(first.recv().expect("served")));
        wait_for(|| hook.entered.load(SeqCst) == 1);
        let second = quorum(&s, TEST, hash);
        let two = scope.spawn(|| flat(second.recv().expect("served")));
        let _ = v_answers(&s);
        hook.release();
        (one.join().expect("first"), two.join().expect("second"))
    });
    let q1 = q1.expect("no fault").expect("mined at 58");
    let q2 = q2.expect("no fault").expect("mined at 58");
    assert!(Arc::ptr_eq(&q1.0, &q2.0), "one object for both callers");
    assert_eq!(hook.calls().len(), 1, "one build");
    let cached =
        s.w.facade.test_quorums().expect("free").objects.peek(TEST, &s.hash(BASE)).cloned();
    assert!(cached.is_some_and(|c| Arc::ptr_eq(&c.0, &q1.0)), "the cache holds that object");
}

/// A build takes the scheme of the V view that met the quorum, never the published one or one
/// read when the build runs: a lookup whose view reads legacy builds under legacy though the
/// view has gone back to basic before its build starts, and the next under basic. Fails with
/// the build handed a fixed or process-wide scheme.
#[test]
fn a_deferred_build_takes_its_v_views_scheme_across_a_change() {
    let hook = Arc::new(HeldHook::default());
    let s = hooked(hook.clone());
    *s.scheme.lock().expect("scheme") = Some(BlsCtx::LEGACY);
    let legacy = quorum(&s, TEST, s.quorum_hash(BASE));
    assert!(v_answers(&s), "the legacy turn ran");
    *s.scheme.lock().expect("scheme") = None;
    assert!(flat(legacy.recv().expect("served")).expect("no fault").is_some());
    let basic = quorum(&s, TEST, s.quorum_hash(CYCLE));
    assert!(flat(basic.recv().expect("served")).expect("no fault").is_some());
    let want = [(s.hash(BASE), BlsSchemeKind::Legacy), (s.hash(CYCLE), BlsSchemeKind::Basic)];
    assert_eq!(hook.calls(), want);
}

/// A failed build answers the error the inline build answers, caches neither the object nor
/// the scan, and leaves nothing in flight: the next lookup builds again. Fails with the object
/// cached before or despite its build.
#[test]
fn a_failed_deferred_build_caches_nothing_and_answers_the_inline_error() {
    let hook = Arc::new(FailingHook::default());
    let s = hooked(hook.clone());
    let hash = s.quorum_hash(BASE);
    let deferred = flat(quorum(&s, TEST, hash).recv().expect("served")).expect_err("a fault");
    let inline = s.rig.v.on_v(move |o, q| q.bind(o).quorum(TEST, &hash).map_err(|e| e.to_string()));
    assert_eq!(Err(deferred.clone()), inline.recv().expect("served").map(|_| ()), "{deferred}");
    assert!(deferred.contains("contributions read failed"), "{deferred}");
    let scanned = flat(scan(&s, TEST, 2).recv().expect("served"));
    assert_eq!(scanned.map(|q| q.len()), Err(deferred));
    let mut quorums = s.w.facade.test_quorums().expect("free");
    assert!(quorums.objects.get(TEST, &s.hash(BASE)).is_none(), "a cached object");
    assert!(quorums.scans.get(TEST, &s.hash(TIP)).is_none(), "a cached scan");
    drop(quorums);
    assert_eq!(hook.0.load(SeqCst), 3, "each lookup built again");
}

/// While a deferred scan's first build is held, neither the scan cache nor the object cache
/// holds anything for it; once the builds finish both hold the built objects. Fails with the
/// scan cache written on V, before the builds.
#[test]
fn the_scan_cache_holds_only_built_objects() {
    let hook = HeldHook::holding();
    let s = hooked(hook.clone());
    let reply = scan(&s, TEST, 2);
    let (early, scanned) = std::thread::scope(|scope| {
        let scanning = scope.spawn(|| flat(reply.recv().expect("served")));
        wait_for(|| hook.entered.load(SeqCst) == 1);
        let early = s.w.facade.test_quorums().map(|mut q| {
            (
                q.scans.get(TEST, &s.hash(TIP)).is_some(),
                q.objects.get(TEST, &s.hash(BASE)).is_some(),
            )
        });
        hook.release();
        (early, scanning.join().expect("the scan"))
    });
    assert_eq!(early, Some((false, false)), "(scan, object) cached before the build");
    let scanned = scanned.expect("no fault");
    let mut quorums = s.w.facade.test_quorums().expect("free");
    let cached = quorums.scans.get(TEST, &s.hash(TIP)).cloned().expect("the scan, once built");
    assert!(cached.iter().zip(&scanned).all(|(c, q)| Arc::ptr_eq(&c.0, &q.0)));
    for q in &scanned {
        let object = quorums.objects.get(TEST, &q.base_hash).cloned().expect("cached");
        assert!(Arc::ptr_eq(&object.0, &q.0));
    }
    assert_eq!(hook.calls().len(), 2);
}

/// Route C's inline build of a quorum whose route-B build is in flight leaves the object cache
/// to that build: nothing is cached while it runs, the cache ends holding route B's object, and
/// route C's caller keeps its own (F1, DEC-2324). Fails with the inline insert taking the cache
/// while the build is in flight.
#[test]
fn an_inline_build_during_a_route_b_build_leaves_the_cache_to_it() {
    let hook = HeldHook::holding();
    let s = hooked(hook.clone());
    let hash = s.quorum_hash(BASE);
    let deferred = quorum(&s, TEST, hash);
    let (entered, routed, inline, early) = std::thread::scope(|scope| {
        let routing = scope.spawn(|| flat(deferred.recv().expect("served")));
        let entered = wait_for(|| hook.entered.load(SeqCst) == 1);
        hook.hold.store(false, SeqCst);
        let inline = s.rig.v.on_v(move |o, q| q.bind(o).quorum(TEST, &hash)).recv();
        let early =
            s.w.facade.test_quorums().map(|q| q.objects.peek(TEST, &s.hash(BASE)).is_some());
        hook.release();
        (entered, routing.join().expect("route B"), inline, early)
    });
    assert!(entered, "the route-B build entered its hook");
    assert_eq!(early, Some(false), "an object cached while route B's build was in flight");
    let routed = routed.expect("no fault").expect("mined at 58");
    let inline = inline.expect("served").expect("no fault").expect("mined at 58");
    assert!(!Arc::ptr_eq(&inline.0, &routed.0), "route C keeps its own object");
    let cached =
        s.w.facade.test_quorums().expect("free").objects.peek(TEST, &s.hash(BASE)).cloned();
    assert!(cached.is_some_and(|c| Arc::ptr_eq(&c.0, &routed.0)), "the cache holds route B's");
    assert_eq!(hook.calls().len(), 2, "route B's build and route C's");
}

/// A failed build leaves the in-flight map even while a joiner still holds it, so the next
/// lookup builds again instead of taking the failed build's outcome; the joiner takes that
/// outcome without a build of its own. Fails with the failed build's entry kept for its joiner.
#[test]
fn a_failed_build_leaves_the_in_flight_map_while_a_joiner_holds_it() {
    let hook = Arc::new(FailingHook::default());
    let s = hooked(hook.clone());
    let hash = s.quorum_hash(BASE);
    let first = quorum(&s, TEST, hash);
    let joiner = quorum(&s, TEST, hash);
    assert!(v_answers(&s), "both turns ran");
    let failed = flat(first.recv().expect("served")).expect_err("a fault");
    let again = flat(quorum(&s, TEST, hash).recv().expect("served")).expect_err("a fault");
    let after_retry = hook.0.load(SeqCst);
    let joined = flat(joiner.recv().expect("served")).expect_err("a fault");
    assert_eq!(after_retry, 2, "the lookup after the failure built again");
    assert_eq!(hook.0.load(SeqCst), 2, "the joiner took the failed build's outcome");
    assert_eq!([&again, &joined], [&failed, &failed]);
}

/// A deferring turn's scan during which the source made up a list leaves no pending write: the
/// turn's own reads don't see it, and the shared scan cache doesn't once the turn finishes, while
/// a clean scan in the same turn is written (OD-CP-51). Fails with the made-up check kept on the
/// inline path only.
#[test]
fn a_deferring_scan_over_a_made_up_list_writes_nothing() {
    on_v(|v| {
        let fx = Fixture::rotated();
        let w = world(&fx.params);
        let made_up = Cell::new(0_u64);
        let count = || made_up.get();
        let turn = RefCell::new(TurnBuilds::default());
        let (pending, _) = in_attempt(v, &w, |h, _| {
            let mut tainted = FacadeScans::route_b(h, &count, Some(&turn));
            made_up.set(1);
            tainted.insert(TEST, fx.hash(48), Vec::new());
            let pending = tainted.get(TEST, &fx.hash(48)).is_some();
            let mut clean = FacadeScans::route_b(h, &count, Some(&turn));
            clean.insert(TEST, fx.hash(72), Vec::new());
            pending
        })
        .expect("released");
        assert!(!pending, "the turn reads a made-up scan");
        turn.into_inner().into_builds(&w.facade).finish().expect("no builds");
        let quorums = w.facade.test_quorums().expect("free");
        assert!(quorums.scans.peek(TEST, &fx.hash(48)).is_none(), "the made-up scan");
        assert!(quorums.scans.peek(TEST, &fx.hash(72)).is_some(), "the clean scan");
    });
}

/// `ready` within a few seconds; whether it held.
fn wait_for(ready: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ready() {
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::yield_now();
    }
    true
}
