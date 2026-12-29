//! The initial sync's driver on a testnet host (SB15 §2.7): coverage on a deferred engine fed
//! Core's diffs, the guarded establish and its races against the header writer, and the
//! handover to the masternode owner.

use std::sync::atomic::{AtomicBool, Ordering};

use dash_chain::Work;
use dash_kv::Commit;
use dash_mnlist::{CaptureRig, Coverage, MasternodeListEngine, MnRequest, Mode};

use super::mn_open::{capture, captured};
use super::mn_owner::{oracle, park_stop, payload};
use super::step::{bridged, PEER};
use super::sub::bound;
use super::*;
use crate::client::chain::driver::hooks::InputKind;
use crate::client::chain::driver::Driver;
use crate::client::chain::mn_owner::MnOwner;
use crate::client::chain::task::is_stop;
use crate::error::StorageError;
use crate::storage::store::Point;

/// The height of the capture's one diff from genesis; Core's step diffs follow it.
pub(super) const FROM_GENESIS: u32 = 1_573_233;

/// The test store, whose jobs are refused as a stop refuses them once `closed` is set.
#[derive(Clone)]
struct Closing {
    h: Mem,
    closed: Arc<AtomicBool>,
}

impl StoreHandle for Closing {
    type Engine = MemoryEngine;
    type Io = <Mem as StoreHandle>::Io;

    fn store(&self) -> &Store<MemoryEngine, Self::Io> {
        &self.h
    }

    async fn job<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, SpvError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(SpvError::Storage(StorageError::ShuttingDown));
        }
        self.h.job(f).await
    }
}

/// A pack of the capture's headers at `height`.
pub(super) fn capture_pack(height: u32) -> AnchorPack {
    let (floor, headers) = capture();
    let at = (height - 24 - floor) as usize;
    AnchorPack {
        height,
        hash: headers[at + 24].hash(),
        chain_work: Work::from(1u64 << 40),
        headers: std::array::from_fn(|i| *headers[at + i].raw()),
    }
}

/// The capture's floor + 24, the lowest pack.
pub(super) fn low() -> AnchorPack {
    capture_pack(capture().0 + 24)
}

/// A testnet setup with `packs`, whose candidate is the newest.
pub(super) fn testnet(packs: Vec<AnchorPack>, masternodes: bool) -> ChainHostSetup {
    let mut config = ClientConfig::new(Network::Testnet);
    config.enable_masternodes = masternodes;
    config.clock = Arc::new(MockClock::at(2_000_000_000));
    let llmq = llmq_config(&config).unwrap();
    let sporks = crate::client::chain_sporks(&config, llmq.params());
    ChainHostSetup {
        packs,
        ..ChainHostSetup::new(config, llmq, None, SpvFailStop::shared(), sporks)
    }
}

/// A testnet host with `packs`, anchored at the newest, the capture's headers accepted up to
/// `tip` with no round, and its ingress.
pub(super) async fn host_at<H: StoreHandle>(
    h: &H,
    packs: Vec<AnchorPack>,
    tip: u32,
    masternodes: bool,
) -> (SpvChainHost, ChainHostSetup, HeaderIngress) {
    let setup = testnet(packs, masternodes);
    let mut host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
    let from = meta(h.store()).anchor.1 + 1;
    send(&host, from, tip).await;
    let (ingress, _) = host.take_ingress().unwrap();
    (host, setup, ingress)
}

/// The capture's headers `from..=to`, sent as no round.
pub(super) async fn send(host: &SpvChainHost, from: u32, to: u32) {
    let headers: Vec<Header> = (from..=to).map(captured).collect();
    for part in headers.chunks(2_000) {
        let reply = host.handle().headers(PEER, bridged(part)).await.unwrap();
        assert_eq!((reply.stop, reply.refused), (None, None));
    }
}

/// The tip whose coverage needs Core's diffs from [`FROM_GENESIS`] only.
pub(super) fn tip_a(setup: &ChainHostSetup) -> u32 {
    FROM_GENESIS + setup.llmq.h_keep() + 8
}

/// The sync peer's reply `headers` (the capture's `from..=to`, none when `from > to`), asked at
/// the host's published state.
pub(super) fn reply(
    host: &SpvChainHost,
    ingress: &mut HeaderIngress,
    from: u32,
    to: u32,
    complete: bool,
) {
    let headers: Vec<Header> = (from..=to).map(captured).collect();
    let round = Round {
        asked: host.status().borrow().asked(),
        complete,
        unknown_announced: false,
    };
    assert_eq!(ingress.reply(PEER, bridged(&headers), round).unwrap(), Offered::Queued);
}

/// Waits until `f` holds, polling between the other tasks' steps.
pub(super) async fn until(mut f: impl FnMut() -> bool) {
    bound(async {
        while !f() {
            tokio::task::yield_now().await;
        }
    })
    .await
}

/// The host's state once `f` holds.
async fn state_when(host: &SpvChainHost, f: impl FnMut(&HeaderSyncState) -> bool) {
    bound(host.status().wait_for(f)).await.expect("the task runs");
}

pub(super) fn inputs(d: &Driver, kind: InputKind) -> (usize, usize) {
    d.probe.driver_inputs().get(&kind).copied().unwrap_or_default()
}

/// Each `RunCoverage`'s `cand_gen` and tip.
pub(super) fn runs(d: &Driver) -> Vec<(u64, BlockHash)> {
    d.probe.runs.lock().clone()
}

fn started(d: &Driver) -> usize {
    d.probe.start_subscribers.load(Ordering::SeqCst)
}

/// Core's diff to `height`: from genesis at [`FROM_GENESIS`], a step diff above it.
pub(super) fn diff(oracle: &CaptureRig, height: u32) -> crate::client::chain::mn_owner::MnPayload {
    let request = MnRequest::MnListDiff {
        base: (height > FROM_GENESIS).then(|| oracle.chain.hash(height - 1)),
        target: oracle.chain.hash(height),
        target_height: height,
    };
    payload(oracle, &request).expect("captured")
}

/// Feeds Core's diffs from `*next` on, each once the last is handled, until a coverage result is
/// `Covered`.
pub(super) async fn cover(d: &Driver, oracle: &CaptureRig, next: &mut u32) {
    loop {
        let handled = inputs(d, InputKind::Payload).1;
        assert!(d.payload(diff(oracle, *next)), "the driver runs");
        *next += 1;
        until(|| inputs(d, InputKind::Payload).1 > handled).await;
        let last = d.probe.coverage.lock().last().map(|c| c.2);
        if last == Some(Coverage::Covered) {
            return;
        }
    }
}

/// Waits until a `RunCoverage` at `tip` with `cand_gen` ran, and returns how many did.
pub(super) async fn ran_on(d: &Driver, cand_gen: u64, tip: BlockHash) -> usize {
    until(|| runs(d).contains(&(cand_gen, tip))).await;
    runs(d).iter().filter(|r| **r == (cand_gen, tip)).count()
}

pub(super) fn phase(d: &Driver) -> Phase {
    d.phase.borrow().clone()
}

/// The driver's end, once subscribers started: the owner.
pub(super) async fn owner(d: Driver) -> MnOwner {
    bound(d.task).await.unwrap().expect("the driver ends established").expect("an owner")
}

/// A Candidate host at [`tip_a`], caught up there, its driver's first coverage `Pending`.
/// Its jobs are refused as a stop refuses them once `closed` is set.
struct Ready {
    h: Mem,
    closed: Arc<AtomicBool>,
    host: SpvChainHost,
    setup: ChainHostSetup,
    ingress: HeaderIngress,
    d: Driver,
    oracle: CaptureRig,
    a: u32,
    next: u32,
    _dir: tempfile::TempDir,
}

async fn ready() -> Ready {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let closing = Closing {
        h: h.clone(),
        closed: Arc::new(AtomicBool::new(false)),
    };
    let (host, setup, mut ingress) = host_with_a(&closing).await;
    let a = tip_a(&setup);
    let mut host = host;
    let d = host.drive(closing.clone(), setup.clone()).expect("a driver");
    reply(&host, &mut ingress, a + 1, a, true);
    let pending = ran_on(&d, 1, captured(a).hash()).await;
    assert_eq!(pending, 1);
    until(|| !d.probe.coverage.lock().is_empty()).await;
    assert_eq!(d.probe.coverage.lock().last().map(|c| c.2), Some(Coverage::Pending));
    Ready {
        h,
        closed: closing.closed,
        host,
        setup,
        ingress,
        d,
        oracle: oracle(),
        a,
        next: FROM_GENESIS,
        _dir: dir,
    }
}

pub(super) async fn host_with_a<H: StoreHandle>(
    h: &H,
) -> (SpvChainHost, ChainHostSetup, HeaderIngress) {
    let mut config = ClientConfig::new(Network::Testnet);
    config.enable_masternodes = true;
    let llmq = llmq_config(&config).unwrap();
    let a = FROM_GENESIS + llmq.h_keep() + 8;
    host_at(h, vec![low()], a, true).await
}

/// Covered on A, then Established with no publication: one `StartSubscribers`, one
/// `end_deferral` on A's pin, the covered engine handed over on an Established store, the
/// owner's first commit made durable, and the subscribers started.
#[tokio::test]
async fn covered_coverage_establishes() {
    let mut r = ready().await;
    cover(&r.d, &r.oracle, &mut r.next).await;
    let pin = r.host.pinned().expect("live");
    let d = r.d;
    until(|| phase(&d) == Phase::Established).await;
    let probe = Arc::clone(&d.probe);
    let owner = owner(d).await;
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert_eq!(
        *probe.end_deferral.lock(),
        vec![(ChainGen(1), captured(r.a).hash(), pin.snap.tip_seq)]
    );
    assert_eq!(*probe.handed.lock(), vec![Some(AnchorState::Established)]);
    assert_eq!(
        owner.handle.status.borrow().tip_seq,
        pin.snap.tip_seq,
        "the owner's status at A's tip_seq"
    );
    assert_eq!(r.h.locator(Subscriber::Masternodes).unwrap().map(|l| l.1), Some(r.a));
    assert!(!r.h.has_buffered(), "the sync-complete barrier made the commit durable");
    assert!(r.host.subs.started().0);
    assert!(!r.setup.fail.is_tripped());
}

/// A5: before Established no subscriber is registered, the store refuses a masternode commit,
/// and the coverage engine is deferred and not handed over; after it the engine is handed over
/// on an Established store.
#[tokio::test]
async fn candidate_gates_hold_until_established() {
    let mut r = ready().await;
    assert_eq!(r.host.subs.started(), (false, 0));
    let refused =
        r.h.commit_mn(MasternodeListEngine::new(Mode::Client).take_dirty(), Commit::Durable);
    assert!(refused.is_err(), "{refused:?}");
    r.d.gate.arm();
    cover(&r.d, &r.oracle, &mut r.next).await;
    bound(r.d.gate.held()).await;
    assert_eq!(r.host.subs.started(), (false, 0), "none registered before the handover");
    assert!(r.d.probe.handed.lock().is_empty(), "not handed over before the result");
    r.d.gate.release();
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let _owner = owner(d).await;
    assert_eq!(probe.undeferred.load(Ordering::SeqCst), 0, "no coverage call ran step 5");
    assert_eq!(probe.engines.load(Ordering::SeqCst), 1);
    assert_eq!(*probe.handed.lock(), vec![Some(AnchorState::Established)]);
    assert!(r.host.subs.started().0);
    let _ = &r.ingress;
}

/// B published between `Covered` on A and the guarded establish: `Stale`, the store still
/// Candidate, coverage on B, then Established on B.
#[tokio::test]
async fn a_tip_published_before_the_guard_is_stale() {
    let mut r = ready().await;
    let hold = r.host.subs.task.hold_batch();
    let b = r.a + 1;
    reply(&r.host, &mut r.ingress, b, b, true);
    bound(hold.reached.notified()).await;
    let sent = r.host.handle().sent();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent).await;
    hold.release.notify_one();
    let on_b = ran_on(&r.d, 1, captured(b).hash()).await;
    assert_eq!(on_b, 1);
    assert_eq!(inputs(&r.d, InputKind::EstablishResult).1, 1, "Stale");
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    assert!(matches!(phase(&r.d), Phase::Coverage { .. }), "{:?}", phase(&r.d));
    cover(&r.d, &r.oracle, &mut r.next).await;
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let _owner = owner(d).await;
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    assert_eq!(probe.end_deferral.lock()[0].1, captured(b).hash());
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
}

/// `HeadersBehind` published in the same gap: `Stale`, then a caught-up round runs coverage on
/// the same tip again, and it establishes.
#[tokio::test]
async fn behind_published_before_the_guard_is_stale() {
    let mut r = ready().await;
    let hold = r.host.subs.task.hold_batch();
    reply(&r.host, &mut r.ingress, r.a + 1, r.a, false);
    bound(hold.reached.notified()).await;
    let sent = r.host.handle().sent();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent).await;
    hold.release.notify_one();
    until(|| inputs(&r.d, InputKind::EstablishResult).1 == 1).await;
    assert!(matches!(phase(&r.d), Phase::Coverage { .. }), "{:?}", phase(&r.d));
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    reply(&r.host, &mut r.ingress, r.a + 1, r.a, true);
    let a = captured(r.a).hash();
    until(|| runs(&r.d).iter().filter(|x| x.1 == a).count() == 2).await;
    let d = r.d;
    let _owner = owner(d).await;
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
}

/// A Durable `establish` that fails: `Failed`, the client stopped, no subscriber started.
#[tokio::test]
async fn a_failed_durable_establish_stops_the_client() {
    let mut r = ready().await;
    r.h.interleave(Point::EstablishUnlocked, |s| s.fail_next_write());
    cover(&r.d, &r.oracle, &mut r.next).await;
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let mut phases = d.phase.clone();
    let ended = bound(d.task).await.unwrap();
    assert!(matches!(ended, Err(SpvError::Storage(_))), "{:?}", ended.map(|o| o.is_some()));
    assert_eq!(*phases.borrow_and_update(), Phase::Failed);
    assert!(r.setup.fail.is_tripped());
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 0);
    assert!(probe.handed.lock().is_empty());
    assert_eq!(r.host.subs.started(), (false, 0));
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    let mut source = r.host.source();
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
}

/// The sync-complete Durable barrier fails after the owner's first commit: the error reaches
/// the fail-stop, the driver ends with it, and no subscriber starts.
#[tokio::test]
async fn a_failed_sync_complete_barrier_stops_the_client() {
    let mut r = ready().await;
    r.h.interleave(Point::Naming, |s| s.interleave(Point::WriterWaiting, |s| s.fail_next_write()));
    cover(&r.d, &r.oracle, &mut r.next).await;
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let ended = bound(d.task).await.unwrap();
    assert!(matches!(ended, Err(SpvError::Storage(_))), "{:?}", ended.map(|o| o.is_some()));
    assert!(r.setup.fail.reason().expect("tripped").contains("Durable barrier"));
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    assert_eq!(probe.end_deferral.lock().len(), 1, "the owner's first input ran");
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 0);
    assert_eq!(r.host.subs.started(), (false, 0));
}

/// The store closes for a stop at the owner's first `commit_mn`, the second commit to reach
/// `Naming` after the Durable establish's: the sync-complete barrier's job is refused with
/// `ShuttingDown`. The driver ends with that error, nothing trips the fail-stop, and no
/// subscriber starts.
#[tokio::test]
async fn a_clean_stop_before_the_sync_complete_barrier_trips_nothing() {
    let mut r = ready().await;
    let closed = Arc::clone(&r.closed);
    r.h.interleave(Point::Naming, move |s| {
        s.interleave(Point::Naming, move |_| closed.store(true, Ordering::SeqCst))
    });
    cover(&r.d, &r.oracle, &mut r.next).await;
    let probe = Arc::clone(&r.d.probe);
    let ended = bound(r.d.task).await.unwrap();
    assert!(
        matches!(ended, Err(SpvError::Storage(StorageError::ShuttingDown))),
        "{:?}",
        ended.map(|o| o.is_some())
    );
    assert_eq!(r.setup.fail.reason(), None);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    assert_eq!(probe.end_deferral.lock().len(), 1, "the owner's first input ran");
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 0);
    assert_eq!(r.host.subs.started(), (false, 0));
}

/// The stop reaches the header task after the Durable establish and before the handover, so
/// there is no live pin to start the owner on: the driver ends with the stopped error, nothing
/// trips, and the store is left Established with no masternode locator, the state
/// `a_kill_before_the_first_mn_commit_reopens_established` shows a restart recovers from.
#[tokio::test]
async fn a_stop_before_the_handover_ends_cleanly_with_no_owner() {
    let mut r = ready().await;
    r.d.gate.arm();
    cover(&r.d, &r.oracle, &mut r.next).await;
    bound(r.d.gate.held()).await;
    stop_task(&r, r.a + 1).await;
    let probe = Arc::clone(&r.d.probe);
    r.d.gate.release();
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    assert_eq!(r.setup.fail.reason(), None);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    assert!(probe.end_deferral.lock().is_empty());
    assert!(probe.handed.lock().is_empty());
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 0);
    assert_eq!(r.host.subs.started(), (false, 0));
    assert_eq!(r.h.locator(Subscriber::Masternodes).unwrap(), None);
}

/// The only caught-up state was published before the driver ran, so no change of it reaches
/// the driver: the state it reads first still runs coverage on the stationary chain.
#[tokio::test]
async fn a_lost_caught_up_state_still_reaches_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (mut host, setup, mut ingress) = host_with_a(&h).await;
    let a = tip_a(&setup);
    reply(&host, &mut ingress, a + 1, a, true);
    state_when(&host, |s| s.caught_up && s.tip.height == a).await;
    let d = host.drive(h.clone(), setup.clone()).expect("a driver");
    assert_eq!(ran_on(&d, 1, captured(a).hash()).await, 1);
}

/// r3-B1: the guarded command establishes A and its reply is held; B is published and its
/// `HeadersCaughtUp` enqueued before the reply. The result is matched anyway: Established, one
/// `StartSubscribers`, one `end_deferral` and the owner's first `after_call` on B's pin, and no
/// coverage on B.
#[tokio::test]
async fn publication_between_guard_and_result() {
    let mut r = ready().await;
    r.d.gate.arm();
    cover(&r.d, &r.oracle, &mut r.next).await;
    bound(r.d.gate.held()).await;
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
    let b = r.a + 1;
    reply(&r.host, &mut r.ingress, b, b, true);
    let b_hash = captured(b).hash();
    until(|| inputs(&r.d, InputKind::HeadersCaughtUp(b_hash)).0 >= 1).await;
    r.d.gate.release();
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let owner = owner(d).await;
    let pin = r.host.pinned().expect("live");
    assert_eq!(pin.snap.tip.tip_hash, b_hash);
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert_eq!(*probe.end_deferral.lock(), vec![(ChainGen(1), b_hash, pin.snap.tip_seq)]);
    assert_eq!(
        owner.handle.status.borrow().tip_seq,
        pin.snap.tip_seq,
        "the owner's status at B's tip_seq"
    );
    assert!(!probe.runs.lock().iter().any(|r| r.1 == b_hash), "no coverage on B");
}

/// r3-B1: B is published before the guarded command and its `HeadersCaughtUp` is queued ahead
/// of the held `Stale`: one coverage run on B, then Established.
#[tokio::test]
async fn stale_with_publication_queued_first() {
    let mut r = ready().await;
    let hold = r.host.subs.task.hold_batch();
    let b = r.a + 1;
    let b_hash = captured(b).hash();
    reply(&r.host, &mut r.ingress, b, b, true);
    bound(hold.reached.notified()).await;
    r.d.gate.arm();
    let sent = r.host.handle().sent();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent).await;
    hold.release.notify_one();
    bound(r.d.gate.held()).await;
    until(|| inputs(&r.d, InputKind::HeadersCaughtUp(b_hash)).1 >= 1).await;
    r.d.gate.release();
    assert_eq!(ran_on(&r.d, 1, b_hash).await, 1);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    cover(&r.d, &r.oracle, &mut r.next).await;
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let _owner = owner(d).await;
    assert_eq!(probe.runs.lock().iter().filter(|r| r.1 == b_hash).count(), 1);
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
}

/// Rule 7: a replacement queued ahead of the guarded command. The guard sees the new
/// generation: `Stale`, and the driver leaves `Establishing` for `Candidate` at the
/// replacement's anchor with `cand_gen` + 1. No subscriber starts, deferral never ends and the
/// store is Candidate. The new chain is caught up and stationary while the result is held, so
/// only the latest state fed again after the `cand_gen` change runs coverage on it.
#[tokio::test]
async fn reset_while_establishing_before_command() {
    let mut r = ready().await;
    let anchor2 = replaced_before_command(&mut r).await;
    let a = captured(r.a).hash();
    let before = inputs(&r.d, InputKind::HeadersCaughtUp(a)).0;
    send(&r.host, low().height + 1, r.a).await;
    reply(&r.host, &mut r.ingress, r.a + 1, r.a, true);
    state_when(&r.host, |s| s.gen == ChainGen(2) && s.caught_up && s.tip.height == r.a).await;
    until(|| inputs(&r.d, InputKind::HeadersCaughtUp(a)).1 > before).await;
    assert_eq!(runs(&r.d).len(), 1, "nothing on the new chain while establishing");
    r.d.gate.release();

    assert_eq!(ran_on(&r.d, 2, a).await, 1, "coverage on the new chain, at cand_gen + 1");
    assert_eq!(
        phase(&r.d),
        Phase::Coverage {
            anchor: anchor2
        }
    );
    assert_eq!(inputs(&r.d, InputKind::EstablishResult).1, 1);
    assert_eq!(started(&r.d), 0);
    assert!(r.d.probe.end_deferral.lock().is_empty());
    assert!(r.d.probe.handed.lock().is_empty());
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    assert_eq!(r.d.probe.engines.load(Ordering::SeqCst), 2, "a new coverage engine");
    assert_eq!(r.host.subs.started(), (false, 0));
    assert!(!r.setup.fail.is_tripped());
}

/// Rule 7's order: a replacement queued ahead of the guarded command, then the command, whose
/// `Stale` result the gate holds once the driver has recorded the replacement. Its anchor.
async fn replaced_before_command(r: &mut Ready) -> dash_chain::Anchor {
    let hold = r.host.subs.task.hold_batch();
    reply(&r.host, &mut r.ingress, r.a + 1, r.a, true);
    bound(hold.reached.notified()).await;
    let sent = r.host.handle().sent();
    let handle = r.host.handle();
    let anchor2 = pack_anchor(&low());
    let replaced = tokio::spawn({
        let anchor2 = anchor2.clone();
        async move { handle.replace(anchor2).await }
    });
    until(|| r.host.handle().sent() > sent).await;
    r.d.gate.arm();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent + 1).await;
    hold.release.notify_one();
    let out = bound(replaced).await.unwrap();
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    bound(r.d.gate.held()).await;
    until(|| {
        matches!(
            phase(&r.d),
            Phase::Establishing {
                replaced: Some(_),
                ..
            }
        )
    })
    .await;
    let recorded = phase(&r.d);
    assert!(
        matches!(&recorded, Phase::Establishing { replaced: Some(x), .. } if *x == anchor2),
        "{recorded:?}"
    );
    anchor2
}

/// The header task stops while a `Stale` result is held: the stop is recorded while
/// `Establishing`, and the driver ends with the stopped error once the result is handled.
#[tokio::test]
async fn a_stop_while_establishing_ends_the_driver_after_a_stale_result() {
    let mut r = ready().await;
    let hold = r.host.subs.task.hold_batch();
    let b = r.a + 1;
    reply(&r.host, &mut r.ingress, b, b, true);
    bound(hold.reached.notified()).await;
    r.d.gate.arm();
    let sent = r.host.handle().sent();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent).await;
    hold.release.notify_one();
    bound(r.d.gate.held()).await;
    stop_task(&r, b + 1).await;
    let mut phases = r.d.phase.clone();
    r.d.gate.release();
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    assert!(matches!(*phases.borrow_and_update(), Phase::Coverage { .. }), "Stale");
    assert!(!r.setup.fail.is_tripped());
    assert_eq!(r.host.subs.started(), (false, 0));
}

/// The same with the replacement recorded before the result: `Candidate` at its anchor, then
/// the stopped error.
#[tokio::test]
async fn a_stop_while_establishing_ends_the_driver_after_a_deferred_replacement() {
    let mut r = ready().await;
    let anchor2 = replaced_before_command(&mut r).await;
    stop_task(&r, low().height + 1).await;
    let mut phases = r.d.phase.clone();
    r.d.gate.release();
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    assert_eq!(
        *phases.borrow_and_update(),
        Phase::Candidate {
            anchor: anchor2
        }
    );
    assert!(!r.setup.fail.is_tripped());
    assert_eq!(r.host.subs.started(), (false, 0));
}

/// Stops the header task as a closing store does: its next job is refused. That is the job for
/// the header at `height`, or that of a tick which came due first, and then the command finds
/// the task stopped. Waits until the driver has taken the stop.
async fn stop_task(r: &Ready, height: u32) {
    let sources = inputs(&r.d, InputKind::Source).1;
    r.closed.store(true, Ordering::SeqCst);
    let out = r.host.handle().headers(PEER, bridged(&[captured(height)])).await;
    assert!(matches!(&out, Err(e) if is_stop(e)), "{out:?}");
    let mut source = r.host.source();
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
    until(|| inputs(&r.d, InputKind::Source).1 > sources).await;
}

/// The driver's stop ends its task during coverage with the stopped error: nothing trips, the
/// store stays a Candidate and the header task runs on.
#[tokio::test]
async fn the_drivers_stop_ends_it_cleanly() {
    let r = ready().await;
    r.d.stop();
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    assert_eq!(r.setup.fail.reason(), None);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    assert!(matches!(r.host.source().borrow().state, SourceState::Live { .. }));
}

/// A clean stop while the guarded command is queued: the store refuses jobs as a stop does, so
/// the command's result is a stop's `Failed`. The driver ends with that error and nothing trips
/// the fail-stop.
#[tokio::test]
async fn a_clean_stop_while_the_guarded_command_is_queued_trips_nothing() {
    let mut r = ready().await;
    let hold = r.host.subs.task.hold_batch();
    reply(&r.host, &mut r.ingress, r.a + 1, r.a, true);
    bound(hold.reached.notified()).await;
    let sent = r.host.handle().sent();
    cover(&r.d, &r.oracle, &mut r.next).await;
    until(|| r.host.handle().sent() > sent).await;
    r.closed.store(true, Ordering::SeqCst);
    hold.release.notify_one();
    let probe = Arc::clone(&r.d.probe);
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    let results = probe.driver_inputs().get(&InputKind::EstablishResult).copied();
    assert_eq!(results.map(|r| r.1), Some(1), "ended by the command's result");
    assert_eq!(r.setup.fail.reason(), None);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
    assert_eq!(r.host.subs.started(), (false, 0));
}

/// A coverage read answering `Retired` while the source is still live at the pin's generation
/// has no replacement to follow: the fail-stop trips and the driver ends.
#[tokio::test]
async fn a_retired_coverage_read_on_the_live_generation_stops_the_client() {
    let r = ready().await;
    r.host.source().borrow().guard.retire();
    assert!(r.d.payload(diff(&r.oracle, r.next)));
    let ended = bound(r.d.task).await.unwrap();
    assert!(matches!(ended, Err(SpvError::Sync(_))), "{:?}", ended.map(|o| o.is_some()));
    assert!(r.setup.fail.reason().expect("tripped").contains("answered Retired"));
    assert!(matches!(r.host.source().borrow().state, SourceState::Live { .. }));
}

/// BL-1138: a coverage read in a clean stop's gap, after the retire and before `Stopped`,
/// answers `Retired` while the source is still live at its generation. The driver ends with the
/// stopped error once `Stopped` follows, and nothing trips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_coverage_read_in_a_clean_stop_ends_the_driver_cleanly() {
    let r = ready().await;
    let release = park_stop(&r.host).await;
    let (handled, results) = (inputs(&r.d, InputKind::Payload).1, r.d.probe.coverage.lock().len());
    assert!(r.d.payload(diff(&r.oracle, r.next)));
    until(|| inputs(&r.d, InputKind::Payload).1 > handled || r.d.task.is_finished()).await;
    release.send(()).expect("the stop is parked");
    let ended = bound(r.d.task).await.unwrap();
    let tripped = r.setup.fail.reason();
    assert!(
        matches!(&ended, Err(e) if is_stop(e)) && tripped.is_none(),
        "{:?}, fail-stop {tripped:?}",
        ended.map(|o| o.is_some())
    );
    assert_eq!(r.d.probe.coverage.lock().len(), results, "the read answered Retired");
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Candidate);
}

/// A coverage read that answers `Retired` while a replacement retires its generation is no
/// fault: the driver takes the replacement and runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_coverage_read_in_a_replacement_trips_nothing() {
    let r = ready().await;
    let guard = Arc::clone(&r.host.source().borrow().guard);
    let (handle, anchor) = (r.host.handle(), pack_anchor(&low()));
    let (replaced, replacing) = tokio::sync::oneshot::channel();
    r.host.pinned().expect("live").on_read(move || {
        let rt = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let _ = replaced.send(rt.block_on(handle.replace(anchor)));
        });
        tokio::task::block_in_place(|| {
            while !guard.retiring() {
                std::thread::yield_now();
            }
        });
    });
    let (sources, results) = (inputs(&r.d, InputKind::Source).1, r.d.probe.coverage.lock().len());
    assert!(r.d.payload(diff(&r.oracle, r.next)));
    let out = bound(replacing).await.expect("the replacement ran");
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    until(|| inputs(&r.d, InputKind::Source).1 > sources || r.d.task.is_finished()).await;
    assert_eq!(r.d.probe.coverage.lock().len(), results, "the read answered Retired");
    assert_eq!(r.setup.fail.reason(), None);
    assert!(!r.d.task.is_finished(), "the driver runs on");
}

/// Dropping the host and the driver, with the store still open, stops the header task, and
/// the driver ends.
#[tokio::test]
async fn dropping_the_host_and_the_driver_stops_the_header_task() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (mut host, setup, ingress) = host_with_a(&h).await;
    let task = {
        let d = host.drive(h.clone(), setup.clone()).expect("a driver");
        until(|| inputs(&d, InputKind::Source).1 >= 1).await;
        d.task
    };
    let mut source = host.source();
    drop((host, ingress));
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
    let ended = bound(task).await.unwrap();
    assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
    assert!(!setup.fail.is_tripped());
    drop(h);
}

/// A replacement after the Durable establish is refused, so the matched result establishes:
/// one `StartSubscribers`, one `end_deferral`.
#[tokio::test]
async fn a_replace_after_the_durable_establish_is_refused() {
    let mut r = ready().await;
    r.d.gate.arm();
    cover(&r.d, &r.oracle, &mut r.next).await;
    bound(r.d.gate.held()).await;
    let out = r.host.handle().replace(pack_anchor(&low())).await;
    assert!(matches!(out, ReplaceOutcome::Refused(_)), "{out:?}");
    r.d.gate.release();
    let d = r.d;
    let probe = Arc::clone(&d.probe);
    let _owner = owner(d).await;
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert_eq!(probe.end_deferral.lock().len(), 1);
    assert_eq!(meta(&r.h).anchor_state, AnchorState::Established);
}

/// The old chain publishes between the driver's `Reset` and the header task running it: its
/// state is dropped, so no coverage runs on the dead chain.
#[tokio::test]
async fn the_dead_chain_runs_no_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let high = capture_pack(1_574_400);
    let tip = 1_574_496;
    let (mut host, setup, mut ingress) = host_at(&h, vec![low(), high.clone()], tip, true).await;
    assert_eq!(meta(&h).anchor.1, high.height);
    reply(&host, &mut ingress, tip + 1, tip, true);
    state_when(&host, |s| s.caught_up && s.tip.height == tip).await;
    let hold = host.subs.task.hold_batch();
    let b = tip + 1;
    reply(&host, &mut ingress, b, b, true);
    bound(hold.reached.notified()).await;
    let sent = host.handle().sent();
    let d = host.drive(h.clone(), setup.clone()).expect("a driver");
    until(|| host.handle().sent() > sent).await;
    hold.release.notify_one();
    let b_hash = captured(b).hash();
    until(|| inputs(&d, InputKind::HeadersCaughtUp(b_hash)) == (1, 1)).await;
    until(|| matches!(phase(&d), Phase::Candidate { .. })).await;
    assert_eq!(
        phase(&d),
        Phase::Candidate {
            anchor: pack_anchor(&low())
        }
    );
    assert_eq!(runs(&d), vec![(1, captured(tip).hash())], "none on the dead chain");
    assert_eq!(host.status().borrow().gen, ChainGen(2));
    assert_eq!((meta(&h).anchor.1, meta(&h).anchor_state), (low().height, AnchorState::Candidate));
    assert!(!setup.fail.is_tripped());
}

/// Masternode sync off: established at the candidate at open, with no coverage engine; the
/// driver starts the subscribers.
#[tokio::test]
async fn masternode_sync_off_establishes_at_the_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let mut host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    assert_eq!(meta(&h).anchor_state, AnchorState::Established);
    let d = host.drive(h.clone(), s.clone()).expect("a driver");
    let probe = Arc::clone(&d.probe);
    let ended = bound(d.task).await.unwrap().expect("established");
    assert!(ended.is_none(), "no owner with masternode sync off");
    assert_eq!(probe.engines.load(Ordering::SeqCst), 0, "no coverage engine");
    assert!(probe.runs.lock().is_empty());
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert!(host.subs.started().0);
    assert_eq!(meta(&h).anchor, (pack(20000, 1_000_000).hash, 20000));
}
