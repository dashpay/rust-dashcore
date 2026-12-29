//! A5′: the initial sync's crash points in a child process. The test binary runs itself again
//! with [`CRASH_AT`] naming a point; the child runs the host and the driver on an on-disk store,
//! parks at the point once its marker is written, and is killed there with SIGKILL. The parent
//! then reopens the same store through the host's open and the driver. Then an ordinary stop
//! and restart.

use std::path::Path;
use std::sync::atomic::Ordering;

use dash_kv::KvRead;

use super::initial_sync::{
    capture_pack, cover, host_at, host_with_a, low, owner, phase, ran_on, reply, send, testnet,
    tip_a, FROM_GENESIS,
};
use super::mn_open::captured;
use super::mn_owner::oracle;
use super::sub::bound;
use super::*;
use crate::client::chain::crash_at::{CrashPoint, CRASH_AT};
use crate::client::chain::driver::MnProbe;
use crate::client::chain::mn_owner::MnOwner;
use crate::client::chain::task::is_stop;
use crate::storage::store::hdr::io::HdrIo;

/// The child's work, which reaches the crash point it is named for.
const CRASH_RUN: &str = "DASH_SPV_CRASH_RUN";
/// Whether the child's held lock carries an invalid signature.
pub(super) const INVALID_PENDING_CL: &str = "DASH_SPV_CRASH_INVALID_PENDING_CL";
/// The directory the child's store is in.
const CRASH_DIR: &str = "DASH_SPV_CRASH_DIR";

/// The higher pack and the tip the fallback's child syncs to above it.
const HIGH: u32 = 1_574_400;
const HIGH_TIP: u32 = 1_574_496;

fn high() -> AnchorPack {
    capture_pack(HIGH)
}

/// The on-disk store in `dir`.
pub(super) fn disk(dir: &Path) -> SpvStore {
    SpvStore::open(&dir.join("store")).expect("the store opens")
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// The child's entry. It does nothing unless [`CRASH_AT`] is set, so an ordinary run of the
/// test binary only passes it.
#[test]
fn crash_child() {
    if std::env::var_os(CRASH_AT).is_none() {
        return;
    }
    let run = std::env::var(CRASH_RUN).expect("the child's work");
    let run = CrashPoint::named(&run).expect("a crash point");
    let dir = std::env::var_os(CRASH_DIR).expect("the store's directory");
    current_thread().block_on(child(run, Path::new(&dir)));
}

/// The work that reaches `run`'s point. The driver and the store jobs that park run on this
/// runtime's thread or are awaited by it, so this returns only if the point never parks.
async fn child(run: CrashPoint, dir: &Path) {
    let h = disk(dir);
    match run {
        CrashPoint::PendingClAfterRetryCommit | CrashPoint::PendingClAfterStep7 => {
            super::pending_cl::child(h, run).await;
        }
        CrashPoint::AfterResetAtOpen => drop(host_with_a(&h).await),
        CrashPoint::AfterResetAfterFallback => {
            let (mut host, setup, mut ingress) =
                host_at(&h, vec![low(), high()], HIGH_TIP, true).await;
            let _d = host.drive(h.clone(), setup).expect("a driver");
            reply(&host, &mut ingress, HIGH_TIP + 1, HIGH_TIP, true);
            let mut source = host.source();
            source.wait_for(|s| s.gen == ChainGen(2)).await.expect("the task runs");
        }
        CrashPoint::CandidateHeaders | CrashPoint::CoverageWait => {
            let (mut host, setup, mut ingress) = host_with_a(&h).await;
            let a = tip_a(&setup);
            let d = host.drive(h.clone(), setup).expect("a driver");
            reply(&host, &mut ingress, a + 1, a, true);
            let mut phases = d.phase.clone();
            phases.wait_for(|p| matches!(p, Phase::Coverage { .. })).await.expect("the driver");
        }
        CrashPoint::EstablishedBeforeFirstMnCommit => {
            let (mut host, setup, mut ingress) = host_with_a(&h).await;
            let a = tip_a(&setup);
            let d = host.drive(h.clone(), setup).expect("a driver");
            reply(&host, &mut ingress, a + 1, a, true);
            ran_on(&d, 1, captured(a).hash()).await;
            let mut next = FROM_GENESIS;
            cover(&d, &oracle(), &mut next).await;
            drop(owner(d).await);
        }
    }
}

#[cfg(unix)]
mod runner {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{CRASH_DIR, CRASH_RUN};
    use crate::client::chain::crash_at::{CrashPoint, CRASH_AT, PARKED};

    const CHILD: &str = "client::chain::tests::initial_sync_crash::crash_child";
    const SIGKILL: i32 = 9;
    /// How long the parent waits for the child's marker.
    const BOUND: Duration = Duration::from_secs(300);

    /// A store directory, `0700` under `TMPDIR`, removed on drop.
    pub(super) fn store_dir() -> tempfile::TempDir {
        let dir = tempfile::Builder::new().prefix("dash-spv-crash-").tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    /// A child, killed and reaped on drop.
    struct Child(std::process::Child);

    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn lines(out: impl Read + Send + 'static, tx: mpsc::Sender<String>) {
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else {
                    return;
                };
                if tx.send(line).is_err() {
                    return;
                }
            }
        });
    }

    /// Runs the child's `run` on the store in `dir`, parking at `armed`. Waits at most
    /// [`BOUND`] for its marker, which must name `run`, then kills it with SIGKILL and checks it
    /// died by that signal. Any other end fails with the child's output.
    pub(super) fn killed_at(run: CrashPoint, armed: CrashPoint, dir: &Path) {
        killed_with_lock(run, armed, dir, false);
    }

    /// [`killed_at`], with the child's held lock invalid when `invalid` is set.
    pub(super) fn killed_with_lock(run: CrashPoint, armed: CrashPoint, dir: &Path, invalid: bool) {
        let exe = std::env::current_exe().expect("the test binary");
        let mut child = Child(
            Command::new(exe)
                .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
                .env(CRASH_AT, armed.name())
                .env(CRASH_RUN, run.name())
                .env(
                    super::INVALID_PENDING_CL,
                    if invalid {
                        "1"
                    } else {
                        "0"
                    },
                )
                .env(CRASH_DIR, dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("the child starts"),
        );
        let (tx, rx) = mpsc::channel();
        lines(child.0.stdout.take().expect("piped"), tx.clone());
        lines(child.0.stderr.take().expect("piped"), tx);
        let deadline = Instant::now() + BOUND;
        let mut seen = String::new();
        let parked = loop {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    let at = line.find(PARKED).map(|i| line[i + PARKED.len()..].trim().to_owned());
                    seen.push_str(&line);
                    seen.push('\n');
                    if let Some(at) = at {
                        break at;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("{run:?}: no marker within {BOUND:?}:\n{seen}")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let status = child.0.wait();
                    panic!("{run:?}: the child ended with no marker, {status:?}:\n{seen}")
                }
            }
        };
        assert_eq!(parked, run.name(), "the child parked at another point:\n{seen}");
        child.0.kill().expect("SIGKILL");
        let status = child.0.wait().expect("the child is reaped");
        assert_eq!(status.signal(), Some(SIGKILL), "{status:?}:\n{seen}");
    }
}

/// The store's own checks after a crash, on disk. The chain harness's `check_booted`: a reset
/// wrote it, no legacy start, `meta` reads back; with no chain, an empty Candidate. S1's
/// `check_stores` runs on the harness's `System` image, a `FaultyEngine` world with a wallet,
/// so its clauses are checked here on this store: every record re-hashes, each record's parent
/// is stored a height below it, and `active` is the chain from the anchor to `meta.tip`.
fn check_store<H: StoreHandle>(h: &H) -> dash_chain::ChainMeta {
    let store = h.store();
    assert!(store.marker_stored(), "a reset wrote the store");
    assert_eq!(store.legacy_start(), None);
    assert!(StoredChain::read(store).is_ok());
    let m = meta(store);
    let Some(hi) = store.view().active.hi else {
        assert_eq!(m.anchor_state, AnchorState::Candidate, "Established with no anchor");
        assert_eq!(store.min_height().unwrap(), None, "a record with no chain");
        return m;
    };
    let chain = SpvChainStore(h.clone());
    let lo = chain.min_height().unwrap().expect("records");
    for rec in chain.from_height(lo).unwrap() {
        if rec.height > lo {
            let parent = chain.by_hash(&rec.header.prev_hash()).unwrap();
            assert_eq!(parent.map(|p| p.height + 1), Some(rec.height), "{rec:?}'s parent");
        }
    }
    let mut at = chain.by_id(m.tip).unwrap().expect("meta.tip's record");
    assert_eq!(at.height, hi, "meta.tip is the active tip");
    while at.height > m.anchor.1 {
        assert_eq!(chain.active_at(at.height).unwrap(), Some(at.id));
        at = chain.by_hash(&at.header.prev_hash()).unwrap().expect("an active parent");
    }
    assert_eq!((at.hash, at.height), m.anchor, "the active chain reaches the anchor");
    m
}

/// The masternode rows the store holds.
fn mn_rows<E: KvEngine + 'static, F: HdrIo>(store: &Store<E, F>) -> usize {
    let cfs = Subscriber::MN_CFS;
    let read = store.mn_read();
    [cfs.lists, cfs.quorums, cfs.snapshots]
        .into_iter()
        .map(|cf| read.iter_prefix(cf, &[]).count())
        .sum()
}

/// No masternode row or locator, and no subscriber row or locator.
fn no_rows<E: KvEngine + 'static, F: HdrIo>(store: &Store<E, F>) {
    assert_eq!(mn_rows(store), 0);
    assert_no_subs(store);
}

/// The host's open on `h` with `packs`, the capture's headers above the stored tip sent up to
/// `tip`. The open resumed: no `Reset`, so `cand_gen` 0, and Candidate at `anchor`.
async fn resumed(
    h: &SpvStore,
    packs: Vec<AnchorPack>,
    anchor: &AnchorPack,
    tip: u32,
) -> (SpvChainHost, ChainHostSetup, HeaderIngress) {
    let setup = testnet(packs, true);
    let mut host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
    let sync = host.initial_sync().expect("not driven");
    assert_eq!(sync.cand_gen(), 0, "no Reset at open");
    assert_eq!(
        sync.phase(),
        &Phase::Candidate {
            anchor: pack_anchor(anchor)
        }
    );
    let from = h.view().active.hi.expect("a chain") + 1;
    send(&host, from, tip).await;
    let (ingress, _) = host.take_ingress().unwrap();
    (host, setup, ingress)
}

/// The driver from a resumed Candidate to Established at `anchor`: coverage on [`tip_a`] at
/// `cand_gen` 0, Core's diffs, the guarded establish, one `StartSubscribers`, and no `Reset`
/// or `Fallback` on the way.
async fn establishes(
    h: &SpvStore,
    host: &mut SpvChainHost,
    setup: &ChainHostSetup,
    ingress: &mut HeaderIngress,
    anchor: &AnchorPack,
) -> (Arc<MnProbe>, MnOwner) {
    let a = tip_a(setup);
    let d = host.drive(h.clone(), setup.clone()).expect("a driver");
    reply(host, ingress, a + 1, a, true);
    assert_eq!(ran_on(&d, 0, captured(a).hash()).await, 1);
    let mut next = FROM_GENESIS;
    cover(&d, &oracle(), &mut next).await;
    let probe = Arc::clone(&d.probe);
    let owner = owner(d).await;
    assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
    assert!(probe.runs.lock().iter().all(|r| r.0 == 0), "no Reset: {:?}", probe.runs.lock());
    assert_eq!(probe.engines.load(Ordering::SeqCst), 1, "no Fallback");
    let m = check_store(h);
    assert_eq!(
        (m.anchor, m.anchor_state),
        ((anchor.hash, anchor.height), AnchorState::Established)
    );
    assert!(!setup.fail.is_tripped());
    (probe, owner)
}

#[cfg(unix)]
pub(super) fn crashed(run: CrashPoint) -> tempfile::TempDir {
    let dir = runner::store_dir();
    runner::killed_at(run, run, dir.path());
    dir
}

#[cfg(unix)]
pub(super) fn crashed_invalid_lock() -> tempfile::TempDir {
    let dir = runner::store_dir();
    let point = CrashPoint::PendingClAfterRetryCommit;
    runner::killed_with_lock(point, point, dir.path(), true);
    dir
}

/// Killed in Candidate with header steps past the anchor stored, before coverage: the reopen is
/// Candidate at the same anchor with the child's headers, resumes, and establishes.
#[cfg(unix)]
#[test]
fn a_kill_at_candidate_headers_resumes() {
    let dir = crashed(CrashPoint::CandidateHeaders);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let a = tip_a(&testnet(vec![low()], true));
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Candidate)
        );
        assert_eq!(h.view().active.hi, Some(a), "the child's header steps are stored");
        no_rows(h.store());
        let ids = h.store().max_id().unwrap();
        let (mut host, setup, mut ingress) = resumed(&h, vec![low()], &low(), a).await;
        assert_eq!(h.store().max_id().unwrap(), ids, "no header written at open");
        assert_eq!(host.pinned().expect("live").snap.tip.tip_hash, captured(a).hash());
        establishes(&h, &mut host, &setup, &mut ingress, &low()).await;
    });
}

/// Killed after the open's Durable reset of a fresh store: Candidate at that anchor with empty
/// header tables; the open resumes there and the driver establishes.
#[cfg(unix)]
#[test]
fn a_kill_after_the_opens_reset_resumes_at_its_anchor() {
    let dir = crashed(CrashPoint::AfterResetAtOpen);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Candidate)
        );
        assert_eq!(h.view().active.hi, None, "empty header tables");
        no_rows(h.store());
        let a = tip_a(&testnet(vec![low()], true));
        let (mut host, setup, mut ingress) = resumed(&h, vec![low()], &low(), a).await;
        establishes(&h, &mut host, &setup, &mut ingress, &low()).await;
    });
}

/// Killed after the reset that follows a `Fallback`: Candidate at the fallback's anchor, not
/// the first one, with empty header tables; the open resumes there and the driver establishes.
#[cfg(unix)]
#[test]
fn a_kill_after_a_fallbacks_reset_resumes_at_the_fallbacks_anchor() {
    let dir = crashed(CrashPoint::AfterResetAfterFallback);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Candidate)
        );
        assert_ne!(m.anchor.1, high().height, "not the first anchor");
        assert_eq!(h.view().active.hi, None, "empty header tables");
        no_rows(h.store());
        let a = tip_a(&testnet(vec![low()], true));
        let packs = vec![low(), high()];
        let (mut host, setup, mut ingress) = resumed(&h, packs, &low(), a).await;
        establishes(&h, &mut host, &setup, &mut ingress, &low()).await;
    });
}

/// Killed in Coverage while a payload is due: Candidate at the same anchor, headers kept, no
/// masternode or subscriber row; coverage runs again with no `Fallback` and establishes.
#[cfg(unix)]
#[test]
fn a_kill_in_coverage_wait_runs_coverage_again() {
    let dir = crashed(CrashPoint::CoverageWait);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let a = tip_a(&testnet(vec![low()], true));
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Candidate)
        );
        assert_eq!(h.view().active.hi, Some(a), "headers kept");
        assert_eq!(h.store().locator(Subscriber::Masternodes).unwrap(), None);
        no_rows(h.store());
        let (mut host, setup, mut ingress) = resumed(&h, vec![low()], &low(), a).await;
        establishes(&h, &mut host, &setup, &mut ingress, &low()).await;
    });
}

/// Killed after the Durable establish, before the owner's first `commit_mn`: Established at
/// the anchor through the committed `Opened` path, with no `Reset`, no replacement and no
/// coverage; no masternode locator, so the owner opens `new`; subscribers start once.
#[cfg(unix)]
#[test]
fn a_kill_before_the_first_mn_commit_reopens_established() {
    let dir = crashed(CrashPoint::EstablishedBeforeFirstMnCommit);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Established)
        );
        assert_eq!(h.store().locator(Subscriber::Masternodes).unwrap(), None);
        no_rows(h.store());
        let before = (h.store().max_id().unwrap(), h.view().active.hi);
        let setup = testnet(vec![low()], true);
        let mut host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
        assert_eq!(host.initial_sync().expect("not driven").phase(), &Phase::Established);
        assert_eq!((h.store().max_id().unwrap(), h.view().active.hi), before, "nothing written");
        let d = host.drive(h.clone(), setup.clone()).expect("a driver");
        let probe = Arc::clone(&d.probe);
        let owner = owner(d).await;
        assert_eq!(*owner.probe.outcomes.lock(), vec![crate::client::chain::MnOpened::New]);
        assert_eq!(probe.start_subscribers.load(Ordering::SeqCst), 1);
        assert!(probe.runs.lock().is_empty(), "no coverage run");
        assert_eq!(probe.engines.load(Ordering::SeqCst), 0, "no coverage engine");
        assert!(probe.end_deferral.lock().is_empty());
        assert_eq!(host.source().borrow().gen, ChainGen(1), "no replacement");
        assert!(host.subs.started().0);
        let m = check_store(&h);
        assert_eq!(m.anchor_state, AnchorState::Established);
        assert!(!setup.fail.is_tripped());
    });
}

/// Killed after the Durable establish, before the owner's first `commit_mn`: the reopened owner
/// opens no list and owes its requests, so the masternodes don't read caught up (review r1 F1).
#[cfg(unix)]
#[test]
fn a_kill_before_the_first_mn_commit_reopens_owing_its_list() {
    let dir = crashed(CrashPoint::EstablishedBeforeFirstMnCommit);
    current_thread().block_on(async {
        let h = disk(dir.path());
        let setup = testnet(vec![low()], true);
        let mut host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
        assert_eq!(host.initial_sync().expect("not driven").phase(), &Phase::Established);
        let owner = owner(host.drive(h.clone(), setup).expect("a driver")).await;
        let status = owner.handle.status.borrow().clone();
        assert!(status.snapshot.list.is_none() && status.owed > 0, "{status:?}");
        assert!(!crate::sync::caught_up(&status));
    });
}

/// The runner fails when the child's point never parks: the child's work ends.
#[cfg(unix)]
#[test]
fn the_runner_fails_when_the_point_never_parks() {
    let dir = runner::store_dir();
    let failed = std::panic::catch_unwind(|| {
        runner::killed_at(
            CrashPoint::AfterResetAtOpen,
            CrashPoint::AfterResetAfterFallback,
            dir.path(),
        )
    });
    let why = failed.expect_err("the runner fails");
    let why = why.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(why.contains("ended with no marker"), "{why}");
}

/// The runner fails on a marker for another point than the child's work names.
#[cfg(unix)]
#[test]
fn the_runner_fails_on_a_marker_for_another_point() {
    let dir = runner::store_dir();
    let failed = std::panic::catch_unwind(|| {
        runner::killed_at(CrashPoint::CoverageWait, CrashPoint::CandidateHeaders, dir.path())
    });
    let why = failed.expect_err("the runner fails");
    let why = why.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(why.contains("parked at another point"), "{why}");
}

/// A5′'s ordinary stop and restart: a clean stop while in Coverage (subscribers closed, the
/// header task and the driver ended, the store drained and its barrier run), then a reopen:
/// Candidate at the same anchor with its headers, and the driver establishes.
#[test]
fn a_clean_stop_in_coverage_then_a_restart_resumes() {
    let dir = tempfile::tempdir().unwrap();
    current_thread().block_on(async {
        let h = disk(dir.path());
        let (mut host, setup, mut ingress) = host_with_a(&h).await;
        let a = tip_a(&setup);
        let d = host.drive(h.clone(), setup.clone()).expect("a driver");
        reply(&host, &mut ingress, a + 1, a, true);
        assert_eq!(ran_on(&d, 1, captured(a).hash()).await, 1);
        assert!(matches!(phase(&d), Phase::Coverage { .. }), "{:?}", phase(&d));
        host.stop_subscribers();
        let mut source = host.source();
        drop((host, ingress));
        bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
        let ended = bound(d.task).await.unwrap();
        assert!(matches!(&ended, Err(e) if is_stop(e)), "{:?}", ended.map(|o| o.is_some()));
        {
            let closed = h.close();
            closed.drain(std::time::Duration::from_secs(20)).await.unwrap();
            closed.run(|s| s.sync_wal()).await.unwrap();
        }
        assert!(!setup.fail.is_tripped());
        drop(h);

        let h = disk(dir.path());
        let m = check_store(&h);
        assert_eq!(
            (m.anchor, m.anchor_state),
            ((low().hash, low().height), AnchorState::Candidate)
        );
        assert_eq!(h.view().active.hi, Some(a), "headers kept");
        no_rows(h.store());
        let (mut host, setup, mut ingress) = resumed(&h, vec![low()], &low(), a).await;
        establishes(&h, &mut host, &setup, &mut ingress, &low()).await;
    });
}
