//! The header task's explicit stop, through [`ChainMode::stop`].

use std::time::Duration;

use super::step::{bridged, mine, PEER};
use super::sub::{anchor, bound};
use super::*;
use crate::client::chain::task::is_stop;
use crate::client::chain_mode::{ChainMode, ChainRun};
use crate::error::SyncError;
use crate::storage::SpvStore;

struct Open {
    host: SpvChainHost,
    setup: ChainHostSetup,
    _dir: tempfile::TempDir,
}

async fn open(mn: bool) -> Open {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    let setup = setup(mn, None);
    let host = SpvChainHost::open(store, setup.clone()).await.unwrap();
    Open {
        host,
        setup,
        _dir: dir,
    }
}

fn stopped(source: &tokio::sync::watch::Receiver<ChainSource>) -> bool {
    matches!(source.borrow().state, SourceState::Stopped)
}

/// The stop ends the header task while a [`HeaderHandle`] clone is alive, which then reads
/// the task stopped.
#[tokio::test(start_paused = true)]
async fn the_stop_ends_the_task_while_a_handle_clone_is_alive() {
    let o = open(false).await;
    let handle = o.host.handle();
    let source = o.host.source();
    let mode =
        ChainMode::Chain(ChainRun::new(o.host, None, Arc::clone(&o.setup.fail), Arc::default()));
    bound(mode.stop()).await.unwrap();
    assert!(stopped(&source));
    let out = handle.headers(PEER, bridged(&mine(anchor().hash, 1_000_000, 1, 1))).await;
    assert!(matches!(&out, Err(e) if is_stop(e)), "{out:?}");
    assert!(!o.setup.fail.is_tripped());
}

/// A command that had its place in the queue before the stop and is sent after it is answered as
/// by a stopped task, while a handle is still alive.
#[tokio::test]
async fn a_command_sent_as_the_task_ends_is_answered() {
    let o = open(false).await;
    let handle = o.host.handle();
    let late = handle.late_count(PEER).await;
    let mut source = o.host.source();
    o.host.stop_task();
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
    let out = bound(late()).await;
    assert!(matches!(out, Err(SubError::Stopped)), "{out:?}");
}

/// The task lets go of the store before `Stopped`: the folder reopens inside the publish,
/// before any waiter wakes, and, with the task's thread paused after `Stopped`, straight after
/// the stop returns on another worker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_store_reopens_straight_after_the_stop() {
    let o = open(false).await;
    let early = Arc::new(parking_lot::Mutex::new(None));
    let (at, path) = (Arc::clone(&early), o._dir.path().to_path_buf());
    o.host.subs.task.on_published(move || *at.lock() = Some(SpvStore::open(&path).map(drop)));
    let (reached, paused) = tokio::sync::oneshot::channel();
    let (release, waits) = std::sync::mpsc::channel::<()>();
    o.host.subs.task.on_stopped(move || {
        let _ = reached.send(());
        tokio::task::block_in_place(|| waits.recv_timeout(Duration::from_secs(30)).ok());
    });
    let mode =
        ChainMode::Chain(ChainRun::new(o.host, None, Arc::clone(&o.setup.fail), Arc::default()));
    bound(mode.stop()).await.unwrap();
    bound(paused).await.unwrap();
    let reopened = SpvStore::open(o._dir.path()).map(drop);
    release.send(()).unwrap();
    let early = early.lock().take().expect("the publish hook ran");
    assert!(early.is_ok(), "inside the Stopped publish: {early:?}");
    assert!(reopened.is_ok(), "{reopened:?}");
    assert!(!o.setup.fail.is_tripped());
}

/// A task paused inside a batch does not stop within the bound: the stop fails with the typed
/// error and trips the fail-stop while the task still runs, and the task's batch still writes.
#[tokio::test(start_paused = true)]
async fn a_task_past_the_bound_fails_the_stop_and_trips_the_fail_stop() {
    let o = open(false).await;
    let handle = o.host.handle();
    let source = o.host.source();
    let hold = o.host.subs.task.hold_step();
    let batch = tokio::spawn({
        let handle = handle.clone();
        async move { handle.headers(PEER, bridged(&mine(anchor().hash, 1_000_000, 1, 1))).await }
    });
    bound(hold.reached.notified()).await;
    let mut run = ChainRun::new(o.host, None, Arc::clone(&o.setup.fail), Arc::default());
    run.stop_bound = Duration::from_millis(100);
    let out = bound(ChainMode::Chain(run).stop()).await;
    let limit = Duration::from_millis(100);
    assert!(
        matches!(&out, Err(SpvError::Sync(SyncError::HeaderTaskStopTimedOut { limit: l })) if *l == limit),
        "{out:?}"
    );
    assert!(o.setup.fail.is_tripped());
    assert!(!stopped(&source), "the task can still write");
    hold.release.notify_one();
    let reply = bound(batch).await.unwrap().unwrap();
    assert!(reply.inserted, "the paused batch completed after the stop failed");
    let mut source = source;
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
}

/// A stop that arrives inside a batch ends the task after the step running: the batch's later
/// steps don't run, it reads the task stopped, and nothing trips (BL-1167).
#[tokio::test(start_paused = true)]
async fn a_stop_inside_a_batch_skips_its_later_steps() {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    let mut setup = setup(false, None);
    setup.feeds.step_headers = 1;
    let host = SpvChainHost::open(store.clone(), setup.clone()).await.unwrap();
    let before = store.view().active.hi;
    let hold = host.subs.task.hold_step();
    let batch = tokio::spawn({
        let handle = host.handle();
        async move { handle.headers(PEER, bridged(&mine(anchor().hash, 1_000_000, 3, 1))).await }
    });
    bound(hold.reached.notified()).await;
    let first = store.view().active.hi;
    assert_ne!(first, before, "the first step wrote");
    host.stop_task();
    hold.release.notify_one();
    let run = ChainRun::new(host, None, Arc::clone(&setup.fail), Arc::default());
    bound(ChainMode::Chain(run).stop()).await.unwrap();
    let out = bound(batch).await.unwrap();
    assert!(matches!(&out, Err(e) if is_stop(e)), "{out:?}");
    assert_eq!(store.view().active.hi, first, "a later step ran after the stop");
    assert!(!setup.fail.is_tripped());
}

/// A stop that arrives after a batch's last step leaves the batch complete: it answers `Ok`
/// with what its steps stored, and the tip is the last step's (BL-1167).
#[tokio::test(start_paused = true)]
async fn a_stop_after_a_batch_s_last_step_keeps_its_reply() {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    let mut setup = setup(false, None);
    setup.feeds.step_headers = 1;
    let host = SpvChainHost::open(store.clone(), setup.clone()).await.unwrap();
    let first_hold = host.subs.task.hold_step();
    let batch = tokio::spawn({
        let handle = host.handle();
        async move { handle.headers(PEER, bridged(&mine(anchor().hash, 1_000_000, 2, 1))).await }
    });
    bound(first_hold.reached.notified()).await;
    let first = store.view().active.hi;
    let last_hold = host.subs.task.hold_step();
    first_hold.release.notify_one();
    bound(last_hold.reached.notified()).await;
    let last = store.view().active.hi;
    assert_ne!(last, first, "the last step wrote");
    host.stop_task();
    last_hold.release.notify_one();
    let run = ChainRun::new(host, None, Arc::clone(&setup.fail), Arc::default());
    bound(ChainMode::Chain(run).stop()).await.unwrap();
    let reply = bound(batch).await.unwrap().unwrap();
    assert!(reply.inserted, "{reply:?}");
    assert_eq!(store.view().active.hi, last);
    assert!(!setup.fail.is_tripped());
}

/// A `Replace` queued behind a paused batch when the stop arrives is not run: it reads the task
/// stopped (`FailedDurably` with the stopped error), nothing trips, and the anchor stays.
#[tokio::test(start_paused = true)]
async fn a_replace_queued_at_the_stop_reads_the_task_stopped() {
    let o = open(true).await;
    let handle = o.host.handle();
    let mut source = o.host.source();
    let gen = source.borrow().gen;
    let hold = o.host.subs.task.hold_step();
    let batch = tokio::spawn({
        let handle = handle.clone();
        async move { handle.headers(PEER, bridged(&mine(anchor().hash, 1_000_000, 1, 1))).await }
    });
    bound(hold.reached.notified()).await;
    let sent = handle.sent();
    let replace = tokio::spawn({
        let handle = handle.clone();
        async move { handle.replace(pack_anchor(&pack(10000, 1_000_000))).await }
    });
    bound(async {
        while handle.sent() == sent {
            tokio::task::yield_now().await;
        }
    })
    .await;
    o.host.stop_task();
    hold.release.notify_one();
    bound(batch).await.unwrap().unwrap();
    let out = bound(replace).await.unwrap();
    assert!(matches!(&out, ReplaceOutcome::FailedDurably(e) if is_stop(e)), "{out:?}");
    bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
    assert_eq!(source.borrow().gen, gen, "no replacement ran");
    assert!(!o.setup.fail.is_tripped());
}

fn retired(pin: &PinnedChain) -> bool {
    matches!(pin.active_tip(), Err(dash_chain::AncestryError::Retired))
}

/// The task's `Drop` retires its generation before it publishes `Stopped`, whether the stop
/// token ended it or every [`HeaderHandle`] went: a pin kept across the stop answers `Retired`.
#[tokio::test(start_paused = true)]
async fn a_stopped_task_retires_its_generation() {
    for by_token in [true, false] {
        let o = open(false).await;
        let mut source = o.host.source();
        let pin = o.host.pinned().expect("live");
        assert!(!retired(&pin));
        if by_token {
            o.host.stop_task();
        } else {
            drop(o.host);
        }
        bound(source.wait_for(|s| matches!(s.state, SourceState::Stopped))).await.unwrap();
        assert!(retired(&pin), "a pin kept across the stop (by token: {by_token}) is retired");
        assert!(!o.setup.fail.is_tripped());
    }
}
