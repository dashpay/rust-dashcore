//! A running client whose fail-stop latch trips stops itself and tells its handlers once, through
//! `on_fail_stop` and never `on_error`, whichever path tripped it (SB17 T5).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use key_wallet_manager::WalletInterface as _;
use tokio::sync::watch;

use super::client_rig::ClientRig;
use super::start_window::{lock_at_8, run_then_connect, stopped_on_a, until};
use super::*;
use crate::client::chain_mode::ChainMode;
use crate::client::core::SyncLoop;
use crate::client::{FailStopCause, FailStopSource, SpvFailStop};
use crate::error::{SpvError, SyncError};
use crate::test_utils::{at_line, AtLine};

/// A client synced to a chain of 3.
async fn synced() -> (ClientRig, Vec<dashcore::BlockHash>) {
    let mut r = ClientRig::new().await;
    let a = r.peer.mine(r.genesis, 3, 1, &r.script, &[]);
    r.peer.serve(a[2]);
    r.run(3).await;
    r.synced_to(3, a[2]).await;
    (r, a)
}

/// The heights that end `running` when its anchor is lowered; only its loop receives them.
fn ended(running: &SyncLoop) -> Arc<watch::Sender<Option<(u32, u32)>>> {
    match &running.chain {
        ChainMode::Chain(run) => Arc::clone(&run.reanchor.ended),
        ChainMode::Headers(_) => panic!("a running client follows the chain"),
    }
}

/// Trips `latch` in this thread's next stop, once the client's loop has ended.
fn trip_in_the_stop(latch: &Arc<SpvFailStop>) -> AtLine {
    let latch = Arc::clone(latch);
    at_line("Shutting down SyncCoordinator", move || latch.trip("a trip in the stop"))
}

/// `out` is the fail-stop that tripped in the stop, and no handler has been told of it.
fn unreported(r: &ClientRig, out: &Result<(), SpvError>) -> FailStopCause {
    let cause = r.client.fail_stop.cause().expect("tripped");
    assert!(matches!(out, Err(SpvError::FailStopped(c)) if *c == cause), "{out:?}, {cause}");
    let errors = (r.errors.0.lock().clone(), r.errors.1.lock().clone());
    assert_eq!(errors, (vec![], vec![]), "a handler was called");
    cause
}

/// A trip off the client's loop, on a thread with no runtime.
#[tokio::test]
async fn fail_stop_out_of_loop_reported_once() {
    let (r, _) = synced().await;
    let latch = Arc::clone(&r.client.fail_stop);
    std::thread::spawn(move || {
        assert!(latch.trip_cause(FailStopCause::new(FailStopSource::Storage, "wal sync")));
        latch.trip("a later trip");
    })
    .join()
    .unwrap();
    r.stopped_itself_once(FailStopSource::Storage, "wal sync").await;
}

/// A header step the store refuses.
#[tokio::test]
async fn fail_stop_storage_reported_once() {
    let (r, a) = synced().await;
    let store = r.client.storage.lock().await.spv_store();
    store
        .run(|s| {
            s.refuse_writes();
            Ok(())
        })
        .await
        .unwrap();
    let b = r.peer.mine(a[2], 1, 1, &r.script, &[]);
    r.peer.serve(b[0]);
    r.peer.announce(3).await;
    r.stopped_itself_once(FailStopSource::Storage, "a test's write failure").await;
}

/// A client with no peers and nothing to write, whose store takes no more writes: only the
/// storage's background sync finds out.
#[tokio::test]
async fn fail_stop_background_sync_reported_once() {
    let r = ClientRig::new().await;
    r.client.run().await.unwrap();
    let store = r.client.storage.lock().await.spv_store();
    store
        .run(|s| {
            s.refuse_writes();
            Ok(())
        })
        .await
        .unwrap();
    r.stopped_itself_once(FailStopSource::Storage, "SPV store sync failed: ").await;
}

/// dash-chain's own report of a failed read.
#[tokio::test]
async fn fail_stop_read_failed_first_is_storage() {
    let (r, _) = synced().await;
    FailStop::read_failed(&*r.client.fail_stop, "a header read");
    r.stopped_itself_once(FailStopSource::Storage, "a header read").await;
}

#[tokio::test]
async fn fail_stop_chain_reported_once() {
    let (r, _) = synced().await;
    let e = SpvError::from(SyncError::InvalidState("no activation".into()));
    r.client.fail_stop.trip_error("a header step", &e, FailStopSource::Chain);
    r.stopped_itself_once(FailStopSource::Chain, "a header step: ").await;
}

/// The anchor lowered under masternode sync ends the run and trips nothing: it goes to
/// `on_error`, and the client runs again.
#[tokio::test]
async fn a_lowered_anchor_goes_to_on_error_and_the_client_runs_again() {
    let (r, _) = synced().await;
    ended(r.client.sync_loop.lock().await.as_ref().expect("running")).send_replace(Some((20, 10)));
    tokio::time::timeout(Duration::from_secs(60), async {
        while r.client.sync_loop.lock().await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client stops itself");
    let lowered = SpvError::from(SyncError::AnchorLowered {
        from_height: 20,
        to_height: 10,
    });
    assert_eq!(*r.errors.0.lock(), [lowered.to_string()]);
    assert!(r.errors.1.lock().is_empty() && !r.client.fail_stop.is_tripped());
    r.client.run().await.unwrap();
    assert!(r.client.is_running());
    r.client.try_stop().await.unwrap();
}

/// The filters manager's trip while the client stops: its rewind, held in the wallet until the
/// client's loop has ended, is refused. The stop returns it once it has drained the storage, which
/// waits here for a job of the test's, and no handler hears of it until the next `run`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fail_stop_during_a_stop_is_returned_and_the_next_run_reports_it() {
    let mut r = ClientRig::new().await;
    let (a, _) = stopped_on_a(&mut r).await;
    let (refusing, refuse) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    {
        let mut wallet = r.wallet.write().await;
        wallet.apply_chain_lock(lock_at_8(&a));
        let (refusing, refuse) = (Arc::clone(&refusing), Arc::clone(&refuse));
        wallet.refusing(Box::new(move || {
            refusing.store(true, Ordering::SeqCst);
            tokio::task::block_in_place(|| {
                while !refuse.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
        }));
    }
    run_then_connect(&mut r).await;
    until(|| refusing.load(Ordering::SeqCst)).await;
    let ended = ended(r.client.sync_loop.lock().await.as_ref().expect("running"));
    let store = r.client.storage.lock().await.spv_store();
    let client = r.client.clone();
    let stop = tokio::spawn(async move { client.try_stop().await });
    until(|| ended.receiver_count() == 0).await;
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let job = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .run(move |_| {
                    let _ = started.send(());
                    let _ = held.recv();
                    Ok(())
                })
                .await
        })
    };
    running.await.unwrap();
    refuse.store(true, Ordering::SeqCst);
    until(|| store.is_closed()).await;
    release.send(()).unwrap();
    job.await.unwrap().unwrap();
    let cause = unreported(&r, &stop.await.unwrap());
    assert!(cause.message.contains("the wallets refused the reorg to 5"), "{cause}");
    assert!(!r.client.is_running());
    r.client.try_stop().await.unwrap();
    r.runs_fail_reported_once(cause).await;
}

/// A stop that takes the loop once the loop has reported the fail-stop returns nothing.
#[tokio::test]
async fn a_stop_after_a_reported_fail_stop_succeeds() {
    let (r, _) = synced().await;
    let mut sync_loop = r.client.sync_loop.lock().await;
    r.client.fail_stop.trip("a trip while running");
    until(|| !r.errors.1.lock().is_empty()).await;
    let running = sync_loop.take().expect("the client's own stop waits for the lock");
    r.client.stop_locked(running).await.unwrap();
    drop(sync_loop);
    r.runs_fail_reported_once(r.client.fail_stop.cause().unwrap()).await;
}

/// `clear_storage` whose own stop meets a fail-stop clears nothing; the next one clears.
#[tokio::test]
async fn clear_storage_fails_once_for_a_fail_stop_in_its_stop() {
    let (r, _) = synced().await;
    let trip = trip_in_the_stop(&r.client.fail_stop);
    let cause = unreported(&r, &r.client.clear_storage().await);
    drop(trip);
    assert_eq!(cause.message, "a trip in the stop");
    assert!(r.client.header_at(3).await.unwrap().is_some(), "nothing cleared");
    r.client.clear_storage().await.unwrap();
    assert!(r.client.header_at(3).await.unwrap().is_none(), "cleared");
}

/// A `run` that first stops a loop that failed: a fail-stop in that stop fails the run, which
/// reports it.
#[tokio::test]
async fn a_fail_stop_while_run_stops_a_failed_loop_fails_the_run_and_is_reported() {
    let (r, _) = synced().await;
    let mut sync_loop = r.client.sync_loop.lock().await;
    ended(sync_loop.as_ref().expect("running")).send_replace(Some((20, 10)));
    until(|| !r.errors.0.lock().is_empty()).await;
    let trip = trip_in_the_stop(&r.client.fail_stop);
    let out = r.client.run_locked(&mut sync_loop).await;
    drop(trip);
    let cause = r.client.fail_stop.cause().expect("tripped");
    assert!(matches!(&out, Err(SpvError::FailStopped(c)) if *c == cause), "{out:?}");
    assert!(sync_loop.is_none(), "nothing started");
    assert_eq!(*r.errors.1.lock(), [cause]);
    assert_eq!(r.errors.0.lock().len(), 1, "{:?}", r.errors.0.lock());
}

/// A stop that waits for a failed loop's own stop doesn't keep a later loop from ending, which
/// another stop waits for while it holds the lock the first one needs (BL-1430).
#[tokio::test]
async fn two_stops_and_two_failed_loops_do_not_wait_for_each_other() {
    let (r, _) = synced().await;
    let fail = |sync_loop: &Option<SyncLoop>| {
        ended(sync_loop.as_ref().expect("running")).send_replace(Some((20, 10)));
    };
    let mut sync_loop = r.client.sync_loop.lock().await;
    fail(&sync_loop);
    until(|| r.errors.0.lock().len() == 1).await;
    r.client.run_locked(&mut sync_loop).await.unwrap();

    let client = r.client.clone();
    let mut first = tokio::spawn(async move { client.detached_tasks.wait().await });
    let waits = tokio::time::timeout(Duration::from_millis(200), &mut first).await;
    assert!(waits.is_err(), "the first loop's own stop waits for the lock");

    fail(&sync_loop);
    until(|| r.errors.0.lock().len() == 2).await;
    let second = r.client.stop_current(&mut sync_loop);
    tokio::time::timeout(Duration::from_secs(30), second)
        .await
        .expect("the second loop ends")
        .unwrap();
    drop(sync_loop);
    tokio::time::timeout(Duration::from_secs(30), first).await.expect("no stop is left").unwrap();
}
