//! BL-1146: a reorg between the open check's pin and the filters subscriber's `Start`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dash_chain::FailStop;
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::BlockHash;
use key_wallet_manager::WalletInterface as _;

use super::client_rig::ClientRig;
use crate::client::chain::sub::SubTable;
use crate::client::chain::SpvChainHost;
use crate::client::chain_mode::ChainMode;

const WAIT: Duration = Duration::from_secs(60);

/// A client synced to A10, its wallet paid in A7 and committed at A10 with A's locator, then
/// stopped; the peer now serves B6…B13, forking A at 5 with more work. Returns A and B.
pub(super) async fn stopped_on_a(r: &mut ClientRig) -> (Vec<BlockHash>, Vec<BlockHash>) {
    let a = r.peer.mine(r.genesis, 10, 1, &r.script, &[6]);
    r.peer.serve(a[9]);
    r.run(10).await;
    r.synced_to(10, a[9]).await;
    r.client.stop().await;
    let b = r.peer.mine(a[4], 8, 2, &r.script, &[]);
    r.peer.serve(b[7]);
    (a, b)
}

/// The running client's chain subscribers and host.
async fn running(r: &ClientRig) -> (Arc<SubTable>, Arc<SpvChainHost>) {
    let sync_loop = r.client.sync_loop.lock().await;
    match &sync_loop.as_ref().expect("running").chain {
        ChainMode::Chain(run) => (Arc::clone(&run.host.subs), Arc::clone(&run.host)),
        ChainMode::Headers(_) => panic!("a running client follows the chain"),
    }
}

/// Waits until `f` holds.
pub(super) async fn until(mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < WAIT, "within the test's bound");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The client runs again with the open check's first wallet read paused, after the check took
/// its pin, until the chain the host publishes ends at `tip` with the peer connected at `best`;
/// the subscribers start only after the check returns. Returns the store's tip height when the
/// read began.
async fn run_with_the_open_check_paused(
    r: &mut ClientRig,
    tip: BlockHash,
    best: u32,
) -> Option<u32> {
    let store = r.client.storage.lock().await.spv_store();
    let first = Arc::new(parking_lot::Mutex::new(None));
    let release = Arc::new(AtomicBool::new(false));
    let paused = AtomicBool::new(false);
    {
        let (first, release) = (Arc::clone(&first), Arc::clone(&release));
        *r.client.open_check.repinned.lock() = Some(Arc::new(move || {
            if paused.swap(true, Ordering::SeqCst) {
                return;
            }
            *first.lock() = Some(store.store().view().active.hi);
            tokio::task::block_in_place(|| {
                let start = Instant::now();
                while !release.load(Ordering::SeqCst) {
                    assert!(start.elapsed() < WAIT, "released");
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }));
    }
    r.client.run().await.unwrap();
    until(|| first.lock().is_some()).await;
    let (subs, host) = running(r).await;
    assert!(!subs.started().0, "the subscribers wait for the open check");
    r.connect(best).await;
    let published = dash_primitives::BlockHash::from(tip.to_byte_array());
    until(|| host.pinned().is_some_and(|pin| pin.snap.tip.tip_hash == published)).await;
    release.store(true, Ordering::SeqCst);
    until(|| subs.started().0).await;
    let at = first.lock().expect("read");
    at
}

/// A ChainLock on A8.
pub(super) fn lock_at_8(a: &[BlockHash]) -> ChainLock {
    ChainLock {
        block_height: 8,
        block_hash: a[7],
        signature: dashcore::bls_sig_utils::BLSSignature::from([0; 96]),
    }
}

/// The client runs again, its subscribers started, and then connects to the peer serving B.
pub(super) async fn run_then_connect(r: &mut ClientRig) {
    r.client.run().await.unwrap();
    let (subs, _) = running(r).await;
    until(|| subs.started().0).await;
    r.connect(13).await;
}

/// (A) The open check runs on the pin at A10, where the wallet's locator is on the chain, and
/// B13 is stored before the filters subscriber's `Start`. The wallet, whose A7 payment left the
/// chain, is wanted rewound to the fork at 5, by the open check or a notice after it, before the
/// scan commits it on B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorg_before_the_filters_start_rewinds_the_wallet_before_the_scan_commits_it() {
    let mut r = ClientRig::new().await;
    let (_, b) = stopped_on_a(&mut r).await;
    assert_eq!(run_with_the_open_check_paused(&mut r, b[7], 13).await, Some(10));
    let book = r.when(|b| b.commits.len() > 1).await;
    let rewinds = [&book.truncates[..], &book.open_rewinds[..]].concat();
    assert_eq!((rewinds, book.commits[1..].to_vec()), (vec![5], vec![(13, Some(b[7]))]));
    r.synced_to(13, b[7]).await;
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// (A) with the filters paused: no batch commits the wallet on B. The `Start` is the first notice
/// in the open check's generation, and the wallet, whose locator left the chain below its
/// checkpoint, is owed its fork there: one truncate at 5, before any commit on B. The next
/// block, B14, keeps the filters and owes it nothing again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_start_pays_the_window_debt_before_any_commit_on_the_new_branch() {
    let mut r = ClientRig::new().await;
    let (_, b) = stopped_on_a(&mut r).await;
    r.peer.chains.lock().hold_filters = true;
    assert_eq!(run_with_the_open_check_paused(&mut r, b[7], 13).await, Some(10));
    r.peer.wait_held().await;
    let book = r.when(|b| !b.truncates.is_empty()).await;
    assert_eq!((book.truncates, book.commits.len()), (vec![5], 1));
    let b14 = r.peer.mine(b[7], 1, 3, &r.script, &[]);
    r.peer.serve(b14[0]);
    r.peer.announce(13).await;
    r.peer.release();
    let book = r.synced_to(14, b14[0]).await;
    assert_eq!((book.truncates, book.open_rewinds), (vec![5], vec![]));
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// (i) A reopen: the client that synced through (A)'s window to B13 stops, and the peer now
/// serves C9…C15, forking B at 8 with more work. The client runs again with the open check paused
/// until C15 is published: the open records its own run's generation, not the last run's, and the
/// wallet, committed at B13, is owed its fork at 8 before the scan commits it on C.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reopen_records_its_own_generation_and_owes_the_wallet_its_fork() {
    let mut r = ClientRig::new().await;
    let (_, b) = stopped_on_a(&mut r).await;
    assert_eq!(run_with_the_open_check_paused(&mut r, b[7], 13).await, Some(10));
    r.synced_to(13, b[7]).await;
    let last = r.client.open_check.placed.lock().expect("the last open's generation");
    r.client.stop().await;
    let c = r.peer.mine(b[2], 7, 3, &r.script, &[]);
    r.peer.serve(c[6]);
    let seen = r.book.borrow().clone();
    assert_eq!(run_with_the_open_check_paused(&mut r, c[6], 15).await, Some(13));
    let (_, host) = running(&r).await;
    let placed = *r.client.open_check.placed.lock();
    assert_eq!(placed, host.pinned().map(|pin| pin.gen), "this open's generation");
    assert_ne!(placed, Some(last), "not the last open's");
    let book = r.when(|b| b.commits.len() > seen.commits.len()).await;
    let truncates = &book.truncates[seen.truncates.len()..];
    let rewinds = [truncates, &book.open_rewinds[seen.open_rewinds.len()..]].concat();
    let commits = book.commits[seen.commits.len()..].to_vec();
    assert_eq!((rewinds, commits), (vec![8], vec![(15, Some(c[6]))]));
    r.synced_to(15, c[6]).await;
    assert!(!r.client.fail_stop.is_tripped());
    r.client.stop().await;
}

/// The control: with the subscribers started before B is stored, the reorg reaches the wallet as
/// a `Reorg` notice and one truncate at the fork, 5; under a ChainLock floor at 8 the truncate is
/// refused and the fail-stop trips.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorg_after_the_filters_start_rewinds_the_wallet_or_trips_under_its_floor() {
    for floor in [false, true] {
        let mut r = ClientRig::new().await;
        let (a, b) = stopped_on_a(&mut r).await;
        if floor {
            r.wallet.write().await.apply_chain_lock(lock_at_8(&a));
        }
        run_then_connect(&mut r).await;
        let book = r.when(|b| !b.truncates.is_empty()).await;
        assert_eq!(book.truncates, [5], "floor {floor}");
        assert!(book.open_rewinds.is_empty(), "floor {floor}");
        if floor {
            until(|| r.client.fail_stop.is_tripped()).await;
        } else {
            r.synced_to(13, b[7]).await;
            assert!(!r.client.fail_stop.is_tripped());
        }
        r.client.stop().await;
    }
}
