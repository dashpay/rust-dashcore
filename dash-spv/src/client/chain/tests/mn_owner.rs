//! The masternode owner on a testnet host (SB15 §2.4): one pin per input, the generation check,
//! and `Retired` reads.

use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;

use dash_kv::ErrorKind;
use dash_mnlist::{
    CaptureRig, MasternodeListEngine, MnChange, MnReject, MnRequest, Reply, RequestKey,
};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::mn_open::testnet_host_at;
use super::*;
use crate::client::chain::mn_owner::{spawn_mn_owner, MnInput, MnOwner, MnPayload, Probe};
use crate::client::mn_status::MnCommand;
use crate::client::quorum_lookup::{QuorumLookupEngine as _, QuorumQuery};
use crate::error::{SpvError, StorageError};
use crate::storage::damage_tests::{damage_at, At};
use crate::storage::integrity_tests::{assert_clean, version};
use crate::storage::store::schema::{LOCATORS, MN_QUORUMS};
use crate::storage::store::Subscriber;
use crate::storage::{DiskStorageManager, StorageManager as _};

/// The capture's block the hosts reach.
pub(super) const TIP: u32 = 1_574_496;
/// Long enough for any input; reached only when one never completes.
pub(super) const DEADLINE: Duration = Duration::from_secs(60);

/// The owner on `host`, its status at `Established`.
pub(super) fn spawn<H: StoreHandle>(h: &H, host: &SpvChainHost, setup: &ChainHostSetup) -> MnOwner {
    spawn_mn_owner(
        h.clone(),
        host,
        Arc::clone(&setup.llmq),
        Arc::clone(&setup.fail),
        Phase::Established,
    )
}

/// Waits until the owner's status reaches `gen`.
pub(super) async fn at_gen(owner: &MnOwner, gen: u64) {
    timeout(DEADLINE, owner.handle.status.clone().wait_for(|s| s.gen >= gen))
        .await
        .expect("the owner publishes")
        .expect("the owner runs");
}

/// Reads the owner's engine between two inputs.
pub(super) async fn read<T: Send + 'static>(
    owner: &MnOwner,
    read: impl FnOnce(&MasternodeListEngine) -> T + Send + 'static,
) -> T {
    let (tx, rx) = oneshot::channel();
    owner
        .inputs
        .send(MnInput::Read(Box::new(move |e| {
            let _ = tx.send(read(e));
        })))
        .await
        .expect("the owner runs");
    rx.await.expect("the owner read it")
}

/// Applies `payload` as one owner input.
pub(super) async fn apply(
    owner: &MnOwner,
    payload: MnPayload,
) -> (Result<MnChange, MnReject>, u64) {
    let (reply, answer) = oneshot::channel();
    owner
        .inputs
        .send(MnInput::Payload {
            payload,
            reply,
        })
        .await
        .expect("the owner runs");
    answer.await.expect("a reply")
}

/// Core's reply to `request`, as an owner payload.
pub(super) fn payload(oracle: &CaptureRig, request: &MnRequest) -> Option<MnPayload> {
    Some(match oracle.reply(request)? {
        Reply::Diff(d) => MnPayload::Diff(Box::new(d)),
        Reply::QrInfo(q) => MnPayload::QrInfo(Box::new(q)),
    })
}

/// A rig whose captured chain reaches the capture's last header: it answers requests only.
pub(super) fn oracle() -> CaptureRig {
    let mut rig = CaptureRig::testnet(TIP);
    let top = rig.chain.captured_tip();
    rig.chain.set_tip(top);
    rig
}

/// Core's `qrinfo` for the cycle at `height`.
fn qrinfo(oracle: &CaptureRig, height: u32) -> MnPayload {
    let request = MnRequest::QrInfo {
        request: oracle.chain.hash(height),
        request_height: height,
        bases: Vec::new(),
    };
    payload(oracle, &request).expect("captured")
}

/// Core's Platform quorum based at 1_574_400, looked up at [`TIP`].
fn platform_query(oracle: &CaptureRig) -> QuorumQuery {
    let llmq_type = oracle.config.params().consensus.llmq_type_platform;
    QuorumQuery {
        llmq_type,
        quorum_hash: oracle.quorum(llmq_type, 1_574_400).expect("Core lists it").0,
        height: TIP,
    }
}

/// A Candidate testnet host at [`TIP`] and an owner whose engine holds generation 1's lists.
async fn candidate_with_lists(
    h: &Mem,
    oracle: &CaptureRig,
) -> (SpvChainHost, ChainHostSetup, MnOwner) {
    let (host, setup) = testnet_host_at(h, TIP, true).await;
    assert_eq!(meta(h).anchor_state, AnchorState::Candidate);
    let owner = spawn(h, &host, &setup);
    let (change, _) = apply(&owner, qrinfo(oracle, TIP)).await;
    assert!(!change.expect("Core's qrinfo").targets.is_empty());
    assert!(read(&owner, |e| e.latest_masternode_list().is_some()).await);
    assert_eq!(*owner.probe.opened.lock(), vec![ChainGen(1)]);
    (host, setup, owner)
}

/// An input pinned at generation 2 that reaches an engine opened at generation 1 discards that
/// engine and opens one from the store on generation 2 before any engine call: the input
/// completes, and the engine it ran on holds nothing generation 1's engine held.
#[tokio::test]
async fn an_input_on_a_newer_generation_opens_the_engine_again() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup, owner) = candidate_with_lists(&h, &oracle).await;
    let out = host.handle().replace(pack_anchor(&setup.packs[0])).await;
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    let before = owner.handle.status.borrow().gen;

    let (_, gen) = timeout(DEADLINE, owner.handle.resolve(platform_query(&oracle), false))
        .await
        .expect("the input completes on generation 2")
        .expect("the owner runs");
    assert_eq!(*owner.probe.opened.lock(), vec![ChainGen(1), ChainGen(2)]);
    assert!(gen > before, "the engine was replaced");
    let held = read(&owner, |e| e.latest_masternode_list().map(|l| l.height)).await;
    assert_eq!(held, None, "generation 2's engine holds none of generation 1's lists");
    assert!(!setup.fail.is_tripped());
    assert!(!owner.handle.status.borrow().stopped);
}

/// A read that answers `Retired` in the middle of an input runs the input again on the next
/// generation's first publication: the reply comes from the engine opened there, and nothing
/// trips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_read_runs_the_input_again_on_the_next_generation() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup, owner) = candidate_with_lists(&h, &oracle).await;
    let guard = Arc::clone(&host.source().borrow().guard);
    let (handle, anchor) = (host.handle(), pack_anchor(&setup.packs[0]));
    let (replaced, replacing) = oneshot::channel();
    host.pinned().expect("live").on_read(move || {
        let rt = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let _ = replaced.send(rt.block_on(handle.replace(anchor)));
        });
        while !guard.retiring() {
            std::thread::yield_now();
        }
    });

    let (_, gen) = timeout(DEADLINE, owner.handle.resolve(platform_query(&oracle), false))
        .await
        .expect("the input completes on generation 2")
        .expect("the owner runs");
    let out = replacing.await.expect("the replacement ran");
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    assert_eq!(*owner.probe.opened.lock(), vec![ChainGen(1), ChainGen(2)]);
    assert_eq!(gen, owner.handle.status.borrow().gen);
    assert!(read(&owner, |e| e.latest_masternode_list().is_none()).await);
    assert!(!setup.fail.is_tripped(), "a retired read trips nothing");
    assert!(!owner.handle.status.borrow().stopped);
}

/// A failed request not outstanding changes nothing. A `Stop` acks, publishes `stopped` and ends
/// the task cleanly, and a command after it is answered at once.
#[tokio::test]
async fn a_stop_ends_the_owner_and_later_commands_answer_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (_host, setup, owner) = candidate_with_lists(&h, &oracle).await;
    let before = owner.handle.status.borrow().gen;
    let key = RequestKey::MnListDiff(BlockHash::from([7; 32]));
    let (change, gen) = apply(&owner, MnPayload::Failed(key)).await;
    assert!(change.expect("a failure applies").targets.is_empty());
    assert_eq!(gen, before, "a key not outstanding moves nothing");

    let (ack, acked) = oneshot::channel();
    owner.handle.cmd.send(MnCommand::Stop(ack)).await.expect("the owner runs");
    acked.await.expect("acked");
    assert!(owner.handle.status.borrow().stopped);
    owner.task.await.unwrap().expect("a clean stop");
    assert_eq!(owner.handle.resolve(platform_query(&oracle), false).await, None);
    assert!(!setup.fail.is_tripped());
}

/// A `Stop` sent as the owner ends by itself, here on the chain's stop, still hears of the end,
/// though the owner's other handles keep the command channel open.
#[tokio::test]
async fn a_stop_sent_as_the_owner_ends_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, setup) = testnet_host_at(&h, TIP, true).await;
    let owner = spawn(&h, &host, &setup);
    let cmd = owner.handle.cmd.clone();
    let slot = cmd.clone().reserve_owned().await.expect("the owner runs");
    host.stop_task();
    owner.task.await.unwrap().expect("a clean stop");
    let (ack, acked) = oneshot::channel();
    slot.send(MnCommand::Stop(ack));
    let out = timeout(DEADLINE, reply_or_closed(&cmd, acked)).await.expect("answered");
    assert_eq!(out, None, "no owner ran it");
    assert!(!setup.fail.is_tripped());
}

/// A reply sent just before the queue closed is the answer, though its caller first finds none and
/// then the queue closed.
#[tokio::test]
async fn a_reply_sent_before_the_queue_closed_is_read() {
    let (cmd, queue) = tokio::sync::mpsc::channel::<()>(1);
    let mut queue = Some(queue);
    let reply = std::future::poll_fn(move |_| match queue.take() {
        Some(_closes) => Poll::Pending,
        None => Poll::Ready(7),
    });
    assert_eq!(timeout(DEADLINE, reply_or_closed(&cmd, reply)).await, Ok(Some(7)));
}

fn counts(owner: &MnOwner) -> (usize, usize) {
    probed(&owner.probe)
}

fn probed(p: &Probe) -> (usize, usize) {
    (p.takes.load(Ordering::SeqCst), p.commits.load(Ordering::SeqCst))
}

/// While the anchor is a Candidate no input takes the engine's writes, and nothing is
/// committed.
#[tokio::test]
async fn nothing_is_committed_before_the_anchor_is_established() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (_host, _setup, owner) = candidate_with_lists(&h, &oracle()).await;
    assert_eq!(counts(&owner), (0, 0));
    assert_eq!(h.locator(Subscriber::Masternodes).unwrap(), None);
}

/// On an Established anchor the open's retention and each payload commit their writes, and
/// the rows reload to the owner's engine; an input that changes nothing commits nothing.
#[tokio::test]
async fn each_input_commits_its_writes_and_an_unchanged_input_commits_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    at_gen(&owner, 1).await;
    let tip = host.pinned().expect("live").snap.tip.tip_hash;
    assert_eq!(h.locator(Subscriber::Masternodes).unwrap(), Some((*tip.as_bytes(), TIP)));
    assert_eq!(counts(&owner).1, 1, "the open's retention");

    let (change, _) = apply(&owner, qrinfo(&oracle, TIP)).await;
    change.expect("Core's qrinfo");
    let (takes, commits) = counts(&owner);
    assert_eq!(commits, 2, "the payload's rows");

    let (reply, answer) = oneshot::channel();
    let cl = oracle.chainlock(1_574_400).expect("captured");
    owner
        .handle
        .cmd
        .send(MnCommand::ClearPendingChainLock {
            cl,
            reply,
        })
        .await
        .expect("the owner runs");
    let gen = owner.handle.status.borrow().gen;
    assert_eq!(answer.await.expect("a reply"), (false, gen));
    assert_eq!(counts(&owner), (takes + 1, commits), "taken, and nothing to commit");

    let held = read(&owner, |e| e.latest_masternode_list().map(|l| (l.height, l.block_hash))).await;
    assert!(held.is_some());
    let view = PinnedMnChain::new(host.pinned().expect("live"), meta(&h).anchor.1);
    let (mut reloaded, how) = open_mn_engine(h.as_ref(), &view).unwrap();
    assert_eq!(how, MnOpened::Loaded);
    reloaded.tip_changed(&view, &setup.llmq).unwrap();
    assert_eq!(reloaded.latest_masternode_list().map(|l| (l.height, l.block_hash)), held);
    assert!(!setup.fail.is_tripped());
}

/// A failed commit trips the fail-stop, publishes `stopped`, drops the input's reply and ends
/// the task with a storage error; the engine's writes are never taken again.
#[tokio::test]
async fn a_failed_commit_stops_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    at_gen(&owner, 1).await;
    h.fail_next_write();
    let (reply, answer) = oneshot::channel();
    let input = MnInput::Payload {
        payload: qrinfo(&oracle, TIP),
        reply,
    };
    owner.inputs.send(input).await.expect("the owner runs");
    assert!(answer.await.is_err(), "no reply after a failed commit");
    let takes = counts(&owner).0;
    let probe = Arc::clone(&owner.probe);
    let ended = owner.task.await.unwrap();
    assert!(matches!(ended, Err(SpvError::Storage(_))), "{ended:?}");
    let cause = setup.fail.cause().expect("tripped");
    assert_eq!(cause.source, FailStopSource::Storage);
    assert!(cause.message.contains("masternode owner"), "{cause}");
    assert!(owner.handle.status.borrow().stopped);
    assert_eq!(owner.handle.resolve(platform_query(&oracle), false).await, None);
    assert_eq!(probed(&probe).0, takes, "the engine's writes are not taken again");
}

/// Stops `host` and `storage`, whose store is then closed.
async fn close(host: SpvChainHost, mut storage: DiskStorageManager) {
    host.stop_task();
    let mut source = host.source();
    let stopped = source.wait_for(|s| matches!(s.state, SourceState::Stopped));
    timeout(DEADLINE, stopped).await.expect("the task stops").expect("its last state");
    let _ = storage.try_stop().await;
}

/// The owner runs in no store job, so it marks the damage that stops it itself: a refused load
/// whose reset cannot be written stops the client once, and the next open clears (D52).
#[tokio::test]
async fn a_refused_load_whose_reset_fails_marks_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let config = ClientConfig::testnet().with_storage_path(dir.path());
    let storage = DiskStorageManager::new(&config).await.unwrap();
    let h = storage.store().clone();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    let (change, _) = apply(&owner, qrinfo(&oracle(), TIP)).await;
    change.expect("Core's qrinfo");
    owner.stop(&h).await.expect("a clean stop");
    drop(h);
    close(host, storage).await;
    damage_at(dir.path(), MN_QUORUMS, At::Value, |_, k| k[0] == b'Q');

    let storage = DiskStorageManager::new(&config).await.unwrap();
    let h = storage.store().clone();
    let host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
    h.store().refuse_writes();
    let ended = spawn(&h, &host, &setup).task.await.unwrap();
    assert!(matches!(ended, Err(SpvError::Storage(_))), "{ended:?}");
    assert_eq!(version(dir.path())["mismatch"], 0);
    drop(h);
    close(host, storage).await;

    drop(DiskStorageManager::new(&config).await.unwrap());
    assert_clean(&version(dir.path()), 1);
}

/// So does a masternode locator refused at the owner's commit.
#[tokio::test]
async fn a_locator_refused_at_a_commit_marks_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let config = ClientConfig::testnet().with_storage_path(dir.path());
    let storage = DiskStorageManager::new(&config).await.unwrap();
    let h = storage.store().clone();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    at_gen(&owner, 1).await;
    let takes = counts(&owner).0;
    let probe = Arc::clone(&owner.probe);
    h.store().fail_next_read_of(LOCATORS, ErrorKind::Corruption);
    h.store().interleave(Point::ReadAgain, |s| s.fail_next_read(ErrorKind::Corruption));
    let (reply, _answer) = oneshot::channel();
    let input = MnInput::Payload {
        payload: qrinfo(&oracle(), TIP),
        reply,
    };
    owner.inputs.send(input).await.expect("the owner runs");
    let ended = timeout(DEADLINE, owner.task).await.expect("the owner ends").unwrap();
    assert!(matches!(ended, Err(SpvError::Storage(StorageError::Corruption(_)))), "{ended:?}");
    assert_eq!(probed(&probe).0, takes + 1, "the commit's read was refused, not an earlier one");
    assert_eq!(version(dir.path())["mismatch"], 0);
}

/// Records, at the store's Durable barrier, whether the owner had published `stopped`.
fn at_barrier(h: &Mem, owner: &MnOwner) -> Arc<parking_lot::Mutex<Option<bool>>> {
    let seen = Arc::new(parking_lot::Mutex::new(None));
    let (at, status) = (Arc::clone(&seen), owner.handle.status.clone());
    h.interleave(Point::SyncWalChecked, move |_| *at.lock() = Some(status.borrow().stopped));
    seen
}

/// The stop drains the owner, its last input committed, before the Durable barrier makes that
/// commit durable.
#[tokio::test]
async fn the_stop_drains_the_owner_then_runs_the_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    let (change, _) = apply(&owner, qrinfo(&oracle, TIP)).await;
    change.expect("Core's qrinfo");
    assert!(h.has_buffered(), "the payload's commit is Buffered");
    let seen = at_barrier(&h, &owner);
    owner.stop(&h).await.expect("a clean stop");
    assert_eq!(*seen.lock(), Some(true), "the barrier ran after the owner stopped");
    assert!(!h.has_buffered(), "the barrier made it durable");
    assert!(!setup.fail.is_tripped());
}

/// A drain that fails is returned, and the barrier does not run, though the store would take
/// it.
#[tokio::test]
async fn a_failed_drain_is_returned_before_the_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    let (change, _) = apply(&owner, qrinfo(&oracle, TIP)).await;
    change.expect("Core's qrinfo");
    assert!(h.has_buffered(), "the payload's commit is Buffered");
    let fault = SpvError::Storage(StorageError::ReadFailed("a test fault".into()));
    owner.inputs.send(MnInput::Fault(fault)).await.expect("the owner runs");
    let seen = at_barrier(&h, &owner);
    let stopped = owner.stop(&h).await;
    assert!(matches!(stopped, Err(SpvError::Storage(_))), "{stopped:?}");
    assert_eq!(*seen.lock(), None, "no barrier after a failed drain");
    assert!(h.has_buffered(), "the Buffered commit is still not durable");
    assert!(setup.fail.is_tripped());
}

/// A read answering `Retired` while the source is still live at the pin's generation, with no
/// replacement to follow: the owner ends with a fault, so `stop()` returns.
#[tokio::test]
async fn a_retired_read_on_the_live_generation_ends_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    at_gen(&owner, 1).await;
    host.source().borrow().guard.retire();
    let answer = timeout(DEADLINE, owner.handle.resolve(platform_query(&oracle), false)).await;
    assert_eq!(answer.expect("the input ends"), None);
    let stopped = timeout(DEADLINE, owner.stop(&h)).await.expect("stop returns");
    assert!(matches!(stopped, Err(SpvError::Sync(_))), "{stopped:?}");
    assert!(setup.fail.reason().expect("tripped").contains("answered Retired"));
    assert!(matches!(host.source().borrow().state, SourceState::Live { .. }));
}

/// Stops the header task and waits until its stop parks between the retire and `Stopped`.
/// Sending on the returned sender, or dropping it, lets the stop publish `Stopped`. The park
/// hands its worker's queued tasks to another thread, so none waits on it.
pub(super) async fn park_stop(host: &SpvChainHost) -> std::sync::mpsc::Sender<()> {
    let (parked, at) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    host.subs.task.on_stop(move || {
        let _ = parked.send(());
        tokio::task::block_in_place(|| {
            let _ = wait.recv();
        });
    });
    host.stop_task();
    timeout(DEADLINE, at).await.expect("the stop parks").expect("the hook ran");
    assert!(matches!(host.source().borrow().state, SourceState::Live { .. }));
    release
}

/// BL-1138: an input read in a clean stop's gap, after the retire and before `Stopped`, answers
/// `Retired` while the source is still live at its generation. The owner ends with the stop,
/// and nothing trips. The owner is idle at the stop: its first input's reads are done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_read_in_a_clean_stop_ends_the_owner_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let oracle = oracle();
    let (host, setup) = testnet_host_at(&h, TIP, false).await;
    let owner = spawn(&h, &host, &setup);
    at_gen(&owner, 1).await;
    read(&owner, |_| ()).await;
    let release = park_stop(&host).await;
    let (reply, answer) = oneshot::channel();
    let input = MnInput::Payload {
        payload: qrinfo(&oracle, TIP),
        reply,
    };
    owner.inputs.send(input).await.expect("the owner runs");
    timeout(DEADLINE, async {
        while owner.inputs.capacity() < owner.inputs.max_capacity() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the owner takes the input");
    let _ = timeout(Duration::from_secs(2), async {
        while !owner.task.is_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    release.send(()).expect("the stop is parked");
    assert!(answer.await.is_err(), "the stop drops the input's reply");
    let ended = timeout(DEADLINE, owner.task).await.expect("the owner ends").unwrap();
    let tripped = setup.fail.reason();
    assert!(ended.is_ok() && tripped.is_none(), "{ended:?}, fail-stop {tripped:?}");
    assert!(owner.handle.status.borrow().stopped);
    assert!(matches!(host.source().borrow().state, SourceState::Stopped));
}
