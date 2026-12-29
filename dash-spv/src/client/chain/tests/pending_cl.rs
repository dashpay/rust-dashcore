//! A7: pending ChainLocks through the owner, step 7, and the store.

use super::crash_at::CrashPoint;
use super::initial_sync::{diff, host_at, low, send, testnet};
use super::locks::cl_manager;
use super::mn_owner::{apply, at_gen, oracle};
use super::pump::peer;
use super::sub::bound;
use super::*;
use crate::bridge::messages::clsig_from_base;
use crate::client::chain::driver::MnProbe;
use crate::client::chain::mn_owner::{spawn_mn_owner, MnOwner};
use crate::client::mn_status::MnCommand;
use crate::network::InboundMessage;
use crate::network::NetworkManager;
use crate::network::PeerRef;
use crate::storage::PersistentMetadataStorage;
use crate::sync::{
    ChainLockManager, ClOwner, ManagerIdentifier, SyncEvent, SyncManager, SyncManagerTaskContext,
    TaskEnds,
};
use crate::test_utils::MockNetworkManager;
use dash_evo::locks::LockReject;
use dash_kv::{Commit, KvRead};
use dash_mnlist::{CaptureRig, LockOutcome, VerifiedChainLock};
use dash_p2p_core::ClSig;
use dashcore::network::message::NetworkMessage;
use std::sync::atomic::Ordering;

const SET: u32 = 1_574_508;
const CL: u32 = SET + 8;
const HEAD: u32 = CL + 4;
type Manager = ChainLockManager<PersistentMetadataStorage>;

struct Pending<H: StoreHandle> {
    h: H,
    host: SpvChainHost,
    owner: MnOwner,
    manager: Manager,
    probe: Arc<MnProbe>,
    lock: ClSig,
}

fn origin() -> PeerRef {
    peer(1)
}

impl<H: StoreHandle> Pending<H> {
    async fn start(h: H, seam: Option<u32>, invalid: bool) -> Self {
        Self::start_at(h, seam, invalid, SET - 1).await
    }

    async fn start_at(h: H, seam: Option<u32>, invalid: bool, start: u32) -> Self {
        let (host, mut setup, _) = host_at(&h, vec![low()], start, false).await;
        let mut rig = CaptureRig::testnet(start);
        rig.engine.tip_changed(&rig.chain, &rig.config).unwrap();
        h.store().commit_mn(rig.engine.take_dirty(), Commit::Buffered).unwrap();
        if let Some(height) = seam {
            setup.llmq = Arc::new((*setup.llmq).clone().with_bls_unsupported_below(height));
        }
        let mut lock = clsig_from_base(&rig.chainlock(CL).unwrap()).unwrap();
        if invalid {
            lock.signature = clsig_from_base(&rig.chainlock(CL - 1).unwrap()).unwrap().signature;
        }
        Self::attach(h, host, setup, crate::bridge::messages::clsig_to_base(&lock).unwrap()).await
    }

    async fn attach(h: H, host: SpvChainHost, setup: ChainHostSetup, lock: ClSig) -> Self {
        let owner = spawn_mn_owner(h.clone(), &host, setup.llmq, setup.fail, Phase::Established);
        host.start_subscribers().await.unwrap();
        at_gen(&owner, 1).await;
        let probe = Arc::new(MnProbe::default());
        let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
        let seam =
            ClOwner::new(OwnerSeam::new(&owner.handle, Arc::clone(&probe)), host.handle(), net);
        let manager = cl_manager(LockSeam::Owner(Box::new(seam))).await;
        Self {
            h,
            host,
            owner,
            manager,
            probe,
            lock,
        }
    }

    async fn hold(&mut self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.owner
            .handle
            .cmd
            .send(MnCommand::VerifyChainLock {
                cl: self.lock.clone(),
                peer: Some(origin()),
                reply: tx,
            })
            .await
            .unwrap();
        let (r, gen, marked) = rx.await.unwrap();
        assert_eq!(r, Err(LockOutcome::Pending));
        self.manager
            .on_chainlock(&clsig_from_base(&self.lock).unwrap(), Some(origin()), r, gen, marked)
            .await
            .unwrap();
        assert!(self.mark());
    }

    fn mark(&self) -> bool {
        self.h
            .store()
            .mn_read()
            .get(Subscriber::MN_CFS.snapshots, b"Mpending_cl")
            .unwrap()
            .is_some()
    }

    async fn tip(&self, to: u32) {
        let from = self.host.pinned().unwrap().snap.tip.tip_height + 1;
        send(&self.host, from, to).await;
        let seq = self.host.pinned().unwrap().snap.tip_seq;
        bound(self.owner.handle.status.clone().wait_for(|s| s.tip_seq == seq)).await.unwrap();
    }

    async fn checked(&mut self) -> PendingVerified {
        bound(self.owner.pending.recv()).await.expect("a ready lock")
    }

    async fn unavailable(&mut self, peer: Option<PeerRef>) {
        let checked = self.checked().await;
        assert_eq!(checked.cl, self.lock);
        assert_eq!(checked.peer, peer);
        assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::QuorumUnavailable)));
        let gen = checked.gen;
        self.manager.pending_verified(checked).await.unwrap();
        let retry =
            self.manager.owner().unwrap().retry.as_ref().map(|(_, r)| (r.peer.clone(), r.g_lock));
        assert_eq!(retry, peer.map(|p| (p, gen)));
        assert!(self.mark());
    }

    async fn list(&self) {
        assert!(apply(&self.owner, diff(&oracle(), SET)).await.0.is_ok());
    }

    async fn reopen(self, seam: Option<u32>) -> Self {
        self.owner.stop(&self.h).await.unwrap();
        drop(self.manager);
        drop(self.host);
        let mut setup = testnet(vec![low()], false);
        if let Some(height) = seam {
            setup.llmq = Arc::new((*setup.llmq).clone().with_bls_unsupported_below(height));
        }
        let host = SpvChainHost::open_on(self.h.clone(), setup.clone()).await.unwrap();
        Self::attach(self.h, host, setup, self.lock).await
    }

    async fn finish(&mut self, peer: Option<PeerRef>, floor: bool) {
        let checked = self.checked().await;
        assert_eq!(checked.peer, peer);
        assert_eq!(checked.cl, self.lock);
        assert!(checked.outcome.is_ok());
        let event = self.manager.pending_verified(checked).await.unwrap();
        assert!(matches!(event, SyncEvent::ChainLockReceived {validated,..} if validated == floor));
        assert_eq!(*self.probe.step7.lock(), [(CL, peer)]);
        assert!(!self.mark());
    }
}

pub(super) async fn child(h: SpvStore, point: CrashPoint) {
    let invalid =
        std::env::var(super::initial_sync_crash::INVALID_PENDING_CL).as_deref() == Ok("1");
    let mut rig = Pending::start(h, None, invalid).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    assert_eq!(point, CrashPoint::PendingClAfterStep7);
    rig.list().await;
    rig.tip(HEAD + 1).await;
    rig.finish(Some(origin()), true).await;
}
#[tokio::test(start_paused = true)]
async fn a_restored_lock_above_the_tip_is_applied_with_no_peer_once_headers_reach_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.manager.restore_chainlock(&clsig_from_base(&rig.lock).unwrap()).await.unwrap();
    assert!(rig.mark());
    assert!(rig.probe.step7.lock().is_empty());
    rig.tip(SET).await;
    rig.unavailable(None).await;
    rig.list().await;
    rig.tip(HEAD).await;
    rig.finish(None, true).await;
    assert!(rig.probe.reports.lock().is_empty());
}

#[tokio::test(start_paused = true)]
async fn pending_chainlock_is_verified_again() {
    for invalid in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut rig = Pending::start(mem(&dir), None, invalid).await;
        rig.hold().await;
        rig.tip(HEAD).await;
        rig.unavailable(Some(origin())).await;
        rig.list().await;
        rig.tip(HEAD + 1).await;
        if invalid {
            let checked = rig.checked().await;
            assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::InvalidSignature)));
            rig.manager.pending_verified(checked).await.unwrap();
            assert!(!rig.mark());
            assert!(rig.probe.step7.lock().is_empty());
            assert_eq!(
                *rig.probe.reports.lock(),
                [(
                    origin(),
                    Reported {
                        weight: 10,
                        penalized: false
                    }
                )]
            );
        } else {
            rig.finish(Some(origin()), true).await;
            assert!(rig.probe.reports.lock().is_empty());
        }
    }
}

/// The owner's answer to `cl` from `from`, taken by the manager: whether the engine took it as
/// its mark.
async fn deliver<H: StoreHandle>(rig: &mut Pending<H>, cl: &ClSig, from: PeerRef) -> bool {
    let (reply, answer) = tokio::sync::oneshot::channel();
    rig.owner
        .handle
        .cmd
        .send(MnCommand::VerifyChainLock {
            cl: cl.clone(),
            peer: Some(from.clone()),
            reply,
        })
        .await
        .unwrap();
    let (r, gen, marked) = answer.await.unwrap();
    assert_eq!(r, Err(LockOutcome::Pending));
    let lock = clsig_from_base(cl).unwrap();
    rig.manager.on_chainlock(&lock, Some(from), r, gen, marked).await.unwrap();
    marked
}

fn retry<H: StoreHandle>(rig: &Pending<H>) -> Option<(u32, PeerRef)> {
    let owner = rig.manager.owner().unwrap();
    owner.retry.as_ref().map(|(lock, r)| (lock.block_height, r.peer.clone()))
}

/// Review r2 R1: after a reopen the engine still keeps its stored mark, while the seam's starts
/// empty. A higher lock the owner answers `Pending` without taking it as the mark is admitted to
/// the retry set, and verifies once the tip and the lists reach it.
#[tokio::test(start_paused = true)]
async fn a_higher_lock_after_a_reopen_with_a_stored_mark_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start_at(mem(&dir), None, false, SET - 2).await;
    let [stored, higher] = [CL - 1, CL].map(|h| oracle().chainlock(h).unwrap());
    assert!(deliver(&mut rig, &stored, origin()).await);
    let mut rig = rig.reopen(None).await;
    assert!(rig.mark());
    assert!(!deliver(&mut rig, &higher, peer(2)).await, "the stored mark is lower");
    assert_eq!(retry(&rig), Some((CL, peer(2))));

    rig.tip(SET).await;
    let checked = rig.checked().await;
    assert_eq!((&checked.cl, &checked.peer), (&stored, &None));
    rig.manager.pending_verified(checked).await.unwrap();
    for height in [SET - 1, SET] {
        assert!(apply(&rig.owner, diff(&oracle(), height)).await.0.is_ok());
    }
    rig.manager.retry_locks().await.unwrap();
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(peer(2)))], "verified, with its own peer");
    assert_eq!(retry(&rig), None);
}

/// Review r2 R1: a retry entry whose check reads `Pending` once the mark below it verified is the
/// engine's new mark: it leaves the retry set and is the mark here, so a lower lock that displaces
/// it admits it again, with its own peer.
#[tokio::test(start_paused = true)]
async fn a_retry_entry_the_engine_takes_as_its_mark_leaves_the_retry_set() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    let [lower, entry] = [CL + 2, CL + 3].map(|h| oracle().chainlock(h).unwrap());
    let mark = rig.lock.clone();
    assert!(deliver(&mut rig, &mark, peer(1)).await);
    assert!(!deliver(&mut rig, &entry, peer(2)).await);
    assert_eq!(retry(&rig), Some((CL + 3, peer(2))));
    rig.tip(SET).await;
    let checked = rig.checked().await;
    assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::QuorumUnavailable)));
    rig.manager.pending_verified(checked).await.unwrap();
    rig.list().await;
    rig.tip(SET + 1).await;
    let checked = rig.checked().await;
    assert_eq!((&checked.cl, checked.outcome.is_ok()), (&mark, true));
    rig.manager.pending_verified(checked).await.unwrap();
    assert_eq!(retry(&rig), Some((CL + 3, peer(2))));

    rig.manager.retry_locks().await.unwrap();
    assert_eq!(retry(&rig), None, "the engine's mark is not in the retry set");
    assert!(deliver(&mut rig, &lower, peer(3)).await);
    assert_eq!(retry(&rig), Some((CL + 3, peer(2))), "the displaced mark");
}

/// Review r3 F1: the mark's ready check reads `QuorumUnavailable` with its peer and makes the mark
/// the entry, as a `Retry` admission. A higher lock the owner answers `Pending` without taking it
/// as the mark takes that entry. The mark verifies on a later tip change. Once the tip reaches the
/// higher lock, its retry is answered through the probe with the mark's quorum, since the capture
/// has no list for its own: the engine's tip gate for it is not exercised here, while admission,
/// the entry outliving the mark's verification, peer attribution and step 7 are.
#[tokio::test(start_paused = true)]
async fn a_higher_pending_lock_takes_the_entry_of_a_mark_that_read_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    let mark = rig.lock.clone();
    let higher = oracle().chainlock(CL + 3).unwrap();
    assert!(deliver(&mut rig, &mark, peer(1)).await);
    rig.tip(SET).await;
    rig.unavailable(Some(peer(1))).await;
    assert_eq!(retry(&rig), Some((CL, peer(1))), "the mark is the entry");

    assert!(!deliver(&mut rig, &higher, peer(2)).await, "the mark is lower");
    assert_eq!(retry(&rig), Some((CL + 3, peer(2))), "the higher lock takes the mark's entry");

    rig.list().await;
    rig.tip(SET + 1).await;
    let checked = rig.checked().await;
    assert_eq!((&checked.cl, &checked.peer), (&mark, &Some(peer(1))));
    let quorum = checked.outcome.as_ref().expect("the mark verifies").quorum.clone();
    rig.manager.pending_verified(checked).await.unwrap();
    assert!(!rig.mark());
    assert_eq!(retry(&rig), Some((CL + 3, peer(2))));

    rig.tip(SET + 3).await;
    let expected = higher.clone();
    *rig.probe.verifies.0.lock() = Some(Box::new(move |cl| {
        (cl == &expected).then(|| VerifiedChainLock {
            height: i32::try_from(CL + 3).unwrap(),
            block_hash: expected.block_hash(),
            quorum: quorum.clone(),
        })
    }));
    rig.manager.retry_locks().await.unwrap();
    assert_eq!(
        *rig.probe.step7.lock(),
        [(CL, Some(peer(1))), (CL + 3, Some(peer(2)))],
        "each verified, with its own peer"
    );
    assert_eq!(retry(&rig), None);
}

async fn bls_mark(reload: bool) {
    let dir = tempfile::tempdir().unwrap();
    let seam = HEAD + 3;
    let mut rig = Pending::start(mem(&dir), Some(seam), false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    assert_eq!(checked.outcome, Err(LockOutcome::BlsUnsupported));
    rig.manager.pending_verified(checked).await.unwrap();
    assert!(rig.mark(), "BlsUnsupported keeps the mark");
    assert!(rig.probe.reports.lock().is_empty());
    assert!(rig.probe.step7.lock().is_empty());
    if reload {
        rig = rig.reopen(Some(seam)).await;
        for _ in 0..2 {
            let checked = rig.checked().await;
            assert_eq!(checked.peer, None);
            assert_eq!(checked.cl, rig.lock);
            assert_eq!(checked.outcome, Err(LockOutcome::BlsUnsupported));
            rig.manager.pending_verified(checked).await.unwrap();
        }
        assert!(rig.mark());
        assert!(rig.probe.reports.lock().is_empty());
        assert!(rig.probe.step7.lock().is_empty());
    }
    rig.tip(HEAD + 3).await;
    rig.finish((!reload).then(origin), true).await;
}

#[tokio::test(start_paused = true)]
async fn bls_unsupported_keeps_the_mark() {
    bls_mark(false).await;
}

#[tokio::test(start_paused = true)]
async fn bls_unsupported_survives_reload() {
    bls_mark(true).await;
}

#[tokio::test(start_paused = true)]
async fn restart_after_lock_only_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    let mut rig = rig.reopen(None).await;
    assert!(rig.mark());
    rig.tip(HEAD).await;
    rig.unavailable(None).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    rig.finish(None, true).await;
}

#[tokio::test(start_paused = true)]
async fn ok_handoff_not_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    assert!(checked.outcome.is_ok());
    rig.probe.step7_reply.arm();
    let handle = tokio::spawn(async move {
        let mut manager = rig.manager;
        manager.pending_verified(checked).await.unwrap();
        manager
    });
    bound(rig.probe.step7_reply.held()).await;
    for to in [HEAD + 2, HEAD + 3] {
        send(&rig.host, to, to).await;
        let seq = rig.host.pinned().unwrap().snap.tip_seq;
        bound(rig.owner.handle.status.clone().wait_for(|s| s.tip_seq == seq)).await.unwrap();
        super::mn_owner::read(&rig.owner, |_| ()).await;
        assert!(
            matches!(
                rig.owner.pending.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the handoff is not repeated"
        );
    }
    rig.probe.step7_reply.release();
    rig.manager = bound(handle).await.unwrap();
    assert!(!rig.mark());
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(origin()))]);
}

#[cfg(unix)]
async fn after_crash(point: CrashPoint, invalid: bool) -> (Pending<SpvStore>, tempfile::TempDir) {
    use super::initial_sync_crash::{crashed, crashed_invalid_lock, disk};
    let dir = if invalid {
        crashed_invalid_lock()
    } else {
        crashed(point)
    };
    let h = disk(dir.path());
    assert!(
        h.store().mn_read().get(Subscriber::MN_CFS.snapshots, b"Mpending_cl").unwrap().is_some(),
        "the mark survived the kill"
    );
    let captured = oracle();
    let mut lock = clsig_from_base(&captured.chainlock(CL).unwrap()).unwrap();
    if invalid {
        lock.signature = clsig_from_base(&captured.chainlock(CL - 1).unwrap()).unwrap().signature;
    }
    let setup = testnet(vec![low()], false);
    let host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
    (
        Pending::attach(h, host, setup, crate::bridge::messages::clsig_to_base(&lock).unwrap())
            .await,
        dir,
    )
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn pending_chainlock_survives_crash_after_quorum_unavailable() {
    let (mut rig, _dir) = after_crash(CrashPoint::PendingClAfterRetryCommit, false).await;
    rig.unavailable(None).await;
    rig.unavailable(None).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    rig.finish(None, true).await;
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn invalid_pending_chainlock_after_reload_penalises_nobody() {
    let (mut rig, _dir) = after_crash(CrashPoint::PendingClAfterRetryCommit, true).await;
    rig.unavailable(None).await;
    rig.unavailable(None).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    assert_eq!(checked.peer, None);
    assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::InvalidSignature)));
    rig.manager.pending_verified(checked).await.unwrap();
    assert!(!rig.mark());
    assert!(rig.probe.reports.lock().is_empty());
    assert!(rig.probe.step7.lock().is_empty());
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn crash_between_step7_and_clear() {
    let (mut rig, _dir) = after_crash(CrashPoint::PendingClAfterStep7, false).await;
    let cl = meta(rig.h.store()).cl;
    assert_eq!(cl.best.unwrap().hash, rig.lock.block_hash());
    assert!(cl.floor.is_some());
    rig.finish(None, false).await;
    assert_eq!(*rig.probe.step7_outcomes.lock(), [dash_chain::ClOutcome::Stale]);
    assert_eq!(meta(rig.h.store()).cl, cl);
}

#[test]
fn pending_peer_is_reset_on_clear() {
    let mut rig = CaptureRig::testnet(SET - 1);
    let mut marks = crate::client::chain::mn_owner::PendingCl::default();
    let cl = rig.chainlock(CL).unwrap();
    let other = rig.chainlock(CL + 1).unwrap();
    let r = marks.verify(&mut rig.engine, &rig.chain, &rig.config, &cl, Some(origin()), false);
    assert!(matches!(r, Ok((Err(LockOutcome::Pending), true))));
    assert!(!marks.clear(&mut rig.engine, &other));
    assert_eq!(marks.pending_peer, Some((cl.clone(), Some(origin()))));
    assert!(marks.clear(&mut rig.engine, &cl));
    assert_eq!(marks.pending_peer, None, "the cleared mark has no peer");
}

/// X's retry stays outstanding across an earlier pin. This covers no competing branch.
#[tokio::test(start_paused = true)]
async fn older_outcome_keeps_newer_mark() {
    use crate::client::chain::mn_owner::MnInput;
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start_at(mem(&dir), None, false, SET - 2).await;
    let earlier = rig.host.pinned().unwrap();
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    let capture = oracle();
    assert!(apply(&rig.owner, diff(&capture, SET - 1)).await.0.is_ok());
    rig.list().await;
    rig.probe.retry_reply.arm();
    let retry = tokio::spawn(async move {
        let mut manager = rig.manager;
        let events = manager.retry_locks().await.unwrap();
        (manager, events)
    });
    bound(rig.probe.retry_reply.held()).await;
    bound(
        rig.owner
            .handle
            .status
            .clone()
            .wait_for(|s| s.snapshot.best_chainlock == Some((CL, rig.lock.block_hash()))),
    )
    .await
    .unwrap();
    let (applied, ready) = tokio::sync::oneshot::channel();
    rig.owner.inputs.send(MnInput::EarlierPin(earlier, applied)).await.unwrap();
    bound(ready).await.unwrap();
    let y = capture.chainlock(CL - 1).unwrap();
    let (reply, answer) = tokio::sync::oneshot::channel();
    rig.owner
        .handle
        .cmd
        .send(MnCommand::VerifyChainLock {
            cl: y.clone(),
            peer: Some(peer(2)),
            reply,
        })
        .await
        .unwrap();
    assert_eq!(answer.await.unwrap().0, Err(LockOutcome::Pending));
    rig.probe.retry_reply.release();
    let (manager, events) = bound(retry).await.unwrap();
    assert!(matches!(
        events.as_slice(),
        [SyncEvent::ChainLockReceived {
            validated: true,
            ..
        }]
    ));
    rig.manager = manager;
    assert_eq!(*rig.probe.cleared.lock(), [false], "the clear for X");
    let full = PinnedMnChain::new(rig.host.pinned().unwrap(), low().height);
    let full_store = PinnedMnChain::new(rig.host.pinned().unwrap(), low().height);
    let held =
        super::mn_owner::read(&rig.owner, move |e| e.pending_chainlock_ready(&full)).await.unwrap();
    assert_eq!(held, Some(y.clone()), "Y in the engine");
    let (loaded, how) = open_mn_engine(rig.h.store(), &full_store).unwrap();
    assert_eq!(how, MnOpened::Loaded);
    assert_eq!(
        loaded.pending_chainlock_ready(&full_store).unwrap(),
        Some(y.clone()),
        "Y in the store"
    );
    let (reply, answer) = tokio::sync::oneshot::channel();
    rig.owner
        .handle
        .cmd
        .send(MnCommand::ClearPendingChainLock {
            cl: y,
            reply,
        })
        .await
        .unwrap();
    assert!(answer.await.unwrap().0, "the clear for Y");
    assert!(!rig.mark());
}

type FaultyStore =
    Arc<Store<dash_kv::faulty::FaultyEngine, crate::storage::store::hdr::io::FaultyIo>>;

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap()
}

/// The SPV Sut's verified handoff and the clear following its step-7 reply.
pub(crate) struct PendingSteps {
    runtime: tokio::runtime::Runtime,
    probe: Arc<MnProbe>,
    handoff: tokio::task::JoinHandle<()>,
}

impl PendingSteps {
    pub(crate) fn submit(h: FaultyStore) -> Self {
        let runtime = paused_runtime();
        let (probe, handoff) = runtime.block_on(async {
            let setup = testnet(vec![low()], false);
            let host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
            let lock = oracle().chainlock(CL).unwrap();
            let mut rig = Pending::attach(h, host, setup, lock).await;
            let checked = rig.checked().await;
            assert!(checked.outcome.is_ok());
            rig.h.store().sync_wal().unwrap();
            let probe = Arc::clone(&rig.probe);
            probe.step7_reply.arm();
            let handoff = tokio::spawn(async move {
                rig.manager.pending_verified(checked).await.unwrap();
                assert!(!rig.mark());
            });
            bound(probe.step7_reply.held()).await;
            (probe, handoff)
        });
        Self {
            runtime,
            probe,
            handoff,
        }
    }

    pub(crate) fn clear(self) {
        self.probe.step7_reply.release();
        self.runtime.block_on(self.handoff).unwrap();
        assert_eq!(*self.probe.cleared.lock(), [true]);
    }
}

pub(crate) fn before_step7(h: FaultyStore) {
    paused_runtime().block_on(async {
        let mut rig = Pending::start(h, None, false).await;
        rig.hold().await;
        rig.tip(HEAD).await;
        rig.unavailable(Some(origin())).await;
        rig.list().await;
        rig.tip(HEAD + 1).await;
        assert!(rig.checked().await.outcome.is_ok());
        rig.owner.stop(&rig.h).await.unwrap();
    });
}

pub(crate) fn replay_step7(h: FaultyStore) {
    paused_runtime().block_on(async {
        let setup = testnet(vec![low()], false);
        let host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
        let before = meta(h.store()).cl;
        assert!(before.floor.is_some());
        let lock = oracle().chainlock(CL).unwrap();
        let mut rig = Pending::attach(h, host, setup, lock).await;
        assert!(rig.mark());
        rig.finish(None, false).await;
        assert_eq!(*rig.probe.step7_outcomes.lock(), [dash_chain::ClOutcome::Stale]);
        assert_eq!(meta(rig.h.store()).cl, before);
    });
}

#[tokio::test(start_paused = true)]
async fn other_terminal_outcomes_clear_the_mark() {
    for reject in [LockReject::NoQuorum, LockReject::OutsideHorizon] {
        let dir = tempfile::tempdir().unwrap();
        let h = mem(&dir);
        let (host, mut setup, _) = host_at(&h, vec![low()], SET - 400, false).await;
        if reject == LockReject::NoQuorum {
            let mut params = setup.llmq.params().clone();
            params.consensus.dip0003_height = HEAD.into();
            setup.llmq = Arc::new(dash_mnlist::LlmqConfig::new(Arc::new(params)).unwrap());
        }
        let mut lock = clsig_from_base(&oracle().chainlock(CL).unwrap()).unwrap();
        lock.block_height = CL - 390;
        let cl = crate::bridge::messages::clsig_to_base(&lock).unwrap();
        let mut rig = Pending::attach(h, host, setup, cl).await;
        rig.hold().await;
        rig.tip(HEAD).await;
        let checked = rig.checked().await;
        assert_eq!(checked.peer, Some(origin()));
        assert_eq!(checked.outcome, Err(LockOutcome::Rejected(reject)));
        assert!(!rig.mark(), "the terminal input committed its clear");
        let unknown = Err(LockOutcome::UnknownType(u8::MAX));
        assert!(matches!(verdict(&unknown), Ok(Verdict::Terminal)));
        let peer = checked.peer.clone();
        rig.manager.on_chainlock(&lock, peer, unknown, checked.gen, false).await.unwrap();
        rig.manager.pending_verified(checked).await.unwrap();
        assert!(rig.probe.reports.lock().is_empty());
        assert!(rig.probe.step7.lock().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn step7_error_keeps_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    assert!(checked.outcome.is_ok());
    rig.h.fail_next_write();
    assert!(rig.manager.pending_verified(checked).await.is_err());
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(origin()))]);
    assert!(rig.mark(), "the mark survived the step-7 error");
    assert!(rig.probe.cleared.lock().is_empty());
}

/// The CL manager's invalid count.
fn invalid_count(manager: &Manager) -> u32 {
    use crate::sync::{SyncManager, SyncManagerProgress};
    match manager.progress() {
        SyncManagerProgress::ChainLock(p) => p.invalid(),
        p => panic!("not the CL manager's: {p:?}"),
    }
}

/// The held mark is checked on one tip by the retry and by the ready check: its outcome is acted
/// on once, whichever comes first.
#[tokio::test(start_paused = true)]
async fn held_lock_outcome_acted_on_once() {
    for invalid in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut rig = Pending::start(mem(&dir), None, invalid).await;
        rig.hold().await;
        rig.tip(HEAD).await;
        rig.unavailable(Some(origin())).await;
        rig.list().await;
        rig.tip(HEAD + 1).await;
        let retried = rig.manager.retry_locks().await.unwrap();
        let checked = rig.checked().await;
        assert_eq!(checked.cl, rig.lock);
        assert_eq!(checked.peer, Some(origin()));
        assert_eq!(checked.outcome.is_ok(), !invalid);
        let event = rig.manager.pending_verified(checked).await.unwrap();
        assert!(matches!(
            event,
            SyncEvent::ChainLockReceived {
                validated: false,
                ..
            }
        ));
        assert!(rig.manager.owner().unwrap().retry.is_none());
        assert!(!rig.mark());
        if invalid {
            assert!(retried.is_empty());
            assert!(rig.probe.step7.lock().is_empty());
            assert_eq!(
                *rig.probe.reports.lock(),
                [(
                    origin(),
                    Reported {
                        weight: 10,
                        penalized: false
                    }
                )],
                "one report"
            );
            assert_eq!(invalid_count(&rig.manager), 1, "counted invalid once");
        } else {
            assert_eq!(retried.len(), 1, "the retry moved the floor");
            assert_eq!(*rig.probe.step7.lock(), [(CL, Some(origin()))], "one step 7");
            assert!(rig.probe.reports.lock().is_empty());
            assert_eq!(invalid_count(&rig.manager), 0);
        }
    }
}

/// The held mark is checked by its retry and then by the ready check, and a peer's distinct
/// forged lock is acted on between the two: the held mark is still reported once.
#[tokio::test(start_paused = true)]
async fn a_peer_lock_between_held_checks_keeps_one_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, true).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    assert!(rig.manager.retry_locks().await.unwrap().is_empty());
    let mut other = clsig_from_base(&rig.lock).unwrap();
    other.signature = clsig_from_base(&oracle().chainlock(CL - 2).unwrap()).unwrap().signature;
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let msg = InboundMessage::from(NetworkMessage::CLSig(other));
    rig.manager.handle_message(peer(2), msg.with_sender(peer(2)), &net).await.unwrap();
    let checked = rig.checked().await;
    assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::InvalidSignature)));
    rig.manager.pending_verified(checked).await.unwrap();
    let weight_ten = Reported {
        weight: 10,
        penalized: false,
    };
    assert_eq!(
        *rig.probe.reports.lock(),
        [(origin(), weight_ten), (peer(2), weight_ten)],
        "the held mark once, the peer's lock once"
    );
    assert_eq!(invalid_count(&rig.manager), 2);
}

/// After a restart the best-height pre-check starts from the CL manager's own best: a peer's
/// delivery of the lock step 7 applied before the restart costs one check, and the seen set stops
/// any repeat.
#[tokio::test(start_paused = true)]
async fn a_restart_costs_one_check_per_lock() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    rig.finish(Some(origin()), true).await;
    let mut rig = rig.reopen(None).await;
    let lock = clsig_from_base(&rig.lock).unwrap();
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    for from in [2, 3] {
        let msg = InboundMessage::from(NetworkMessage::CLSig(lock.clone()));
        rig.manager.handle_message(peer(from), msg.with_sender(peer(from)), &net).await.unwrap();
    }
    assert_eq!(rig.probe.lock_checks.each_ref().map(|c| c.load(Ordering::SeqCst)), [1, 0]);
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(peer(2)))]);
}

/// A held mark whose ready check verified, then a peer's `Ok` delivery of the same lock before
/// the arm takes that check: step 7 runs once.
#[tokio::test(start_paused = true)]
async fn a_peers_lock_then_its_ready_check_runs_step7_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let msg = InboundMessage::from(NetworkMessage::CLSig(clsig_from_base(&rig.lock).unwrap()));
    rig.manager.handle_message(peer(2), msg.with_sender(peer(2)), &net).await.unwrap();
    let checked = rig.checked().await;
    assert!(checked.outcome.is_ok());
    rig.manager.pending_verified(checked).await.unwrap();
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(peer(2)))]);
    assert!(!rig.mark());
}

/// A held forged mark delivered invalid by a peer, then its ready check with the mark's peer: one
/// weight-10 report.
#[tokio::test(start_paused = true)]
async fn a_peers_invalid_lock_then_its_ready_check_reports_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, true).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let msg = InboundMessage::from(NetworkMessage::CLSig(clsig_from_base(&rig.lock).unwrap()));
    rig.manager.handle_message(peer(2), msg.with_sender(peer(2)), &net).await.unwrap();
    let checked = rig.checked().await;
    assert_eq!(checked.peer, Some(origin()));
    assert_eq!(checked.outcome, Err(LockOutcome::Rejected(LockReject::InvalidSignature)));
    rig.manager.pending_verified(checked).await.unwrap();
    let weight_ten = Reported {
        weight: 10,
        penalized: false,
    };
    assert_eq!(*rig.probe.reports.lock(), [(peer(2), weight_ten)]);
    assert_eq!(invalid_count(&rig.manager), 1);
}

/// A lock a ready check acted on is not checked again when a peer then delivers it.
#[tokio::test(start_paused = true)]
async fn a_lock_a_ready_check_acted_on_is_not_checked_from_a_peer() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, true).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    rig.manager.pending_verified(checked).await.unwrap();
    let checks = rig.probe.lock_checks[0].load(Ordering::SeqCst);
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let msg = InboundMessage::from(NetworkMessage::CLSig(clsig_from_base(&rig.lock).unwrap()));
    let events = rig.manager.handle_message(peer(2), msg.with_sender(peer(2)), &net).await.unwrap();
    assert!(events.is_empty());
    assert_eq!(rig.probe.lock_checks[0].load(Ordering::SeqCst), checks, "no check");
    assert_eq!(rig.probe.reports.lock().len(), 1, "the mark's report only");
}

/// A held mark's first ready check reads `BlsUnsupported` with its peer: the mark stays held and
/// is not admitted to the retry set (owner patch Q1). Its list lands before an earlier pin, so
/// that first check has it.
#[tokio::test(start_paused = true)]
async fn bls_unsupported_mark_not_in_retry_set() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start_at(mem(&dir), Some(HEAD + 3), false, SET - 2).await;
    let earlier = rig.host.pinned().unwrap();
    rig.tip(HEAD).await;
    assert!(apply(&rig.owner, diff(&oracle(), SET - 1)).await.0.is_ok());
    rig.list().await;
    let (applied, ready) = tokio::sync::oneshot::channel();
    rig.owner
        .inputs
        .send(crate::client::chain::mn_owner::MnInput::EarlierPin(earlier, applied))
        .await
        .unwrap();
    bound(ready).await.unwrap();
    rig.hold().await;
    rig.tip(HEAD + 1).await;
    let checked = rig.checked().await;
    assert_eq!(checked.peer, Some(origin()));
    assert_eq!(checked.outcome, Err(LockOutcome::BlsUnsupported));
    rig.manager.pending_verified(checked).await.unwrap();
    assert!(rig.manager.owner().unwrap().retry.is_none(), "not in the retry set");
    assert!(rig.mark(), "the mark is still held");
    assert!(rig.probe.reports.lock().is_empty());
    assert!(rig.probe.step7.lock().is_empty());
}

/// A command hands the held mark off, but its reply can't be delivered: the next pinned tip
/// verifies the mark again.
#[tokio::test(start_paused = true)]
async fn undelivered_handoff_verified_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    rig.tip(HEAD).await;
    rig.unavailable(Some(origin())).await;
    rig.list().await;
    let (reply, answer) = tokio::sync::oneshot::channel();
    drop(answer);
    rig.owner
        .handle
        .cmd
        .send(MnCommand::VerifyChainLock {
            cl: rig.lock.clone(),
            peer: Some(peer(2)),
            reply,
        })
        .await
        .unwrap();
    let hash = rig.lock.block_hash();
    bound(
        rig.owner.handle.status.clone().wait_for(|s| s.snapshot.best_chainlock == Some((CL, hash))),
    )
    .await
    .unwrap();
    assert!(rig.mark());
    rig.tip(HEAD + 1).await;
    rig.finish(Some(origin()), true).await;
}

/// A lower lock replaces the held one through the owner: its ready check carries its own peer.
#[tokio::test(start_paused = true)]
async fn replacing_lock_carries_its_peer() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start_at(mem(&dir), None, false, SET - 2).await;
    rig.hold().await;
    let y = oracle().chainlock(CL - 1).unwrap();
    let (reply, answer) = tokio::sync::oneshot::channel();
    rig.owner
        .handle
        .cmd
        .send(MnCommand::VerifyChainLock {
            cl: y.clone(),
            peer: Some(peer(2)),
            reply,
        })
        .await
        .unwrap();
    assert_eq!(answer.await.unwrap().0, Err(LockOutcome::Pending));
    rig.tip(HEAD).await;
    let checked = rig.checked().await;
    assert_eq!(checked.cl, y);
    assert_eq!(checked.peer, Some(peer(2)));
}

// ---- the lock arm (§2.8; §2.4's stop order) -----------------------------------------------------

/// The owner's `PendingVerified` receiver, taken for the manager's task.
fn take_pending(owner: &mut MnOwner) -> crate::client::chain::PendingRx {
    std::mem::replace(&mut owner.pending, tokio::sync::mpsc::unbounded_channel().1)
}

/// The manager on its own task, with the lock arm on the owner's `PendingVerified` receiver.
fn run(
    manager: Manager,
    owner: &mut MnOwner,
) -> (tokio::task::JoinHandle<crate::error::SyncResult<ManagerIdentifier>>, TaskEnds) {
    let mut manager = manager;
    manager.set_pending(take_pending(owner));
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let (context, ends) = SyncManagerTaskContext::for_tests(net, manager.progress());
    (tokio::spawn(manager.run(context)), ends)
}

/// The next `ChainLockReceived` the manager's task emits.
async fn next_chainlock_event(
    events: &mut tokio::sync::broadcast::Receiver<SyncEvent>,
) -> (u32, bool) {
    loop {
        if let SyncEvent::ChainLockReceived {
            chain_lock,
            validated,
        } = bound(events.recv()).await.unwrap()
        {
            return (chain_lock.block_height, validated);
        }
    }
}

/// The held mark's two replies arrive while the manager's task is inside another branch, a
/// peer's `clsig` parked on its check: once that branch ends, the lock arm takes both. The
/// unavailable one admits the retry copy, the verified one reaches step 7 once and reads
/// validated, and the mark is cleared.
#[tokio::test(start_paused = true)]
async fn replies_arriving_while_another_branch_runs_are_acted_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    let manager =
        std::mem::replace(&mut rig.manager, cl_manager(LockSeam::NoEngine(Arc::default())).await);
    let (task, ends) = run(manager, &mut rig.owner);
    let mut events = ends.events.subscribe();

    rig.probe.retry_reply.arm();
    let above = clsig_from_base(&oracle().chainlock(CL + 2).unwrap()).unwrap();
    let msg = InboundMessage::from(NetworkMessage::CLSig(above));
    ends.messages.send((peer(2), Arc::new(msg.with_sender(peer(2))))).unwrap();
    bound(rig.probe.retry_reply.held()).await;
    rig.tip(HEAD).await;
    rig.list().await;
    rig.tip(HEAD + 1).await;
    rig.probe.retry_reply.release();

    assert_eq!(next_chainlock_event(&mut events).await, (CL + 2, false), "the peer's, held");
    assert_eq!(next_chainlock_event(&mut events).await, (CL, true), "the mark's, via the arm");
    assert_eq!(*rig.probe.step7.lock(), [(CL, Some(origin()))], "step 7 once");
    assert!(!rig.mark());
    ends.shutdown.cancel();
    let Pending {
        h,
        owner,
        ..
    } = rig;
    owner.stop(&h).await.unwrap();
    assert!(bound(task).await.unwrap().is_ok());
}

/// §2.4's stop order: after its shutdown the manager's task still drains `PendingVerified`, so the
/// owner's ready checks meet no closed receiver and its stop succeeds; the task ends once the
/// owner dropped its sender.
#[tokio::test(start_paused = true)]
async fn the_pending_receiver_outlives_the_owners_stop() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = Pending::start(mem(&dir), None, false).await;
    rig.hold().await;
    let manager =
        std::mem::replace(&mut rig.manager, cl_manager(LockSeam::NoEngine(Arc::default())).await);
    let (task, ends) = run(manager, &mut rig.owner);
    ends.shutdown.cancel();
    for to in [HEAD, HEAD + 1] {
        rig.tip(to).await;
        super::mn_owner::read(&rig.owner, |_| ()).await;
    }
    assert!(!task.is_finished(), "the task waits on the owner");
    assert!(rig.mark(), "an unavailable mark stays durable");
    let Pending {
        h,
        owner,
        ..
    } = rig;
    owner.stop(&h).await.expect("no fail-stop");
    assert!(bound(task).await.unwrap().is_ok(), "the task ends once the sender is dropped");
}

/// Without the owner the manager's task takes no lock arm: it ends at once on its shutdown,
/// and a `clsig` reads unvalidated.
#[tokio::test(start_paused = true)]
async fn the_no_engine_task_has_no_lock_arm() {
    let mut manager = cl_manager(LockSeam::NoEngine(Arc::default())).await;
    assert!(manager.take_lock_input().is_none());
    assert_eq!(manager.lock_retry_from(), None);
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    let (context, ends) = SyncManagerTaskContext::for_tests(net, manager.progress());
    let task = tokio::spawn(manager.run(context));
    let lock = clsig_from_base(&oracle().chainlock(CL).unwrap()).unwrap();
    let msg = InboundMessage::from(NetworkMessage::CLSig(lock));
    let mut events = ends.events.subscribe();
    ends.messages.send((origin(), Arc::new(msg.with_sender(origin())))).unwrap();
    assert_eq!(next_chainlock_event(&mut events).await, (CL, false));
    ends.shutdown.cancel();
    assert!(bound(task).await.unwrap().is_ok());
}
