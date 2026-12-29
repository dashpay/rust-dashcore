//! Locks through the verifier seam (SB15 §2.8, A5, A7, A10, owner patch Q2): the CL and IS
//! managers on the owner's path over the capture's real engine, the retry set on each lock's own
//! generation, the penalties by outcome, and the `NoEngine` and `Dropping` verifiers.

use crate::network::PeerRef;
use std::sync::atomic::Ordering;
use std::time::Duration;

use dash_evo::locks::LockReject;
use dash_mnlist::{CaptureRig, LockOutcome, MnRequest};
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::CycleHash;
use dashcore::network::message::NetworkMessage;
use dashcore::{OutPoint, Txid};
use tokio::sync::RwLock;

use super::initial_sync::send;
use super::mn_open::testnet_host_at;
use super::mn_owner::{apply as apply_input, at_gen, read};
use super::pump::{peer, StepClock};
use super::*;
use crate::bridge::headers::block_hash_from_base;
use crate::bridge::messages::{clsig_from_base, clsig_to_base, isdlock_to_base};
use crate::client::anchor::Phase;
use crate::client::chain::driver::MnProbe;
use crate::client::chain::mn_owner::{spawn_owner, MnInput, MnOwner, MnPayload, MnReply};
use crate::client::chain::pump::log::MnRequestLog;
use crate::client::chain::pump::{MnNet, PumpEvent, CL_SIGNATURE_WEIGHT};
use crate::client::chain::Verdict;
use crate::client::event_handler::{resync_chain_lock, ChainLockResync};
use crate::client::mn_status::{MnCommand, MnHandle, MnStatus};
use crate::client::rig_owner::{self, Host, RigHost};
use crate::network::{InboundMessage, NetworkManager};
use crate::storage::{
    DiskStorageManager, MetadataStorage, PersistentMetadataStorage, StorageManager,
};
use crate::sync::{
    ChainLockManager, ClOwner, InstantSendManager, SyncEvent, SyncManager, SyncManagerProgress,
};
use crate::test_utils::MockNetworkManager;

/// The capture's block the rig's lists start at.
const LISTS: u32 = 1_574_496;
/// The rig's header tip.
const HEAD: u32 = 1_574_520;
/// A captured ChainLock whose set is the list at [`SET`].
const CL: u32 = 1_574_516;
const SET: u32 = 1_574_508;
/// Lists synced here leave an IS lock waiting on its set at [`LAST_DIFF`]; on the way there, step 5
/// opens the `qrinfo` for [`CYCLE`].
const LOW: u32 = 1_574_248;
const LAST_DIFF: u32 = 1_574_258;
const CYCLE: u32 = 1_574_208;
/// Every wait's bound. The clock is paused, so it fires only once nothing else can run.
const BOUND: Duration = Duration::from_secs(60);

type ClManager = ChainLockManager<PersistentMetadataStorage>;

/// The rig's lists from `lists` to `synced`, its header tip at `head`, and every request no
/// capture answers failed.
fn rig(lists: u32, synced: u32, head: u32) -> CaptureRig {
    let mut rig = CaptureRig::testnet(lists);
    if synced > lists {
        rig.advance(synced);
    }
    rig.chain.set_tip(head);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
    for r in rig.engine.requests() {
        rig.fail(r.key());
    }
    rig
}

/// [`rig`] with the BLS seam at `head + 2`: a check reads `BlsUnsupported` until the header tip
/// reaches it.
fn seamed(lists: u32, synced: u32, head: u32) -> CaptureRig {
    let mut rig = rig(lists, synced, head);
    rig.config = rig.config.clone().with_bls_unsupported_below(head + 2);
    rig
}

/// Core's ChainLock at `height`.
fn cl_at(rig: &CaptureRig, height: u32) -> ChainLock {
    clsig_from_base(&rig.chainlock(height).expect("captured")).expect("bridges")
}

/// Core's ChainLock at [`CL`] with the signature of its ChainLock one block below: a valid
/// encoding its quorum's key rejects.
fn forged_cl(rig: &CaptureRig) -> ChainLock {
    ChainLock {
        signature: cl_at(rig, CL - 1).signature,
        ..cl_at(rig, CL)
    }
}

/// An IS lock on the rotation cycle based at `cycle`, signed with no quorum's key.
fn islock(rig: &CaptureRig, cycle: u32, txid: u8) -> InstantLock {
    let cycle = block_hash_from_base(&rig.chain.hash(cycle));
    InstantLock {
        version: 1,
        inputs: vec![OutPoint::new(Txid::from_byte_array([2; 32]), u32::from(txid))],
        txid: Txid::from_byte_array([txid; 32]),
        cyclehash: CycleHash::from_byte_array(cycle.to_byte_array()),
        signature: cl_at(rig, CL).signature,
    }
}

/// [`islock`] number `n`, with a txid and an input of its own.
fn islock_n(rig: &CaptureRig, cycle: u32, n: u16) -> InstantLock {
    let mut txid = [0xee; 32];
    txid[..2].copy_from_slice(&n.to_le_bytes());
    InstantLock {
        inputs: vec![OutPoint::new(Txid::from_byte_array([3; 32]), u32::from(n))],
        txid: Txid::from_byte_array(txid),
        ..islock(rig, cycle, 0)
    }
}

/// The owner over a rig, and the lock managers on its seam.
struct Locks {
    handle: MnHandle,
    host: RigHost,
    probe: Arc<MnProbe>,
    net: Arc<MockNetworkManager>,
    cl: ClManager,
    /// The CL manager's verified channel, which the lagged wallet dispatch reads.
    verified: tokio::sync::watch::Receiver<Option<ChainLock>>,
    is: InstantSendManager,
    _chain: (SpvChainHost, tempfile::TempDir),
}

/// A verified channel on `cl`, as the client's build gives it.
fn verified_channel(cl: &mut ClManager) -> tokio::sync::watch::Receiver<Option<ChainLock>> {
    let verified = tokio::sync::watch::Sender::new(None);
    let rx = verified.subscribe();
    cl.set_verified_sender(verified);
    rx
}

/// Managers on `seam`, with a step-7 host on the capture's chain to `step7_tip` and a choke point
/// on the mock network.
async fn managers(
    handle: &MnHandle,
    probe: &Arc<MnProbe>,
    net: &Arc<MockNetworkManager>,
    step7_tip: u32,
    seam: impl Fn() -> LockSeam<()>,
) -> (ClManager, InstantSendManager, (SpvChainHost, tempfile::TempDir)) {
    let dir = tempfile::tempdir().unwrap();
    let (chain, _) = testnet_host_at(&mem(&dir), step7_tip, false).await;
    let network: Arc<dyn NetworkManager> = net.clone();
    let owner = ClOwner::new(OwnerSeam::new(handle, Arc::clone(probe)), chain.handle(), network);
    let cl_seam = match seam() {
        LockSeam::NoEngine(p) => LockSeam::NoEngine(p),
        LockSeam::Dropping(p) => LockSeam::Dropping(p),
        LockSeam::Waiting(p, rx) => LockSeam::Waiting(p, rx),
        LockSeam::Owner(()) => LockSeam::Owner(Box::new(owner)),
    };
    let is_seam = match seam() {
        LockSeam::NoEngine(p) => LockSeam::NoEngine(p),
        LockSeam::Dropping(p) => LockSeam::Dropping(p),
        LockSeam::Waiting(p, rx) => LockSeam::Waiting(p, rx),
        LockSeam::Owner(()) => LockSeam::Owner(OwnerSeam::new(handle, Arc::clone(probe))),
    };
    let cl = cl_manager(cl_seam).await;
    let is = InstantSendManager::new().with_seam(is_seam);
    (cl, is, (chain, dir))
}

pub(super) async fn cl_manager(cl_seam: LockSeam<Box<ClOwner>>) -> ClManager {
    let storage = DiskStorageManager::with_temp_dir().await.unwrap();
    ChainLockManager::new(storage.metadata()).await.with_seam(cl_seam)
}

async fn locks_with(rig: CaptureRig, seam: impl Fn(&Arc<MnProbe>) -> LockSeam<()>) -> Locks {
    locks_on(rig, HEAD, seam).await
}

async fn locks_on(
    rig: CaptureRig,
    step7_tip: u32,
    seam: impl Fn(&Arc<MnProbe>) -> LockSeam<()>,
) -> Locks {
    let (handle, host) = rig_owner::spawn(rig);
    let probe = Arc::new(MnProbe::default());
    let net = Arc::new(MockNetworkManager::new());
    let (mut cl, is, chain) = managers(&handle, &probe, &net, step7_tip, || seam(&probe)).await;
    let verified = verified_channel(&mut cl);
    Locks {
        handle,
        host,
        probe,
        net,
        cl,
        verified,
        is,
        _chain: chain,
    }
}

async fn locks(rig: CaptureRig) -> Locks {
    locks_with(rig, |_| LockSeam::Owner(())).await
}

impl Locks {
    fn network(&self) -> Arc<dyn NetworkManager> {
        self.net.clone()
    }

    async fn clsig(&mut self, cl: &ChainLock, from: PeerRef) -> Vec<SyncEvent> {
        let msg = InboundMessage::from(NetworkMessage::CLSig(cl.clone()));
        self.cl
            .handle_message(from.clone(), msg.with_sender(from), &self.network())
            .await
            .expect("handled")
    }

    async fn isdlock(&mut self, is: &InstantLock, from: PeerRef) -> Vec<SyncEvent> {
        let msg = InboundMessage::from(NetworkMessage::ISLock(is.clone()));
        self.is
            .handle_message(from.clone(), msg.with_sender(from), &self.network())
            .await
            .expect("handled")
    }

    async fn open_stored(
        &mut self,
        lock: &ChainLock,
    ) -> (OwnerLink, Arc<RwLock<PersistentMetadataStorage>>) {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let metadata = storage.metadata();
        let key = crate::sync::BEST_CHAINLOCK_METADATA_STORAGE_KEY;
        metadata
            .write()
            .await
            .store_metadata(key, &serde_json::to_vec(lock).unwrap())
            .await
            .unwrap();
        self.cl = ChainLockManager::new(metadata.clone()).await;
        self.verified = verified_channel(&mut self.cl);
        let link = OwnerLink {
            handle: self.handle.clone(),
            pending: Mutex::new(None),
            headers: self._chain.0.handle(),
            source: self._chain.0.source(),
            restored: Mutex::new(None),
            probe: self.probe.clone(),
            inputs: tokio::sync::mpsc::channel(1).0,
        };
        (link, metadata)
    }

    async fn restore(&mut self, lock: &ChainLock) -> Arc<RwLock<PersistentMetadataStorage>> {
        let (link, metadata) = self.open_stored(lock).await;
        let mut done = self.cl.restore_signal();
        self.cl.bind_lock_owner(&link, &self.network());
        assert!(self.cl.restore_lock(&link).await.unwrap().is_none());
        done.try_recv().expect("the starter was signalled");
        assert_eq!(stored_row(&metadata).await.as_ref(), Some(lock));
        metadata
    }

    /// The lock a lagged wallet dispatch resyncs from on the owner path.
    async fn lag_resync(&self) -> Option<ChainLock> {
        resync_chain_lock("test", Some(&ChainLockResync::Verified(self.verified.clone()))).await
    }

    async fn ready(&mut self) -> Vec<SyncEvent> {
        self.cl.handle_sync_event(&mn_ready(), &self.network()).await.unwrap()
    }

    fn gen(&self) -> u64 {
        self.handle.status.borrow().gen
    }

    fn checks(&self) -> [usize; 2] {
        self.probe.lock_checks.each_ref().map(|c| c.load(Ordering::SeqCst))
    }

    fn step7(&self) -> Vec<(u32, Option<PeerRef>)> {
        self.probe.step7.lock().clone()
    }

    fn reports(&self) -> Vec<(PeerRef, Reported)> {
        self.probe.reports.lock().clone()
    }

    /// The CL manager's valid count and best validated height.
    fn cl_progress(&self) -> (u32, u32) {
        match self.cl.progress() {
            SyncManagerProgress::ChainLock(p) => (p.valid(), p.best_validated_height()),
            p => panic!("not the CL manager's: {p:?}"),
        }
    }

    /// The CL manager's events for `sub`'s notices up to the one whose tip is at `height`.
    async fn notices(&mut self, sub: &mut ChainSub, height: u32) -> Vec<SyncEvent> {
        let mut events = Vec::new();
        loop {
            let item = tokio::time::timeout(BOUND, sub.next()).await.unwrap().unwrap();
            let at = match &item {
                SubItem::Notice(
                    ChainNotice::Advanced {
                        pin,
                        ..
                    }
                    | ChainNotice::Reorg {
                        pin,
                        ..
                    }
                    | ChainNotice::Resync {
                        pin,
                        ..
                    },
                ) => Some(pin.snap.tip.tip_height),
                _ => None,
            };
            let network = self.network();
            events.extend(self.cl.handle_chain_item(item, &network).await.unwrap());
            if at == Some(height) {
                return events;
            }
        }
    }

    /// The CL retry entry: its lock's height, peer and `g_lock`.
    fn cl_retry(&self) -> Option<(u32, PeerRef, u64)> {
        let owner = self.cl.owner().expect("the owner's seam");
        owner.retry.as_ref().map(|(lock, r)| (lock.block_height, r.peer.clone(), r.g_lock))
    }
}

fn validated(events: &[SyncEvent]) -> Vec<bool> {
    events
        .iter()
        .map(|e| match e {
            SyncEvent::ChainLockReceived {
                validated,
                ..
            }
            | SyncEvent::InstantLockReceived {
                validated,
                ..
            } => *validated,
            e => panic!("not a lock event: {e:?}"),
        })
        .collect()
}

/// The CL manager's metadata row.
async fn stored_row(metadata: &RwLock<PersistentMetadataStorage>) -> Option<ChainLock> {
    let key = crate::sync::BEST_CHAINLOCK_METADATA_STORAGE_KEY;
    metadata.read().await.load_metadata(key).await.unwrap()
}

fn mn_ready() -> SyncEvent {
    SyncEvent::MasternodeStateUpdated {
        height: HEAD,
    }
}

fn assert_ready_lock(events: &[SyncEvent], lock: &ChainLock) {
    assert!(
        matches!(events, [SyncEvent::ChainLockReceived { chain_lock, validated: true }] if chain_lock == lock),
        "expected the verified lock once, received {events:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn ready_sends_the_verified_stored_lock_even_before_the_floor_moves() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks_on(rig, CL - 1, |_| LockSeam::Owner(())).await;
    f.restore(&lock).await;
    assert_eq!(f.checks(), [1, 0]);
    assert_eq!(f.step7(), [(CL, None)]);
    assert_eq!(f.cl_progress().0, 0);
    assert_ready_lock(&f.ready().await, &lock);
    assert!(f.ready().await.is_empty());
}

/// The lag resync reads a lock the owner verified in this run: from a peer, or restored at open.
#[tokio::test(start_paused = true)]
async fn the_lag_resync_reads_a_lock_verified_in_this_run() {
    let lock = cl_at(&rig(LISTS, HEAD, HEAD), CL);
    let mut f = locks(rig(LISTS, HEAD, HEAD)).await;
    assert_eq!(f.lag_resync().await, None);
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [true]);
    assert_eq!(f.lag_resync().await, Some(lock.clone()));

    let mut f = locks_on(rig(LISTS, HEAD, HEAD), CL - 1, |_| LockSeam::Owner(())).await;
    f.restore(&lock).await;
    assert_eq!(f.step7(), [(CL, None)]);
    assert_eq!(f.lag_resync().await, Some(lock));
}

/// A stored lock refused at open is never the lag resync's lock, nor after a peer lock that does
/// not verify.
#[tokio::test(start_paused = true)]
async fn the_lag_resync_skips_a_stored_lock_refused_at_open() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = forged_cl(&rig);
    let unverified = cl_at(&rig, CL + 1);
    let mut f = locks(rig).await;
    f.restore(&lock).await;
    assert_eq!(f.lag_resync().await, None);
    assert_eq!(validated(&f.clsig(&unverified, peer(1)).await), [false]);
    assert_eq!(f.checks(), [2, 0]);
    assert_eq!(f.lag_resync().await, None);
}

/// A stored lock the published floor already covers is not checked at open, so the lag resync
/// has no lock in this run.
#[tokio::test(start_paused = true)]
async fn the_lag_resync_skips_a_stored_lock_covered_by_the_floor() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [true]);
    let checks = f.checks();
    let metadata = f.restore(&lock).await;
    assert_eq!(f.checks(), checks, "the published floor covers the stored lock");
    assert_eq!(stored_row(&metadata).await, Some(lock));
    assert_eq!(f.lag_resync().await, None);
}

/// A stored lock refused at open gives way to the genuine lock at [`CL`] step 7 applies: it
/// becomes the best lock and the metadata row, and the ready event sends it.
async fn a_refused_stored_lock_gives_way_to_the_applied_lock(rig: CaptureRig, stored: ChainLock) {
    let genuine = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    let metadata = f.restore(&stored).await;
    assert_eq!(f.checks(), [1, 0]);
    assert!(f.step7().is_empty());
    assert!(f.ready().await.is_empty());
    assert_eq!(f.lag_resync().await, None);
    f.cl.on_disconnect();
    assert_eq!(validated(&f.clsig(&genuine, peer(1)).await), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    assert_eq!(f.cl.stored_chainlock(), Some(&genuine));
    assert_eq!(stored_row(&metadata).await, Some(genuine.clone()));
    assert_eq!(f.cl_progress(), (1, CL));
    assert_eq!(f.lag_resync().await, Some(genuine.clone()));
    assert_ready_lock(&f.ready().await, &genuine);
}

#[tokio::test(start_paused = true)]
async fn an_invalid_stored_lock_gives_way_to_an_applied_lock_at_its_height() {
    let rig = rig(LISTS, HEAD, HEAD);
    let stored = forged_cl(&rig);
    a_refused_stored_lock_gives_way_to_the_applied_lock(rig, stored).await;
}

#[tokio::test(start_paused = true)]
async fn an_unverifiable_stored_lock_gives_way_to_an_applied_lock_below_it() {
    let mut rig = rig(LISTS, HEAD, HEAD);
    let stored = cl_at(&rig, CL + 1);
    assert_eq!(
        rig.engine.verify_chainlock(&clsig_to_base(&stored).unwrap(), &rig.chain, &rig.config),
        Err(LockOutcome::Rejected(LockReject::QuorumUnavailable))
    );
    a_refused_stored_lock_gives_way_to_the_applied_lock(rig, stored).await;
}

#[tokio::test(start_paused = true)]
async fn ready_skips_a_stored_lock_when_its_quorum_is_unavailable() {
    let mut rig = rig(LISTS, LISTS, HEAD);
    let lock = cl_at(&rig, CL);
    assert_eq!(
        rig.engine.verify_chainlock(&clsig_to_base(&lock).unwrap(), &rig.chain, &rig.config),
        Err(LockOutcome::Rejected(LockReject::QuorumUnavailable))
    );
    let mut f = locks(rig).await;
    f.restore(&lock).await;
    assert_eq!(f.checks(), [1, 0]);
    assert!(f.ready().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn ready_skips_a_stored_lock_already_covered_by_the_floor() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [true]);
    assert_ready_lock(&f.ready().await, &lock);
    let checks = f.checks();
    f.restore(&lock).await;
    assert_eq!(f.checks(), checks, "the published floor covers the stored lock");
    assert!(f.ready().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn ready_before_owner_bind_sends_the_lock_after_restore() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    let (owner, _metadata) = f.open_stored(&lock).await;
    let (link, rx) = tokio::sync::watch::channel(None);
    let (context, mut ends) =
        crate::sync::SyncManagerTaskContext::for_tests(f.network(), f.cl.progress());
    let mut events = ends.events.subscribe();
    let task = tokio::spawn(f.cl.with_seam(LockSeam::Waiting(f.probe.clone(), rx)).run(context));
    eventually(|| ends.events.receiver_count() == 2).await;
    ends.events.send(mn_ready()).unwrap();
    let synced = |p: &SyncManagerProgress| matches!(p, SyncManagerProgress::ChainLock(p) if p.state() == crate::sync::SyncState::Synced);
    tokio::time::timeout(BOUND, ends.progress.wait_for(synced)).await.unwrap().unwrap();
    assert!(matches!(events.try_recv().unwrap(), SyncEvent::MasternodeStateUpdated { .. }));
    assert!(matches!(events.try_recv(), Err(tokio::sync::broadcast::error::TryRecvError::Empty)));
    link.send(Some(Arc::new(owner))).unwrap();
    let event = tokio::time::timeout(BOUND, events.recv())
        .await
        .expect("the deferred ready event")
        .unwrap();
    assert_ready_lock(&[event], &lock);
    assert!(
        matches!(events.try_recv(), Err(tokio::sync::broadcast::error::TryRecvError::Empty)),
        "the deferred ready event is the only one"
    );
    assert_eq!(*f.probe.step7.lock(), [(CL, None)]);
    ends.shutdown.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_restored_lock_verified_at_open_is_the_best_and_a_resend_is_not_checked() {
    let rig = rig(LISTS, HEAD, HEAD);
    let [lower, lock, higher] = [CL - 1, CL, CL + 1].map(|height| cl_at(&rig, height));
    let mut f = locks(rig).await;
    f.restore(&lock).await;
    assert_eq!(f.checks(), [1, 0]);
    assert_eq!(f.step7(), [(CL, None)]);
    assert_eq!(*f.probe.cleared.lock(), [false], "one clear command");
    for delivery in [lock, lower] {
        assert!(f.clsig(&delivery, peer(1)).await.is_empty());
    }
    assert_eq!(f.checks(), [1, 0]);
    assert_eq!(f.step7(), [(CL, None)]);
    f.clsig(&higher, peer(2)).await;
    assert_eq!(f.checks(), [2, 0]);
}

#[tokio::test(start_paused = true)]
async fn a_restored_lock_read_invalid_or_terminal_reports_nobody() {
    for malformed in [false, true] {
        let mut rig = rig(LISTS, HEAD, HEAD);
        let genuine = cl_at(&rig, CL);
        let mut lock = forged_cl(&rig);
        let rejection = if malformed {
            lock.signature = dashcore::bls_sig_utils::BLSSignature::from([0xff; 96]);
            LockReject::MalformedSignature
        } else {
            LockReject::InvalidSignature
        };
        assert_eq!(
            rig.engine.verify_chainlock(&clsig_to_base(&lock).unwrap(), &rig.chain, &rig.config),
            Err(LockOutcome::Rejected(rejection))
        );
        let mut f = locks(rig).await;
        f.restore(&lock).await;
        assert_eq!(f.checks(), [1, 0]);
        assert!(f.step7().is_empty() && f.reports().is_empty());
        assert_eq!(f.cl_retry(), None);
        assert_eq!(validated(&f.clsig(&genuine, peer(1)).await), [true]);
        assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_entry_read_pending_takes_the_pending_admission_order() {
    let rig = rig(LISTS, LISTS, HEAD);
    let [higher, lower] = [CL + 2, CL + 1].map(|height| cl_at(&rig, height));
    let mut f = locks(rig).await;
    f.clsig(&higher, peer(1)).await;
    let gen = f.gen();
    assert_eq!(f.cl_retry(), Some((CL + 2, peer(1), gen)));
    f.cl.on_chainlock(&higher, Some(peer(1)), Err(LockOutcome::Pending), gen + 1, false)
        .await
        .unwrap();
    assert_eq!(f.cl_retry(), Some((CL + 2, peer(1), gen + 1)));
    f.cl.on_chainlock(&lower, Some(peer(2)), Err(LockOutcome::Pending), gen + 2, false)
        .await
        .unwrap();
    assert_eq!(f.cl_retry(), Some((CL + 1, peer(2), gen + 2)));
}

// ---- A7 -------------------------------------------------------------------------------------

/// A7: a ChainLock that read `QuorumUnavailable` is re-sent on a state-changing `tip_changed`
/// with empty targets, which moves the owner's `gen` with no new list, and again when its set
/// lands, where it verifies and reaches step 7 once, attributed to its peer. This capture does not
/// cover the branch-changing `tip_changed` half, nor the duplicate-diff half.
#[tokio::test(start_paused = true)]
async fn lock_retries_on_empty_target_progress() {
    let rig = rig(LISTS, LISTS, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [false]);
    let g = f.gen();
    assert_eq!(f.cl_retry(), Some((CL, peer(1), g)), "admitted on QuorumUnavailable");

    f.host.run(Host::SetTip(HEAD + 1)).await;
    assert!(f.gen() > g, "the tip change moved gen");
    let requests = f.host.read(|rig| rig.engine.requests().len()).await;
    assert_eq!(requests, 1, "its set is still asked: no list came");
    assert!(f.cl.retry_locks().await.unwrap().is_empty());
    assert_eq!(f.checks(), [2, 0], "re-sent once on that gen");
    assert_eq!(f.cl_retry(), Some((CL, peer(1), f.gen())), "still unavailable, its new g_lock");

    f.host.run(Host::Advance(SET)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.checks(), [3, 0]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))], "step 7 once, attributed to its peer");
    assert_eq!(f.cl_retry(), None, "a lock that verified leaves the set");
}

/// A7 (r2-M1), on a stationary chain: A's retry is answered at `g`; the payload that decides A
/// lands right after it, so B's retry is answered at `g + 1`. A keeps its own `g`, so it is
/// re-sent on the next wake, at once and with no new header, and gets its verdict.
#[tokio::test(start_paused = true)]
async fn lock_batch_keeps_each_locks_generation() {
    let rig = rig(LOW, LOW, HEAD);
    let (a, b) = (islock(&rig, LISTS, 7), islock(&rig, 1_574_208, 8));
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.isdlock(&a, peer(1)).await), [false]);
    assert_eq!(validated(&f.isdlock(&b, peer(2)).await), [false]);
    assert_eq!(f.is.pending_count(), 2, "both admitted on QuorumUnavailable");
    let tip_seq = f.handle.status.borrow().tip_seq;

    f.host.run(Host::Advance(LAST_DIFF)).await;
    let asked = f.host.read(|rig| rig.engine.requests()).await;
    assert!(
        matches!(
            asked[..],
            [MnRequest::QrInfo {
                request_height: CYCLE,
                ..
            }]
        ),
        "{asked:?}"
    );
    f.host.after_next_command(Host::Pump);
    assert!(f.is.retry_locks().await.unwrap().is_empty());
    assert_eq!(f.checks(), [0, 4], "A, then B, re-sent once each");
    assert_eq!(f.is.pending_count(), 1, "B, answered after the payload, got its verdict");
    let g = f.gen();

    let next = tokio::time::timeout(BOUND, f.is.retry_locks()).await;
    assert!(next.expect("A is re-sent at once").unwrap().is_empty());
    assert_eq!(f.checks(), [0, 5], "A alone");
    assert_eq!(f.is.pending_count(), 0, "A got its verdict and left");
    assert_eq!(f.gen(), g);
    assert_eq!(f.handle.status.borrow().tip_seq, tip_seq, "no new header");
}

/// The real owner and its pump on one peer, on the capture's testnet chain at [`HEAD`]: its lists
/// one block below [`LAST_DIFF`], step 5's `qrinfo` for [`CYCLE`] open, every other request failed.
struct Pumped {
    owner: MnOwner,
    network: Arc<MockNetworkManager>,
    clock: Arc<StepClock>,
    _host: SpvChainHost,
    _dir: tempfile::TempDir,
}

impl Pumped {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let h = mem(&dir);
        let (host, setup) = testnet_host_at(&h, HEAD, false).await;
        let mut rig = CaptureRig::testnet(LOW);
        rig.advance(LAST_DIFF - 1);
        rig.chain.set_tip(HEAD);
        let CaptureRig {
            engine,
            chain,
            config,
        } = &mut rig;
        engine.tip_changed(chain, config).expect("the rig's chain reads");
        h.commit_mn(rig.engine.take_dirty(), dash_kv::Commit::Buffered).unwrap();
        let network = Arc::new(MockNetworkManager::new());
        let clock = Arc::new(StepClock::default());
        let net = MnNet {
            network: Arc::clone(&network) as Arc<dyn NetworkManager>,
            clock: Arc::clone(&clock) as Arc<dyn dash_clock::Clock>,
            log: MnRequestLog::default(),
            tie: Some(0),
        };
        let owner = spawn_owner(
            h.clone(),
            host.source(),
            host.subscribe(SubKind::Masternodes),
            Arc::clone(&setup.llmq),
            Arc::clone(&setup.fail),
            Phase::Established,
            None,
            Some(net),
        );
        host.start_subscribers().await.unwrap();
        at_gen(&owner, 1).await;
        for r in read(&owner, |e| e.requests()).await {
            if !matches!(
                r,
                MnRequest::QrInfo {
                    request_height: CYCLE,
                    ..
                }
            ) {
                apply_input(&owner, MnPayload::Failed(r.key())).await.0.expect("a failure applies");
            }
        }
        owner.inputs.send(MnInput::Pump(PumpEvent::Peers(vec![peer(1)]))).await.unwrap();
        Self {
            owner,
            network,
            clock,
            _host: host,
            _dir: dir,
        }
    }

    async fn requests(&self) -> Vec<MnRequest> {
        read(&self.owner, |e| e.requests()).await
    }

    /// Core's reply to `request` from the pump's peer, once the owner took it.
    async fn reply(&self, oracle: &CaptureRig, request: &MnRequest) {
        let payload = super::mn_owner::payload(oracle, request).expect("captured");
        self.owner
            .inputs
            .send(MnInput::Reply(MnReply {
                peer: peer(1),
                payload,
            }))
            .await
            .unwrap();
        read(&self.owner, |_| ()).await;
    }

    async fn sent(&self, cmd: &str) -> usize {
        self.network.sent_to_messages().await.iter().filter(|(_, m)| m.cmd() == cmd).count()
    }
}

/// A7, over the real owner and its pump: an IS lock on [`CYCLE`] reads `QuorumUnavailable` and
/// asks its last diff; once that lands it waits on step 5's `qrinfo`, which the pump asks again
/// after its first send times out. Each stage moves `gen` with no new header, and the lock is
/// re-sent on each, getting its verdict after the `qrinfo`.
#[tokio::test(start_paused = true)]
async fn multi_stage_fetch_without_new_headers() {
    let p = Pumped::new().await;
    let mut oracle = CaptureRig::testnet(LOW);
    let top = oracle.chain.captured_tip();
    oracle.chain.set_tip(top);
    let probe = Arc::new(MnProbe::default());
    let mut is = InstantSendManager::new()
        .with_seam(LockSeam::Owner(OwnerSeam::new(&p.owner.handle, Arc::clone(&probe))));
    let tip_seq = p.owner.handle.status.borrow().tip_seq;
    let net: Arc<dyn NetworkManager> = p.network.clone();
    let lock = InboundMessage::from(NetworkMessage::ISLock(islock(&oracle, CYCLE, 8)));
    assert_eq!(
        validated(&is.handle_message(peer(2), lock.with_sender(peer(2)), &net).await.unwrap()),
        [false]
    );
    assert_eq!(is.pending_count(), 1);
    let asked = p.requests().await;
    let diff = asked
        .iter()
        .find(|r| {
            matches!(
                r,
                MnRequest::MnListDiff {
                    target_height: LAST_DIFF,
                    ..
                }
            )
        })
        .expect("the lock's diff")
        .clone();
    let qrinfo = asked
        .iter()
        .find(|r| {
            matches!(
                r,
                MnRequest::QrInfo {
                    request_height: CYCLE,
                    ..
                }
            )
        })
        .expect("step 5's qrinfo")
        .clone();

    p.reply(&oracle, &diff).await;
    assert!(is.retry_locks().await.unwrap().is_empty());
    assert_eq!(is.pending_count(), 1, "its set waits on the qrinfo");
    assert_eq!(p.requests().await, std::slice::from_ref(&qrinfo), "the lock's diff is its last");

    let first = p.sent("getqrinfo").await;
    for _ in 0..10 {
        if p.sent("getqrinfo").await > first {
            break;
        }
        p.clock.advance(30);
        p.owner.inputs.send(MnInput::Pump(PumpEvent::Timer)).await.unwrap();
        read(&p.owner, |_| ()).await;
    }
    assert_eq!(p.sent("getqrinfo").await, first + 1, "the pump asks it again");
    p.reply(&oracle, &qrinfo).await;
    assert!(is.retry_locks().await.unwrap().is_empty());
    assert_eq!(is.pending_count(), 0, "the lock got its verdict");
    assert_eq!(probe.lock_checks.each_ref().map(|c| c.load(Ordering::SeqCst)), [0, 3]);
    assert_eq!(p.owner.handle.status.borrow().tip_seq, tip_seq, "no new header");
}

// ---- owner patch Q2: the retry set --------------------------------------------------------------

/// Owner patch Q2: a ChainLock and an IS lock that read `BlsUnsupported` enter their retry sets;
/// once the header tip passes the seam they are re-sent. The ChainLock verifies and reaches step 7
/// once; the IS lock gets its verdict and leaves.
#[tokio::test(start_paused = true)]
async fn bls_unsupported_direct_lock_is_retried() {
    let rig = seamed(LISTS, HEAD, HEAD);
    let (lock, is) = (cl_at(&rig, CL), islock(&rig, LISTS, 7));
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [false]);
    assert_eq!(validated(&f.isdlock(&is, peer(2)).await), [false]);
    assert_eq!(f.cl_retry(), Some((CL, peer(1), f.gen())));
    assert_eq!(f.is.pending_count(), 1);
    assert!(f.step7().is_empty() && f.reports().is_empty());

    f.host.run(Host::SetTip(HEAD + 2)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    assert_eq!(f.cl_retry(), None);
    assert!(f.is.retry_locks().await.unwrap().is_empty());
    assert_eq!(f.is.pending_count(), 0, "its real verdict is terminal");
    assert_eq!(f.checks(), [2, 2]);
    assert!(f.reports().is_empty());
}

/// Owner patch Q2: a lock admitted on `QuorumUnavailable` whose retry reads `BlsUnsupported`
/// stays in the set with its new `g_lock`, and verifies once the header tip passes the seam.
#[tokio::test(start_paused = true)]
async fn bls_unsupported_retry_stays_in_set() {
    let rig = seamed(LISTS, LISTS, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    f.clsig(&lock, peer(1)).await;
    let g = f.gen();
    assert_eq!(f.cl_retry(), Some((CL, peer(1), g)));

    f.host.run(Host::Advance(SET)).await;
    assert!(f.cl.retry_locks().await.unwrap().is_empty());
    assert!(f.gen() > g);
    assert_eq!(f.cl_retry(), Some((CL, peer(1), f.gen())), "BlsUnsupported keeps it");
    assert!(f.step7().is_empty());

    f.host.run(Host::SetTip(HEAD + 2)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    assert_eq!(f.checks(), [3, 0]);
}

/// §2.8: a retry entry whose own check reads `Pending` stays, and takes that reply's `gen`, so a
/// second `retry_locks` at the same `gen` sends nothing.
#[tokio::test(start_paused = true)]
async fn a_retry_entry_read_pending_takes_its_reply_gen() {
    let rig = rig(LISTS, LISTS, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    f.clsig(&lock, peer(1)).await;
    let g = f.gen();
    assert_eq!(f.cl_retry(), Some((CL, peer(1), g)));

    f.host.run(Host::SetTip(HEAD + 1)).await;
    let held_at = f.gen();
    assert!(held_at > g);
    let event = f.cl.on_chainlock(&lock, Some(peer(1)), Err(LockOutcome::Pending), held_at, false);
    assert_eq!(validated(&[event.await.unwrap()]), [false]);
    assert_eq!(f.cl_retry(), Some((CL, peer(1), held_at)), "kept, at the reply's gen");

    let again = tokio::time::timeout(BOUND, f.cl.retry_locks()).await;
    assert!(again.is_err(), "nothing is sent at the same gen");
    assert_eq!(f.checks(), [1, 0]);
}

// ---- pending_peer -------------------------------------------------------------------------------

/// A held lock replaced by a lower one carries the new lock's peer; a higher one, or the same
/// one from another peer, replaces neither the engine's held lock nor its peer. A lower one with
/// no peer keeps its key, with no peer.
#[tokio::test(start_paused = true)]
async fn a_replaced_pending_lock_carries_the_new_peer() {
    let mut rig = rig(LISTS, LISTS, HEAD);
    let [high, low, mid, lower] =
        [1_574_532, 1_574_530, 1_574_531, 1_574_529].map(|h| rig.chainlock(h).unwrap());
    let mut f = locks(CaptureRig::testnet(LISTS)).await;
    let mut marks = crate::client::chain::mn_owner::PendingCl::default();
    for (lock, from, expected, attributed) in [
        (&high, Some(peer(1)), &high, Some(peer(1))),
        (&low, Some(peer(2)), &low, Some(peer(2))),
        (&mid, Some(peer(3)), &low, Some(peer(2))),
        (&low, Some(peer(4)), &low, Some(peer(2))),
        (&lower, None, &lower, None),
    ] {
        let Ok((outcome, marked)) =
            marks.verify(&mut rig.engine, &rig.chain, &rig.config, lock, from.clone(), false)
        else {
            panic!("the owner halted");
        };
        assert_eq!(outcome, Err(LockOutcome::Pending));
        assert_eq!(marks.pending_peer, Some((expected.clone(), attributed)));
        f.cl.on_chainlock(
            &clsig_from_base(lock).unwrap(),
            from,
            outcome,
            rig.engine.progress(),
            marked,
        )
        .await
        .unwrap();
    }
    rig.chain.set_tip(1_574_533);
    assert_eq!(rig.engine.pending_chainlock_ready(&rig.chain), Ok(Some(lower)));
    assert_eq!(
        f.cl_retry().map(|(height, from, _)| (height, from)),
        Some((1_574_531, peer(3))),
        "the mark is out of the retry set, and the lowest lock above it is in it (review r2 R2)"
    );
}

/// §2.8: the engine keeps only its lowest pending lock, so a peer's newer lock read `Pending`
/// above that mark is admitted to the retry set, the mark is not, and the newer one verifies once
/// the owner reaches it.
#[tokio::test(start_paused = true)]
async fn a_pending_lock_above_the_mark_is_retried() {
    let rig = rig(LISTS, LISTS, LISTS);
    let [lower, newer] = [CL - 1, CL].map(|h| cl_at(&rig, h));
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lower, peer(1)).await), [false]);
    assert_eq!(f.cl_retry(), None, "the mark is not in the retry set");
    assert_eq!(validated(&f.clsig(&newer, peer(2)).await), [false]);
    assert_eq!(f.cl_retry(), Some((CL, peer(2), f.gen())));

    f.host.run(Host::Advance(SET)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(2)))]);
    assert_eq!(f.cl_retry(), None);
}

/// Review r2 R2: a lock far above the tip reads `Pending` before any signature check. In the
/// retry set it gives way to a lower lock above the mark, which is retried and verifies.
#[tokio::test(start_paused = true)]
async fn a_far_above_pending_lock_gives_way_to_a_lower_one() {
    let rig = rig(LISTS, LISTS, LISTS);
    let [mark, genuine] = [CL - 1, CL].map(|h| cl_at(&rig, h));
    let far = ChainLock {
        block_height: 1 << 30,
        ..genuine.clone()
    };
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&mark, peer(1)).await), [false]);
    assert_eq!(validated(&f.clsig(&far, peer(2)).await), [false]);
    assert_eq!(f.cl_retry().map(|(height, ..)| height), Some(1 << 30));
    assert_eq!(validated(&f.clsig(&genuine, peer(3)).await), [false]);
    assert_eq!(f.cl_retry(), Some((CL, peer(3), f.gen())), "the lowest above the mark");

    f.host.run(Host::Advance(SET)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(3)))]);
    assert_eq!(f.cl_retry(), None);
}

/// §2.8: a lower lock read `Pending` is the engine's new mark, and the mark it displaces is
/// admitted to the retry set with its own peer, and verifies once the owner reaches it.
#[tokio::test(start_paused = true)]
async fn a_displaced_mark_is_retried() {
    let rig = rig(LISTS, LISTS, LISTS);
    let [lower, newer] = [CL - 1, CL].map(|h| cl_at(&rig, h));
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&newer, peer(1)).await), [false]);
    assert_eq!(f.cl_retry(), None, "the mark is not in the retry set");
    assert_eq!(validated(&f.clsig(&lower, peer(2)).await), [false]);
    assert_eq!(f.cl_retry(), Some((CL, peer(1), f.gen())), "the displaced mark");

    f.host.run(Host::Advance(SET)).await;
    assert_eq!(validated(&f.cl.retry_locks().await.unwrap()), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    assert_eq!(f.cl_retry(), None);
}

// ---- step 7 -------------------------------------------------------------------------------------

/// A verified ChainLock reads validated, and moves the best validated height, only when step 7
/// moves the floor; the same lock again, at the best, is not checked.
#[tokio::test(start_paused = true)]
async fn only_a_floor_from_step7_reads_validated() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [true], "Floor");
    assert_eq!(f.cl_progress(), (1, CL));

    assert!(f.clsig(&lock, peer(2)).await.is_empty());
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
    assert_eq!(f.checks(), [1, 0]);
    assert_eq!(f.cl_progress(), (1, CL));
}

/// The best-height pre-check: a peer's lock at or below the best verified one gets no check, no
/// step 7 and no event.
#[tokio::test(start_paused = true)]
async fn a_chainlock_at_or_below_the_best_is_not_checked() {
    let rig = rig(LISTS, HEAD, HEAD);
    let (lock, lower) = (cl_at(&rig, CL), cl_at(&rig, CL - 1));
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [true]);
    assert!(f.clsig(&lower, peer(2)).await.is_empty());
    assert_eq!(f.checks(), [1, 0], "no check");
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
}

/// A lock the owner holds as its best but step 7 never applied (its verify committed, step 7 did
/// not) still reaches step 7 on its next delivery: the pre-check reads only the CL manager's best.
#[tokio::test(start_paused = true)]
async fn a_lock_the_owner_holds_as_best_still_reaches_step7() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    let seam = OwnerSeam::new(&f.handle, Arc::new(MnProbe::default()));
    let (r, ..) = seam.chainlock(clsig_to_base(&lock).unwrap(), Some(peer(1))).await.unwrap();
    assert!(r.is_ok());
    let mut status = f.handle.status.clone();
    let best = |s: &MnStatus| s.snapshot.best_chainlock.is_some_and(|(h, _)| h == CL);
    tokio::time::timeout(BOUND, status.wait_for(best)).await.unwrap().unwrap();

    assert_eq!(validated(&f.clsig(&lock, peer(2)).await), [true]);
    assert_eq!(f.step7(), [(CL, Some(peer(2)))]);
}

/// A verified ChainLock whose header step 7 doesn't hold is `Pending` there: it reads
/// unvalidated and doesn't move the best validated height.
#[tokio::test(start_paused = true)]
async fn a_chainlock_pending_at_step7_reads_unvalidated() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks_on(rig, CL - 1, |_| LockSeam::Owner(())).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [false]);
    assert_eq!(f.step7(), [(CL, Some(peer(1)))], "it reached step 7");
    assert_eq!(f.cl_progress(), (0, 0));
}

/// The late validated event: a verified ChainLock that step 7 answered `Pending` reads validated
/// once, when a chain notice's published `cl_floor` reaches it after its header lands.
#[tokio::test(start_paused = true)]
async fn a_chainlock_pending_at_step7_is_validated_when_the_floor_reaches_it() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks_on(rig, CL - 1, |_| LockSeam::Owner(())).await;
    let sub = f._chain.0.subscribe(SubKind::ChainLocks);
    f._chain.0.start_subscribers().await.unwrap();
    let idle = cl_manager(LockSeam::NoEngine(Arc::default())).await;
    f.cl = std::mem::replace(&mut f.cl, idle).with_chain(Some(sub));
    let mut sub = f.cl.take_chain_sub().expect("the task's chain input");
    assert!(f.notices(&mut sub, CL - 1).await.is_empty());
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [false]);
    assert_eq!(f.cl_progress(), (0, 0));

    send(&f._chain.0, CL, CL).await;
    assert_eq!(validated(&f.notices(&mut sub, CL).await), [true], "the floor reached it");
    assert_eq!(f.cl_progress(), (1, CL));
    send(&f._chain.0, CL + 1, CL + 1).await;
    assert!(f.notices(&mut sub, CL + 1).await.is_empty(), "once");
    assert_eq!(f.step7(), [(CL, Some(peer(1)))]);
}

// ---- penalties ----------------------------------------------------------------------------------

/// DEC-2354 Q2: an invalid CLSIG from a peer is one weight-10 report to the choke point, with no
/// ban; it is terminal.
#[tokio::test(start_paused = true)]
async fn an_invalid_clsig_is_reported_at_weight_ten_with_no_ban() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = forged_cl(&rig);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&forged, peer(1)).await), [false]);
    let at_the_choke_point = Reported {
        weight: CL_SIGNATURE_WEIGHT,
        penalized: false,
    };
    assert_eq!(f.reports(), [(peer(1), at_the_choke_point)]);
    assert_eq!(CL_SIGNATURE_WEIGHT, 10);
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
    assert!(f.step7().is_empty());
    assert_eq!(f.cl_retry(), None);
}

/// Core's seen-lock check: an exact ChainLock a peer delivered is checked once, whichever peer
/// delivers it again, so a forged lock is reported once; each distinct forged lock is checked, and
/// reported once.
#[tokio::test(start_paused = true)]
async fn a_seen_chainlock_is_checked_once_from_any_peer() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = forged_cl(&rig);
    let other = ChainLock {
        signature: cl_at(&rig, CL - 2).signature,
        ..forged.clone()
    };
    let mut f = locks(rig).await;
    for from in [peer(1), peer(1), peer(2)] {
        f.clsig(&forged, from).await;
    }
    assert_eq!(f.checks(), [1, 0], "one check");
    f.clsig(&other, peer(1)).await;
    assert_eq!(f.checks(), [2, 0], "the distinct lock is checked");
    let weight_ten = Reported {
        weight: CL_SIGNATURE_WEIGHT,
        penalized: false,
    };
    assert_eq!(f.reports(), [(peer(1), weight_ten), (peer(1), weight_ten)]);
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// An invalid CLSIG attributed to no peer reports nobody.
#[tokio::test(start_paused = true)]
async fn an_invalid_clsig_with_no_peer_reports_nobody() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = forged_cl(&rig);
    let mut f = locks(rig).await;
    let seam = OwnerSeam::new(&f.handle, Arc::clone(&f.probe));
    let (r, gen, marked) =
        seam.chainlock(clsig_to_base(&forged).unwrap(), Some(peer(1))).await.unwrap();
    assert!(r.is_err());
    let event = f.cl.on_chainlock(&forged, None, r, gen, marked).await.unwrap();
    assert_eq!(validated(&[event]), [false]);
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// DEC-2354 Q3: an invalid ISLOCK is not penalised before the switch; it is terminal.
#[tokio::test(start_paused = true)]
async fn an_invalid_islock_is_not_penalised() {
    let rig = rig(LISTS, HEAD, HEAD);
    let is = islock(&rig, LISTS, 7);
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.isdlock(&is, peer(1)).await), [false]);
    assert_eq!(f.checks(), [0, 1]);
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
    assert_eq!(f.is.pending_count(), 0);
}

/// A stopped owner is the fail-stop: the lock is not taken as unverified.
#[tokio::test(start_paused = true)]
async fn a_stopped_owner_is_a_fail_stop() {
    let rig = rig(LISTS, HEAD, HEAD);
    let lock = cl_at(&rig, CL);
    let mut f = locks(rig).await;
    let (ack, acked) = tokio::sync::oneshot::channel();
    f.handle.cmd.send(MnCommand::Stop(ack)).await.unwrap();
    acked.await.unwrap();
    let msg = InboundMessage::from(NetworkMessage::CLSig(lock));
    assert!(f.cl.handle_message(peer(1), msg.with_sender(peer(1)), &f.network()).await.is_err());
    assert!(f.step7().is_empty());
}

// ---- the IS retry set ---------------------------------------------------------------------------

/// An IS lock whose cycle block's header isn't accepted reads `UnknownCycle`: it is admitted to
/// the retry set with no penalty, a re-delivery adds no second entry, and once the header lands
/// it is re-sent.
#[tokio::test(start_paused = true)]
async fn an_unknown_cycle_islock_is_retried() {
    let rig = rig(LISTS, HEAD, HEAD);
    let is = islock(&rig, HEAD + 2, 7);
    let mut f = locks(rig).await;
    let unseen = OwnerSeam::new(&f.handle, Arc::new(MnProbe::default()));
    let (r, _) = unseen.islock(isdlock_to_base(&is).unwrap(), peer(1)).await.unwrap();
    assert_eq!(r, Err(LockOutcome::Rejected(LockReject::UnknownCycle)));

    assert_eq!(validated(&f.isdlock(&is, peer(1)).await), [false]);
    assert_eq!(f.is.pending_count(), 1, "admitted");
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
    assert!(f.isdlock(&is, peer(2)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (1, [0, 1]), "no second entry");

    f.host.run(Host::SetTip(HEAD + 2)).await;
    assert!(f.is.retry_locks().await.unwrap().is_empty());
    assert_eq!(f.checks(), [0, 2], "re-sent once its cycle is known");
    assert!(f.reports().is_empty());
}

/// A malformed IS lock is terminal and leaves nothing cached: the next lock for its txid is
/// checked, and kept.
#[tokio::test(start_paused = true)]
async fn a_terminal_islock_does_not_shadow_its_txid() {
    let rig = rig(LOW, LOW, HEAD);
    let genuine = islock(&rig, LISTS, 7);
    let malformed = InstantLock {
        inputs: vec![genuine.inputs[0]; 2],
        ..genuine.clone()
    };
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.isdlock(&malformed, peer(1)).await), [false]);
    assert_eq!((f.is.pending_count(), f.checks()), (0, [0, 1]), "terminal");

    assert_eq!(validated(&f.isdlock(&genuine, peer(2)).await), [false]);
    assert_eq!(f.checks(), [0, 2], "the genuine lock is checked");
    assert_eq!(f.is.pending_count(), 1, "and kept in the retry set");
}

/// DEC-2463 (3): a rotated IS lock read `InvalidSignature` on lists lagging the header tip draws
/// no ban and no report, and isn't cached: another peer's copy is checked again.
#[tokio::test(start_paused = true)]
async fn a_lagging_rotated_islock_draws_no_ban_or_report() {
    let rig = rig(LISTS, SET, HEAD);
    let is = islock(&rig, LISTS, 7);
    let mut f = locks(rig).await;
    let unseen = OwnerSeam::new(&f.handle, Arc::new(MnProbe::default()));
    let (r, _) = unseen.islock(isdlock_to_base(&is).unwrap(), peer(1)).await.unwrap();
    assert_eq!(r, Err(LockOutcome::Rejected(LockReject::InvalidSignature)));

    assert_eq!(validated(&f.isdlock(&is, peer(1)).await), [false]);
    assert_eq!(validated(&f.isdlock(&is, peer(2)).await), [false]);
    assert_eq!((f.is.pending_count(), f.checks()), (0, [0, 2]));
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// The forged-cycle shadow: while T's cache entry is an unvalidated retry entry, a delivery for T
/// whose lock differs is checked, once per distinct lock. A terminal one is dropped; a `Retry` one
/// is kept as an alternate lock beside the first entry.
#[tokio::test(start_paused = true)]
async fn a_retry_entry_does_not_shadow_another_lock_for_its_txid() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = islock(&rig, HEAD + 2, 7);
    let (invalid, unknown) = (islock(&rig, LISTS, 7), islock(&rig, HEAD + 3, 7));
    let txid = forged.txid;
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.isdlock(&forged, peer(1)).await), [false]);
    assert_eq!((f.is.pending_count(), f.checks()), (1, [0, 1]), "UnknownCycle: admitted");

    assert!(f.isdlock(&invalid, peer(2)).await.is_empty());
    assert_eq!(f.checks(), [0, 2], "a differing lock is checked");
    assert!(f.isdlock(&invalid, peer(3)).await.is_empty());
    assert_eq!(f.checks(), [0, 2], "once");
    assert_eq!(f.is.retry_lock(txid), Some(&forged), "the terminal one is dropped");

    assert!(f.isdlock(&unknown, peer(2)).await.is_empty());
    assert_eq!(f.checks(), [0, 3]);
    assert_eq!((f.is.pending_count(), f.is.retry_lock(txid)), (2, Some(&forged)), "the first kept");
    assert!(f.isdlock(&unknown, peer(3)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (2, [0, 3]), "the alternate lock once");
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// The owner path's retry entries survive a disconnect, and a re-delivery adds no second entry.
#[tokio::test(start_paused = true)]
async fn owner_retry_entries_survive_a_disconnect() {
    let rig = rig(LOW, LOW, HEAD);
    let is = islock(&rig, LISTS, 7);
    let mut f = locks(rig).await;
    f.isdlock(&is, peer(1)).await;
    assert_eq!(f.is.pending_count(), 1);
    f.is.on_disconnect();
    assert_eq!(f.is.pending_count(), 1, "kept");
    assert!(f.isdlock(&is, peer(2)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (1, [0, 1]));
}

/// A retry entry that leaves by the 500 bound, or by expiry, drops its unvalidated cache entry, so
/// a re-delivery of its txid is checked again.
#[tokio::test(start_paused = true)]
async fn a_retry_entry_leaving_by_bound_or_expiry_frees_its_txid() {
    let rig = rig(LOW, LOW, HEAD);
    let first = islock(&rig, LISTS, 7);
    let more: Vec<InstantLock> = (0..500).map(|n| islock_n(&rig, LISTS, n)).collect();
    let mut f = locks(rig).await;
    f.isdlock(&first, peer(1)).await;
    for is in &more {
        f.isdlock(is, peer(2)).await;
    }
    assert_eq!((f.is.pending_count(), f.checks()), (500, [0, 501]), "the first left by the bound");
    assert_eq!(validated(&f.isdlock(&first, peer(3)).await), [false]);
    assert_eq!(f.checks(), [0, 502], "checked again after the bound");

    let later = std::time::Instant::now() + crate::sync::PENDING_TTL + Duration::from_secs(1);
    f.is.expire_pending(later);
    assert_eq!(f.is.pending_count(), 0);
    assert_eq!(validated(&f.isdlock(&more[1], peer(3)).await), [false]);
    assert_eq!(f.checks(), [0, 503], "checked again after expiry");
}

/// A peer's deliveries get at most `PEER_CHECKS` terminal IS checks in a `PENDING_TTL` window:
/// past them its locks are dropped unchecked, with no penalty, while another peer's are checked,
/// and the next window checks it again.
#[tokio::test(start_paused = true)]
async fn terminal_islock_checks_are_bounded_per_peer() {
    use crate::sync::{PEER_CHECKS, PENDING_TTL};
    let n = PEER_CHECKS as usize;
    let rig = rig(LISTS, HEAD, HEAD);
    let bad: Vec<InstantLock> = (0..=n as u16 + 1).map(|i| islock_n(&rig, LISTS, i)).collect();
    let mut f = locks(rig).await;
    for is in &bad[..n] {
        assert_eq!(validated(&f.isdlock(is, peer(1)).await), [false]);
    }
    assert_eq!(f.checks(), [0, n]);
    assert!(f.isdlock(&bad[n], peer(1)).await.is_empty());
    assert_eq!(f.checks(), [0, n], "dropped unchecked");
    assert_eq!(validated(&f.isdlock(&bad[n], peer(2)).await), [false]);
    assert_eq!(f.checks(), [0, n + 1], "another peer's is checked");

    tokio::time::advance(PENDING_TTL).await;
    assert_eq!(validated(&f.isdlock(&bad[n + 1], peer(1)).await), [false]);
    assert_eq!(f.checks(), [0, n + 2], "the next window");
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// Hand-off 5: an alternate lock is retried with its txid's entry on the next `gen`, and when the
/// entry leaves it holds the txid in its place.
#[tokio::test(start_paused = true)]
async fn an_alternate_lock_is_retried_with_the_entry_and_replaces_it() {
    let rig = rig(LISTS, HEAD, HEAD);
    let (forged, alternate) = (islock(&rig, HEAD + 2, 7), islock(&rig, HEAD + 3, 7));
    let txid = forged.txid;
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    assert!(f.isdlock(&alternate, peer(2)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (2, [0, 2]));

    f.host.run(Host::SetTip(HEAD + 2)).await;
    assert!(f.is.retry_locks().await.unwrap().is_empty());
    assert_eq!(f.checks(), [0, 4], "both re-sent");
    assert_eq!((f.is.pending_count(), f.is.retry_lock(txid)), (1, Some(&alternate)));
    assert!(f.isdlock(&alternate, peer(3)).await.is_empty(), "the txid stays held");
    assert_eq!(f.checks(), [0, 4]);

    f.host.run(Host::SetTip(HEAD + 3)).await;
    f.is.retry_locks().await.unwrap();
    assert_eq!((f.is.pending_count(), f.checks()), (0, [0, 5]), "the alternate lock re-sent");
    assert!(f.reports().is_empty());
}

/// The entry leaving alone while an alternate lock waits on a later `gen` keeps the txid held: a
/// re-delivery of the alternate lock is not checked again.
#[tokio::test(start_paused = true)]
async fn a_txid_stays_held_while_an_alternate_lock_waits() {
    let rig = rig(LISTS, HEAD, HEAD);
    let (forged, alternate) = (islock(&rig, HEAD + 2, 7), islock(&rig, HEAD + 3, 7));
    let txid = forged.txid;
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    let before = f.gen();
    f.host.run(Host::SetTip(HEAD + 2)).await;
    let mut status = f.handle.status.clone();
    tokio::time::timeout(BOUND, status.wait_for(|s| s.gen > before)).await.unwrap().unwrap();
    assert!(f.isdlock(&alternate, peer(2)).await.is_empty());

    f.is.retry_locks().await.unwrap();
    assert_eq!(f.checks(), [0, 3], "only the entry was due");
    assert_eq!((f.is.pending_count(), f.is.retry_lock(txid)), (1, Some(&alternate)));
    assert!(f.isdlock(&alternate, peer(3)).await.is_empty());
    assert_eq!(f.checks(), [0, 3], "not checked again");
}

/// An alternate lock whose check verifies validates its txid and drops every retry entry for it.
/// No `VerifiedIsLock` can be built here, so its verdict is handed to the unit that takes it.
#[tokio::test(start_paused = true)]
async fn an_alternate_lock_that_verifies_validates_its_txid() {
    let rig = rig(LISTS, HEAD, HEAD);
    let (forged, alternate) = (islock(&rig, HEAD + 2, 7), islock(&rig, HEAD + 3, 7));
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    f.isdlock(&alternate, peer(2)).await;
    assert_eq!(f.is.pending_count(), 2);

    let gen = f.gen();
    let event = f.is.on_islock(&alternate, peer(2), Verdict::Verified, gen);
    assert_eq!(validated(&[event]), [true]);
    assert_eq!(f.is.pending_count(), 0, "the rest dropped");
    assert!(f.isdlock(&forged, peer(3)).await.is_empty());
    assert_eq!(f.checks(), [0, 2], "the txid is validated");
}

/// A txid's entry keeps at most `ALTERNATE_LOCKS` (4) alternate locks; a further one that reads
/// `Retry` is dropped.
#[tokio::test(start_paused = true)]
async fn a_txid_keeps_at_most_four_alternate_locks() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = islock(&rig, HEAD + 2, 7);
    let alternates: Vec<InstantLock> = (1..=5)
        .map(|k| InstantLock {
            signature: cl_at(&rig, CL - k).signature,
            ..islock(&rig, HEAD + 3, 7)
        })
        .collect();
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    for (n, alternate) in alternates.iter().enumerate() {
        f.isdlock(alternate, peer(2 + n as u8)).await;
    }
    assert_eq!((f.is.pending_count(), f.checks()), (5, [0, 6]), "the fifth dropped");
}

/// F1's counting rule: a check whose outcome verifies is never counted against its peer, a shadow
/// included; a shadow that reads `Retry` is. No `VerifiedIsLock` can be built here, so the
/// verdicts are handed to the unit that counts.
#[tokio::test(start_paused = true)]
async fn a_shadow_that_verifies_is_not_counted_against_its_peer() {
    use crate::sync::PEER_CHECKS;
    let rig = rig(LISTS, HEAD, HEAD);
    let (first, second) = (islock_n(&rig, LISTS, 1), islock_n(&rig, LISTS, 2));
    let mut f = locks(rig).await;
    let now = tokio::time::Instant::now();
    for _ in 0..PEER_CHECKS {
        f.is.count_check(peer(1), true, Verdict::Verified, now);
        f.is.count_check(peer(2), true, Verdict::Retry, now);
    }
    assert_eq!(validated(&f.isdlock(&first, peer(1)).await), [false]);
    assert_eq!(f.checks(), [0, 1], "still checked");
    assert!(f.isdlock(&second, peer(2)).await.is_empty());
    assert_eq!(f.checks(), [0, 1], "spent");
}

/// `PEER_CHECKS` + 2 IS locks whose checks are terminal, and a `Locks` whose `peer(1)` spent its
/// window on the first `PEER_CHECKS` of them.
async fn spent(rig: CaptureRig) -> (Locks, Vec<InstantLock>) {
    let n = crate::sync::PEER_CHECKS as usize;
    let bad: Vec<InstantLock> = (0..=n as u16 + 1).map(|i| islock_n(&rig, LISTS, i)).collect();
    let mut f = locks(rig).await;
    for is in &bad[..n] {
        f.isdlock(is, peer(1)).await;
    }
    assert!(f.isdlock(&bad[n], peer(1)).await.is_empty());
    assert_eq!(f.checks(), [0, n], "spent");
    (f, bad)
}

/// A ChainLock far above the tip moves the owner's `gen` but not its `tip_seq`, so a spent peer's
/// window stays open and its IS locks are still dropped unchecked.
#[tokio::test(start_paused = true)]
async fn a_spent_peer_stays_spent_when_a_lock_above_the_tip_moves_the_gen() {
    let n = crate::sync::PEER_CHECKS as usize;
    let rig = rig(LISTS, HEAD, HEAD);
    let far = ChainLock {
        block_height: HEAD + 1_000_000,
        ..cl_at(&rig, CL)
    };
    let (mut f, bad) = spent(rig).await;
    let (gen, tip_seq) = (f.gen(), f.handle.status.borrow().tip_seq);
    f.clsig(&far, peer(1)).await;
    let mut status = f.handle.status.clone();
    tokio::time::timeout(BOUND, status.wait_for(|s| s.gen > gen)).await.unwrap().unwrap();
    assert_eq!(f.handle.status.borrow().tip_seq, tip_seq);

    assert!(f.isdlock(&bad[n], peer(1)).await.is_empty());
    assert_eq!(f.checks()[1], n, "still dropped unchecked");
}

/// A spent peer that reconnects on a new connection keeps its window, which is kept by address:
/// its locks are still dropped unchecked, with no penalty.
#[tokio::test(start_paused = true)]
async fn a_spent_peer_stays_spent_after_it_reconnects() {
    let n = crate::sync::PEER_CHECKS as usize;
    let (mut f, bad) = spent(rig(LISTS, HEAD, HEAD)).await;
    let reconnected = PeerRef::mock(peer(1).addr(), 100);
    assert_ne!(reconnected.conn(), peer(1).conn());
    assert!(f.isdlock(&bad[n + 1], reconnected).await.is_empty());
    assert_eq!(f.checks(), [0, n], "still dropped unchecked");
    assert!(f.reports().is_empty());
    assert!(f.net.banned_peers().await.is_empty() && f.net.misbehaved().is_empty());
}

/// A peer's window also ends once the owner's published `tip_seq` moves past the one it started
/// at: a spent peer is checked again after the tip moves, and not before.
#[tokio::test(start_paused = true)]
async fn a_spent_peer_is_checked_again_once_the_tip_moves() {
    let n = crate::sync::PEER_CHECKS as usize;
    let (mut f, bad) = spent(rig(LISTS, HEAD, HEAD)).await;
    let before = f.handle.status.borrow().tip_seq;
    f.host.run(Host::SetTip(HEAD + 1)).await;
    let mut status = f.handle.status.clone();
    tokio::time::timeout(BOUND, status.wait_for(|s| s.tip_seq > before)).await.unwrap().unwrap();
    assert_eq!(validated(&f.isdlock(&bad[n], peer(1)).await), [false]);
    assert_eq!(f.checks(), [0, n + 1], "checked again");
    assert!(f.reports().is_empty());
}

/// Alternate locks per delivering peer: one peer's five differing `Retry` locks for a txid leave it
/// one alternate lock, and a lock not kept is not remembered, so another peer's delivery of it is
/// checked and kept.
#[tokio::test(start_paused = true)]
async fn a_peer_keeps_one_alternate_lock_per_txid() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = islock(&rig, HEAD + 2, 7);
    let alternates: Vec<InstantLock> = (1..=5)
        .map(|k| InstantLock {
            signature: cl_at(&rig, CL - k).signature,
            ..islock(&rig, HEAD + 3, 7)
        })
        .collect();
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    for alternate in &alternates {
        assert!(f.isdlock(alternate, peer(2)).await.is_empty());
    }
    assert_eq!((f.is.pending_count(), f.checks()), (2, [0, 6]), "one alternate lock");

    assert!(f.isdlock(&alternates[1], peer(3)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (3, [0, 7]), "another peer's is kept");
    assert!(f.reports().is_empty());
}

/// A lock dropped at the 1 + 4 cap is not remembered: once alternate locks leave and free slots
/// while the first entry stays, another peer's delivery of it is checked and kept.
#[tokio::test(start_paused = true)]
async fn a_lock_dropped_at_the_cap_is_checked_once_a_slot_frees() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = islock(&rig, HEAD + 3, 7);
    let with = |cycle: u32, k: u32| InstantLock {
        signature: cl_at(&rig, CL - k).signature,
        ..islock(&rig, cycle, 7)
    };
    let alternates = [with(HEAD + 2, 1), with(HEAD + 2, 2), with(HEAD + 3, 3), with(HEAD + 3, 4)];
    let dropped = with(HEAD + 3, 5);
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    for (n, alternate) in alternates.iter().enumerate() {
        f.isdlock(alternate, peer(2 + n as u8)).await;
    }
    f.isdlock(&dropped, peer(6)).await;
    assert_eq!((f.is.pending_count(), f.checks()), (5, [0, 6]), "dropped at the cap");

    f.host.run(Host::SetTip(HEAD + 2)).await;
    f.is.retry_locks().await.unwrap();
    assert_eq!((f.is.pending_count(), f.checks()), (3, [0, 11]), "two slots freed");
    assert_eq!(f.is.retry_lock(forged.txid), Some(&forged), "the first entry stays");
    assert!(f.isdlock(&dropped, peer(7)).await.is_empty());
    assert_eq!((f.is.pending_count(), f.checks()), (4, [0, 12]), "checked and kept");
}

/// The cache entry of a txid whose alternate lock still waits outlives `CACHE_TTL` from its first
/// lock, so the txid stays held and the 1 + 4 cap still applies.
#[tokio::test(start_paused = true)]
async fn a_txid_with_an_alternate_lock_outlives_the_cache_ttl() {
    let rig = rig(LISTS, HEAD, HEAD);
    let forged = islock(&rig, HEAD + 2, 7);
    let alternates: Vec<InstantLock> = (1..=5)
        .map(|k| InstantLock {
            signature: cl_at(&rig, CL - k).signature,
            ..islock(&rig, HEAD + 3, 7)
        })
        .collect();
    let mut f = locks(rig).await;
    f.isdlock(&forged, peer(1)).await;
    f.isdlock(&alternates[0], peer(2)).await;
    let later = std::time::SystemTime::now() + crate::sync::CACHE_TTL + Duration::from_secs(1);
    f.is.prune_at(later);

    assert!(f.isdlock(&alternates[0], peer(3)).await.is_empty(), "the txid stays held");
    assert_eq!(f.checks(), [0, 2]);
    for (n, alternate) in alternates[1..].iter().enumerate() {
        f.isdlock(alternate, peer(3 + n as u8)).await;
    }
    assert_eq!(f.is.pending_count(), 5, "1 + 4");
}

// ---- DEC-2267's carry ---------------------------------------------------------------------------

/// A10: with no engine, both lock events read `validated = false`, answered by `NoEngine`.
#[tokio::test(start_paused = true)]
async fn with_no_engine_both_locks_read_unvalidated() {
    let rig = rig(LISTS, HEAD, HEAD);
    let (lock, is) = (cl_at(&rig, CL), islock(&rig, LISTS, 7));
    let mut f = locks_with(rig, |p| LockSeam::NoEngine(Arc::clone(p))).await;
    assert_eq!(validated(&f.clsig(&lock, peer(1)).await), [false]);
    assert_eq!(validated(&f.isdlock(&is, peer(1)).await), [false]);
    assert_eq!(f.probe.no_engine.load(Ordering::SeqCst), 2);
    assert_eq!(f.checks(), [0, 0]);
    assert!(f.step7().is_empty());
}

/// A5: before Established no lock reaches the seam or step 7; each one delivered is dropped.
#[tokio::test(start_paused = true)]
async fn before_established_every_lock_is_dropped() {
    let rig = rig(LISTS, HEAD, HEAD);
    let cls = [CL, CL + 1, CL + 2].map(|h| cl_at(&rig, h));
    let iss = [7, 8].map(|n| islock(&rig, LISTS, n));
    let mut f = locks_with(rig, |p| LockSeam::Dropping(Arc::clone(p))).await;
    for (n, cl) in (1..).zip(&cls) {
        assert!(f.clsig(cl, peer(n)).await.is_empty());
    }
    for is in &iss {
        assert!(f.isdlock(is, peer(4)).await.is_empty());
    }
    assert_eq!(f.checks(), [0, 0]);
    assert!(f.step7().is_empty());
    assert_eq!(f.probe.dropped_locks.load(Ordering::SeqCst), cls.len() + iss.len());
}

/// A5, with ChainLocks off by spork: each ChainLock delivered is still counted, dropped by
/// `Dropping` and answered by `NoEngine`.
#[tokio::test]
async fn with_chainlocks_off_every_delivered_lock_is_counted() {
    let rig = rig(LISTS, HEAD, HEAD);
    let cls = [CL, CL + 1, CL + 2].map(|h| cl_at(&rig, h));
    let probe = Arc::new(MnProbe::default());
    let off =
        crate::client::config_sporks(&ClientConfig::testnet().with_chainlocks_enabled(Some(false)));
    let net: Arc<dyn NetworkManager> = Arc::new(MockNetworkManager::new());
    for seam in [LockSeam::Dropping(Arc::clone(&probe)), LockSeam::NoEngine(Arc::clone(&probe))] {
        let storage = DiskStorageManager::with_temp_dir().await.unwrap();
        let mut cl = ChainLockManager::new_with_sporks(storage.metadata(), off.clone())
            .await
            .with_seam(seam);
        for (n, lock) in (1..).zip(&cls) {
            let msg = InboundMessage::from(NetworkMessage::CLSig(lock.clone()));
            assert!(cl
                .handle_message(peer(n), msg.with_sender(peer(n)), &net)
                .await
                .unwrap()
                .is_empty());
        }
    }
    assert_eq!(probe.dropped_locks.load(Ordering::SeqCst), cls.len());
    assert_eq!(probe.no_engine.load(Ordering::SeqCst), cls.len());
}

/// A genuine ChainLock replayed at the newest list's block, above the set that signed it: it
/// never reads validated or reaches step 7. Its own set is not stored, so the owner answers
/// `QuorumUnavailable` and the lock waits in the retry set, reporting nobody; the
/// invalid-signature verdict once a set is stored is `an_invalid_clsig_is_reported_at_weight_ten_
/// with_no_ban` and `pending_cl::pending_chainlock_is_verified_again`.
#[tokio::test(start_paused = true)]
async fn a_chainlock_replayed_at_the_newest_lists_block_is_not_accepted() {
    let rig = rig(LISTS, HEAD, HEAD);
    let newest = rig.engine.latest_masternode_list().expect("lists").height;
    assert_eq!(newest, HEAD);
    let replayed = ChainLock {
        block_height: newest,
        block_hash: block_hash_from_base(&rig.chain.hash(newest)),
        ..cl_at(&rig, CL)
    };
    let mut f = locks(rig).await;
    assert_eq!(validated(&f.clsig(&replayed, peer(1)).await), [false]);
    assert_eq!(f.checks(), [1, 0]);
    assert!(f.step7().is_empty());
    assert!(f.reports().is_empty());
    assert_eq!(f.cl_retry(), Some((newest, peer(1), 0)));
    assert_eq!(f.cl_progress(), (0, 0));
}

// ---- the lock arm -------------------------------------------------------------------------------

/// Two lock tasks on a `Waiting` seam, with one CL and one IS lock to deliver from `peer(1)`.
struct Linked {
    handle: MnHandle,
    host: RigHost,
    probe: Arc<MnProbe>,
    chain: (SpvChainHost, tempfile::TempDir),
    link: Option<tokio::sync::watch::Sender<Option<Arc<crate::client::chain::OwnerLink>>>>,
    cl: NetworkMessage,
    is: NetworkMessage,
    cl_ends: crate::sync::TaskEnds,
    is_ends: crate::sync::TaskEnds,
    tasks: [tokio::task::JoinHandle<crate::error::SyncResult<crate::sync::ManagerIdentifier>>; 2],
}

impl Linked {
    async fn start() -> Self {
        let rig = rig(LISTS, HEAD, HEAD);
        let cl = NetworkMessage::CLSig(cl_at(&rig, CL));
        let is = NetworkMessage::ISLock(islock(&rig, HEAD + 2, 7));
        let (link, rx) = tokio::sync::watch::channel(None);
        let f = locks_with(rig, |p| LockSeam::Waiting(p.clone(), rx.clone())).await;
        let (cl_ctx, cl_ends) =
            crate::sync::SyncManagerTaskContext::for_tests(f.network(), f.cl.progress());
        let (is_ctx, is_ends) =
            crate::sync::SyncManagerTaskContext::for_tests(f.network(), f.is.progress());
        Self {
            tasks: [tokio::spawn(f.cl.run(cl_ctx)), tokio::spawn(f.is.run(is_ctx))],
            handle: f.handle,
            host: f.host,
            probe: f.probe,
            chain: f._chain,
            link: Some(link),
            cl,
            is,
            cl_ends,
            is_ends,
        }
    }

    fn deliver(&self) {
        for (ends, msg) in [(&self.cl_ends, &self.cl), (&self.is_ends, &self.is)] {
            let msg = InboundMessage::from(msg.clone()).with_sender(peer(1));
            ends.messages.send((peer(1), Arc::new(msg))).unwrap();
        }
    }

    fn checks(&self) -> [usize; 2] {
        self.probe.lock_checks.each_ref().map(|c| c.load(Ordering::SeqCst))
    }

    async fn dropped(&self, n: usize) {
        eventually(|| self.probe.dropped_locks.load(Ordering::SeqCst) == n).await;
    }

    async fn stop(self) {
        self.cl_ends.shutdown.cancel();
        self.is_ends.shutdown.cancel();
        for task in self.tasks {
            assert!(tokio::time::timeout(BOUND, task).await.unwrap().unwrap().is_ok());
        }
    }
}

/// `f` within [`BOUND`] on the paused clock, which moves only while the tasks are idle.
async fn eventually(f: impl Fn() -> bool) {
    tokio::time::timeout(BOUND, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("within the bound");
}

/// A waiting seam drops its locks as `Dropping` does until the owner's link is published. The
/// same locks then take the owner path, and the IS retry runs on the lock arm bound with it.
#[tokio::test(start_paused = true)]
async fn a_waiting_seam_takes_the_owner_path_once_linked() {
    let mut l = Linked::start().await;
    l.deliver();
    l.dropped(2).await;
    assert_eq!(l.checks(), [0, 0]);
    let (pending_tx, ready) = tokio::sync::mpsc::unbounded_channel();
    let owner = crate::client::chain::OwnerLink {
        handle: l.handle.clone(),
        pending: parking_lot::Mutex::new(Some(ready)),
        headers: l.chain.0.handle(),
        source: l.chain.0.source(),
        restored: parking_lot::Mutex::new(None),
        probe: l.probe.clone(),
        inputs: tokio::sync::mpsc::channel(1).0,
    };
    l.link.as_ref().unwrap().send(Some(Arc::new(owner))).unwrap();
    l.deliver();
    let pending = |n: usize| move |p: &SyncManagerProgress| matches!(p, SyncManagerProgress::InstantSend(p) if p.pending() == n);
    tokio::time::timeout(BOUND, l.is_ends.progress.wait_for(pending(1))).await.unwrap().unwrap();
    eventually(|| !l.probe.step7.lock().is_empty()).await;
    assert_eq!(*l.probe.step7.lock(), [(CL, Some(peer(1)))]);
    assert_eq!(l.checks()[0], 1);
    l.host.run(Host::SetTip(HEAD + 2)).await;
    tokio::time::timeout(BOUND, l.is_ends.progress.wait_for(pending(0))).await.unwrap().unwrap();
    assert!(l.checks()[1] >= 2, "the IS lock was checked again from the lock arm");
    assert_eq!(l.probe.dropped_locks.load(Ordering::SeqCst), 2);
    drop(pending_tx);
    l.stop().await;
}

/// A link sender closed without an owner leaves the seam dropping, and neither task fails.
#[tokio::test(start_paused = true)]
async fn a_closed_owner_link_leaves_the_seam_dropping() {
    let mut l = Linked::start().await;
    l.deliver();
    l.dropped(2).await;
    l.link = None;
    l.deliver();
    l.dropped(4).await;
    assert_eq!(l.checks(), [0, 0]);
    assert!(l.probe.step7.lock().is_empty());
    l.stop().await;
}

/// The IS manager's own task re-sends a retry-set lock once the owner's `gen` passes its
/// `g_lock`: an `UnknownCycle` lock is checked again when its cycle's header lands.
#[tokio::test(start_paused = true)]
async fn the_manager_task_retries_on_the_owners_gen() {
    let rig = rig(LISTS, HEAD, HEAD);
    let is = islock(&rig, HEAD + 2, 7);
    let mut f = locks(rig).await;
    let idle = InstantSendManager::new();
    let manager = std::mem::replace(&mut f.is, idle);
    let (context, mut ends) =
        crate::sync::SyncManagerTaskContext::for_tests(f.network(), manager.progress());
    let task = tokio::spawn(manager.run(context));
    let pending = |n: usize| move |p: &SyncManagerProgress| matches!(p, SyncManagerProgress::InstantSend(p) if p.pending() == n);

    let msg = InboundMessage::from(NetworkMessage::ISLock(is));
    ends.messages.send((peer(1), Arc::new(msg.with_sender(peer(1))))).unwrap();
    tokio::time::timeout(BOUND, ends.progress.wait_for(pending(1))).await.unwrap().unwrap();
    assert_eq!(f.checks(), [0, 1]);
    f.host.run(Host::SetTip(HEAD + 2)).await;
    tokio::time::timeout(BOUND, ends.progress.wait_for(pending(0))).await.unwrap().unwrap();
    assert_eq!(f.checks(), [0, 2], "re-sent once from the task");
    ends.shutdown.cancel();
    assert!(tokio::time::timeout(BOUND, task).await.unwrap().unwrap().is_ok());
}

// ---- IS lock checks through the shared verifier ---------------------------------------------

/// [`islock`] on the cycle at [`LISTS`] with a second input of its own.
fn two_input_islock(rig: &CaptureRig) -> InstantLock {
    let mut lock = islock(rig, LISTS, 7);
    lock.inputs.push(OutPoint::new(Txid::from_byte_array([3; 32]), 7));
    lock
}

/// The owner's IS lock check, dash-mnlist's `verify_islock` over dash-evo's, on the rig's lists.
fn verify_is(rig: &mut CaptureRig, lock: &InstantLock) -> Result<(), LockOutcome> {
    let CaptureRig {
        engine,
        chain,
        config,
    } = rig;
    engine.verify_islock(&isdlock_to_base(lock).expect("bridges"), chain, config).map(|_| ())
}

/// A well-formed lock passes dash-evo's precheck (Core's `TriviallyValid`, its cycle and its
/// signature's encoding) and is refused only by the signature check: no quorum signed it.
#[test]
fn a_well_formed_islock_passes_the_precheck() {
    let mut rig = rig(LISTS, HEAD, HEAD);
    let lock = two_input_islock(&rig);
    assert_eq!(
        verify_is(&mut rig, &lock),
        Err(LockOutcome::Rejected(LockReject::InvalidSignature))
    );
}

/// A lock Core's `TriviallyValid` refuses is `Malformed`, and one whose signature is all zeros,
/// which BLS can't read, is `MalformedSignature`: both before any quorum is looked at.
#[test_case::test_case(|lock| lock.inputs.clear(), LockReject::Malformed; "no inputs")]
#[test_case::test_case(|lock| lock.txid = Txid::all_zeros(), LockReject::Malformed; "null txid")]
#[test_case::test_case(
    |lock| lock.signature = dashcore::bls_sig_utils::BLSSignature::from([0; 96]),
    LockReject::MalformedSignature;
    "zero signature"
)]
fn a_malformed_islock_fails_the_precheck(malform: fn(&mut InstantLock), reject: LockReject) {
    let mut rig = rig(LISTS, HEAD, HEAD);
    let mut lock = two_input_islock(&rig);
    malform(&mut lock);
    assert_eq!(verify_is(&mut rig, &lock), Err(LockOutcome::Rejected(reject)));
}

/// A lock with a null input txid passes the precheck and reaches the cycle and signature checks:
/// it is not `Malformed`. This is a change toward Core: the old engine's structure check refused
/// it, but Core's `InstantSendLock::TriviallyValid` (v24.0.2 `instantsend/lock.cpp:30-38`)
/// checks only the lock's txid, empty or too many inputs, and duplicate inputs.
#[test]
fn a_null_input_txid_islock_reaches_the_signature_check() {
    let mut rig = rig(LISTS, HEAD, HEAD);
    let mut lock = two_input_islock(&rig);
    lock.inputs[1].txid = Txid::all_zeros();
    assert_eq!(
        verify_is(&mut rig, &lock),
        Err(LockOutcome::Rejected(LockReject::InvalidSignature))
    );
}

/// A mainnet IS lock of the rotation cycle at 2,243,232, the block its cycle hash names, signed
/// by that cycle's quorum at index 23: dash-evo's request id for its inputs, the rotated quorum
/// index that request id selects among the cycle's `signingActiveQuorumCount` quorums (none
/// without index 23), and the sign hash of its txid under that quorum.
///
/// It checks the selection and the sign hash: no quorum view is built and the signature is not
/// verified.
#[test]
fn a_mainnet_islocks_request_id_selects_quorum_index_23_and_its_sign_hash() {
    use dash_consensus::BlockId;
    use dash_evo::llmq::select_from_scan;
    use dash_evo::llmq::ScanEntry as _;
    use dash_evo::locks::{islock_request_id, sign_hash, ScannedQuorum};
    use dash_params::{ChainParamsBuilder, Network as Params, Release};
    use hex_conservative::DisplayHex as _;

    let lock: InstantLock = dashcore::consensus::deserialize(&hex_conservative::decode_to_vec("01018d53e7997ead57409750942af0d5e0aafc06f852a9a52308f4781b6a8220298f00000000c6f9d8c63dd15937ea70aaddb7890daad42c91bf6818e2bf76d183d6f2d9215b4b5f84978fad9dde7ab52bdcc0674be891e9029cc1ef0cb01200000000000000a27c98836c4c04653ab81eb4e07ddfc2c8c2c1036b75247969c05a4f25451cd78913a971f1899d9f2bddec9cf8e0104004f72f20c2856453e5aa3bcd2a8200670ec28feda38f67cc400fc72ef1966956656ec0765478c9d16e9a9e470c07f9ed").unwrap()).unwrap();
    let is = isdlock_to_base(&lock).expect("bridges");
    let request_id = islock_request_id(is.inputs());
    assert_eq!(
        request_id.to_lower_hex_string(),
        "481ca36cf80fde8fda333915e33c27014dad65fa9f3b54bc4d8bc45be7c81ddf"
    );

    let params = ChainParamsBuilder::new(Params::Main, Release::V24_0).build().expect("params");
    let llmq_type = params.consensus.llmq_type_dip0024_instant_send;
    assert_eq!(llmq_type.to_string(), "llmq_60_75");
    let llmq = params.consensus.llmq(llmq_type).expect("configured");
    assert!(llmq.use_rotation);
    let cycle: Vec<_> = (0..llmq.signing_active_quorum_count)
        .map(|index| {
            let mut hash = [0; 32];
            hash[..2].copy_from_slice(&index.to_le_bytes());
            ScannedQuorum::unavailable(BlockId(0), hash.into(), i16::try_from(index).unwrap())
        })
        .collect();
    let selected = select_from_scan(llmq_type, llmq, true, &cycle, &request_id).expect("a quorum");
    assert_eq!(selected.quorum_index(), 23);
    let without: Vec<_> = cycle.iter().filter(|q| q.quorum_index() != 23).cloned().collect();
    assert!(select_from_scan(llmq_type, llmq, true, &without, &request_id).is_none());

    let mut quorum_hash: [u8; 32] = hex_conservative::decode_to_vec(
        "00000000000000197368b224f2f01031991dd07aad0b43b2293a51fce8853ba0",
    )
    .unwrap()
    .try_into()
    .unwrap();
    quorum_hash.reverse();
    let sign_id = sign_hash(llmq_type, &quorum_hash.into(), &request_id, is.txid().as_bytes());
    assert_eq!(
        sign_id.to_lower_hex_string(),
        "6fcbf58004b118d865a448bf89d9299c64d4ecedd754dabec655090224de91cd"
    );
}
