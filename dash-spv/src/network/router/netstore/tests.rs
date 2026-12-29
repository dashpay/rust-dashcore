//! M27: the bridge's order, backup image, newest-image `load`, flush by seq, backpressure, the
//! latch and close, and a stop closing the store (DEC-3065 Q3).

use std::sync::mpsc;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use dash_chain::FailStop as _;
use dash_clock::{Clock as _, SystemClock};
use dash_kv::MemoryEngine;
use dash_p2p::{NetAddr, NetConfig, PeerHandle, Resolver, ServiceFlags, SubNet};
use futures::poll;
use tokio::sync::Semaphore;

use super::*;
use crate::client::{chain_setup, ClientConfig};
use crate::storage::store::net::tests::mem_store;
use crate::storage::store::Store;
use crate::test_utils::log_lines::LogLines;

/// Every wait here ends within this, or the test fails.
const WAIT: Duration = Duration::from_secs(30);

async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, f).await.expect("a bounded wait ran out")
}

/// Runs as a close or a latch starts to publish its end.
type PublishHook = Box<dyn Fn(&End) + Send + Sync>;

/// The bridge's test points.
#[derive(Default)]
pub(super) struct Hooks {
    /// How many times a caller started waiting for space.
    pub(super) waits: watch::Sender<usize>,
    publish: OnceLock<PublishHook>,
}

impl Hooks {
    pub(super) fn publishing(&self, end: &End) {
        if let Some(hook) = self.publish.get() {
            hook(end);
        }
    }

    fn on_publish(&self, hook: impl Fn(&End) + Send + Sync + 'static) {
        assert!(self.publish.set(Box::new(hook)).is_ok());
    }
}

/// The memory store's rows, on the blocking pool; never closed.
struct MemRows(Arc<Store<MemoryEngine>>);

impl NetRows for MemRows {
    async fn commit(&self, w: NetWrite) -> StorageResult<()> {
        let s = Arc::clone(&self.0);
        Ok(tokio::task::spawn_blocking(move || s.commit_net(&w)).await.unwrap()?)
    }

    async fn read(&self, blob: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        let s = Arc::clone(&self.0);
        Ok(tokio::task::spawn_blocking(move || s.net_read(blob, false)).await.unwrap()?)
    }

    async fn reopened(&self) {
        std::future::pending().await
    }
}

/// `rows` behind a gate: a commit is counted when it starts, then waits for a permit.
struct Gated<R> {
    rows: R,
    gate: Semaphore,
    started: watch::Sender<usize>,
    reopens: watch::Sender<usize>,
}

impl<R: NetRows> NetRows for Arc<Gated<R>> {
    async fn commit(&self, w: NetWrite) -> StorageResult<()> {
        self.started.send_modify(|n| *n += 1);
        self.gate.acquire().await.unwrap().forget();
        self.rows.commit(w).await
    }

    async fn read(&self, blob: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        self.rows.read(blob).await
    }

    async fn reopened(&self) {
        self.reopens.send_modify(|n| *n += 1);
        self.rows.reopened().await
    }
}

impl<R> Gated<R> {
    fn new(rows: R, permits: usize) -> Arc<Self> {
        Arc::new(Self {
            rows,
            gate: Semaphore::new(permits),
            started: watch::Sender::default(),
            reopens: watch::Sender::default(),
        })
    }

    fn open(&self, n: usize) {
        self.gate.add_permits(n);
    }

    /// Waits until `n` commits have started.
    async fn started(&self, n: usize) {
        bounded(self.started.subscribe().wait_for(|s| *s >= n)).await.unwrap();
    }

    fn commits(&self) -> usize {
        *self.started.borrow()
    }
}

type Bridge<R> = Arc<SpvNetStore<Arc<Gated<R>>>>;

struct Rig {
    bridge: Bridge<MemRows>,
    gated: Arc<Gated<MemRows>>,
    store: Arc<Store<MemoryEngine>>,
    fail_stop: Arc<SpvFailStop>,
    _dir: tempfile::TempDir,
}

/// A bridge on a memory store, its database created, whose gate is shut.
fn rig() -> Rig {
    rig_with(true)
}

fn rig_with(persist_addrman: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(mem_store(&dir));
    store.commit_net(&NetWrite::Remove(NetBlob::Anchors)).unwrap();
    let gated = Gated::new(MemRows(Arc::clone(&store)), 0);
    let fail_stop = SpvFailStop::shared();
    let bridge = SpvNetStore::new(
        Arc::clone(&gated),
        Handle::current(),
        Arc::clone(&fail_stop),
        persist_addrman,
    );
    Rig {
        bridge,
        gated,
        store,
        fail_stop,
        _dir: dir,
    }
}

impl Rig {
    fn stored(&self, blob: NetBlob, backup: bool) -> Option<Vec<u8>> {
        self.store.net_read(blob, backup).unwrap()
    }
}

/// A bridge on a real SPV store, its gate open.
fn spv_rig() -> (Bridge<SpvStore>, Arc<Gated<SpvStore>>, SpvStore, Arc<SpvFailStop>) {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    store.delete_on_close(dir);
    let gated = Gated::new(store.clone(), Semaphore::MAX_PERMITS);
    let fail_stop = SpvFailStop::shared();
    let bridge =
        SpvNetStore::new(Arc::clone(&gated), Handle::current(), Arc::clone(&fail_stop), true);
    (bridge, gated, store, fail_stop)
}

/// `load` off the runtime's workers, as every caller makes it.
async fn load<R: NetRows>(bridge: &Bridge<R>, blob: NetBlob) -> io::Result<Option<Vec<u8>>> {
    let bridge = Arc::clone(bridge);
    bounded(tokio::task::spawn_blocking(move || bridge.load(blob))).await.unwrap()
}

/// Waits until `committed` reaches `n`, then checks it is exactly `n`.
async fn committed_at<R: NetRows>(bridge: &Bridge<R>, n: u64) {
    let mut progress = bridge.progress.subscribe();
    let committed = bounded(progress.wait_for(|p| p.committed >= n)).await.unwrap().committed;
    assert_eq!(committed, n);
}

fn queued<R: NetRows>(bridge: &Bridge<R>) -> usize {
    bridge.state.lock().queue.len()
}

fn some(bytes: &[u8]) -> Option<Vec<u8>> {
    Some(bytes.to_vec())
}

/// Save(A), Backup, Save(B) stay three ops: the backup holds A, the image B.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_backup_save() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"x").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.bridge.backup(NetBlob::Peers).unwrap();
    r.bridge.save(NetBlob::Peers, b"b").unwrap();
    assert_eq!(load(&r.bridge, NetBlob::Peers).await.unwrap(), some(b"b"));
    r.gated.open(NETSTORE_QUEUE);
    bounded(r.bridge.flush()).await.unwrap();
    assert_eq!(r.gated.commits(), 4, "x, then Save(A), Backup and Save(B)");
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"b"));
    assert_eq!(r.stored(NetBlob::Peers, true), some(b"a"), "the backup holds A");
}

/// While its op is in flight, `load` returns the op's image, not the stored one; once it has
/// committed, the stored one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_during_in_flight_write() {
    let r = rig();
    r.bridge.save(NetBlob::Anchors, b"a").unwrap();
    r.gated.started(1).await;
    assert_eq!(r.stored(NetBlob::Anchors, false), None);
    assert_eq!(load(&r.bridge, NetBlob::Anchors).await.unwrap(), some(b"a"), "in flight");
    r.gated.open(1);
    bounded(r.bridge.flush()).await.unwrap();
    assert!(r.bridge.state.lock().latest.is_empty(), "kept only until the commit");
    assert_eq!(load(&r.bridge, NetBlob::Anchors).await.unwrap(), some(b"a"), "stored");

    r.bridge.remove(NetBlob::Anchors).unwrap();
    r.gated.started(2).await;
    assert_eq!(load(&r.bridge, NetBlob::Anchors).await.unwrap(), None, "a remove in flight");
    assert_eq!(r.stored(NetBlob::Anchors, false), some(b"a"));
    r.gated.open(1);
    bounded(r.bridge.flush()).await.unwrap();
    assert_eq!(load(&r.bridge, NetBlob::Anchors).await.unwrap(), None);
}

/// A flush returns only once every op accepted before it has committed, also when a later save
/// replaced a queued op ahead of an op of another blob.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flush_during_replacement() {
    let r = rig();
    r.bridge.save(NetBlob::Bans, b"x").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.bridge.save(NetBlob::Bans, b"b").unwrap();
    let mut flush = Box::pin(r.bridge.flush());
    assert!(poll!(&mut flush).is_pending());
    r.bridge.save(NetBlob::Peers, b"c").unwrap();
    assert_eq!(queued(&r.bridge), 3, "c replaced a");
    r.gated.open(2);
    r.gated.started(3).await;
    assert!(poll!(&mut flush).is_pending(), "b, accepted before the flush, has not committed");
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"c"));
    r.gated.open(1);
    bounded(flush).await.unwrap();
    assert_eq!(r.stored(NetBlob::Bans, false), some(b"b"));
    assert_eq!(r.gated.commits(), 3);
}

/// Each flush waits for its own seq; the latch wakes every one still waiting with its error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_flushes() {
    let r = rig();
    let mut flushes: Vec<Pin<Box<dyn Future<Output = StorageResult<()>> + Send>>> = Vec::new();
    for blob in [NetBlob::Peers, NetBlob::Anchors, NetBlob::Bans] {
        r.bridge.save(blob, b"v").unwrap();
        let bridge = Arc::clone(&r.bridge);
        let mut flush = Box::pin(async move { bridge.flush().await });
        assert!(poll!(&mut flush).is_pending());
        flushes.push(flush);
    }
    let mut first = flushes.remove(0);
    r.gated.started(1).await;
    assert!(poll!(&mut first).is_pending());
    r.gated.open(1);
    bounded(first).await.unwrap();
    r.gated.started(2).await;
    for flush in &mut flushes {
        assert!(poll!(flush).is_pending());
    }
    r.store.fail_next_write();
    r.gated.open(2);
    for flush in flushes {
        assert!(bounded(flush).await.is_err(), "the latch wakes it");
    }
    assert_eq!(r.gated.commits(), 2, "the Bans op was dropped, not written");
}

/// After a failed write the bridge refuses every call, writes nothing more and never retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_after_latch() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Anchors, b"b").unwrap();
    r.bridge.save(NetBlob::Bans, b"c").unwrap();
    r.store.fail_next_write();
    r.gated.open(NETSTORE_QUEUE);
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert!(r.bridge.save(NetBlob::Peers, b"d").is_err());
    assert!(r.bridge.remove(NetBlob::Anchors).is_err());
    assert!(r.bridge.backup(NetBlob::Peers).is_err());
    assert!(load(&r.bridge, NetBlob::Bans).await.is_err());
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert_eq!(queued(&r.bridge), 0, "the queued ops were dropped");
    assert_eq!(r.gated.commits(), 1, "no retry, no later op");
    for blob in [NetBlob::Peers, NetBlob::Anchors, NetBlob::Bans] {
        assert_eq!(r.stored(blob, false), None);
    }
}

/// A real failure trips the client's fail-stop before any flush sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latch_trips_fail_stop() {
    let r = rig();
    r.gated.open(NETSTORE_QUEUE);
    r.store.fail_next_write();
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert!(r.fail_stop.is_tripped());
    let cause = r.fail_stop.cause().unwrap();
    assert_eq!(cause.source, FailStopSource::Storage);
    assert!(cause.message.contains("peers.dat"), "{cause}");
}

/// A full queue makes the caller wait for space, and no op is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_queue_backpressure() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"x").unwrap();
    r.gated.started(1).await;
    for i in 0..NETSTORE_QUEUE as u8 - 1 {
        match i % 2 {
            0 => r.bridge.backup(NetBlob::Peers).unwrap(),
            _ => r.bridge.save(NetBlob::Peers, &[i]).unwrap(),
        }
    }
    assert_eq!(queued(&r.bridge), NETSTORE_QUEUE);
    let mut waits = r.bridge.hooks.waits.subscribe();
    let bridge = Arc::clone(&r.bridge);
    let blocked = tokio::task::spawn_blocking(move || bridge.save(NetBlob::Anchors, b"y"));
    bounded(waits.wait_for(|n| *n >= 1)).await.unwrap();
    assert!(!blocked.is_finished());
    r.gated.open(1);
    bounded(blocked).await.unwrap().unwrap();
    assert_eq!(queued(&r.bridge), NETSTORE_QUEUE);
    r.gated.open(NETSTORE_QUEUE);
    bounded(r.bridge.flush()).await.unwrap();
    assert_eq!(r.gated.commits(), NETSTORE_QUEUE + 1);
    assert_eq!(r.stored(NetBlob::Peers, false), None);
    assert_eq!(r.stored(NetBlob::Peers, true), some(&[13]));
    assert_eq!(r.stored(NetBlob::Anchors, false), some(b"y"));
}

/// DEC-3065 Q3 (a): a commit refused while a stop has the store closed is not a failure. The
/// op stays at the head and is written once the store reopens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutting_down_waits_for_reopen() {
    let (bridge, gated, store, fail_stop) = spv_rig();
    let closed = store.close();
    bridge.save(NetBlob::Peers, b"a").unwrap();
    let mut flush = Box::pin(bridge.flush());
    assert!(poll!(&mut flush).is_pending());
    let mut reopens = gated.reopens.subscribe();
    let mut progress = bridge.progress.subscribe();
    bounded(async {
        tokio::select! {
            _ = reopens.wait_for(|n| *n >= 1) => {}
            _ = progress.wait_for(|p| p.end.is_some()) => {}
        }
    })
    .await;
    assert!(bridge.state.lock().end.is_none(), "ShuttingDown is not a failure");
    assert!(!fail_stop.is_tripped());
    assert!(poll!(&mut flush).is_pending());
    assert_eq!(gated.commits(), 1);
    drop(closed);
    bounded(flush).await.unwrap();
    assert_eq!(gated.commits(), 2, "the same op, once more");
    assert_eq!(store.store().net_read(NetBlob::Peers, false).unwrap(), some(b"a"));
    assert_eq!(load(&bridge, NetBlob::Peers).await.unwrap(), some(b"a"));
    bridge.close();
}

/// After `close`, queued ops fail with the close error and are never written, also an op kept
/// at the head while the store was closed; an op in flight finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_fails_queued_ops_without_retry() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Anchors, b"b").unwrap();
    r.bridge.save(NetBlob::Bans, b"c").unwrap();
    let mut flush = Box::pin(r.bridge.flush());
    assert!(poll!(&mut flush).is_pending());
    r.bridge.close();
    assert!(bounded(flush).await.is_err());
    assert!(r.bridge.save(NetBlob::Bans, b"d").is_err());
    assert!(load(&r.bridge, NetBlob::Peers).await.is_err());
    r.gated.open(NETSTORE_QUEUE);
    committed_at(&r.bridge, 1).await;
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"a"), "the op in flight finished");
    assert_eq!(r.gated.commits(), 1);
    assert_eq!((r.stored(NetBlob::Anchors, false), r.stored(NetBlob::Bans, false)), (None, None));
    assert!(!r.fail_stop.is_tripped());

    let (bridge, gated, store, _) = spv_rig();
    let closed = store.close();
    bridge.save(NetBlob::Peers, b"a").unwrap();
    bounded(gated.reopens.subscribe().wait_for(|n| *n >= 1)).await.unwrap();
    bridge.close();
    drop(closed);
    assert!(bounded(bridge.flush()).await.is_err());
    assert_eq!(gated.commits(), 1, "no retry after the close");
    assert_eq!(store.store().net_read(NetBlob::Peers, false).unwrap(), None);
}

/// `persist_addrman = false` (DEC-3065 Q1 (a)): `Peers` and `Anchors` calls return `Ok` and
/// write nothing, `load` of them is `None` whatever is stored, and bans still persist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_persist_drops_peers_keeps_bans() {
    assert!(ClientConfig::default().persist_addrman);
    assert!(!ClientConfig::regtest().with_persist_addrman(false).persist_addrman);
    let r = rig_with(false);
    r.store.commit_net(&NetWrite::Save(NetBlob::Peers, b"stored".as_slice().into())).unwrap();
    r.gated.open(NETSTORE_QUEUE);
    for blob in [NetBlob::Peers, NetBlob::Anchors] {
        r.bridge.save(blob, b"a").unwrap();
        r.bridge.backup(blob).unwrap();
        r.bridge.remove(blob).unwrap();
        assert_eq!(load(&r.bridge, blob).await.unwrap(), None);
    }
    r.bridge.save(NetBlob::Bans, b"{}").unwrap();
    bounded(r.bridge.flush()).await.unwrap();
    assert_eq!(r.gated.commits(), 1, "only the ban list");
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"stored"), "nothing written");
    assert_eq!(r.stored(NetBlob::Anchors, false), None);
    assert_eq!(r.stored(NetBlob::Bans, false), some(b"{}"));
    assert_eq!(load(&r.bridge, NetBlob::Bans).await.unwrap(), some(b"{}"));
}

struct NoResolver;

impl Resolver for NoResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _max: usize,
        _allow_lookup: bool,
    ) -> Pin<Box<dyn Future<Output = Vec<NetAddr>> + Send + 'a>> {
        Box::pin(async { Vec::new() })
    }
}

struct Quiet;

impl dash_p2p::NetEvents for Quiet {
    fn wake(&self) {}
    fn initialize(&self, _: &NetCore, _: &PeerHandle, _: ServiceFlags) {}
    fn finalize(&self, _: &NetCore, _: &PeerHandle) {}
}

/// A core on the rig's bridge, built off the runtime's workers. Its construction saves the peers
/// and then the ban list, so with the gate shut the peers save is in flight and the ban list's
/// is queued.
async fn net_core(r: &Rig) -> Arc<NetCore> {
    let cfg = NetConfig::new(chain_setup(&ClientConfig::regtest()).unwrap(), ServiceFlags::NONE);
    let (bridge, rt) = (Arc::clone(&r.bridge), Handle::current());
    let core = tokio::task::spawn_blocking(move || {
        NetCore::new(cfg, rt, bridge, Arc::new(NoResolver), Arc::new(SystemClock), Arc::new(Quiet))
    });
    let core = bounded(core).await.unwrap().unwrap();
    r.bridge.set_core(&core);
    core
}

fn now() -> i64 {
    SystemClock.node_now().0
}

/// A ban whose save waits on a full queue, NetCore's `dump_mutex` locked, makes progress when the
/// writer commits and when the writer's failure path marks the ban list dirty: that path takes
/// only the ban list's lock, never `dump_mutex`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ban_save_on_full_queue_makes_progress() {
    let r = rig();
    let core = net_core(&r).await;
    r.gated.started(1).await;
    // The core saved its ban list at construction; a backup after it keeps the next ban
    // list save from replacing that op, so it needs space.
    r.bridge.backup(NetBlob::Bans).unwrap();
    while queued(&r.bridge) < NETSTORE_QUEUE {
        r.bridge.backup(NetBlob::Anchors).unwrap();
    }
    let mut waits = r.bridge.hooks.waits.subscribe();
    let ban = |ip: u8| {
        let core = Arc::clone(&core);
        tokio::task::spawn_blocking(move || {
            core.ban(SubNet::single(NetAddr::ipv4([10, 0, 0, ip])), 0, false)
        })
    };
    let first = ban(1);
    bounded(waits.wait_for(|n| *n >= 1)).await.unwrap();
    r.gated.open(1);
    bounded(first).await.unwrap();
    assert_eq!(queued(&r.bridge), NETSTORE_QUEUE, "the ban list's save joined the queue");

    r.gated.open(1);
    r.gated.started(3).await;
    r.bridge.backup(NetBlob::Bans).unwrap();
    let second = ban(2);
    bounded(waits.wait_for(|n| *n >= 2)).await.unwrap();
    r.store.fail_next_write();
    r.gated.open(1);
    bounded(second).await.unwrap();
    assert!(r.fail_stop.is_tripped());
    assert_eq!(core.banlist().take_dump(now()).map(|e| e.len()), Some(2), "left dirty");
}

/// B-1: an op in flight at a close that commits before a flush is polled moves `committed` to its
/// own seq only, never past the ops the close dropped; flushes from before and after the close
/// fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_keeps_committed_below_dropped_ops() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Anchors, b"b").unwrap();
    r.bridge.save(NetBlob::Bans, b"c").unwrap();
    let mut before = Box::pin(r.bridge.flush());
    assert!(poll!(&mut before).is_pending());
    r.bridge.close();
    r.gated.open(NETSTORE_QUEUE);
    committed_at(&r.bridge, 1).await;
    assert!(bounded(before).await.is_err(), "Anchors and Bans were dropped");
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"a"));
    assert_eq!(r.gated.commits(), 1);
}

/// B-1: a replaced op in flight at a close, carrying seqs 2 to 4, commits below the seq 3 op the
/// close dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_coalesced_op_commits_below_a_dropped_op() {
    let r = rig();
    r.bridge.save(NetBlob::Bans, b"x").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.bridge.save(NetBlob::Bans, b"b").unwrap();
    r.bridge.save(NetBlob::Peers, b"c").unwrap();
    assert_eq!(queued(&r.bridge), 3, "c replaced a");
    r.gated.open(1);
    r.gated.started(2).await;
    assert_eq!(r.bridge.progress.borrow().committed, 1);
    r.bridge.close();
    r.gated.open(1);
    committed_at(&r.bridge, 2).await;
    assert_eq!(r.stored(NetBlob::Peers, false), some(b"c"));
    assert_eq!(r.stored(NetBlob::Bans, false), some(b"x"), "b was dropped");
}

/// B-1: once closed, an idle bridge's flush fails too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flush_after_close_fails_on_an_idle_bridge() {
    let r = rig();
    r.gated.open(NETSTORE_QUEUE);
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    bounded(r.bridge.flush()).await.unwrap();
    r.bridge.close();
    assert!(bounded(r.bridge.flush()).await.is_err());
}

/// M-1: a latch that lands while a close is between setting its end and publishing it stays the
/// end, both in the state and in the progress a flush reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_latch_wins_over_a_racing_close() {
    let r = rig();
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.gated.started(1).await;
    r.bridge.save(NetBlob::Anchors, b"b").unwrap();
    let (paused, mut at_close) = tokio::sync::mpsc::unbounded_channel();
    let (go, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    r.bridge.hooks.on_publish(move |end| {
        if matches!(end, End::Closed) {
            paused.send(()).unwrap();
            gate.lock().recv_timeout(WAIT).unwrap();
        }
    });
    let bridge = Arc::clone(&r.bridge);
    let closing = tokio::task::spawn_blocking(move || bridge.close());
    bounded(at_close.recv()).await.unwrap();
    assert!(matches!(r.bridge.state.lock().end, Some(End::Closed)));
    r.store.fail_next_write();
    r.gated.open(1);
    let mut progress = r.bridge.progress.subscribe();
    bounded(progress.wait_for(|p| matches!(p.end, Some(End::Latched(_))))).await.unwrap();
    go.send(()).unwrap();
    bounded(closing).await.unwrap();
    assert!(matches!(r.bridge.progress.borrow().end, Some(End::Latched(_))), "not Closed");
    assert!(matches!(r.bridge.state.lock().end, Some(End::Latched(_))));
    let e = bounded(r.bridge.flush()).await.unwrap_err();
    assert!(e.to_string().contains("failed write"), "{e}");
    assert!(r.fail_stop.is_tripped());
}

/// Runs its function with the module path of each event logged on the thread whose default it is.
struct Probe<F>(F);

impl<F: Fn(&str) + Send + Sync + 'static> Probe<F> {
    /// The probe as this thread's default. A second dispatch stays live, as in `LogLines`, so
    /// tracing never takes its one-dispatcher path, where a callsite first reached on another
    /// thread is cached as wanted by no one.
    fn set(self) -> (tracing::Dispatch, tracing::subscriber::DefaultGuard) {
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let guard = tracing::subscriber::set_default(self);
        tracing::callsite::rebuild_interest_cache();
        (second, guard)
    }
}

impl<F: Fn(&str) + Send + Sync + 'static> tracing::Subscriber for Probe<F> {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if let Some(module) = event.metadata().module_path() {
            (self.0)(module);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// M-1: a caller that arrives while a latch logs its failure finds the bridge open, or ended with
/// the fail-stop tripped and the lost ban list save marked dirty; never the end first. The fail-stop
/// trips while the latch keeps the state lock, with the list already dirty. The runtime has one
/// thread, so the latch runs where the probe is the default.
#[tokio::test(flavor = "current_thread")]
async fn a_caller_sees_a_latch_only_after_its_effects() {
    let netstore = module_path!().strip_suffix("::tests").unwrap();
    let fail_stop_module = std::any::type_name::<SpvFailStop>().rsplit_once("::").unwrap().0;
    let r = rig();
    let core = net_core(&r).await;
    r.gated.started(1).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let trips = Arc::new(Mutex::new(Vec::new()));
    let probe = {
        let (bridge, fail_stop) = (Arc::clone(&r.bridge), Arc::clone(&r.fail_stop));
        let (core, seen, trips) = (Arc::clone(&core), Arc::clone(&seen), Arc::clone(&trips));
        let dirty = move || {
            let dirty = core.banlist().take_dump(now()).is_some();
            if dirty {
                core.banlist().mark_dirty();
            }
            dirty
        };
        Probe(move |module: &str| {
            if module == netstore {
                let saw_end = bridge.backup(NetBlob::Anchors).is_err();
                let effects = saw_end.then(|| (fail_stop.is_tripped(), dirty()));
                seen.lock().push(effects);
            } else if module == fail_stop_module {
                // The latch may keep the state lock here, so this must not call the bridge.
                trips.lock().push((bridge.state.try_lock().is_none(), dirty()));
            }
        })
    };
    let probing = probe.set();
    r.store.fail_next_write();
    r.gated.open(1);
    assert!(bounded(r.bridge.flush()).await.is_err());
    drop(probing);
    let seen = seen.lock();
    assert!(!seen.is_empty(), "the latch logged");
    assert!(seen.iter().flatten().all(|&e| e == (true, true)), "{seen:?}");
    let trips = trips.lock();
    assert_eq!(*trips, [(true, true)], "the trip, under the state lock and after the dirty mark");
    assert!(r.fail_stop.is_tripped());
    assert!(core.banlist().take_dump(now()).is_some(), "still dirty after the probe");
}

/// m-1: a ban list save the core saw accepted, dropped by a failing peers commit, leaves the
/// core's ban list dirty through the bridge; a peers-only failure leaves a clean list clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_ban_list_save_marks_the_list_dirty() {
    let r = rig();
    let core = net_core(&r).await;
    r.gated.started(1).await;
    assert_eq!(queued(&r.bridge), 2, "the core's peers and ban list saves");
    r.store.fail_next_write();
    r.gated.open(1);
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert!(core.banlist().take_dump(now()).is_some(), "the dropped save left it dirty");

    let r = rig();
    let core = net_core(&r).await;
    r.gated.open(2);
    bounded(r.bridge.flush()).await.unwrap();
    assert!(core.banlist().take_dump(now()).is_none(), "clean after the core's save");
    r.bridge.save(NetBlob::Peers, b"a").unwrap();
    r.store.fail_next_write();
    r.gated.open(1);
    assert!(bounded(r.bridge.flush()).await.is_err());
    assert!(r.fail_stop.is_tripped());
    assert!(core.banlist().take_dump(now()).is_none(), "no ban list save was lost");
}

/// m-2: only a runtime worker is on the runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_runtime_tells_a_worker_from_other_threads() {
    let rt = Handle::current();
    assert!(!off_runtime(&rt), "a runtime worker");
    let h = rt.clone();
    let pool = tokio::task::spawn_blocking(move || off_runtime(&h));
    assert!(bounded(pool).await.unwrap(), "a blocking-pool thread");
    let plain = tokio::task::spawn_blocking(move || {
        std::thread::spawn(move || off_runtime(&rt)).join().unwrap()
    });
    assert!(bounded(plain).await.unwrap(), "a plain thread");
}

#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "NetStore::load on a runtime worker")]
async fn load_on_a_runtime_worker_panics() {
    let r = rig();
    let _ = r.bridge.load(NetBlob::Peers);
}

#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "NetStore write waited on a runtime worker")]
async fn a_full_queue_wait_on_a_runtime_worker_panics() {
    let r = rig();
    for _ in 0..NETSTORE_QUEUE {
        r.bridge.backup(NetBlob::Peers).unwrap();
    }
    let _ = r.bridge.backup(NetBlob::Peers);
}

/// Starts `load(blob)` off the runtime's workers and waits until it waits for the store to
/// reopen; it fails if the load returns first.
async fn load_waiting(
    bridge: &Bridge<SpvStore>,
    gated: &Gated<SpvStore>,
    blob: NetBlob,
) -> tokio::task::JoinHandle<io::Result<Option<Vec<u8>>>> {
    let mut reading = {
        let bridge = Arc::clone(bridge);
        tokio::task::spawn_blocking(move || bridge.load(blob))
    };
    let mut reopens = gated.reopens.subscribe();
    bounded(async {
        tokio::select! {
            _ = reopens.wait_for(|n| *n >= 1) => {}
            read = &mut reading => panic!("the load returned while the store was closed: {read:?}"),
        }
    })
    .await;
    reading
}

/// DEC-3106 (2): a `load` the stop's closed store refuses waits for the reopen, then returns the
/// stored image; it never reads a refusal as "no image".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_load_during_a_stop_returns_the_stored_image_after_the_reopen() {
    let (bridge, gated, store, _) = spv_rig();
    store
        .run(|s| s.commit_net(&NetWrite::Save(NetBlob::Peers, b"a".as_slice().into())))
        .await
        .unwrap();
    let closed = store.close();
    let reading = load_waiting(&bridge, &gated, NetBlob::Peers).await;
    drop(closed);
    assert_eq!(bounded(reading).await.unwrap().unwrap(), some(b"a"));
    bridge.close();
}

/// DEC-3106 (2): a `load` waiting for the reopen returns the end error once the bridge ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_load_returns_the_end_error_once_the_bridge_ends() {
    let (bridge, gated, store, _) = spv_rig();
    let _closed = store.close();
    let reading = load_waiting(&bridge, &gated, NetBlob::Peers).await;
    bridge.close();
    let e = bounded(reading).await.unwrap().unwrap_err();
    assert_eq!(e.to_string(), "NetStore closed");
}

/// Rows during a runtime's teardown: every job is refused as `ShuttingDown`, as a cancelled
/// `spawn_blocking` reads, while no stop has the store closed.
#[derive(Default)]
struct TearingDown {
    commits: watch::Sender<usize>,
}

impl NetRows for Arc<TearingDown> {
    async fn commit(&self, _: NetWrite) -> StorageResult<()> {
        self.commits.send_modify(|n| *n += 1);
        Err(StorageError::ShuttingDown)
    }

    async fn read(&self, _: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        Err(StorageError::ShuttingDown)
    }

    async fn reopened(&self) {}

    async fn torn_down(&self) -> bool {
        true
    }
}

/// S7a r2 n-1: while the runtime tears down, a refused read returns its error and a refused
/// commit closes the bridge, never retrying in a loop until the task is dropped. The load runs on
/// its own thread, so a load that never returns fails the test instead of stalling the runtime.
/// S7b r1 m-1: the op the writer gave up ends with the bridge, logged, its seq dropped. The
/// writer runs on this thread, where the log is captured.
#[tokio::test(flavor = "current_thread")]
async fn a_runtime_teardown_stops_the_writer() {
    let rows = Arc::new(TearingDown::default());
    let bridge =
        SpvNetStore::new(Arc::clone(&rows), Handle::current(), SpvFailStop::shared(), true);
    let read = {
        let (bridge, (tx, rx)) = (Arc::clone(&bridge), tokio::sync::oneshot::channel());
        std::thread::spawn(move || tx.send(bridge.load(NetBlob::Peers)));
        bounded(rx).await.unwrap()
    };
    assert!(read.is_err(), "a teardown's refusal is no image");
    assert!(bridge.state.lock().end.is_none());
    let logs = LogLines::capture();
    bridge.save(NetBlob::Peers, b"a").unwrap();
    assert!(bounded(bridge.flush()).await.is_err(), "the writer kept retrying");
    {
        let st = bridge.state.lock();
        assert!(matches!(st.end, Some(End::Closed)));
        assert!(st.queue.is_empty() && !st.in_flight, "the given-up op is kept as finishing");
        assert_eq!(st.dropped_from, Some(st.accepted), "its seq is not dropped");
    }
    assert_eq!(*rows.commits.borrow(), 1, "the refused commit was retried");
    let lines = logs.take();
    assert!(
        lines.iter().any(|l| l.ends_with("NetStore closed before writing peers.dat")),
        "{lines:?}"
    );
}

/// The default teardown probe: `false` on a live runtime, `true` once it has shut down.
#[test]
fn the_teardown_probe_sees_a_runtime_shut_down() {
    let dir = tempfile::tempdir().unwrap();
    let rows = MemRows(Arc::new(mem_store(&dir)));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
    let handle = rt.handle().clone();
    assert!(!rt.block_on(rows.torn_down()));
    rt.shutdown_background();
    let _entered = handle.enter();
    let probe = std::pin::pin!(rows.torn_down());
    assert_eq!(futures::FutureExt::now_or_never(probe), Some(true));
}
