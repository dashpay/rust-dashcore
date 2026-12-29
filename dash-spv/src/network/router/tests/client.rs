//! S7b: the router built on the client's store through its factory (PLAN-r3 §2.9), its start and
//! stop placement, `shutdown`, `reset_addresses` before a clear, the `Drop` fallback, and the
//! penalties none of them adds or drops (DEC-2741 (a), DEC-2745).

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::OnceLock;

use dash_chain::FailStop as _;
use dash_kv::MemoryEngine;
use dash_p2p::{NetBlob, NetStore, SubNet};
use key_wallet::wallet::managed_wallet_info::ManagedWalletInfo;
use key_wallet_manager::WalletManager;
use tokio::sync::{watch, RwLock, Semaphore};

use super::super::netstore::{NetRows, SpvNetStore};
use super::dial::known;
use super::*;
use crate::client::{DashSpvClient, FailStopSource, NetworkFactory};
use crate::error::{StorageError, StorageResult};
use crate::storage::store::net::tests::mem_store;
use crate::storage::store::net::NetWrite;
use crate::storage::store::Store;
use crate::test_utils::at_line;

/// Every wait here ends within this, or the test fails.
const WAIT: Duration = Duration::from_secs(30);

async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, f).await.expect("a bounded wait ran out")
}

fn deps() -> RouterDeps {
    RouterDeps {
        rt: Handle::current(),
        resolver: Arc::new(NoResolver),
        clock: Arc::new(Shifted::default()),
    }
}

/// A router through the factory on `store`.
async fn routed(store: &SpvStore) -> SpvRouter {
    let config = ClientConfig::regtest();
    let built = deps().build(&config, store.clone(), Handle::current(), SpvFailStop::shared());
    bounded(built).await.expect("a router")
}

/// `load` off the runtime's workers, as every caller makes it.
async fn load(r: &SpvRouter, blob: NetBlob) -> Option<Vec<u8>> {
    let store = r.store.clone();
    bounded(tokio::task::spawn_blocking(move || store.load(blob))).await.unwrap().unwrap()
}

fn stored(store: &SpvStore, blob: NetBlob) -> Option<Vec<u8>> {
    store.store().net_read(blob, false).unwrap()
}

/// Opens the store in `dir` once every earlier handle has released its directory lock: after a
/// drop, whose release comes later. After `shutdown` or an error exit, `opened` tries once.
async fn reopened(dir: &Path) -> SpvStore {
    bounded(async {
        loop {
            match SpvStore::open(dir) {
                Ok(store) => return store,
                Err(_) => tokio::task::yield_now().await,
            }
        }
    })
    .await
}

fn opened(dir: &Path) -> SpvStore {
    SpvStore::open(dir).expect("the directory opens again")
}

/// What a test reads of the router a client's factory built, kept weakly.
#[derive(Default)]
struct Seen {
    core: OnceLock<Weak<NetCore>>,
    shared: OnceLock<Weak<Shared>>,
    bridge: OnceLock<Weak<dyn Bridge>>,
    store: OnceLock<SpvStoreWeak>,
}

type SpvStoreWeak = Box<dyn Fn() -> Option<SpvStore> + Send + Sync>;

impl Seen {
    fn core(&self) -> Arc<NetCore> {
        self.core.get().and_then(Weak::upgrade).expect("the core")
    }

    fn shared(&self) -> Arc<Shared> {
        self.shared.get().and_then(Weak::upgrade).expect("the router")
    }

    fn bridge(&self) -> Arc<dyn Bridge> {
        self.bridge.get().and_then(Weak::upgrade).expect("the bridge")
    }

    fn store(&self) -> Option<SpvStore> {
        self.store.get().and_then(|upgrade| upgrade())
    }
}

/// The router factory, recording what it built.
struct Spy(Arc<Seen>);

impl NetworkFactory<SpvRouter> for Spy {
    async fn build(
        self,
        config: &ClientConfig,
        store: SpvStore,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
    ) -> crate::error::Result<SpvRouter> {
        let weak = store.downgrade();
        let _ = self.0.store.set(Box::new(move || SpvStore::upgrade(&weak)));
        let r = deps().build(config, store, rt, fail_stop).await?;
        let _ = self.0.core.set(Arc::downgrade(&r.core));
        let _ = self.0.shared.set(Arc::downgrade(&r.shared));
        let _ = self.0.bridge.set(Arc::downgrade(&r.store));
        Ok(r)
    }
}

type Client = DashSpvClient<WalletManager<ManagedWalletInfo>, SpvRouter>;

fn client_config(dir: &Path) -> ClientConfig {
    ClientConfig::regtest().without_masternodes().with_storage_path(dir)
}

async fn client_with(
    dir: &Path,
    factory: impl NetworkFactory<SpvRouter>,
) -> crate::error::Result<Client> {
    client_on(client_config(dir), factory).await
}

async fn client_on(
    config: ClientConfig,
    factory: impl NetworkFactory<SpvRouter>,
) -> crate::error::Result<Client> {
    let wallet = Arc::new(RwLock::new(WalletManager::new(dashcore::Network::Regtest)));
    DashSpvClient::new_with(config, factory, wallet, vec![]).await
}

/// A router client and what its factory built.
async fn client(dir: &Path) -> (Client, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let client = client_with(dir, Spy(seen.clone())).await.expect("a client");
    (client, seen)
}

/// m30 and DEC-3065 Q2 (a): the factory's construction writes committed the peers and ban rows,
/// and no chain row. `start` reads the anchors off the runtime's workers (this runtime has one
/// thread, where `load` asserts) and sees the pending image: the store is closed, so a read of it
/// would wait for the reopen. It removes them, which commits once the store reopens.
#[tokio::test(flavor = "current_thread")]
async fn start_with_anchors_through_factory() {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    let r = routed(&store).await;
    assert!(stored(&store, NetBlob::Peers).is_some() && stored(&store, NetBlob::Bans).is_some());
    assert!(store.view().active.hi.is_none() && !store.store().marker_stored(), "a chain row");
    let closed = store.close();
    r.store.save(NetBlob::Anchors, b"pending").unwrap();
    bounded(r.start()).await;
    assert_eq!(load(&r, NetBlob::Anchors).await, None, "the anchors were not removed");
    drop(closed);
    bounded(r.store.flush()).await.unwrap();
    assert_eq!(stored(&store, NetBlob::Anchors), None);
    bounded(r.shutdown()).await.unwrap();
}

/// S5P: `with_router` builds the router on the client's store, with the host's runtime, resolver
/// and clock: its construction writes are the directory's peers and ban rows once it shuts down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_router_builds_on_the_clients_store() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = Arc::new(RwLock::new(WalletManager::new(dashcore::Network::Regtest)));
    let config = client_config(dir.path());
    let client = DashSpvClient::with_router(config, RouterDeps::new(), wallet, vec![]);
    let client: Client = bounded(client).await.expect("a client");
    bounded(client.shutdown()).await.unwrap();
    let store = opened(dir.path());
    assert!(stored(&store, NetBlob::Peers).is_some() && stored(&store, NetBlob::Bans).is_some());
}

/// S7b r2 n-1: a `start` after `shutdown` does nothing, and so does one that waited on the session
/// lock while `shutdown` began: no drain or dial task runs again on the shut core, and the
/// supervisor a `start` resets is kept.
#[tokio::test(flavor = "current_thread")]
async fn a_start_after_shutdown_does_nothing() {
    for racing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = opened(dir.path());
        let r = routed(&store).await;
        r.shared.supervisor.lock().round = 7;
        if racing {
            let guard = r.session.lock().await;
            let release = async {
                tokio::task::yield_now().await;
                drop(guard);
            };
            let (shut, (), ()) =
                bounded(async { tokio::join!(r.shutdown(), r.start(), release) }).await;
            shut.unwrap();
        } else {
            bounded(r.shutdown()).await.unwrap();
            bounded(r.start()).await;
        }
        assert!(r.drain.lock().is_none(), "a drain runs after the shutdown, racing: {racing}");
        assert!(
            r.dialing.lock().is_none(),
            "a dial task runs after the shutdown, racing: {racing}"
        );
        assert_eq!(r.shared.supervisor.lock().round, 7, "a start ran, racing: {racing}");
    }
}

/// A bridge that records its calls and keeps nothing. Each write, `flush` and `closed` takes one
/// of `room`'s permits, and waits for one after counting itself in `waits`.
struct Calls {
    made: Mutex<Vec<&'static str>>,
    fails: bool,
    room: Semaphore,
    waits: watch::Sender<usize>,
}

impl Calls {
    fn new(fails: bool) -> Arc<Self> {
        Arc::new(Self {
            made: Mutex::default(),
            fails,
            room: Semaphore::new(1 << 20),
            waits: watch::Sender::default(),
        })
    }

    async fn take(&self) {
        if self.room.available_permits() == 0 {
            self.waits.send_modify(|n| *n += 1);
        }
        self.room.acquire().await.unwrap().forget();
    }

    fn wrote(&self, call: &'static str) -> io::Result<()> {
        if self.take().now_or_never().is_none() {
            futures::executor::block_on(self.room.acquire()).unwrap().forget();
        }
        self.made.lock().push(call);
        Ok(())
    }

    /// Forgets the calls so far and leaves room for `n` more.
    fn restart(&self, n: usize) {
        self.made.lock().clear();
        self.room.forget_permits(usize::MAX);
        self.room.add_permits(n);
    }
}

/// Gives a failed test's waiting writes room, so its runtime can end.
struct Unblock(Arc<Calls>);

impl Drop for Unblock {
    fn drop(&mut self) {
        self.0.room.add_permits(1 << 20);
    }
}

impl NetStore for Calls {
    fn load(&self, _: NetBlob) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn save(&self, _: NetBlob, _: &[u8]) -> io::Result<()> {
        self.wrote("save")
    }

    fn remove(&self, _: NetBlob) -> io::Result<()> {
        self.wrote("remove")
    }

    fn backup(&self, _: NetBlob) -> io::Result<()> {
        self.wrote("backup")
    }
}

impl Bridge for Calls {
    fn flush(&self) -> Pin<Box<dyn Future<Output = StorageResult<()>> + Send + '_>> {
        self.made.lock().push("flush");
        let failed = self.fails.then(|| StorageError::WriteFailed("planted".into()));
        Box::pin(async move {
            self.take().await;
            failed.map_or(Ok(()), Err)
        })
    }

    fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.made.lock().push("closed");
        Box::pin(self.take())
    }
}

/// `stop`, `shutdown` or `reset_addresses`; `shutdown`'s result as its text.
async fn end(r: &SpvRouter, how: &str) -> Result<(), String> {
    match how {
        "stop" => r.stop().await,
        "reset" => r.reset_addresses().await,
        _ => return r.shutdown().await.map_err(|e| e.to_string()),
    }
    Ok(())
}

/// BL-1224: a `stop`, a second `shutdown` or a `reset_addresses` on a shared handle waits for the
/// first `shutdown` and saves nothing after its final flush. The second `shutdown` returns the
/// first's result.
#[tokio::test(flavor = "current_thread")]
async fn nothing_saves_after_the_final_flush() {
    for (late, fails) in
        ["stop", "shutdown", "reset"].into_iter().flat_map(|l| [(l, false), (l, true)])
    {
        let case = format!("{late}, failing: {fails}");
        let calls = Calls::new(fails);
        let _unblock = Unblock(calls.clone());
        let r = SpvRouter::build(&ClientConfig::regtest(), deps(), calls.clone()).unwrap();
        bounded(r.start()).await;
        calls.restart(0);
        let mut first = Box::pin(end(&r, "shutdown"));
        let mut waits = calls.waits.subscribe();
        while !calls.made.lock().contains(&"closed") {
            calls.room.add_permits(1);
            tokio::select! {
                _ = &mut first => panic!("{case}: the shutdown did not wait for the close"),
                n = bounded(waits.changed()) => n.unwrap(),
            }
        }
        let mut second = Box::pin(end(&r, late));
        for _ in 0..64 {
            assert!((&mut second).now_or_never().is_none(), "{case}: did not wait");
            tokio::task::yield_now().await;
        }
        calls.room.add_permits(1 << 20);
        let (first, second) = bounded(async { tokio::join!(first, second) }).await;
        let failed = Err("Write failed: planted".to_string());
        assert_eq!(
            first,
            if fails {
                failed
            } else {
                Ok(())
            },
            "{case}"
        );
        let same = late != "shutdown" || second == first;
        assert!(same, "{case}: {second:?}");
        assert_eq!(bounded(end(&r, late)).await, second, "{case}: once it finished");
        let made = calls.made.lock();
        assert!(made.contains(&"save"), "{case}: the shutdown saved nothing");
        assert!(made.ends_with(&["flush", "closed"]), "{case}: {made:?}");
        assert_eq!(made.iter().filter(|c| **c == "closed").count(), 1, "{case}: {made:?}");
    }
}

/// BL-1224: a `start`, `stop` or `shutdown` whose future is dropped at any of its bridge calls
/// lets no save past the next `shutdown`'s final flush, and that `shutdown` succeeds.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_call_saves_nothing_after_the_final_flush() {
    for (first, late, least) in [
        ("start", "reset", 1),
        ("start", "shutdown", 1),
        ("stop", "reset", 1),
        ("stop", "shutdown", 1),
        ("shutdown", "stop", 4),
        ("shutdown", "reset", 4),
        ("shutdown", "shutdown", 4),
    ] {
        for room in 0.. {
            let case = format!("{first} dropped at call {room}, then {late}");
            let calls = Calls::new(false);
            let _unblock = Unblock(calls.clone());
            let r = SpvRouter::build(&ClientConfig::regtest(), deps(), calls.clone()).unwrap();
            if first != "start" {
                bounded(r.start()).await;
            }
            calls.restart(room);
            let mut waits = calls.waits.subscribe();
            let dropped = tokio::select! {
                () = async {
                    match first {
                        "start" => r.start().await,
                        first => end(&r, first).await.unwrap(),
                    }
                } => false,
                n = bounded(waits.changed()) => n.is_ok(),
            };
            if !dropped {
                assert!(room >= least, "{case}: only {room} calls");
                break;
            }
            let mut late = Box::pin(end(&r, late));
            let mut done = None;
            for _ in 0..64 {
                if done.is_none() {
                    done = (&mut late).now_or_never();
                }
                tokio::task::yield_now().await;
            }
            // A dropped `start` lets go of the session; the others keep it until they are through.
            assert!(first == "start" || done.is_none(), "{case}: did not wait");
            calls.room.add_permits(1 << 20);
            let done = match done {
                Some(done) => {
                    drop(late);
                    done
                }
                None => bounded(late).await,
            };
            assert_eq!(done, Ok(()), "{case}");
            assert_eq!(bounded(end(&r, "shutdown")).await, Ok(()), "{case}");
            drop(r);
            let made = calls.made.lock();
            assert!(made.ends_with(&["flush", "closed"]), "{case}: {made:?}");
            assert_eq!(made.iter().filter(|c| **c == "closed").count(), 1, "{case}: {made:?}");
        }
    }
}

/// BL-1224: a `stop` dropped while it waits for the router's tasks keeps the session, and one
/// dropped while it waits for the session keeps its place there. Both run to their end.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_stop_keeps_the_session_or_its_place() {
    let calls = Calls::new(false);
    let r = SpvRouter::build(&ClientConfig::regtest(), deps(), calls.clone()).unwrap();
    for waits in ["for the tasks", "for the session"] {
        bounded(r.start()).await;
        calls.restart(1 << 20);
        let guard = r.session.lock().await;
        let guard = (waits == "for the session").then_some(guard);
        assert!(r.stop().now_or_never().is_none(), "{waits}: did not wait");
        assert!(r.session.try_lock().is_err(), "{waits}: the session is free");
        drop(guard);
        drop(bounded(r.session.lock()).await);
        let made = calls.made.lock();
        assert!(made.contains(&"save") && made.ends_with(&["flush"]), "{waits}: {made:?}");
    }
    bounded(r.shutdown()).await.unwrap();
}

/// AddrMan comes back after a restart on the same directory, opened as soon as `shutdown` returns:
/// on this runtime the writer cannot end before the open unless `shutdown` awaited it.
#[tokio::test(flavor = "current_thread")]
async fn a_restart_reloads_addrman() {
    let dir = tempfile::tempdir().unwrap();
    let store = opened(dir.path());
    let r = routed(&store).await;
    let added = known(&r, 3);
    bounded(r.shutdown()).await.unwrap();
    drop((r, store));
    let r = routed(&opened(dir.path())).await;
    assert_eq!(r.core.addrman().size(None, None), added.len(), "AddrMan was not reloaded");
    bounded(r.shutdown()).await.unwrap();
}

/// A5: `clear_storage` forgets AddrMan and the banned list, and the peers and ban rows go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clear_storage_forgets_addrman_and_the_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (client, seen) = client(dir.path()).await;
    let core = seen.core();
    known_on(&core, 2);
    let banning = core.clone();
    bounded(tokio::task::spawn_blocking(move || {
        banning.ban(SubNet::single(NetAddr::ipv4(IP)), 0, false);
        banning.dump();
    }))
    .await
    .unwrap();
    bounded(seen.bridge().flush()).await.unwrap();
    let store = seen.store().expect("the store");
    assert_eq!(core.banlist().banned(now(&core)).len(), 1);
    assert!(stored(&store, NetBlob::Peers).is_some() && stored(&store, NetBlob::Bans).is_some());
    bounded(client.clear_storage()).await.unwrap();
    assert_eq!(core.addrman().size(None, None), 0, "AddrMan was kept");
    assert!(core.banlist().banned(now(&core)).is_empty(), "a ban was kept");
    assert_eq!((stored(&store, NetBlob::Peers), stored(&store, NetBlob::Bans)), (None, None));
    drop((core, store));
    bounded(client.shutdown()).await.unwrap();
}

fn known_on(core: &NetCore, n: u8) {
    let now = core.clock().node_now().0;
    let source = NetAddr::internal("test").expect("a name");
    for first in 1..=n {
        let addr = Address {
            service: Service::new(NetAddr::ipv4([first, 9, 0, 1]), 19899),
            services: ServiceFlags::NODE_NETWORK,
            time: now as u32,
        };
        assert!(core.addrman().add(&[addr], &source, 0, now), "AddrMan took it");
    }
}

fn now(core: &NetCore) -> i64 {
    core.clock().node_now().0
}

/// A client that never ran shuts down at once: its construction rows stay, nothing warns of a
/// dropped router, and the directory opens again at once (one thread, as in
/// `a_restart_reloads_addrman`).
#[tokio::test(flavor = "current_thread")]
async fn shutdown_of_a_client_that_never_ran() {
    let dir = tempfile::tempdir().unwrap();
    let (client, seen) = client(dir.path()).await;
    let logs = LogLines::capture();
    bounded(client.shutdown()).await.unwrap();
    assert!(!logs.take().iter().any(|l| l.contains("dropped without")), "the fallback ran");
    drop(seen);
    let store = opened(dir.path());
    assert!(stored(&store, NetBlob::Peers).is_some() && stored(&store, NetBlob::Bans).is_some());
}

/// The rows over a real store, a `peers.dat` save once the core is interrupted kept pending at a gate.
struct Stalling {
    store: SpvStore,
    core: OnceLock<Weak<NetCore>>,
    gate: Semaphore,
    stalled: watch::Sender<usize>,
}

impl NetRows for Arc<Stalling> {
    async fn commit(&self, w: NetWrite) -> StorageResult<()> {
        let interrupted = self.core.get().and_then(Weak::upgrade).is_some_and(|c| c.interrupted());
        if interrupted && matches!(w, NetWrite::Save(NetBlob::Peers, _)) {
            self.stalled.send_modify(|n| *n += 1);
            self.gate.acquire().await.unwrap().forget();
        }
        self.store.commit(w).await
    }

    async fn read(&self, blob: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        self.store.read(blob).await
    }

    async fn reopened(&self) {
        self.store.reopened().await
    }
}

/// `shutdown` returns only once the core's final dump has committed: its anchors save, queued
/// behind a `peers.dat` save the test keeps pending, is in the store when it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_flushes_the_final_dump() {
    let dir = tempfile::tempdir().unwrap();
    let store = opened(dir.path());
    let rows = Arc::new(Stalling {
        store: store.clone(),
        core: OnceLock::new(),
        gate: Semaphore::new(0),
        stalled: watch::Sender::default(),
    });
    let bridge = SpvNetStore::new(rows.clone(), Handle::current(), SpvFailStop::shared(), true);
    let r = bounded(SpvRouter::on_bridge(&ClientConfig::regtest(), deps(), bridge)).await.unwrap();
    let _ = rows.core.set(Arc::downgrade(&r.core));
    bounded(r.start()).await;
    assert_eq!(stored(&store, NetBlob::Anchors), None);
    let r = Arc::new(r);
    let shutdown = tokio::spawn({
        let r = r.clone();
        async move { r.shutdown().await }
    });
    bounded(rows.stalled.subscribe().wait_for(|n| *n >= 1)).await.unwrap();
    rows.gate.add_permits(Semaphore::MAX_PERMITS);
    bounded(shutdown).await.unwrap().unwrap();
    assert!(stored(&store, NetBlob::Anchors).is_some(), "the final dump was not flushed");
}

/// The fallback of a router dropped without `shutdown` warns and shuts it down in the background:
/// the dump lands and the store is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_router_warns_and_shuts_down() {
    let dir = tempfile::tempdir().unwrap();
    let store = opened(dir.path());
    let r = routed(&store).await;
    let added = known(&r, 2);
    let logs = LogLines::capture();
    drop((r, store));
    let lines = logs.take();
    assert!(lines.iter().any(|l| l.contains("dropped without its shutdown")), "{lines:?}");
    let r = routed(&reopened(dir.path()).await).await;
    assert_eq!(r.core.addrman().size(None, None), added.len(), "the fallback's dump was lost");
    bounded(r.shutdown()).await.unwrap();
}

/// With its runtime gone, a dropped router's fallback cannot run: it warns that the dump is lost
/// and closes the bridge, and the directory opens again (S7a r2 n-2).
#[test]
fn a_router_dropped_with_no_runtime_closes_its_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build();
    let rt = rt.unwrap();
    let store = opened(dir.path());
    let r = rt.block_on(routed(&store));
    let weak = store.downgrade();
    drop((rt, store));
    let logs = LogLines::capture();
    drop(r);
    let lines = logs.take();
    assert!(lines.iter().any(|l| l.contains("dropped without its shutdown")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("its final dump is lost")), "{lines:?}");
    assert_eq!(weak.strong_count(), 0, "the store was kept");
    drop(opened(dir.path()));
}

/// n-2: a router client dropped without `shutdown` releases its store, and the directory opens
/// again in this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_router_client_releases_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (client, seen) = client(dir.path()).await;
    drop((client, seen));
    drop(reopened(dir.path()).await);
}

/// The memory store's rows, whose next write can fail.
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

    async fn reopened(&self) {}
}

/// A router factory on a memory store whose next write can fail.
struct Failing(Arc<Store<MemoryEngine>>, Arc<OnceLock<Arc<SpvFailStop>>>);

impl NetworkFactory<SpvRouter> for Failing {
    async fn build(
        self,
        config: &ClientConfig,
        _: SpvStore,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
    ) -> crate::error::Result<SpvRouter> {
        let _ = self.1.set(fail_stop.clone());
        let bridge = SpvNetStore::new(MemRows(self.0), rt, fail_stop, true);
        SpvRouter::on_bridge(config, deps(), bridge).await
    }
}

/// DEC-3106 (1): `new_with` returns the construction write's error, never a client whose
/// fail-stop the failed write tripped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_with_returns_a_construction_write_error() {
    let (dir, mem) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = Arc::new(mem_store(&mem));
    store.commit_net(&NetWrite::Remove(NetBlob::Anchors)).unwrap();
    store.fail_next_write();
    let fail_stop = Arc::default();
    let built = bounded(client_with(dir.path(), Failing(store, Arc::clone(&fail_stop)))).await;
    let Err(SpvError::Storage(StorageError::WriteFailed(e))) = built else {
        panic!("not the write error: {:?}", built.map(|_| ()));
    };
    assert!(e.contains("peers.dat"), "{e}");
    assert!(fail_stop.get().is_some_and(|f| f.is_tripped()), "the write did not fail");
}

/// C1 (S5e Opus r1 n-1): a `stop` that finds the core interrupted finalizes each connection the
/// core still lists, so none is reported once it returns, as legacy's.
#[tokio::test(start_paused = true)]
async fn stop_on_an_interrupted_core_reports_no_connection() {
    let r = router();
    let (_a, _fa) = handshaken(&r, IP, 1).await;
    assert_eq!(r.connected_count(), 1);
    r.core.interrupt();
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    assert_eq!(r.connected_count(), 0, "a connection is still reported");
    assert!(r.shared.conns.lock().is_empty());
}

/// C4: no `Peer` outlives `shutdown`, once the subscriptions are gone, as the client's sync stop
/// drops them before its network's. The subscription keeps the `Peer` through the hub, with the
/// connection's `Inv` queued in it, until it drops.
#[tokio::test(start_paused = true)]
async fn no_peer_outlives_shutdown() {
    let r = router();
    let sub = r.subscribe(&[MessageType::Inv], SubCap::for_kind(MessageType::Inv));
    let (a, fa) = handshaken(&r, IP, 1).await;
    let from = pops(&r, &a);
    fa.msg(inv(1));
    taken(&r, &a, from, 1).await;
    let peer = Arc::downgrade(&a);
    drop((a, sub));
    let shut = tokio::time::timeout(Duration::from_secs(600), r.shutdown()).await;
    shut.expect("shut down").unwrap();
    assert!(peer.upgrade().is_none(), "a Peer outlived the shutdown");
}

/// The router's penalties at `at`: discouraged, kicked and its dials backed off.
fn penalized(core: &NetCore, shared: &Shared, at: SocketAddr) -> [bool; 3] {
    let ip = NetAddr::from_ip(at.ip());
    [
        core.banlist().is_discouraged(&ip),
        shared.backoff.lock().contains_key(&at),
        shared.dial_backoff.lock().contains_key(&at),
    ]
}

fn penalize(core: &NetCore, shared: &Shared, at: SocketAddr) {
    core.banlist().discourage(&NetAddr::from_ip(at.ip()));
    let now = core.clock().steady();
    shared.back_off(at, now);
    shared.dial_failed(at, now);
}

fn at() -> SocketAddr {
    SocketAddr::from((IP2, 19899))
}

/// §4: `stop` and `start` keep every penalty, as legacy keeps its in-memory bans.
#[tokio::test(start_paused = true)]
async fn penalties_survive_stop_and_start() {
    let r = router();
    penalize(&r.core, &r.shared, at());
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
    r.start().await;
    assert_eq!(penalized(&r.core, &r.shared, at()), [true; 3]);
    tokio::time::timeout(Duration::from_secs(600), r.stop()).await.expect("stopped");
}

/// §4 and A5: `clear_storage` keeps every penalty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn penalties_survive_clear_storage() {
    let dir = tempfile::tempdir().unwrap();
    let (client, seen) = client(dir.path()).await;
    let (core, shared) = (seen.core(), seen.shared());
    penalize(&core, &shared, at());
    bounded(client.clear_storage()).await.unwrap();
    assert_eq!(penalized(&core, &shared, at()), [true; 3]);
    drop((core, shared));
    bounded(client.shutdown()).await.unwrap();
}

/// §4: none of the penalties is stored, so a router rebuilt from the same store has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_rebuilt_from_the_same_store_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = opened(dir.path());
    let r = routed(&store).await;
    penalize(&r.core, &r.shared, at());
    assert_eq!(penalized(&r.core, &r.shared, at()), [true; 3]);
    bounded(r.shutdown()).await.unwrap();
    drop(r);
    let r = routed(&store).await;
    assert_eq!(penalized(&r.core, &r.shared, at()), [false; 3]);
    bounded(r.shutdown()).await.unwrap();
}

/// S7b r1 M-1: `shutdown` returns a failed final save.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_returns_a_failed_final_save() {
    let (dir, mem) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = Arc::new(mem_store(&mem));
    let client = bounded(client_with(dir.path(), Failing(store.clone(), Arc::default()))).await;
    let client = client.expect("a client");
    store.fail_next_write();
    let shut = bounded(client.shutdown()).await;
    assert!(matches!(shut, Err(SpvError::Storage(StorageError::WriteFailed(_)))), "{shut:?}");
}

/// The router's last write fails while the client stops: the stop returns the fail-stop it trips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_stop_returns_a_failed_last_write() {
    let (dir, mem) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = Arc::new(mem_store(&mem));
    let client = bounded(client_with(dir.path(), Failing(store.clone(), Arc::default()))).await;
    let client = client.expect("a client");
    bounded(client.run()).await.unwrap();
    let fail = at_line("Shutting down SyncCoordinator", move || store.fail_next_write());
    let stopped = bounded(client.try_stop()).await;
    drop(fail);
    let Err(SpvError::FailStopped(cause)) = &stopped else {
        panic!("not the failed write: {stopped:?}");
    };
    assert_eq!(cause.source, FailStopSource::Storage);
    assert!(cause.message.contains("NetStore write failed"), "{cause}");
    let shut = bounded(client.shutdown()).await;
    assert!(matches!(shut, Err(SpvError::Storage(_))), "{shut:?}");
}

/// S7b r1 B-1: a build that fails before a router exists closes its bridge, so the directory
/// opens again in this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_build_releases_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let corrupt = NetWrite::Save(NetBlob::Peers, Arc::from(&b"corrupt"[..]));
    opened(dir.path()).store().commit_net(&corrupt).unwrap();
    let Err(e) = bounded(client_with(dir.path(), deps())).await else {
        panic!("a client on a corrupt peers.dat");
    };
    assert!(e.to_string().contains("corrupt peers.dat"), "{e}");
    drop(opened(dir.path()));
}

/// `restrict_to_configured_peers` turns peer persistence off: a restricted client neither reads the
/// peers and anchors rows, which are corrupt here, nor writes them. Bans are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restricted_client_leaves_the_peer_rows_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = opened(dir.path());
    let rows = [NetBlob::Peers, NetBlob::Anchors];
    for blob in rows {
        store.store().commit_net(&NetWrite::Save(blob, Arc::from(&b"corrupt"[..]))).unwrap();
    }
    drop(store);
    let config = client_config(dir.path()).with_restrict_to_configured_peers(true);
    let client = bounded(client_on(config, deps())).await.expect("a client on corrupt rows");
    bounded(client.run()).await.unwrap();
    bounded(client.shutdown()).await.unwrap();
    let store = opened(dir.path());
    for blob in rows {
        assert_eq!(stored(&store, blob).as_deref(), Some(&b"corrupt"[..]), "{blob:?}");
    }
    assert!(stored(&store, NetBlob::Bans).is_some(), "no ban row");
}

/// S7b r2 M-1 (P1): once `shutdown` returns, the directory opens at once, with the caller on a
/// runtime worker. The client is built on the test thread, as `new_with`'s future is not `Send`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_directory_opens_once_shutdown_returns_on_a_worker() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let (client, seen) = client(&path).await;
    drop(seen);
    let opened = tokio::spawn(async move {
        client.shutdown().await.unwrap();
        SpvStore::open(&path).map(drop)
    });
    let opened = bounded(opened).await.unwrap();
    assert!(opened.is_ok(), "the directory is still locked after shutdown: {opened:?}");
}

/// S7b r2 M-1 (P3): once `new_with` has returned a build error, the directory opens at once.
#[tokio::test(flavor = "current_thread")]
async fn the_directory_opens_once_a_failed_build_returns() {
    let dir = tempfile::tempdir().unwrap();
    let corrupt = NetWrite::Save(NetBlob::Peers, Arc::from(&b"corrupt"[..]));
    opened(dir.path()).store().commit_net(&corrupt).unwrap();
    assert!(bounded(client_with(dir.path(), deps())).await.is_err());
    let again = SpvStore::open(dir.path()).map(drop);
    assert!(again.is_ok(), "the directory is still locked after the error: {again:?}");
}

/// S7b r2 M-1 (P4): a new client on the same directory right after `shutdown`, as a restart.
#[tokio::test(flavor = "current_thread")]
async fn a_restart_right_after_shutdown_opens_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (client, seen) = client(dir.path()).await;
    drop(seen);
    bounded(client.shutdown()).await.unwrap();
    let again = bounded(client_with(dir.path(), deps())).await;
    let again = again.unwrap_or_else(|e| panic!("a restart on the same directory failed: {e}"));
    bounded(again.shutdown()).await.unwrap();
}

/// A gate the rows' reads wait at, counting the reads that reached it.
struct ReadGate {
    gate: Semaphore,
    reading: watch::Sender<usize>,
}

/// The client's store rows, each read waiting at the gate.
struct GatedReads(SpvStore, Arc<ReadGate>);

impl NetRows for GatedReads {
    async fn commit(&self, w: NetWrite) -> StorageResult<()> {
        self.0.commit(w).await
    }

    async fn read(&self, blob: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        self.1.reading.send_modify(|n| *n += 1);
        self.1.gate.acquire().await.unwrap().forget();
        self.0.read(blob).await
    }

    async fn reopened(&self) {
        self.0.reopened().await
    }
}

/// A router factory whose build waits at the gate on its first read.
struct Gated(Arc<ReadGate>);

impl NetworkFactory<SpvRouter> for Gated {
    async fn build(
        self,
        config: &ClientConfig,
        store: SpvStore,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
    ) -> crate::error::Result<SpvRouter> {
        let bridge = SpvNetStore::new(GatedReads(store, self.0), rt, fail_stop, true);
        SpvRouter::on_bridge(config, deps(), bridge).await
    }
}

/// S7b r2 n-3: `new_with`'s future dropped while the build waits at its first read releases the
/// directory, once the build ends on its blocking thread: a failed build (a corrupt `peers.dat`)
/// leaves only `Unclaimed` to close the bridge, and a router built for no one shuts down in its
/// `Drop` fallback, which logs that it ran (S7b r3 n-2). The runtime's threads log with the test's.
#[test]
fn a_dropped_build_releases_the_directory() {
    let logs = LogLines::capture();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(logs.on_each_thread())
        .build()
        .unwrap();
    rt.block_on(dropped_builds(&logs));
}

async fn dropped_builds(logs: &LogLines) {
    for corrupt in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        if corrupt {
            let peers = NetWrite::Save(NetBlob::Peers, Arc::from(&b"corrupt"[..]));
            opened(dir.path()).store().commit_net(&peers).unwrap();
        }
        let gate = Arc::new(ReadGate {
            gate: Semaphore::new(0),
            reading: watch::Sender::default(),
        });
        let mut reading = gate.reading.subscribe();
        tokio::select! {
            built = client_with(dir.path(), Gated(gate.clone())) => {
                panic!("the build passed its gate: {:?}", built.map(drop));
            }
            read = bounded(reading.wait_for(|n| *n >= 1)) => drop(read.unwrap()),
        }
        gate.gate.add_permits(Semaphore::MAX_PERMITS);
        drop(reopened(dir.path()).await);
        if corrupt {
            let lines = logs.take();
            assert!(!lines.iter().any(|l| l.contains("dropped without its shutdown")), "{lines:?}");
        } else {
            bounded(async {
                while !logs.take().iter().any(|l| l.contains("dropped without its shutdown")) {
                    tokio::task::yield_now().await;
                }
            })
            .await;
        }
    }
}
