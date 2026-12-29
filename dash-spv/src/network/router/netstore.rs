//! dash-p2p's [`NetStore`] on the client's store (PLAN-r3 §2.8): each image a row, every accepted
//! call one op of one ordered FIFO that a writer task commits in order. A full queue makes the
//! caller wait, so no accepted op is lost. A real write failure ends the bridge for good and trips
//! the client's fail-stop.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};

use dash_p2p::{NetBlob, NetCore, NetStore};
use futures::{future::OptionFuture, FutureExt as _};
use parking_lot::{Condvar, Mutex};
use tokio::runtime::Handle;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

use crate::client::{FailStopCause, FailStopSource, SpvFailStop};
use crate::error::{StorageError, StorageResult};
use crate::storage::store::net::NetWrite;
use crate::storage::SpvStore;

#[cfg(test)]
mod tests;

/// The ops the queue holds at most; one `dump` or `shutdown` makes at most three.
pub(crate) const NETSTORE_QUEUE: usize = 16;

/// Where the bridge commits and reads its rows.
pub(crate) trait NetRows: Send + Sync + 'static {
    fn commit(&self, w: NetWrite) -> impl Future<Output = StorageResult<()>> + Send;
    fn read(&self, blob: NetBlob) -> impl Future<Output = StorageResult<Option<Vec<u8>>>> + Send;
    /// Resolves once no stop has the store closed to new jobs.
    fn reopened(&self) -> impl Future<Output = ()> + Send;

    /// Whether the runtime is tearing down: its blocking pool refuses work (S7a r2 n-1).
    fn torn_down(&self) -> impl Future<Output = bool> + Send {
        async { tokio::task::spawn_blocking(|| ()).await.is_err() }
    }
}

/// The bridge as the router keeps it, whatever its rows.
pub(crate) trait Bridge: NetStore {
    fn flush(&self) -> Pin<Box<dyn Future<Output = StorageResult<()>> + Send + '_>>;
    /// Closes the bridge at once; resolves once its writer has ended, releasing the store.
    fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

impl<S: NetRows> Bridge for SpvNetStore<S> {
    fn flush(&self) -> Pin<Box<dyn Future<Output = StorageResult<()>> + Send + '_>> {
        Box::pin(SpvNetStore::flush(self))
    }

    fn closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.close();
        Box::pin(OptionFuture::from(self.writer.lock().take()).map(drop))
    }
}

impl NetRows for SpvStore {
    async fn commit(&self, w: NetWrite) -> StorageResult<()> {
        self.run(move |s| s.commit_net(&w)).await
    }

    async fn read(&self, blob: NetBlob) -> StorageResult<Option<Vec<u8>>> {
        self.run(move |s| s.net_read(blob, false)).await
    }

    async fn reopened(&self) {
        self.wait_open().await
    }
}

struct Op {
    /// The accepted seqs whose writes this op carries: its own and those coalesced into it.
    covers: RangeInclusive<u64>,
    write: NetWrite,
}

/// Why the bridge takes no more calls.
#[derive(Clone, Debug, thiserror::Error)]
enum End {
    #[error("NetStore stopped by a failed write: {0}")]
    Latched(Arc<str>),
    #[error("NetStore closed")]
    Closed,
}

/// What [`SpvNetStore::flush`] waits on.
#[derive(Clone, Debug, Default)]
struct Progress {
    /// Every op accepted at or below this seq has committed.
    committed: u64,
    end: Option<End>,
}

#[derive(Default)]
struct State {
    /// The FIFO; its head is being committed while `in_flight`.
    queue: VecDeque<Op>,
    in_flight: bool,
    /// The last accepted seq.
    accepted: u64,
    /// Each blob's image after its newest accepted op, kept until that op commits.
    latest: HashMap<NetBlob, Option<Arc<[u8]>>>,
    end: Option<End>,
    /// The lowest seq a close or a latch dropped: no seq from it on is ever reported committed.
    dropped_from: Option<u64>,
}

/// The bridge. Its writer runs on the client runtime until [`close`](Self::close) or a failure.
pub(crate) struct SpvNetStore<S: NetRows = SpvStore> {
    rows: S,
    rt: Handle,
    /// `false` (`ClientConfig::persist_addrman`, or restricted to its peers): `Peers` and
    /// `Anchors` are dropped, unwritten.
    persist_addrman: bool,
    state: Mutex<State>,
    space: Condvar,
    wake: Notify,
    progress: watch::Sender<Progress>,
    core: OnceLock<Weak<NetCore>>,
    fail_stop: Arc<SpvFailStop>,
    /// The writer's task, which `closed` awaits.
    writer: Mutex<Option<JoinHandle<()>>>,
    /// Tests: counters and gates at points of the bridge's run.
    #[cfg(test)]
    hooks: tests::Hooks,
}

impl<S: NetRows> SpvNetStore<S> {
    /// The bridge over `rows`, its writer spawned on `rt`.
    pub(crate) fn new(
        rows: S,
        rt: Handle,
        fail_stop: Arc<SpvFailStop>,
        persist_addrman: bool,
    ) -> Arc<Self> {
        let bridge = Arc::new(Self {
            rows,
            rt: rt.clone(),
            persist_addrman,
            state: Mutex::default(),
            space: Condvar::new(),
            wake: Notify::new(),
            progress: watch::Sender::default(),
            core: OnceLock::new(),
            fail_stop,
            writer: Mutex::default(),
            #[cfg(test)]
            hooks: tests::Hooks::default(),
        });
        *bridge.writer.lock() = Some(rt.spawn(Arc::clone(&bridge).write()));
        bridge
    }

    fn kept(&self, blob: NetBlob) -> bool {
        self.persist_addrman || blob == NetBlob::Bans
    }

    /// The core whose ban list a failed `Bans` write marks dirty, set once it is built.
    pub(crate) fn set_core(&self, core: &Arc<NetCore>) {
        let _ = self.core.set(Arc::downgrade(core));
    }

    /// Waits until every op accepted before the call has committed, or the bridge has ended;
    /// `Err` at once if it has already ended.
    pub(crate) async fn flush(&self) -> StorageResult<()> {
        let h = {
            let st = self.state.lock();
            if let Some(end) = &st.end {
                return Err(StorageError::WriteFailed(end.to_string()));
            }
            st.accepted
        };
        let mut progress = self.progress.subscribe();
        let p = progress
            .wait_for(|p| p.committed >= h || p.end.is_some())
            .await
            .expect("the bridge keeps the sender")
            .clone();
        match p.end {
            Some(end) if p.committed < h => Err(StorageError::WriteFailed(end.to_string())),
            _ => Ok(()),
        }
    }

    /// Ends the bridge: queued ops fail with the close error and are never written, each blob
    /// logged; an op in flight finishes. Later calls return `Err`.
    pub(crate) fn close(&self) {
        self.close_finishing(true)
    }

    /// `close`; unless `finishing`, the op in flight, which the writer gave up, ends with the
    /// queued ops.
    fn close_finishing(&self, finishing: bool) {
        let mut st = self.state.lock();
        if st.end.is_none() {
            let in_flight = usize::from(st.in_flight && finishing);
            st.in_flight = in_flight == 1;
            let lost: Vec<_> = st.queue.iter().skip(in_flight).map(|o| o.write.blob()).collect();
            Self::end(&mut st, End::Closed, in_flight);
            drop(st);
            for blob in lost {
                tracing::warn!(target: "net", "NetStore closed before writing {}", blob.file_name());
            }
            self.publish(End::Closed);
        }
    }

    /// After `ShuttingDown`: waits until a stop reopens the store or the bridge ends; `false`
    /// at once while the runtime tears down.
    async fn reopen(&self) -> bool {
        if self.rows.torn_down().await {
            return false;
        }
        let mut ended = self.progress.subscribe();
        tokio::select! {
            () = self.rows.reopened() => {}
            _ = ended.wait_for(|p| p.end.is_some()) => {}
        }
        true
    }

    fn end(st: &mut State, end: End, keep: usize) {
        let dropped = st.queue.drain(keep..).map(|o| *o.covers.start()).min();
        st.dropped_from = st.dropped_from.into_iter().chain(dropped).min();
        st.latest.clear();
        st.end = Some(end);
    }

    /// Wakes every flush, every caller waiting for space and the writer to see `end`. A latch
    /// wins over a racing close.
    fn publish(&self, end: End) {
        #[cfg(test)]
        self.hooks.publishing(&end);
        self.progress.send_modify(|p| {
            if !matches!(p.end, Some(End::Latched(_))) {
                p.end = Some(end);
            }
        });
        self.space.notify_all();
        self.wake.notify_one();
    }

    /// Accepts `write`: it replaces the last queued op of its blob when both are a save or a
    /// remove, else it joins the queue, waiting for space.
    fn push(&self, write: NetWrite) -> io::Result<()> {
        let blob = write.blob();
        if !self.kept(blob) {
            return Ok(());
        }
        let image = match &write {
            NetWrite::Save(_, bytes) => Some(Arc::clone(bytes)),
            NetWrite::Remove(_) | NetWrite::Backup(_) => None,
        };
        let mutation = !matches!(write, NetWrite::Backup(_));
        let mut st = self.state.lock();
        loop {
            if let Some(end) = &st.end {
                return Err(io::Error::other(end.clone()));
            }
            let seq = st.accepted + 1;
            let queued = usize::from(st.in_flight);
            let last = st.queue.iter().rposition(|op| op.write.blob() == blob);
            let survivor = last.filter(|&i| {
                i >= queued && mutation && !matches!(st.queue[i].write, NetWrite::Backup(_))
            });
            if let Some(i) = survivor {
                let op = &mut st.queue[i];
                op.covers = *op.covers.start()..=seq;
                op.write = write;
            } else if st.queue.len() < NETSTORE_QUEUE {
                st.queue.push_back(Op {
                    covers: seq..=seq,
                    write,
                });
                self.wake.notify_one();
            } else {
                #[cfg(test)]
                self.hooks.waits.send_modify(|n| *n += 1);
                debug_assert!(off_runtime(&self.rt), "NetStore write waited on a runtime worker");
                self.space.wait(&mut st);
                continue;
            }
            st.accepted = seq;
            st.latest.insert(blob, image);
            return Ok(());
        }
    }

    async fn write(self: Arc<Self>) {
        while let Some(w) = self.next().await {
            match self.rows.commit(w.clone()).await {
                Ok(()) => self.committed(),
                // A stop has the store closed (DEC-3065 Q3 (a)): the op stays at the head.
                Err(StorageError::ShuttingDown) => {
                    if !self.reopen().await {
                        return self.close_finishing(false);
                    }
                }
                Err(e) => return self.latch(w.blob(), &e),
            }
        }
    }

    /// The head op's write, marked in flight; `None` once the bridge has ended.
    async fn next(&self) -> Option<NetWrite> {
        loop {
            let woken = self.wake.notified();
            {
                let mut st = self.state.lock();
                if st.end.is_some() {
                    return None;
                }
                if let Some(op) = st.queue.front() {
                    let w = op.write.clone();
                    st.in_flight = true;
                    return Some(w);
                }
            }
            woken.await;
        }
    }

    fn committed(&self) {
        let mut st = self.state.lock();
        let Some(op) = st.queue.pop_front() else {
            return;
        };
        st.in_flight = false;
        let blob = op.write.blob();
        if !st.queue.iter().any(|o| o.write.blob() == blob) {
            st.latest.remove(&blob);
        }
        // A survivor may carry a seq above a later op of another blob, so this is below the lowest
        // seq still queued or dropped, not the op's `covers.end()`.
        let lowest = st.queue.iter().map(|o| *o.covers.start()).chain(st.dropped_from).min();
        let committed = lowest.map_or(st.accepted, |s| s - 1);
        self.progress.send_modify(|p| p.committed = committed);
        self.space.notify_all();
    }

    /// A real failure: the queued ops are dropped with the latch error, nothing retries, and the
    /// client's fail-stop trips. A dropped ban list save marks the list dirty, as a failed one.
    /// Both happen under the state lock before the end is set, so no caller sees the end first.
    fn latch(&self, failed: NetBlob, e: &StorageError) {
        let reason: Arc<str> = format!("{}: {e}", failed.file_name()).into();
        match failed {
            NetBlob::Bans => tracing::warn!(target: "net", "Failed to dump banlist: {e}"),
            _ => tracing::warn!(target: "net", "Failed to write {}: {e}", failed.file_name()),
        }
        let core = self.core.get().and_then(Weak::upgrade);
        let mut st = self.state.lock();
        let bans = st.queue.iter().any(|o| o.write.blob() == NetBlob::Bans);
        if let Some(core) = core.as_ref().filter(|_| bans) {
            core.banlist().mark_dirty();
        }
        let message = format!("NetStore write failed: {reason}");
        self.fail_stop.trip_cause(FailStopCause::new(FailStopSource::Storage, message));
        let end = End::Latched(reason);
        Self::end(&mut st, end.clone(), 0);
        drop(st);
        self.publish(end);
    }
}

/// Whether the caller may block on `rt`: not a runtime worker.
fn off_runtime(rt: &Handle) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rt.block_on(async {}))).is_ok()
}

impl<S: NetRows> NetStore for SpvNetStore<S> {
    /// The newest accepted image, else the stored one, read on the caller's thread. A read a
    /// stop refuses waits for the reopen (DEC-3106 (2)).
    fn load(&self, blob: NetBlob) -> io::Result<Option<Vec<u8>>> {
        debug_assert!(off_runtime(&self.rt), "NetStore::load on a runtime worker");
        if !self.kept(blob) {
            return Ok(None);
        }
        loop {
            {
                let st = self.state.lock();
                if let Some(end) = &st.end {
                    return Err(io::Error::other(end.clone()));
                }
                if let Some(image) = st.latest.get(&blob) {
                    return Ok(image.as_deref().map(<[u8]>::to_vec));
                }
            }
            match self.rt.block_on(self.rows.read(blob)) {
                Err(StorageError::ShuttingDown) if self.rt.block_on(self.reopen()) => {}
                read => return read.map_err(io::Error::other),
            }
        }
    }

    fn save(&self, blob: NetBlob, bytes: &[u8]) -> io::Result<()> {
        self.push(NetWrite::Save(blob, bytes.into()))
    }

    fn remove(&self, blob: NetBlob) -> io::Result<()> {
        self.push(NetWrite::Remove(blob))
    }

    fn backup(&self, blob: NetBlob) -> io::Result<()> {
        self.push(NetWrite::Backup(blob))
    }
}
