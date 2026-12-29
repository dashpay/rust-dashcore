//! [`ProbeEngine`]: an engine wrapper that counts its point reads and can fail them, its
//! snapshots' and scans' too, for tests and model targets (the membership tests check that
//! `have_in_cache` reads nothing; the read-error tests need a read that fails, which a
//! [`MemoryEngine`] or a healthy `RocksEngine` never does). It can also crash at a chosen write,
//! fail a chosen barrier, and over a [`MemoryEngine`] restart on the same data (the crash-resume
//! tests), run a hook just after it takes a snapshot (the epoch-order test), just before a read
//! or just after a write (the keyed view's race tests), count the rows its scans yield, and record
//! the capacities its batches were asked for (the flush machine's R).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dashd_store::{
    Cf, Commit, DbSchema, ErrorKind, KvEngine, KvRead, MemoryEngine, Result, StoreError,
};

use super::{CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, RecordingSink};

pub struct ProbeEngine<E = MemoryEngine> {
    inner: Arc<E>,
    reads: AtomicU64,
    /// Rows the scans have yielded.
    scanned: AtomicU64,
    failing: Mutex<Option<ErrorKind>>,
    /// Writes until the one that crashes; 0 once it has, and every later write or barrier fails.
    crash_in: Mutex<Option<u32>>,
    /// Barriers until the one that fails.
    barrier_fails_in: Mutex<Option<u32>>,
    before_snapshot: Mutex<Option<SnapshotHook>>,
    after_snapshot: Mutex<Option<SnapshotHook>>,
    before_read: Mutex<Option<SnapshotHook>>,
    after_write: Mutex<Option<SnapshotHook>>,
    capacities: Mutex<Vec<usize>>,
    /// The barriers that reached the probe, in order (CH5-5's call order).
    barriers: Mutex<Vec<&'static str>>,
    /// The next call of this barrier fails.
    fail_named: Mutex<Option<&'static str>>,
    /// The point reads of one column family, and one row's armed failure: [`RowWatch`].
    rows: Mutex<RowWatch>,
}

/// [`ProbeEngine::watch_rows`]' log and [`ProbeEngine::fail_row_once`]'s target: a test that faults
/// one row sees which reads reached it, and that exactly the armed one failed.
#[derive(Default)]
struct RowWatch {
    cf: Option<Cf>,
    log: Vec<RowRead>,
    armed: Option<(Cf, Vec<u8>, ErrorKind)>,
    /// [`ProbeEngine::fail_cf_reads`]' column family and its failure.
    failing_cf: Option<(Cf, ErrorKind)>,
    /// [`ProbeEngine::call_cached`]'s column family.
    cached_cf: Option<Cf>,
}

/// A point read of the watched column family: its key, and whether the armed failure answered it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowRead {
    pub key: Vec<u8>,
    pub failed: bool,
}

type SnapshotHook = Box<dyn FnOnce() + Send>;

impl ProbeEngine {
    pub fn new(schema: &'static DbSchema) -> Self {
        Self::over(MemoryEngine::new(schema))
    }

    /// The database after a power loss and a restart: the Durable writes, none of the buffered
    /// ones since the last barrier, and no failure.
    pub fn restart(&self) -> Self {
        self.restart_keeping(0)
    }

    /// [`Self::restart`] when the first `kept` buffered batches also reached the disk.
    pub fn restart_keeping(&self, kept: usize) -> Self {
        self.inner.simulate_power_loss(kept);
        Self::over_shared(Arc::clone(&self.inner))
    }
}

impl<E: KvEngine> ProbeEngine<E> {
    /// Probes `inner`.
    pub fn over(inner: E) -> Self {
        Self::over_shared(Arc::new(inner))
    }

    fn over_shared(inner: Arc<E>) -> Self {
        Self {
            inner,
            reads: AtomicU64::new(0),
            scanned: AtomicU64::new(0),
            failing: Mutex::new(None),
            crash_in: Mutex::new(None),
            barrier_fails_in: Mutex::new(None),
            before_snapshot: Mutex::new(None),
            after_snapshot: Mutex::new(None),
            before_read: Mutex::new(None),
            after_write: Mutex::new(None),
            capacities: Mutex::new(Vec::new()),
            barriers: Mutex::new(Vec::new()),
            fail_named: Mutex::new(None),
            rows: Mutex::new(RowWatch::default()),
        }
    }

    /// Logs every point read of `cf` from now on, until [`Self::take_row_reads`].
    pub fn watch_rows(&self, cf: Cf) {
        let mut rows = self.rows.lock().expect("unpoisoned");
        rows.cf = Some(cf);
        rows.log.clear();
    }

    /// Ends [`Self::watch_rows`]' log: the point reads of the watched column family, in order.
    pub fn take_row_reads(&self) -> Vec<RowRead> {
        let mut rows = self.rows.lock().expect("unpoisoned");
        rows.cf = None;
        std::mem::take(&mut rows.log)
    }

    /// Fails the next point read of `key` in `cf`, and only it, with `kind`.
    pub fn fail_row_once(&self, cf: Cf, key: &[u8], kind: ErrorKind) {
        self.rows.lock().expect("unpoisoned").armed = Some((cf, key.to_vec(), kind));
    }

    /// Disarms [`Self::fail_row_once`]'s failure: whether it was still armed, no read having met
    /// it.
    pub fn disarm_row(&self) -> bool {
        self.rows.lock().expect("unpoisoned").armed.take().is_some()
    }

    /// Makes every later point read of `cf`, and only of `cf`, fail with `kind`, or work again
    /// with `None`.
    pub fn fail_cf_reads(&self, cf: Cf, kind: Option<ErrorKind>) {
        self.rows.lock().expect("unpoisoned").failing_cf = kind.map(|kind| (cf, kind));
    }

    /// Makes the snapshots say that every row of `cf` is cached ([`KvRead::is_cached`]).
    pub fn call_cached(&self, cf: Cf) {
        self.rows.lock().expect("unpoisoned").cached_cf = Some(cf);
    }

    /// A point read of `key` in `cf`: logged if `cf` is watched, and failed if it is the armed row
    /// or `cf` is [`Self::fail_cf_reads`]' family.
    fn read_row(&self, cf: Cf, key: &[u8]) -> Result<()> {
        let mut rows = self.rows.lock().expect("unpoisoned");
        let kind = rows
            .armed
            .take_if(|(c, k, _)| *c == cf && k.as_slice() == key)
            .map(|(_, _, kind)| kind)
            .or_else(|| rows.failing_cf.filter(|(c, _)| *c == cf).map(|(_, kind)| kind));
        if rows.cf == Some(cf) {
            rows.log.push(RowRead {
                key: key.to_vec(),
                failed: kind.is_some(),
            });
        }
        kind.map_or(Ok(()), |kind| Err(probe_error(kind, "injected row read failure")))
    }

    /// [`Self::read_row`] of each of `keys`, the first failure answering.
    fn read_rows(&self, cf: Cf, keys: &[&[u8]]) -> Result<()> {
        keys.iter().map(|key| self.read_row(cf, key)).fold(Ok(()), Result::and)
    }

    /// Makes the `n`-th write from now (1-based) fail with an I/O error before anything reaches
    /// the engine, as a crash there would leave it; the engine refuses later writes and barriers.
    pub fn crash_at_write(&self, n: u32) {
        assert!(n > 0, "the first write is 1");
        *self.crash_in.lock().expect("unpoisoned") = Some(n);
    }

    /// Makes the `n`-th barrier from now (1-based: `sync_wal`, `flush_memtables` or
    /// `wait_idle_purged`) fail with an I/O error; it does not reach the engine.
    pub fn fail_barrier_at(&self, n: u32) {
        assert!(n > 0, "the first barrier is 1");
        *self.barrier_fails_in.lock().expect("unpoisoned") = Some(n);
    }

    /// The barriers called so far, failed ones included, by name and in order.
    pub fn barriers(&self) -> Vec<&'static str> {
        self.barriers.lock().expect("unpoisoned").clone()
    }

    /// Makes the next call of barrier `name` (`sync_wal`, `flush_memtables` or
    /// `wait_idle_purged`) fail with an I/O error; it does not reach the engine.
    pub fn fail_next_barrier(&self, name: &'static str) {
        *self.fail_named.lock().expect("unpoisoned") = Some(name);
    }

    /// Records barrier `name`, then its named failure and [`crash_point`](Self::crash_point)'s
    /// check.
    fn barrier(&self, name: &'static str) -> Result<()> {
        self.barriers.lock().expect("unpoisoned").push(name);
        let mut named = self.fail_named.lock().expect("unpoisoned");
        if *named == Some(name) {
            *named = None;
            return Err(probe_error(ErrorKind::Io, "barrier failed"));
        }
        drop(named);
        self.crash_point(false)
    }

    /// The capacity of each batch made with `batch_with_capacity` so far, in order.
    pub fn capacities(&self) -> Vec<usize> {
        self.capacities.lock().expect("unpoisoned").clone()
    }

    /// Runs `f` once, just before the next snapshot is taken.
    pub fn before_next_snapshot(&self, f: impl FnOnce() + Send + 'static) {
        *self.before_snapshot.lock().expect("unpoisoned") = Some(Box::new(f));
    }

    /// Runs `f` once, just after the next snapshot is taken and before it is returned.
    pub fn after_next_snapshot(&self, f: impl FnOnce() + Send + 'static) {
        *self.after_snapshot.lock().expect("unpoisoned") = Some(Box::new(f));
    }

    /// Runs `f` once, just before the next point read or scan reads the engine.
    pub fn before_next_read(&self, f: impl FnOnce() + Send + 'static) {
        *self.before_read.lock().expect("unpoisoned") = Some(Box::new(f));
    }

    /// Runs `f` once, just after the next write or forced barrier has reached the engine and
    /// before it returns.
    pub fn after_next_write(&self, f: impl FnOnce() + Send + 'static) {
        *self.after_write.lock().expect("unpoisoned") = Some(Box::new(f));
    }

    /// Rows the scans have yielded so far, the snapshots' included.
    pub fn scanned(&self) -> u64 {
        self.scanned.load(Ordering::Relaxed)
    }

    /// Point reads so far (`get` and each key of `multi_get`, the snapshots' included).
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// Makes every later point read and scan fail with `kind`, or work again with `None`.
    pub fn fail_reads(&self, kind: Option<ErrorKind>) {
        *self.failing.lock().expect("unpoisoned") = kind;
    }

    /// The engine beneath: its reads are not counted and do not fail.
    pub fn unprobed(&self) -> &E {
        &self.inner
    }

    fn wrote(&self) {
        let hook = self.after_write.lock().expect("unpoisoned").take();
        if let Some(f) = hook {
            f();
        }
    }

    fn read(&self, n: usize) -> Result<()> {
        let hook = self.before_read.lock().expect("unpoisoned").take();
        if let Some(f) = hook {
            f();
        }
        self.reads.fetch_add(n as u64, Ordering::Relaxed);
        match *self.failing.lock().expect("unpoisoned") {
            Some(kind) => Err(probe_error(kind, "injected read failure")),
            None => Ok(()),
        }
    }

    /// A write or barrier: fails if the crash has come, and with `write` counts down to it; a
    /// barrier counts down to its own failure.
    fn crash_point(&self, write: bool) -> Result<()> {
        if !write {
            let mut fails_in = self.barrier_fails_in.lock().expect("unpoisoned");
            match *fails_in {
                Some(1) => {
                    *fails_in = None;
                    return Err(probe_error(ErrorKind::Io, "barrier failed"));
                }
                Some(n) => *fails_in = Some(n - 1),
                None => {}
            }
        }
        let mut crash_in = self.crash_in.lock().expect("unpoisoned");
        match *crash_in {
            Some(0) => Err(probe_error(ErrorKind::Io, "refused after the crash")),
            Some(1) if write => {
                *crash_in = Some(0);
                Err(probe_error(ErrorKind::Io, "crashed"))
            }
            Some(n) if write => {
                *crash_in = Some(n - 1);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn probe_error(kind: ErrorKind, message: &str) -> StoreError {
    StoreError::Engine {
        engine: "probe",
        kind,
        message: message.into(),
    }
}

/// A scan's `entries`, each counted in `scanned` as it is yielded, or `failed`'s injected failure
/// alone.
fn scan_or_fail<I: Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>>(
    failed: Result<()>,
    scanned: &AtomicU64,
    entries: I,
) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> {
    let failed = failed.err();
    let entries = failed.is_none().then_some(entries).into_iter().flatten();
    let entries = entries.inspect(move |_| {
        scanned.fetch_add(1, Ordering::Relaxed);
    });
    failed.map(Err).into_iter().chain(entries)
}

/// A [`ProbeEngine`]'s snapshot: its reads count and fail as the engine's do.
pub struct ProbeSnapshot<'a, E: KvEngine + 'a> {
    probe: &'a ProbeEngine<E>,
    inner: E::Snapshot<'a>,
}

impl<'a, E: KvEngine + 'a> KvRead for ProbeSnapshot<'a, E> {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.probe.read(1)?;
        self.probe.read_row(cf, key)?;
        self.inner.get(cf, key)
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        self.probe.read(keys.len())?;
        self.probe.read_rows(cf, keys)?;
        self.inner.multi_get(cf, keys)
    }

    fn is_cached(&self, cf: Cf, _key: &[u8]) -> bool {
        self.probe.rows.lock().expect("unpoisoned").cached_cf == Some(cf)
    }

    fn iter_prefix<'s>(
        &'s self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 's {
        scan_or_fail(self.probe.read(0), &self.probe.scanned, self.inner.iter_prefix(cf, prefix))
    }

    fn iter_prefix_from<'s>(
        &'s self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 's {
        scan_or_fail(
            self.probe.read(0),
            &self.probe.scanned,
            self.inner.iter_prefix_from(cf, prefix, start),
        )
    }
}

impl GuardedEngine<ProbeEngine> {
    /// A chainstate [`ProbeEngine`] behind its own latch, reporting to `sink`.
    pub fn probe(sink: Arc<RecordingSink>) -> Self {
        Self::new(ProbeEngine::new(&CHAINSTATE_SCHEMA), GlobalFailStop::new(), sink)
    }
}

impl<E: KvEngine> KvRead for ProbeEngine<E> {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.read(1)?;
        self.read_row(cf, key)?;
        self.inner.get(cf, key)
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        self.read(keys.len())?;
        self.read_rows(cf, keys)?;
        self.inner.multi_get(cf, keys)
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        scan_or_fail(self.read(0), &self.scanned, self.inner.iter_prefix(cf, prefix))
    }

    fn iter_prefix_from<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        scan_or_fail(self.read(0), &self.scanned, self.inner.iter_prefix_from(cf, prefix, start))
    }

    fn iter_prefix_uncached<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        scan_or_fail(self.read(0), &self.scanned, self.inner.iter_prefix_uncached(cf, prefix))
    }
}

impl<E: KvEngine> KvEngine for ProbeEngine<E> {
    type Batch = E::Batch;
    type Snapshot<'a>
        = ProbeSnapshot<'a, E>
    where
        E: 'a;

    fn schema(&self) -> &'static DbSchema {
        self.inner.schema()
    }

    fn batch(&self) -> E::Batch {
        self.inner.batch()
    }

    fn batch_with_capacity(&self, bytes: usize) -> E::Batch {
        self.capacities.lock().expect("unpoisoned").push(bytes);
        self.inner.batch_with_capacity(bytes)
    }

    fn write(&self, batch: E::Batch, commit: Commit) -> Result<()> {
        self.crash_point(true)?;
        self.inner.write(batch, commit)?;
        self.wrote();
        Ok(())
    }

    fn write_barrier(&self, batch: E::Batch) -> Result<()> {
        self.crash_point(true)?;
        self.inner.write_barrier(batch)?;
        self.wrote();
        Ok(())
    }

    fn sync_wal(&self) -> Result<()> {
        self.barrier("sync_wal")?;
        self.inner.sync_wal()
    }

    fn flush_memtables(&self) -> Result<()> {
        self.barrier("flush_memtables")?;
        self.inner.flush_memtables()
    }

    fn wait_idle_purged(&self) -> Result<()> {
        self.barrier("wait_idle_purged")?;
        self.inner.wait_idle_purged()
    }

    fn snapshot(&self) -> ProbeSnapshot<'_, E> {
        let hook = self.before_snapshot.lock().expect("unpoisoned").take();
        if let Some(f) = hook {
            f();
        }
        let inner = self.inner.snapshot();
        let hook = self.after_snapshot.lock().expect("unpoisoned").take();
        if let Some(f) = hook {
            f();
        }
        ProbeSnapshot {
            probe: self,
            inner,
        }
    }

    fn approximate_size(&self, cf: Cf) -> Result<u64> {
        self.inner.approximate_size(cf)
    }
}
