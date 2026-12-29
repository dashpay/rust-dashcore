//! The RocksDB engine (A1 §2.8).

use std::borrow::Cow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rocksdb::{
    AsColumnFamilyRef, AsRawPtr, BlockBasedIndexType, BlockBasedOptions, Cache,
    ColumnFamilyDescriptor, DB, DBCompressionType, DBRawIterator, DBRecoveryMode,
    DataBlockIndexType, Direction, Env, IteratorMode, LogLevel, Options, ReadOptions, ReadTier,
    SliceTransform, WaitForCompactOptions, WriteBufferManager,
};

use dash_kv::fail_stop::FailStop;
use dash_kv::fs::FlatFs;
use dash_kv::{Cf, Commit, KvBatch, KvEngine, KvRead, Visitor};
use dash_kv::{CfProfile, CfSpec, DbSchema, SchemaState, check_schema, stored_state};
use dash_kv::{
    CfVerdict, ErrorKind, Invalidation, LiveVerdict, Result, StoreError, copy_point_steps,
};

use crate::flatfile::OsFs;

/// Memory and threading knobs of a [`RocksEngine`]. The defaults are A1 §2.8 / §3.4's values for
/// the default `-dbcache` of 300 MiB.
#[derive(Debug, Clone)]
pub struct RocksConfig {
    /// The LRU block cache shared by all column families (data, index and filter blocks).
    pub block_cache_bytes: usize,
    /// Size of one memtable.
    pub write_buffer_bytes: usize,
    /// Memtables per column family (one active, the rest being flushed). At most 3: with more,
    /// RocksDB slows writes down before it stops them, which DEC-164 rules out (the open panics).
    pub max_write_buffers: i32,
    /// Cap on memtable memory across all column families (`db_write_buffer_size`).
    pub total_write_buffer_bytes: usize,
    /// RocksDB's `max_background_jobs`: a quarter for flushes, the rest for compactions, at least
    /// one of each. The threads are the database's own: RocksDB's pools are the process's, and
    /// hold the sum over the open databases (BL-1458).
    pub max_background_jobs: i32,
    /// Bits per key of the bloom filters: of whole keys on point-lookup and compressed column
    /// families, of prefixes on [`CfProfile::PrefixLookup`].
    pub bloom_bits_per_key: f64,
    /// Incremental `sync_file_range` while writing table and log files, so a barrier does not
    /// have to flush a large dirty backlog at once.
    pub bytes_per_sync: u64,
    /// Read table files through `mmap` (as LevelDB does on 64-bit hosts) instead of `pread`.
    pub mmap_reads: bool,
    /// `O_DIRECT` for reads, flushes and compactions: data is cached once, in the block cache,
    /// instead of in both the block cache and the OS page cache.
    pub direct_io: bool,
    /// Partitioned index and filter blocks on the column families with filters (only the top-level
    /// index is pinned; partitions are cached like data blocks, at high priority). Keeps a small
    /// block cache from churning whole per-file filter and index blocks: in the ST1 bake-off this
    /// made coin miss reads about 3x cheaper (`designs/ST1-bakeoff.md` §9). The index of
    /// [`CfProfile::OrderedLarge`] and the index and filters of [`CfProfile::PrefixLookup`] are in
    /// parts whatever this says.
    pub partitioned_filters: bool,
    /// Pin the filter and index blocks of level-0 files in the block cache. The chainstate turns
    /// it off (CH2 §2.5): the pinned set would grow with the number of L0 files.
    pub pin_l0_filter_and_index_blocks: bool,
    /// Charge memtables to the block cache through a `WriteBufferManager` of this many bytes,
    /// with `allow_stall`: memtables flush near 7/8 of it, and writers stall above it until a
    /// flush frees memory (CH2 §2.5). It replaces `total_write_buffer_bytes`. `None`: memtables
    /// are capped by `total_write_buffer_bytes` and not charged to the cache.
    pub charged_write_buffer_bytes: Option<usize>,
    /// Memtable sizes for named column families, overriding `write_buffer_bytes` and
    /// `max_write_buffers` for them: (column family, bytes, buffers), with at most 3 buffers.
    pub cf_write_buffers: Vec<(&'static str, usize, i32)>,
    /// `max_total_wal_size`: a memtable flush trigger once the live logs reach it, not a bound on
    /// replay. 0 is RocksDB's default (four times the memtable total).
    pub max_total_wal_bytes: u64,
    /// The directory of the write-ahead logs (`wal_dir`), if not the database's own.
    pub wal_dir: Option<std::path::PathBuf>,
    /// For benchmarks that count work rather than time it (PF0), never for a node: no automatic
    /// compactions, whose timing varies, so level 0 grows without bound and never stops writes,
    /// reads slow down, and [`RocksEngine::wait_for_compactions`] never returns once level 0
    /// needs a compaction; and no statistics dump or persist timer.
    pub quiet: bool,
    /// Regtest's live-copy profile (CH5-5 §3, §5): a copy of the running datadir taken between a
    /// copy point and the next flush point reopens. `None` for every other network.
    pub live_copy: Option<LiveCopy>,
    /// RocksDB's `allow_concurrent_memtable_write`, its default `true`. The live-copy profile
    /// needs it off: one thread then inserts each write group, so the memtable size it samples
    /// only grows (CH5-5 §3.2 point 3), and `open` asserts it.
    pub concurrent_memtable_write: bool,
    /// The most table files kept open, each holding a descriptor (reads use `pread`): at least
    /// [`MIN_TABLE_FILES`], and shaped by [`table_cache_shape`]. `None` keeps every table file
    /// open (`max_open_files` -1, RocksDB's default).
    pub table_files: Option<u32>,
    /// Core's `-forcecompactdb`: compacts the whole database at every open, before the engine is
    /// returned.
    pub compact_at_open: bool,
}

/// CH5-5's live-copy profile (§3.2, §5): every column family's memtable is `write_buffer_bytes`
/// (W), with no write buffer manager, WAL size cap, automatic compaction or statistics timer, so
/// nothing but a memtable reaching W switches a memtable or writes a table file between copy
/// points; each commit's sampled memtable size is checked against `bound_bytes` (B < W), and
/// [`RocksEngine::live_barrier`] reports any interval that passed it or switched a memtable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveCopy {
    /// W: every column family's `write_buffer_size`.
    pub write_buffer_bytes: usize,
    /// B: the active memtable's allocation a valid interval stays within.
    pub bound_bytes: u64,
}

impl LiveCopy {
    /// Regtest's figures (CH5-5 §3.2, Q4): W = 64 MiB and B = 48 MiB.
    pub const REGTEST: Self = Self {
        write_buffer_bytes: 64 << 20,
        bound_bytes: 48 << 20,
    };
}

impl RocksConfig {
    /// The configuration `open` applies: for the live-copy profile, `quiet` (R10, R12), W and two
    /// memtables in every column family (R1, R2), no write buffer manager and no DB-wide cap (R3,
    /// R4), and no WAL size trigger (R5).
    fn effective(&self) -> Cow<'_, Self> {
        let Some(live) = self.live_copy else {
            return Cow::Borrowed(self);
        };
        assert!(
            self.charged_write_buffer_bytes.is_none(),
            "the live-copy profile has no write buffer manager (CH5-5 R3)"
        );
        assert!(
            !self.concurrent_memtable_write,
            "the live-copy profile inserts memtables on one thread (CH5-5 §3.2)"
        );
        assert!(live.bound_bytes < live.write_buffer_bytes as u64, "B < W (CH5-5 §3.2)");
        Cow::Owned(Self {
            quiet: true,
            write_buffer_bytes: live.write_buffer_bytes,
            max_write_buffers: 2,
            cf_write_buffers: Vec::new(),
            total_write_buffer_bytes: 0,
            max_total_wal_bytes: u64::MAX,
            ..self.clone()
        })
    }
}

impl Default for RocksConfig {
    fn default() -> Self {
        Self {
            block_cache_bytes: 24 << 20,
            write_buffer_bytes: 16 << 20,
            max_write_buffers: 2,
            total_write_buffer_bytes: 32 << 20,
            max_background_jobs: std::thread::available_parallelism()
                .map_or(2, |n| (n.get() / 4).max(2) as i32),
            bloom_bits_per_key: 10.0,
            bytes_per_sync: 1 << 20,
            mmap_reads: false,
            direct_io: false,
            partitioned_filters: true,
            pin_l0_filter_and_index_blocks: true,
            charged_write_buffer_bytes: None,
            cf_write_buffers: Vec::new(),
            max_total_wal_bytes: 0,
            wal_dir: None,
            quiet: false,
            live_copy: None,
            concurrent_memtable_write: true,
            table_files: None,
            compact_at_open: false,
        }
    }
}

const ENGINE: &str = "rocksdb";

/// The files RocksDB keeps out of its table cache's capacity: the cache holds `max_open_files`
/// less these (`db/db_impl/db_impl.cc:257-260` at 11.8.1).
const NON_TABLE_CACHE_FILES: i32 = 10;

/// The threads that load table files at an open, where the number of open files is capped. RocksDB
/// starts all but one of them anew for a column family, with or without files
/// (`db/version_util.cc:88-91` at 11.8.1): with its default of 16, hundreds at a node's start
/// (BL-1207). Under a cap an open loads at most 16 files of the whole database
/// (`db/version_builder.cc:1973-1993`), so one thread is enough. A flush or a compaction loads its
/// files on one thread whatever this is (`db/version_set.h:1331`).
const FILE_OPENING_THREADS: i32 = 1;

/// The fewest table files [`RocksConfig::table_files`] keeps open: RocksDB raises
/// `max_open_files` to at least 20 (`db/db_impl/db_impl_open.cc:55-62` at 11.8.1).
pub const MIN_TABLE_FILES: u32 = 10;

/// The table cache for at most `table_files` open table files (at least [`MIN_TABLE_FILES`]):
/// its capacity and shard bits. RocksDB rounds each shard's part of the capacity up
/// (`cache/sharded_cache.cc:68-71` at 11.8.1), so the capacity is a multiple of the shard count,
/// which is at most a sixteenth of it and at most RocksDB's default 64.
pub fn table_cache_shape(table_files: u32) -> (u32, i32) {
    let files = table_files.max(MIN_TABLE_FILES);
    let bits = (files / 16).max(1).ilog2().min(6);
    (files >> bits << bits, bits as i32)
}

/// The most directory descriptors an open database of `schema` keeps: the database's own
/// (`db/db_impl/db_impl_open.cc:412-415` at 11.8.1), and one per column family it creates
/// (`db/db_impl/db_impl.cc:3912`), RocksDB's `default` included. A separate `wal_dir` would add
/// one (`db_impl_open.cc:416-417`); no node database sets one.
pub fn directory_descriptors(schema: &DbSchema) -> u32 {
    schema.cfs.len() as u32 + 2
}

/// The status of a `no_slowdown` write that would have waited: on the write buffer manager
/// (`db_impl_write.cc:2173-2178` at 11.8.1) or on a write-controller stop (`:2865-2870`).
const WRITE_STALL: &str = "Result incomplete: Write stall";
/// A write refused as a stall pauses this long before it tries again (DEC-164), doubling up to
/// [`STALL_PAUSE_MAX`].
const STALL_PAUSE_MIN: Duration = Duration::from_millis(1);
const STALL_PAUSE_MAX: Duration = Duration::from_millis(64);
/// RocksDB's default level-0 stop trigger (`advanced_options.h:554` at 11.8.1), also our
/// slowdown trigger (DEC-164).
const L0_STOP_WRITES: i32 = 36;

/// The kind of a RocksDB error from its message, or `None` if the message does not tell. A
/// quota (`EDQUOT`) counts as disk full: the operator's remedy is the same.
///
/// The message is parts joined by ": " (the status, what failed, a file's path, the system's
/// error). A part with a path separator is not looked at: the path is the operator's, and may
/// have any of these words in it.
fn kind_from_message(message: &str) -> Option<ErrorKind> {
    let lower = message.to_ascii_lowercase();
    let says = |words: &[&str]| {
        lower
            .split(": ")
            .filter(|part| !part.contains(['/', '\\']))
            .any(|part| words.iter().any(|word| part.contains(word)))
    };
    if says(&["no space left", "nospace", "disk quota exceeded"]) {
        Some(ErrorKind::NoSpace)
    } else if says(&["read only", "read-only"]) {
        Some(ErrorKind::ReadOnly)
    } else if says(&["corruption"]) {
        Some(ErrorKind::Corruption)
    } else {
        None
    }
}

fn engine_error(e: rocksdb::Error) -> StoreError {
    status_error(e.into_string())
}

/// The error of a RocksDB status message (`Status::ToString`: "IO error: …").
fn status_error(message: String) -> StoreError {
    let kind = kind_from_message(&message).unwrap_or(match message.split(':').next() {
        Some("IO error") => ErrorKind::Io,
        Some("Corruption") => ErrorKind::Corruption,
        _ => ErrorKind::Other,
    });
    StoreError::engine(ENGINE, kind, message)
}

/// The last background flush or compaction error RocksDB logged in `log` (the database's `LOG`),
/// read from its last MiB.
fn last_background_error(log: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(log).ok()?;
    let len = file.metadata().ok()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(1 << 20))).ok()?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail).ok()?;
    let tail = String::from_utf8_lossy(&tail);
    // "[JOB 2] Waiting after background flush error: IO error: No space left on device: ..."
    tail.lines().rev().find_map(|line| {
        let (_, cause) = line.split_once("after background ")?;
        let cause = cause.split_once("error: ")?.1;
        Some(cause.split(", Accumulated background error counts").next()?.to_owned())
    })
}

/// A [`KvEngine`] backed by one RocksDB database, one RocksDB column family per schema column
/// family.
pub struct RocksEngine {
    db: Arc<DB>,
    /// The database directory (for its `LOG`).
    path: std::path::PathBuf,
    schema: &'static DbSchema,
    handles: Arc<CfHandles>,
    /// The first write, barrier or background failure; it stops all later writes.
    fail_stop: FailStop,
    /// Kept alive for the lifetime of the database.
    _cache: Cache,
    /// The memtables' charge to the block cache, if they are charged.
    wbm: Option<WriteBufferManager>,
    /// The live-copy profile's interval state (CH5-5 §3.2); `None` takes no lock and samples
    /// nothing. Writers hold it shared across a commit and its sample, a copy point's barrier
    /// exclusively.
    live: Option<RwLock<LiveState>>,
    /// Counts of the live path's work (CH5-5 §6.7).
    #[cfg(any(test, feature = "test-hooks"))]
    probe: ProbeCounters,
    /// On `flush_wal` (tests only).
    #[cfg(test)]
    wal_seam: crate::seam::CallSeam,
}

/// One database's threads in RocksDB's pools, which are the process's (BL-1458). RocksDB makes a
/// pool only as large as the largest need of one database, so with one compaction each the
/// chainstate's merges would wait, and its writes stop, for as long as an index's merge runs.
struct PoolShare {
    flushes: i32,
    compactions: i32,
}

/// The sum of the open databases' shares: flushes and compactions.
static POOLS: Mutex<(i32, i32)> = Mutex::new((0, 0));

impl PoolShare {
    /// Adds the threads that RocksDB lets a database of `jobs` background jobs use
    /// (`DBImpl::GetBGJobLimits` at 11.8.1) to the pools, until dropped.
    fn take(jobs: i32) -> Result<Self> {
        let flushes = (jobs / 4).max(1);
        let share = Self {
            flushes,
            compactions: (jobs - flushes).max(1),
        };
        add_to_pools(share.flushes, share.compactions).map_err(engine_error)?;
        Ok(share)
    }
}

impl Drop for PoolShare {
    fn drop(&mut self) {
        // The environment opened when the share was taken.
        let _ = add_to_pools(-self.flushes, -self.compactions);
    }
}

fn add_to_pools(flushes: i32, compactions: i32) -> std::result::Result<(), rocksdb::Error> {
    let mut env = Env::new()?;
    let mut pools = POOLS.lock().unwrap_or_else(PoisonError::into_inner);
    pools.0 += flushes;
    pools.1 += compactions;
    // Never none: a pool without threads would hold up a database opened without a share.
    env.set_high_priority_background_threads(pools.0.max(1));
    env.set_low_priority_background_threads(pools.1.max(1));
    Ok(())
}

/// The live-copy interval since the last copy point (CH5-5 §3.2), per column family in schema
/// order. The fields are atomic for the writers that sample under the shared lock; the barrier
/// reads and resets them under the exclusive one.
struct LiveState {
    bound: u64,
    cfs: Vec<CfLive>,
}

#[derive(Default)]
struct CfLive {
    /// The largest `rocksdb.cur-size-active-mem-table` sampled.
    hwm: AtomicU64,
    /// Batch bytes of the commits whose batch records into this column family (the batch's
    /// column-family mask), reported only.
    bytes: AtomicU64,
    /// A sample passed the bound (and C4's first line was logged).
    over_b: AtomicBool,
    /// `rocksdb.current-super-version-number` when the interval began.
    sv0: AtomicU64,
}

/// Counts of the live path's work, per engine (CH5-5 §6.7): a profile without live copy does
/// none. Test builds only.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Default)]
pub struct ProbeCounters {
    /// Commits that took the live lock.
    pub live_lock_acquires: AtomicU64,
    /// Property reads of the per-commit samples.
    pub live_property_reads: AtomicU64,
    /// Samples recorded into the interval state.
    pub live_state_updates: AtomicU64,
    /// C4's first line ("exceeds the bound"), logged.
    pub c4_bound_lines: AtomicU64,
    /// C4's second line ("switched or flushed a memtable"), logged.
    pub c4_switch_lines: AtomicU64,
}

/// Bumps a probe counter in test builds; nothing otherwise.
macro_rules! probe {
    ($engine:expr, $field:ident, $n:expr) => {{
        #[cfg(any(test, feature = "test-hooks"))]
        $engine.probe.$field.fetch_add($n, Ordering::Relaxed);
    }};
}

/// The super-version property: a switch, flush install, compaction install or `SetOptions`
/// changes it (`internal_stats.cc:1412-1417` at 11.8.1).
const SUPER_VERSION: &str = "rocksdb.current-super-version-number";
/// The active memtable's allocation (`internal_stats.cc:1315-1321`), RocksDB's cached
/// `ApproximateMemoryUsageFast` (`memtable.h:611-615`).
const ACTIVE_MEMTABLE: &str = "rocksdb.cur-size-active-mem-table";
/// A column family with at least this many level-0 files is compacted when a live-copy database
/// opens (CH5-5 R22).
const OPEN_COMPACTION_L0: u64 = 16;

/// C4's first line.
fn c4_bound_line(cf: &str, allocation: u64, bound: u64, bytes: u64) -> String {
    format!(
        "live copy: column family {cf} memtable allocation {allocation} bytes (RocksDB's \
         approximate arena figure) exceeds the bound {bound}; {bytes} batch bytes were committed \
         to it since the last copy point; a copy of the running datadir is not promised to reopen"
    )
}

/// C4's second line.
fn c4_switch_line(cf: &str, sv0: u64, sv1: u64) -> String {
    format!(
        "live copy: column family {cf} switched or flushed a memtable since the last copy point \
         (super version {sv0} → {sv1}); a copy of the running datadir is not promised to reopen"
    )
}

impl RocksEngine {
    /// Opens (or creates) the database at `path`, which then has `schema`'s current version. One
    /// with an older version, or an unfinished upgrade, is refused
    /// ([`StoreError::SchemaTooOld`]): only [`open_for_upgrade`](Self::open_for_upgrade) opens it.
    /// The refusal writes nothing, unless a separate [`wal_dir`](RocksConfig::wal_dir) still holds
    /// the version: the database is then opened to read it.
    pub fn open(
        path: &Path,
        schema: &'static DbSchema,
        config: &RocksConfig,
    ) -> Result<(Self, SchemaState)> {
        Self::open_inspected(path, schema, config, false)
    }

    /// The version check of [`open`](Self::open) alone, writing nothing: `None` for a directory
    /// that is not a database with a schema record. It reads only the `meta` column family.
    pub fn stored_state(path: &Path, schema: &DbSchema) -> Result<Option<SchemaState>> {
        if !path.join("CURRENT").try_exists().map_err(|e| io_error(path, e))? {
            return Ok(None);
        }
        let meta = schema.spec(DbSchema::META).name;
        let existing = DB::list_cf(&Options::default(), path).map_err(engine_error)?;
        if !existing.iter().any(|name| name == meta) {
            return Ok(None);
        }
        let db = DB::open_cf_for_read_only(&probe_options(), path, [meta], false)
            .map_err(engine_error)?;
        let cf = db.cf_handle(meta).expect("opened above");
        stored_state(schema, |key| db.get_cf(cf, key).map_err(engine_error))
    }

    /// Opens (or creates) the database at `path` and checks its schema record.
    ///
    /// An existing database (a directory with a `CURRENT` file) is first inspected read-only: it
    /// must hold only this schema's column families (plus RocksDB's empty `default`) and this
    /// schema's record at a version no newer than ours, else nothing is written and the open
    /// fails ([`StoreError::SchemaTooNew`], [`StoreError::UnknownDatabase`]). A database that
    /// RocksDB cannot read fails with RocksDB's error (kind `Corruption` or `Io`).
    ///
    /// Without `CURRENT`, the directory becomes a new database if it is missing, empty, or holds
    /// only what a first creation that died early leaves behind (`LOG`, `LOCK`, `IDENTITY`,
    /// `OPTIONS-*`, `MANIFEST-*`, the node's [`STORE_MARKER`]) and a filesystem's
    /// `lost+found`; the mark is made durable there before RocksDB writes anything. Numbered
    /// table or log files without `CURRENT` are a damaged database (kind `Corruption`); any other
    /// file means the directory is not a database (`UnknownDatabase`).
    pub fn open_for_upgrade(
        path: &Path,
        schema: &'static DbSchema,
        config: &RocksConfig,
    ) -> Result<(Self, SchemaState)> {
        Self::open_inspected(path, schema, config, true)
    }

    fn open_inspected(
        path: &Path,
        schema: &'static DbSchema,
        config: &RocksConfig,
        older: bool,
    ) -> Result<(Self, SchemaState)> {
        schema.validate();
        assert!(schema.cfs.len() <= 64, "a batch's column families fit one u64 mask");
        let config = &*config.effective();
        let has_current = path.join("CURRENT").try_exists().map_err(|e| io_error(path, e))?;
        if has_current {
            let existing = DB::list_cf(&Options::default(), path).map_err(engine_error)?;
            if let Some(SchemaState::Older(found)) = inspect_existing(path, schema, &existing)?
                && !older
            {
                return Err(too_old(schema, found));
            }
        } else {
            classify_uncreated(path, schema)?;
            mark_store(&OsFs::new(), path).map_err(|e| io_error(&path.join(STORE_MARKER), e))?;
        }
        let cache = Cache::new_lru_cache(config.block_cache_bytes);
        let mut db_opts = Options::default();
        db_opts.create_if_missing(true);
        db_opts.create_missing_column_families(true);
        // RocksDB 11.8.1 writes `IDENTITY` durably before a new database's `CURRENT`, which is
        // how the node tells its own half-made database from Core's LevelDB (BL-147 (b),
        // `dashd_node::datadir`). It is the default, set here because RocksDB means to change it;
        // off, RocksDB would also delete the `IDENTITY` of a database it reopens.
        // SAFETY: the options are `db_opts`, alive for the call.
        unsafe { librocksdb_sys::rocksdb_options_set_write_identity_file(db_opts.as_raw_ptr(), 1) };
        db_opts.set_max_background_jobs(config.max_background_jobs);
        db_opts.set_bytes_per_sync(config.bytes_per_sync);
        db_opts.set_wal_bytes_per_sync(config.bytes_per_sync);
        let wbm = config.charged_write_buffer_bytes.map(|bytes| {
            WriteBufferManager::new_write_buffer_manager_with_cache(bytes, true, cache.clone())
        });
        match &wbm {
            Some(wbm) => db_opts.set_write_buffer_manager(wbm),
            None => db_opts.set_db_write_buffer_size(config.total_write_buffer_bytes),
        }
        db_opts.set_max_total_wal_size(config.max_total_wal_bytes);
        if let Some(dir) = &config.wal_dir {
            db_opts.set_wal_dir(dir);
        }
        // A `Durable` commit syncs every batch before it, which holds only while RocksDB writes
        // each batch to the log itself (ST3a item 12).
        db_opts.set_manual_wal_flush(false);
        db_opts.set_keep_log_file_num(4);
        // RocksDB never shortens a `LOG`, and at its default level writes some lines for every
        // flush and compaction: 234 MB for the chainstate in one mainnet reindex. The lines that
        // `last_background_error` looks for are errors.
        db_opts.set_log_level(LogLevel::Warn);
        // A1 §3.5.1: WAL recovery yields a prefix of the commit order, and a memtable flush never
        // leaves one column family ahead of the recovered WAL prefix.
        db_opts.set_atomic_flush(true);
        db_opts.set_wal_recovery_mode(DBRecoveryMode::PointInTime);
        db_opts.set_paranoid_checks(true);
        // BL-518 (ST3b C6): a preallocated MANIFEST can lose its last record to a power cut.
        db_opts.set_manifest_preallocation_size(0);
        db_opts.set_allow_mmap_reads(config.mmap_reads);
        db_opts.set_use_direct_reads(config.direct_io);
        db_opts.set_use_direct_io_for_flush_and_compaction(config.direct_io);
        if config.quiet {
            db_opts.set_stats_dump_period_sec(0);
            db_opts.set_stats_persist_period_sec(0);
        }
        if !config.concurrent_memtable_write {
            db_opts.set_allow_concurrent_memtable_write(false);
        }
        if config.live_copy.is_some() {
            live_write_path(&mut db_opts);
        }
        if let Some(files) = config.table_files {
            let (capacity, shard_bits) = table_cache_shape(files);
            let max_open_files = capacity as i32 + NON_TABLE_CACHE_FILES;
            db_opts.set_max_open_files(max_open_files);
            db_opts.set_max_file_opening_threads(FILE_OPENING_THREADS);
            db_opts.set_table_cache_num_shard_bits(shard_bits);
            // Core: dbwrapper.cpp:110-111 at the pin
            tracing::debug!(
                target: "leveldb",
                "RocksDB using max_open_files={max_open_files} (default=-1)"
            );
        }
        let cfs = schema
            .cfs
            .iter()
            .map(|spec| ColumnFamilyDescriptor::new(spec.name, cf_options(spec, config, &cache)));
        let threads = PoolShare::take(config.max_background_jobs)?;
        let db = Arc::new(DB::open_cf_descriptors(&db_opts, path, cfs).map_err(engine_error)?);
        let ptrs = schema
            .cfs
            .iter()
            .map(|spec| CfPtr(db.cf_handle(spec.name).expect("opened with every CF").inner()))
            .collect();
        let handles = Arc::new(CfHandles {
            ptrs,
            _db: db.clone(),
            _threads: Some(threads),
        });
        let mut engine = Self {
            db,
            path: path.to_path_buf(),
            schema,
            handles,
            fail_stop: FailStop::default(),
            _cache: cache,
            wbm,
            live: None,
            #[cfg(any(test, feature = "test-hooks"))]
            probe: ProbeCounters::default(),
            #[cfg(test)]
            wal_seam: Default::default(),
        };
        // Core: v24.0.7 src/dbwrapper.cpp:160-164
        if config.compact_at_open {
            tracing::info!("Starting database compaction of {}", path.display());
            engine.compact_at_open(0)?;
            tracing::info!("Finished database compaction of {}", path.display());
        }
        if let Some(live) = config.live_copy {
            // CH5-5 R22 (Q2): the live-copy profile never compacts by itself. This runs outside
            // every copy interval.
            engine.compact_at_open(OPEN_COMPACTION_L0)?;
            let cfs = engine.super_versions()?.into_iter().map(|(_, sv)| CfLive {
                sv0: sv.into(),
                ..CfLive::default()
            });
            engine.live = Some(RwLock::new(LiveState {
                bound: live.bound_bytes,
                cfs: cfs.collect(),
            }));
        }
        // Again: the inspection reads no log kept in another directory (`wal_dir`).
        match check_schema(&engine)? {
            SchemaState::Older(found) if !older => Err(too_old(schema, found)),
            state => Ok((engine, state)),
        }
    }

    /// Opens the database at `path` read-only, or `None` if it has no `CURRENT` file, lacks one
    /// of `schema`'s column families, or is empty without a schema record (a creation cut short,
    /// which the writer's open finishes or refuses). Data without a schema record is
    /// [`StoreError::UnknownDatabase`], as in [`open`](Self::open); a reader in another process
    /// can also meet that while the writer flushes for the first time. RocksDB's
    /// read-only open takes no `LOCK` (`db_impl_open.cc` `DBImpl::Recover` at 11.8.1), so a
    /// writer may open the database meanwhile; every table file stays open (`max_open_files`
    /// -1), so the writer's compactions do not pull files from under a read. Writes through it
    /// fail with kind [`ErrorKind::ReadOnly`] and latch it. A schema record must be this schema's
    /// at our version: an older one is [`StoreError::SchemaTooOld`], as in [`open`](Self::open).
    pub fn open_read_only(path: &Path, schema: &'static DbSchema) -> Result<Option<Self>> {
        schema.validate();
        if !path.join("CURRENT").try_exists().map_err(|e| io_error(path, e))? {
            return Ok(None);
        }
        let existing = DB::list_cf(&Options::default(), path).map_err(engine_error)?;
        if schema.cfs.iter().any(|cf| !existing.iter().any(|n| n == cf.name)) {
            return Ok(None);
        }
        let cache = Cache::new_lru_cache(1 << 20);
        let mut table = BlockBasedOptions::default();
        table.set_block_cache(&cache);
        let mut opts = Options::default();
        opts.set_block_based_table_factory(&table);
        opts.set_max_open_files(-1);
        opts.set_keep_log_file_num(4);
        let db = DB::open_cf_for_read_only(&opts, path, &existing, false).map_err(engine_error)?;
        let db = Arc::new(db);
        let ptrs = schema
            .cfs
            .iter()
            .map(|spec| CfPtr(db.cf_handle(spec.name).expect("listed above").inner()))
            .collect();
        let handles = Arc::new(CfHandles {
            ptrs,
            _db: db.clone(),
            _threads: None,
        });
        let engine = Self {
            db,
            path: path.to_path_buf(),
            schema,
            handles,
            fail_stop: FailStop::default(),
            _cache: cache,
            wbm: None,
            live: None,
            #[cfg(any(test, feature = "test-hooks"))]
            probe: ProbeCounters::default(),
            #[cfg(test)]
            wal_seam: Default::default(),
        };
        match stored_state(schema, |key| engine.get(DbSchema::META, key))? {
            Some(SchemaState::Older(found)) => Err(too_old(schema, found)),
            Some(_) => Ok(Some(engine)),
            None if existing.iter().any(|name| has_rows(&engine.db, name)) => {
                Err(no_record(schema))
            }
            None => Ok(None),
        }
    }

    /// Compacts every column family with `min_l0` or more level-0 files, before the engine is
    /// returned. RocksDB's C API drops the compaction's status (`db/c.cc:3286-3298`), so its
    /// postconditions are checked instead, and fail the open: no level-0 file left in a compacted
    /// column family, and no new background error.
    fn compact_at_open(&self, min_l0: u64) -> Result<()> {
        let errors = self.prop_u64(None, "rocksdb.background-errors")?;
        for (spec, cf) in self.schema.cfs.iter().zip(&self.handles.ptrs) {
            if self.prop_u64(Some(cf), "rocksdb.num-files-at-level0")? < min_l0 {
                continue;
            }
            self.db.compact_range_cf(cf, None::<&[u8]>, None::<&[u8]>);
            let left = self.prop_u64(Some(cf), "rocksdb.num-files-at-level0")?;
            if left != 0 {
                return Err(StoreError::engine(
                    ENGINE,
                    ErrorKind::Other,
                    format!("the open's compaction left {left} level-0 files in {}", spec.name),
                ));
            }
        }
        let after = self.prop_u64(None, "rocksdb.background-errors")?;
        if after != errors {
            return Err(StoreError::engine(
                ENGINE,
                ErrorKind::Io,
                format!("the open's compaction raised background errors ({errors} → {after})"),
            ));
        }
        Ok(())
    }

    /// An integer property of column family `cf`, or of the database for `None`. An error or a
    /// missing value fails (CH5-5 L6, OD-CH5-15): the callers decide from it.
    fn prop_u64(&self, cf: Option<&CfPtr>, name: &str) -> Result<u64> {
        let value = match cf {
            Some(cf) => self.db.property_int_value_cf(cf, name),
            None => self.db.property_int_value(name),
        };
        value.map_err(engine_error)?.ok_or_else(|| {
            StoreError::engine(ENGINE, ErrorKind::Other, format!("property {name} missing"))
        })
    }

    /// Every column family's current super-version number, in schema order (CH5-5 §2.2's re-read).
    ///
    /// # Errors
    ///
    /// RocksDB's, reading a property, or a missing property.
    pub fn super_versions(&self) -> Result<Vec<(&'static str, u64)>> {
        let cfs = self.schema.cfs.iter().zip(&self.handles.ptrs);
        cfs.map(|(spec, cf)| Ok((spec.name, self.prop_u64(Some(cf), SUPER_VERSION)?))).collect()
    }

    /// The live path's work counts (CH5-5 §6.7).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn probe(&self) -> &ProbeCounters {
        &self.probe
    }

    /// Whether the engine runs the live-copy profile.
    pub fn is_live(&self) -> bool {
        self.live.is_some()
    }

    /// Waits, without polling, until no memtable flush, compaction or obsolete-file purge is
    /// scheduled or running ([`wait_idle`](Self::wait_idle) plus RocksDB's `wait_for_purge`,
    /// CH5-5 C3 step 3): the database's directory then changes only by WAL and `LOG` appends
    /// until the next write. Fails, and latches, as `wait_idle`.
    pub fn wait_idle_purged(&self) -> Result<()> {
        let opts = purge_wait_options();
        let mut err = std::ptr::null_mut();
        // SAFETY: the database is open for as long as `self`; the options live until the guard
        // drops after the call; `err` is RocksDB's to set.
        let done = unsafe {
            librocksdb_sys::rocksdb_wait_for_compact(self.db.as_raw_ptr(), opts.0, &mut err);
            take_error(err)
        };
        done.map_err(|e| self.fail_stop.latch(status_error(e)))
    }

    /// A copy point's barrier on the live-copy profile (CH5-5 §3.2), holding the live lock
    /// exclusively throughout, so no commit runs: (1) the super-version check and (2) the verdict
    /// on the interval since the last copy point; (3)–(6) [`copy_point_steps`], which flushes the
    /// memtables, waits for every background job and purge, syncs the WAL and runs `snapshot`;
    /// (7) the super versions that begin the next interval; (8) the reset. Refused if a failure is
    /// latched; its own failure latches.
    ///
    /// # Panics
    ///
    /// If the engine does not run the live-copy profile.
    pub fn live_barrier(&self, snapshot: &mut dyn FnMut()) -> Result<LiveVerdict> {
        let live = self.live.as_ref().expect("a live-copy engine");
        self.fail_stop.check(ENGINE)?;
        let state = live.write().unwrap_or_else(PoisonError::into_inner);
        let mut verdict = self.verdict(&state).map_err(|e| self.fail_stop.latch(e))?;
        copy_point_steps(self, snapshot)?;
        let next = self.super_versions().map_err(|e| self.fail_stop.latch(e))?;
        for ((cf, v), (_, sv)) in state.cfs.iter().zip(&mut verdict.cfs).zip(next) {
            cf.hwm.store(0, Ordering::Relaxed);
            cf.bytes.store(0, Ordering::Relaxed);
            cf.over_b.store(false, Ordering::Relaxed);
            cf.sv0.store(sv, Ordering::Relaxed);
            v.super_version = sv;
        }
        #[cfg(any(test, feature = "test-hooks"))]
        for v in &verdict.cfs {
            tracing::info!(
                "live copy verdict: column family {} hwm {} bytes {} over_b {} valid {}",
                v.cf,
                v.hwm,
                v.bytes,
                v.over_b,
                v.valid
            );
        }
        Ok(verdict)
    }

    /// Steps 1 and 2 of [`live_barrier`](Self::live_barrier): each column family's interval, which
    /// a changed super version invalidates (C4's second line).
    fn verdict(&self, state: &LiveState) -> Result<LiveVerdict> {
        let now = self.super_versions()?;
        let cfs = state.cfs.iter().zip(now).map(|(cf, (name, sv))| {
            let sv0 = cf.sv0.load(Ordering::Relaxed);
            let invalidation = (sv != sv0).then(|| {
                tracing::warn!("{}", c4_switch_line(name, sv0, sv));
                probe!(self, c4_switch_lines, 1);
                Invalidation::SuperVersionChanged {
                    from: sv0,
                    to: sv,
                }
            });
            CfVerdict {
                cf: name,
                hwm: cf.hwm.load(Ordering::Relaxed),
                bytes: cf.bytes.load(Ordering::Relaxed),
                over_b: cf.over_b.load(Ordering::Relaxed),
                valid: invalidation.is_none(),
                invalidation,
                super_version: sv,
            }
        });
        Ok(LiveVerdict {
            cfs: cfs.collect(),
        })
    }

    /// The live profile's per-commit sample (CH5-5 §3.2), under the shared lock after the commit
    /// returned: each column family's active-memtable allocation and its high-water mark, the
    /// batch's size credited to the column families it records into (`cfs`, one bit each), and
    /// C4's first line once per column family and interval.
    fn sample(&self, state: &LiveState, cfs: u64, batch_bytes: u64) -> Result<()> {
        let all = self.schema.cfs.iter().zip(&self.handles.ptrs).zip(&state.cfs).enumerate();
        for (i, ((spec, ptr), cf)) in all {
            let allocation = self.prop_u64(Some(ptr), ACTIVE_MEMTABLE)?;
            probe!(self, live_property_reads, 1);
            cf.hwm.fetch_max(allocation, Ordering::Relaxed);
            if cfs & (1 << i) != 0 {
                cf.bytes.fetch_add(batch_bytes, Ordering::Relaxed);
            }
            if allocation > state.bound && !cf.over_b.swap(true, Ordering::Relaxed) {
                let bytes = cf.bytes.load(Ordering::Relaxed);
                tracing::warn!("{}", c4_bound_line(spec.name, allocation, state.bound, bytes));
                probe!(self, c4_bound_lines, 1);
            }
        }
        probe!(self, live_state_updates, 1);
        Ok(())
    }

    fn handle(&self, cf: Cf) -> &CfPtr {
        &self.handles.ptrs[cf.index()]
    }

    /// The options of a scan under `prefix`. In a [`CfProfile::PrefixLookup`], only a scan within
    /// one of its prefixes may ask the filter: any other would miss rows.
    fn scan_options(&self, cf: Cf, prefix: &[u8]) -> ReadOptions {
        let mut opts = ReadOptions::default();
        if let CfProfile::PrefixLookup(len) = self.schema.cfs[cf.index()].profile {
            let within = prefix.len() >= len;
            opts.set_prefix_same_as_start(within);
            opts.set_total_order_seek(!within);
        }
        if !prefix.is_empty() {
            opts.set_iterate_lower_bound(prefix);
        }
        if let Some(upper) = prefix_upper_bound(prefix) {
            opts.set_iterate_upper_bound(upper);
        }
        opts
    }

    /// The underlying database, for engine-specific inspection (properties, manual compaction).
    /// Never write through it: such writes bypass the fail-stop latch, and may wait in RocksDB
    /// for ever (DEC-164).
    pub fn raw(&self) -> &DB {
        &self.db
    }

    /// Waits until no memtable flush or compaction is pending or running in any column family.
    ///
    /// Fails (and latches, as a write would) if a background flush or compaction fails, since
    /// the pending work may then never drain; fails without latching after `timeout`.
    pub fn wait_for_compactions(&self, poll: Duration, timeout: Duration) -> Result<()> {
        const BUSY: [&str; 4] = [
            "rocksdb.mem-table-flush-pending",
            "rocksdb.num-running-flushes",
            "rocksdb.compaction-pending",
            "rocksdb.num-running-compactions",
        ];
        let deadline = Instant::now() + timeout;
        loop {
            self.check_background().map_err(|e| self.fail_stop.latch(e))?;
            let mut busy = false;
            for cf in &self.handles.ptrs {
                for prop in BUSY {
                    busy |=
                        self.db.property_int_value_cf(cf, prop).map_err(engine_error)?.unwrap_or(0)
                            > 0;
                }
            }
            if !busy {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(StoreError::engine(
                    ENGINE,
                    ErrorKind::Other,
                    format!("flushes or compactions still pending after {timeout:?}"),
                ));
            }
            std::thread::sleep(poll);
        }
    }

    /// Waits, without polling, until no memtable flush or compaction is scheduled or running: the
    /// last one has then also freed its memtables, which a flush that
    /// [`flush_memtables`](KvEngine::flush_memtables) waited for may not have yet. A memtable
    /// RocksDB has marked full is switched, and its flush scheduled, only at the next write, and
    /// memtables a live iterator pins stay allocated.
    ///
    /// Fails (and latches, as a write would) with the background error RocksDB holds, even one it
    /// is recovering from.
    pub fn wait_idle(&self) -> Result<()> {
        self.db
            .wait_for_compact(&WaitForCompactOptions::default())
            .map_err(|e| self.fail_stop.latch(engine_error(e)))
    }

    /// Fails if a background flush or compaction has failed since the database was opened, even
    /// if RocksDB has recovered from it by itself since (it does after `ENOSPC` once space is
    /// free again).
    fn check_background(&self) -> Result<()> {
        let errors = self
            .db
            .property_int_value("rocksdb.background-errors")
            .map_err(engine_error)?
            .unwrap_or(0);
        if errors == 0 {
            return Ok(());
        }
        // While the database is stopped, every write returns the error that stopped it; an empty
        // batch commits nothing, and a write that would wait is refused as a stall instead.
        match self.write_once(&raw_batch(0), false) {
            Err(status) if status != WRITE_STALL => return Err(status_error(status)),
            _ => {}
        }
        // RocksDB did not stop writes: it has recovered by itself (after `ENOSPC`, once space was
        // freed), or the error was soft (a compaction that ran out of space). The cause is only
        // in the LOG.
        let cause = last_background_error(&self.path.join("LOG"));
        let kind = cause.as_deref().and_then(kind_from_message).unwrap_or(ErrorKind::Io);
        Err(StoreError::engine(
            ENGINE,
            kind,
            format!(
                "{errors} background flush or compaction error(s), for which RocksDB did not \
                 stop writes: {}",
                cause.as_deref().unwrap_or("the cause is in the database's LOG")
            ),
        ))
    }

    /// Writes `batch` (DEC-164). RocksDB never wakes a writer that waits on the write buffer
    /// manager when the flush that would free its memory fails, so a write never waits inside
    /// RocksDB: refused as a stall, it runs [`check_writable`](Self::check_writable) (nothing
    /// commits after a latched failure), and otherwise tries again after a pause, until RocksDB's
    /// own threads have cleared the stall.
    ///
    /// On the live-copy profile the live lock is held shared across the commit and its
    /// [`sample`](Self::sample); there is no write buffer manager to start a flush for.
    fn write_batch(
        &self,
        batch: &Raw<librocksdb_sys::rocksdb_writebatch_t>,
        cfs: u64,
        sync: bool,
    ) -> Result<()> {
        let Some(live) = &self.live else {
            retry_stalled(|| self.write_once(batch, sync), || self.check_writable())?;
            return self.start_due_flush();
        };
        let state = live.read().unwrap_or_else(PoisonError::into_inner);
        probe!(self, live_lock_acquires, 1);
        retry_stalled(|| self.write_once(batch, sync), || self.check_writable())?;
        self.sample(&state, cfs, batch_size(batch) as u64)
    }

    /// Starts the memtable flush that the write buffer manager is due, without waiting for it
    /// (CH2c D42). RocksDB starts it only at the next write (`PreprocessWrite`), which it then
    /// refuses as a stall until the flush ends, so a writer that builds its next batch between
    /// the two (W, between sub-batches) never overlaps the flush with that work. The test is
    /// RocksDB's own `WriteBufferManager::ShouldFlush`, with the active memtables' size for the
    /// manager's mutable memory; the flush is the same atomic flush of every column family, so
    /// memory stays within the manager's bound. If it cannot start, the write that committed
    /// fails all the same, as a barrier's failure does: the latch stops the engine.
    fn start_due_flush(&self) -> Result<()> {
        let Some(wbm) = &self.wbm else {
            return Ok(());
        };
        let (size, usage) = (wbm.get_buffer_size() as u64, wbm.get_usage() as u64);
        // A manager of size 0 is disabled, and RocksDB's `ShouldFlush` never holds for it. Each
        // property read below takes the database's mutex. The active memtables are part of the
        // manager's usage, so with usage at most half the buffer neither test can hold (a margin
        // of 3/8 of the buffer for the two counts' approximations).
        if size == 0 || usage <= size / 2 {
            return Ok(());
        }
        let mut mutable = 0;
        for cf in &self.handles.ptrs {
            let active = self.db.property_int_value_cf(cf, "rocksdb.cur-size-active-mem-table");
            mutable += active.map_err(engine_error)?.unwrap_or(0);
        }
        let due = mutable > size / 8 * 7 || (usage >= size && mutable >= size / 2);
        if due {
            self.flush_all(false)
        } else {
            Ok(())
        }
    }

    /// Flushes every column family's memtables, atomically across them, with
    /// `allow_write_stall` (see [`flush_memtables`](KvEngine::flush_memtables)); waits for the
    /// flush to end if `wait`.
    fn flush_all(&self, wait: bool) -> Result<()> {
        use librocksdb_sys as ffi;
        let mut cfs: Vec<_> = self.handles.ptrs.iter().map(|cf| cf.0).collect();
        let n = std::ffi::c_int::try_from(cfs.len()).expect("a schema's column families");
        // SAFETY: the options are created and destroyed here; the database and its column
        // family handles are open for as long as `self`; `err` is RocksDB's to set.
        unsafe {
            let opts = Raw(ffi::rocksdb_flushoptions_create(), ffi::rocksdb_flushoptions_destroy);
            ffi::rocksdb_flushoptions_set_wait(opts.0, u8::from(wait));
            ffi::rocksdb_flushoptions_set_allow_write_stall(opts.0, 1);
            let mut err = std::ptr::null_mut();
            ffi::rocksdb_flush_cfs(self.db.as_raw_ptr(), opts.0, cfs.as_mut_ptr(), n, &mut err);
            take_error(err).map_err(status_error)
        }
    }

    /// Writes `batch` once with `no_slowdown`: `Err` holds RocksDB's status message,
    /// [`WRITE_STALL`] if the write would have waited.
    fn write_once(
        &self,
        batch: &Raw<librocksdb_sys::rocksdb_writebatch_t>,
        sync: bool,
    ) -> std::result::Result<(), String> {
        use librocksdb_sys as ffi;
        // SAFETY: the options are created and destroyed here; the database is open for as long
        // as `self`, and the batch for as long as its guard; `err` is RocksDB's to set.
        unsafe {
            let opts = Raw(ffi::rocksdb_writeoptions_create(), ffi::rocksdb_writeoptions_destroy);
            ffi::rocksdb_writeoptions_set_sync(opts.0, u8::from(sync));
            ffi::rocksdb_writeoptions_set_no_slowdown(opts.0, 1);
            let mut err = std::ptr::null_mut();
            ffi::rocksdb_write(self.db.as_raw_ptr(), opts.0, batch.0, &mut err);
            take_error(err)
        }
    }

    /// RocksDB's synced `FlushWAL`: the one place [`KvEngine::sync_wal`] reaches RocksDB, where a
    /// test's seam fails it in place of the call (ST3b S6 plan §3c). Nothing but the call may
    /// follow the seam: the tests can't see it.
    fn flush_wal(&self) -> Result<()> {
        #[cfg(test)]
        if self.wal_seam.enter() {
            return Err(status_error(
                "IO error: injected by a test seam: Input/output error".into(),
            ));
        }
        self.db.flush_wal(true).map_err(engine_error)
    }

    /// Runs a write or barrier under the fail-stop latch: refused if a failure is latched, and
    /// latched if it fails.
    fn guarded(&self, f: impl FnOnce() -> Result<()>) -> Result<()> {
        self.check_writable().and_then(|()| f()).map_err(|e| self.fail_stop.latch(e))
    }

    /// Refused if a failure is latched; fails if a background flush or compaction has failed
    /// ([`check_background`](Self::check_background)). Every write and barrier runs it first, and
    /// a stalled write before each retry (DEC-164), so one check covers both.
    fn check_writable(&self) -> Result<()> {
        self.fail_stop.check(ENGINE)?;
        self.check_background()
    }

    /// The kind of the failure that stopped writes, if one has.
    pub fn failed(&self) -> Option<ErrorKind> {
        self.fail_stop.failed()
    }

    /// The engine's memory, from RocksDB's properties (CH2 §2.5's diagnostics). The block cache
    /// is shared, so its figures are read once; the others are summed over column families.
    ///
    /// # Errors
    ///
    /// RocksDB's, reading a property.
    pub fn memory_usage(&self) -> Result<RocksMemory> {
        let prop = |cf: &CfPtr, name: &str| -> Result<u64> {
            let value = self.db.property_int_value_cf(cf, name).map_err(engine_error)?;
            Ok(value.unwrap_or_default())
        };
        let sum = |name: &str| -> Result<u64> {
            self.handles.ptrs.iter().try_fold(0, |n, cf| Ok(n + prop(cf, name)?))
        };
        let first = &self.handles.ptrs[0];
        Ok(RocksMemory {
            block_cache_capacity: prop(first, "rocksdb.block-cache-capacity")?,
            block_cache_usage: prop(first, "rocksdb.block-cache-usage")?,
            block_cache_pinned_usage: prop(first, "rocksdb.block-cache-pinned-usage")?,
            cur_size_all_mem_tables: sum("rocksdb.cur-size-all-mem-tables")?,
            size_all_mem_tables: sum("rocksdb.size-all-mem-tables")?,
            estimate_table_readers_mem: sum("rocksdb.estimate-table-readers-mem")?,
            write_buffer_manager_usage: self.wbm.as_ref().map(|w| w.get_usage() as u64),
            write_buffer_manager_size: self.wbm.as_ref().map(|w| w.get_buffer_size() as u64),
        })
    }
}

/// [`RocksEngine::memory_usage`]: RocksDB's memory properties, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RocksMemory {
    /// `rocksdb.block-cache-capacity`.
    pub block_cache_capacity: u64,
    /// `rocksdb.block-cache-usage`: everything charged to the block cache, memtables included
    /// when a `WriteBufferManager` charges them.
    pub block_cache_usage: u64,
    /// `rocksdb.block-cache-pinned-usage`.
    pub block_cache_pinned_usage: u64,
    /// `rocksdb.cur-size-all-mem-tables`: active and unflushed immutable memtables.
    pub cur_size_all_mem_tables: u64,
    /// `rocksdb.size-all-mem-tables`: also the flushed memtables still pinned.
    pub size_all_mem_tables: u64,
    /// `rocksdb.estimate-table-readers-mem`: table readers outside the block cache.
    pub estimate_table_readers_mem: u64,
    /// The `WriteBufferManager`'s usage, if memtables are charged to the cache.
    pub write_buffer_manager_usage: Option<u64>,
    /// Its size: memtables flush near 7/8 of it, and writers stall above it.
    pub write_buffer_manager_size: Option<u64>,
}

impl Drop for RocksEngine {
    fn drop(&mut self) {
        // A live batch holds the database open, with its `LOCK`, and skips the WAL sync on close.
        if !std::thread::panicking() {
            debug_assert_eq!(
                Arc::strong_count(&self.handles),
                1,
                "a RocksBatch outlives its RocksEngine: the database stays open until it is dropped"
            );
        }
    }
}

fn io_error(path: &Path, e: std::io::Error) -> StoreError {
    let kind = match e.kind() {
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => ErrorKind::NoSpace,
        _ => ErrorKind::Io,
    };
    StoreError::engine(ENGINE, kind, format!("{}: {e}", path.display()))
}

/// The node's mark on a store directory, made durable by [`RocksEngine::open`] before it creates
/// a database there (BL-509): part-way through, a RocksDB has `CURRENT` and a `MANIFEST-*` but no
/// `OPTIONS-*` yet, which is LevelDB's shape, and the node's data directory probe tells it from
/// Dash Core's by this file, by name alone. RocksDB leaves a file whose name it does not parse
/// alone (`db_impl_files.cc` `FindObsoleteFiles`, `PurgeObsoleteFiles`).
pub const STORE_MARKER: &str = "RDASHD";

/// Marks `path`, a directory [`classify_uncreated`] lets become a database, before RocksDB
/// creates anything there: the directory's entry in its parent, the mark's bytes, and the mark's
/// entry are each synced before the next step. A mark already there (one a kill cut off before
/// its syncs) is kept, and its entry synced again, so no crash after this returns leaves the
/// database's files without it; its bytes are not synced again, as only its name is ever read.
fn mark_store(fs: &impl FlatFs, path: &Path) -> std::io::Result<()> {
    let marker = path.join(STORE_MARKER);
    if fs.len(&marker)?.is_none() {
        fs.create_dir_all(path)?;
        if let Some(parent) = parent_dir(path) {
            fs.sync_dir(parent)?;
        }
        fs.create(&marker)?;
        fs.write_all_at(&marker, 0, b"rdashd store\n")?;
        fs.sync_data(&marker)?;
    }
    fs.sync_dir(path)
}

/// The directory holding `path`'s entry: `.` for a relative path of one component, whose
/// [`Path::parent`] is empty; none for a root.
fn parent_dir(path: &Path) -> Option<&Path> {
    path.parent().map(|p| {
        if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        }
    })
}

/// Files RocksDB writes while creating a database before `CURRENT` exists, and the node's
/// [`STORE_MARKER`] written before them: a creation that died early (disk full, killed, bad
/// option, power loss) leaves only these, and the directory can be created again. (`*.dbtmp` is a
/// `CURRENT` or `OPTIONS` file being written.)
fn is_creation_debris(name: &str) -> bool {
    matches!(name, "LOCK" | "LOG" | "IDENTITY" | STORE_MARKER)
        || ["LOG.old.", "OPTIONS-", "MANIFEST-"].iter().any(|p| name.starts_with(p))
        || name.ends_with(".dbtmp")
}

/// Table, log and blob files (`000123.sst`): they only exist in a database that was created
/// (`CURRENT` written) and used.
fn is_database_data(name: &str) -> bool {
    name.split_once('.').is_some_and(|(number, ext)| {
        !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
            && matches!(ext, "sst" | "log" | "ldb" | "blob")
    })
}

/// Decides whether a directory without `CURRENT` may become a new database. It may if it is
/// missing or empty, or holds only [creation debris](is_creation_debris) and a `lost+found`
/// directory (a filesystem dedicated to the database; `lost+found` belongs to the filesystem, is
/// often unreadable to the node, and is never part of a database). Table or log files without
/// `CURRENT` are a damaged database of ours (`Corruption`), never silently replaced; anything else
/// is not a database (`UnknownDatabase`). Nothing is written either way.
fn classify_uncreated(path: &Path, schema: &'static DbSchema) -> Result<()> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(path, e)),
    };
    let mut foreign = None;
    for entry in entries {
        let entry = entry.map_err(|e| io_error(path, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_database_data(&name) {
            return Err(StoreError::engine(
                ENGINE,
                ErrorKind::Corruption,
                format!(
                    "{} holds database file `{name}` but no CURRENT file: the database is damaged \
                     or incomplete",
                    path.display()
                ),
            ));
        }
        let lost_found = name == "lost+found" && entry.file_type().is_ok_and(|t| t.is_dir());
        if !is_creation_debris(&name) && !lost_found {
            foreign.get_or_insert(name);
        }
    }
    match foreign {
        Some(name) => Err(StoreError::UnknownDatabase {
            db: schema.name,
            what: format!("it holds `{name}`, which is not part of a database"),
        }),
        None => Ok(()),
    }
}

/// [`inspect_existing`]'s cap on open table files (RocksDB's minimum): most open on first read.
const PROBE_MAX_OPEN_FILES: i32 = 20;

/// Read-only checks of an existing database before anything may write to it.
fn inspect_existing(
    path: &Path,
    schema: &'static DbSchema,
    existing: &[String],
) -> Result<Option<SchemaState>> {
    let unknown = |what: &str| StoreError::UnknownDatabase {
        db: schema.name,
        what: what.into(),
    };
    let db =
        DB::open_cf_for_read_only(&probe_options(), path, existing, false).map_err(engine_error)?;
    // Refuses another database, or a newer version of ours (which may have more column families).
    let state = match db.cf_handle("meta") {
        Some(meta) => stored_state(schema, |key| db.get_cf(meta, key).map_err(engine_error))?,
        None => None,
    };
    // Created but never stamped (or not ours): only acceptable when completely empty.
    if state.is_none() && existing.iter().any(|name| has_rows(&db, name)) {
        return Err(no_record(schema));
    }
    let foreign = existing.iter().find(|name| *name != "default" && schema.cf(name).is_none());
    if let Some(cf) = foreign {
        return Err(unknown(&format!("it has column family `{cf}`, which this schema lacks")));
    }
    if has_rows(&db, "default") {
        return Err(unknown("it holds data in RocksDB's `default` column family"));
    }
    Ok(state)
}

/// Whether column family `name` of `db` has a row, or cannot be read.
fn has_rows(db: &DB, name: &str) -> bool {
    db.cf_handle(name).is_some_and(|cf| db.iterator_cf(cf, IteratorMode::Start).next().is_some())
}

fn no_record(schema: &DbSchema) -> StoreError {
    StoreError::UnknownDatabase {
        db: schema.name,
        what: "it holds data but no schema record".into(),
    }
}

/// The options of a read-only look at a database: few table files open at once.
fn probe_options() -> Options {
    let mut opts = Options::default();
    opts.set_max_open_files(PROBE_MAX_OPEN_FILES);
    opts.set_max_file_opening_threads(FILE_OPENING_THREADS);
    opts
}

fn too_old(schema: &DbSchema, found: u32) -> StoreError {
    StoreError::SchemaTooOld {
        db: schema.name,
        found,
        supported: schema.supported(),
    }
}

/// Whole-key bloom filters, partitioned unless `config` says otherwise: a table's filter in one
/// block can be larger than a shard of the block cache, which then drops it after every read.
fn set_filters(table: &mut BlockBasedOptions, config: &RocksConfig) {
    table.set_bloom_filter(config.bloom_bits_per_key, false);
    table.set_whole_key_filtering(true);
    if config.partitioned_filters {
        set_index_parts(table);
        table.set_partition_filters(true);
    }
}

/// An index in parts of 4 KiB, their top level pinned.
fn set_index_parts(table: &mut BlockBasedOptions) {
    table.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
    table.set_pin_top_level_index_and_filter(true);
    table.set_cache_index_and_filter_blocks_with_high_priority(true);
    table.set_metadata_block_size(4096);
}

fn cf_options(spec: &CfSpec, config: &RocksConfig, cache: &Cache) -> Options {
    let mut table = BlockBasedOptions::default();
    // The default at 11.8.1, pinned: the previous two releases must be able to read a database's
    // version to refuse it, so a newer table format waits until they all can.
    table.set_format_version(7);
    table.set_block_cache(cache);
    table.set_cache_index_and_filter_blocks(true);
    table.set_pin_l0_filter_and_index_blocks_in_cache(config.pin_l0_filter_and_index_blocks);
    let mut opts = Options::default();
    let (bytes, buffers) = config
        .cf_write_buffers
        .iter()
        .find(|(name, ..)| *name == spec.name)
        .map_or((config.write_buffer_bytes, config.max_write_buffers), |&(_, b, n)| (b, n));
    opts.set_write_buffer_size(bytes);
    opts.set_max_write_buffer_number(buffers);
    // DEC-164: the write controller stops writes and never slows them. A write never waits in
    // RocksDB (`RocksEngine::write_batch`), and a `no_slowdown` write refused during a slowdown
    // moves the controller's next refill a whole delay later (`write_controller.cc` `GetDelay`),
    // so retrying could keep writes out for ever. Level 0's slowdown is therefore its stop
    // trigger, and the pending-compaction slowdown its stop limit (0 is sanitized to the hard
    // limit, `column_family.cc:362`). More than three memtables would add a memtable slowdown
    // (`column_family.cc:1027`). This holds for every schema, since every write is retried so.
    // RocksDB's `default` column family keeps its own triggers, but it is always empty.
    assert!(buffers <= 3, "{}: {buffers} memtables slow writes down (DEC-164)", spec.name);
    opts.set_level_zero_slowdown_writes_trigger(L0_STOP_WRITES);
    opts.set_level_zero_stop_writes_trigger(L0_STOP_WRITES);
    opts.set_soft_pending_compaction_bytes_limit(0);
    opts.set_level_compaction_dynamic_level_bytes(true);
    opts.set_disable_auto_compactions(config.quiet);
    #[cfg(test)]
    tests::gate_compactions(spec, &mut opts);
    match spec.profile {
        CfProfile::PointLookup => {
            // Set explicitly rather than through `optimize_for_point_lookup`, which would install
            // a block cache of its own outside the `-dbcache` budget.
            set_filters(&mut table, config);
            table.set_data_block_index_type(DataBlockIndexType::BinaryAndHash);
            table.set_data_block_hash_ratio(0.75);
            opts.set_memtable_whole_key_filtering(true);
            opts.set_memtable_prefix_bloom_ratio(0.02);
            opts.set_compression_type(DBCompressionType::None);
        }
        CfProfile::Ordered => opts.set_compression_type(DBCompressionType::Lz4),
        CfProfile::OrderedLarge => {
            set_index_parts(&mut table);
            opts.set_compression_type(DBCompressionType::Lz4);
        }
        // Core's LevelDB filters whole keys, which its transaction index reads by
        // (`dbwrapper.cpp:118` at v24.0.0).
        CfProfile::PrefixLookup(len) => {
            set_index_parts(&mut table);
            table.set_partition_filters(true);
            table.set_bloom_filter(config.bloom_bits_per_key, false);
            table.set_whole_key_filtering(false);
            opts.set_prefix_extractor(SliceTransform::create_fixed_prefix(len));
            opts.set_memtable_prefix_bloom_ratio(0.02);
            opts.set_compression_type(DBCompressionType::Lz4);
        }
        CfProfile::Compressed => {
            // Core's LevelDB filters every key too, at 10 bits (`dbwrapper.cpp:118` at v24.0.0).
            // Without a filter a miss decompresses the block where the key would be, and a
            // masternode list's replay misses in `mn_snapshot`, a whole list per block, at each
            // step (BL-1349).
            set_filters(&mut table, config);
            opts.set_compression_type(DBCompressionType::Lz4);
            opts.set_bottommost_compression_type(DBCompressionType::Zstd);
        }
    }
    opts.set_block_based_table_factory(&table);
    opts
}

/// A column family handle owned by the database in [`CfHandles::_db`].
#[derive(Clone, Copy)]
struct CfPtr(*mut librocksdb_sys::rocksdb_column_family_handle_t);

impl AsColumnFamilyRef for CfPtr {
    fn inner(&self) -> *mut librocksdb_sys::rocksdb_column_family_handle_t {
        self.0
    }
}

/// The column family handles of one open database, kept valid by holding the database itself.
struct CfHandles {
    ptrs: Vec<CfPtr>,
    _db: Arc<DB>,
    /// The database's threads in the process's pools; `None` when read-only. Last, so
    /// that the database is closed when they go ([`RocksEngine`] drops its `db` first).
    _threads: Option<PoolShare>,
}

// SAFETY: the handles point into `_db`, which this struct keeps alive; column families are never
// dropped while the database is open (the engine has no `drop_cf`). RocksDB only reads a handle's
// column family ID when a batch records an operation, which is thread-safe.
unsafe impl Send for CfHandles {}
unsafe impl Sync for CfHandles {}

/// DEC-164's loop: `write` until RocksDB does not refuse it as a stall, running `check` (for a
/// background error) before each pause.
fn retry_stalled(
    mut write: impl FnMut() -> std::result::Result<(), String>,
    mut check: impl FnMut() -> Result<()>,
) -> Result<()> {
    let mut pause = STALL_PAUSE_MIN;
    loop {
        match write() {
            Err(status) if status == WRITE_STALL => {
                check()?;
                std::thread::sleep(pause);
                pause = (pause * 2).min(STALL_PAUSE_MAX);
            }
            done => return done.map_err(status_error),
        }
    }
}

/// A RocksDB C object and its destructor, which runs when the guard drops. Locals drop in
/// reverse order, so guards made as their objects are created destroy an object before what it
/// refers to, on a panic too.
struct Raw<T>(*mut T, unsafe extern "C" fn(*mut T));

impl<T> Drop for Raw<T> {
    fn drop(&mut self) {
        // SAFETY: the object came from the create call that its destructor matches, and only
        // this guard destroys it.
        unsafe { (self.1)(self.0) }
    }
}

// SAFETY: a write batch has no thread affinity, and its one owner uses it.
unsafe impl Send for Raw<librocksdb_sys::rocksdb_writebatch_t> {}

/// An empty write batch with room for `bytes`.
fn raw_batch(bytes: usize) -> Raw<librocksdb_sys::rocksdb_writebatch_t> {
    // SAFETY: plain allocation; no protection bytes and no timestamps, as rust-rocksdb's
    // `WriteBatch::with_capacity_bytes`.
    let batch = unsafe { librocksdb_sys::rocksdb_writebatch_create_with_params(bytes, 0, 0, 0) };
    Raw(batch, librocksdb_sys::rocksdb_writebatch_destroy)
}

/// The serialized size of a write batch ([`KvBatch::size_bytes`]).
fn batch_size(batch: &Raw<librocksdb_sys::rocksdb_writebatch_t>) -> usize {
    let mut size = 0;
    // SAFETY: the batch is live for as long as its guard; RocksDB only reads it.
    unsafe { librocksdb_sys::rocksdb_writebatch_data(batch.0, &mut size) };
    size
}

/// The live-copy profile's write path (CH5-5 §3.2, D2-2): no parallel memtable insertion (the
/// caller turns it off), and the pipelined, unordered and two-queue paths pinned off at their
/// defaults; no WAL is recycled or created ahead (R6, R20).
fn live_write_path(opts: &mut Options) {
    opts.set_enable_pipelined_write(false);
    opts.set_unordered_write(false);
    opts.set_recycle_log_file_num(0);
    // SAFETY: the options are `opts`, alive for the calls.
    unsafe {
        librocksdb_sys::rocksdb_options_set_two_write_queues(opts.as_raw_ptr(), 0);
        librocksdb_sys::rocksdb_options_set_async_wal_precreate(opts.as_raw_ptr(), 0);
    }
}

/// `rocksdb_wait_for_compact`'s options for [`RocksEngine::wait_idle_purged`]: the purge wait
/// on; no flush first, and the database stays open (`c.h:5878`). rust-rocksdb keeps its own
/// options pointer private (`db_options.rs:4897-4898`), hence the raw form.
fn purge_wait_options() -> Raw<librocksdb_sys::rocksdb_wait_for_compact_options_t> {
    use librocksdb_sys as ffi;
    // SAFETY: created here and owned by the guard, which destroys it.
    unsafe {
        let opts = Raw(
            ffi::rocksdb_wait_for_compact_options_create(),
            ffi::rocksdb_wait_for_compact_options_destroy,
        );
        ffi::rocksdb_wait_for_compact_options_set_wait_for_purge(opts.0, 1);
        ffi::rocksdb_wait_for_compact_options_set_flush(opts.0, 0);
        ffi::rocksdb_wait_for_compact_options_set_close_db(opts.0, 0);
        opts
    }
}

/// RocksDB's error string `err`, freed, or `Ok` if it is null.
///
/// # Safety
///
/// `err` is null or a string RocksDB allocated for an error (`SaveError`, with `strdup`).
unsafe fn take_error(err: *mut std::ffi::c_char) -> std::result::Result<(), String> {
    if err.is_null() {
        return Ok(());
    }
    // SAFETY: a NUL-terminated string, freed once, with the allocator `rocksdb_free` matches.
    let message = unsafe { std::ffi::CStr::from_ptr(err) }.to_string_lossy().into_owned();
    unsafe { librocksdb_sys::rocksdb_free(err.cast()) };
    Err(message)
}

/// A batch for [`RocksEngine`]: a RocksDB write batch that records operations directly (no
/// second copy of the batch), plus the handles of its database. A batch keeps that database open
/// (and its `LOCK` held) until the batch is dropped. It is built through RocksDB's C API: a write
/// refused as a stall is tried again with the same batch (DEC-164), and rust-rocksdb's write
/// takes its batch by value.
pub struct RocksBatch {
    batch: Raw<librocksdb_sys::rocksdb_writebatch_t>,
    handles: Arc<CfHandles>,
    /// The column families the batch records into, one bit per index: the live-copy profile
    /// credits the batch's bytes to each (CH5-5 §3.2).
    cfs: u64,
}

// SAFETY (every call below): the batch is live and this batch's alone; a column family handle is
// its database's, which `handles` keeps open; RocksDB copies the keys and values it is given.
impl KvBatch for RocksBatch {
    fn put(&mut self, cf: Cf, key: &[u8], value: &[u8]) {
        self.cfs |= 1 << cf.index();
        let (k, v) = (key.as_ptr().cast(), value.as_ptr().cast());
        let cf = self.handles.ptrs[cf.index()].0;
        unsafe {
            librocksdb_sys::rocksdb_writebatch_put_cf(
                self.batch.0,
                cf,
                k,
                key.len(),
                v,
                value.len(),
            )
        }
    }

    fn delete(&mut self, cf: Cf, key: &[u8]) {
        self.cfs |= 1 << cf.index();
        let cf = self.handles.ptrs[cf.index()].0;
        unsafe {
            librocksdb_sys::rocksdb_writebatch_delete_cf(
                self.batch.0,
                cf,
                key.as_ptr().cast(),
                key.len(),
            )
        }
    }

    fn delete_range(&mut self, cf: Cf, start: &[u8], end: &[u8]) {
        // RocksDB fails the whole write for a range that ends before it starts
        // (`write_batch.cc:2731` at 11.8.1), and skips an empty one.
        if start < end {
            self.cfs |= 1 << cf.index();
            let (s, e) = (start.as_ptr().cast(), end.as_ptr().cast());
            let cf = self.handles.ptrs[cf.index()].0;
            unsafe {
                librocksdb_sys::rocksdb_writebatch_delete_range_cf(
                    self.batch.0,
                    cf,
                    s,
                    start.len(),
                    e,
                    end.len(),
                )
            }
        }
    }

    fn len(&self) -> usize {
        let count = unsafe { librocksdb_sys::rocksdb_writebatch_count(self.batch.0) };
        usize::try_from(count).expect("a batch's count is not negative")
    }

    fn size_bytes(&self) -> usize {
        let mut size = 0;
        unsafe { librocksdb_sys::rocksdb_writebatch_data(self.batch.0, &mut size) };
        size
    }

    fn clear(&mut self) {
        self.cfs = 0;
        unsafe { librocksdb_sys::rocksdb_writebatch_clear(self.batch.0) }
    }
}

/// The smallest key greater than every key starting with `prefix`, or `None` if there is none
/// (empty prefix or all `0xff`).
fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let end = prefix.iter().rposition(|&b| b != 0xff)?;
    let mut upper = prefix[..=end].to_vec();
    upper[end] += 1;
    Some(upper)
}

fn map_entries<I>(iter: I) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>
where
    I: Iterator<Item = Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
{
    iter.map(|r| r.map(|(k, v)| (k.into_vec(), v.into_vec())).map_err(engine_error))
}

/// Lends the entries from `start` on to `visit`, until it breaks.
fn visit_entries(mut iter: DBRawIterator<'_>, start: &[u8], visit: &mut Visitor<'_>) -> Result<()> {
    iter.seek(start);
    while let Some((key, value)) = iter.item() {
        if visit(key, value).is_break() {
            return Ok(());
        }
        iter.next();
    }
    iter.status().map_err(engine_error)
}

fn collect_multi(
    results: Vec<Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error>>,
) -> Result<Vec<Option<Vec<u8>>>> {
    results.into_iter().map(|r| r.map(|v| v.map(|v| v.to_vec())).map_err(engine_error)).collect()
}

impl KvRead for RocksEngine {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.get_pinned_cf(self.handle(cf), key).map_err(engine_error)?.map(|v| v.to_vec()))
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        collect_multi(self.db.batched_multi_get_cf(self.handle(cf), keys.iter().copied(), false))
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        map_entries(self.db.iterator_cf_opt(
            self.handle(cf),
            self.scan_options(cf, prefix),
            IteratorMode::Start,
        ))
    }

    // Core: dbwrapper.cpp:136 (`iteroptions.fill_cache = false`)
    fn iter_prefix_uncached<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        let mut opts = self.scan_options(cf, prefix);
        opts.fill_cache(false);
        map_entries(self.db.iterator_cf_opt(self.handle(cf), opts, IteratorMode::Start))
    }

    fn iter_prefix_from<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        map_entries(self.db.iterator_cf_opt(
            self.handle(cf),
            self.scan_options(cf, prefix),
            IteratorMode::From(start.max(prefix), Direction::Forward),
        ))
    }

    fn visit_prefix_from(
        &self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
        visit: &mut Visitor<'_>,
    ) -> Result<()> {
        let iter = self.db.raw_iterator_cf_opt(self.handle(cf), self.scan_options(cf, prefix));
        visit_entries(iter, start.max(prefix), visit)
    }
}

/// A snapshot of a [`RocksEngine`].
pub struct RocksSnapshot<'a> {
    engine: &'a RocksEngine,
    snapshot: rocksdb::Snapshot<'a>,
}

impl RocksSnapshot<'_> {
    fn read_options(&self) -> ReadOptions {
        let mut opts = ReadOptions::default();
        opts.set_snapshot(&self.snapshot);
        opts
    }
}

impl KvRead for RocksSnapshot<'_> {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .snapshot
            .get_pinned_cf(self.engine.handle(cf), key)
            .map_err(engine_error)?
            .map(|v| v.to_vec()))
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        collect_multi(self.engine.db.batched_multi_get_cf_opt(
            self.engine.handle(cf),
            keys.iter().copied(),
            false,
            &self.read_options(),
        ))
    }

    fn is_cached(&self, cf: Cf, key: &[u8]) -> bool {
        let mut opts = self.read_options();
        opts.set_read_tier(ReadTier::BlockCache);
        self.engine.db.get_pinned_cf_opt(self.engine.handle(cf), key, &opts).is_ok()
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        map_entries(self.snapshot.iterator_cf_opt(
            self.engine.handle(cf),
            self.engine.scan_options(cf, prefix),
            IteratorMode::Start,
        ))
    }

    fn iter_prefix_from<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        map_entries(self.snapshot.iterator_cf_opt(
            self.engine.handle(cf),
            self.engine.scan_options(cf, prefix),
            IteratorMode::From(start.max(prefix), Direction::Forward),
        ))
    }

    fn visit_prefix_from(
        &self,
        cf: Cf,
        prefix: &[u8],
        start: &[u8],
        visit: &mut Visitor<'_>,
    ) -> Result<()> {
        let options = self.engine.scan_options(cf, prefix);
        let iter = self.snapshot.raw_iterator_cf_opt(self.engine.handle(cf), options);
        visit_entries(iter, start.max(prefix), visit)
    }
}

impl KvEngine for RocksEngine {
    type Batch = RocksBatch;
    type Snapshot<'a> = RocksSnapshot<'a>;

    fn schema(&self) -> &'static DbSchema {
        self.schema
    }

    fn batch(&self) -> RocksBatch {
        self.batch_with_capacity(0)
    }

    fn batch_with_capacity(&self, bytes: usize) -> RocksBatch {
        RocksBatch {
            batch: raw_batch(bytes),
            handles: self.handles.clone(),
            cfs: 0,
        }
    }

    fn write(&self, batch: RocksBatch, commit: Commit) -> Result<()> {
        assert!(Arc::ptr_eq(&batch.handles, &self.handles), "batch from another database");
        self.guarded(|| self.write_batch(&batch.batch, batch.cfs, commit == Commit::Durable))
    }

    fn sync_wal(&self) -> Result<()> {
        self.guarded(|| self.flush_wal())
    }

    /// Flushes every column family's memtables, atomically across them (`atomic_flush`), with
    /// `allow_write_stall` (DEC-164). Without it, RocksDB first waits until the flush would not
    /// stall writes, and that wait outlasts a soft background error, such as compactions that
    /// cannot run on a full disk (`db_impl_compaction_flush.cc:3098-3170`). The flush itself
    /// ends when it is done or a background error stops the database (`:3183-3250`).
    /// rust-rocksdb's `FlushOptions` cannot set it.
    fn flush_memtables(&self) -> Result<()> {
        self.guarded(|| self.flush_all(true))
    }

    fn snapshot(&self) -> RocksSnapshot<'_> {
        RocksSnapshot {
            engine: self,
            snapshot: self.db.snapshot(),
        }
    }

    /// The tables' data blocks and the memtables. A table's filter, index and footer are left out:
    /// a chain flushed at every block has a table per block, and theirs would outweigh its data
    /// (BL-1308). Core's estimate counts whole files and no memtable; it writes far fewer files.
    /// It cannot fail, so tables whose properties say nothing count as 0.
    fn approximate_size(&self, cf: Cf) -> Result<u64> {
        let handle = self.handle(cf);
        let tables = self
            .db
            .property_value_cf(handle, "rocksdb.aggregated-table-properties")
            .map_err(engine_error)?
            .unwrap_or_default();
        let data = tables
            .split("; ")
            .find_map(|p| p.strip_prefix("data block size=")?.parse::<u64>().ok())
            .unwrap_or(0);
        let memtables = self
            .db
            .property_int_value_cf(handle, "rocksdb.cur-size-all-mem-tables")
            .map_err(engine_error)?
            .unwrap_or(0);
        Ok(data + memtables)
    }

    fn wait_idle_purged(&self) -> Result<()> {
        RocksEngine::wait_idle_purged(self)
    }

    /// [`RocksEngine::live_barrier`] on the live-copy profile; the plain steps otherwise.
    fn live_barrier(&self, snapshot: &mut dyn FnMut()) -> Result<Option<LiveVerdict>> {
        if self.live.is_some() {
            RocksEngine::live_barrier(self, snapshot).map(Some)
        } else {
            copy_point_steps(self, snapshot).map(|()| None)
        }
    }
}

#[cfg(all(test, unix))]
mod live_copy_tests;

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::atomic::{AtomicBool, Ordering};

    use rocksdb::{WriteBatch, WriteOptions};

    use super::*;

    static SCHEMA: DbSchema = DbSchema {
        name: "rocks-test",
        version: 1,
        cfs: &[
            CfSpec::new("meta", CfProfile::Ordered),
            CfSpec::new("coins", CfProfile::PointLookup),
            CfSpec::new("index", CfProfile::Compressed),
        ],
    };

    fn open(dir: &Path) -> (RocksEngine, SchemaState) {
        RocksEngine::open(dir, &SCHEMA, &RocksConfig::default()).unwrap()
    }

    /// No `CURRENT` is no database. A read-only handle takes no `LOCK`, so the writer opens beside
    /// it; the handle reads what was there, survives the writer's compaction, and refuses writes.
    #[test]
    fn a_read_only_open_takes_no_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        assert!(RocksEngine::open_read_only(&path, &SCHEMA).unwrap().is_none());
        // A creation cut short after `CURRENT`: only `default`, which the writer finishes.
        let mut opts = Options::default();
        opts.create_if_missing(true);
        drop(DB::open(&opts, &path).unwrap());
        assert!(RocksEngine::open_read_only(&path, &SCHEMA).unwrap().is_none());
        let coins = SCHEMA.cf("coins").unwrap();
        let (engine, _) = open(&path);
        let mut batch = engine.batch();
        batch.put(coins, b"k", b"v");
        engine.write(batch, Commit::Durable).unwrap();
        engine.flush_memtables().unwrap();
        drop(engine);
        let reader = RocksEngine::open_read_only(&path, &SCHEMA).unwrap().expect("exists");
        let (engine, _) = open(&path);
        let mut batch = engine.batch();
        batch.delete(coins, b"k");
        engine.write(batch, Commit::Durable).unwrap();
        engine.flush_memtables().unwrap();
        engine.raw().compact_range_cf(engine.handle(coins), None::<&[u8]>, None::<&[u8]>);
        assert_eq!(reader.get(coins, b"k").unwrap().as_deref(), Some(&b"v"[..]));
        assert_eq!(engine.get(coins, b"k").unwrap(), None);
        let mut batch = reader.batch();
        batch.put(coins, b"x", b"y");
        let refused = reader.write(batch, Commit::Durable).unwrap_err();
        assert_eq!(refused.kind(), Some(ErrorKind::ReadOnly), "{refused}");
    }

    /// The writer's open refuses data without a schema record, and so does the reader's; an empty
    /// database without one is a creation cut short.
    #[test]
    fn a_read_only_open_wants_a_schema_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let db = DB::open_cf(&opts, dir.path(), SCHEMA.cfs.iter().map(|cf| cf.name)).unwrap();
        assert!(RocksEngine::open_read_only(dir.path(), &SCHEMA).unwrap().is_none());
        db.put_cf(db.cf_handle("coins").unwrap(), b"k", b"v").unwrap();
        drop(db);
        let reader = RocksEngine::open_read_only(dir.path(), &SCHEMA).map(drop).unwrap_err();
        let writer =
            RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).map(drop).unwrap_err();
        assert!(matches!(reader, StoreError::UnknownDatabase { .. }), "{reader}");
        assert_eq!(reader.to_string(), writer.to_string());
    }

    /// The words that tell an error's kind count only outside the file's path.
    #[test]
    fn a_path_does_not_change_an_errors_kind() {
        let kind = |message: &str| status_error(message.into()).kind().unwrap();
        for dir in
            ["/x/read-only", "/x/nospace", "/x/no space left", "/x/corruption", "C:\\read only"]
        {
            let io =
                format!("IO error: While appending to file: {dir}/000012.log: Input/output error");
            assert_eq!(kind(&io), ErrorKind::Io, "{io}");
            let full = format!(
                "IO error: No space left on device: While appending to file: {dir}/000012.log: No \
                 space left on device"
            );
            assert_eq!(kind(&full), ErrorKind::NoSpace, "{full}");
            let quota = format!("IO error: While fsync: {dir}/000012.log: Disk quota exceeded");
            assert_eq!(kind(&quota), ErrorKind::NoSpace, "{quota}");
            let read_only = format!("IO error: While open: {dir}/LOCK: Read-only file system");
            assert_eq!(kind(&read_only), ErrorKind::ReadOnly, "{read_only}");
            let damaged =
                format!("Corruption: block checksum mismatch in {dir}/000012.sst offset 0");
            assert_eq!(kind(&damaged), ErrorKind::Corruption, "{damaged}");
        }
        assert_eq!(
            kind("Not implemented: Not supported operation in read only mode."),
            ErrorKind::ReadOnly
        );
    }

    #[test]
    fn upper_bounds() {
        assert_eq!(prefix_upper_bound(b""), None);
        assert_eq!(prefix_upper_bound(&[0xff, 0xff]), None);
        assert_eq!(prefix_upper_bound(&[1, 2]), Some(vec![1, 3]));
        assert_eq!(prefix_upper_bound(&[1, 0xff]), Some(vec![2]));
    }

    #[test]
    fn batches_record_into_the_right_column_family() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _) = open(dir.path());
        let coins = SCHEMA.cf("coins").unwrap();
        let index = SCHEMA.cf("index").unwrap();
        let mut batch = engine.batch();
        batch.put(coins, b"k", b"coins");
        batch.put(index, b"k", b"index");
        batch.delete(index, b"gone");
        assert_eq!(batch.len(), 3);
        assert!(batch.size_bytes() > 12);
        engine.write(batch, Commit::Durable).unwrap();
        assert_eq!(engine.get(coins, b"k").unwrap(), Some(b"coins".to_vec()));
        assert_eq!(engine.get(index, b"k").unwrap(), Some(b"index".to_vec()));
        assert_eq!(engine.get(DbSchema::META, b"k").unwrap(), None);
    }

    #[test]
    #[should_panic(expected = "batch from another database")]
    fn refuses_a_batch_of_another_database() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (ea, _) = open(a.path());
        let (eb, _) = open(b.path());
        let _ = eb.write(ea.batch(), Commit::Buffered);
    }

    /// ST3b S6 plan §3c: a failed synced `FlushWAL` reaches the caller as itself and latches; later
    /// writes and barriers are refused without reaching RocksDB.
    #[test]
    fn a_failed_wal_sync_reaches_the_caller_and_latches() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _) = open(dir.path());
        let coins = SCHEMA.cf("coins").unwrap();
        let mut batch = engine.batch();
        batch.put(coins, b"a", b"1");
        engine.write(batch, Commit::Buffered).unwrap();
        engine.sync_wal().unwrap();
        assert_eq!(engine.wal_seam.calls(), 1);
        engine.wal_seam.arm();
        let err = engine.sync_wal().unwrap_err();
        assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
        assert_eq!(engine.failed(), Some(ErrorKind::Io));
        assert_eq!(engine.wal_seam.calls(), 2);
        assert!(engine.sync_wal().is_err());
        let mut batch = engine.batch();
        batch.put(coins, b"b", b"2");
        assert!(engine.write(batch, Commit::Durable).is_err());
        assert_eq!(engine.wal_seam.calls(), 2, "a latched engine calls FlushWAL no more");
    }

    #[test]
    fn reopen_keeps_data_and_schema() {
        let dir = tempfile::tempdir().unwrap();
        let coins = SCHEMA.cf("coins").unwrap();
        {
            let (engine, state) = open(dir.path());
            assert_eq!(state, SchemaState::Created);
            let mut batch = engine.batch();
            batch.put(coins, b"a", b"1");
            engine.write(batch, Commit::Buffered).unwrap();
            engine.sync_wal().unwrap();
        }
        let (engine, state) = open(dir.path());
        assert_eq!(state, SchemaState::Current);
        assert_eq!(engine.get(coins, b"a").unwrap(), Some(b"1".to_vec()));
        engine.flush_memtables().unwrap();
        assert_eq!(engine.get(coins, b"a").unwrap(), Some(b"1".to_vec()));
    }

    /// BL-1386: a row is cached in the memtable, not once the open has flushed it, and again after
    /// a read has put its block in the cache.
    #[test]
    fn a_snapshot_tells_which_rows_are_cached() {
        let dir = tempfile::tempdir().unwrap();
        let coins = SCHEMA.cf("coins").unwrap();
        {
            let (engine, _) = open(dir.path());
            let mut batch = engine.batch();
            batch.put(coins, b"a", b"1");
            engine.write(batch, Commit::Buffered).unwrap();
            assert!(engine.snapshot().is_cached(coins, b"a"));
            engine.flush_memtables().unwrap();
        }
        let (engine, _) = open(dir.path());
        let snapshot = engine.snapshot();
        assert!(!snapshot.is_cached(coins, b"a"));
        assert_eq!(snapshot.get(coins, b"a").unwrap(), Some(b"1".to_vec()));
        assert!(snapshot.is_cached(coins, b"a"));
    }

    #[test]
    fn refuses_newer_schema_without_writing() {
        static NEWER: DbSchema = DbSchema {
            name: "rocks-test",
            version: 2,
            cfs: SCHEMA.cfs,
        };
        let dir = tempfile::tempdir().unwrap();
        drop(RocksEngine::open(dir.path(), &NEWER, &RocksConfig::default()).unwrap());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(
            err,
            StoreError::SchemaTooNew {
                found: 2,
                supported: 1,
                ..
            }
        ));
        let (_, state) = RocksEngine::open(dir.path(), &NEWER, &RocksConfig::default()).unwrap();
        assert_eq!(state, SchemaState::Current);
    }

    /// The version check alone sees what the open would, with the rows of the other column families
    /// still in the log, and writes nothing.
    #[test]
    fn stored_state_reads_the_version_only() {
        static NEXT: DbSchema = DbSchema {
            version: 2,
            ..SCHEMA
        };
        let dir = tempfile::tempdir().unwrap();
        let state = |schema| RocksEngine::stored_state(dir.path(), schema);
        assert_eq!(state(&SCHEMA).unwrap(), None);
        {
            let (engine, _) = open(dir.path());
            write_values(&engine, 100);
        }
        let before = dir_state(dir.path());
        assert_eq!(state(&SCHEMA).unwrap(), Some(SchemaState::Current));
        assert_eq!(state(&NEXT).unwrap(), Some(SchemaState::Older(1)));
        assert_eq!(dir_state(dir.path()), before);

        let (engine, _) =
            RocksEngine::open_for_upgrade(dir.path(), &NEXT, &RocksConfig::default()).unwrap();
        let migration = dash_kv::Migration {
            from: 1,
            rewrites: Vec::new(),
        };
        dash_kv::upgrade(&engine, &[migration], &mut || true).unwrap();
        drop(engine);
        let before = dir_state(dir.path());
        assert!(matches!(
            state(&SCHEMA),
            Err(StoreError::SchemaTooNew {
                found: 2,
                supported: 1,
                ..
            })
        ));
        assert_eq!(state(&NEXT).unwrap(), Some(SchemaState::Current));
        assert_eq!(dir_state(dir.path()), before);
    }

    /// Only `open_for_upgrade` hands out a database with an older version; the refusals write
    /// nothing.
    #[test]
    fn an_older_schema_opens_only_for_its_upgrade() {
        static NEXT: DbSchema = DbSchema {
            version: 2,
            ..SCHEMA
        };
        let dir = tempfile::tempdir().unwrap();
        write_values(&open(dir.path()).0, 100);
        let before = dir_state(dir.path());
        let refused = [
            RocksEngine::open(dir.path(), &NEXT, &RocksConfig::default()).map(drop),
            RocksEngine::open_read_only(dir.path(), &NEXT).map(drop),
        ];
        for refused in refused {
            assert!(
                matches!(
                    refused,
                    Err(StoreError::SchemaTooOld {
                        found: 1,
                        supported: 2,
                        ..
                    })
                ),
                "{refused:?}"
            );
        }
        assert_eq!(dir_state(dir.path()), before);
        assert_eq!(open(dir.path()).1, SchemaState::Current);
    }

    /// The inspection cannot read a log kept elsewhere; the open that follows can.
    #[test]
    fn an_older_schema_in_a_separate_log_is_refused() {
        static NEXT: DbSchema = DbSchema {
            version: 2,
            ..SCHEMA
        };
        let (dir, wal) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let config = RocksConfig {
            wal_dir: Some(wal.path().to_owned()),
            ..RocksConfig::default()
        };
        drop(RocksEngine::open(dir.path(), &SCHEMA, &config).unwrap());
        assert_eq!(RocksEngine::stored_state(dir.path(), &SCHEMA).unwrap(), None);
        assert!(matches!(
            RocksEngine::open(dir.path(), &NEXT, &config).map(drop),
            Err(StoreError::SchemaTooOld {
                found: 1,
                ..
            })
        ));
    }

    /// An upgrade stopped inside a column family continues there after a reopen.
    #[test]
    fn an_upgrade_continues_inside_a_column_family() {
        static NEXT: DbSchema = DbSchema {
            version: 2,
            ..SCHEMA
        };
        const ROWS: u32 = 150_000;
        let dir = tempfile::tempdir().unwrap();
        let cf = Cf::new(1);
        {
            let (engine, _) = open(dir.path());
            let mut batch = engine.batch();
            for i in 0..ROWS {
                batch.put(cf, &i.to_be_bytes(), b"v");
            }
            engine.write(batch, Commit::Durable).unwrap();
        }
        let migrations = [dash_kv::Migration {
            from: 1,
            rewrites: vec![(cf, |_, value| Ok(Some([value, b"2"].concat())))],
        }];
        let mut runs = 0;
        loop {
            let (engine, state) =
                RocksEngine::open_for_upgrade(dir.path(), &NEXT, &RocksConfig::default()).unwrap();
            assert_eq!(state, SchemaState::Older(1));
            runs += 1;
            let mut commits = 0;
            let mut one = || {
                commits += 1;
                commits == 1
            };
            if dash_kv::upgrade(&engine, &migrations, &mut one).unwrap() == dash_kv::Upgraded::Done
            {
                break;
            }
        }
        assert!(runs >= 3, "{runs} runs");
        let (engine, _) = RocksEngine::open(dir.path(), &NEXT, &RocksConfig::default()).unwrap();
        let rows: Vec<_> = engine.iter_prefix(cf, &[]).map(Result::unwrap).collect();
        assert_eq!(rows.len(), ROWS as usize);
        assert!(rows.iter().all(|(_, value)| value == b"v2"));
    }

    /// Names, sizes and modification times of a directory's files: unchanged after a refused open.
    fn dir_state(dir: &Path) -> Vec<(std::ffi::OsString, u64, std::time::SystemTime)> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let meta = e.metadata().unwrap();
                (e.file_name(), meta.len(), meta.modified().unwrap())
            })
            .collect();
        files.sort();
        files
    }

    #[test]
    fn refuses_a_foreign_database_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        {
            // A database with data only in `default`, as a LevelDB-format directory opens.
            let db = DB::open_default(dir.path()).unwrap();
            db.put(b"\x00obfuscate_key", b"x").unwrap();
        }
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(err, StoreError::UnknownDatabase { .. }), "{err}");
        assert_eq!(dir_state(dir.path()), before);
    }

    /// Another database whose column families all exist in this schema, at a version that is not
    /// newer: only the name in the schema record tells it apart.
    #[test]
    fn refuses_another_database_with_fitting_column_families() {
        static OTHER: DbSchema = DbSchema {
            name: "other",
            version: 1,
            cfs: &[
                CfSpec::new("meta", CfProfile::Ordered),
                CfSpec::new("coins", CfProfile::PointLookup),
            ],
        };
        let dir = tempfile::tempdir().unwrap();
        drop(RocksEngine::open(dir.path(), &OTHER, &RocksConfig::default()).unwrap());
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(err, StoreError::UnknownDatabase { .. }), "{err}");
        assert!(err.to_string().contains("`other`"), "{err}");
        assert_eq!(dir_state(dir.path()), before);
    }

    /// Reopens a stamped database directly and flushes 40 extra keys into `meta` and `coins` with
    /// auto-compactions off, leaving more `.sst` files than [`PROBE_MAX_OPEN_FILES`] so the schema
    /// record sits in the oldest `meta` table file.
    fn add_table_files(dir: &Path) {
        let cfs = DB::list_cf(&Options::default(), dir).unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(false);
        opts.set_disable_auto_compactions(true);
        let db = DB::open_cf(&opts, dir, &cfs).unwrap();
        let meta = db.cf_handle("meta").unwrap();
        let coins = db.cf_handle("coins").unwrap();
        for i in 0u32..40 {
            let key = format!("extra-{i:04}");
            db.put_cf(meta, key.as_bytes(), b"m").unwrap();
            db.put_cf(coins, key.as_bytes(), b"c").unwrap();
            db.flush_cf(meta).unwrap();
            db.flush_cf(coins).unwrap();
        }
        drop(db);
        let ssts = std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|ext| ext == "sst"))
            .count();
        assert!(ssts > PROBE_MAX_OPEN_FILES as usize, "only {ssts} .sst files");
    }

    #[test]
    fn reopens_current_database_with_more_tables_than_probe_cap() {
        let dir = tempfile::tempdir().unwrap();
        let coins = SCHEMA.cf("coins").unwrap();
        {
            let (engine, _) = open(dir.path());
            let mut batch = engine.batch();
            batch.put(coins, b"k", b"v");
            engine.write(batch, Commit::Durable).unwrap();
        }
        add_table_files(dir.path());
        let (engine, state) = open(dir.path());
        assert_eq!(state, SchemaState::Current);
        assert_eq!(engine.get(coins, b"k").unwrap(), Some(b"v".to_vec()));
    }

    #[test]
    fn refuses_newer_schema_with_more_tables_than_probe_cap() {
        static NEWER: DbSchema = DbSchema {
            name: "rocks-test",
            version: 2,
            cfs: SCHEMA.cfs,
        };
        let dir = tempfile::tempdir().unwrap();
        drop(RocksEngine::open(dir.path(), &NEWER, &RocksConfig::default()).unwrap());
        add_table_files(dir.path());
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(
            matches!(
                err,
                StoreError::SchemaTooNew {
                    found: 2,
                    supported: 1,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(dir_state(dir.path()), before);
    }

    #[test]
    fn refuses_another_database_with_more_tables_than_probe_cap() {
        static OTHER: DbSchema = DbSchema {
            name: "other",
            version: 1,
            cfs: &[
                CfSpec::new("meta", CfProfile::Ordered),
                CfSpec::new("coins", CfProfile::PointLookup),
            ],
        };
        let dir = tempfile::tempdir().unwrap();
        drop(RocksEngine::open(dir.path(), &OTHER, &RocksConfig::default()).unwrap());
        add_table_files(dir.path());
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(err, StoreError::UnknownDatabase { .. }), "{err}");
        assert!(err.to_string().contains("`other`"), "{err}");
        assert_eq!(dir_state(dir.path()), before);
    }

    /// The `cf` table files of the database at `dir`, oldest first.
    fn tables_of(dir: &Path, cf: &str) -> Vec<std::path::PathBuf> {
        let cfs = DB::list_cf(&Options::default(), dir).unwrap();
        let db = DB::open_cf_for_read_only(&Options::default(), dir, &cfs, false).unwrap();
        let mut names: Vec<_> = db
            .live_files()
            .unwrap()
            .into_iter()
            .filter(|f| f.column_family_name == cf)
            .map(|f| f.name)
            .collect();
        names.sort();
        names.iter().map(|n| dir.join(n.trim_start_matches('/'))).collect()
    }

    /// The truncated table holding the schema record is refused by the probe as corruption, and
    /// nothing is written.
    #[test]
    fn reports_a_damaged_record_table_as_corruption() {
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path()));
        add_table_files(dir.path());
        let record = &tables_of(dir.path(), "meta")[0];
        std::fs::OpenOptions::new().write(true).open(record).unwrap().set_len(10).unwrap();
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert_eq!(err.kind(), Some(ErrorKind::Corruption), "{err}");
        assert_eq!(dir_state(dir.path()), before);
    }

    /// A truncated table the capped probe does not read is refused by the writable open as
    /// corruption; only RocksDB's info log is rotated, and on Windows its empty `LOCK` gets a new
    /// time.
    #[test]
    fn reports_a_damaged_table_the_probe_does_not_read_as_corruption() {
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path()));
        add_table_files(dir.path());
        let coins = tables_of(dir.path(), "coins");
        let damaged = &coins[coins.len() / 2];
        std::fs::OpenOptions::new().write(true).open(damaged).unwrap().set_len(10).unwrap();
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert_eq!(err.kind(), Some(ErrorKind::Corruption), "{err}");
        let touched = |name: &std::ffi::OsStr| {
            name == "LOG"
                || name.to_string_lossy().starts_with("LOG.old.")
                || cfg!(windows) && name == "LOCK"
        };
        let others = |state: Vec<(std::ffi::OsString, u64, std::time::SystemTime)>| {
            state.into_iter().filter(|(name, ..)| !touched(name)).collect::<Vec<_>>()
        };
        assert_eq!(others(dir_state(dir.path())), others(before));
    }

    #[test]
    fn refuses_a_non_empty_directory_that_is_not_a_database() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("blk00000.dat"), b"not a database").unwrap();
        let before = dir_state(dir.path());
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(err, StoreError::UnknownDatabase { .. }), "{err}");
        assert!(err.to_string().contains("blk00000.dat"), "{err}");
        assert_eq!(dir_state(dir.path()), before);
    }

    /// A first creation that died before writing `CURRENT` (disk full, killed) leaves `LOG`,
    /// `LOCK`, `IDENTITY`, `OPTIONS-*` and `MANIFEST-*`, with the node's mark before them: the
    /// next start creates the database.
    #[test]
    fn creates_over_the_debris_of_a_failed_first_creation() {
        let created = tempfile::tempdir().unwrap();
        drop(open(created.path()));
        let dir = tempfile::tempdir().unwrap();
        let mut copied = Vec::new();
        for entry in std::fs::read_dir(created.path()).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if is_creation_debris(&name) {
                std::fs::copy(created.path().join(&name), dir.path().join(&name)).unwrap();
                copied.push(name);
            }
        }
        assert!(copied.iter().any(|n| n.starts_with("MANIFEST-")), "{copied:?}");
        assert!(copied.iter().any(|n| n.starts_with("OPTIONS-")), "{copied:?}");
        std::fs::write(dir.path().join(STORE_MARKER), b"").unwrap();
        let (engine, state) = open(dir.path());
        assert_eq!(state, SchemaState::Created);
        drop(engine);
        assert_eq!(open(dir.path()).1, SchemaState::Current);
    }

    #[test]
    fn the_manifest_is_not_preallocated() {
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path()));
        let mut options = Vec::new();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().starts_with("OPTIONS-") {
                options.push(std::fs::read_to_string(entry.path()).unwrap());
            }
        }
        assert!(!options.is_empty());
        for text in options {
            let set: Vec<_> = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix("manifest_preallocation_size="))
                .collect();
            assert_eq!(set, ["0"], "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn creates_on_a_dedicated_filesystem_with_lost_found() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("lost+found")).unwrap();
        assert_eq!(open(dir.path()).1, SchemaState::Created);
        // As mke2fs makes it (mode 0700, owned by root): unreadable to the node.
        let dir = tempfile::tempdir().unwrap();
        let lost_found = dir.path().join("lost+found");
        std::fs::create_dir(&lost_found).unwrap();
        std::fs::write(lost_found.join("#123"), b"x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lost_found, std::fs::Permissions::from_mode(0o000)).unwrap();
        let opened = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default());
        std::fs::set_permissions(&lost_found, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(opened.unwrap().1, SchemaState::Created);
    }

    /// A recorded call: its name and path.
    type Op = (&'static str, std::path::PathBuf);

    /// [`OsFs`], recording the marking's writes and syncs; the call numbered `fail` fails.
    struct Recorder {
        fs: OsFs,
        ops: std::sync::Mutex<Vec<Op>>,
        fail: Option<usize>,
    }

    impl Recorder {
        fn new(fail: Option<usize>) -> Self {
            Self {
                fs: OsFs::new(),
                ops: Default::default(),
                fail,
            }
        }

        fn note(&self, op: &'static str, path: &Path) -> std::io::Result<()> {
            let mut ops = self.ops.lock().unwrap();
            ops.push((op, path.to_path_buf()));
            if self.fail == Some(ops.len() - 1) {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        }

        fn ops(&self) -> Vec<Op> {
            self.ops.lock().unwrap().clone()
        }
    }

    impl FlatFs for Recorder {
        fn link_count(&self, path: &Path) -> std::io::Result<Option<u64>> {
            self.fs.link_count(path)
        }
        fn len(&self, path: &Path) -> std::io::Result<Option<u64>> {
            self.fs.len(path)
        }
        fn create(&self, path: &Path) -> std::io::Result<()> {
            self.note("create", path)?;
            self.fs.create(path)
        }
        fn read_exact_at(&self, path: &Path, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            self.fs.read_exact_at(path, offset, buf)
        }
        fn open_read(&self, path: &Path) -> std::io::Result<Box<dyn dash_kv::fs::FlatRead + '_>> {
            self.fs.open_read(path)
        }
        fn write_all_at(&self, path: &Path, offset: u64, data: &[u8]) -> std::io::Result<()> {
            self.note("write", path)?;
            self.fs.write_all_at(path, offset, data)
        }
        fn allocate(&self, path: &Path, offset: u64, len: u64) {
            self.fs.allocate(path, offset, len)
        }
        fn truncate(&self, path: &Path, len: u64) -> std::io::Result<()> {
            self.fs.truncate(path, len)
        }
        fn sync_data(&self, path: &Path) -> std::io::Result<()> {
            self.note("sync_data", path)?;
            self.fs.sync_data(path)
        }
        fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
            self.note("sync_dir", dir)?;
            self.fs.sync_dir(dir)
        }
        fn copy(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.fs.copy(from, to)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.fs.rename(from, to)
        }
        fn remove(&self, path: &Path) -> std::io::Result<bool> {
            self.fs.remove(path)
        }
        fn create_dir_all(&self, dir: &Path) -> std::io::Result<()> {
            self.note("create_dir_all", dir)?;
            self.fs.create_dir_all(dir)
        }
        fn available_space(&self, dir: &Path) -> std::io::Result<u64> {
            self.fs.available_space(dir)
        }
    }

    /// BL-509: the mark's three syncs, in order, before the marking returns (and so before RocksDB
    /// writes anything): the store's entry in its parent before the mark exists, the mark's bytes,
    /// then the mark's entry. A mark a kill left unsynced is synced again, not rewritten; a step
    /// that fails fails the marking.
    #[test]
    fn the_mark_is_synced_before_the_store_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("chainstate");
        let marker = store.join(STORE_MARKER);
        let fs = Recorder::new(None);
        mark_store(&fs, &store).unwrap();
        let expected = [
            ("create_dir_all", store.clone()),
            ("sync_dir", dir.path().to_path_buf()),
            ("create", marker.clone()),
            ("write", marker.clone()),
            ("sync_data", marker.clone()),
            ("sync_dir", store.clone()),
        ];
        assert_eq!(fs.ops(), expected);
        assert_eq!(std::fs::read(&marker).unwrap(), b"rdashd store\n");

        let fs = Recorder::new(None);
        mark_store(&fs, &store).unwrap();
        assert_eq!(fs.ops(), [("sync_dir", store.clone())]);

        for (at, (op, _)) in expected.iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let fs = Recorder::new(Some(at));
            assert!(mark_store(&fs, &dir.path().join("chainstate")).is_err(), "{op} at {at}");
            assert_eq!(fs.ops().len(), at + 1, "nothing after the failed {op}");
        }
        // A relative store of one component: its entry is in `.` (an empty parent is no path).
        assert_eq!(parent_dir(Path::new("chainstate")), Some(Path::new(".")));
        assert_eq!(parent_dir(Path::new("chainstate/")), Some(Path::new(".")));
        assert_eq!(parent_dir(Path::new("a/chainstate")), Some(Path::new("a")));
        assert_eq!(parent_dir(Path::new("/")), None);
    }

    /// The mark is there before RocksDB makes anything: an open that RocksDB fails part-way (its
    /// WAL directory cannot be made) has already left it.
    #[test]
    fn the_store_is_marked_before_rocksdb_opens_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let store = dir.path().join("store");
        let config = RocksConfig {
            wal_dir: Some(file.join("wal")),
            ..RocksConfig::default()
        };
        assert!(RocksEngine::open(&store, &SCHEMA, &config).is_err());
        assert!(store.join(STORE_MARKER).is_file());
        assert!(!store.join("CURRENT").exists());
    }

    /// A marking that fails fails the open, before RocksDB makes anything (BL-509 r2 m-1): here
    /// the mark's name is a dangling link, which the debris check passes by name and the create
    /// follows into a missing directory.
    #[cfg(unix)]
    #[test]
    fn a_failed_marking_fails_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(STORE_MARKER);
        std::os::unix::fs::symlink(dir.path().join("missing").join(STORE_MARKER), &marker).unwrap();
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
        assert!(err.to_string().contains(&marker.display().to_string()), "{err}");
        assert!(!dir.path().join("CURRENT").exists());
    }

    /// BL-509: every directory the open makes a database in is marked first, whatever it held
    /// (DEC-726 M-1: a filesystem's `lost+found`; m-1: a pre-mark creation's debris). A database
    /// that exists, and a directory the open refuses, are not.
    #[test]
    fn the_open_marks_every_store_it_creates() {
        let files = |store: &Path, names: &[&str]| {
            std::fs::create_dir(store).unwrap();
            for name in names {
                std::fs::write(store.join(name), b"").unwrap();
            }
        };
        for case in ["missing", "empty", "lost+found", "pre-mark debris", "marked"] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path().join("store");
            match case {
                "missing" => {}
                "empty" => files(&store, &[]),
                "lost+found" => std::fs::create_dir_all(store.join("lost+found")).unwrap(),
                "pre-mark debris" => files(&store, &["LOG", "LOCK", "IDENTITY"]),
                _ => files(&store, &[STORE_MARKER]),
            }
            assert_eq!(open(&store).1, SchemaState::Created, "{case}");
            assert!(store.join(STORE_MARKER).is_file(), "{case}");
        }

        // One made before the mark existed: opened as it is.
        let dir = tempfile::tempdir().unwrap();
        drop(open(dir.path()));
        std::fs::remove_file(dir.path().join(STORE_MARKER)).unwrap();
        assert_eq!(open(dir.path()).1, SchemaState::Current);
        assert!(!dir.path().join(STORE_MARKER).exists());

        for refused in ["blk00000.dat", "000005.sst"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(refused), b"x").unwrap();
            assert!(RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).is_err());
            assert!(!dir.path().join(STORE_MARKER).exists(), "{refused}");
        }
    }

    #[test]
    fn only_numbered_table_and_log_files_are_database_data() {
        assert!(is_database_data("000012.sst") && is_database_data("000004.log"));
        assert!(is_database_data("000007.ldb") && is_database_data("000009.blob"));
        for name in ["debug.log", "LOG", "peers.dat", ".log", "12.sst.tmp", "x12.sst"] {
            assert!(!is_database_data(name), "{name}");
        }
        // A foreign directory with a `debug.log` is not one of ours, not a damaged one.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("debug.log"), b"x").unwrap();
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(matches!(err, StoreError::UnknownDatabase { .. }), "{err}");
    }

    /// Damage to a database of ours is reported as corruption, not as "not our database", and
    /// nothing is replaced.
    #[test]
    fn reports_a_damaged_database_as_corruption() {
        let coins = SCHEMA.cf("coins").unwrap();
        let damaged = |damage: &dyn Fn(&Path)| {
            let dir = tempfile::tempdir().unwrap();
            {
                let (engine, _) = open(dir.path());
                let mut batch = engine.batch();
                batch.put(coins, b"k", b"v");
                engine.write(batch, Commit::Durable).unwrap();
            }
            damage(dir.path());
            let before = dir_state(dir.path());
            let err =
                RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
            assert_eq!(dir_state(dir.path()), before);
            err
        };
        // `CURRENT` names a MANIFEST that does not exist.
        let err = damaged(&|dir| std::fs::write(dir.join("CURRENT"), "MANIFEST-999999\n").unwrap());
        assert!(matches!(err.kind(), Some(ErrorKind::Corruption | ErrorKind::Io)), "{err}");
        // `CURRENT` is gone, the log holding the data is not.
        let err = damaged(&|dir| std::fs::remove_file(dir.join("CURRENT")).unwrap());
        assert_eq!(err.kind(), Some(ErrorKind::Corruption), "{err}");
    }

    #[test]
    fn refuses_a_newer_schema_with_more_column_families() {
        static NEWER: DbSchema = DbSchema {
            name: "rocks-test",
            version: 2,
            cfs: &[
                CfSpec::new("meta", CfProfile::Ordered),
                CfSpec::new("coins", CfProfile::PointLookup),
                CfSpec::new("index", CfProfile::Compressed),
                CfSpec::new("added", CfProfile::Ordered),
            ],
        };
        let dir = tempfile::tempdir().unwrap();
        drop(RocksEngine::open(dir.path(), &NEWER, &RocksConfig::default()).unwrap());
        let before = DB::list_cf(&Options::default(), dir.path()).unwrap();
        let err = RocksEngine::open(dir.path(), &SCHEMA, &RocksConfig::default()).err().unwrap();
        assert!(
            matches!(
                err,
                StoreError::SchemaTooNew {
                    found: 2,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(DB::list_cf(&Options::default(), dir.path()).unwrap(), before);
    }

    /// Buffered batches survive a process exit without a barrier (they are in the OS's hands).
    #[test]
    fn buffered_batches_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let coins = SCHEMA.cf("coins").unwrap();
        {
            let (engine, _) = open(dir.path());
            for i in 0..100u8 {
                let mut b = engine.batch();
                b.put(coins, &[i], &[i; 40]);
                engine.write(b, Commit::Buffered).unwrap();
            }
        }
        let (engine, _) = open(dir.path());
        assert_eq!(engine.iter_prefix(coins, &[]).count(), 100);
    }

    /// An uncached scan reads every entry and leaves the block cache as it found it; the cached
    /// scan, the control, fills it.
    #[test]
    fn an_uncached_scan_leaves_the_block_cache() {
        let dir = tempfile::tempdir().unwrap();
        let coins = SCHEMA.cf("coins").unwrap();
        {
            let (engine, _) = open(dir.path());
            write_values(&engine, CHARGED_VALUES);
            engine.flush_memtables().unwrap();
        }
        let (engine, _) = open(dir.path());
        let usage = || engine.memory_usage().unwrap().block_cache_usage;
        let before = usage();
        assert_eq!(engine.iter_prefix_uncached(coins, &[]).count(), CHARGED_VALUES as usize);
        assert_eq!(usage(), before, "the uncached scan filled the cache");
        assert_eq!(engine.iter_prefix(coins, &[]).count(), CHARGED_VALUES as usize);
        assert!(usage() > before + (1 << 20), "the cached scan left {} bytes", usage());
    }

    /// A miss in a `Compressed` column family reads no row block: its rows can be a whole
    /// masternode list each (BL-1349). The hit, the control, reads the row's.
    #[cfg(not(windows))]
    #[test]
    fn a_miss_among_large_compressed_rows_reads_no_row() {
        const ROWS: u32 = 64;
        const ROW_BYTES: usize = 100 << 10;
        let dir = tempfile::tempdir().unwrap();
        let index = SCHEMA.cf("index").unwrap();
        let (engine, _) = open(dir.path());
        let row: Vec<u8> = (0..ROW_BYTES as u32 / 4)
            .flat_map(|i| i.wrapping_mul(0x9e37_79b1).to_be_bytes())
            .collect();
        let mut b = engine.batch();
        for i in 0..ROWS {
            b.put(index, &(2 * i).to_be_bytes(), &row);
        }
        engine.write(b, Commit::Buffered).unwrap();
        engine.flush_memtables().unwrap();
        drop(engine);

        let (engine, _) = open(dir.path());
        let read_by = |key: u32| blocks_read(&engine, index, key);
        let hit = read_by(0);
        let misses: Vec<_> = (0..ROWS).map(|i| read_by(2 * i + 1)).collect();
        assert!(misses.iter().all(|&(found, _)| !found));
        let rows_read = misses.iter().filter(|&&(_, bytes)| bytes > ROW_BYTES as u64 / 2).count();
        // One false positive in about 100 is expected; the keys and the filter are fixed.
        assert!(rows_read <= 4, "{rows_read} of {ROWS} misses read a row: {misses:?}");
        assert!(hit.0 && hit.1 > ROW_BYTES as u64 / 2, "the hit read {} bytes", hit.1);
    }

    /// A table's filter stays usable in a cache smaller than it: a key read again reads no block.
    /// The control, one filter block per table, is read again each time. Level 0 is not pinned, as
    /// in the chainstate.
    #[cfg(not(windows))]
    #[test]
    fn a_filter_larger_than_the_cache_is_kept_in_parts() {
        const ROWS: u32 = 100_000;
        let index = SCHEMA.cf("index").unwrap();
        for partitioned_filters in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let config = RocksConfig {
                block_cache_bytes: 64 << 10,
                partitioned_filters,
                pin_l0_filter_and_index_blocks: false,
                ..RocksConfig::default()
            };
            let (engine, _) = RocksEngine::open(dir.path(), &SCHEMA, &config).unwrap();
            let mut b = engine.batch();
            for i in 0..ROWS {
                b.put(index, &i.to_be_bytes(), &i.to_be_bytes());
            }
            engine.write(b, Commit::Buffered).unwrap();
            engine.flush_memtables().unwrap();
            assert!(blocks_read(&engine, index, ROWS / 2).0);
            let (found, again) = blocks_read(&engine, index, ROWS / 2);
            assert!(found);
            if partitioned_filters {
                assert_eq!(again, 0);
            } else {
                assert!(again > u64::from(ROWS), "the whole filter was kept: {again} bytes read");
            }
        }
    }

    /// An `OrderedLarge` table's index stays usable in a cache smaller than it: a key read again
    /// reads no block. The control, an `Ordered` table, reads its index again each time. Both read
    /// what the other wrote.
    #[cfg(not(windows))]
    #[test]
    fn an_index_larger_than_the_cache_is_kept_in_parts() {
        const ROWS: u32 = 400_000;
        const CACHE: usize = 32 << 10;
        static WHOLE: DbSchema = DbSchema {
            name: "large",
            version: 1,
            cfs: &[
                CfSpec::new("meta", CfProfile::Ordered),
                CfSpec::new("rows", CfProfile::Ordered),
            ],
        };
        static PARTS: DbSchema = DbSchema {
            name: "large",
            version: 1,
            cfs: &[
                CfSpec::new("meta", CfProfile::Ordered),
                CfSpec::new("rows", CfProfile::OrderedLarge),
            ],
        };
        for (schema, other) in [(&PARTS, &WHOLE), (&WHOLE, &PARTS)] {
            let rows = schema.cf("rows").unwrap();
            let dir = tempfile::tempdir().unwrap();
            let config = RocksConfig {
                block_cache_bytes: CACHE,
                pin_l0_filter_and_index_blocks: false,
                ..RocksConfig::default()
            };
            let (engine, _) = RocksEngine::open(dir.path(), schema, &config).unwrap();
            let mut b = engine.batch();
            for i in 0..ROWS {
                b.put(rows, &i.to_be_bytes(), &[i.to_le_bytes(); 16].concat());
            }
            engine.write(b, Commit::Buffered).unwrap();
            engine.flush_memtables().unwrap();
            assert!(blocks_read(&engine, rows, ROWS / 2).0);
            let (found, again) = blocks_read(&engine, rows, ROWS / 2);
            assert!(found);
            if schema.cfs[1].profile == CfProfile::OrderedLarge {
                assert_eq!(again, 0);
            } else {
                assert!(again > CACHE as u64, "the whole index was kept: {again} bytes read");
            }
            drop(engine);
            let (engine, _) = RocksEngine::open(dir.path(), other, &config).unwrap();
            assert_eq!(engine.iter_prefix(rows, &[]).count(), ROWS as usize);
            drop(engine);
            let engine = RocksEngine::open_read_only(dir.path(), other).unwrap().unwrap();
            assert!(blocks_read(&engine, rows, ROWS - 1).0);
        }
    }

    static PREFIXED: DbSchema = DbSchema {
        name: "large",
        version: 1,
        cfs: &[
            CfSpec::new("meta", CfProfile::Ordered),
            CfSpec::new("rows", CfProfile::PrefixLookup(8)),
        ],
    };

    static UNFILTERED: DbSchema = DbSchema {
        name: "large",
        version: 1,
        cfs: &[
            CfSpec::new("meta", CfProfile::Ordered),
            CfSpec::new("rows", CfProfile::OrderedLarge),
        ],
    };

    /// Row `row` under each even number, keyed by the number and then by `row`.
    fn put_row(engine: &RocksEngine, rows: Cf, numbers: std::ops::Range<u64>, row: u32) {
        let mut b = engine.batch();
        for n in numbers.filter(|n| n % 2 == 0) {
            b.put(rows, &[&n.to_be_bytes()[..], &row.to_be_bytes()].concat(), &[7; 40]);
        }
        engine.write(b, Commit::Buffered).unwrap();
    }

    /// Every scan of a [`CfProfile::PrefixLookup`] finds what one without the filter finds, in
    /// tables, in the memtable and in both, a prefix's rows apart or together, whichever of the two
    /// builds wrote them: under one of its prefixes, there or absent, a longer one, a shorter one,
    /// none, and from a key on. The compacted table has prefixes enough for two parts of the filter.
    #[test]
    fn a_prefix_filter_hides_no_row() {
        const END: u64 = 8_000;
        const HALF: u64 = END / 2;
        type Rows = Vec<Result<(Vec<u8>, Vec<u8>)>>;
        fn all(engine: &RocksEngine, rows: Cf) {
            let pairs = |found: Rows| {
                found
                    .into_iter()
                    .map(|row| {
                        let key = row.unwrap().0;
                        (u64::from_be_bytes(key[..8].try_into().unwrap()), key[11])
                    })
                    .collect::<Vec<_>>()
            };
            let of = |numbers: std::ops::Range<u64>| {
                numbers
                    .filter(|n| n % 2 == 0 && *n < END)
                    .flat_map(|n| [(n, 0), (n, 1)])
                    .collect::<Vec<_>>()
            };
            fn scans(db: &impl KvRead, rows: Cf, prefix: &[u8], from: &[u8]) -> [Rows; 4] {
                let mut visited = Vec::new();
                db.visit_prefix_from(rows, prefix, from, &mut |key, value| {
                    visited.push(Ok((key.to_vec(), value.to_vec())));
                    ControlFlow::Continue(())
                })
                .unwrap();
                [
                    db.iter_prefix(rows, prefix).collect(),
                    db.iter_prefix_uncached(rows, prefix).collect(),
                    db.iter_prefix_from(rows, prefix, from).collect(),
                    visited,
                ]
            }
            let check = |prefix: &[u8], from: &[u8], whole: Vec<_>, rest: Vec<_>| {
                let snapshot = engine.snapshot();
                for found in
                    [scans(engine, rows, prefix, from), scans(&snapshot, rows, prefix, from)]
                {
                    let [a, b, c, d] = found.map(pairs);
                    assert_eq!(a, whole, "{prefix:?}");
                    assert_eq!(b, whole, "{prefix:?}");
                    assert_eq!(c, rest, "{prefix:?} from {from:?}");
                    assert_eq!(d, rest, "{prefix:?} from {from:?}");
                }
            };
            for n in (0..40)
                .chain(HALF - 20..HALF + 20)
                .chain(END - 10..END + 10)
                .chain((0..END).step_by(201))
            {
                let prefix = n.to_be_bytes();
                let second = [&prefix[..], &1u32.to_be_bytes()].concat();
                let rest = of(n..n + 1).into_iter().skip(1).collect::<Vec<_>>();
                check(&prefix, &second, of(n..n + 1), rest.clone());
                check(&second, &second, rest.clone(), rest);
                check(&second[..10], &[0; 3], of(n..n + 1), of(n..n + 1));
                check(&prefix, &(n + 1).to_be_bytes(), of(n..n + 1), vec![]);
                check(&prefix, &[1], of(n..n + 1), vec![]);
            }
            let block = &1024u64.to_be_bytes()[..7];
            check(block, &1101u64.to_be_bytes(), of(1024..1280), of(1101..1280));
            for from in [1101, HALF + 1] {
                check(&[], &from.to_be_bytes(), of(0..END), of(from..END));
            }
            check(&[9], &[9, 9], vec![], vec![]);
            check(&[0xff; 8], &[], vec![], vec![]);
        }

        let config = RocksConfig::default();
        for (first, second) in
            [(&PREFIXED, &PREFIXED), (&UNFILTERED, &PREFIXED), (&PREFIXED, &UNFILTERED)]
        {
            let dir = tempfile::tempdir().unwrap();
            let rows = PREFIXED.cf("rows").unwrap();
            let engine = RocksEngine::open(dir.path(), first, &config).unwrap().0;
            put_row(&engine, rows, 0..HALF, 0);
            engine.flush_memtables().unwrap();
            drop(engine);
            let engine = RocksEngine::open(dir.path(), second, &config).unwrap().0;
            put_row(&engine, rows, 0..HALF, 1);
            put_row(&engine, rows, HALF..END, 0);
            put_row(&engine, rows, HALF..END, 1);
            all(&engine, rows);
            engine.flush_memtables().unwrap();
            drop(engine);
            let engine = RocksEngine::open(dir.path(), first, &config).unwrap().0;
            all(&engine, rows);
            drop(engine);
            let engine = RocksEngine::open(dir.path(), second, &config).unwrap().0;
            all(&engine, rows);
            engine.db.compact_range_cf(engine.handle(rows), None::<&[u8]>, None::<&[u8]>);
            all(&engine, rows);
            // One of them has its rows on both sides of the filter's cut.
            for n in (0..END).step_by(2) {
                assert_eq!(engine.iter_prefix(rows, &n.to_be_bytes()).count(), 2, "{n}");
            }
            drop(engine);
            for schema in [first, second] {
                let engine = RocksEngine::open(dir.path(), schema, &config).unwrap().0;
                all(&engine, rows);
                drop(engine);
                let engine = RocksEngine::open_read_only(dir.path(), schema).unwrap().unwrap();
                all(&engine, rows);
            }
        }
    }

    /// The filter answers for nearly every prefix that no row has, and the rows stay unread. The
    /// cache is too small for them, so without the filter each such lookup reads a block from the
    /// file.
    #[cfg(not(windows))]
    #[test]
    fn a_lookup_of_an_absent_prefix_reads_no_row_block() {
        use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};
        const NUMBERS: u64 = 20_000;
        let bytes_read = |schema: &'static DbSchema| {
            let dir = tempfile::tempdir().unwrap();
            let rows = schema.cf("rows").unwrap();
            let config = RocksConfig {
                block_cache_bytes: 256 << 10,
                ..RocksConfig::default()
            };
            let engine = RocksEngine::open(dir.path(), schema, &config).unwrap().0;
            put_row(&engine, rows, 0..NUMBERS, 0);
            put_row(&engine, rows, 0..NUMBERS, 1);
            engine.flush_memtables().unwrap();
            set_perf_stats(PerfStatsLevel::EnableCount);
            let mut perf = PerfContext::default();
            perf.reset();
            for n in (0..NUMBERS).map(|n| n * 7919 % NUMBERS).filter(|n| n % 2 == 1) {
                assert_eq!(engine.iter_prefix(rows, &n.to_be_bytes()).count(), 0);
            }
            let read = perf.metric(PerfMetric::BlockReadByte);
            set_perf_stats(PerfStatsLevel::Disable);
            read
        };
        let (filtered, unfiltered) = (bytes_read(&PREFIXED), bytes_read(&UNFILTERED));
        println!("{filtered} and {unfiltered} bytes read");
        assert!(filtered < unfiltered / 10, "{filtered} of {unfiltered} bytes read");
    }

    /// Whether `key` is there, and the bytes of the blocks its lookup read from files. The Windows build
    /// has no such counter (`contrib/node/check-windows.sh`).
    #[cfg(not(windows))]
    fn blocks_read(engine: &RocksEngine, cf: Cf, key: u32) -> (bool, u64) {
        use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};
        set_perf_stats(PerfStatsLevel::EnableCount);
        let mut perf = PerfContext::default();
        perf.reset();
        let found = engine.get(cf, &key.to_be_bytes()).unwrap().is_some();
        let bytes = perf.metric(PerfMetric::BlockReadByte);
        set_perf_stats(PerfStatsLevel::Disable);
        (found, bytes)
    }

    /// The filter is no part of the format: a build without it on `Compressed` column families
    /// (every one before BL-1349) reads the tables of one with it, and the other way round. Zero
    /// bits per key builds no filter, and its index is one block, as in those builds; the read-only
    /// open sets no filter policy, as they do.
    #[test]
    fn compressed_tables_open_with_and_without_their_filter() {
        let index = SCHEMA.cf("index").unwrap();
        for (writer, reader) in [(0.0, 10.0), (10.0, 0.0)] {
            let dir = tempfile::tempdir().unwrap();
            let open = |bits| {
                let config = RocksConfig {
                    bloom_bits_per_key: bits,
                    partitioned_filters: bits > 0.0,
                    ..RocksConfig::default()
                };
                RocksEngine::open(dir.path(), &SCHEMA, &config).unwrap().0
            };
            let filter_bytes = |engine: &RocksEngine| {
                let name = "rocksdb.aggregated-table-properties";
                let text = engine.db.property_value_cf(engine.handle(index), name).unwrap();
                let text = text.unwrap();
                let (_, rest) = text.split_once("filter block size=").unwrap();
                rest.split(';').next().unwrap().trim().parse::<u64>().unwrap()
            };
            let row = |i: u32| [i.to_be_bytes(); 64].concat();
            let put = |engine: &RocksEngine, keys: std::ops::Range<u32>| {
                let mut b = engine.batch();
                for i in keys {
                    b.put(index, &i.to_be_bytes(), &row(i));
                }
                engine.write(b, Commit::Buffered).unwrap();
                engine.flush_memtables().unwrap();
            };
            let engine = open(writer);
            put(&engine, 0..1000);
            assert_eq!(filter_bytes(&engine) > 0, writer > 0.0);
            drop(engine);
            let engine = open(reader);
            put(&engine, 1000..2000);
            for i in 0..2000u32 {
                assert_eq!(engine.get(index, &i.to_be_bytes()).unwrap(), Some(row(i)));
            }
            for i in 2000..2100u32 {
                assert_eq!(engine.get(index, &i.to_be_bytes()).unwrap(), None);
            }
            assert_eq!(engine.iter_prefix(index, &[]).count(), 2000);
            drop(engine);
            let engine = RocksEngine::open_read_only(dir.path(), &SCHEMA).unwrap().unwrap();
            for i in 0..2100u32 {
                let expected = (i < 2000).then(|| row(i));
                assert_eq!(engine.get(index, &i.to_be_bytes()).unwrap(), expected);
            }
            assert_eq!(engine.iter_prefix(index, &[]).count(), 2000);
        }
    }

    /// An engine over [`SCHEMA`] whose memtables are charged, through a write buffer manager of
    /// `wbm` bytes, to a block cache of `cache` bytes.
    fn open_charged(dir: &Path, cache: usize, wbm: usize) -> RocksEngine {
        let config = RocksConfig {
            block_cache_bytes: cache,
            charged_write_buffer_bytes: Some(wbm),
            ..RocksConfig::default()
        };
        RocksEngine::open(dir, &SCHEMA, &config).unwrap().0
    }

    /// The value [`write_values`] writes under each key, about 100 bytes in a memtable.
    const VALUE: [u8; 64] = [7; 64];
    /// The number of values that charge about 4 MiB of memtables to the cache.
    const CHARGED_VALUES: u32 = 40_000;
    /// The cache and the write buffer manager they are charged to and through.
    const CHARGED_CACHE: usize = 1 << 20;
    const CHARGED_WBM: usize = 32 << 20;

    /// One batch of `n` values into `coins`, under the keys `0..n`.
    fn write_values(engine: &RocksEngine, n: u32) {
        let coins = SCHEMA.cf("coins").unwrap();
        let mut b = engine.batch();
        for i in 0..n {
            b.put(coins, &i.to_be_bytes(), &VALUE);
        }
        engine.write(b, Commit::Buffered).unwrap();
    }

    /// The block cache's capacity is not strict (CH2 §2.5): the memtables' charge stays in it
    /// beyond its capacity. The control is a strict cache, which rust-rocksdb cannot build, so it
    /// is opened through RocksDB's C API: the same charge stays within its capacity.
    #[test]
    fn the_block_cache_keeps_a_charge_beyond_its_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_charged(dir.path(), CHARGED_CACHE, CHARGED_WBM);
        write_values(&engine, CHARGED_VALUES);
        let m = engine.memory_usage().unwrap();
        assert_eq!(m.block_cache_capacity, CHARGED_CACHE as u64);
        assert!(m.block_cache_usage > 2 << 20, "{m:?}");
        // The strict cache holds some of the charge, up to its capacity.
        let strict = raw_charged_cache_usage(true);
        assert!(0 < strict && strict <= CHARGED_CACHE, "strict: {strict}");
        let not_strict = raw_charged_cache_usage(false);
        assert!(not_strict > 2 << 20, "not strict: {not_strict}");
    }

    /// The block cache's usage after [`CHARGED_VALUES`] values into a database opened through
    /// RocksDB's C API, whose write buffer manager of [`CHARGED_WBM`] charges its memtables to an
    /// LRU cache of [`CHARGED_CACHE`] with a strict capacity or not.
    fn raw_charged_cache_usage(strict: bool) -> usize {
        use librocksdb_sys as ffi;
        let dir = tempfile::tempdir().unwrap();
        let path = std::ffi::CString::new(dir.path().to_str().unwrap()).unwrap();
        // SAFETY: `err` is null or RocksDB's error string.
        let check = |err| unsafe { take_error(err) }.unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: each object is owned by a `Raw` guard from its creation (the database from its
        // open), so on every path it is destroyed after the last use of anything that refers to
        // it: the database before its options, write buffer manager and cache. `path` and the
        // batch's keys and values outlive the calls.
        unsafe {
            let cache = Raw(
                if strict {
                    ffi::rocksdb_cache_create_lru_with_strict_capacity_limit(CHARGED_CACHE)
                } else {
                    ffi::rocksdb_cache_create_lru(CHARGED_CACHE)
                },
                ffi::rocksdb_cache_destroy,
            );
            let wbm = Raw(
                ffi::rocksdb_write_buffer_manager_create_with_cache(CHARGED_WBM, cache.0, false),
                ffi::rocksdb_write_buffer_manager_destroy,
            );
            let opts = Raw(ffi::rocksdb_options_create(), ffi::rocksdb_options_destroy);
            ffi::rocksdb_options_set_create_if_missing(opts.0, 1);
            ffi::rocksdb_options_set_write_buffer_manager(opts.0, wbm.0);
            let mut err = std::ptr::null_mut();
            let db = ffi::rocksdb_open(opts.0, path.as_ptr(), &mut err);
            check(err);
            let db = Raw(db, ffi::rocksdb_close);
            let batch = raw_batch(0);
            for i in 0..CHARGED_VALUES {
                let key = i.to_be_bytes();
                ffi::rocksdb_writebatch_put(
                    batch.0,
                    key.as_ptr().cast(),
                    key.len(),
                    VALUE.as_ptr().cast(),
                    VALUE.len(),
                );
            }
            let write_opts =
                Raw(ffi::rocksdb_writeoptions_create(), ffi::rocksdb_writeoptions_destroy);
            ffi::rocksdb_write(db.0, write_opts.0, batch.0, &mut err);
            check(err);
            ffi::rocksdb_cache_get_usage(cache.0)
        }
    }

    /// The write buffer manager stalls writers once its memory reaches its size (`allow_stall`,
    /// CH2 §2.5): a write that may not wait then fails as a stall. The control turns
    /// `allow_stall` off, and the same write goes through.
    #[test]
    fn writers_stall_at_the_write_buffer_managers_size() {
        let dir = tempfile::tempdir().unwrap();
        let engine = open_charged(dir.path(), 24 << 20, 1 << 20);
        let coins = *engine.handle(SCHEMA.cf("coins").unwrap());
        // The iterator pins the memtable the values go into, so the flush that the write starts
        // (D42) cannot free its memory.
        let _pin = engine.db.raw_iterator_cf(&coins);
        write_values(&engine, 20_000);
        let write = || {
            let mut no_wait = WriteOptions::default();
            no_wait.set_no_slowdown(true);
            let mut b = WriteBatch::default();
            b.put_cf(&coins, b"k", b"v");
            engine.db.write_opt(b, &no_wait)
        };
        let err = write().expect_err("a stall");
        assert!(err.to_string().contains("Write stall"), "{err}");
        engine.wbm.as_ref().unwrap().set_allow_stall(false);
        write().unwrap();
    }

    /// An engine write held by the write buffer manager waits, outside RocksDB (DEC-164), until
    /// a flush has freed the memory, then goes through: CH2 §2.5's bound holds on the engine's
    /// own write path. The memory stays charged while an iterator pins the flushed memtable.
    #[test]
    fn a_stalled_write_waits_until_memory_is_freed() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(open_charged(dir.path(), 24 << 20, 1 << 20));
        let coins = SCHEMA.cf("coins").unwrap();
        let pin = engine.db.raw_iterator_cf(engine.handle(coins));
        write_values(&engine, 20_000);
        let written = stalled_write(&engine, coins);
        let early = written.recv_timeout(Duration::from_millis(200));
        assert!(early.is_err(), "the write waits while the memory is pinned: {early:?}");
        drop(pin);
        let late = written.recv_timeout(Duration::from_secs(60));
        late.expect("the write goes through once the memory is freed").unwrap();
        assert_eq!(engine.get(coins, b"k").unwrap(), Some(b"v".to_vec()));
    }

    /// A write waiting on a stall ends when another write or barrier latches a failure
    /// (DEC-164): it does not outlast the failure, and nothing commits after it.
    #[test]
    fn a_stalled_write_ends_at_another_writes_failure() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(open_charged(dir.path(), 24 << 20, 1 << 20));
        let coins = SCHEMA.cf("coins").unwrap();
        let pin = engine.db.raw_iterator_cf(engine.handle(coins));
        write_values(&engine, 20_000);
        let written = stalled_write(&engine, coins);
        engine.fail_stop.latch(StoreError::engine(ENGINE, ErrorKind::Io, "another write failed"));
        let refused = written.recv_timeout(Duration::from_secs(10));
        let refused = refused.expect("the stalled write ends").unwrap_err();
        assert_eq!(refused.kind(), Some(ErrorKind::ReadOnly), "{refused}");
        drop(pin);
        assert_eq!(engine.get(coins, b"k").unwrap(), None);
    }

    /// A write that leaves the write buffer manager past its flush point starts the flush itself
    /// (CH2c D42), so once it has run the next write is not refused: RocksDB alone would start
    /// it only at that next write, refusing it until the flush ends. The control, the same write
    /// below a larger manager's flush point, starts none, and neither does a disabled manager
    /// (size 0).
    #[test]
    fn a_write_past_the_flush_point_starts_the_flush() {
        for (wbm, flushed) in [(CHARGED_WBM, 0), (1 << 20, 1), (0, 0)] {
            let dir = tempfile::tempdir().unwrap();
            let engine = open_charged(dir.path(), 24 << 20, wbm);
            let coins = SCHEMA.cf("coins").unwrap();
            write_values(&engine, 20_000);
            engine.wait_idle().unwrap();
            let l0 = engine
                .db
                .property_int_value_cf(engine.handle(coins), "rocksdb.num-files-at-level0");
            assert_eq!(l0.unwrap(), Some(flushed), "manager of {wbm} bytes");
            let mut b = engine.batch();
            b.put(coins, b"k", b"v");
            assert_eq!(engine.write_once(&b.batch, false), Ok(()), "manager of {wbm} bytes");
        }
    }

    /// Writes `k` = `v` into `cf` on a thread of its own, once the write buffer manager stalls
    /// writers, and returns once RocksDB has refused it as a stall at least once.
    fn stalled_write(engine: &Arc<RocksEngine>, cf: Cf) -> std::sync::mpsc::Receiver<Result<()>> {
        let stops = || {
            // "Write Stall (count): …, write-buffer-manager-limit-stops: N, …"
            let stats = engine.db.property_value("rocksdb.db-write-stall-stats").unwrap().unwrap();
            let key = "write-buffer-manager-limit-stops: ";
            let at = stats.find(key).unwrap_or_else(|| panic!("{stats}")) + key.len();
            let n = stats[at..].split(|c: char| !c.is_ascii_digit()).next().unwrap();
            n.parse::<u64>().unwrap()
        };
        let before = stops();
        let (done, written) = std::sync::mpsc::channel();
        std::thread::spawn({
            let engine = engine.clone();
            move || {
                let mut b = engine.batch();
                b.put(cf, b"k", b"v");
                done.send(engine.write(b, Commit::Buffered)).unwrap();
            }
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while stops() == before {
            assert!(Instant::now() < deadline, "the write never met the stall");
            std::thread::sleep(Duration::from_millis(5));
        }
        written
    }

    /// The column family whose compactions wait while the gate is closed ([`GATE_CLOSED`]).
    const GATED: &str = "gated";
    static GATE_CLOSED: AtomicBool = AtomicBool::new(false);

    /// Gives [`GATED`] a compaction filter that waits at the gate. Flushes do not run it.
    pub(super) fn gate_compactions(spec: &CfSpec, opts: &mut Options) {
        if spec.name == GATED {
            opts.set_compaction_filter("gate", |_, _, _| {
                while GATE_CLOSED.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                rocksdb::compaction_filter::Decision::Keep
            });
        }
    }

    /// Closes the gate until dropped.
    struct ClosedGate;

    impl ClosedGate {
        fn new() -> Self {
            GATE_CLOSED.store(true, Ordering::SeqCst);
            Self
        }
    }

    impl Drop for ClosedGate {
        fn drop(&mut self) {
            GATE_CLOSED.store(false, Ordering::SeqCst);
        }
    }

    /// `flush_memtables` does not first wait until its flush would not stall writes (DEC-164).
    /// That wait outlasts compactions that cannot run, as on a full disk, a soft background
    /// error. Here the compactions wait at a closed gate, so level 0 grows by one file per flush
    /// (each holds both ends of the key range, so none is moved down whole). At 35 files the next
    /// flush's file reaches the stop trigger, and RocksDB's default flush would wait for ever.
    #[test]
    fn a_flush_does_not_wait_for_compactions() {
        static GATED_SCHEMA: DbSchema = DbSchema {
            name: "rocks-gated",
            version: 1,
            cfs: &[CfSpec::new("meta", CfProfile::Ordered), CfSpec::new(GATED, CfProfile::Ordered)],
        };
        let dir = tempfile::tempdir().unwrap();
        // One compaction at a time: each one held at the gate holds a thread of the process's
        // pool.
        let config = RocksConfig {
            max_background_jobs: 2,
            ..RocksConfig::default()
        };
        let engine = Arc::new(RocksEngine::open(dir.path(), &GATED_SCHEMA, &config).unwrap().0);
        let gated = GATED_SCHEMA.cf(GATED).unwrap();
        let l0 = || {
            let prop = "rocksdb.num-files-at-level0";
            engine.db.property_int_value_cf(engine.handle(gated), prop).unwrap().unwrap()
        };
        let gate = ClosedGate::new();
        for i in 0..L0_STOP_WRITES {
            let mut b = engine.batch();
            b.put(gated, b"a", &i.to_be_bytes());
            b.put(gated, b"z", &i.to_be_bytes());
            engine.write(b, Commit::Buffered).unwrap();
            let (done, flushed) = std::sync::mpsc::channel();
            std::thread::spawn({
                let engine = engine.clone();
                move || done.send(engine.flush_memtables()).unwrap()
            });
            let flushed = flushed.recv_timeout(Duration::from_secs(30));
            flushed.unwrap_or_else(|_| panic!("flush {i} waits at {} L0 files", l0())).unwrap();
        }
        assert_eq!(l0(), L0_STOP_WRITES as u64, "every flushed file is still in level 0");
        drop(gate);
    }

    /// A quiet database compacts nothing by itself and runs no statistics timer;
    /// [`RocksEngine::wait_idle`] returns once no flush or compaction is left. Each flush adds a
    /// level-0 file holding both ends of the key range, so five reach the compaction trigger (4) of
    /// a database that is not quiet. Neither logs its flushes.
    #[test]
    fn a_quiet_database_does_not_compact() {
        for quiet in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = RocksConfig {
                quiet,
                ..RocksConfig::default()
            };
            let (engine, _) = RocksEngine::open(dir.path(), &SCHEMA, &config).unwrap();
            let meta = SCHEMA.cf("meta").unwrap();
            for i in 0..5u8 {
                let mut b = engine.batch();
                b.put(meta, b"a", &[i]);
                b.put(meta, b"z", &[i]);
                engine.write(b, Commit::Buffered).unwrap();
                engine.flush_memtables().unwrap();
            }
            engine.wait_idle().unwrap();
            let prop = |name: &str| {
                engine.db.property_int_value_cf(engine.handle(meta), name).unwrap().unwrap()
            };
            assert_eq!(prop("rocksdb.num-running-compactions"), 0);
            // A quiet database's level 0 needs a compaction that never runs.
            assert_eq!(prop("rocksdb.compaction-pending"), u64::from(quiet));
            let l0 = prop("rocksdb.num-files-at-level0");
            assert_eq!(l0 >= 4, quiet, "quiet {quiet}: {l0} level-0 files");
            let options = saved_options(dir.path());
            let quiet_options = [
                "disable_auto_compactions=true",
                "stats_dump_period_sec=0",
                "stats_persist_period_sec=0",
            ];
            for set in quiet_options {
                assert_eq!(options.contains(set), quiet, "quiet {quiet}: {set}");
            }
            assert!(options.contains("info_log_level=WARN_LEVEL"), "quiet {quiet}");
            let log = std::fs::read_to_string(dir.path().join("LOG")).unwrap();
            assert!(!log.contains("EVENT_LOG_v1"), "quiet {quiet}: a line for each flush");
        }
    }

    /// What the open saved in `dir`'s options files.
    fn saved_options(dir: &Path) -> String {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("OPTIONS-"))
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect()
    }

    /// A database with a cap on its open table files is set to open them on the caller's thread, and
    /// so is the look at it before that (BL-1207). One without a cap opens them all, and keeps
    /// RocksDB's 16 threads.
    #[test]
    fn a_capped_database_is_set_to_open_its_files_on_one_thread() {
        // SAFETY: the options live for the call.
        let probe = unsafe {
            let opts = probe_options();
            librocksdb_sys::rocksdb_options_get_max_file_opening_threads(opts.as_raw_ptr())
        };
        assert_eq!(probe, 1);
        for (table_files, threads) in [(Some(MIN_TABLE_FILES), 1), (None, 16)] {
            let dir = tempfile::tempdir().unwrap();
            let config = RocksConfig {
                table_files,
                ..RocksConfig::default()
            };
            drop(RocksEngine::open(dir.path(), &SCHEMA, &config).unwrap());
            let set = format!("max_file_opening_threads={threads}\n");
            assert!(saved_options(dir.path()).contains(&set), "{table_files:?}: {set}");
        }
    }

    /// DEC-164's loop retries a stall until the write goes through, and ends at a background
    /// error. A fatal one stops RocksDB's writes, so the retried write reports it itself
    /// (`fail_stop`'s `a_stalled_write_fails_when_its_flush_fails`); a soft one, such as a
    /// compaction out of space, does not, and only the check sees it.
    #[test]
    fn a_stall_is_retried_until_a_background_error() {
        let mut writes = 0;
        retry_stalled(
            || {
                writes += 1;
                if writes < 3 {
                    Err(WRITE_STALL.into())
                } else {
                    Ok(())
                }
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(writes, 3);

        let (mut writes, mut checks) = (0, 0);
        let err = retry_stalled(
            || {
                writes += 1;
                assert!(writes < 100, "the stall never ended");
                Err(WRITE_STALL.into())
            },
            || {
                checks += 1;
                if checks < 3 {
                    Ok(())
                } else {
                    Err(StoreError::engine(ENGINE, ErrorKind::NoSpace, "a background error"))
                }
            },
        )
        .unwrap_err();
        assert_eq!((err.kind(), writes, checks), (Some(ErrorKind::NoSpace), 3, 3));

        let err = retry_stalled(|| Err("IO error: a write error".into()), || panic!("not a stall"));
        assert_eq!(err.unwrap_err().kind(), Some(ErrorKind::Io));
    }

    #[test]
    fn delete_range() {
        let dir = tempfile::tempdir().unwrap();
        let (engine, _) =
            RocksEngine::open(dir.path(), &dash_kv::model::MODEL_SCHEMA, &RocksConfig::default())
                .unwrap();
        dash_kv::model::check_delete_range(&engine);
    }

    #[test]
    fn model_check() {
        use dash_kv::model::{self, Hooks, MODEL_SCHEMA, Op};
        let mut reopens = 0;
        for seed in 0..6u64 {
            let dir = tempfile::tempdir().unwrap();
            let open =
                || RocksEngine::open(dir.path(), &MODEL_SCHEMA, &RocksConfig::default()).unwrap();
            let (engine, state) = open();
            assert_eq!(state, SchemaState::Created);
            let reopen = |engine: RocksEngine| {
                drop(engine);
                let (engine, state) = open();
                assert_eq!(state, SchemaState::Current);
                engine
            };
            let ops = model::decode_ops(&model::pseudo_random_bytes(seed, 4096));
            reopens += ops.iter().filter(|op| matches!(op, Op::Reopen)).count();
            let hooks = Hooks {
                reopen: Some(&reopen),
                ..Hooks::default()
            };
            model::check_with(engine, &ops, hooks).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        }
        assert!(reopens > 6, "the seeds exercise reopening ({reopens})");
    }

    /// `.cargo/config.toml` builds RocksDB so that a synced write leaves the drive's cache, as
    /// LevelDB's does in Core. Only that build holds this error text (`io_posix.cc:1830`). The
    /// test's own copy is broken by a `*`, so that it can't find itself.
    #[cfg(target_os = "macos")]
    #[test]
    fn rocksdb_syncs_with_f_fullfsync() {
        let text = "while fcntl(F_FULL*FSYNC)".replace('*', "").into_bytes();
        let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(exe.windows(text.len()).any(|w| w == text), "RocksDB lacks HAVE_FULLFSYNC");

        let dir = tempfile::tempdir().unwrap();
        let (engine, _) = open(dir.path());
        let mut batch = engine.batch();
        batch.put(SCHEMA.cf("meta").unwrap(), b"k", b"v");
        engine.write(batch, Commit::Durable).unwrap();
    }
}
