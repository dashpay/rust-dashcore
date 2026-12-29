//! The SPV store's storage engine: [`KvEngine`] on SQLite (SB0 §9.4).
//!
//! A database is one file, `<dir>/kv.sqlite`, in WAL mode: the directory is the database, as with
//! RocksDB, so opening it with another schema fails. Each column family is a `WITHOUT ROWID`
//! table `cf_<name> (k BLOB PRIMARY KEY, v BLOB NOT NULL, c INTEGER)`; SQLite orders BLOBs by
//! `memcmp`, then length, which is RocksDB's bytewise order. A private table `_dash_kv` holds the
//! barrier counter, so the visible column families match the other engines'.
//!
//! - **Row checksums.** Every put stores a CRC-32 (`c`, as a 32-bit signed integer) over the
//!   column family's name, a zero byte, the key's length as little-endian `u32`, the key and the
//!   value, and every read checks it (including the schema record on open). A mismatch is
//!   [`ErrorKind::Corruption`], naming the column family and key length only. What it does not
//!   find: a row that is missing, a row put back in an older version with its checksum, rows with
//!   `NULL` (written before this change or by an older build), and deliberate changes (a CRC is no
//!   protection against somebody who can write the file).
//!
//! - **Writes.** One write connection, under a mutex. A batch is one `BEGIN IMMEDIATE … COMMIT`,
//!   at `synchronous=NORMAL` ([`Commit::Buffered`]: it survives a process kill, a power loss may
//!   lose a suffix) or `FULL` ([`Commit::Durable`]: it and every earlier commit survive, as the
//!   WAL is sequential). A transaction that writes no page writes no frame and so syncs nothing:
//!   a durable one with a buffered commit pending also bumps the barrier counter, and
//!   [`sync_wal`](KvEngine::sync_wal) is that commit alone.
//! - **One engine per directory.** The engine holds an exclusive lock on `<dir>/LOCK` while it is
//!   open, as RocksDB does, so a second open of the directory fails.
//! - **Reads.** A capped pool of read connections ([`SqliteConfig::readers`]): a live read takes
//!   one for the call, a scan for its life, a [`SqliteSnapshot`] until dropped. A snapshot pins
//!   its view by reading the schema row right after `BEGIN DEFERRED`: SQLite fixes a deferred
//!   transaction's view at its first read, not at `BEGIN` (DEC-104 M6).
//! - **Fail-stop.** A failed write or barrier latches the engine: every later one is refused
//!   until reopen, and so is every write after one that panicked. A snapshot that cannot be
//!   pinned latches the engine too, and every read of it fails; a client's [`LatchedEngine`]
//!   trips at that first read, so a poisoned snapshot dropped unread trips it at the next write.
//!   A failed live read latches nothing; the store's guard trips the process's latch (DEC-78).
//! - **Checkpoints.** A checkpoint copies WAL frames back only up to the oldest open read view,
//!   so a long-held snapshot or scan lets the WAL grow until it ends.
//! - **Threads.** SQLite starts none (`threads=0`, checkpoints inline), so the crate keeps SB0's
//!   L5. Blocking calls run on the host's [`BlockingIo`](dash_kv::BlockingIo). A snapshot or a
//!   live scan holds a pooled connection and stays on the thread that took it (it is not `Send`):
//!   the pool's guard against a thread waiting for its own connections (Q8) counts per thread.
//!
//! [`LatchedEngine`]: dash_kv::LatchedEngine

mod error;
mod pool;
mod scan;

#[cfg(unix)]
use std::fs;
use std::fs::{File, TryLockError};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use dash_kv::fail_stop::FailStop;
use dash_kv::{
    Cf, Commit, DbSchema, ErrorKind, KvBatch, KvEngine, KvRead, Result, SCHEMA_KEY, SchemaState,
    StoreError, check_schema, stored_state,
};
use rusqlite::types::ValueRef;
use rusqlite::{CachedStatement, Connection, OpenFlags, OptionalExtension};

use crate::error::{ENGINE, busy_recovery, engine_error};
use crate::pool::{Pool, Pooled, TakeError};
use crate::scan::{Scan, ScanConn};

/// The database file in its directory. It does not name the schema: a directory holds one
/// database, so another schema's open finds this one and fails.
pub const FILE: &str = "kv.sqlite";

/// The lock file in the database's directory: an engine holds it exclusively while open, and on
/// Unix removes it when it closes.
pub const LOCK: &str = "LOCK";

/// How many times a snapshot retries `SQLITE_BUSY_RECOVERY` before it gives up.
const BUSY_RECOVERY_RETRIES: u32 = 8;

/// The oldest SQLite library the engine opens a database with: 3.34.1 (BL-303). The engine needs
/// no more: its newest feature is UPSERT (3.24), besides WAL, `WITHOUT ROWID`, multi-row `VALUES`
/// and `query_only`. SQLite is bundled on every target (DEC-1472), so this is a guard for a build
/// that links another one anyway (libsqlite3-sys's `LIBSQLITE3_SYS_USE_PKG_CONFIG`). Such a library
/// must also meet rusqlite 0.41, which calls `sqlite3_set_clientdata` (3.44) on every connection:
/// one older fails at link or load, before this check.
pub const MIN_SQLITE_VERSION: i32 = 3_034_001;

/// Refuses a SQLite library older than [`MIN_SQLITE_VERSION`] (`version` as
/// `sqlite3_libversion_number` gives it).
fn check_sqlite_version(version: i32) -> Result<()> {
    if version >= MIN_SQLITE_VERSION {
        return Ok(());
    }
    let dotted = |v: i32| format!("{}.{}.{}", v / 1_000_000, v / 1_000 % 1_000, v % 1_000);
    Err(StoreError::engine(
        ENGINE,
        ErrorKind::Other,
        format!(
            "SQLite {} is older than {}, the oldest this engine runs on",
            dotted(version),
            dotted(MIN_SQLITE_VERSION)
        ),
    ))
}

/// The tuning of a [`SqliteEngine`].
#[derive(Debug, Clone)]
pub struct SqliteConfig {
    /// Read connections at most (each with its own page cache): 1 on mobile, 2 elsewhere.
    pub readers: usize,
    /// How long a call waits for another connection's lock (on the caller's thread).
    pub busy_timeout: Duration,
    /// The page cache of each connection, in KiB.
    pub cache_kib: u32,
    /// The size the WAL file is truncated back to after a checkpoint, in bytes.
    pub journal_size_limit: u64,
    /// How long a read by a thread that already holds a pooled connection (a snapshot or a live
    /// scan, against [`KvEngine::snapshot`]'s rule) waits for another before it fails with
    /// [`ErrorKind::Other`] (SB10 Q8). A thread that holds none waits without a bound: other
    /// threads' long scans only delay it.
    pub read_wait: Duration,
    /// The SQLite VFS to open the database through, by its registered name; `None` (the
    /// default) is the platform's own.
    pub vfs: Option<String>,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            readers: if cfg!(any(target_os = "android", target_os = "ios")) {
                1
            } else {
                2
            },
            busy_timeout: Duration::from_secs(5),
            cache_kib: 4096,
            journal_size_limit: 32 << 20,
            read_wait: Duration::from_secs(30),
            vfs: None,
        }
    }
}

/// Rows a put statement inserts at most: [`apply`] writes a run of puts to one table
/// [`PUT_ROWS`] at a time, so the rows share one statement's cursor (SB13 D49).
const PUT_ROWS: usize = 128;

/// The SQL of one column family's table, prepared once per connection (statement cache).
pub(crate) struct CfSql {
    pub(crate) name: &'static str,
    put: String,
    /// [`PUT_ROWS`] rows a statement.
    put_rows: String,
    delete: String,
    delete_range: String,
    get: String,
    scan_from: String,
    scan_from_until: String,
    scan_after: String,
    scan_after_until: String,
}

impl CfSql {
    fn new(name: &'static str, table: &str) -> Self {
        let page = scan::PAGE;
        let scan = |lower: &str, upper: &str| {
            format!("SELECT k, v, c FROM {table} WHERE k {lower} ?1{upper} ORDER BY k LIMIT {page}")
        };
        Self {
            name,
            put: format!("INSERT OR REPLACE INTO {table} (k, v, c) VALUES (?1, ?2, ?3)"),
            put_rows: format!(
                "INSERT OR REPLACE INTO {table} (k, v, c) VALUES {}",
                vec!["(?, ?, ?)"; PUT_ROWS].join(", ")
            ),
            delete: format!("DELETE FROM {table} WHERE k = ?1"),
            delete_range: format!("DELETE FROM {table} WHERE k >= ?1 AND k < ?2"),
            get: format!("SELECT v, c FROM {table} WHERE k = ?1"),
            scan_from: scan(">=", ""),
            scan_from_until: scan(">=", " AND k < ?2"),
            scan_after: scan(">", ""),
            scan_after_until: scan(">", " AND k < ?2"),
        }
    }
}

/// The tables of a schema's column families.
pub(crate) struct Tables {
    names: Vec<String>,
    cfs: Vec<CfSql>,
}

impl Tables {
    fn new(schema: &DbSchema) -> Self {
        let names: Vec<String> = schema
            .cfs
            .iter()
            .map(|spec| {
                assert!(
                    !spec.name.is_empty()
                        && spec.name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')),
                    "column family `{}` of `{}`: a table name takes [a-z0-9_]",
                    spec.name,
                    schema.name
                );
                format!("cf_{}", spec.name)
            })
            .collect();
        let cfs = schema.cfs.iter().zip(&names).map(|(spec, t)| CfSql::new(spec.name, t)).collect();
        Self {
            names,
            cfs,
        }
    }
}

/// Streaming CRC-32 over the column family name, a zero byte, the key length as little-endian
/// `u32`, the key and the value, stored as `i32` (at most 4 bytes in SQLite's record format).
pub(crate) fn row_checksum(cf_name: &str, key: &[u8], value: &[u8]) -> i32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(cf_name.as_bytes());
    hasher.update(&[0]);
    let key_len = u32::try_from(key.len()).expect("a key under 4 GiB");
    hasher.update(&key_len.to_le_bytes());
    hasher.update(key);
    hasher.update(value);
    hasher.finalize() as i32
}

/// A row's stored `c` column.
pub(crate) enum StoredCrc {
    Null,
    Valid(i32),
    Invalid,
}

pub(crate) fn read_stored_crc(value: ValueRef<'_>) -> StoredCrc {
    match value {
        ValueRef::Null => StoredCrc::Null,
        ValueRef::Integer(n) => match i32::try_from(n) {
            Ok(c) => StoredCrc::Valid(c),
            Err(_) => StoredCrc::Invalid,
        },
        _ => StoredCrc::Invalid,
    }
}

pub(crate) fn checksum_error(cf_name: &str, key_len: usize) -> StoreError {
    StoreError::engine(
        ENGINE,
        ErrorKind::Corruption,
        format!("row checksum mismatch in column family `{cf_name}` (key length {key_len})"),
    )
}

pub(crate) fn verify_row(cf_name: &str, key: &[u8], value: &[u8], crc: StoredCrc) -> Result<()> {
    match crc {
        StoredCrc::Null => Ok(()),
        StoredCrc::Valid(stored) if stored == row_checksum(cf_name, key, value) => Ok(()),
        StoredCrc::Valid(_) | StoredCrc::Invalid => Err(checksum_error(cf_name, key.len())),
    }
}

fn decode_value(
    r: &rusqlite::Row<'_>,
    cf_name: &str,
    key: &[u8],
) -> rusqlite::Result<Result<Vec<u8>>> {
    let value = match r.get_ref(0)? {
        ValueRef::Blob(b) => b,
        _ => return Ok(Err(checksum_error(cf_name, key.len()))),
    };
    let crc = read_stored_crc(r.get_ref(1)?);
    Ok(verify_row(cf_name, key, value, crc).map(|()| value.to_vec()))
}

/// Whether `table` exists in `conn` without column `c`.
fn missing_checksum_column(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare_cached("SELECT name FROM pragma_table_info(?1)")?;
    let mut rows = stmt.query((table,))?;
    let mut exists = false;
    while let Some(row) = rows.next()? {
        exists = true;
        if row.get_ref(0)?.as_str()? == "c" {
            return Ok(false);
        }
    }
    Ok(exists)
}

/// Reads every row of `table`, which has column `c`, and fails at the first one damaged.
fn verify_table(conn: &Connection, table: &str, cf_name: &str) -> Result<()> {
    let failed = |e| engine_error(conn, e);
    let mut stmt = conn.prepare(&format!("SELECT v, c, k FROM {table}")).map_err(failed)?;
    let mut rows = stmt.query([]).map_err(failed)?;
    while let Some(row) = rows.next().map_err(failed)? {
        match row.get_ref(2).map_err(failed)? {
            ValueRef::Blob(key) => decode_value(row, cf_name, key).map_err(failed)??,
            _ => return Err(checksum_error(cf_name, 0)),
        };
    }
    Ok(())
}

struct Writer {
    conn: Connection,
    /// The level set on `conn`; it cannot change inside a transaction, so it is set before
    /// `BEGIN`, and only when it differs.
    sync: Commit,
    /// A buffered commit is newer than the last durable commit.
    buffered: bool,
    /// A failure to inject into the next write or barrier.
    #[cfg(test)]
    inject: Option<ErrorKind>,
}

/// A [`KvEngine`] on one SQLite database file.
pub struct SqliteEngine {
    schema: &'static DbSchema,
    path: PathBuf,
    tables: Tables,
    writer: Mutex<Writer>,
    pool: Pool,
    fail_stop: FailStop,
    /// SQLite has the `dbstat` table (the bundled build does; a system library linked through
    /// `LIBSQLITE3_SYS_USE_PKG_CONFIG` may not).
    dbstat: bool,
    /// Failures for the next pinning reads to return, last first (the error-injection tests).
    #[cfg(test)]
    pin_faults: Mutex<Vec<std::ffi::c_int>>,
    /// `<dir>/LOCK`, locked exclusively until the engine drops. The last field, so the
    /// connections (`writer`, `pool`) close before the lock is released.
    _lock: DirLock,
}

/// A connection to `path`; `create` makes the file if it is missing (the write connection).
fn open_connection(
    path: &Path,
    config: &SqliteConfig,
    create: bool,
) -> rusqlite::Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = match &config.vfs {
        Some(vfs) => Connection::open_with_flags_and_vfs(path, flags, vfs.as_str())?,
        None => Connection::open_with_flags(path, flags)?,
    };
    conn.busy_timeout(config.busy_timeout)?;
    Ok(conn)
}

/// The settings of every connection (SB0 §9.4's memory row). None of them writes the file.
fn configure(conn: &Connection, config: &SqliteConfig) -> rusqlite::Result<()> {
    // Room for every table's statements of a batch that writes many tables (`apply` takes up to
    // four a table), so none is prepared again per batch: rusqlite keeps 16 by default.
    conn.set_prepared_statement_cache_capacity(64);
    conn.pragma_update(None, "cache_size", -i64::from(config.cache_kib))?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // No sorter helper threads (SB0 L5).
    conn.pragma_update(None, "threads", 0)?;
    if cfg!(target_vendor = "apple") {
        // `fsync` on Apple platforms does not reach the platter; `F_FULLFSYNC` does.
        conn.pragma_update(None, "fullfsync", 1)?;
        conn.pragma_update(None, "checkpoint_fullfsync", 1)?;
    }
    Ok(())
}

fn open_reader(path: &Path, config: &SqliteConfig) -> Result<Connection> {
    let conn = open_connection(path, config, false).map_err(|e| {
        StoreError::engine(ENGINE, ErrorKind::Io, format!("opening a read connection: {e}"))
    })?;
    configure(&conn, config)
        .and_then(|()| conn.pragma_update(None, "query_only", 1))
        .map_err(|e| engine_error(&conn, e))?;
    Ok(conn)
}

impl SqliteEngine {
    /// Opens (or creates) the database [`FILE`] in `dir`, which then has `schema`'s current version.
    ///
    /// # Errors
    ///
    /// [`StoreError::SchemaTooOld`] for one with an older version or an unfinished upgrade, which
    /// only [`open_for_upgrade`](Self::open_for_upgrade) opens; else as there.
    pub fn open(
        dir: &Path,
        schema: &'static DbSchema,
        config: &SqliteConfig,
    ) -> Result<(Self, SchemaState)> {
        Self::open_inspected(dir, schema, config, false)
    }

    /// Opens (or creates) the database [`FILE`] in `dir` and checks its schema record,
    /// as [`check_schema`] does. An existing file is inspected before anything is written: it must
    /// be SQLite, hold only this schema's tables, and carry this schema's record at a version no
    /// newer than ours (or no record and no data), else the open fails
    /// ([`StoreError::UnknownDatabase`], [`StoreError::SchemaTooNew`]) and the file is unchanged.
    ///
    /// # Errors
    ///
    /// As above; [`ErrorKind::Io`] if another engine has `dir` open; [`ErrorKind::Other`] if the
    /// linked SQLite is older than [`MIN_SQLITE_VERSION`]; or SQLite's error opening or creating
    /// the file.
    pub fn open_for_upgrade(
        dir: &Path,
        schema: &'static DbSchema,
        config: &SqliteConfig,
    ) -> Result<(Self, SchemaState)> {
        Self::open_inspected(dir, schema, config, true)
    }

    fn open_inspected(
        dir: &Path,
        schema: &'static DbSchema,
        config: &SqliteConfig,
        older: bool,
    ) -> Result<(Self, SchemaState)> {
        schema.validate();
        check_sqlite_version(rusqlite::version_number())?;
        let tables = Tables::new(schema);
        std::fs::create_dir_all(dir).map_err(|e| {
            StoreError::engine(ENGINE, ErrorKind::Io, format!("creating {}: {e}", dir.display()))
        })?;
        let lock = lock_dir(dir)?;
        let path = dir.join(FILE);
        let conn = open_connection(&path, config, true).map_err(|e| {
            StoreError::engine(ENGINE, ErrorKind::Io, format!("opening {}: {e}", path.display()))
        })?;
        if let Some(SchemaState::Older(found)) = inspect(&conn, schema, &tables)?
            && !older
        {
            return Err(StoreError::SchemaTooOld {
                db: schema.name,
                found,
                supported: schema.supported(),
            });
        }

        let wal: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .map_err(|e| engine_error(&conn, e))?;
        if !wal.eq_ignore_ascii_case("wal") {
            return Err(StoreError::engine(
                ENGINE,
                ErrorKind::Other,
                format!("{} cannot use a write-ahead log (journal mode {wal})", path.display()),
            ));
        }
        configure(&conn, config)
            .and_then(|()| conn.pragma_update(None, "wal_autocheckpoint", 1000))
            .and_then(|()| {
                conn.pragma_update(
                    None,
                    "journal_size_limit",
                    i64::try_from(config.journal_size_limit).unwrap_or(i64::MAX),
                )
            })
            .and_then(|()| conn.pragma_update(None, "synchronous", "FULL"))
            .map_err(|e| engine_error(&conn, e))?;
        exec_cached(&conn, "BEGIN IMMEDIATE")
            .and_then(|()| {
                for table in &tables.names {
                    conn.execute(&format!("CREATE TABLE IF NOT EXISTS {}", rows_table(table)), [])?;
                    if missing_checksum_column(&conn, table)? {
                        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN c INTEGER"), [])?;
                    }
                }
                conn.execute(&format!("CREATE TABLE IF NOT EXISTS {COUNTER_TABLE}"), [])?;
                exec_cached(&conn, "COMMIT")
            })
            .map_err(|e| rolled_back(&conn, e))?;
        let dbstat = conn.prepare("SELECT 1 FROM dbstat LIMIT 0").is_ok();

        let reader = {
            let (path, config) = (path.clone(), config.clone());
            move || open_reader(&path, &config)
        };
        let engine = Self {
            schema,
            path,
            tables,
            writer: Mutex::new(Writer {
                conn,
                sync: Commit::Durable,
                buffered: false,
                #[cfg(test)]
                inject: None,
            }),
            pool: Pool::new(config.readers, config.read_wait, reader),
            fail_stop: FailStop::default(),
            dbstat,
            #[cfg(test)]
            pin_faults: Mutex::default(),
            _lock: lock,
        };
        let state = check_schema(&engine)?;
        Ok((engine, state))
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The kind of the failure that stopped writes, if one has.
    pub fn failed(&self) -> Option<ErrorKind> {
        self.fail_stop.failed()
    }

    /// Retires the read connections: a read that starts after this uses one opened after it, whose
    /// page cache was empty, so it reads the file. A caller tells a damaged file from a damaged
    /// cache by it.
    pub fn retire_readers(&self) {
        self.pool.retire();
    }

    /// The writer, if no write panicked while holding it.
    /// The writer. A write that panicked left it poisoned, but rolled back and latched (see
    /// [`guarded`](Self::guarded)), so its state is sound.
    fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs a write or barrier under the fail-stop latch: refused once it has latched (checked
    /// again under the writer's lock, as another write may latch it while this one waits), and
    /// a failure latches it. A panic inside rolls back the open transaction and latches (its
    /// outcome is unknown) before it unwinds on.
    fn guarded(&self, f: impl FnOnce(&mut Writer, &Tables) -> Result<()>) -> Result<()> {
        self.fail_stop.check(ENGINE)?;
        let mut writer = self.writer();
        self.fail_stop.check(ENGINE)?;
        #[cfg(test)]
        if let Some(kind) = writer.inject.take() {
            return Err(self.fail_stop.latch(StoreError::engine(ENGINE, kind, "injected failure")));
        }
        match std::panic::catch_unwind(AssertUnwindSafe(|| f(&mut writer, &self.tables))) {
            Ok(result) => result.map_err(|e| self.fail_stop.latch(e)),
            Err(panic) => {
                if !writer.conn.is_autocommit() {
                    let _ = writer.conn.execute_batch("ROLLBACK");
                }
                self.fail_stop.latch(StoreError::engine(
                    ENGINE,
                    ErrorKind::Other,
                    "a write panicked: its outcome is unknown",
                ));
                std::panic::resume_unwind(panic)
            }
        }
    }

    /// The pinned read view of a new snapshot, or why there is none.
    fn pin(&self) -> Result<Pooled<'_>, TakeError> {
        let conn = self.pool.take()?;
        let mut tries = 0;
        loop {
            let pinned = exec_cached(&conn, "BEGIN DEFERRED").and_then(|()| {
                #[cfg(test)]
                if let Some(code) = self.pin_faults.lock().unwrap().pop() {
                    return Err(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(code),
                        Some("injected pinning-read failure".into()),
                    ));
                }
                // The pinning read: it fixes the view (DEC-104 M6). Stepped to completion.
                conn.prepare_cached(&self.tables.cfs[DbSchema::META.index()].get)?
                    .query_row((SCHEMA_KEY,), |_| Ok(()))
                    .optional()
                    .map(drop)
            });
            match pinned {
                Ok(()) => return Ok(conn),
                Err(e) => {
                    let retry = busy_recovery(&e) && tries < BUSY_RECOVERY_RETRIES;
                    let err = rolled_back(&conn, e);
                    if retry {
                        tries += 1;
                        continue;
                    }
                    return Err(TakeError::Open(err));
                }
            }
        }
    }
}

/// An exclusive lock on `<dir>/LOCK`.
///
/// On Unix the file is unlinked on drop (see `Drop`), so a copy of its descriptor that a forked
/// child holds until it execs locks only the unlinked file, not the next engine's. Elsewhere it
/// stays: std exposes no file identity there to check, and a child does not inherit the handle.
struct DirLock {
    #[cfg(unix)]
    path: PathBuf,
    /// The process that took the lock: a child forked without exec that drops an inherited copy
    /// must not unlink the parent's live file.
    #[cfg(unix)]
    pid: u32,
    _file: File,
}

/// Opens tried before [`lock_dir`] gives up on a lock file that keeps being replaced.
const LOCK_ATTEMPTS: usize = 8;

/// Locks `<dir>/LOCK` exclusively, or fails if another engine holds it.
fn lock_dir(dir: &Path) -> Result<DirLock> {
    let path = dir.join(LOCK);
    for _ in 0..LOCK_ATTEMPTS {
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| lock_error(format!("opening {}: {e}", path.display())))?;
        if let Some(file) = hold(dir, &path, file)? {
            return Ok(DirLock {
                #[cfg(unix)]
                path,
                #[cfg(unix)]
                pid: std::process::id(),
                _file: file,
            });
        }
    }
    Err(lock_error(format!("{} was replaced on each of {LOCK_ATTEMPTS} opens", path.display())))
}

fn lock_error(what: String) -> StoreError {
    StoreError::engine(ENGINE, ErrorKind::Io, what)
}

/// Locks `file`, opened at `path` (`<dir>/LOCK`). `None` when the file was unlinked from `path`
/// before the lock was taken: a holder's `Drop` unlinks it (on Unix) before it unlocks, so an
/// opener that opened it earlier would hold a lock no later opener sees (they create a new file
/// at `path`), and must open again.
fn hold(dir: &Path, path: &Path, file: File) -> Result<Option<File>> {
    file.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => {
            lock_error(format!("{} is in use: another engine has it open", dir.display()))
        }
        TryLockError::Error(e) => lock_error(format!("locking {}: {e}", path.display())),
    })?;
    Ok(is_at(&file, path)?.then_some(file))
}

/// Whether `file` is the file at `path` (the same device and inode).
#[cfg(unix)]
fn is_at(file: &File, path: &Path) -> Result<bool> {
    let failed = |e: io::Error| lock_error(format!("checking {}: {e}", path.display()));
    let held = file.metadata().map_err(failed)?;
    match fs::metadata(path) {
        Ok(at) => Ok((held.dev(), held.ino()) == (at.dev(), at.ino())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(failed(e)),
    }
}

/// Elsewhere a holder never unlinks the lock file (see [`DirLock`]): unless something else
/// deletes or replaces it, the file at `path` is the one opened.
#[cfg(not(unix))]
fn is_at(_: &File, _: &Path) -> Result<bool> {
    Ok(true)
}

#[cfg(unix)]
impl Drop for DirLock {
    /// Unlinks the file while the lock is still held (the file closes after this body), the order
    /// [`hold`]'s check relies on. Only the process that took the lock unlinks it, and only while
    /// its file is still the one at the path, so neither a forked child (barring a PID reused, or
    /// one seen from a new PID namespace) nor a holder whose file was replaced removes another
    /// engine's lock. A failed unlink (a read-only directory) leaves the file in place, as before
    /// unlinking existed: exclusion still holds, and only a forked child's copy can then delay the
    /// next open until it execs.
    fn drop(&mut self) {
        if std::process::id() == self.pid && is_at(&self._file, &self.path).unwrap_or(false) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// `e` as an engine error, read before rolling back any open transaction (a rollback would
/// replace the OS error number it reports).
fn rolled_back(conn: &Connection, e: rusqlite::Error) -> StoreError {
    let err = engine_error(conn, e);
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    err
}

/// Runs a transaction-control statement (`BEGIN`, `COMMIT`, `ROLLBACK`) from the connection's
/// statement cache. `execute_batch` parses it again on each call, which was most of what a
/// point read's pin cost beyond its query.
pub(crate) fn exec_cached(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    conn.prepare_cached(sql)?.execute([]).map(drop)
}

/// The table of the barrier's counter, as `CREATE TABLE` takes it.
const COUNTER_TABLE: &str = "_dash_kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID";

/// The table of a column family, as `CREATE TABLE` takes it.
fn rows_table(table: &str) -> String {
    format!("{table} (k BLOB PRIMARY KEY, v BLOB NOT NULL, c INTEGER) WITHOUT ROWID")
}

/// Whether `sql`, SQLite's record of `table`, is the statement that this engine creates it with,
/// now or before rows had a checksum. SQLite keeps the text after `CREATE TABLE`, and writes
/// `, c INTEGER` into it when the column is added.
fn is_our_table(table: &str, sql: &str) -> bool {
    let Some(sql) = sql.strip_prefix("CREATE TABLE ") else {
        return false;
    };
    if table == "_dash_kv" {
        return sql == COUNTER_TABLE;
    }
    let ours = rows_table(table);
    sql == ours || sql == ours.replace(", c INTEGER", "")
}

/// Checks an existing file without writing to it: SQLite, only our tables, each as we create it, a
/// schema record that is ours and not newer, or no record and no data (as [`check_schema`] does,
/// but before the open writes the WAL mode and the tables).
fn inspect(
    conn: &Connection,
    schema: &'static DbSchema,
    tables: &Tables,
) -> Result<Option<SchemaState>> {
    let unknown = |what: String| StoreError::UnknownDatabase {
        db: schema.name,
        what,
    };
    let objects: Vec<(String, String, Option<String>)> = conn
        .prepare("SELECT type, name, sql FROM sqlite_master")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect())
        .map_err(|e| {
            if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) {
                unknown(format!("it is not a SQLite database ({e})"))
            } else {
                engine_error(conn, e)
            }
        })?;
    let mut names = Vec::new();
    for (kind, name, sql) in objects {
        // SQLite's own, which no statement can create.
        if name.starts_with("sqlite_") {
            continue;
        }
        if kind != "table" || (name != "_dash_kv" && !tables.names.contains(&name)) {
            return Err(unknown(format!("it holds a foreign {kind} `{name}`")));
        }
        if !is_our_table(&name, sql.as_deref().unwrap_or_default()) {
            return Err(unknown(format!("its table `{name}` has another definition")));
        }
        names.push(name);
    }
    let meta = &tables.names[DbSchema::META.index()];
    if names.contains(meta) {
        let has_c = !missing_checksum_column(conn, meta).map_err(|e| engine_error(conn, e))?;
        let meta_sql = &tables.cfs[DbSchema::META.index()];
        let legacy_get = format!("SELECT v FROM {meta} WHERE k = ?1");
        let get = |key: &[u8]| {
            if has_c {
                conn.query_row(&meta_sql.get, (key,), |r| decode_value(r, meta_sql.name, key))
                    .optional()
                    .map_err(|e| engine_error(conn, e))?
                    .transpose()
            } else {
                conn.query_row(&legacy_get, (key,), |r| r.get(0))
                    .optional()
                    .map_err(|e| engine_error(conn, e))
            }
        };
        if let Some(state) = stored_state(schema, get)? {
            return Ok(Some(state));
        }
        if has_c {
            // The record may be there under a damaged key.
            verify_table(conn, meta, meta_sql.name)?;
        }
    }
    for table in tables.names.iter().filter(|t| names.contains(t)) {
        let rows: Option<i64> = conn
            .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |r| r.get(0))
            .optional()
            .map_err(|e| engine_error(conn, e))?;
        if rows.is_some() {
            return Err(unknown("it holds data but no schema record".into()));
        }
    }
    Ok(None)
}

impl Writer {
    fn set_sync(&mut self, sync: Commit) -> Result<()> {
        if self.sync != sync {
            let level = match sync {
                Commit::Durable => "FULL",
                Commit::Buffered => "NORMAL",
            };
            self.conn
                .pragma_update(None, "synchronous", level)
                .map_err(|e| engine_error(&self.conn, e))?;
            self.sync = sync;
        }
        Ok(())
    }

    /// One transaction at `sync`: `BEGIN IMMEDIATE`, `body`, `COMMIT`. Any error, `COMMIT`'s
    /// included (its outcome is then unknown), rolls back what it can and is returned.
    ///
    /// A durable transaction with a buffered commit pending also bumps the barrier counter: one
    /// that writes no page (an empty batch, a delete of a missing key, a put of the value already
    /// stored, which SQLite does not rewrite) writes no frame, so its `COMMIT` would sync nothing
    /// and leave the buffered commits unsynced. Row counts cannot tell: the identical put counts
    /// as a change.
    ///
    /// With `force` (a Durable [`write_barrier`](KvEngine::write_barrier)), the counter is bumped
    /// whatever `buffered` says: after an open, buffered frames a killed process left in the page
    /// cache are synced too (SB14 D17, D22).
    fn transaction(
        &mut self,
        sync: Commit,
        force: bool,
        body: impl FnOnce(&Connection) -> rusqlite::Result<()>,
    ) -> Result<()> {
        self.set_sync(sync)?;
        let barrier = sync == Commit::Durable && (self.buffered || force);
        let conn = &self.conn;
        exec_cached(conn, "BEGIN IMMEDIATE")
            .and_then(|()| body(conn))
            .and_then(|()| {
                if barrier {
                    conn.prepare_cached(
                        "INSERT INTO _dash_kv (k, v) VALUES ('sync_seq', 1) \
                         ON CONFLICT (k) DO UPDATE SET v = v + 1",
                    )?
                    .execute([])?;
                }
                exec_cached(conn, "COMMIT")
            })
            .map_err(|e| rolled_back(conn, e))?;
        self.buffered = sync == Commit::Buffered;
        Ok(())
    }

    /// The barrier: an empty durable commit, which commits the counter if a buffered commit is
    /// newer and does nothing otherwise.
    fn sync(&mut self) -> Result<()> {
        if !self.buffered {
            return Ok(());
        }
        self.transaction(Commit::Durable, false, |_| Ok(()))
    }
}

/// What an operation of a [`SqliteBatch`] does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Put,
    Delete,
    DeleteRange,
}

/// One operation of a [`SqliteBatch`]: its table, and where its key and value (a range's start
/// and end) are in the batch's buffer.
#[derive(Clone, Copy)]
struct Op {
    cf: Cf,
    kind: Kind,
    key: (u32, u32),
    value: (u32, u32),
}

/// A batch for [`SqliteEngine`]: its operations, applied in order in one transaction. Keys and
/// values are copied into one buffer, not an allocation each (SB13 D49).
#[derive(Default)]
pub struct SqliteBatch {
    ops: Vec<Op>,
    buf: Vec<u8>,
    size: usize,
}

impl SqliteBatch {
    fn push(&mut self, cf: Cf, kind: Kind, key: &[u8], value: &[u8]) {
        // Offsets are u32: a batch is far below 4 GiB (SQLite's own limit on a value is 1 GB).
        let mut stash = |bytes: &[u8]| {
            let at = u32::try_from(self.buf.len()).expect("a batch under 4 GiB");
            self.buf.extend_from_slice(bytes);
            let len = u32::try_from(bytes.len()).expect("a value under 4 GiB");
            at.checked_add(len).expect("a batch under 4 GiB");
            (at, len)
        };
        let key = stash(key);
        let value = stash(value);
        self.ops.push(Op {
            cf,
            kind,
            key,
            value,
        });
    }

    fn bytes(&self, (at, len): (u32, u32)) -> &[u8] {
        &self.buf[at as usize..(at + len) as usize]
    }
}

impl KvBatch for SqliteBatch {
    fn put(&mut self, cf: Cf, key: &[u8], value: &[u8]) {
        self.size += key.len() + value.len() + 8;
        self.push(cf, Kind::Put, key, value);
    }

    fn delete(&mut self, cf: Cf, key: &[u8]) {
        self.size += key.len() + 8;
        self.push(cf, Kind::Delete, key, &[]);
    }

    fn delete_range(&mut self, cf: Cf, start: &[u8], end: &[u8]) {
        if start < end {
            self.size += start.len() + end.len() + 8;
            self.push(cf, Kind::DeleteRange, start, end);
        }
    }

    fn len(&self) -> usize {
        self.ops.len()
    }

    fn size_bytes(&self) -> usize {
        self.size
    }

    fn clear(&mut self) {
        self.ops.clear();
        self.buf.clear();
        self.size = 0;
    }
}

/// Applies `batch`'s operations in order, through one prepared statement per table and kind for
/// the whole batch: taking each from the cache per operation costs a hash and a lookup of its
/// SQL. A run of puts to one table goes [`PUT_ROWS`] rows a statement: the rows share its cursor,
/// so a key above the table's last is appended without a descent from the root, and the
/// statement's per-execution cost is paid once for them (SB13 D49). Rows of one statement are
/// inserted in order, so a later put of a key still replaces an earlier one.
fn apply(conn: &Connection, tables: &Tables, batch: &SqliteBatch) -> rusqlite::Result<()> {
    // Per table: put, delete, delete_range, put_rows.
    let mut stmts: Vec<Option<CachedStatement<'_>>> = Vec::new();
    stmts.resize_with(tables.cfs.len() * 4, || None);
    let ops = &batch.ops;
    let mut i = 0;
    while i < ops.len() {
        let op = ops[i];
        let cf = op.cf.index();
        let rows = ops[i..]
            .iter()
            .take(PUT_ROWS)
            .take_while(|o| o.kind == Kind::Put && o.cf == op.cf)
            .count();
        if rows == PUT_ROWS {
            let s = statement(conn, tables, &mut stmts, cf, 3)?;
            let cf_name = tables.cfs[cf].name;
            for (n, o) in ops[i..i + PUT_ROWS].iter().enumerate() {
                let (key, value) = (batch.bytes(o.key), batch.bytes(o.value));
                let crc = row_checksum(cf_name, key, value);
                s.raw_bind_parameter(3 * n + 1, key)?;
                s.raw_bind_parameter(3 * n + 2, value)?;
                s.raw_bind_parameter(3 * n + 3, crc)?;
            }
            s.raw_execute()?;
            i += PUT_ROWS;
            continue;
        }
        let (key, value) = (batch.bytes(op.key), batch.bytes(op.value));
        match op.kind {
            Kind::Put => {
                let crc = row_checksum(tables.cfs[cf].name, key, value);
                statement(conn, tables, &mut stmts, cf, 0)?.execute((key, value, crc))
            }
            Kind::Delete => statement(conn, tables, &mut stmts, cf, 1)?.execute((key,)),
            Kind::DeleteRange => statement(conn, tables, &mut stmts, cf, 2)?.execute((key, value)),
        }?;
        i += 1;
    }
    Ok(())
}

/// `apply`'s statement `which` (put, delete, delete_range, put_rows) of table `cf`, taken from
/// the cache on first use.
fn statement<'s, 'c>(
    conn: &'c Connection,
    tables: &Tables,
    stmts: &'s mut [Option<CachedStatement<'c>>],
    cf: usize,
    which: usize,
) -> rusqlite::Result<&'s mut CachedStatement<'c>> {
    let slot = &mut stmts[cf * 4 + which];
    if slot.is_none() {
        let sql = &tables.cfs[cf];
        *slot = Some(
            conn.prepare_cached([&sql.put, &sql.delete, &sql.delete_range, &sql.put_rows][which])?,
        );
    }
    Ok(slot.as_mut().expect("just set"))
}

/// A consistent read view of a [`SqliteEngine`], pinned when it was taken; it holds a read
/// connection until dropped, on the thread that took it:
///
/// ```compile_fail,E0277
/// fn send<T: Send>(_: T) {}
/// fn moved(engine: &dash_kv_sqlite::SqliteEngine) {
///     send(dash_kv::KvEngine::snapshot(engine));
/// }
/// ```
pub struct SqliteSnapshot<'a> {
    view: View<'a>,
    tables: &'a Tables,
}

enum View<'a> {
    Pinned(Pooled<'a>),
    /// The view could not be pinned: every read fails with this.
    Poisoned(ErrorKind, String),
}

impl SqliteSnapshot<'_> {
    fn conn(&self) -> Result<&Connection> {
        match &self.view {
            View::Pinned(conn) => Ok(conn),
            View::Poisoned(kind, message) => {
                Err(StoreError::engine(ENGINE, *kind, message.clone()))
            }
        }
    }
}

fn get(conn: &Connection, tables: &Tables, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let sql = &tables.cfs[cf.index()];
    conn.prepare_cached(&sql.get)
        .and_then(|mut s| s.query_row((key,), |r| decode_value(r, sql.name, key)).optional())
        .map_err(|e| engine_error(conn, e))?
        .transpose()
}

/// Every key through one prepared statement, taken from the cache once.
fn multi_get(
    conn: &Connection,
    tables: &Tables,
    cf: Cf,
    keys: &[&[u8]],
) -> Result<Vec<Option<Vec<u8>>>> {
    let sql = &tables.cfs[cf.index()];
    let mut stmt = conn.prepare_cached(&sql.get).map_err(|e| engine_error(conn, e))?;
    keys.iter()
        .map(|k| {
            stmt.query_row((k,), |r| decode_value(r, sql.name, k))
                .optional()
                .map_err(|e| engine_error(conn, e))?
                .transpose()
        })
        .collect()
}

/// A scan of either kind: a [`Scan`], or one that fails at once.
type Entries<'a> = Box<dyn Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a>;

/// `scan`'s entries, or its error once.
fn entries(scan: Result<Scan<'_>>) -> Entries<'_> {
    match scan {
        Ok(scan) => Box::new(scan),
        Err(e) => Box::new(std::iter::once(Err(e))),
    }
}

impl KvRead for SqliteSnapshot<'_> {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        get(self.conn()?, self.tables, cf, key)
    }

    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        multi_get(self.conn()?, self.tables, cf, keys)
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        entries(
            self.conn()
                .and_then(|c| Scan::new(ScanConn::Borrowed(c), self.tables, cf.index(), prefix)),
        )
    }
}

impl KvRead for SqliteEngine {
    fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let conn = self.pool.take()?;
        get(&conn, &self.tables, cf, key)
    }

    /// One read transaction, so every key comes from one view.
    fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        let conn = self.pool.take()?;
        exec_cached(&conn, "BEGIN DEFERRED").map_err(|e| engine_error(&conn, e))?;
        multi_get(&conn, &self.tables, cf, keys)
        // Dropping `conn` ends the transaction.
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: Cf,
        prefix: &[u8],
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
        entries(
            self.pool
                .take()
                .map_err(StoreError::from)
                .and_then(|c| Scan::new(ScanConn::Owned(c), &self.tables, cf.index(), prefix)),
        )
    }
}

impl KvEngine for SqliteEngine {
    type Batch = SqliteBatch;
    type Snapshot<'a> = SqliteSnapshot<'a>;

    fn schema(&self) -> &'static DbSchema {
        self.schema
    }

    fn batch(&self) -> SqliteBatch {
        SqliteBatch::default()
    }

    fn write(&self, batch: SqliteBatch, commit: Commit) -> Result<()> {
        self.guarded(|writer, tables| {
            writer.transaction(commit, false, |conn| apply(conn, tables, &batch))
        })
    }

    fn write_barrier(&self, batch: SqliteBatch) -> Result<()> {
        self.guarded(|writer, tables| {
            writer.transaction(Commit::Durable, true, |conn| apply(conn, tables, &batch))
        })
    }

    fn sync_wal(&self) -> Result<()> {
        self.guarded(|writer, _| writer.sync())
    }

    /// [`sync_wal`](KvEngine::sync_wal), then a passive checkpoint, which an open reader can leave
    /// partial (it is not a durability barrier).
    fn flush_memtables(&self) -> Result<()> {
        self.guarded(|writer, _| {
            writer.sync()?;
            let conn = &writer.conn;
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
                .map_err(|e| engine_error(conn, e))
        })
    }

    /// The pinned view, or, if it cannot be pinned, a poisoned one whose every read fails; that
    /// failure latches the engine (Q7). A take the pool refuses as a bug of the caller (nested, or
    /// past its bound on waiting) poisons the snapshot without latching.
    fn snapshot(&self) -> SqliteSnapshot<'_> {
        let poisoned =
            |e: &StoreError| View::Poisoned(e.kind().unwrap_or(ErrorKind::Other), e.to_string());
        let view = match self.pin() {
            Ok(conn) => View::Pinned(conn),
            Err(TakeError::Misuse(e)) => poisoned(&e),
            Err(TakeError::Open(e)) => poisoned(&self.fail_stop.latch(e)),
        };
        SqliteSnapshot {
            view,
            tables: &self.tables,
        }
    }

    /// From SQLite's `dbstat` table, which visits every page of the table; without it, the sum of
    /// the key, value and non-null checksum lengths, which reads every row. Either is O(table):
    /// off any hot path.
    fn approximate_size(&self, cf: Cf) -> Result<u64> {
        let conn = self.pool.take()?;
        let table = &self.tables.names[cf.index()];
        let size: Option<i64> = if self.dbstat {
            conn.query_row("SELECT SUM(pgsize) FROM dbstat WHERE name = ?1", (table,), |r| r.get(0))
        } else {
            conn.query_row(
                &format!(
                    "SELECT SUM(length(k) + length(v) + CASE WHEN c IS NOT NULL THEN 4 ELSE 0 END) \
                     FROM {table}"
                ),
                [],
                |r| r.get(0),
            )
        }
        .map_err(|e| engine_error(&conn, e))?;
        Ok(size.map_or(0, |s| s.max(0) as u64))
    }
}

#[cfg(test)]
mod tests;
