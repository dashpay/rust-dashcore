use std::cell::Cell;
#[cfg(unix)]
use std::io::{self, PipeWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
use std::time::Instant;

use dash_kv::contract::{CONTRACT_SCHEMA, EngineFactory};
use dash_kv::{CfProfile, CfSpec};

use super::*;

fn point() -> Cf {
    CONTRACT_SCHEMA.cf("point").unwrap()
}

fn ordered() -> Cf {
    CONTRACT_SCHEMA.cf("ordered").unwrap()
}

/// Each database is a directory of its own under one temporary root.
struct Sqlite {
    root: tempfile::TempDir,
    db: Cell<u32>,
    config: SqliteConfig,
}

impl Sqlite {
    fn with(config: SqliteConfig) -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            db: Cell::new(0),
            config,
        }
    }

    /// Two readers: the contract reads through the engine while it holds a snapshot.
    fn new() -> Self {
        Self::with(SqliteConfig {
            readers: 2,
            ..SqliteConfig::default()
        })
    }

    fn dir(&self) -> PathBuf {
        self.root.path().join(self.db.get().to_string())
    }

    fn engine(&self) -> SqliteEngine {
        self.fresh();
        self.open(&CONTRACT_SCHEMA).unwrap().0
    }
}

impl EngineFactory for Sqlite {
    type Engine = SqliteEngine;

    /// Durable commits and barriers fsync, which takes ~200 ms on a busy disk; as many as the
    /// RocksDB factory runs.
    const MODEL_SEEDS: u64 = 6;

    fn fresh(&self) {
        self.db.set(self.db.get() + 1);
    }

    fn open(&self, schema: &'static DbSchema) -> Result<(SqliteEngine, SchemaState)> {
        SqliteEngine::open_for_upgrade(&self.dir(), schema, &self.config)
    }

    fn fail_next_barrier(&self, engine: &SqliteEngine) -> Box<dyn FnOnce() + '_> {
        engine.writer().inject = Some(ErrorKind::Io);
        Box::new(|| {})
    }
}

mod contract {
    dash_kv::engine_contract_tests!(super::Sqlite::new());
}

fn put(engine: &impl KvEngine, key: &[u8], value: &[u8], commit: Commit) -> Result<()> {
    let mut batch = engine.batch();
    batch.put(point(), key, value);
    engine.write(batch, commit)
}

/// The linked SQLite is new enough, and an older one is refused by name (BL-303).
#[test]
fn an_sqlite_older_than_the_minimum_is_refused() {
    check_sqlite_version(rusqlite::version_number()).unwrap();
    check_sqlite_version(MIN_SQLITE_VERSION).unwrap();
    let e = check_sqlite_version(3_034_000).unwrap_err();
    assert!(e.to_string().contains("SQLite 3.34.0 is older than 3.34.1"), "{e}");
}

/// SB0 §9.4's negative control: a read connection in `BEGIN DEFERRED` without the pinning read
/// has no view yet, and sees a commit made after its `BEGIN`. The snapshot's pinning read is what
/// makes it read A.
#[test]
fn without_the_pinning_read_a_deferred_transaction_sees_later_commits() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"A", Commit::Buffered).unwrap();

    let bare = engine.pool.take().map_err(StoreError::from).unwrap();
    bare.execute_batch("BEGIN DEFERRED").unwrap();
    let snap = engine.snapshot();
    put(&engine, b"k", b"B", Commit::Buffered).unwrap();
    assert_eq!(get(&bare, &engine.tables, point(), b"k").unwrap().as_deref(), Some(&b"B"[..]));
    assert_eq!(snap.get(point(), b"k").unwrap().as_deref(), Some(&b"A"[..]));
}

/// More threads than read connections take snapshots at once: the extra ones wait, the pool never
/// opens beyond its cap, and every one completes.
#[test]
fn the_pool_never_opens_beyond_its_cap() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let start = Barrier::new(6);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                start.wait();
                for _ in 0..20 {
                    let snap = engine.snapshot();
                    assert!(engine.pool.opened() <= 2, "opened {}", engine.pool.opened());
                    assert_eq!(snap.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
                }
            });
        }
    });
    assert_eq!(engine.pool.opened(), 2);
}

/// The pinning read fails: the snapshot is poisoned (every read fails with that error, no
/// unpinned view is served) and the engine is latched (writes are refused).
#[test]
fn a_failed_pinning_read_poisons_the_snapshot_and_latches() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    engine.pin_faults.lock().unwrap().push(rusqlite::ffi::SQLITE_IOERR_READ);
    let snap = engine.snapshot();
    for err in [
        snap.get(point(), b"k").unwrap_err(),
        snap.multi_get(point(), &[b"k"]).unwrap_err(),
        snap.iter_prefix(point(), &[]).next().unwrap().unwrap_err(),
    ] {
        assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
        assert!(err.to_string().contains("injected pinning-read failure"), "{err}");
    }
    assert_eq!(engine.failed(), Some(ErrorKind::Io));
    let refused = put(&engine, b"k", b"w", Commit::Buffered).unwrap_err();
    assert_eq!(refused.kind(), Some(ErrorKind::ReadOnly));
    drop(snap);
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]), "reads work");
}

/// The same failure behind the client's latch (Q7): the poisoned snapshot's first read trips the
/// latch and reaches the sink, and the client's other store refuses writes.
#[test]
fn a_failed_pinning_read_trips_the_clients_latch() {
    use dash_kv::{AbortMark, GlobalFailStop, LatchedEngine, RecordingSink, Sites};
    const SITES: Sites = Sites {
        read: "spv test read",
        write: "spv test write",
        barrier: "spv test barrier",
    };
    let (f, g) = (Sqlite::new(), Sqlite::new());
    let latch = GlobalFailStop::new();
    let sink = Arc::new(RecordingSink::default());
    let headers = LatchedEngine::new(f.engine(), latch.clone(), sink.clone(), SITES);
    let filters = LatchedEngine::new(g.engine(), latch.clone(), sink.clone(), SITES);
    put(&headers, b"k", b"v", Commit::Durable).unwrap();

    headers.inner().pin_faults.lock().unwrap().push(rusqlite::ffi::SQLITE_IOERR_READ);
    let snap = headers.snapshot();
    assert!(latch.tripped().is_none(), "nothing has read the snapshot yet");
    let err = snap.get(point(), b"k").unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
    let failure = latch.tripped().expect("the read tripped the latch");
    assert_eq!((failure.kind, failure.site), (ErrorKind::Io, "spv test read"));
    assert!(
        matches!(&sink.marks()[..], [AbortMark::ReadFailed(what)] if what.contains("injected pinning-read")),
        "{:?}",
        sink.marks()
    );
    for refused in [put(&filters, b"k", b"w", Commit::Buffered), filters.sync_wal()] {
        let err = refused.unwrap_err();
        assert_eq!(err.kind(), Some(ErrorKind::ReadOnly), "{err}");
    }
    assert_eq!(filters.get(point(), b"k").unwrap(), None, "reads work");
}

/// `SQLITE_BUSY_RECOVERY` (another connection rebuilding the WAL index) is retried a bounded
/// number of times; past that the snapshot is poisoned, as for any pinning failure.
#[test]
fn busy_recovery_is_retried_then_gives_up() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Buffered).unwrap();
    let busy = rusqlite::ffi::SQLITE_BUSY_RECOVERY;
    *engine.pin_faults.lock().unwrap() = vec![busy; BUSY_RECOVERY_RETRIES as usize];
    let snap = engine.snapshot();
    assert_eq!(snap.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
    assert!(engine.pin_faults.lock().unwrap().is_empty());
    drop(snap);
    assert_eq!(engine.failed(), None);

    *engine.pin_faults.lock().unwrap() = vec![busy; BUSY_RECOVERY_RETRIES as usize + 1];
    let err = engine.snapshot().get(point(), b"k").unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::Other), "{err}");
    assert_eq!(engine.failed(), Some(ErrorKind::Other));
}

fn synchronous(engine: &SqliteEngine) -> i64 {
    engine.writer().conn.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap()
}

fn sync_seq(engine: &SqliteEngine) -> Option<i64> {
    engine
        .writer()
        .conn
        .query_row("SELECT v FROM _dash_kv WHERE k = 'sync_seq'", [], |r| r.get(0))
        .optional()
        .unwrap()
}

/// A buffered commit runs at `synchronous=NORMAL` (1), a durable one at `FULL` (2); `sync_wal`
/// commits the counter durably only when a buffered commit is newer than the last durable one.
#[test]
fn commit_levels_and_the_barrier_counter() {
    let f = Sqlite::new();
    let engine = f.engine();
    let before = sync_seq(&engine);
    engine.sync_wal().unwrap();
    assert_eq!(sync_seq(&engine), before, "nothing buffered: no barrier commit");

    put(&engine, b"k", b"1", Commit::Buffered).unwrap();
    assert_eq!(synchronous(&engine), 1);
    engine.sync_wal().unwrap();
    assert_eq!(synchronous(&engine), 2);
    let first = sync_seq(&engine).expect("a barrier commit");
    engine.sync_wal().unwrap();
    assert_eq!(sync_seq(&engine), Some(first), "already durable");

    put(&engine, b"k", b"2", Commit::Buffered).unwrap();
    put(&engine, b"k", b"3", Commit::Durable).unwrap();
    assert_eq!(synchronous(&engine), 2);
    let second = sync_seq(&engine);
    assert!(second > Some(first), "a durable commit after a buffered one bumps the counter");
    engine.sync_wal().unwrap();
    assert_eq!(sync_seq(&engine), second, "the durable commit covered the buffered one");
    put(&engine, b"k", b"4", Commit::Durable).unwrap();
    assert_eq!(sync_seq(&engine), second, "nothing buffered: no counter commit");

    put(&engine, b"k", b"5", Commit::Buffered).unwrap();
    engine.flush_memtables().unwrap();
    assert!(sync_seq(&engine) > second, "flush_memtables syncs first");
}

/// SB14 D22: `write_barrier` bumps the counter, so its commit writes a frame and syncs the WAL,
/// even with nothing buffered in this process (an open after a kill) and an empty batch.
#[test]
fn write_barrier_always_bumps_the_counter() {
    let f = Sqlite::new();
    let engine = f.engine();
    let before = sync_seq(&engine).unwrap_or(0);
    engine.write_barrier(engine.batch()).unwrap();
    assert_eq!(synchronous(&engine), 2);
    let first = sync_seq(&engine).expect("a counter commit");
    assert!(first > before);
    engine.write_barrier(engine.batch()).unwrap();
    assert!(sync_seq(&engine) > Some(first), "forced again, nothing buffered");
    let mut b = engine.batch();
    b.put(point(), b"k", b"1");
    engine.write_barrier(b).unwrap();
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"1"[..]));
}

/// A durable commit that writes no page (an empty batch, a delete of a missing key, an empty
/// range, a put of the value already stored) writes no WAL frame of its own: with a buffered
/// commit pending it commits the barrier counter, so its fsync covers the buffered one, and
/// `sync_wal` after it has nothing to do.
#[test]
fn a_durable_commit_that_changes_nothing_syncs_the_buffered_ones() {
    let f = Sqlite::new();
    let engine = f.engine();
    let mut seq = sync_seq(&engine);
    let changes_nothing: [fn(&mut SqliteBatch); 4] = [
        |_| {},
        |b| b.delete(point(), b"missing"),
        |b| b.delete_range(point(), b"x", b"y"),
        |b| b.put(point(), b"k", b"buffered"),
    ];
    for fill in changes_nothing {
        put(&engine, b"k", b"buffered", Commit::Buffered).unwrap();
        let mut batch = engine.batch();
        fill(&mut batch);
        engine.write(batch, Commit::Durable).unwrap();
        assert!(sync_seq(&engine) > seq, "the durable commit bumped the counter");
        seq = sync_seq(&engine);
        engine.sync_wal().unwrap();
        assert_eq!(sync_seq(&engine), seq, "nothing left to sync");

        let mut batch = engine.batch();
        fill(&mut batch);
        engine.write(batch, Commit::Durable).unwrap();
        assert_eq!(sync_seq(&engine), seq, "nothing buffered: no counter commit");
    }
}

/// One engine per directory: a second open fails while the first is open, and works after.
#[test]
fn a_second_open_of_the_directory_fails() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let err = f.open(&CONTRACT_SCHEMA).map(drop).unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
    assert!(err.to_string().contains("in use"), "{err}");
    put(&engine, b"k", b"w", Commit::Durable).unwrap();
    drop(engine);
    let (engine, state) = f.open(&CONTRACT_SCHEMA).unwrap();
    assert_eq!(state, SchemaState::Current);
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"w"[..]));
}

/// Only `open_for_upgrade` hands out a database with an older version.
#[test]
fn an_older_schema_opens_only_for_its_upgrade() {
    static NEXT: DbSchema = DbSchema {
        version: CONTRACT_SCHEMA.version + 1,
        cfs: &[
            CfSpec::new("meta", CfProfile::Ordered),
            CfSpec::new("point", CfProfile::PointLookup),
            CfSpec::new("ordered", CfProfile::Ordered),
            CfSpec::new("added", CfProfile::Ordered),
        ],
        ..CONTRACT_SCHEMA
    };
    let f = Sqlite::new();
    drop(f.engine());
    let before = std::fs::read(f.dir().join(FILE)).unwrap();
    let refused = SqliteEngine::open(&f.dir(), &NEXT, &f.config).map(drop).unwrap_err();
    assert!(matches!(refused, StoreError::SchemaTooOld { .. }), "{refused}");
    assert_eq!(std::fs::read(f.dir().join(FILE)).unwrap(), before);
    let (_, state) = SqliteEngine::open_for_upgrade(&f.dir(), &NEXT, &f.config).unwrap();
    assert_eq!(state, SchemaState::Older(CONTRACT_SCHEMA.version));
}

/// A forked child that has not exec'd yet does not keep the directory locked: it reopens once
/// the engine drops, and the new engine excludes a second open.
#[test]
#[cfg(unix)]
fn a_reopen_succeeds_while_a_forked_child_holds_the_old_lock() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let child = HeldChild::fork();
    drop(engine);
    let (engine, _) = f.open(&CONTRACT_SCHEMA).map_err(|e| e.to_string()).unwrap();
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
    let err = f.open(&CONTRACT_SCHEMA).map(drop).unwrap_err();
    assert!(err.to_string().contains("in use"), "{err}");
    drop(child);
}

/// An opener that opened `LOCK` before it was unlinked, and locks it after, holds a file no later
/// engine sees: it must open again. The early file is never locked, so a child that another test
/// forks cannot hold its lock.
#[test]
#[cfg(unix)]
fn a_lock_on_an_unlinked_lock_file_is_not_held() {
    let f = Sqlite::new();
    f.fresh();
    let (dir, path) = (f.dir(), f.dir().join(LOCK));
    fs::create_dir_all(&dir).unwrap();
    let early = File::create(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let gone = File::create(dir.join("gone")).unwrap();
    fs::remove_file(dir.join("gone")).unwrap();
    assert!(hold(&dir, &path, gone).unwrap().is_none(), "nothing at the path");
    let _later = f.open(&CONTRACT_SCHEMA).unwrap();
    assert!(hold(&dir, &path, early).unwrap().is_none());
    let err = f.open(&CONTRACT_SCHEMA).map(drop).unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::Io), "{err}");
    assert!(
        err.to_string().contains("in use"),
        "the later engine still holds the directory: {err}"
    );
}

/// A holder whose lock file was replaced at the path (removed by hand, and another engine's
/// created) leaves the new file in place when it drops.
#[test]
#[cfg(unix)]
fn a_holder_whose_lock_file_was_replaced_leaves_the_new_one() {
    let f = Sqlite::new();
    let engine = f.engine();
    let path = f.dir().join(LOCK);
    fs::remove_file(&path).unwrap();
    File::create(&path).unwrap();
    let replaced = fs::metadata(&path).unwrap();
    drop(engine);
    let at = fs::metadata(&path).expect("the replacement is still at the path");
    assert_eq!((at.dev(), at.ino()), (replaced.dev(), replaced.ino()));
}

/// A panic inside a write (its outcome unknown) latches the engine: later writes are refused, the
/// open transaction is rolled back, and reads work.
#[test]
fn a_write_that_panicked_latches() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let panicked = std::panic::catch_unwind(AssertUnwindSafe(|| {
        engine.guarded(|writer, tables| {
            writer.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            let mut batch = SqliteBatch::default();
            batch.put(point(), b"k", b"half");
            apply(&writer.conn, tables, &batch).unwrap();
            panic!("a bug inside a write");
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(engine.failed(), Some(ErrorKind::Other), "latched as it unwound");
    assert!(engine.writer().conn.is_autocommit(), "rolled back");
    let err = put(&engine, b"k", b"w", Commit::Buffered).unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::ReadOnly), "{err}");
    assert!(err.to_string().contains("panicked"), "{err}");
    assert_eq!(engine.sync_wal().unwrap_err().kind(), Some(ErrorKind::ReadOnly));
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
}

/// A write that waited for the writer's lock while another write latched the engine is refused:
/// the latch is checked again under the lock.
#[test]
fn a_write_waiting_for_the_lock_sees_a_latch_set_meanwhile() {
    let f = Sqlite::new();
    let engine = f.engine();
    let writer = engine.writer();
    let started = Barrier::new(2);
    std::thread::scope(|s| {
        let waiting = s.spawn(|| {
            started.wait();
            put(&engine, b"k", b"late", Commit::Durable)
        });
        started.wait();
        // Let the write pass the first check and block on the lock.
        std::thread::sleep(Duration::from_millis(300));
        engine.fail_stop.latch(StoreError::engine(ENGINE, ErrorKind::Io, "latched meanwhile"));
        drop(writer);
        let err = waiting.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), Some(ErrorKind::ReadOnly), "{err}");
    });
    assert_eq!(engine.get(point(), b"k").unwrap(), None, "the late write wrote nothing");
}

/// A live scan reads the view as of `iter_prefix`, not of its first `next`.
#[test]
fn a_live_scan_reads_the_view_at_its_creation() {
    let f = Sqlite::new();
    let engine = f.engine();
    put(&engine, b"a", b"1", Commit::Buffered).unwrap();
    let scan = engine.iter_prefix(point(), &[]);
    put(&engine, b"b", b"2", Commit::Buffered).unwrap();
    let keys: Vec<Vec<u8>> = scan.map(|e| e.unwrap().0).collect();
    assert_eq!(keys, [b"a".to_vec()]);
}

fn mobile() -> Sqlite {
    Sqlite::with(SqliteConfig {
        readers: 1,
        ..SqliteConfig::default()
    })
}

/// With one reader, a live read inside a snapshot on the same thread would wait for itself: a
/// release build returns an error instead (Q8), and the snapshot keeps working.
#[test]
fn a_nested_take_is_an_error_instead_of_a_hang() {
    let f = mobile();
    let engine = f.engine();
    let snap = engine.snapshot();
    let Err(TakeError::Misuse(err)) = engine.pool.take_checked(false).map(drop) else {
        panic!("a nested take on a full pool");
    };
    assert_eq!(err.kind(), Some(ErrorKind::Other));
    assert!(err.to_string().contains("nested pool take"), "{err}");
    assert_eq!(snap.get(point(), b"k").unwrap(), None);
    assert_eq!(engine.failed(), None, "a caller's bug latches nothing");
}

/// Across threads (SB10 Q8): two threads each hold a snapshot of a 2-reader pool and each read
/// live, so each waits for the other's connection. Each read fails with `Other` after the pool's
/// bound on waiting instead of hanging; the snapshots and later reads work.
#[test]
fn snapshot_holders_reading_live_fail_instead_of_hanging() {
    let f = Sqlite::with(SqliteConfig {
        readers: 2,
        read_wait: Duration::from_millis(300),
        ..SqliteConfig::default()
    });
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let (held, read) = (Barrier::new(2), Barrier::new(2));
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                let snap = engine.snapshot();
                held.wait();
                let err = engine.get(point(), b"k").unwrap_err();
                assert_eq!(err.kind(), Some(ErrorKind::Other), "{err}");
                assert!(err.to_string().contains("came back within"), "{err}");
                read.wait();
                assert_eq!(snap.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
            });
        }
    });
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
    assert_eq!(engine.failed(), None, "a caller's bug latches nothing");
}

/// A thread that holds no connection waits out another thread's scan however long it runs (SB10
/// Q8 r5): contention is not a caller's bug, so the read neither fails nor latches.
#[test]
fn a_read_waits_out_another_threads_long_scan() {
    let wait = Duration::from_millis(200);
    let f = Sqlite::with(SqliteConfig {
        readers: 1,
        read_wait: wait,
        ..SqliteConfig::default()
    });
    let engine = f.engine();
    put(&engine, b"k", b"v", Commit::Durable).unwrap();
    let scanning = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            let scan = engine.iter_prefix(point(), &[]);
            scanning.wait();
            std::thread::sleep(wait * 3);
            drop(scan);
        });
        scanning.wait();
        let started = Instant::now();
        assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&b"v"[..]));
        assert!(started.elapsed() > wait, "the read waited for the scan's connection");
    });
    assert_eq!(engine.failed(), None);
}

/// The same nesting asserts in a debug build.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "nested pool take")]
fn a_nested_take_asserts_in_debug_builds() {
    let f = mobile();
    let engine = f.engine();
    let _snap = engine.snapshot();
    let _ = engine.get(point(), b"k");
}

/// The same nesting through the engine in a release build: the live read fails, the snapshot and
/// later reads work.
#[test]
#[cfg(not(debug_assertions))]
fn a_nested_read_fails_in_release_builds() {
    let f = mobile();
    let engine = f.engine();
    let snap = engine.snapshot();
    let err = engine.get(point(), b"k").unwrap_err();
    assert!(err.to_string().contains("nested pool take"), "{err}");
    let scan = engine.iter_prefix(point(), &[]).next().unwrap().unwrap_err();
    assert!(scan.to_string().contains("nested pool take"), "{scan}");
    assert_eq!(snap.get(point(), b"k").unwrap(), None);
    drop(snap);
    assert_eq!(engine.get(point(), b"k").unwrap(), None);
    assert_eq!(engine.failed(), None);
}

/// A file that is not SQLite is another database, and stays as it was.
#[test]
fn a_file_that_is_not_sqlite_is_unknown() {
    let f = Sqlite::new();
    f.fresh();
    std::fs::create_dir_all(f.dir()).unwrap();
    let file = f.dir().join(FILE);
    let garbage = vec![0x5a; 8192];
    std::fs::write(&file, &garbage).unwrap();
    match f.open(&CONTRACT_SCHEMA).map(drop) {
        Err(StoreError::UnknownDatabase {
            ..
        }) => {}
        other => panic!("a garbage file opens as {other:?}"),
    }
    assert_eq!(std::fs::read(&file).unwrap(), garbage);
}

/// Another program's SQLite file is another database: the open fails before writing anything.
#[test]
fn a_file_with_a_foreign_table_is_unknown() {
    let f = Sqlite::new();
    f.fresh();
    std::fs::create_dir_all(f.dir()).unwrap();
    let file = f.dir().join(FILE);
    let tables = |conn: &Connection| -> Vec<String> {
        conn.prepare("SELECT name FROM sqlite_master ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let conn = Connection::open(&file).unwrap();
    conn.execute_batch("CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT)").unwrap();
    let before = tables(&conn);
    drop(conn);
    match f.open(&CONTRACT_SCHEMA).map(drop) {
        Err(StoreError::UnknownDatabase {
            what,
            ..
        }) => assert!(what.contains("accounts"), "{what}"),
        other => panic!("a foreign table opens as {other:?}"),
    }
    let conn = Connection::open(&file).unwrap();
    assert_eq!(tables(&conn), before);
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "delete", "not switched to WAL");
}

/// Our table names with something else behind them, or something beside our tables, is another
/// database: the open fails and the file stays as it was.
#[test]
fn a_file_with_other_objects_or_definitions_is_unknown() {
    for (sql, named) in [
        ("CREATE VIEW cf_point AS SELECT x'6b' AS k, x'76' AS v, NULL AS c", "view `cf_point`"),
        ("CREATE TABLE cf_point (k BLOB PRIMARY KEY, v BLOB NOT NULL, c INTEGER)", "`cf_point`"),
        ("CREATE TABLE cf_point (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID", "`cf_point`"),
        ("CREATE TABLE _dash_kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID", "`_dash_kv`"),
        ("CREATE INDEX extra ON cf_ordered (v)", "index `extra`"),
        (
            "CREATE TRIGGER extra AFTER INSERT ON cf_ordered BEGIN DELETE FROM cf_ordered; END",
            "trigger `extra`",
        ),
    ] {
        let f = Sqlite::new();
        let engine = f.engine();
        let path = engine.path().to_owned();
        drop(engine);
        let conn = Connection::open(&path).unwrap();
        if let Some(table) = ["cf_point", "_dash_kv"].iter().find(|t| named.contains(*t)) {
            conn.execute_batch(&format!("DROP TABLE {table}")).unwrap();
        }
        conn.execute_batch(sql).unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        match f.open(&CONTRACT_SCHEMA).map(drop) {
            Err(StoreError::UnknownDatabase {
                what,
                ..
            }) => assert!(what.contains(named), "{sql}: {what}"),
            other => panic!("{sql} opens as {other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "{sql}: the file is unchanged");
    }
}

/// A file with our tables, data and no schema record is someone else's: the open fails before
/// writing anything (no WAL mode, no new tables), as `check_schema` would after it.
#[test]
fn data_without_a_record_is_refused_before_anything_is_written() {
    let f = Sqlite::new();
    f.fresh();
    std::fs::create_dir_all(f.dir()).unwrap();
    let file = f.dir().join(FILE);
    let conn = Connection::open(&file).unwrap();
    conn.execute_batch(
        "CREATE TABLE cf_point (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID; \
         INSERT INTO cf_point VALUES (x'6b', x'76');",
    )
    .unwrap();
    drop(conn);
    let before = std::fs::read(&file).unwrap();
    match f.open(&CONTRACT_SCHEMA).map(drop) {
        Err(StoreError::UnknownDatabase {
            what,
            ..
        }) => assert!(what.contains("no schema record"), "{what}"),
        other => panic!("data without a record opens as {other:?}"),
    }
    assert_eq!(std::fs::read(&file).unwrap(), before, "the file is unchanged");
    assert!(!f.dir().join(format!("{FILE}-wal")).exists());
}

/// A database of ours with a smashed table page reads as `Corruption`.
#[test]
fn a_smashed_page_is_corruption() {
    let f = Sqlite::new();
    let engine = f.engine();
    let mut batch = engine.batch();
    for i in 0..2000u32 {
        batch.put(point(), &i.to_be_bytes(), &[7; 100]);
    }
    engine.write(batch, Commit::Durable).unwrap();
    engine.flush_memtables().unwrap();
    let path = engine.path().to_owned();
    drop(engine);
    let mut bytes = std::fs::read(&path).unwrap();
    let page = 4096;
    for b in &mut bytes[page * 4..page * 40] {
        *b = 0xa5;
    }
    std::fs::write(&path, bytes).unwrap();
    let (engine, _) = f.open(&CONTRACT_SCHEMA).unwrap();
    let err = engine
        .iter_prefix(point(), &[])
        .find_map(Result::err)
        .expect("a scan over smashed pages fails");
    assert_eq!(err.kind(), Some(ErrorKind::Corruption), "{err}");
}

/// A real `SQLITE_FULL` (a page-count cap) is `NoSpace`, and latches.
#[test]
fn a_full_database_is_no_space_and_latches() {
    let f = Sqlite::new();
    let engine = f.engine();
    let pages: i64 = engine.writer().conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
    engine.writer().conn.pragma_update(None, "max_page_count", pages + 2).unwrap();
    let mut batch = engine.batch();
    for i in 0..5000u32 {
        batch.put(point(), &i.to_be_bytes(), &[7; 100]);
    }
    let err = engine.write(batch, Commit::Buffered).unwrap_err();
    assert_eq!(err.kind(), Some(ErrorKind::NoSpace), "{err}");
    assert_eq!(engine.failed(), Some(ErrorKind::NoSpace));
    assert_eq!(engine.get(point(), &0u32.to_be_bytes()).unwrap(), None, "rolled back");
    let refused = engine.sync_wal().unwrap_err();
    assert_eq!(refused.kind(), Some(ErrorKind::ReadOnly), "{refused}");
}

#[test]
fn errno_full_or_quota_is_no_space() {
    use rusqlite::ErrorCode::{DatabaseBusy, SystemIoFailure};
    assert_eq!(kind_of_errno(SystemIoFailure, std::io::ErrorKind::StorageFull), ErrorKind::NoSpace);
    assert_eq!(
        kind_of_errno(SystemIoFailure, std::io::ErrorKind::QuotaExceeded),
        ErrorKind::NoSpace
    );
    assert_eq!(kind_of_errno(SystemIoFailure, std::io::ErrorKind::PermissionDenied), ErrorKind::Io);
    assert_eq!(crate::error::kind_of(DatabaseBusy, 0), ErrorKind::Other);
}

/// The OS error number of `kind` on this platform, through [`error::kind_of`].
fn kind_of_errno(code: rusqlite::ErrorCode, kind: std::io::ErrorKind) -> ErrorKind {
    let errno = (1..200)
        .find(|&n| std::io::Error::from_raw_os_error(n).kind() == kind)
        .expect("the platform has that error");
    crate::error::kind_of(code, errno)
}

/// `approximate_size` from `dbstat`, and from the row sum a build without it uses (a system SQLite
/// linked through `LIBSQLITE3_SYS_USE_PKG_CONFIG` may lack it, Q9).
#[test]
fn approximate_size_with_and_without_dbstat() {
    let f = Sqlite::new();
    let mut engine = f.engine();
    assert!(engine.dbstat, "bundled SQLite has dbstat");
    let mut batch = engine.batch();
    for i in 0..1000u32 {
        batch.put(point(), &i.to_be_bytes(), &[7; 96]);
    }
    engine.write(batch, Commit::Durable).unwrap();
    let pages = engine.approximate_size(point()).unwrap();
    assert!(pages >= 100_000, "dbstat: {pages}");
    engine.dbstat = false;
    assert_eq!(engine.approximate_size(point()).unwrap(), 104_000, "the row sum");
}

/// Apple's `fsync` does not reach the platter, so syncs use `F_FULLFSYNC` (SB0 §9.4); elsewhere
/// the pragmas are left alone.
#[test]
fn fullfsync_on_apple_only() {
    let f = Sqlite::new();
    let engine = f.engine();
    for pragma in ["fullfsync", "checkpoint_fullfsync"] {
        let on: i64 =
            engine.writer().conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get(0)).unwrap();
        assert_eq!(on == 1, cfg!(target_vendor = "apple"), "{pragma}");
    }
}

/// A scan pages through more rows than a page, keeps to its prefix, and handles empty keys and
/// values, an all-`0xff` prefix, and keys that end in `0xff`.
#[test]
fn scans_cross_pages_and_prefix_edges() {
    let f = Sqlite::new();
    let engine = f.engine();
    let mut batch = engine.batch();
    batch.put(point(), b"", b"");
    for i in 0..700u16 {
        batch.put(point(), &[&[0x01][..], &i.to_be_bytes()].concat(), &[]);
    }
    batch.put(point(), &[0x01, 0xff, 0xff, 0xff], b"edge");
    batch.put(point(), &[0x02], b"after");
    batch.put(point(), &[0xff], b"ff");
    batch.put(point(), &[0xff, 0xff, 0x00], b"ffff00");
    engine.write(batch, Commit::Buffered).unwrap();

    let keys = |db: &dyn Fn(&[u8]) -> Vec<Vec<u8>>, prefix: &[u8]| db(prefix);
    let live = |prefix: &[u8]| -> Vec<Vec<u8>> {
        engine.iter_prefix(point(), prefix).map(|e| e.unwrap().0).collect()
    };
    let snap = engine.snapshot();
    let pinned = |prefix: &[u8]| -> Vec<Vec<u8>> {
        snap.iter_prefix(point(), prefix).map(|e| e.unwrap().0).collect()
    };
    for scan in [&live as &dyn Fn(&[u8]) -> Vec<Vec<u8>>, &pinned] {
        let ones = keys(scan, &[0x01]);
        assert_eq!(ones.len(), 701);
        assert!(ones.windows(2).all(|w| w[0] < w[1]), "in key order across pages");
        assert_eq!(ones.last().unwrap(), &[0x01, 0xff, 0xff, 0xff]);
        assert_eq!(keys(scan, &[0xff]), [vec![0xff], vec![0xff, 0xff, 0x00]]);
        assert_eq!(keys(scan, &[0xff, 0xff]), [vec![0xff, 0xff, 0x00]]);
        assert_eq!(keys(scan, &[]).len(), 705);
        assert_eq!(keys(scan, &[]).first().unwrap(), &Vec::<u8>::new(), "the empty key");
    }
    assert_eq!(engine.get(point(), b"").unwrap(), Some(Vec::new()), "an empty value");
}

#[test]
fn upper_bounds() {
    assert_eq!(scan::upper_bound(b""), None);
    assert_eq!(scan::upper_bound(&[0xff, 0xff]), None);
    assert_eq!(scan::upper_bound(&[1, 2]), Some(vec![1, 3]));
    assert_eq!(scan::upper_bound(&[1, 0xff]), Some(vec![2]));
}

/// A pooled connection that comes back holds no read view: a live read after a snapshot is
/// dropped sees the latest commit (the contract's `reads_after_snapshot_reuse`, on one reader).
#[test]
fn a_returned_connection_holds_no_view() {
    let f = mobile();
    let engine = f.engine();
    for round in 0..3u8 {
        drop(engine.snapshot());
        put(&engine, b"k", &[round], Commit::Buffered).unwrap();
        assert_eq!(engine.get(point(), b"k").unwrap(), Some(vec![round]));
        let scan: Vec<_> = engine.iter_prefix(point(), b"k").map(|e| e.unwrap().1).collect();
        assert_eq!(scan, [vec![round]]);
    }
    assert_eq!(engine.pool.opened(), 1);
}

/// SB13 D50: runs of puts to one table go through the multi-row statement (`PUT_ROWS` a
/// statement, the tail one by one), mixed with other ops, with empty values and a key put twice
/// in one run (the later value wins, as in sequential puts).
#[test]
fn multi_row_puts_match_sequential_puts() {
    let f = Sqlite::new();
    let engine = f.engine();
    let n = 3 * PUT_ROWS + 5;
    let key = |i: usize| format!("k{i:05}").into_bytes();
    let mut b = engine.batch();
    for i in 0..n {
        let value = if i % 7 == 0 {
            Vec::new()
        } else {
            vec![i as u8; i % 50]
        };
        b.put(point(), &key(i), &value);
    }
    b.put(point(), &key(3), b"again");
    b.delete(point(), &key(10));
    for i in (0..n).step_by(5) {
        b.put(point(), &key(i), b"third");
    }
    engine.write(b, Commit::Buffered).unwrap();
    for i in 0..n {
        let want: Option<Vec<u8>> = match i {
            _ if i % 5 == 0 => Some(b"third".to_vec()),
            3 => Some(b"again".to_vec()),
            10 => None,
            _ if i % 7 == 0 => Some(Vec::new()),
            _ => Some(vec![i as u8; i % 50]),
        };
        assert_eq!(engine.get(point(), &key(i)).unwrap(), want, "key {i}");
    }
}

fn expected_crc(cf_name: &str, key: &[u8], value: &[u8]) -> i32 {
    let mut crc = !0u32;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
            }
        }
    };
    feed(cf_name.as_bytes());
    feed(&[0]);
    feed(&(key.len() as u32).to_le_bytes());
    feed(key);
    feed(value);
    (!crc) as i32
}

fn assert_row_corruption(err: &StoreError, cf_name: &str, key_len: usize) {
    assert_eq!(err.kind(), Some(ErrorKind::Corruption), "{err}");
    let msg = err.to_string();
    assert!(msg.contains(cf_name), "missing cf name `{cf_name}` in: {msg}");
    assert!(
        msg.contains(&format!("key length {key_len}")),
        "missing key length {key_len} in: {msg}"
    );
    assert!(!msg.contains("secret_key"), "key leaked in error: {msg}");
    assert!(!msg.contains("secret_val"), "value leaked in error: {msg}");
}

fn has_c_column(conn: &Connection, table: &str) -> bool {
    conn.query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = 'c'", (table,), |_| Ok(()))
        .optional()
        .unwrap()
        .is_some()
}

fn stored_c(conn: &Connection, table: &str, key: &[u8]) -> Option<i64> {
    conn.query_row(&format!("SELECT c FROM {table} WHERE k = ?1"), (key,), |r| r.get(0)).unwrap()
}

fn flip_stored_c(conn: &Connection, table: &str, key: &[u8]) {
    let orig: i32 = conn
        .query_row(&format!("SELECT c FROM {table} WHERE k = ?1"), (key,), |r| r.get(0))
        .unwrap();
    conn.execute(&format!("UPDATE {table} SET c = ?1 WHERE k = ?2"), (orig ^ 1, key)).unwrap();
}

fn check_corrupt_reads(
    db: &impl KvRead,
    cf: Cf,
    cf_name: &str,
    good_before: &[u8],
    bad_key: &[u8],
    bad_index: usize,
    good_after: &[u8],
) {
    assert_row_corruption(&db.get(cf, bad_key).unwrap_err(), cf_name, bad_key.len());
    let mg = db.multi_get(cf, &[good_before, bad_key, good_after]).unwrap_err();
    assert_row_corruption(&mg, cf_name, bad_key.len());

    let items: Vec<_> = db.iter_prefix(cf, &[]).collect();
    assert_eq!(items.len(), bad_index + 1, "scan stops right after the corrupt row");
    assert!(items[..bad_index].iter().all(Result::is_ok), "rows before it succeed");
    assert_row_corruption(items[bad_index].as_ref().unwrap_err(), cf_name, bad_key.len());

    let seeked: Vec<_> = db.iter_prefix_from(cf, &[], good_before).collect();
    assert_eq!(seeked.len(), 2, "good_before, then corrupt row, then end");
    assert!(seeked[0].is_ok());
    assert_row_corruption(seeked[1].as_ref().unwrap_err(), cf_name, bad_key.len());
}

/// Checks every read path (live and snapshot: `get`, `multi_get`, `iter_prefix`,
/// `iter_prefix_from`) when the row at `bad_index` in `cf` (with key `bad_key`) has a bad
/// checksum.
fn assert_all_reads_detect_corruption(
    engine: &SqliteEngine,
    cf: Cf,
    cf_name: &str,
    good_before: &[u8],
    bad_key: &[u8],
    bad_index: usize,
    good_after: &[u8],
) {
    check_corrupt_reads(engine, cf, cf_name, good_before, bad_key, bad_index, good_after);
    let snap = engine.snapshot();
    check_corrupt_reads(&snap, cf, cf_name, good_before, bad_key, bad_index, good_after);
}

/// Changed byte in a value, in a key (preserving sort order), in `c`, or a row copied into another
/// column family: `get`, `multi_get`, scan first page, scan later page, `iter_prefix_from` and
/// snapshots each return `Corruption` naming the column family and key length only.
#[test]
fn checksum_detects_value_key_crc_and_cross_cf_corruption() {
    let total = scan::PAGE + 20;
    let key = |i: usize| format!("secret_key_{i:04}_a").into_bytes();
    let val = |i: usize| format!("secret_val_{i:04}_payload").into_bytes();
    let seed = || {
        let f = Sqlite::new();
        let engine = f.engine();
        let mut b = engine.batch();
        for i in 0..total {
            b.put(point(), &key(i), &val(i));
            b.put(ordered(), &key(i), &val(i));
        }
        engine.write(b, Commit::Durable).unwrap();
        (f, engine)
    };

    for &bad_index in &[5usize, scan::PAGE + 5] {
        let (good_before, orig_key, good_after) =
            (key(bad_index - 1), key(bad_index), key(bad_index + 1));

        // 1. One changed byte in a value (via second plain connection).
        {
            let (_f, engine) = seed();
            let plain = Connection::open(engine.path()).unwrap();
            let mut damaged = val(bad_index);
            damaged[3] ^= 0x01;
            plain
                .execute("UPDATE cf_point SET v = ?1 WHERE k = ?2", (&damaged, &orig_key))
                .unwrap();
            assert_all_reads_detect_corruption(
                &engine,
                point(),
                "point",
                &good_before,
                &orig_key,
                bad_index,
                &good_after,
            );
        }

        // 2. One changed byte in a key, keeping sort order valid.
        {
            let (_f, engine) = seed();
            let plain = Connection::open(engine.path()).unwrap();
            let mut moved = orig_key.clone();
            *moved.last_mut().unwrap() = b'b';
            plain.execute("UPDATE cf_point SET k = ?1 WHERE k = ?2", (&moved, &orig_key)).unwrap();
            assert_all_reads_detect_corruption(
                &engine,
                point(),
                "point",
                &good_before,
                &moved,
                bad_index,
                &good_after,
            );
        }

        // 3. One changed byte in `c` (and invalid SQLite types/range for `c`).
        {
            let (_f, engine) = seed();
            let plain = Connection::open(engine.path()).unwrap();
            let orig_c: i32 = plain
                .query_row("SELECT c FROM cf_point WHERE k = ?1", (&orig_key,), |r| r.get(0))
                .unwrap();
            plain
                .execute("UPDATE cf_point SET c = ?1 WHERE k = ?2", (orig_c ^ 0x01, &orig_key))
                .unwrap();
            assert_all_reads_detect_corruption(
                &engine,
                point(),
                "point",
                &good_before,
                &orig_key,
                bad_index,
                &good_after,
            );
            // Out-of-i32-range integer and non-integer storage class also report Corruption.
            plain
                .execute("UPDATE cf_point SET c = ?1 WHERE k = ?2", (1i64 << 40, &orig_key))
                .unwrap();
            assert_row_corruption(
                &engine.get(point(), &orig_key).unwrap_err(),
                "point",
                orig_key.len(),
            );
            plain.execute("UPDATE cf_point SET c = 'bad' WHERE k = ?1", (&orig_key,)).unwrap();
            assert_row_corruption(
                &engine.get(point(), &orig_key).unwrap_err(),
                "point",
                orig_key.len(),
            );
        }

        // 4. A row copied verbatim (k, v, c) into another column family.
        {
            let (_f, engine) = seed();
            let plain = Connection::open(engine.path()).unwrap();
            plain
                .execute(
                    "INSERT OR REPLACE INTO cf_ordered (k, v, c) \
                     SELECT k, v, c FROM cf_point WHERE k = ?1",
                    (&orig_key,),
                )
                .unwrap();
            assert_all_reads_detect_corruption(
                &engine,
                ordered(),
                "ordered",
                &good_before,
                &orig_key,
                bad_index,
                &good_after,
            );
        }
    }
}

/// Editing one byte directly in the closed database file (in a value, or in a key keeping sort
/// order valid) is detected as `Corruption` on reopen across all read paths.
#[test]
fn raw_page_byte_flip_in_value_or_key_is_corruption() {
    let f = Sqlite::new();
    let k0 = b"secret_key_0_unique_marker_01234";
    let k1 = b"secret_key_a_unique_marker_01234";
    let k2 = b"secret_key_z_unique_marker_01234";
    let v1 = b"secret_val_raw_page_payload_567890123456";
    let path = {
        let engine = f.engine();
        let mut b = engine.batch();
        b.put(point(), k0, b"before");
        b.put(point(), k1, v1);
        b.put(point(), k2, b"after");
        engine.write(b, Commit::Durable).unwrap();
        engine.flush_memtables().unwrap();
        engine.path().to_owned()
    };
    let clean = std::fs::read(&path).unwrap();

    // Flip one byte inside `v1` in the raw SQLite file.
    let mut bytes = clean.clone();
    let hits: Vec<usize> =
        bytes.windows(v1.len()).enumerate().filter_map(|(i, w)| (w == v1).then_some(i)).collect();
    assert_eq!(hits.len(), 1, "value appears once in the checkpointed file");
    bytes[hits[0] + 15] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();
    {
        let (engine, _) = f.open(&CONTRACT_SCHEMA).unwrap();
        assert_all_reads_detect_corruption(&engine, point(), "point", k0, k1, 1, k2);
    }

    // Flip one byte inside `k1` (`'a'` -> `'b'`, still between `'0'` and `'z'`) in the raw file.
    let mut bytes = clean;
    let hits: Vec<usize> =
        bytes.windows(k1.len()).enumerate().filter_map(|(i, w)| (w == k1).then_some(i)).collect();
    assert_eq!(hits.len(), 1, "key appears once in the checkpointed file");
    let mut k1_flipped = *k1;
    k1_flipped[11] = b'b';
    bytes[hits[0] + 11] = b'b';
    std::fs::write(&path, &bytes).unwrap();
    {
        let (engine, _) = f.open(&CONTRACT_SCHEMA).unwrap();
        assert_all_reads_detect_corruption(&engine, point(), "point", k0, &k1_flipped, 1, k2);
    }
}

/// After [`SqliteEngine::retire_readers`] a read sees the file, not a page cached before.
#[test]
fn retired_readers_make_the_next_read_read_the_file() {
    let f = Sqlite::new();
    let engine = f.engine();
    let value = b"a value the page cache holds";
    let mut b = engine.batch();
    b.put(point(), b"k", value);
    engine.write(b, Commit::Durable).unwrap();
    engine.flush_memtables().unwrap();
    let held = engine.snapshot();
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&value[..]));
    assert_eq!(engine.pool.opened(), 2);

    let mut bytes = std::fs::read(engine.path()).unwrap();
    let at = bytes.windows(value.len()).position(|w| w == value).unwrap();
    bytes[at] ^= 1;
    std::fs::write(engine.path(), &bytes).unwrap();
    assert_eq!(engine.get(point(), b"k").unwrap().as_deref(), Some(&value[..]), "cached");

    engine.retire_readers();
    assert_eq!(engine.pool.opened(), 1, "a connection in use stays");
    let read = engine.get(point(), b"k");
    assert_eq!(read.unwrap_err().kind(), Some(ErrorKind::Corruption));
    drop(held);
}

/// A pool of `cap` connections, and how many it has opened.
fn counted_pool(cap: usize) -> (Pool, Arc<AtomicUsize>) {
    let opens = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opens);
    let pool = Pool::new(cap, Duration::from_secs(60), move || {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(Connection::open_in_memory().unwrap())
    });
    (pool, opens)
}

/// A connection in use when the pool is retired is closed as it comes back, and the take that
/// waited for it opens a new one.
#[test]
fn a_connection_out_at_a_retire_is_not_lent_again() {
    let (pool, opens) = counted_pool(1);
    let old = pool.take().map_err(StoreError::from).unwrap();
    pool.retire();
    assert_eq!(pool.opened(), 1);
    std::thread::scope(|s| {
        let waiting = s.spawn(|| {
            let _new = pool.take().map_err(StoreError::from).unwrap();
            opens.load(Ordering::Relaxed)
        });
        drop(old);
        assert_eq!(waiting.join().unwrap(), 2);
    });
    assert_eq!(pool.opened(), 1);
}

/// Only what was open at the retire is closed: a connection opened after it goes back to the pool.
#[test]
fn a_connection_opened_after_a_retire_is_kept() {
    let (pool, opens) = counted_pool(2);
    let old = pool.take().map_err(StoreError::from).unwrap();
    pool.retire();
    let new = pool.take().map_err(StoreError::from).unwrap();
    drop(new);
    drop(old);
    assert_eq!(pool.opened(), 1, "the old one is closed");
    drop(pool.take().map_err(StoreError::from).unwrap());
    assert_eq!(opens.load(Ordering::Relaxed), 2, "the new one is lent again");
}

/// A damaged schema record causes `open` to refuse with `Corruption` and leaves the file
/// byte-for-byte unchanged.
#[test]
fn damaged_schema_record_refuses_open_without_writing() {
    for corrupt_crc in [false, true] {
        let f = Sqlite::new();
        let path = {
            let engine = f.engine();
            engine.flush_memtables().unwrap();
            engine.path().to_owned()
        };
        {
            let plain = Connection::open(&path).unwrap();
            if corrupt_crc {
                flip_stored_c(&plain, "cf_meta", SCHEMA_KEY);
            } else {
                let mut v: Vec<u8> = plain
                    .query_row("SELECT v FROM cf_meta WHERE k = ?1", (SCHEMA_KEY,), |r| r.get(0))
                    .unwrap();
                *v.last_mut().unwrap() ^= 0x01;
                plain.execute("UPDATE cf_meta SET v = ?1 WHERE k = ?2", (&v, SCHEMA_KEY)).unwrap();
            }
        }
        assert!(!f.dir().join(format!("{FILE}-wal")).exists());
        let before = std::fs::read(&path).unwrap();
        let err = f.open(&CONTRACT_SCHEMA).map(drop).unwrap_err();
        assert_row_corruption(&err, "meta", SCHEMA_KEY.len());
        assert_eq!(std::fs::read(&path).unwrap(), before, "file must be unchanged");
        assert!(!f.dir().join(format!("{FILE}-wal")).exists(), "no WAL created");
    }
}

/// A damaged key hides the schema record from its lookup: the open still answers `Corruption`,
/// not that the data has no record, and writes nothing.
#[test]
fn a_schema_record_under_a_damaged_key_is_corruption() {
    let f = Sqlite::new();
    let path = {
        let engine = f.engine();
        put(&engine, b"k", b"v", Commit::Durable).unwrap();
        engine.flush_memtables().unwrap();
        engine.path().to_owned()
    };
    let mut key = SCHEMA_KEY.to_vec();
    *key.last_mut().unwrap() ^= 1;
    {
        let plain = Connection::open(&path).unwrap();
        plain.execute("UPDATE cf_meta SET k = ?1 WHERE k = ?2", (&key, SCHEMA_KEY)).unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let err = f.open(&CONTRACT_SCHEMA).map(drop).unwrap_err();
    assert_row_corruption(&err, "meta", key.len());
    assert_eq!(std::fs::read(&path).unwrap(), before, "file must be unchanged");
    assert!(!f.dir().join(format!("{FILE}-wal")).exists(), "no WAL created");
}

/// An old store (made with the 2-column DDL, rows in every column family) opens, adds `c`, reads
/// every old row with `c IS NULL`, writes new and updated rows with `c`, and reopens a second
/// time without writing anything.
#[test]
fn old_store_migrates_in_place_and_reopens_without_writing() {
    let f = Sqlite::new();
    f.fresh();
    std::fs::create_dir_all(f.dir()).unwrap();
    let path = f.dir().join(FILE);
    {
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(
            "CREATE TABLE cf_meta (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE cf_point (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE cf_ordered (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE _dash_kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cf_meta (k, v) VALUES (?1, ?2)",
            (SCHEMA_KEY, dash_kv::schema_record(&CONTRACT_SCHEMA)),
        )
        .unwrap();
        conn.execute("INSERT INTO cf_meta (k, v) VALUES (?1, ?2)", (&b"old_meta"[..], &b"m"[..]))
            .unwrap();
        conn.execute("INSERT INTO cf_point (k, v) VALUES (?1, ?2)", (&b"old_p"[..], &b"p1"[..]))
            .unwrap();
        conn.execute("INSERT INTO cf_ordered (k, v) VALUES (?1, ?2)", (&b"old_o"[..], &b"o1"[..]))
            .unwrap();
    }

    {
        let (engine, state) = f.open(&CONTRACT_SCHEMA).unwrap();
        assert_eq!(state, SchemaState::Current);
        assert_eq!(engine.get(DbSchema::META, b"old_meta").unwrap().as_deref(), Some(&b"m"[..]));
        assert_eq!(engine.get(point(), b"old_p").unwrap().as_deref(), Some(&b"p1"[..]));
        assert_eq!(engine.get(ordered(), b"old_o").unwrap().as_deref(), Some(&b"o1"[..]));
        let snap = engine.snapshot();
        assert_eq!(snap.get(point(), b"old_p").unwrap().as_deref(), Some(&b"p1"[..]));
        drop(snap);

        let plain = Connection::open(&path).unwrap();
        for table in ["cf_meta", "cf_point", "cf_ordered"] {
            assert!(has_c_column(&plain, table), "{table} must have column c");
        }
        assert_eq!(stored_c(&plain, "cf_meta", SCHEMA_KEY), None);
        assert_eq!(stored_c(&plain, "cf_meta", b"old_meta"), None);
        assert_eq!(stored_c(&plain, "cf_point", b"old_p"), None);
        assert_eq!(stored_c(&plain, "cf_ordered", b"old_o"), None);

        let mut b = engine.batch();
        b.put(point(), b"new_p", b"p2");
        b.put(ordered(), b"old_o", b"o2");
        engine.write(b, Commit::Durable).unwrap();

        assert_eq!(stored_c(&plain, "cf_point", b"old_p"), None, "untouched old row stays NULL");
        assert_eq!(
            stored_c(&plain, "cf_point", b"new_p"),
            Some(i64::from(expected_crc("point", b"new_p", b"p2"))),
        );
        assert_eq!(
            stored_c(&plain, "cf_ordered", b"old_o"),
            Some(i64::from(expected_crc("ordered", b"old_o", b"o2"))),
        );
        engine.flush_memtables().unwrap();
    }

    assert!(!f.dir().join(format!("{FILE}-wal")).exists());
    let before = std::fs::read(&path).unwrap();
    {
        let (engine, state) = f.open(&CONTRACT_SCHEMA).unwrap();
        assert_eq!(state, SchemaState::Current);
        let wal = f.dir().join(format!("{FILE}-wal"));
        assert!(
            !wal.exists() || std::fs::metadata(&wal).unwrap().len() == 0,
            "second open wrote WAL"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "second open modified db file");
        assert_eq!(engine.get(point(), b"old_p").unwrap().as_deref(), Some(&b"p1"[..]));
        assert_eq!(engine.get(point(), b"new_p").unwrap().as_deref(), Some(&b"p2"[..]));
        assert_eq!(engine.get(ordered(), b"old_o").unwrap().as_deref(), Some(&b"o2"[..]));
    }
    assert_eq!(std::fs::read(&path).unwrap(), before, "second open+close left db file identical");
}

/// An older build's 2-column statements still work on a new store (leaving `c` NULL), and this
/// engine reads those rows afterwards while still checking checksummed rows.
#[test]
fn old_statements_work_on_new_store_then_reopen() {
    let f = Sqlite::new();
    let path = {
        let engine = f.engine();
        let mut b = engine.batch();
        b.put(point(), b"kept", b"from_new");
        b.put(point(), b"overwritten", b"v1");
        engine.write(b, Commit::Durable).unwrap();
        engine.flush_memtables().unwrap();
        engine.path().to_owned()
    };

    {
        let plain = Connection::open(&path).unwrap();
        assert!(has_c_column(&plain, "cf_point"));
        let got: Vec<u8> = plain
            .query_row("SELECT v FROM cf_point WHERE k = ?1", (&b"kept"[..],), |r| r.get(0))
            .unwrap();
        assert_eq!(got, b"from_new");
        plain
            .execute(
                "INSERT OR REPLACE INTO cf_point (k, v) VALUES (?1, ?2)",
                (&b"from_old"[..], &b"v2"[..]),
            )
            .unwrap();
        plain
            .execute(
                "INSERT OR REPLACE INTO cf_point (k, v) VALUES (?1, ?2)",
                (&b"overwritten"[..], &b"v1_old"[..]),
            )
            .unwrap();
        assert_eq!(stored_c(&plain, "cf_point", b"from_old"), None);
        assert_eq!(stored_c(&plain, "cf_point", b"overwritten"), None);
        assert_eq!(
            stored_c(&plain, "cf_point", b"kept"),
            Some(i64::from(expected_crc("point", b"kept", b"from_new"))),
        );
    }

    let (engine, state) = f.open(&CONTRACT_SCHEMA).unwrap();
    assert_eq!(state, SchemaState::Current);
    assert_eq!(engine.get(point(), b"kept").unwrap().as_deref(), Some(&b"from_new"[..]));
    assert_eq!(engine.get(point(), b"from_old").unwrap().as_deref(), Some(&b"v2"[..]));
    assert_eq!(engine.get(point(), b"overwritten").unwrap().as_deref(), Some(&b"v1_old"[..]));
    let all: Vec<_> = engine.iter_prefix(point(), &[]).map(Result::unwrap).collect();
    assert_eq!(
        all,
        vec![
            (b"from_old".to_vec(), b"v2".to_vec()),
            (b"kept".to_vec(), b"from_new".to_vec()),
            (b"overwritten".to_vec(), b"v1_old".to_vec()),
        ]
    );
}

/// Edge-case rows: empty key, empty value, 1 MiB value, and a batch larger than `PUT_ROWS` (both
/// `put_rows` and single-row `put` statements) all store valid checksums and detect corruption.
#[test]
fn checksum_edge_cases_empty_large_and_multi_row_batch() {
    let f = Sqlite::new();
    let engine = f.engine();
    let big = vec![0xab; 1 << 20];
    let n = PUT_ROWS + 7;
    let mut b = engine.batch();
    b.put(point(), b"", b"empty_key_val");
    b.put(point(), b"empty_val", b"");
    b.put(point(), b"big", &big);
    for i in 0..n {
        b.put(point(), format!("r{i:04}").as_bytes(), format!("v{i:04}").as_bytes());
    }
    b.put(ordered(), b"", b"");
    engine.write(b, Commit::Durable).unwrap();

    assert_eq!(engine.get(point(), b"").unwrap().as_deref(), Some(&b"empty_key_val"[..]));
    assert_eq!(engine.get(point(), b"empty_val").unwrap().as_deref(), Some(&b""[..]));
    assert_eq!(engine.get(point(), b"big").unwrap().as_deref(), Some(big.as_slice()));
    assert_eq!(engine.get(ordered(), b"").unwrap().as_deref(), Some(&b""[..]));
    for i in 0..n {
        let k = format!("r{i:04}");
        let v = format!("v{i:04}");
        assert_eq!(engine.get(point(), k.as_bytes()).unwrap().as_deref(), Some(v.as_bytes()));
    }

    let plain = Connection::open(engine.path()).unwrap();
    assert_eq!(
        stored_c(&plain, "cf_point", b""),
        Some(i64::from(expected_crc("point", b"", b"empty_key_val"))),
    );
    assert_eq!(
        stored_c(&plain, "cf_point", b"empty_val"),
        Some(i64::from(expected_crc("point", b"empty_val", b""))),
    );
    assert_eq!(
        stored_c(&plain, "cf_point", b"big"),
        Some(i64::from(expected_crc("point", b"big", &big))),
    );
    assert_eq!(
        stored_c(&plain, "cf_ordered", b""),
        Some(i64::from(expected_crc("ordered", b"", b""))),
    );
    // Check both a row written by `put_rows` (index 10) and one written by single-row `put` (tail).
    for idx in [10usize, PUT_ROWS + 5] {
        let k = format!("r{idx:04}");
        let v = format!("v{idx:04}");
        assert_eq!(
            stored_c(&plain, "cf_point", k.as_bytes()),
            Some(i64::from(expected_crc("point", k.as_bytes(), v.as_bytes()))),
        );
        flip_stored_c(&plain, "cf_point", k.as_bytes());
        assert_row_corruption(&engine.get(point(), k.as_bytes()).unwrap_err(), "point", k.len());
    }
    let mut big_bad = big;
    big_bad[1 << 19] ^= 0x01;
    plain.execute("UPDATE cf_point SET v = ?1 WHERE k = ?2", (&big_bad, &b"big"[..])).unwrap();
    assert_row_corruption(&engine.get(point(), b"big").unwrap_err(), "point", 3);
    flip_stored_c(&plain, "cf_point", b"");
    assert_row_corruption(&engine.get(point(), b"").unwrap_err(), "point", 0);
    flip_stored_c(&plain, "cf_ordered", b"");
    assert_row_corruption(&engine.get(ordered(), b"").unwrap_err(), "ordered", 0);
}

/// A child process stopped between fork and exec until dropped. It holds a copy of every file
/// descriptor open in this process when it forked, as a child that a host spawns does until it
/// execs.
#[cfg(unix)]
struct HeldChild {
    release: PipeWriter,
    spawner: Option<JoinHandle<io::Result<Child>>>,
}

#[cfg(unix)]
impl HeldChild {
    /// Returns once the child has forked. The spawn waits for the exec, so a thread makes it.
    fn fork() -> Self {
        let (mut ready, mut ready_w) = io::pipe().unwrap();
        let (mut release_r, release) = io::pipe().unwrap();
        let spawner = thread::spawn(move || {
            let mut command = Command::new("true");
            // SAFETY: the closure only writes and reads pipes, which are async-signal-safe calls.
            unsafe {
                command.pre_exec(move || {
                    ready_w.write_all(&[1])?;
                    release_r.read_exact(&mut [0])
                });
            }
            command.spawn()
        });
        let child = Self {
            release,
            spawner: Some(spawner),
        };
        ready.read_exact(&mut [0]).unwrap();
        child
    }
}

#[cfg(unix)]
impl Drop for HeldChild {
    /// Lets the child exec and exit, and reaps it.
    fn drop(&mut self) {
        let _ = self.release.write_all(&[1]);
        if let Some(Ok(Ok(mut child))) = self.spawner.take().map(JoinHandle::join) {
            let _ = child.wait();
        }
    }
}
