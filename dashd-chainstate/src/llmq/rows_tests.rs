// The section tests' gates use raw channels and threads; LO-9's ban is for the crate's own wait
// paths.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use dashd_store::{Commit, KvBatch, KvRead};

use super::*;
use crate::chain::{AbortSink as _, RecordingAbort};
use crate::evo::{codec, testkit};
use crate::llmq::members::UncachedRows;
use crate::llmq::shadow::ShadowRows;
use dash_evo::llmq::SnapshotRows as _;

/// A row store that counts its reads and writes, and fails them on demand.
#[derive(Default)]
struct Counting {
    rows: Mutex<BTreeMap<SnapshotKey, QuorumSnapshot>>,
    reads: AtomicUsize,
    writes: AtomicUsize,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    /// Where a failed write is reported as it fails, as the node's rows report theirs
    /// (`write_failed`): the `Fatal` is reported already ([`SnapshotStore`]'s contract).
    sink: RecordingAbort,
}

impl SnapshotStore for Counting {
    fn read_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
    ) -> Result<Option<QuorumSnapshot>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(StoreError::Read {
                what: "planted read fault".into(),
            });
        }
        Ok(self.rows.lock().get(&key(llmq_type, cycle_base)).cloned())
    }

    fn write_snapshot(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.fail_writes.load(Ordering::SeqCst) {
            self.sink.abort_node("planted write fault", None);
            return Err(Fatal::reported("planted write fault"));
        }
        self.rows.lock().insert(key(llmq_type, cycle_base), snapshot.clone());
        Ok(())
    }

    /// As the node's rows, an undo's failed write is unreported (OD-CP-18).
    fn write_snapshot_on_undo(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal> {
        if self.fail_writes.load(Ordering::SeqCst) {
            self.writes.fetch_add(1, Ordering::SeqCst);
            return Err(Fatal::new("planted write fault"));
        }
        self.write_snapshot(llmq_type, cycle_base, snapshot)
    }
}

const T: LlmqType = LlmqType::LlmqTestDip0024;
const OTHER: LlmqType = LlmqType::LlmqTest;

fn hash(n: u32) -> BlockHash {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    BlockHash::from(bytes)
}

fn snapshot(mode: i32) -> QuorumSnapshot {
    QuorumSnapshot {
        active_quorum_members: vec![true, false, true],
        skip_list_mode: mode,
        skip_list: vec![2, 5],
    }
}

fn rows() -> (Arc<Counting>, Arc<EffectLedger>, RuntimeRows) {
    let store = Arc::new(Counting::default());
    let ledger = Arc::new(EffectLedger::default());
    let rows = RuntimeRows::new(store.clone(), ledger.clone());
    (store, ledger, rows)
}

/// `GetSnapshotForBlock`: a cold read goes to disk and inserts the row; a warm one does not read
/// the disk again. An absent row is no answer, and nothing is inserted for it.
#[test]
fn a_cold_read_inserts_and_a_warm_read_stays_off_the_disk() {
    let (store, _, rows) = rows();
    store.rows.lock().insert(key(T, &hash(1)), snapshot(0));
    assert_eq!(rows.peek(T, &hash(1)), None);
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(0)));
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);

    assert_eq!(rows.snapshot_for_block(T, &hash(2)).unwrap(), None);
    assert_eq!(rows.snapshot_for_block(T, &hash(2)).unwrap(), None);
    assert_eq!(store.reads.load(Ordering::SeqCst), 3);
}

/// `StoreSnapshotForBlock`: the write reaches the disk and the cache together; an overwrite
/// replaces both. Each write records one presumed effect.
#[test]
fn a_write_reaches_disk_and_cache_and_records_once() {
    let (store, ledger, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    assert_eq!(store.rows.lock().get(&key(T, &hash(1))), Some(&snapshot(0)));
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(0)));
    assert_eq!(ledger.current(), 1);
    rows.write(T, &hash(1), &snapshot(1)).unwrap();
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(1)));
    assert_eq!(store.rows.lock().get(&key(T, &hash(1))), Some(&snapshot(1)));
    assert_eq!((store.reads.load(Ordering::SeqCst), ledger.current()), (0, 2));
}

/// The LLMQ type is part of the key, on disk and in the cache.
#[test]
fn the_type_is_part_of_the_key() {
    let (store, _, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    assert_eq!(rows.peek(OTHER, &hash(1)), None);
    assert_eq!(rows.snapshot_for_block(OTHER, &hash(1)).unwrap(), None);
    rows.write(OTHER, &hash(1), &snapshot(1)).unwrap();
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(rows.snapshot_for_block(OTHER, &hash(1)).unwrap(), Some(snapshot(1)));
    assert_eq!(store.rows.lock().len(), 2);
}

/// The cache is Core's LRU of 32: past 64 entries the 32 most recently stamped stay; a row that
/// left the cache is read from disk again.
#[test]
fn the_cache_keeps_the_newest_thirty_two_past_sixty_four() {
    let (store, _, rows) = rows();
    let n = u32::try_from(2 * SNAPSHOT_CACHE_SIZE).unwrap();
    for i in 0..n {
        rows.write(T, &hash(i), &snapshot(0)).unwrap();
    }
    assert!((0..n).all(|i| rows.peek(T, &hash(i)).is_some()));
    rows.write(T, &hash(n), &snapshot(0)).unwrap();
    let kept: Vec<u32> = (0..=n).filter(|i| rows.peek(T, &hash(*i)).is_some()).collect();
    assert_eq!(kept, (n + 1 - 32..=n).collect::<Vec<_>>());
    assert_eq!(rows.snapshot_for_block(T, &hash(0)).unwrap(), Some(snapshot(0)));
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);
}

/// A failed write leaves the cache as it was and records nothing, so the next read still answers
/// the old row (M18a's kill: an insert ahead of the write would answer the new one).
#[test]
fn a_failed_write_leaves_the_cache_and_the_ledger() {
    let (store, ledger, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    store.fail_writes.store(true, Ordering::SeqCst);
    let f = rows.write(T, &hash(1), &snapshot(1)).expect_err("the write fails");
    assert!(f.reported_by_v(true).is_none(), "the store reported it");
    assert_eq!(store.sink.messages(), ["planted write fault"], "once");
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(0)));
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(ledger.current(), 1);
    // A write that fails on a cold key inserts nothing either.
    assert!(rows.write(T, &hash(2), &snapshot(1)).is_err());
    assert_eq!(rows.peek(T, &hash(2)), None);
    assert_eq!(store.sink.messages().len(), 2, "each failed write once");
    // An undo's failed write is the disconnect's to report (OD-CP-18), and leaves the cache and
    // the ledger as well.
    let f = rows.write_on_undo(T, &hash(1), &snapshot(2)).expect_err("the write fails");
    assert!(f.reported_by_v(false).is_some(), "unreported");
    assert_eq!(store.sink.messages().len(), 2, "the store reported it");
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(0)));
    assert_eq!(ledger.current(), 1);
}

/// A failed read is the read's fault and inserts nothing.
#[test]
fn a_failed_read_inserts_nothing() {
    let (store, _, rows) = rows();
    store.rows.lock().insert(key(T, &hash(1)), snapshot(0));
    store.fail_reads.store(true, Ordering::SeqCst);
    assert!(rows.snapshot_for_block(T, &hash(1)).is_err());
    assert_eq!(rows.peek(T, &hash(1)), None);
}

/// Over the evo store: the row goes to `llmq_snapshot` with Core's encoding, and a fresh runtime
/// (a cold cache, as after a restart) reads it back from there.
#[test]
fn the_evo_store_keeps_the_row_across_a_cold_cache() {
    let store = Arc::new(testkit::memory_store());
    let ledger = Arc::new(EffectLedger::default());
    let rows = RuntimeRows::new(store.clone(), ledger.clone());
    assert_eq!(rows.snapshot_for_block(T, &hash(7)).unwrap(), None);
    rows.write(T, &hash(7), &snapshot(3)).unwrap();
    let raw = store
        .db()
        .get(codec::cf("llmq_snapshot"), &codec::quorum_snapshot_key(T, &hash(7)))
        .unwrap()
        .expect("written");
    assert_eq!(raw, codec::encode_quorum_snapshot(&snapshot(3)));
    let cold = RuntimeRows::new(store, ledger);
    assert_eq!(cold.peek(T, &hash(7)), None);
    assert_eq!(cold.snapshot_for_block(T, &hash(7)).unwrap(), Some(snapshot(3)));
    assert_eq!(cold.peek(T, &hash(7)), Some(snapshot(3)));
}

/// A stored row that does not decode reads as absent and is not cached, as `CDBWrapper::Read`
/// answers false when deserialization throws; the next write replaces it.
#[test]
fn an_undecodable_row_reads_as_absent() {
    let store = Arc::new(testkit::memory_store());
    let rows = RuntimeRows::new(store.clone(), Arc::new(EffectLedger::default()));
    let mut b = store.db().batch();
    b.put(codec::cf("llmq_snapshot"), &codec::quorum_snapshot_key(T, &hash(7)), &[1, 2]);
    store.db().write(b, Commit::Buffered).unwrap();
    assert_eq!(rows.snapshot_for_block(T, &hash(7)).unwrap(), None);
    assert_eq!(rows.peek(T, &hash(7)), None);
    rows.write(T, &hash(7), &snapshot(3)).unwrap();
    let cold = RuntimeRows::new(store, Arc::new(EffectLedger::default()));
    assert_eq!(cold.snapshot_for_block(T, &hash(7)).unwrap(), Some(snapshot(3)));
}

/// The two sections are one lock: a write that starts while a getter holds the section (after its
/// disk read, before its insert) waits before its raw write, so the getter's stale row is
/// replaced, not left behind (EV addendum §2.6 rev6, O1).
#[test]
fn a_write_waits_for_a_getter_inside_its_section() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let (store, _, rows) = rows();
    let rows = Arc::new(rows);
    store.rows.lock().insert(key(T, &hash(1)), snapshot(0));
    let (paused_tx, paused) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel::<()>();
    let resume_rx = Mutex::new(resume_rx);
    *rows.hooks.after_read.lock() = Some(Box::new(move || {
        paused_tx.send(()).unwrap();
        resume_rx.lock().recv().unwrap();
    }));
    let getter = {
        let rows = rows.clone();
        std::thread::spawn(move || rows.snapshot_for_block(T, &hash(1)).unwrap())
    };
    paused.recv_timeout(Duration::from_secs(60)).expect("the getter read the disk");
    let writer = {
        let rows = rows.clone();
        std::thread::spawn(move || rows.write(T, &hash(1), &snapshot(1)).unwrap())
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while rows.hooks.section_waiters.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the writer never waited on the section");
        std::thread::yield_now();
    }
    // Waiting, and not yet at the disk (M18b's kill).
    assert_eq!(store.writes.load(Ordering::SeqCst), 0);
    resume.send(()).unwrap();
    assert_eq!(getter.join().unwrap(), Some(snapshot(0)));
    writer.join().unwrap();
    assert_eq!(store.rows.lock().get(&key(T, &hash(1))), Some(&snapshot(1)));
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(1)));
    assert_eq!(rows.snapshot_for_block(T, &hash(1)).unwrap(), Some(snapshot(1)));
}

/// The negative control: a getter that drops the section around its read lets the write finish
/// during the pause, then inserts the row it read over the one written (M17's shape).
#[test]
fn an_unlocked_getter_leaves_a_stale_row_cached() {
    use std::sync::mpsc;
    use std::time::Duration;

    let (store, _, rows) = rows();
    let rows = Arc::new(rows);
    store.rows.lock().insert(key(T, &hash(1)), snapshot(0));
    rows.hooks.unlocked_read.store(true, Ordering::SeqCst);
    let (paused_tx, paused) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel::<()>();
    let resume_rx = Mutex::new(resume_rx);
    *rows.hooks.after_read.lock() = Some(Box::new(move || {
        paused_tx.send(()).unwrap();
        resume_rx.lock().recv().unwrap();
    }));
    let getter = {
        let rows = rows.clone();
        std::thread::spawn(move || rows.snapshot_for_block(T, &hash(1)).unwrap())
    };
    paused.recv_timeout(Duration::from_secs(60)).expect("the getter read the disk");
    rows.write(T, &hash(1), &snapshot(1)).unwrap();
    resume.send(()).unwrap();
    assert_eq!(getter.join().unwrap(), Some(snapshot(0)));
    assert_eq!(store.rows.lock().get(&key(T, &hash(1))), Some(&snapshot(1)));
    assert_eq!(rows.peek(T, &hash(1)), Some(snapshot(0)));
}

/// MN0-3 C0: an uncached reader's reads leave the rows' cache as it was. A warm row answers
/// unstamped, a disk row answers uninserted; `snapshot_for_block` would restamp the one and
/// insert the other.
#[test]
fn an_uncached_read_leaves_the_cache_as_it_was() {
    let (store, ledger, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    rows.write(T, &hash(2), &snapshot(1)).unwrap();
    store.rows.lock().insert(key(T, &hash(3)), snapshot(2));
    let before = rows.cache_state();
    let reader = UncachedRows::new(&rows);
    let read = &reader;
    assert_eq!(read.get(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(read.get(T, &hash(3)).unwrap(), Some(snapshot(2)));
    assert_eq!(read.get(T, &hash(4)).unwrap(), None);
    drop(reader);
    assert_eq!(rows.cache_state(), before);
    assert_eq!((store.writes.load(Ordering::SeqCst), ledger.current()), (2, 2));
}

/// MN0-3 C0 (OD-CP-127 (d)): an uncached read answers as `snapshot_for_block` does, for a cached
/// row, a disk row, an absent one and one of another type.
#[test]
fn an_uncached_read_answers_as_snapshot_for_block() {
    let (store, _, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    store.rows.lock().insert(key(T, &hash(2)), snapshot(1));
    store.rows.lock().insert(key(LlmqType::LlmqTest, &hash(1)), snapshot(2));
    let keys = [(T, hash(1)), (T, hash(2)), (T, hash(3)), (LlmqType::LlmqTest, hash(1))];
    let reader = UncachedRows::new(&rows);
    for (t, h) in &keys {
        let read = &reader;
        assert_eq!(read.get(*t, h).unwrap(), rows.snapshot_for_block(*t, h).unwrap(), "{t:?}");
    }
}

/// MN0-3 C0: a reader's store lands in its memo only: it reads back, reaches neither the disk
/// nor the cache, and records nothing; the memo goes with the reader.
#[test]
fn an_uncached_store_reads_back_and_writes_nothing() {
    let (store, ledger, rows) = rows();
    let reader = UncachedRows::new(&rows);
    let mut write = &reader;
    write.store(T, &hash(1), &snapshot(0)).unwrap();
    let read = &reader;
    assert_eq!(read.get(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(store.rows.lock().get(&key(T, &hash(1))), None);
    assert_eq!(rows.peek(T, &hash(1)), None);
    assert_eq!(
        (store.reads.load(Ordering::SeqCst), store.writes.load(Ordering::SeqCst), ledger.current()),
        (0, 0, 0)
    );
    drop(reader);
    assert_eq!((&UncachedRows::new(&rows)).get(T, &hash(1)).unwrap(), None);
}

/// MN0-3 C0 (OD-CP-127 (b)): one answer per key per reader: a key is read once, and a row
/// written after that read is not seen by the same reader.
#[test]
fn an_uncached_reader_reads_each_key_once() {
    let (store, _, rows) = rows();
    let reader = UncachedRows::new(&rows);
    let read = &reader;
    assert_eq!(read.get(T, &hash(1)).unwrap(), None);
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    assert_eq!(read.get(T, &hash(1)).unwrap(), None);
    assert_eq!(store.reads.load(Ordering::SeqCst), 1);
    assert_eq!((&UncachedRows::new(&rows)).get(T, &hash(1)).unwrap(), Some(snapshot(0)));
}

/// MN0-3 C0: an uncached read's fault is the read's, and nothing is kept for the key.
#[test]
fn a_failed_uncached_read_keeps_nothing() {
    let (store, _, rows) = rows();
    store.rows.lock().insert(key(T, &hash(1)), snapshot(0));
    store.fail_reads.store(true, Ordering::SeqCst);
    let reader = UncachedRows::new(&rows);
    let read = &reader;
    assert!(read.get(T, &hash(1)).is_err());
    store.fail_reads.store(false, Ordering::SeqCst);
    assert_eq!(read.get(T, &hash(1)).unwrap(), Some(snapshot(0)));
    assert_eq!(rows.peek(T, &hash(1)), None);
}

/// EV addendum §4.3: an observer reads its own store, then the disk row past the cache, even one
/// the cache holds; its store reaches neither the disk nor the cache and records nothing, and
/// goes with it. A read fault is an error.
#[test]
fn shadow_rows_read_the_disk_and_keep_their_stores() {
    let (store, ledger, rows) = rows();
    rows.write(T, &hash(1), &snapshot(0)).unwrap();
    store.rows.lock().insert(key(T, &hash(1)), snapshot(1));
    store.rows.lock().insert(key(T, &hash(2)), snapshot(2));
    let state = || {
        let disk = store.rows.lock().clone();
        (rows.cache_state(), disk, store.writes.load(Ordering::SeqCst), ledger.current())
    };
    let before = state();
    let mut shadow = ShadowRows::new(&rows);
    assert_eq!(shadow.get(T, &hash(1)).unwrap(), Some(snapshot(1)), "the disk's, not the cache's");
    assert_eq!(shadow.get(T, &hash(2)).unwrap(), Some(snapshot(2)));
    assert_eq!(shadow.get(T, &hash(3)).unwrap(), None);
    for mode in [3, 4] {
        shadow.store(T, &hash(2), &snapshot(mode)).unwrap();
        assert_eq!(shadow.get(T, &hash(2)).unwrap(), Some(snapshot(mode)), "its own store");
    }
    assert_eq!(shadow.get(OTHER, &hash(2)).unwrap(), None, "another type's");
    assert_eq!(state(), before);
    assert_eq!(ShadowRows::new(&rows).get(T, &hash(2)).unwrap(), Some(snapshot(2)));
    store.fail_reads.store(true, Ordering::SeqCst);
    assert!(matches!(shadow.get(T, &hash(1)), Err(StoreError::Read { .. })));
    assert_eq!(shadow.get(T, &hash(2)).unwrap(), Some(snapshot(4)), "no disk read");
}
