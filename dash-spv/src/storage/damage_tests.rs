//! A row SQLite holds damaged stops the client at most once (D52): the next open clears the
//! storage, whichever table the row is in.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use dash_chain::HeaderStore as _;
use dash_kv::{Cf, Commit, ErrorKind, KvBatch, KvEngine, KvRead, SCHEMA_KEY};
use dash_kv_sqlite::{SqliteConfig, SqliteEngine, FILE};
use dash_p2p::NetBlob;
use tempfile::TempDir;
use tokio::sync::oneshot;

use super::block_headers::mark_refused;
use super::handle::SpvStoreInner;
use super::integrity_tests::{assert_clean, chain, config, version};
use super::migrator::STORE_DIR;
use super::store::hdr::SEGMENT;
use super::store::lazy::SqliteOpener;
use super::store::net::NetWrite;
use super::store::schema::*;
use super::store::{self, Layout, Point, Store, Subscriber};
use super::*;
use crate::client::chain::SpvChainStore;

const PEERS: Cf = Cf::new(16);
const BANS: Cf = Cf::new(17);
/// Longer than any wait of a test; reached only when what it waits for never comes.
const LIMIT: Duration = Duration::from_secs(60);

/// A store with rows in every table the tests damage: heights 0 to 7, where 6 and 7 were
/// overwritten twice.
async fn populate(path: &Path) {
    let mut storage = DiskStorageManager::new(&config(path)).await.unwrap();
    let headers = chain();
    storage.store_headers(&headers).await.unwrap();
    for nonce in 1..=2 {
        let fork: Vec<HashedBlockHeader> = headers[6..]
            .iter()
            .map(|h| {
                let mut header = *h.header();
                header.nonce ^= nonce;
                HashedBlockHeader::from(header)
            })
            .collect();
        storage.store_headers_at_height(&fork, 6).await.unwrap();
    }
    let write = |s: &SpvStoreInner| {
        for sub in Subscriber::ALL {
            let rows: Vec<[u8; 32]> = (0..8).map(|h| [0x40 + 0x10 * sub as u8 + h; 32]).collect();
            let rows: Vec<&[u8]> = rows.iter().map(|r| &r[..]).collect();
            s.put_sub(sub, 0, &rows)?;
        }
        s.commit_net(&NetWrite::Save(NetBlob::Peers, Arc::from(&b"the peers' image"[..])))?;
        s.commit_net(&NetWrite::Save(NetBlob::Bans, Arc::from(&b"the bans' image"[..])))
    };
    storage.store().run(write).await.unwrap();
    storage.try_stop().await.unwrap();
}

/// The part of a stored row a test damages.
#[derive(Clone, Copy, Debug)]
pub(crate) enum At {
    /// Its key's last byte.
    Key,
    /// Its value's last byte.
    Value,
    /// Its checksum's first byte, which follows the value.
    Checksum,
}

/// [`damage_at`] in the row's value.
fn damage_row(storage: &Path, cf: Cf, pick: impl Fn(usize, &[u8]) -> bool) -> Vec<u8> {
    damage_at(storage, cf, At::Value, pick)
}

/// Flips a bit `at` `cf`'s first row `pick` takes, in the database file of the closed store.
/// Returns the file as it was.
pub(crate) fn damage_at(
    storage: &Path,
    cf: Cf,
    at: At,
    pick: impl Fn(usize, &[u8]) -> bool,
) -> Vec<u8> {
    let dir = storage.join(STORE_DIR);
    let (row, byte) = {
        let (engine, _) = SqliteEngine::open(&dir, &SPV_SCHEMA, &SqliteConfig::default()).unwrap();
        engine.flush_memtables().unwrap();
        let rows: Vec<_> = engine.iter_prefix(cf, &[]).map(Result::unwrap).collect();
        let (_, (k, v)) = rows.into_iter().enumerate().find(|(i, (k, _))| pick(*i, k)).unwrap();
        let byte = match at {
            At::Key => k.len() - 1,
            At::Value => k.len() + v.len() - 1,
            At::Checksum => k.len() + v.len(),
        };
        ([k, v].concat(), byte)
    };
    let file = dir.join(FILE);
    let sound = std::fs::read(&file).unwrap();
    let mut bytes = sound.clone();
    let hits: Vec<usize> =
        (0..=sound.len() - row.len()).filter(|&at| sound[at..].starts_with(&row)).collect();
    assert!(!hits.is_empty(), "the row is in the file");
    for at in hits {
        bytes[at + byte] ^= 1;
    }
    std::fs::write(&file, bytes).unwrap();
    sound
}

type StoreRead = fn(&SpvStoreInner) -> store::Result<()>;

/// One run of the client: the open, `read`, and the stop.
async fn start(path: &Path, read: StoreRead) -> StorageResult<()> {
    let mut storage = DiskStorageManager::new(&config(path)).await?;
    let done = storage.store().run(read).await;
    storage.try_stop().await?;
    done
}

fn filter(s: &SpvStoreInner) -> store::Result<()> {
    s.sub_get(Subscriber::Filters, 4).map(drop)
}

/// A populated store whose filter at height 4 is damaged, open.
async fn damaged_filter(path: &Path) -> DiskStorageManager {
    populate(path).await;
    damage_row(path, CFILTER, |i, _| i == 4);
    DiskStorageManager::new(&config(path)).await.unwrap()
}

async fn assert_recovers(cf: Cf, pick: fn(usize, &[u8]) -> bool, read: StoreRead, at_open: bool) {
    assert_recovers_at(At::Value, cf, pick, read, at_open).await;
}

async fn assert_recovers_at(
    at: At,
    cf: Cf,
    pick: fn(usize, &[u8]) -> bool,
    read: StoreRead,
    at_open: bool,
) {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path();
    populate(path).await;
    damage_at(path, cf, at, pick);
    let name = SPV_SCHEMA.cfs[cf.index()].name;

    let first = start(path, read).await;
    if at_open {
        assert!(first.is_ok(), "{name}: {first:?}");
        assert_clean(&version(path), 1);
    } else {
        assert!(matches!(first, Err(StorageError::Corruption(_))), "{name}: {first:?}");
        assert_eq!(version(path)["mismatch"], 0, "{name}");
    }

    start(path, read).await.unwrap_or_else(|e| panic!("{name}: the second start: {e}"));
    assert_clean(&version(path), 1);
    populate(path).await;
    start(path, read).await.unwrap_or_else(|e| panic!("{name}: a later start: {e}"));
    assert_clean(&version(path), 1);
    let storage = DiskStorageManager::new(&config(path)).await.unwrap();
    assert_eq!(storage.get_tip_height().await, Some(7), "{name}: cleared once only");
}

#[tokio::test]
async fn a_damaged_schema_record_clears_at_open() {
    assert_recovers(META, |_, k| k == SCHEMA_KEY, |_| Ok(()), true).await;
}

#[tokio::test]
async fn a_schema_record_under_a_damaged_key_clears_at_open() {
    assert_recovers_at(At::Key, META, |_, k| k == SCHEMA_KEY, |_| Ok(()), true).await;
}

#[tokio::test]
async fn a_damaged_header_row_clears_at_open() {
    assert_recovers(HDR, |i, _| i == 1, |_| Ok(()), true).await;
}

#[tokio::test]
async fn a_damaged_locator_clears_at_open() {
    assert_recovers(LOCATORS, |i, _| i == 0, |_| Ok(()), true).await;
}

#[tokio::test]
async fn a_damaged_first_filter_header_clears_at_open() {
    assert_recovers(CFHDR, |i, _| i == 0, |_| Ok(()), true).await;
}

#[tokio::test]
async fn a_damaged_filter_header_clears_at_the_next_open() {
    let read: StoreRead = |s| match s.view().sub(Subscriber::FilterHeaders).hi {
        Some(hi) => s.sub_range(Subscriber::FilterHeaders, 0..hi + 1).map(drop),
        None => Ok(()),
    };
    assert_recovers(CFHDR, |i, _| i == 4, read, false).await;
}

#[tokio::test]
async fn a_damaged_filter_clears_at_the_next_open() {
    assert_recovers(CFILTER, |i, _| i == 4, filter, false).await;
}

#[tokio::test]
async fn a_damaged_block_clears_at_the_next_open() {
    let read: StoreRead = |s| s.sub_get(Subscriber::Blocks, 4).map(drop);
    assert_recovers(BLOCKS, |i, _| i == 4, read, false).await;
}

#[tokio::test]
async fn damaged_peers_clear_at_the_next_open() {
    let read: StoreRead = |s| s.net_read(NetBlob::Peers, false).map(drop);
    assert_recovers(PEERS, |_, _| true, read, false).await;
}

#[tokio::test]
async fn damaged_bans_clear_at_the_next_open() {
    let read: StoreRead = |s| s.net_read(NetBlob::Bans, false).map(drop);
    assert_recovers(BANS, |_, _| true, read, false).await;
}

/// Record 8 at height 6: an off-chain record no open reads by height.
fn off_chain(_: usize, k: &[u8]) -> bool {
    k == [0, 0, 0, 6, 0, 0, 0, 8]
}

#[tokio::test]
async fn a_row_refused_to_a_jobs_scan_clears_at_the_next_open() {
    let read: StoreRead =
        |s| s.from_height(0).map(drop).map_err(|e| store::Error::Corrupt(e.to_string()));
    assert_recovers(HDR_H, off_chain, read, false).await;
}

/// The store in `path` with one read connection, as on a phone.
fn one_reader(path: &Path) -> SpvStoreInner {
    let mut opener = SqliteOpener::new(&path.join(STORE_DIR));
    opener.config.readers = 1;
    Store::open(Layout {
        storage: path.to_path_buf(),
        opener: Box::new(opener),
        io: Arc::default(),
        per: SEGMENT,
    })
    .unwrap()
}

#[tokio::test]
async fn a_refused_scan_marks_with_one_read_connection() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    damage_row(tmp.path(), HDR_H, off_chain);
    let read = SpvChainStore(Arc::new(one_reader(tmp.path()))).from_height(0);
    assert!(matches!(read, Err(dash_chain::StoreError::Corrupt(_))), "{read:?}");
    assert_eq!(version(tmp.path())["mismatch"], 0);
}

/// The chain's reads mark at once, in or out of a job, and re-hash no header for it.
#[tokio::test]
async fn a_chain_read_refused_by_a_scan_marks_without_a_rescan() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    damage_row(tmp.path(), HDR_H, off_chain);
    let storage = DiskStorageManager::new(&config(tmp.path())).await.unwrap();
    let chain = SpvChainStore(storage.store().clone());
    let read = tokio::task::spawn_blocking(move || chain.from_height(0)).await.unwrap();
    assert!(matches!(read, Err(dash_chain::StoreError::Corrupt(_))), "{read:?}");
    assert_eq!(version(tmp.path())["mismatch"], 0);
    assert_eq!(storage.store().store().integrity.scans.load(Ordering::Relaxed), 0);
}

/// Only damage found again marks: no other failure does, and no refusal the second read does not
/// repeat.
#[tokio::test]
async fn other_read_failures_do_not_mark() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    let storage = DiskStorageManager::new(&config(tmp.path())).await.unwrap();
    for kind in [ErrorKind::Io, ErrorKind::NoSpace, ErrorKind::Other, ErrorKind::Corruption] {
        storage.store().store().fail_next_read(kind);
        let read = storage.store().run(filter).await;
        match kind {
            ErrorKind::Corruption => {
                assert!(matches!(read, Err(StorageError::Corruption(_))), "{read:?}")
            }
            _ => assert!(matches!(read, Err(StorageError::Io(_))), "{kind:?}: {read:?}"),
        }
        assert_clean(&version(tmp.path()), 0);
    }
    storage.store().run(filter).await.unwrap();
}

/// The confirming read is of the file, not of the page the refused read left in a cache.
#[tokio::test]
async fn damage_the_file_no_longer_has_does_not_mark() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    let sound = damage_row(tmp.path(), CFILTER, |i, _| i == 4);
    let storage = DiskStorageManager::new(&config(tmp.path())).await.unwrap();
    let file = tmp.path().join(STORE_DIR).join(FILE);
    let read = storage
        .store()
        .run(move |s| {
            let read = filter(s);
            assert!(filter(s).is_err(), "the page is cached or read again, damaged");
            std::fs::write(&file, sound)?;
            read
        })
        .await;
    assert!(matches!(read, Err(StorageError::Corruption(_))), "{read:?}");
    assert_clean(&version(tmp.path()), 0);
}

/// Nor is it of a cache another reader held while the caches were dropped.
#[tokio::test]
async fn damage_in_a_busy_readers_cache_does_not_mark() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    let sound = damage_row(tmp.path(), CFILTER, |i, _| i == 4);
    let s = one_reader(tmp.path());
    assert!(filter(&s).unwrap_err().is_damage());
    let (held_tx, held) = mpsc::channel();
    let (release, released) = mpsc::channel();
    std::thread::scope(|t| {
        let rows = s.mn_read();
        t.spawn(move || {
            let scan = rows.iter_prefix(CFILTER, &[]);
            held_tx.send(()).unwrap();
            let _ = released.recv_timeout(LIMIT);
            drop(scan);
        });
        held.recv().unwrap();
        std::fs::write(tmp.path().join(STORE_DIR).join(FILE), sound).unwrap();
        s.interleave(Point::ReadAgain, move |_| release.send(()).unwrap());
        assert!(!mark_refused(&s));
    });
    assert_clean(&version(tmp.path()), 0);
    filter(&s).unwrap();
}

#[tokio::test]
async fn concurrent_refusals_write_one_mark() {
    let tmp = TempDir::new().unwrap();
    let storage = damaged_filter(tmp.path()).await;
    let reads: Vec<_> = (0..8)
        .map(|_| {
            let store = storage.store().clone();
            tokio::spawn(async move { store.run(filter).await })
        })
        .collect();
    for read in reads {
        assert!(matches!(read.await.unwrap(), Err(StorageError::Corruption(_))));
    }
    assert_eq!(version(tmp.path())["mismatch"], 0);
    assert_eq!(storage.store().store().integrity.writes.load(Ordering::Relaxed), 1);
}

/// A job that reads the damaged filter and then waits; its first value tells it has read.
fn held_read(
    store: &SpvStore,
) -> (oneshot::Receiver<()>, mpsc::Sender<()>, tokio::task::JoinHandle<StorageResult<()>>) {
    let (read_tx, read_rx) = oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let store = store.clone();
    let job = tokio::spawn(async move {
        store
            .run(move |s| {
                let read = filter(s);
                let _ = read_tx.send(());
                let _ = release_rx.recv();
                read
            })
            .await
    });
    (read_rx, release_tx, job)
}

#[tokio::test]
async fn a_stop_waits_for_the_mark() {
    let tmp = TempDir::new().unwrap();
    let mut storage = damaged_filter(tmp.path()).await;
    let store = storage.store().clone();
    let (read, release, job) = held_read(&store);
    read.await.unwrap();
    let stop = tokio::spawn(async move { storage.try_stop().await });
    store.wait_closed().await;
    assert_clean(&version(tmp.path()), 0);
    release.send(()).unwrap();
    stop.await.unwrap().unwrap();
    assert_eq!(version(tmp.path())["mismatch"], 0, "marked when the stop returned");
    assert!(matches!(job.await.unwrap(), Err(StorageError::Corruption(_))));
}

/// A job judges only its own refusals: another's may still be handled by who made the read.
#[tokio::test]
async fn another_jobs_end_does_not_judge_a_refusal() {
    let tmp = TempDir::new().unwrap();
    let storage = damaged_filter(tmp.path()).await;
    let (read, release, job) = held_read(storage.store());
    read.await.unwrap();
    storage.store().run(|_| Ok(())).await.unwrap();
    assert_clean(&version(tmp.path()), 0);
    release.send(()).unwrap();
    assert!(matches!(job.await.unwrap(), Err(StorageError::Corruption(_))));
    assert_eq!(version(tmp.path())["mismatch"], 0);
}

/// A clear does not wait for a confirming read, which then marks nothing.
#[tokio::test]
async fn a_clear_during_the_confirming_read_leaves_no_mark() {
    let tmp = TempDir::new().unwrap();
    let mut storage = damaged_filter(tmp.path()).await;
    let store = storage.store().clone();
    let (confirming_tx, confirming) = oneshot::channel();
    let (release, released) = mpsc::channel::<()>();
    store.store().interleave(Point::ReadAgain, move |_| {
        let _ = confirming_tx.send(());
        let _ = released.recv();
    });
    let job = tokio::spawn({
        let store = store.clone();
        async move { store.run(filter).await }
    });
    tokio::time::timeout(LIMIT, confirming).await.expect("the job confirms").unwrap();
    let cleared = tokio::time::timeout(LIMIT, storage.clear()).await;
    cleared.expect("the clear does not wait").unwrap();
    store.store().fail_next_read(ErrorKind::Corruption);
    release.send(()).unwrap();
    assert!(matches!(job.await.unwrap(), Err(StorageError::Corruption(_))));
    assert_clean(&version(tmp.path()), 1);
    assert_eq!(store.store().integrity.writes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_refusal_before_a_clear_does_not_mark_after_it() {
    let tmp = TempDir::new().unwrap();
    let mut storage = damaged_filter(tmp.path()).await;
    let store = storage.store().clone();
    let (read, release, job) = held_read(&store);
    read.await.unwrap();
    storage.clear().await.unwrap();
    // A second read would find damage in the new generation: the mark is only for the one read.
    store.store().fail_next_read(ErrorKind::Corruption);
    release.send(()).unwrap();
    assert!(matches!(job.await.unwrap(), Err(StorageError::Corruption(_))));
    assert_clean(&version(tmp.path()), 1);
    assert_eq!(store.store().integrity.writes.load(Ordering::Relaxed), 0);
}

/// A mark that cannot be written leaves the store as it was: the next start fails as loudly, and
/// marks.
#[tokio::test]
async fn an_unwritten_mark_fails_the_next_start_too() {
    let tmp = TempDir::new().unwrap();
    let mut storage = damaged_filter(tmp.path()).await;
    storage.store().store().integrity.fail_mark.store(true, Ordering::Relaxed);
    assert!(matches!(storage.store().run(filter).await, Err(StorageError::Corruption(_))));
    storage.try_stop().await.unwrap();
    drop(storage);
    assert_clean(&version(tmp.path()), 0);
    assert!(matches!(start(tmp.path(), filter).await, Err(StorageError::Corruption(_))));
    assert_eq!(version(tmp.path())["mismatch"], 0);
    start(tmp.path(), filter).await.unwrap();
    assert_clean(&version(tmp.path()), 1);
}

/// The clear a mark asked for, cut off after its intent and part of its deletions.
#[tokio::test]
async fn an_interrupted_clear_of_a_damaged_store_finishes() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    damage_row(tmp.path(), CFILTER, |i, _| i == 4);
    start(tmp.path(), filter).await.unwrap_err();
    assert_eq!(version(tmp.path())["mismatch"], 0);
    migrator::write_clearing_sync(tmp.path()).unwrap();
    std::fs::remove_file(tmp.path().join(STORE_DIR).join(FILE)).unwrap();
    start(tmp.path(), filter).await.unwrap();
    assert_clean(&version(tmp.path()), 1);
}

#[tokio::test]
async fn an_io_error_at_open_clears_nothing() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    let before = io::files_of(tmp.path());
    let file = tmp.path().join(STORE_DIR).join(FILE);
    let aside = tmp.path().join(STORE_DIR).join("aside");
    std::fs::rename(&file, &aside).unwrap();
    std::fs::create_dir(&file).unwrap();
    let opened = DiskStorageManager::new(&config(tmp.path())).await.map(drop);
    assert!(matches!(opened, Err(StorageError::Io(_))), "{opened:?}");
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    assert_eq!(io::files_of(tmp.path()), before);
    start(tmp.path(), filter).await.unwrap();
    assert_clean(&version(tmp.path()), 0);
}

#[tokio::test]
async fn a_newer_schema_clears_nothing() {
    let tmp = TempDir::new().unwrap();
    populate(tmp.path()).await;
    {
        let dir = tmp.path().join(STORE_DIR);
        let (engine, _) = SqliteEngine::open(&dir, &SPV_SCHEMA, &SqliteConfig::default()).unwrap();
        let mut record = engine.get(META, SCHEMA_KEY).unwrap().unwrap();
        record[3] += 1;
        let mut b = engine.batch();
        b.put(META, SCHEMA_KEY, &record);
        engine.write(b, Commit::Durable).unwrap();
    }
    let before = io::files_of(tmp.path());
    let opened = DiskStorageManager::new(&config(tmp.path())).await.map(drop);
    assert!(matches!(opened, Err(StorageError::Io(_))), "{opened:?}");
    assert_eq!(io::files_of(tmp.path()), before);
}
