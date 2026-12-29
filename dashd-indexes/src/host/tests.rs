//! The host over the scripted producer, the toy and the real `TxIndexData`, with the recording's
//! blocks as block data: one test per ported Core rule.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use std::{fs, thread};

use dash_chain::{BlockRef, FlatFilePos};
use dash_consensus::coins::Coin;
use dash_consensus::{Block, Header, decode_block};
use dash_primitives::{BlockHash, BlockHeader};
use dashd_chainstate::flush::SubscriberHub;
use dashd_chainstate::store::{
    AbortMark, Failure, GlobalFailStop, GuardedEngine, ProbeEngine, RecordingSink,
};
use dashd_chainstate::subscriber::{
    BlockSource, DriverConfig, NoBlocks, RowSchema, ScriptedFeeds, SubscriberData, SubscriberError,
    SubscriberId, TOY_DB, TOY_KEYED, ToyIndex, TreeIndex, tree_hash,
};
use dashd_store::Cf;
use dashd_store::flatfile::BlockFileReader;
use dashd_store::{Commit, DbSchema, ErrorKind, KvBatch, KvRead, MemoryEngine};

use super::*;
use crate::addressindex::{
    AddressHash, AddressIndexKey, AddressType, AddressUnspentKey, AddressUnspentValue,
    address_bytes_from_script,
};
use crate::addressindex_db::fixture::{p2pkh, p2sh};
use crate::addressindex_db::{
    ADDRESSINDEX_DB, ADDRESSINDEX_ROWS, AddressIndexData, HISTORY, StoredAddressIndex, UNSPENT,
    encode_history_value,
};
use crate::spentindex::fixture::{self, P2PKH, P2SH};
use crate::spentindex::{SPENT, SPENTINDEX_DB, SPENTINDEX_ROWS, SpentIndexData, StoredSpentIndex};
use crate::timestampindex::codec::TimestampKey;
use crate::timestampindex::{
    StoredTimestampIndex, TIMESTAMP, TIMESTAMPINDEX_DB, TIMESTAMPINDEX_ROWS, TimestampIndexData,
};
use crate::txindex::codec::decode_epoch;
use crate::txindex::{
    BEST_BLOCK, EPOCH, META, StoredTxIndex, TXINDEX_DB, TXINDEX_ROWS, TxFiles, TxIndexData,
};
use crate::{IndexSummary, SpentIndexKey, SpentIndexValue, TxPositions};

const BLOCKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dashd-v24/blocks");
/// The recording's blocks in use: heights 0 to 11.
const HEIGHTS: usize = 12;

type Db = GuardedEngine<ProbeEngine>;

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

fn config() -> DriverConfig {
    DriverConfig {
        journal_budget: 1 << 20,
        unbounded_delete_span: 64,
        d_max: None,
        cadence: 1000,
    }
}

/// The recording's blocks by height, standing in for every tree block at that height, with a
/// hold and failures on block reads.
struct Source {
    blocks: Vec<(FlatFilePos, Arc<Block>)>,
    /// Reads at or above this height wait until it is lifted.
    hold: Mutex<Option<u32>>,
    lifted: Condvar,
    /// A read is waiting on the hold.
    held: Mutex<bool>,
    /// A read at this height fails, after tripping this latch if one is given.
    fail: Mutex<Option<(u32, Option<GlobalFailStop>)>>,
    /// A read at this height panics.
    panic_at: Mutex<Option<u32>>,
    /// A read at this height trips this latch, then returns the block.
    trip_at: Mutex<Option<(u32, GlobalFailStop)>>,
}

impl Source {
    fn new() -> Self {
        let bytes = fs::read(format!("{BLOCKS}/blk00000.dat")).unwrap();
        let mut blocks = Vec::new();
        let mut offset = 0;
        while blocks.len() < HEIGHTS {
            let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
            let start = offset + 8;
            let end = start + size as usize;
            let block = decode_block(&mut &bytes[start..end]).unwrap().into_value();
            let pos = FlatFilePos {
                file: 0,
                pos: start as u64,
            };
            blocks.push((pos, Arc::new(block)));
            offset = end;
        }
        Self {
            blocks,
            hold: Mutex::new(None),
            lifted: Condvar::new(),
            held: Mutex::new(false),
            fail: Mutex::new(None),
            panic_at: Mutex::new(None),
            trip_at: Mutex::new(None),
        }
    }

    fn hold_from(&self, h: u32) {
        *self.hold.lock().unwrap() = Some(h);
    }

    /// Moves the hold to `h`: a read held below it goes on.
    fn move_hold(&self, h: u32) {
        self.hold_from(h);
        self.lifted.notify_all();
    }

    fn lift(&self) {
        *self.hold.lock().unwrap() = None;
        self.lifted.notify_all();
    }

    fn wait_held(&self) {
        wait_for("a held block read", || *self.held.lock().unwrap());
    }

    fn txids(&self, h: u32) -> Vec<Txid> {
        self.blocks[h as usize].1.txs().iter().map(|tx| tx.txid()).collect()
    }

    fn hash(&self, h: u32) -> BlockHash {
        self.blocks[h as usize].1.hash()
    }
}

impl BlockSource for Source {
    fn block(&self, b: &BlockRef) -> Result<Arc<Block>, SubscriberError> {
        let mut hold = self.hold.lock().unwrap();
        while hold.is_some_and(|h| b.height >= h) {
            *self.held.lock().unwrap() = true;
            hold = self.lifted.wait(hold).unwrap();
        }
        drop(hold);
        *self.held.lock().unwrap() = false;
        let panic_at = *self.panic_at.lock().unwrap();
        assert_ne!(panic_at, Some(b.height), "a panicking block read");
        if let Some((h, trip)) = &*self.fail.lock().unwrap()
            && *h == b.height
        {
            if let Some(latch) = trip {
                latch.trip(Failure {
                    kind: ErrorKind::Io,
                    site: "elsewhere",
                    message: "another failure".into(),
                });
            }
            return Err(SubscriberError::Blocks(format!("no block at {}", b.height)));
        }
        if let Some((h, latch)) = &*self.trip_at.lock().unwrap()
            && *h == b.height
        {
            latch.trip(Failure {
                kind: ErrorKind::Io,
                site: "elsewhere",
                message: "a failure during the drain".into(),
            });
        }
        Ok(Arc::clone(&self.blocks[b.height as usize].1))
    }

    fn undo(&self, b: &BlockRef) -> Result<Vec<u8>, SubscriberError> {
        Err(SubscriberError::Blocks(format!("no undo for {}", b.hash)))
    }
}

impl TxPositions for Source {
    fn data_pos(&self, b: &BlockRef) -> Result<FlatFilePos, IndexError> {
        Ok(self.blocks[b.height as usize].0)
    }
}

/// The txindex DB in its directory: it exists while the directory does. The test keeps its own
/// probe on the guarded engine's memory, for power losses and injected failures.
struct Disk {
    dir: PathBuf,
    schema: &'static DbSchema,
    db: Mutex<Option<(ProbeEngine, Arc<Db>)>>,
    latch: GlobalFailStop,
    sink: Arc<RecordingSink>,
}

impl Disk {
    fn open(&self, create: bool) -> Option<Arc<Db>> {
        let mut db = self.db.lock().unwrap();
        if !self.dir.exists() {
            if !create {
                return None;
            }
            fs::create_dir_all(&self.dir).unwrap();
            *db = None;
        }
        let (_, db) = db.get_or_insert_with(|| {
            let probe = ProbeEngine::new(self.schema);
            let sink = Arc::clone(&self.sink) as Arc<dyn AbortSink>;
            let db = Arc::new(GuardedEngine::new(probe.restart(), self.latch.clone(), sink));
            (probe, db)
        });
        Some(Arc::clone(db))
    }

    fn db(&self) -> Arc<Db> {
        self.open(false).expect("the DB exists")
    }

    fn memory(&self, f: impl FnOnce(&MemoryEngine)) {
        f(self.db.lock().unwrap().as_ref().expect("the DB exists").0.unprobed());
    }

    fn locator(&self) -> Option<BlockHash> {
        self.db().get(META, BEST_BLOCK).unwrap().as_deref().and_then(decode_locator)
    }

    /// The durable locator, as a power loss now leaves it.
    fn durable_locator(&self) -> Option<BlockHash> {
        self.memory(|m| m.simulate_power_loss(0));
        self.locator()
    }
}

struct TxSpec {
    disk: Arc<Disk>,
    source: Arc<Source>,
    extra: Vec<PathBuf>,
    opened: Arc<Mutex<Vec<&'static str>>>,
    at_engine: Option<Arc<AtEngine>>,
}

/// Whether the reader holds one, then its `find_tx` and `has_tx` answers.
type Seen = (bool, Result<Option<IndexedTx>, IndexError>, Result<bool, IndexError>);

/// What the host's reader answers as the engine opens, read in `engine()`.
#[derive(Default)]
struct AtEngine {
    reader: std::sync::OnceLock<Arc<IndexReader<dyn TxIndexReader>>>,
    txid: std::sync::OnceLock<Txid>,
    seen: Mutex<Option<Seen>>,
}

impl IndexSpec for TxSpec {
    type Data = TxIndexData<ProbeEngine>;
    type ReadOnly = Db;
    type Reader = dyn TxIndexReader;

    fn name(&self) -> &'static str {
        "txindex"
    }

    fn db_dir(&self) -> PathBuf {
        self.disk.dir.clone()
    }

    fn wipe_paths(&self) -> Vec<PathBuf> {
        self.extra.clone()
    }

    fn rows(&self) -> &'static RowSchema {
        &TXINDEX_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        Ok(self.disk.open(false))
    }

    fn read_only_reader(
        &self,
        db: Arc<Db>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TxIndexReader> {
        Arc::new(StoredTxIndex::new(db, files(), status))
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        self.opened.lock().unwrap().push("txindex");
        if let Some(at) = &self.at_engine {
            let (r, txid) = (at.reader.get().unwrap(), at.txid.get().unwrap());
            *at.seen.lock().unwrap() =
                Some((r.current().is_some(), r.find_tx(txid), r.has_tx(txid)));
        }
        Ok(self.disk.open(true).expect("created"))
    }

    fn data(&self, engine: &Arc<Db>) -> Result<Self::Data, IndexError> {
        TxIndexData::new(&**engine, Arc::clone(&self.source) as Arc<dyn TxPositions>)
    }

    fn reader(&self, engine: Arc<Db>, status: Arc<dyn IndexStatus>) -> Arc<dyn TxIndexReader> {
        Arc::new(StoredTxIndex::new(engine, files(), status))
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        Arc::clone(&self.source) as Arc<dyn BlockSource>
    }

    fn config(&self) -> DriverConfig {
        config()
    }
}

fn files() -> Arc<dyn TxFiles> {
    Arc::new(BlockFileReader::open_read_only(BLOCKS))
}

/// The toy on its own in-memory engine, with no DB before open and its status as its reader.
struct ToySpec {
    name: &'static str,
    latch: GlobalFailStop,
    opened: Arc<Mutex<Vec<&'static str>>>,
}

impl IndexSpec for ToySpec {
    type Data = ToyIndex;
    type ReadOnly = Db;
    type Reader = dyn IndexStatus;

    fn name(&self) -> &'static str {
        self.name
    }

    fn db_dir(&self) -> PathBuf {
        PathBuf::from(self.name)
    }

    fn rows(&self) -> &'static RowSchema {
        ToyIndex::<ProbeEngine>::mandatory().schema()
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        Ok(None)
    }

    fn read_only_reader(&self, _: Arc<Db>, status: Arc<dyn IndexStatus>) -> Arc<dyn IndexStatus> {
        status
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        self.opened.lock().unwrap().push(self.name);
        let sink = Arc::new(RecordingSink::default());
        Ok(Arc::new(GuardedEngine::new(ProbeEngine::new(&TOY_DB), self.latch.clone(), sink)))
    }

    fn data(&self, _: &Arc<Db>) -> Result<Self::Data, IndexError> {
        Ok(ToyIndex::mandatory())
    }

    fn reader(&self, _: Arc<Db>, status: Arc<dyn IndexStatus>) -> Arc<dyn IndexStatus> {
        status
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        Arc::new(NoBlocks)
    }

    fn config(&self) -> DriverConfig {
        config()
    }
}

/// The toy as a filter index with no DB, for the reads before open.
struct FilterSpec(ToySpec);

impl IndexSpec for FilterSpec {
    type Data = ToyIndex;
    type ReadOnly = Db;
    type Reader = dyn FilterIndexReader;

    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn db_dir(&self) -> PathBuf {
        self.0.db_dir()
    }

    fn rows(&self) -> &'static RowSchema {
        self.0.rows()
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        self.0.open_read_only()
    }

    fn read_only_reader(&self, _: Arc<Db>, _: Arc<dyn IndexStatus>) -> Arc<dyn FilterIndexReader> {
        unreachable!("no DB before open")
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        self.0.engine()
    }

    fn data(&self, engine: &Arc<Db>) -> Result<Self::Data, IndexError> {
        self.0.data(engine)
    }

    fn reader(&self, _: Arc<Db>, _: Arc<dyn IndexStatus>) -> Arc<dyn FilterIndexReader> {
        unreachable!("the test never opens it")
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        self.0.blocks()
    }

    fn config(&self) -> DriverConfig {
        self.0.config()
    }
}

struct NoAncestry;

impl Ancestry for NoAncestry {
    fn ancestor(&self, _: &BlockRef, _: u32) -> Option<BlockRef> {
        None
    }
}

/// The block index, block data and index DB that outlive a node process.
struct World {
    _tmp: tempfile::TempDir,
    tree: TreeIndex,
    main: Vec<BlockRef>,
    source: Arc<Source>,
    disk: Arc<Disk>,
    latch: GlobalFailStop,
    sink: Arc<RecordingSink>,
    opened: Arc<Mutex<Vec<&'static str>>>,
}

/// One node process: V's feed, the hub after recovery's step 10 at V's tip, and the host.
struct Node {
    feeds: ScriptedFeeds,
    hub: Arc<SubscriberHub>,
    host: IndexHost,
    flushes: AtomicU64,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let tree = TreeIndex::new();
        let g = tree.genesis();
        let main = std::iter::once(g).chain(tree.branch(g, HEIGHTS - 1)).collect();
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let disk = Arc::new(Disk {
            dir: tmp.path().join("indexes").join("txindex"),
            schema: &TXINDEX_DB,
            db: Mutex::new(None),
            latch: latch.clone(),
            sink: Arc::clone(&sink),
        });
        Self {
            _tmp: tmp,
            tree,
            main,
            source: Arc::new(Source::new()),
            disk,
            latch,
            sink,
            opened: Arc::default(),
        }
    }

    fn tx(&self) -> TxSpec {
        TxSpec {
            disk: Arc::clone(&self.disk),
            source: Arc::clone(&self.source),
            extra: Vec::new(),
            opened: Arc::clone(&self.opened),
            at_engine: None,
        }
    }

    /// A process whose V has `chain` (genesis first), or none yet: an empty datadir.
    fn node(&self, chain: &[BlockRef], wipe: bool) -> Node {
        let feeds = ScriptedFeeds::new(4, chain.to_vec());
        let hub = Arc::new(SubscriberHub::with_feeds(
            Arc::new(feeds.clone()),
            Arc::new(self.tree.clone()),
        ));
        if let Some(tip) = chain.last() {
            hub.recovered(*tip);
        }
        let host =
            IndexHost::new(Arc::clone(&hub), Arc::clone(&self.sink) as Arc<dyn AbortSink>, wipe);
        Node {
            feeds,
            hub,
            host,
            flushes: AtomicU64::new(0),
        }
    }

    fn marks(&self) -> Vec<AbortMark> {
        self.sink.marks()
    }

    /// Every transaction of the block at height `h` is found, in the recorded block.
    fn indexed(&self, r: &dyn TxIndexReader, h: u32) -> bool {
        self.source.txids(h).iter().all(|txid| {
            r.find_tx(txid).unwrap().is_some_and(|(_, hash)| hash == self.source.hash(h))
        })
    }
}

impl Node {
    fn summary(&self, i: usize) -> IndexSummary {
        self.host.summaries()[i].clone()
    }

    fn wait_synced(&self, i: usize, height: u32) {
        wait_for(&format!("index {i} synced at {height}"), || {
            let s = self.summary(i);
            s.synced && s.best_block_height == height
        });
    }

    /// V's operation ends at its tip.
    fn settle(&self) {
        self.hub.settle(self.feeds.tip().unwrap(), self.feeds.tip_seq());
    }

    /// W's flush at V's tip, acked by every synced subscriber.
    fn flush(&self) {
        let id = self.flushes.fetch_add(1, Ordering::Relaxed) + 1;
        let tip = self.feeds.tip().unwrap();
        self.hub.publish_durable(id, tip, self.feeds.tip_seq());
        wait_for("the flush's acks", || self.hub.acks_done(id));
    }
}

fn summary(name: &'static str, synced: bool, best_block_height: u32) -> IndexSummary {
    IndexSummary {
        name,
        synced,
        best_block_height,
    }
}

fn locator_bytes(hash: &BlockHash) -> Vec<u8> {
    let mut v = 0i32.to_le_bytes().to_vec();
    v.push(1);
    v.extend_from_slice(hash.as_bytes());
    v
}

/// Core's Step 8 order is the caller's: the drivers open, and register with the hub, in the
/// order the indexes were registered, whatever the index type.
#[test]
fn indexes_open_in_registration_order() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let toy = |name| ToySpec {
        name,
        latch: w.latch.clone(),
        opened: Arc::clone(&w.opened),
    };
    n.host.register(toy("toy-a")).unwrap();
    n.host.register(w.tx()).unwrap();
    n.host.register(toy("toy-b")).unwrap();
    let names: Vec<_> = n.host.summaries().iter().map(|s| s.name).collect();
    assert_eq!(names, ["toy-a", "txindex", "toy-b"]);
    n.host.open_all().unwrap();
    assert_eq!(*w.opened.lock().unwrap(), ["toy-a", "txindex", "toy-b"]);
    for i in 0..3 {
        n.wait_synced(i, 4);
    }
    n.host.stop();
}

// Core: v24.0.2 src/init.cpp:2273-2318, :2336-2358; src/index/base.cpp:123, :542-548;
// src/index/txindex.h:25; src/validation.cpp:3003-3018
/// Core's step 8 starts each index, whose `Init` sets its prune lock, before step 10's
/// `PruneAndFlush`. `open_all` returns with each lock in the hub: before it, the registered indexes
/// have none; after it, the toy's bounds pruning at height 1 at V's tip of 8, as a lock at 8 or
/// below does in Core, with no limited-pruning line. The txindex has none (`AllowPrune()`).
#[test]
fn open_all_returns_with_each_prune_lock_in_the_hub() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host
        .register(ToySpec {
            name: "toy",
            latch: w.latch.clone(),
            opened: Arc::clone(&w.opened),
        })
        .unwrap();
    n.host.register(w.tx()).unwrap();
    let tip = w.main[8];
    assert!(n.hub.actual_locks(&tip).is_empty(), "no lock before open");
    n.host.open_all().unwrap();
    let locks = n.hub.actual_locks(&tip);
    assert_eq!(locks.iter().map(|l| l.0).collect::<Vec<_>>(), ["toyindex"]);
    assert_eq!(dashd_chainstate::flush::prune_lock_bound(8, locks), (1, None));
    n.wait_synced(0, 8);
    n.wait_synced(1, 8);
    n.host.stop();
}

/// Core's `GetSummary` after `Init`: before open the index is not synced, at its locator's height
/// (0 with no DB), and the read-only reader serves the retained rows. Open drops the read-only
/// reader for the driver's.
#[test]
fn before_open_the_summary_is_the_locators_and_retained_data_is_served() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 0));
    assert!(r.current().is_none());
    assert_eq!(r.find_tx(&w.source.txids(3)[0]), Ok(None));
    assert!(!r.block_until_synced());
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();

    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 8));
    assert!((1..=8).all(|h| w.indexed(&*r, h)));
    assert!(!r.block_until_synced());
    let read_only = Arc::downgrade(&r.current().unwrap());
    n.host.open_all().unwrap();
    assert!(read_only.upgrade().is_none(), "the read-only reader is dropped at open");
    n.wait_synced(0, 8);
    assert!((1..=8).all(|h| w.indexed(&*r, h)));
    n.host.stop();
}

/// e1 r1 m2: the read-only reader is dropped before the engine opens, and a read then gets the
/// no-DB answer, so none reaches the read-only handle while the engine may write.
#[test]
fn the_read_only_reader_is_dropped_before_the_engine_opens() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();

    let mut n = w.node(&w.main[..=8], false);
    let at = Arc::new(AtEngine::default());
    let r = n
        .host
        .register(TxSpec {
            at_engine: Some(Arc::clone(&at)),
            ..w.tx()
        })
        .unwrap();
    let txid = w.source.txids(3)[0];
    assert!(w.indexed(&*r, 3), "the read-only reader serves the retained rows");
    assert!(at.reader.set(Arc::clone(&r)).is_ok() && at.txid.set(txid).is_ok());
    n.host.open_all().unwrap();
    let seen = at.seen.lock().unwrap().take().expect("engine() ran");
    assert_eq!(seen, (false, Ok(None), Ok(false)));
    n.wait_synced(0, 8);
    assert!(w.indexed(&*r, 3));
    n.host.stop();
}

/// No event is missed across open: blocks connected while the index opens and catches up, and
/// after it is live and idle, are all indexed (Core registers before `Init`, base.cpp:503-520).
#[test]
fn no_event_is_missed_across_open() {
    let w = World::new();
    let mut n = w.node(&w.main[..=3], false);
    let r = n.host.register(w.tx()).unwrap();
    let producer = {
        let feeds = n.feeds.clone();
        let blocks = w.main[4..=9].to_vec();
        thread::spawn(move || {
            for b in blocks {
                feeds.connect(b);
                thread::sleep(Duration::from_millis(1));
            }
        })
    };
    n.host.open_all().unwrap();
    producer.join().unwrap();
    n.wait_synced(0, 9);
    for b in &w.main[10..] {
        n.feeds.connect(*b);
    }
    assert!(r.block_until_synced());
    n.wait_synced(0, 11);
    assert!((1..=11).all(|h| w.indexed(&*r, h)));
    n.host.stop();
}

/// FR-IDX-06: an index enabled on a node already synced catches up from genesis, goes live, then
/// follows the tip.
#[test]
fn a_late_enable_catches_up_then_follows_the_tip() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.feeds.connect(w.main[9]);
    n.feeds.connect(w.main[10]);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 10);
    n.feeds.connect(w.main[11]);
    n.wait_synced(0, 11);
    assert!(r.block_until_synced());
    assert!((1..=11).all(|h| w.indexed(&*r, h)));
    n.host.stop();
}

/// `-reindex` removes the DB and the extra paths before anything opens: no retained data, and a
/// fresh index (epoch 1) from genesis.
#[test]
fn the_wipe_removes_the_db_and_extra_paths_before_open() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    n.host.stop();
    let extra = w.disk.dir.with_file_name("fltr00000.dat");
    fs::write(&extra, b"filters").unwrap();
    let extra_dir = w.disk.dir.with_file_name("extra");
    fs::create_dir_all(extra_dir.join("nested")).unwrap();

    let mut n = w.node(&w.main[..=6], true);
    let mut spec = w.tx();
    spec.extra = vec![extra.clone(), extra_dir.clone(), w.disk.dir.with_file_name("absent")];
    let r = n.host.register(spec).unwrap();
    assert!(!w.disk.dir.exists() && !extra.exists() && !extra_dir.exists());
    assert_eq!(n.summary(0), summary("txindex", false, 0));
    assert!(r.current().is_none());
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    let epoch = w.disk.db().get(META, EPOCH).unwrap().unwrap();
    assert_eq!(decode_epoch(&epoch), Ok(1), "a fresh DB");
    assert!((1..=6).all(|h| w.indexed(&*r, h)));
    n.host.stop();
}

/// Interrupt ends a catch-up at its next check, while a live index keeps stepping, so the
/// shutdown flush is acked; the stop's final commit is durable.
#[test]
fn interrupt_then_stop_makes_the_final_commit_durable() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.interrupt();
    n.feeds.connect(w.main[9]);
    n.wait_synced(0, 9);
    n.flush();
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(w.main[9].hash));

    // A catch-up interrupted at block 5 stops there, and the stop commits it.
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(w.tx()).unwrap();
    w.source.hold_from(5);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    wait_for("block 5", || n.summary(0).best_block_height == 5);
    thread::sleep(Duration::from_millis(20));
    assert_eq!(n.summary(0), summary("txindex", false, 5));
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(w.main[5].hash));
}

/// The stop empties each reader after its final commit, so a handle a service still holds lets
/// the index's database close and answers as with no index (Core's `g_txindex.reset()`).
// Core: v24.0.0 src/init.cpp:421-424
#[test]
fn the_stop_empties_the_reader() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    assert!(w.indexed(&*r, 3));
    let engine_reader = Arc::downgrade(&r.current().expect("the engine's reader"));
    n.host.stop();
    assert!(r.current().is_none());
    assert!(engine_reader.upgrade().is_none(), "the handle keeps no reader alive");
    assert!(!w.indexed(&*r, 3));
}

/// An interrupted catch-up connects nothing more but answers a flush's rewind gate, so the
/// shutdown flush below its locator does not wait on it.
#[test]
fn an_interrupted_catch_up_answers_the_rewind_gate() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();

    let mut n = w.node(&w.main[..=10], false);
    n.host.register(w.tx()).unwrap();
    w.source.hold_from(9);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    wait_for("the interrupted step", || n.summary(0).best_block_height == 9);
    let ids = n.hub.open_rewind_gate(1, w.main[6]);
    assert_eq!(ids.len(), 1, "the index's durable locator is above the gate");
    wait_for("the index's rewind", || n.hub.gate_done(1));
    assert_eq!(w.disk.locator(), Some(w.main[6].hash));
    assert_eq!(n.summary(0), summary("txindex", false, 6));
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(w.main[6].hash));
}

/// A restart mid catch-up resumes from the durable locator after a power loss.
#[test]
fn a_restart_mid_catch_up_resumes_from_the_locator() {
    let w = World::new();
    let mut n = w.node(&w.main[..=10], false);
    n.host.register(w.tx()).unwrap();
    w.source.hold_from(7);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(w.main[7].hash));

    let mut n = w.node(&w.main[..=10], false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 7));
    assert!((1..=7).all(|h| w.indexed(&*r, h)));
    n.host.open_all().unwrap();
    n.wait_synced(0, 10);
    assert!((1..=10).all(|h| w.indexed(&*r, h)));
    let epoch = w.disk.db().get(META, EPOCH).unwrap().unwrap();
    assert_eq!(decode_epoch(&epoch), Ok(2));
    n.host.stop();
}

/// Case (iii): a known locator off V's chain. Before open the summary is the locator's height and
/// its retained rows are read; the open rewinds it durably to the fork (D45), then it syncs the
/// new branch.
#[test]
fn a_known_locator_off_the_chain_rewinds_at_open() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(w.main[6].hash));

    let fork = w.main[3];
    let chain: Vec<_> = w.tree.path(fork).into_iter().chain(w.tree.branch(fork, 5)).collect();
    let mut n = w.node(&chain, false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 6));
    assert!(w.indexed(&*r, 5), "a stale branch's retained rows");
    w.source.hold_from(4);
    n.host.open_all().unwrap();
    w.source.wait_held();
    assert_eq!(n.summary(0), summary("txindex", false, 3));
    assert_eq!(w.disk.locator(), Some(fork.hash), "the open's durable rewind commit");
    w.source.lift();
    n.wait_synced(0, 8);
    n.flush();
    n.host.stop();
    assert_eq!(w.disk.durable_locator(), Some(chain[8].hash));
}

/// Case (iv): a locator the block index does not know is refused at open with Core's `InitError`,
/// and nothing goes to the fail-stop sink.
#[test]
fn an_unknown_locator_is_refused_at_open() {
    let w = World::new();
    let db = w.disk.open(true).unwrap();
    let mut b = db.batch();
    b.put(META, BEST_BLOCK, &locator_bytes(&tree_hash(9999)));
    db.write(b, Commit::Durable).unwrap();
    let mut n = w.node(&w.main[..=4], false);
    n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 0));
    let e = n.host.open_all().unwrap_err();
    let HostError::Open(SubscriberError::Data(m)) = &e else {
        panic!("{e:?}");
    };
    assert_eq!(m, "txindex: best block of the index not found. Please rebuild the index.");
    assert!(w.marks().is_empty());
    assert!(w.latch.check().is_ok());
    n.host.stop();
}

/// Core's `BlockUntilSyncedToCurrentChain`: false while syncing; true at once when caught up;
/// otherwise it waits until the index has consumed the feed up to the tip of the call.
#[test]
fn block_until_synced_follows_cores_three_cases() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    w.source.hold_from(3);
    n.host.open_all().unwrap();
    w.source.wait_held();
    assert!(!r.block_until_synced(), "syncing");
    w.source.lift();
    n.wait_synced(0, 8);
    assert!(r.block_until_synced(), "caught up");

    w.source.hold_from(9);
    n.feeds.connect(w.main[9]);
    w.source.wait_held();
    let waiter = {
        let r = Arc::clone(&r);
        thread::spawn(move || r.block_until_synced())
    };
    thread::sleep(Duration::from_millis(50));
    assert!(!waiter.is_finished(), "waits for block 9's event");
    w.source.lift();
    assert!(waiter.join().unwrap());
    assert_eq!(n.summary(0), summary("txindex", true, 9));
    n.host.stop();
}

/// Core's `Init` latch on an empty datadir: the index is synced before genesis. While its
/// catch-up is held behind V, `block_until_synced` waits for the index to reach the tip of the
/// call, then answers true, where an unlatched index would answer false at once.
// Core: v24.0.2 src/index/base.cpp:123-128, :474-496
#[test]
fn an_empty_datadir_latches_and_waits_for_the_tip() {
    let w = World::new();
    let mut n = w.node(&[], false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(n.summary(0), summary("txindex", false, 0), "before open");
    n.host.open_all().unwrap();
    assert_eq!(n.summary(0), summary("txindex", true, 0));
    assert!(r.block_until_synced(), "before genesis");

    w.source.hold_from(0);
    for b in &w.main[..=6] {
        n.feeds.connect(*b);
    }
    w.source.wait_held();
    assert_eq!(n.summary(0), summary("txindex", true, 0));
    assert_eq!(r.consumed_tip(), None, "the summary's 0 names no block: genesis is held");
    assert_eq!(r.consumed_through(), 0, "still catching up");
    let waiter = {
        let r = Arc::clone(&r);
        thread::spawn(move || r.block_until_synced())
    };
    thread::sleep(Duration::from_millis(50));
    let answered = waiter.is_finished();
    w.source.lift();
    assert!(!answered, "waits for block 6");
    assert!(waiter.join().unwrap());
    assert!(n.summary(0).best_block_height >= 6);
    assert!((1..=6).all(|h| w.indexed(&*r, h)));
    n.wait_synced(0, 6);
    n.host.stop();
}

/// Core's latch at a restart: a locator at V's tip is synced from the open, before its handoff;
/// one behind the tip is not, and `block_until_synced` answers false until the handoff.
// Core: v24.0.2 src/index/base.cpp:123-128, :474-480
#[test]
fn a_restart_latches_at_the_tip_but_not_behind_it() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    n.host.stop();

    let mut n = w.node(&w.main[..=6], false);
    let r = n.host.register(w.tx()).unwrap();
    let tip = n.feeds.hold_tip();
    n.host.open_all().unwrap();
    assert_eq!(n.summary(0), summary("txindex", true, 6), "latched before the handoff");
    assert!(r.block_until_synced());
    drop(tip);
    n.wait_synced(0, 6);
    n.host.stop();

    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    let tip = n.feeds.hold_tip();
    n.host.open_all().unwrap();
    wait_for("the catch-up to the tip", || n.summary(0).best_block_height == 8);
    assert_eq!(n.summary(0), summary("txindex", false, 8), "no handoff yet");
    assert!(!r.block_until_synced());
    drop(tip);
    n.wait_synced(0, 8);
    assert!(r.block_until_synced());
    n.host.stop();
}

/// An interrupt ends a latched index's wait while its catch-up is held, so the wait answers as for
/// a stopped index instead of hanging the caller; the catch-up itself steps on to the stop.
#[test]
fn an_interrupt_ends_a_latched_wait() {
    let w = World::new();
    let mut n = w.node(&[], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    w.source.hold_from(0);
    for b in &w.main[..=3] {
        n.feeds.connect(*b);
    }
    w.source.wait_held();
    let waiter = {
        let r = Arc::clone(&r);
        thread::spawn(move || r.block_until_synced())
    };
    thread::sleep(Duration::from_millis(50));
    let answered = waiter.is_finished();
    if answered {
        w.source.lift();
    }
    assert!(!answered, "waits for block 3");
    n.host.interrupt();
    assert!(waiter.join().unwrap());
    w.source.lift();
    n.host.stop();
}

/// The host's log lines from every thread, through a global subscriber set once; nothing else in
/// this crate's lib tests sets one. Tests run side by side, so each looks for its own heights.
fn host_lines() -> &'static Mutex<Vec<String>> {
    struct Capture;
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    impl tracing::Subscriber for Capture {
        fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
            m.target().starts_with("dashd_indexes::host")
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    if f.name() == "message" {
                        self.0 = format!("{v:?}");
                    }
                }
            }
            let mut m = Message(String::new());
            event.record(&mut m);
            LINES.lock().unwrap().push(m.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Capture).expect("the only global subscriber");
    });
    // Another test's thread that reached a callsite before the install cached `never` for it.
    tracing::callsite::rebuild_interest_cache();
    &LINES
}

fn logged(line: &str) -> usize {
    host_lines().lock().unwrap().iter().filter(|l| *l == line).count()
}

/// Lifts the source's hold once the host's stop has begun, after `then`; it lifts after a minute
/// regardless, so a failing test ends. True if the stop began.
fn lift_at_stop(
    n: &Node,
    w: &World,
    then: impl FnOnce() + Send + 'static,
) -> thread::JoinHandle<bool> {
    let state = Arc::clone(&n.host.entries[0].state);
    let source = Arc::clone(&w.source);
    thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(60);
        while !state.stopping.load(Ordering::Acquire) && Instant::now() < end {
            thread::sleep(Duration::from_millis(2));
        }
        then();
        source.lift();
        state.stopping.load(Ordering::Acquire)
    })
}

/// A node on an empty datadir whose latched txindex V has passed: blocks to `tip` connected while
/// the index's first read is held, then the hold moved so it catches up to `held - 1` and waits on
/// the read of `held`. No handoff can come first: the index never reaches V's tip.
fn latched_behind(w: &World, tip: usize, held: u32) -> (Node, Arc<IndexReader<dyn TxIndexReader>>) {
    let mut n = w.node(&[], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    assert_eq!(n.summary(0), summary("txindex", true, 0), "latched");
    w.source.hold_from(0);
    for b in &w.main[..=tip] {
        n.feeds.connect(*b);
    }
    w.source.wait_held();
    w.source.move_hold(held);
    wait_for("the read held behind V", || {
        n.summary(0).best_block_height == held - 1 && *w.source.held.lock().unwrap()
    });
    (n, r)
}

/// An index latched on an empty datadir, held behind V and interrupted, catches up on: at the
/// stop it drains to the shutdown flush's tip, logging its height and the target's once, and the
/// final capped commit lands at that tip, as Core's latched index commits on the queued
/// `ChainStateFlushed` after every queued block. The held step ends before the first drain check.
// Core: v24.0.2 src/index/base.cpp:123-128, :435-472; src/init.cpp:379-391, :438-441
#[test]
fn a_latched_index_interrupted_behind_the_tip_drains_to_the_shutdown_flush() {
    let line = "txindex is catching up to the shutdown flush's tip at height 8, from height 3";
    let before = logged(line);
    let w = World::new();
    let (n, r) = latched_behind(&w, 8, 3);
    n.host.interrupt();
    n.flush();
    assert_eq!(n.summary(0), summary("txindex", true, 2), "held behind V");
    let lifter = lift_at_stop(&n, &w, || {});
    n.host.stop();
    assert!(lifter.join().unwrap(), "the stop began");
    assert_eq!(w.disk.durable_locator(), Some(w.main[8].hash));
    assert_eq!(r.summary().best_block_height, 8);
    assert_eq!(logged(line) - before, 1, "one drain line");
    assert!(w.marks().is_empty(), "{:?}", w.marks());
}

/// An unlatched catch-up (a late enable) interrupted behind the tip keeps Core's `ThreadSync`
/// interrupt path: it connects nothing more, and the stop commits only its own progress, below
/// the shutdown flush's tip.
// Core: v24.0.2 src/index/base.cpp:194-222
#[test]
fn an_unlatched_index_interrupted_behind_the_tip_commits_only_its_progress() {
    let line = "txindex is catching up to the shutdown flush's tip at height 9, from height 5";
    let before = logged(line);
    let w = World::new();
    let mut n = w.node(&w.main[..=9], false);
    n.host.register(w.tx()).unwrap();
    w.source.hold_from(5);
    n.host.open_all().unwrap();
    w.source.wait_held();
    assert_eq!(n.summary(0), summary("txindex", false, 4), "not latched");
    n.host.interrupt();
    n.flush();
    let lifter = lift_at_stop(&n, &w, || {});
    n.host.stop();
    assert!(lifter.join().unwrap(), "the stop began");
    assert_eq!(w.disk.durable_locator(), Some(w.main[5].hash));
    assert_eq!(logged(line) - before, 0, "no drain");
}

/// A latch trip during the drain ends it: the step after the trip is refused, the stop's final
/// commit is refused, and nothing is committed past the trip.
#[test]
fn a_latch_trip_ends_the_drain_with_no_commit() {
    let line = "txindex is catching up to the shutdown flush's tip at height 10, from height 4";
    let before = logged(line);
    let w = World::new();
    let (n, r) = latched_behind(&w, 10, 4);
    n.host.interrupt();
    n.flush();
    let source = Arc::clone(&w.source);
    let latch = w.latch.clone();
    let lifter = lift_at_stop(&n, &w, move || {
        *source.trip_at.lock().unwrap() = Some((6, latch));
    });
    n.host.stop();
    assert!(lifter.join().unwrap(), "the stop began");
    assert_eq!(logged(line) - before, 1, "the drain started");
    assert_eq!(w.latch.tripped().unwrap().site, "elsewhere");
    assert!(w.marks().is_empty(), "a refusal reports nothing: {:?}", w.marks());
    assert!(r.summary().best_block_height <= 6, "no step after the trip's");
    assert_eq!(w.disk.durable_locator(), None, "no commit past the trip");
}

/// The watch's looks where an index hangs. Its log line names their length, so the test that counts
/// the line has its own.
const TICK: Duration = Duration::from_millis(40);

/// A live index that hangs in a step, with its queue full and a flush awaiting its ack. While the
/// node runs the watch only logs it. Once interrupted, the index is given up: V's backlog and W's
/// wait on it end, and the stop returns with the step still in progress.
#[test]
fn a_hung_index_is_logged_and_given_up_at_the_interrupt() {
    const TICK: Duration = Duration::from_millis(50);
    let line = "txindex has not finished a step in 300ms; validation may be waiting for it";
    let given_up = "txindex does not finish a step; shutting down without it";
    let w = World::new();
    let mut n = w.node(&w.main[..=5], false);
    n.host.watch_tick = TICK;
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 5);
    n.flush();
    let durable = w.disk.durable_locator();
    w.source.hold_from(6);
    for b in &w.main[6..=11] {
        n.feeds.connect(*b);
    }
    w.source.wait_held();
    n.hub.publish_durable(2, w.main[11], n.feeds.tip_seq());
    let waiter = {
        let r = Arc::clone(&r);
        thread::spawn(move || r.block_until_synced())
    };

    wait_for("the log line", || logged(line) > 0);
    thread::sleep(TICK * (GIVE_UP_TICKS + 5));
    assert_eq!(logged(line), 1, "one line for one step");
    assert!(!n.hub.acks_done(2) && !n.feeds.retry_pending() && !waiter.is_finished());

    n.host.interrupt();
    wait_for("W's wait to end", || n.hub.acks_done(2));
    assert!(n.feeds.retry_pending(), "V's backlog is gone");
    assert!(waiter.join().unwrap());
    wait_for("the line", || logged(given_up) > 0);
    assert!(!n.host.stop(), "it left the index behind");
    assert!(*w.source.hold.lock().unwrap() == Some(6), "the step is still stopped");
    assert_eq!(w.disk.durable_locator(), durable);

    // The disk answers after all: the thread ends without a report or a commit.
    w.source.lift();
    wait_for("the thread's end", || Arc::strong_count(&r.state) == 1);
    assert_eq!(w.disk.durable_locator(), durable);
    assert!(w.marks().is_empty() && w.latch.tripped().is_none(), "{:?}", w.marks());
}

/// An index given up behind a flush's rewind gate stays above the tip that flush makes durable, as
/// no run without a hang leaves it. The next open rewinds it to that tip.
#[test]
fn an_index_given_up_at_a_rewind_gate_is_rewound_at_the_next_open() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.watch_tick = TICK;
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.flush();
    w.source.hold_from(9);
    n.feeds.connect(w.main[9]);
    w.source.wait_held();
    n.host.interrupt();
    assert_eq!(n.hub.open_rewind_gate(2, w.main[6]).len(), 1);
    wait_for("the gate to open without it", || n.hub.gate_done(2));
    assert_eq!(n.hub.publish_durable(2, w.main[6], n.feeds.tip_seq()), []);
    assert!(!n.host.stop());
    w.source.lift();
    wait_for("the thread's end", || Arc::strong_count(&r.state) == 1);
    assert_eq!(w.disk.durable_locator(), Some(w.main[8].hash));

    let mut n = w.node(&w.main[..=6], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    assert_eq!(w.disk.durable_locator(), Some(w.main[6].hash));
    n.wait_synced(0, 6);
    assert_eq!(n.summary(0).best_block_height, 6);
    assert!(w.indexed(&*r, 6) && w.indexed(&*r, 8), "a txindex rewind keeps its rows");
    n.feeds.connect(w.main[7]);
    n.wait_synced(0, 7);
    assert!(w.indexed(&*r, 7));
    assert!(n.host.stop());
}

/// An unlatched catch-up that hangs is given up too, with no flush or queue waiting for it.
#[test]
fn a_hung_catch_up_does_not_stop_the_stop() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    n.host.watch_tick = TICK;
    let r = n.host.register(w.tx()).unwrap();
    w.source.hold_from(5);
    n.host.open_all().unwrap();
    w.source.wait_held();
    assert!(!n.host.stop());
    w.source.lift();
    wait_for("the thread's end", || Arc::strong_count(&r.state) == 1);
}

/// `consumed_through` and `consumed_tip` on the handle never wait: not on a thread held mid
/// catch-up, nor on one held mid step, nor on the progress lock the waiters use. They lag the tip
/// until the step ends, and across a reorg `consumed_tip` names the old branch's block at the
/// tip's height.
#[test]
fn consumed_through_never_blocks_and_may_lag_the_tip() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let r = n.host.register(w.tx()).unwrap();
    assert_eq!(r.consumed_tip(), None, "before open");
    let read_while_locked = |r: &Arc<IndexReader<dyn TxIndexReader>>| {
        let _progress = r.state.lock();
        let reader = Arc::clone(r);
        let read = thread::spawn(move || (reader.consumed_through(), reader.consumed_tip()));
        wait_for("a read under the progress lock", || read.is_finished());
        read.join().unwrap()
    };
    let at = |b: BlockRef| Some((i32::try_from(b.height).unwrap(), b.hash));
    w.source.hold_from(3);
    n.host.open_all().unwrap();
    w.source.wait_held();
    assert_eq!(read_while_locked(&r), (0, at(w.main[2])), "mid catch-up");
    w.source.lift();
    n.wait_synced(0, 8);
    let live = r.consumed_through();
    assert_eq!(live, n.feeds.tip_seq());
    assert_eq!(r.consumed_tip(), at(w.main[8]));

    w.source.hold_from(9);
    n.feeds.connect(w.main[9]);
    w.source.wait_held();
    assert_eq!(read_while_locked(&r), (live, at(w.main[8])), "mid step: lags the tip");
    assert!(live < n.feeds.tip_seq());
    w.source.lift();
    wait_for("block 9's event", || r.consumed_through() == n.feeds.tip_seq());
    assert_eq!(r.consumed_tip(), at(w.main[9]));

    // A reorg to another block 9 behind a step held on block 10.
    w.source.hold_from(10);
    n.feeds.connect(w.main[10]);
    w.source.wait_held();
    n.feeds.disconnect();
    n.feeds.disconnect();
    let other = w.tree.child(w.main[8]);
    n.feeds.connect(other);
    let (seq, tip) = read_while_locked(&r);
    assert!(seq < n.feeds.tip_seq());
    assert_eq!(tip, at(w.main[9]), "the old branch's block at the tip's height");
    assert_ne!(tip, at(other));
    w.source.lift();
    wait_for("the reorg's events", || r.consumed_through() == n.feeds.tip_seq());
    assert_eq!(r.consumed_tip(), at(other));
    n.host.stop();
}

/// The host rule: a `Fatal` reaches the sink once, as `<name>: <message>`, and the index stops.
#[test]
fn a_fatal_reaches_the_sink_exactly_once() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    w.disk.memory(|m| m.inject_failure(ErrorKind::Io));
    n.feeds.connect(w.main[7]);
    wait_for("the report", || !w.marks().is_empty());
    assert!(r.block_until_synced(), "a stopped index is not waited on");
    n.feeds.connect(w.main[8]);
    n.host.stop();
    let marks = w.marks();
    assert_eq!(marks.len(), 1, "{marks:?}");
    let AbortMark::AbortNode {
        log,
        user: None,
    } = &marks[0]
    else {
        panic!("{marks:?}");
    };
    assert!(log.starts_with("txindex: "), "{log}");
    assert_eq!(format!("txindex: {}", w.latch.tripped().unwrap().message), *log);
    assert_eq!(r.summary().best_block_height, 6);
}

/// The host rule: a `Refused` (a failure latched and reported elsewhere) reports nothing.
#[test]
fn a_refused_step_reports_nothing() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    let r = n.host.register(w.tx()).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 6);
    assert!(w.latch.trip(Failure {
        kind: ErrorKind::Io,
        site: "chainstate write",
        message: "W's failure".into(),
    }));
    n.feeds.connect(w.main[7]);
    assert!(r.block_until_synced(), "the index stopped at the refusal");
    n.host.stop();
    assert!(w.marks().is_empty(), "{:?}", w.marks());
    assert_eq!(r.summary().best_block_height, 6);
}

/// The host rule for any other error: it trips the latch at the index's site and is reported if
/// that trip latched; a lost trip reports nothing.
#[test]
fn another_error_is_reported_only_if_its_trip_latched() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    *w.source.fail.lock().unwrap() = Some((4, None));
    n.host.open_all().unwrap();
    wait_for("the report", || !w.marks().is_empty());
    n.host.stop();
    let failure = w.latch.tripped().unwrap();
    assert_eq!(failure.site, "txindex");
    assert_eq!(failure.message, "txindex: no block at 4");
    assert_eq!(
        w.marks(),
        [AbortMark::AbortNode {
            log: "txindex: no block at 4".into(),
            user: None,
        }]
    );

    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    *w.source.fail.lock().unwrap() = Some((4, Some(w.latch.clone())));
    n.host.open_all().unwrap();
    wait_for("the index to stop", || {
        w.latch.tripped().is_some() && n.summary(0).best_block_height == 3
    });
    n.host.stop();
    assert_eq!(w.latch.tripped().unwrap().site, "elsewhere");
    assert!(w.latch.any_site(|s| s == "txindex"), "the host's trip lost");
    assert!(w.marks().is_empty(), "{:?}", w.marks());
}

/// A sink that records the hub's prune locks and its Synced registrations at each report.
struct HubSink {
    hub: Arc<SubscriberHub>,
    inner: RecordingSink,
    seen: Mutex<Vec<(Vec<&'static str>, usize)>>,
}

/// The names of the hub's prune locks (Step 7's).
fn locks(hub: &SubscriberHub) -> Vec<&'static str> {
    let tip = hub.table().unwrap().snapshot().tip();
    hub.actual_locks(&tip).into_iter().map(|(name, _)| name).collect()
}

impl AbortSink for HubSink {
    fn abort_node(&self, log: &str, user: Option<&str>) {
        let synced = self.hub.table().unwrap().synced().len();
        self.seen.lock().unwrap().push((locks(&self.hub), synced));
        self.inner.abort_node(log, user);
    }

    fn read_failed(&self, what: &str) {
        self.inner.read_failed(what);
    }
}

/// A live index thread's panic is reported by the host rule while its driver is still in the
/// hub, Synced there (the txindex has no prune lock, Core's `AllowPrune()`), and a waiter stops
/// waiting on the thread.
#[test]
fn a_panicking_thread_is_reported_before_its_driver_leaves_the_hub() {
    let w = World::new();
    let n = w.node(&w.main[..=6], false);
    let sink = Arc::new(HubSink {
        hub: Arc::clone(&n.hub),
        inner: RecordingSink::default(),
        seen: Mutex::default(),
    });
    let mut host =
        IndexHost::new(Arc::clone(&n.hub), Arc::clone(&sink) as Arc<dyn AbortSink>, false);
    let r = host.register(w.tx()).unwrap();
    host.open_all().unwrap();
    wait_for("synced at 6", || r.summary() == summary("txindex", true, 6));
    *w.source.panic_at.lock().unwrap() = Some(7);
    n.feeds.connect(w.main[7]);
    wait_for("the report", || !sink.inner.marks().is_empty());
    assert!(r.block_until_synced(), "a panicked index is not waited on");
    assert_eq!(*sink.seen.lock().unwrap(), [(vec![], 1)], "registered, with no prune lock");
    assert_eq!(w.latch.tripped().unwrap().site, "txindex");
    let [
        AbortMark::AbortNode {
            log,
            user: None,
        },
    ] = &sink.inner.marks()[..]
    else {
        panic!("{:?}", sink.inner.marks());
    };
    assert!(log.starts_with("txindex: ") && log.contains("the index thread panicked"), "{log}");
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| host.stop()));
    assert!(stopped.is_err(), "the thread's panic");
    assert_eq!(locks(&n.hub), [""; 0]);
}

/// A thread's panic reaches the caller at the stop, after every other index has stopped.
#[test]
fn a_thread_panic_is_resumed_after_the_other_indexes_stop() {
    let w = World::new();
    let mut n = w.node(&w.main[..=6], false);
    n.host.register(w.tx()).unwrap();
    n.host
        .register(ToySpec {
            name: "toy",
            latch: GlobalFailStop::new(),
            opened: Arc::clone(&w.opened),
        })
        .unwrap();
    *w.source.panic_at.lock().unwrap() = Some(4);
    n.host.open_all().unwrap();
    wait_for("the report", || !w.marks().is_empty());
    assert_eq!(locks(&n.hub).len(), 1, "the toy runs on");
    let host = n.host;
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| host.stop()));
    assert!(stopped.is_err(), "the thread's panic");
    assert_eq!(locks(&n.hub), [""; 0], "the toy stopped before the panic resumed");
}

/// Core's `Start` runs `Init` on the caller's thread: on W's thread with a flush window open, the
/// hub refuses the open (D43) and `open_all` returns it, rather than wait on its own flush.
#[test]
fn open_all_during_the_callers_own_flush_is_refused_not_hung() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    n.host.register(w.tx()).unwrap();
    assert_eq!(n.hub.open_rewind_gate(1, w.main[4]), [], "a window with no targets");
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let watchdog = {
        let hub = Arc::clone(&n.hub);
        thread::spawn(move || {
            let hung = matches!(
                wait.recv_timeout(Duration::from_secs(10)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            );
            if hung {
                hub.end_flush(1);
            }
            hung
        })
    };
    let r = n.host.open_all();
    let _ = done.send(());
    assert!(!watchdog.join().unwrap(), "open_all waited on its own flush window");
    let Err(e @ HostError::Open(SubscriberError::Data(m))) = &r else {
        panic!("{r:?}");
    };
    assert!(m.contains("WouldDeadlock"), "{m}");
    assert!(!e.reported());
    assert_eq!(n.summary(0), summary("txindex", false, 0));
    n.hub.end_flush(1);
    n.host.stop();
}

/// D39, D47: on a thread that steps a subscriber, `open_all` opens nothing and refuses.
#[test]
fn open_all_on_a_stepping_thread_is_refused() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    n.host.register(w.tx()).unwrap();
    let toy = ToySpec {
        name: "toy",
        latch: GlobalFailStop::new(),
        opened: Arc::new(Mutex::default()),
    };
    let engine = toy.engine().unwrap();
    let mut stepped = SubscriberDriver::open(
        toy.data(&engine).unwrap(),
        engine,
        Arc::clone(&n.hub),
        toy.blocks(),
        toy.config(),
    )
    .unwrap();
    stepped.sync_step().unwrap();
    let r = n.host.open_all();
    let Err(HostError::Open(SubscriberError::Data(m))) = &r else {
        panic!("{r:?}");
    };
    assert_eq!(*m, format!("txindex{STEPPING_THREAD}"));
    assert!(w.opened.lock().unwrap().is_empty(), "nothing opened");
    drop(stepped);
    n.host.stop();
}

/// Before open with no DB, each filter read misses.
#[test]
fn before_open_with_no_db_every_filter_read_misses() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let r = n
        .host
        .register(FilterSpec(ToySpec {
            name: "basic block filter index",
            latch: w.latch.clone(),
            opened: Arc::clone(&w.opened),
        }))
        .unwrap();
    let stop = w.main[3];
    assert!(r.current().is_none());
    assert!(r.filter(&stop).unwrap().is_none());
    assert!(r.filter_header(&stop).unwrap().is_none());
    assert!(r.filter_range(1, &stop, &NoAncestry).unwrap().is_none());
    assert!(r.filter_hash_range(1, &stop, &NoAncestry).unwrap().is_none());
    assert_eq!(r.summary(), summary("basic block filter index", false, 0));
    n.host.stop();
}

/// The toy's keyed rows as a reader reads them: through the driver's view when the spec takes
/// one, else from the engine alone.
struct KeyedRows {
    view: Option<KeyedView<ProbeEngine>>,
    engine: Arc<Db>,
}

impl KeyedRows {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match &self.view {
            Some(v) => v.read(TOY_KEYED, key).unwrap(),
            None => KvRead::get(&*self.engine, TOY_KEYED, key).unwrap(),
        }
    }
}

/// The toy with a [`KeyedRows`] reader; `VIEW` overrides `keyed_reader` to take the view.
struct KeyedSpec<const VIEW: bool>(ToySpec);

impl<const VIEW: bool> IndexSpec for KeyedSpec<VIEW> {
    type Data = ToyIndex;
    type ReadOnly = Db;
    type Reader = KeyedRows;

    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn db_dir(&self) -> PathBuf {
        self.0.db_dir()
    }

    fn rows(&self) -> &'static RowSchema {
        self.0.rows()
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        self.0.open_read_only()
    }

    fn read_only_reader(&self, _: Arc<Db>, _: Arc<dyn IndexStatus>) -> Arc<KeyedRows> {
        unreachable!("no DB before open")
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        self.0.engine()
    }

    fn data(&self, engine: &Arc<Db>) -> Result<Self::Data, IndexError> {
        self.0.data(engine)
    }

    fn reader(&self, engine: Arc<Db>, _: Arc<dyn IndexStatus>) -> Arc<KeyedRows> {
        Arc::new(KeyedRows {
            view: None,
            engine,
        })
    }

    fn keyed_reader(
        &self,
        view: KeyedView<ProbeEngine>,
        s: Arc<dyn IndexStatus>,
    ) -> Arc<KeyedRows> {
        if !VIEW {
            return self.reader(Arc::clone(view.engine()), s);
        }
        Arc::new(KeyedRows {
            engine: Arc::clone(view.engine()),
            view: Some(view),
        })
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        self.0.blocks()
    }

    fn config(&self) -> DriverConfig {
        self.0.config()
    }
}

/// IX2-0 (d): a spec that takes the driver's keyed view reads the journal's keyed rows once the
/// index reports their block, before any commit past the handoff; one that keeps the default
/// reads the engine, which has only the rows at L.
#[test]
fn a_keyed_reader_serves_journal_rows_before_the_commit() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let toy = |name| ToySpec {
        name,
        latch: w.latch.clone(),
        opened: Arc::clone(&w.opened),
    };
    let viewed = n.host.register(KeyedSpec::<true>(toy("keyed-view"))).unwrap();
    let plain = n.host.register(KeyedSpec::<false>(toy("keyed-db"))).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 4);
    n.wait_synced(1, 4);
    for b in &w.main[5..=6] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 6);
    n.wait_synced(1, 6);
    let key = |h: usize| [b'l', u8::try_from(h % 2).unwrap()];
    let hash = |h: usize| Some(w.main[h].hash.as_bytes().to_vec());
    let (viewed, plain) = (viewed.current().unwrap(), plain.current().unwrap());
    assert!(viewed.view.is_some() && plain.view.is_none());
    assert_eq!((viewed.get(&key(6)), viewed.get(&key(5))), (hash(6), hash(5)));
    assert_eq!((plain.get(&key(4)), plain.get(&key(3))), (hash(4), hash(3)), "L's rows");
    n.flush();
    assert_eq!((plain.get(&key(6)), plain.get(&key(5))), (hash(6), hash(5)), "committed");
    n.host.stop();
}

/// The timestamp index's block times: 1000 + 10 per height, except height 6 at height 5's time.
fn block_time(h: u32) -> u32 {
    1000 + 10
        * if h == 6 {
            5
        } else {
            h
        }
}

/// The recording's block reads, with their holds and failures, returning a block whose header
/// has [`block_time`].
struct Timed(Arc<Source>);

impl BlockSource for Timed {
    fn block(&self, b: &BlockRef) -> Result<Arc<Block>, SubscriberError> {
        self.0.block(b)?;
        let base = BlockHeader::default();
        let header = BlockHeader::new(
            0x2000_0000,
            base.prev_hash(),
            base.merkle_root(),
            block_time(b.height),
            0x207f_ffff,
            b.height,
        );
        Ok(Arc::new(Block::new(Header::new(header), Vec::new())))
    }

    fn undo(&self, b: &BlockRef) -> Result<Vec<u8>, SubscriberError> {
        self.0.undo(b)
    }
}

/// The timestamp index on its own [`Disk`]; `view` overrides `keyed_reader` to take the view.
struct TsSpec {
    name: &'static str,
    disk: Arc<Disk>,
    source: Arc<Source>,
    view: bool,
    config: DriverConfig,
}

impl IndexSpec for TsSpec {
    type Data = TimestampIndexData<ProbeEngine>;
    type ReadOnly = Db;
    type Reader = dyn TimestampIndexReader;

    fn name(&self) -> &'static str {
        self.name
    }

    fn db_dir(&self) -> PathBuf {
        self.disk.dir.clone()
    }

    fn rows(&self) -> &'static RowSchema {
        &TIMESTAMPINDEX_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        Ok(self.disk.open(false))
    }

    fn read_only_reader(
        &self,
        db: Arc<Db>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TimestampIndexReader> {
        Arc::new(StoredTimestampIndex::read_only(db, status))
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        Ok(self.disk.open(true).expect("created"))
    }

    fn data(&self, _: &Arc<Db>) -> Result<Self::Data, IndexError> {
        Ok(TimestampIndexData::new())
    }

    fn reader(
        &self,
        engine: Arc<Db>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TimestampIndexReader> {
        Arc::new(StoredTimestampIndex::read_only(engine, status))
    }

    fn keyed_reader(
        &self,
        view: KeyedView<ProbeEngine>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TimestampIndexReader> {
        if !self.view {
            return self.reader(Arc::clone(view.engine()), status);
        }
        Arc::new(StoredTimestampIndex::keyed(view, status))
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        Arc::new(Timed(Arc::clone(&self.source)))
    }

    fn config(&self) -> DriverConfig {
        self.config
    }
}

impl World {
    fn ts_disk(&self, name: &str) -> Arc<Disk> {
        self.index_disk(name, &TIMESTAMPINDEX_DB)
    }

    fn index_disk(&self, name: &str, schema: &'static DbSchema) -> Arc<Disk> {
        Arc::new(Disk {
            dir: self._tmp.path().join("indexes").join(name),
            schema,
            db: Mutex::new(None),
            latch: self.latch.clone(),
            sink: Arc::clone(&self.sink),
        })
    }

    fn ts(&self, name: &'static str, disk: &Arc<Disk>, view: bool) -> TsSpec {
        TsSpec {
            name,
            disk: Arc::clone(disk),
            source: Arc::clone(&self.source),
            view,
            config: config(),
        }
    }
}

/// Core's `ReadRange` over `path` (genesis first): the blocks above genesis with a time in
/// `[low, high]`, by time, then by hash bytes.
fn ts_expected(path: &[BlockRef], high: u32, low: u32) -> Vec<BlockHash> {
    let mut rows: Vec<_> = path
        .iter()
        .filter(|b| b.height > 0 && (low..=high).contains(&block_time(b.height)))
        .map(|b| (block_time(b.height), *b.hash.as_bytes(), b.hash))
        .collect();
    rows.sort();
    rows.into_iter().map(|r| r.2).collect()
}

fn ts_all(r: &dyn TimestampIndexReader) -> Vec<BlockHash> {
    r.block_hashes(u32::MAX, 0).unwrap()
}

/// IX2-1: an index enabled on a synced node catches up from genesis, then answers Core's
/// `GetBlockHashes`: both bounds inclusive, equal times in hash order, and empty for `low > high`
/// or a range above every row. Genesis has no row.
#[test]
fn the_timestamp_index_catches_up_and_reads_cores_ranges() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let disk = w.ts_disk("timestampindex");
    let r = n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    let all = ts_all(&*r);
    assert_eq!(all, ts_expected(&w.main, u32::MAX, 0));
    assert_eq!(all.len(), 11);
    assert!(!all.contains(&w.main[0].hash));
    assert_eq!(r.block_hashes(block_time(0), block_time(0)).unwrap(), []);
    let (t2, t4) = (block_time(2), block_time(4));
    assert_eq!(r.block_hashes(t4, t2).unwrap(), [w.main[2].hash, w.main[3].hash, w.main[4].hash]);
    let same = r.block_hashes(block_time(5), block_time(5)).unwrap();
    let mut pair = [w.main[5].hash, w.main[6].hash];
    pair.sort_by_key(|h| *h.as_bytes());
    assert_eq!(same, pair);
    assert_eq!(r.block_hashes(block_time(7), block_time(7)).unwrap(), [w.main[7].hash]);
    assert_eq!(r.block_hashes(t2, t4).unwrap(), []);
    assert_eq!(r.block_hashes(u32::MAX, block_time(11) + 1).unwrap(), []);
    assert_eq!(r.block_hashes(block_time(11), block_time(11)).unwrap(), [w.main[11].hash]);
    n.host.stop();
}

/// A reorg rewinds the old branch's rows, at or below the locator (from the DB) and above it
/// (from the journal): no hash of the disconnected blocks is returned, before or after the commit
/// and after a restart.
#[test]
fn a_reorg_removes_the_old_branch_rows_at_and_above_the_locator() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let disk = w.ts_disk("timestampindex");
    let r = n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    assert_eq!(disk.locator(), Some(w.main[8].hash), "7 and 8 are at or below L");
    for b in &w.main[9..=10] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 10);
    assert_eq!(ts_all(&*r), ts_expected(&w.main[..=10], u32::MAX, 0));
    for _ in 7..=10 {
        n.feeds.disconnect();
    }
    let fork = w.main[6];
    let chain: Vec<_> = w.tree.path(fork).into_iter().chain(w.tree.branch(fork, 5)).collect();
    for b in &chain[7..] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 11);
    let want = ts_expected(&chain, u32::MAX, 0);
    let stale = |got: &[BlockHash]| w.main[7..=10].iter().any(|b| got.contains(&b.hash));
    for when in ["before the commit", "after the commit"] {
        let got = ts_all(&*r);
        assert_eq!(got, want, "{when}");
        assert!(!stale(&got), "{when}");
        n.flush();
    }
    n.host.stop();

    let mut n = w.node(&chain, false);
    let r = n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    assert_eq!(ts_all(&*r), want, "the read-only reader after a restart");
    n.host.stop();
}

/// A restart re-delivers the blocks above the locator; a row planted in the DB for one of them
/// (the driver itself writes keyed rows only in locator batches) is overwritten, not duplicated.
#[test]
fn re_delivery_after_a_restart_is_idempotent() {
    let w = World::new();
    let disk = w.ts_disk("timestampindex");
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[8].hash));
    let ahead = TimestampKey {
        time: block_time(9),
        hash: w.main[9].hash,
    };
    let db = disk.db();
    let mut b = db.batch();
    b.put(TIMESTAMP, &ahead.encode(), &[1]);
    db.write(b, Commit::Durable).unwrap();

    let mut n = w.node(&w.main, false);
    let r = n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    assert_eq!(ts_all(&*r), ts_expected(&w.main, u32::MAX, 0));
    n.flush();
    assert_eq!(ts_all(&*r), ts_expected(&w.main, u32::MAX, 0));
    assert_eq!(db.iter_prefix(TIMESTAMP, &[]).count(), 11);
    n.host.stop();
}

/// A restart mid catch-up serves the rows through the locator before open, then resumes there.
#[test]
fn a_timestamp_index_restart_mid_catch_up_resumes() {
    let w = World::new();
    let disk = w.ts_disk("timestampindex");
    let mut n = w.node(&w.main[..=10], false);
    n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    w.source.hold_from(7);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[7].hash));

    let mut n = w.node(&w.main[..=10], false);
    let r = n.host.register(w.ts("timestampindex", &disk, true)).unwrap();
    assert_eq!(n.summary(0), summary("timestampindex", false, 7));
    assert_eq!(ts_all(&*r), ts_expected(&w.main[..=7], u32::MAX, 0));
    n.host.open_all().unwrap();
    n.wait_synced(0, 10);
    assert_eq!(ts_all(&*r), ts_expected(&w.main[..=10], u32::MAX, 0));
    n.host.stop();
}

/// Core's `WritesEagerly`: a block's hash is returned once the index's `best_block()` reports it,
/// before any commit past the handoff, through the keyed view. The default `keyed_reader` reads
/// the DB, which has only the rows at L until the commit.
#[test]
fn a_timestamp_row_is_readable_once_its_block_is_reported() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let (vd, pd) = (w.ts_disk("ts-view"), w.ts_disk("ts-db"));
    let viewed = n.host.register(w.ts("ts-view", &vd, true)).unwrap();
    let plain = n.host.register(w.ts("ts-db", &pd, false)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 4);
    n.wait_synced(1, 4);
    for b in &w.main[5..=6] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 6);
    n.wait_synced(1, 6);
    let to = |h: usize| ts_expected(&w.main[..=h], u32::MAX, 0);
    assert_eq!(ts_all(&*viewed), to(6));
    assert_eq!(ts_all(&*plain), to(4), "L's rows");
    n.flush();
    assert_eq!(ts_all(&*plain), to(6), "committed");
    n.host.stop();
}

/// One spent-index row: the output and the input that spent it.
type Spent = (SpentIndexKey, SpentIndexValue);

/// A block of the spent index's chain and its undo, with the rows Core's `CustomAppend` writes for
/// it. Above genesis, `a` spends output 0 of txid `[h; 32]` on every branch and output 1 of a txid
/// equal to the block's hash on its branch alone, so each branch's `a` differs; `b` spends `a`'s
/// output 0 in the same block.
fn spending_block(b: &BlockRef) -> (Block, Vec<u8>, Vec<Spent>) {
    let coinbase = fixture::coinbase(b.height);
    if b.height == 0 {
        return (fixture::block(vec![coinbase]), fixture::undo(vec![]), Vec::new());
    }
    let h = u8::try_from(b.height).unwrap();
    let key = |txid: Txid, index| SpentIndexKey {
        txid,
        index,
    };
    let shared = key(Txid::from([h; 32]), 0);
    let own = key(Txid::from(*b.hash.as_bytes()), 1);
    let a = fixture::spend(&[shared, own], b.height);
    let created = key(a.txid(), 0);
    let tx_b = fixture::spend(&[created], b.height);
    let amount = |n: i64| n * 100 + i64::from(h);
    let undo = fixture::undo(vec![
        vec![Coin::new(amount(1), &P2PKH, 0, false), Coin::new(amount(2), &P2SH, 0, true)],
        vec![Coin::new(amount(3), &[0x51], b.height, false)],
    ]);
    let value = |txid, input_index, n, address_type, bytes: &[u8]| SpentIndexValue {
        txid,
        input_index,
        height: i32::from(h),
        amount: amount(n),
        address_type,
        address_hash: AddressHash::new(bytes.try_into().unwrap()),
    };
    let rows = vec![
        (shared, value(a.txid(), 0, 1, AddressType::P2pkOrP2pkh, &P2PKH[3..23])),
        (own, value(a.txid(), 1, 2, AddressType::P2sh, &P2SH[2..22])),
        (created, value(tx_b.txid(), 0, 3, AddressType::Unknown, &[0; 20])),
    ];
    (fixture::block(vec![coinbase, a, tx_b]), undo, rows)
}

/// The recording's block reads, with their holds and failures, returning [`spending_block`].
struct Spending(Arc<Source>);

impl BlockSource for Spending {
    fn block(&self, b: &BlockRef) -> Result<Arc<Block>, SubscriberError> {
        self.0.block(b)?;
        Ok(Arc::new(spending_block(b).0))
    }

    fn undo(&self, b: &BlockRef) -> Result<Vec<u8>, SubscriberError> {
        Ok(spending_block(b).1)
    }
}

/// The spent index on its own [`Disk`]; `view` overrides `keyed_reader` to take the view.
struct SpentSpec {
    name: &'static str,
    disk: Arc<Disk>,
    source: Arc<Source>,
    view: bool,
}

impl IndexSpec for SpentSpec {
    type Data = SpentIndexData<ProbeEngine>;
    type ReadOnly = Db;
    type Reader = dyn SpentIndexReader;

    fn name(&self) -> &'static str {
        self.name
    }

    fn db_dir(&self) -> PathBuf {
        self.disk.dir.clone()
    }

    fn rows(&self) -> &'static RowSchema {
        &SPENTINDEX_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        Ok(self.disk.open(false))
    }

    fn read_only_reader(
        &self,
        db: Arc<Db>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn SpentIndexReader> {
        Arc::new(StoredSpentIndex::read_only(db, status))
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        Ok(self.disk.open(true).expect("created"))
    }

    fn data(&self, _: &Arc<Db>) -> Result<Self::Data, IndexError> {
        Ok(SpentIndexData::new())
    }

    fn reader(&self, engine: Arc<Db>, status: Arc<dyn IndexStatus>) -> Arc<dyn SpentIndexReader> {
        Arc::new(StoredSpentIndex::read_only(engine, status))
    }

    fn keyed_reader(
        &self,
        view: KeyedView<ProbeEngine>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn SpentIndexReader> {
        if !self.view {
            return self.reader(Arc::clone(view.engine()), status);
        }
        Arc::new(StoredSpentIndex::keyed(view, status))
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        Arc::new(Spending(Arc::clone(&self.source)))
    }

    fn config(&self) -> DriverConfig {
        config()
    }
}

impl World {
    fn sp(&self, name: &'static str, view: bool) -> (Arc<Disk>, SpentSpec) {
        let disk = self.index_disk(name, &SPENTINDEX_DB);
        let spec = self.sp_on(name, &disk, view);
        (disk, spec)
    }

    fn sp_on(&self, name: &'static str, disk: &Arc<Disk>, view: bool) -> SpentSpec {
        SpentSpec {
            name,
            disk: Arc::clone(disk),
            source: Arc::clone(&self.source),
            view,
        }
    }
}

/// The rows of `blocks`, in block order.
fn sp_rows(blocks: &[BlockRef]) -> Vec<Spent> {
    blocks.iter().flat_map(|b| spending_block(b).2).collect()
}

/// Every row of `path` reads its value.
fn sp_reads(r: &dyn SpentIndexReader, path: &[BlockRef], when: &str) {
    for (key, value) in sp_rows(path) {
        assert_eq!(r.spent_info(&key).unwrap(), Some(value), "{key:?} {when}");
    }
}

/// IX2-3: an index enabled on a synced node catches up from genesis, then answers Core's
/// `GetSpentInfo` for every input above genesis, including an output created and spent in the same
/// block; an unspent output reads `None`.
#[test]
fn the_spent_index_catches_up_and_reads_each_spender() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let (_disk, spec) = w.sp("spentindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    assert_eq!(sp_rows(&w.main).len(), 33);
    sp_reads(&*r, &w.main, "after the catch-up");
    let unspent = SpentIndexKey {
        txid: Txid::from([1; 32]),
        index: 1,
    };
    assert_eq!(r.spent_info(&unspent).unwrap(), None);
    n.host.stop();
}

/// A reorg rewinds the old branch's rows at or below the locator (7 and 8, from the DB) and above
/// it (9 and 10, from the journal): the outputs only the old branch spent read `None`, and the
/// outputs both branches spend read the new branch's spender, before and after the commit and
/// after a restart.
#[test]
fn a_spent_index_reorg_rewinds_the_old_branch_at_and_above_the_locator() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let (disk, spec) = w.sp("spentindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    assert_eq!(disk.locator(), Some(w.main[8].hash), "7 and 8 are at or below L");
    for b in &w.main[9..=10] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 10);
    sp_reads(&*r, &w.main[..=10], "before the reorg");
    for _ in 7..=10 {
        n.feeds.disconnect();
    }
    let fork = w.main[6];
    let chain: Vec<_> = w.tree.path(fork).into_iter().chain(w.tree.branch(fork, 5)).collect();
    for b in &chain[7..] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 11);
    let old: Vec<_> = sp_rows(&w.main[7..=10]);
    let check = |r: &dyn SpentIndexReader, when: &str| {
        sp_reads(r, &chain, when);
        for (key, value) in &old {
            let got = r.spent_info(key).unwrap();
            if key.txid == Txid::from([u8::try_from(value.height).unwrap(); 32]) {
                assert_ne!(got.unwrap().txid, value.txid, "{key:?} {when}");
            } else {
                assert_eq!(got, None, "{key:?} {when}");
            }
        }
    };
    check(&*r, "before the commit");
    n.flush();
    check(&*r, "after the commit");
    n.host.stop();

    let mut n = w.node(&chain, false);
    let r = n.host.register(w.sp_on("spentindex", &disk, true)).unwrap();
    check(&*r, "from the read-only reader after a restart");
    n.host.stop();
}

/// Blocks at or below the locator are taken off and none follows: once the feeds are drained, the
/// outputs only they spent read `None`.
#[test]
fn a_spent_index_forgets_removed_blocks_with_none_to_follow() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let (disk, spec) = w.sp("spentindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    n.flush();
    assert_eq!(disk.locator(), Some(w.main[11].hash));
    let feeds = n.host.feeds();
    for kept in [10, 8] {
        while n.feeds.tip().unwrap().height > kept {
            n.feeds.disconnect();
        }
        n.settle();
        feeds.drain();
        let next = kept as usize + 1;
        assert_eq!(n.summary(0), summary("spentindex", true, kept));
        sp_reads(&*r, &w.main[..next], "still on the chain");
        for (key, _) in sp_rows(&w.main[next..]) {
            assert_eq!(r.spent_info(&key).unwrap(), None, "{key:?} with {kept} kept");
        }
    }
    n.host.stop();
    feeds.drain();
}

/// Until the rewind commit of removed blocks, their rows are still read: the index reports the old
/// height, and a wait for its feed goes on. The commit waits for the end of V's operation, which wakes
/// the parked thread; it is held in its read of the last block then.
#[test]
fn a_spent_index_reports_a_lower_height_only_once_rewound() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let (_disk, spec) = w.sp("spentindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    n.flush();
    w.source.hold_from(9);
    for _ in 0..3 {
        n.feeds.disconnect();
    }
    let feeds = n.host.feeds();
    let waiter = thread::spawn(move || feeds.drain());
    let queued = |id| n.feeds.queued(SubscriberId(id));
    wait_for("the disconnects to be taken", || (0..4).all(|id| queued(id) == 0));
    thread::sleep(Duration::from_millis(50));
    assert!(!*w.source.held.lock().unwrap(), "no commit while V goes on");
    assert!(r.block_until_synced(), "no wait while V goes on");
    n.settle();
    w.source.wait_held();
    let reader = Arc::clone(&r);
    let caller = thread::spawn(move || reader.block_until_synced());
    thread::sleep(Duration::from_millis(50));
    let waited = !waiter.is_finished() && !caller.is_finished();
    let during = n.summary(0);
    let consumed = r.consumed_tip().map(|(height, _)| height);
    w.source.lift();
    assert!(waited, "the rewind is not written");
    assert_eq!((during, consumed), (summary("spentindex", true, 11), Some(11)));
    waiter.join().unwrap();
    assert!(caller.join().unwrap());
    assert_eq!(n.summary(0), summary("spentindex", true, 8));
    sp_reads(&*r, &w.main[..=8], "still on the chain");
    for (key, _) in sp_rows(&w.main[9..]) {
        assert_eq!(r.spent_info(&key).unwrap(), None, "{key:?}");
    }
    n.host.stop();
}

/// V stops on an operation that failed half-way, so no end and no rewind follow its disconnects:
/// the shutdown's interrupt ends the wait for them.
#[test]
fn an_interrupt_ends_the_wait_for_a_rewind_that_never_comes() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let (_disk, spec) = w.sp("spentindex", true);
    n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    n.flush();
    n.feeds.disconnect();
    let feeds = n.host.feeds();
    let waiter = thread::spawn(move || feeds.drain());
    wait_for("the disconnect to be taken", || n.feeds.queued(SubscriberId(0)) == 0);
    thread::sleep(Duration::from_millis(50));
    assert!(!waiter.is_finished(), "the rewind is due");
    n.host.interrupt();
    wait_for("the wait to end", || waiter.is_finished());
    waiter.join().unwrap();
    n.host.stop();
}

/// A restart re-delivers the blocks above the locator; a row planted in the DB for one of them is
/// overwritten with the same key, not duplicated.
#[test]
fn spent_index_re_delivery_after_a_restart_is_idempotent() {
    let w = World::new();
    let (disk, spec) = w.sp("spentindex", true);
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[8].hash));
    let (key, value) = spending_block(&w.main[9]).2[0];
    let planted = SpentIndexValue {
        txid: Txid::from([0xee; 32]),
        ..value
    };
    let db = disk.db();
    let mut b = db.batch();
    b.put(SPENT, &key.encode(), &planted.encode());
    db.write(b, Commit::Durable).unwrap();

    let mut n = w.node(&w.main, false);
    let r = n.host.register(w.sp_on("spentindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    sp_reads(&*r, &w.main, "before the commit");
    n.flush();
    sp_reads(&*r, &w.main, "after the commit");
    assert_eq!(db.iter_prefix(SPENT, &[]).count(), 33);
    n.host.stop();
}

/// A restart mid catch-up serves the rows through the locator before open, then resumes there.
#[test]
fn a_spent_index_restart_mid_catch_up_resumes() {
    let w = World::new();
    let (disk, spec) = w.sp("spentindex", true);
    let mut n = w.node(&w.main[..=10], false);
    n.host.register(spec).unwrap();
    w.source.hold_from(7);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[7].hash));

    let mut n = w.node(&w.main[..=10], false);
    let r = n.host.register(w.sp_on("spentindex", &disk, true)).unwrap();
    assert_eq!(n.summary(0), summary("spentindex", false, 7));
    sp_reads(&*r, &w.main[..=7], "before open");
    let (key, _) = spending_block(&w.main[8]).2[1];
    assert_eq!(r.spent_info(&key).unwrap(), None, "above the locator before open");
    n.host.open_all().unwrap();
    n.wait_synced(0, 10);
    sp_reads(&*r, &w.main[..=10], "after the resume");
    n.host.stop();
}

/// Core's `WritesEagerly`: a spent output reads `Some` once the index's `best_block()` reports the
/// spending block, before any commit past the handoff, through the keyed view. The default
/// `keyed_reader` reads the DB, which has only the rows at L until the commit.
#[test]
fn a_spent_row_is_readable_once_its_block_is_reported() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let (_vd, view) = w.sp("sp-view", true);
    let (_pd, db) = w.sp("sp-db", false);
    let viewed = n.host.register(view).unwrap();
    let plain = n.host.register(db).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 4);
    n.wait_synced(1, 4);
    for b in &w.main[5..=6] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 6);
    n.wait_synced(1, 6);
    sp_reads(&*viewed, &w.main[..=6], "through the view");
    sp_reads(&*plain, &w.main[..=4], "L's rows");
    for (key, _) in sp_rows(&w.main[5..=6]) {
        assert_eq!(plain.spent_info(&key).unwrap(), None, "{key:?} before the commit");
    }
    n.flush();
    sp_reads(&*plain, &w.main[..=6], "committed");
    n.host.stop();
}

/// The address index chain's three addresses: the coinbases pay `M`, each block's `a` pays `S`, and
/// its `b` pays `R`.
fn ad_scripts() -> [Vec<u8>; 3] {
    [p2pkh(0x31), p2sh(0x32), p2pkh(0x33)]
}

fn ad_address(script: &[u8]) -> (AddressType, AddressHash) {
    let (address_type, bytes) = address_bytes_from_script(script).unwrap();
    (address_type, AddressHash::new(bytes))
}

/// Block `b`'s coinbase: it pays `M` and an `OP_RETURN`, its txid set by the block's ID.
fn ad_coinbase(b: &BlockRef) -> dash_consensus::TxRef {
    let [m, ..] = ad_scripts();
    let h = i64::from(b.height);
    crate::addressindex_db::fixture::tx(&[], &[(5_000 + h, &m), (0, &[0x6a])], b.id.0)
}

/// A block of the address index's chain and its undo, with the history rows, the created and the
/// spent outputs of Core's `CustomAppend`. Above genesis, `a` spends the parent's coinbase output
/// (a non-standard output at height 1) and pays `S` and a non-standard script; `b` spends `a`'s
/// `S` output in the same block and pays `R`. Each block's txids are its own.
struct AdBlock {
    block: Block,
    undo: Vec<u8>,
    history: Vec<(AddressIndexKey, i64)>,
    created: Vec<(AddressUnspentKey, AddressUnspentValue)>,
    spent: Vec<AddressUnspentKey>,
}

fn ad_block(tree: &TreeIndex, b: &BlockRef) -> AdBlock {
    let tx = crate::addressindex_db::fixture::tx;
    let [m, s, r] = ad_scripts();
    let cb = ad_coinbase(b);
    let mut out = AdBlock {
        block: fixture::block(vec![Arc::clone(&cb)]),
        undo: fixture::undo(vec![]),
        history: Vec::new(),
        created: Vec::new(),
        spent: Vec::new(),
    };
    if b.height == 0 {
        return out;
    }
    let (h, height) = (i64::from(b.height), b.height as i32);
    let parent = (b.height > 1).then(|| w_parent(tree, b));
    let (spent, coin) = match &parent {
        Some(p) => ((ad_coinbase(p).txid(), 0), Coin::new(5_000 + h - 1, &m, p.height, true)),
        None => ((Txid::from([0xee; 32]), 0), Coin::new(1, &[0x51], 0, false)),
    };
    let a = tx(&[spent], &[(4_000 + h, &s), (1, &[0x51])], b.id.0);
    let tx_b = tx(&[(a.txid(), 0)], &[(3_000 + h, &r)], b.id.0);
    out.undo = fixture::undo(vec![vec![coin], vec![Coin::new(4_000 + h, &s, b.height, false)]]);
    let history = |script: &[u8], pos, txid, spent| {
        let (address_type, address_bytes) = ad_address(script);
        AddressIndexKey {
            address_type,
            address_bytes,
            block_height: height,
            block_tx_pos: pos,
            tx_hash: txid,
            tx_index: 0,
            tx_spent: spent,
        }
    };
    let unspent = |script: &[u8], txid| {
        let (address_type, address_bytes) = ad_address(script);
        AddressUnspentKey {
            address_type,
            address_bytes,
            tx_hash: txid,
            tx_index: 0,
        }
    };
    let value = |amount, script: &[u8]| AddressUnspentValue {
        amount,
        tx_script: script.to_vec(),
        block_height: height,
    };
    if parent.is_some() {
        out.history.push((history(&m, 1, a.txid(), true), -(5_000 + h - 1)));
        out.spent.push(unspent(&m, spent.0));
    }
    out.history.extend([
        (history(&s, 1, a.txid(), false), 4_000 + h),
        (history(&s, 2, tx_b.txid(), true), -(4_000 + h)),
        (history(&r, 2, tx_b.txid(), false), 3_000 + h),
        (history(&m, 0, cb.txid(), false), 5_000 + h),
    ]);
    out.created.extend([
        (unspent(&s, a.txid()), value(4_000 + h, &s)),
        (unspent(&r, tx_b.txid()), value(3_000 + h, &r)),
        (unspent(&m, cb.txid()), value(5_000 + h, &m)),
    ]);
    out.spent.push(unspent(&s, a.txid()));
    out.block = fixture::block(vec![cb, a, tx_b]);
    out
}

fn w_parent(tree: &TreeIndex, b: &BlockRef) -> BlockRef {
    tree.path(*b)[b.height as usize - 1]
}

/// The recording's block reads, with their holds and failures, returning [`ad_block`].
struct Addressed(Arc<Source>, TreeIndex);

impl BlockSource for Addressed {
    fn block(&self, b: &BlockRef) -> Result<Arc<Block>, SubscriberError> {
        self.0.block(b)?;
        Ok(Arc::new(ad_block(&self.1, b).block))
    }

    fn undo(&self, b: &BlockRef) -> Result<Vec<u8>, SubscriberError> {
        Ok(ad_block(&self.1, b).undo)
    }
}

type AdView = Arc<Mutex<Option<KeyedView<ProbeEngine>>>>;

/// The address index on its own [`Disk`]; `view` overrides `keyed_reader` to take the view, which
/// it also keeps for full scans.
struct AdSpec {
    name: &'static str,
    disk: Arc<Disk>,
    source: Arc<Source>,
    tree: TreeIndex,
    view: bool,
    kept: AdView,
}

impl IndexSpec for AdSpec {
    type Data = AddressIndexData<ProbeEngine>;
    type ReadOnly = Db;
    type Reader = dyn AddressIndexReader;

    fn name(&self) -> &'static str {
        self.name
    }

    fn db_dir(&self) -> PathBuf {
        self.disk.dir.clone()
    }

    fn rows(&self) -> &'static RowSchema {
        &ADDRESSINDEX_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<Db>>, IndexError> {
        Ok(self.disk.open(false))
    }

    fn read_only_reader(
        &self,
        db: Arc<Db>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn AddressIndexReader> {
        Arc::new(StoredAddressIndex::read_only(db, status))
    }

    fn engine(&self) -> Result<Arc<Db>, IndexError> {
        Ok(self.disk.open(true).expect("created"))
    }

    fn data(&self, _: &Arc<Db>) -> Result<Self::Data, IndexError> {
        Ok(AddressIndexData::new())
    }

    fn reader(&self, engine: Arc<Db>, status: Arc<dyn IndexStatus>) -> Arc<dyn AddressIndexReader> {
        Arc::new(StoredAddressIndex::read_only(engine, status))
    }

    fn keyed_reader(
        &self,
        view: KeyedView<ProbeEngine>,
        status: Arc<dyn IndexStatus>,
    ) -> Arc<dyn AddressIndexReader> {
        if !self.view {
            return self.reader(Arc::clone(view.engine()), status);
        }
        *self.kept.lock().unwrap() = Some(view.clone());
        Arc::new(StoredAddressIndex::keyed(view, status))
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        Arc::new(Addressed(Arc::clone(&self.source), self.tree.clone()))
    }

    fn config(&self) -> DriverConfig {
        config()
    }
}

impl World {
    fn ad(&self, name: &'static str, view: bool) -> (Arc<Disk>, AdSpec) {
        let disk = self.index_disk(name, &ADDRESSINDEX_DB);
        let spec = self.ad_on(name, &disk, view);
        (disk, spec)
    }

    fn ad_on(&self, name: &'static str, disk: &Arc<Disk>, view: bool) -> AdSpec {
        AdSpec {
            name,
            disk: Arc::clone(disk),
            source: Arc::clone(&self.source),
            tree: self.tree.clone(),
            view,
            kept: Arc::default(),
        }
    }
}

/// `script`'s history over `path` (genesis first), in key order.
fn ad_history(w: &World, path: &[BlockRef], script: &[u8]) -> Vec<(AddressIndexKey, i64)> {
    let address = ad_address(script);
    let mut rows: Vec<_> = path
        .iter()
        .flat_map(|b| ad_block(&w.tree, b).history)
        .filter(|(k, _)| (k.address_type, k.address_bytes) == address)
        .collect();
    rows.sort_by_key(|(k, _)| k.encode());
    rows
}

/// `script`'s unspent outputs after `path`, each block's outputs created and then its spends
/// applied, in key order.
fn ad_unspent(
    w: &World,
    path: &[BlockRef],
    script: &[u8],
) -> Vec<(AddressUnspentKey, AddressUnspentValue)> {
    let mut set = std::collections::BTreeMap::new();
    for b in path {
        let block = ad_block(&w.tree, b);
        set.extend(block.created.into_iter().map(|(k, v)| (k.encode(), (k, v))));
        block.spent.iter().for_each(|k| drop(set.remove(&k.encode())));
    }
    let address = ad_address(script);
    set.into_values().filter(|(k, _)| (k.address_type, k.address_bytes) == address).collect()
}

/// Every address's history and unspent outputs read as `path` leaves them.
fn ad_reads(w: &World, r: &dyn AddressIndexReader, path: &[BlockRef], when: &str) {
    for script in ad_scripts() {
        let (t, bytes) = ad_address(&script);
        let history = r.address_index(t, bytes, 0, 0).unwrap();
        assert_eq!(history, ad_history(w, path, &script), "{t:?} history {when}");
        let unspent = r.address_unspent(t, bytes).unwrap();
        assert_eq!(unspent, ad_unspent(w, path, &script), "{t:?} unspent {when}");
    }
}

/// IX2-7: an index enabled on a synced node catches up from genesis, then answers Core's
/// `GetAddressIndex` ranges and `GetAddressUnspentIndex`: a start counts only with an end, the end
/// is inclusive, an output created and spent in one block is no longer unspent, and an address
/// with no rows reads empty.
#[test]
fn the_address_index_catches_up_and_reads_cores_ranges() {
    let w = World::new();
    let mut n = w.node(&w.main, false);
    let (_disk, spec) = w.ad("addressindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    ad_reads(&w, &*r, &w.main, "after the catch-up");
    let [m, s, r_script] = ad_scripts();
    let (t, bytes) = ad_address(&m);
    let all = ad_history(&w, &w.main, &m);
    assert_eq!(all.len(), 11 + 10);
    let within = |lo: i32, hi: i32| -> Vec<_> {
        all.iter().filter(|(k, _)| (lo..=hi).contains(&k.block_height)).copied().collect()
    };
    assert_eq!(r.address_index(t, bytes, 3, 6).unwrap(), within(3, 6));
    assert_eq!(r.address_index(t, bytes, 3, 0).unwrap(), all, "a start with no end is ignored");
    assert_eq!(r.address_index(t, bytes, 0, 6).unwrap(), within(0, 6));
    assert_eq!(r.address_index(t, bytes, 6, 6).unwrap(), within(6, 6), "the end is inclusive");
    assert_eq!(within(6, 6).len(), 2);
    assert_eq!(r.address_index(t, bytes, 12, 20).unwrap(), []);
    let unspent = r.address_unspent(t, bytes).unwrap();
    assert_eq!(unspent.len(), 1);
    assert_eq!(
        (unspent[0].0.tx_hash, unspent[0].1.block_height),
        (ad_coinbase(&w.main[11]).txid(), 11)
    );
    assert_eq!(r.address_unspent(ad_address(&s).0, ad_address(&s).1).unwrap(), []);
    let (rt, rb) = ad_address(&r_script);
    let mut heights: Vec<_> =
        r.address_unspent(rt, rb).unwrap().iter().map(|(_, v)| v.block_height).collect();
    heights.sort_unstable();
    assert_eq!(heights, (1..=11).collect::<Vec<_>>());
    let (et, eb) = ad_address(&p2pkh(0x39));
    assert_eq!(r.address_index(et, eb, 0, 0).unwrap(), []);
    assert_eq!(r.address_unspent(et, eb).unwrap(), []);
    n.host.stop();
}

/// A reorg rewinds the old branch at or below the locator (7 and 8, from the DB) and above it (9
/// and 10, from the journal): the old branch's spent outputs are unspent again until the new branch
/// spends them, its receives are gone, and the history is the new branch's alone, before and after
/// the commit and after a restart.
#[test]
fn an_address_index_reorg_restores_spent_outputs_and_drops_old_receives() {
    let w = World::new();
    let mut n = w.node(&w.main[..=8], false);
    let (disk, spec) = w.ad("addressindex", true);
    let r = n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    assert_eq!(disk.locator(), Some(w.main[8].hash), "7 and 8 are at or below L");
    for b in &w.main[9..=10] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 10);
    ad_reads(&w, &*r, &w.main[..=10], "before the reorg");
    for _ in 7..=10 {
        n.feeds.disconnect();
    }
    n.settle();
    n.wait_synced(0, 6);
    n.flush();
    ad_reads(&w, &*r, &w.main[..=6], "at the fork");
    let fork = w.main[6];
    let chain: Vec<_> = w.tree.path(fork).into_iter().chain(w.tree.branch(fork, 5)).collect();
    for b in &chain[7..] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 11);
    let [m, ..] = ad_scripts();
    let old: Vec<_> = w.main[7..=10].iter().flat_map(|b| ad_block(&w.tree, b).created).collect();
    let check = |r: &dyn AddressIndexReader, when: &str| {
        ad_reads(&w, r, &chain, when);
        let (t, bytes) = ad_address(&m);
        assert_eq!(
            r.address_unspent(t, bytes).unwrap(),
            [(ad_block(&w.tree, &chain[11]).created[2].clone())],
            "{when}"
        );
        for script in ad_scripts() {
            let (t, bytes) = ad_address(&script);
            let unspent = r.address_unspent(t, bytes).unwrap();
            assert!(old.iter().all(|o| !unspent.contains(o)), "{t:?} {when}");
            let history = r.address_index(t, bytes, 0, 0).unwrap();
            let old_txids: Vec<_> = old.iter().map(|(k, _)| k.tx_hash).collect();
            assert!(history.iter().all(|(k, _)| !old_txids.contains(&k.tx_hash)), "{when}");
        }
    };
    check(&*r, "before the commit");
    n.flush();
    check(&*r, "after the commit");
    n.host.stop();

    let mut n = w.node(&chain, false);
    let r = n.host.register(w.ad_on("addressindex", &disk, true)).unwrap();
    check(&*r, "from the read-only reader after a restart");
    n.host.stop();
}

/// A restart re-delivers the blocks above the locator; rows planted in the DB for one of them are
/// overwritten with the same keys, not duplicated.
#[test]
fn address_index_re_delivery_after_a_restart_is_idempotent() {
    let w = World::new();
    let (disk, spec) = w.ad("addressindex", true);
    let mut n = w.node(&w.main[..=8], false);
    n.host.register(spec).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 8);
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[8].hash));
    let ahead = ad_block(&w.tree, &w.main[9]);
    let db = disk.db();
    let mut b = db.batch();
    b.put(HISTORY, &ahead.history[0].0.encode(), &encode_history_value(1));
    let (key, value) = &ahead.created[1];
    let planted = AddressUnspentValue {
        amount: 1,
        ..value.clone()
    };
    b.put(UNSPENT, &key.encode(), &planted.encode());
    db.write(b, Commit::Durable).unwrap();

    let mut n = w.node(&w.main, false);
    let r = n.host.register(w.ad_on("addressindex", &disk, true)).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 11);
    ad_reads(&w, &*r, &w.main, "before the commit");
    n.flush();
    ad_reads(&w, &*r, &w.main, "after the commit");
    let history: usize = ad_scripts().iter().map(|s| ad_history(&w, &w.main, s).len()).sum();
    let unspent: usize = ad_scripts().iter().map(|s| ad_unspent(&w, &w.main, s).len()).sum();
    assert_eq!(db.iter_prefix(HISTORY, &[]).count(), history);
    assert_eq!(db.iter_prefix(UNSPENT, &[]).count(), unspent);
    n.host.stop();
}

/// A restart mid catch-up serves the rows through the locator before open, then resumes there.
#[test]
fn an_address_index_restart_mid_catch_up_resumes() {
    let w = World::new();
    let (disk, spec) = w.ad("addressindex", true);
    let mut n = w.node(&w.main[..=10], false);
    n.host.register(spec).unwrap();
    w.source.hold_from(7);
    n.host.open_all().unwrap();
    w.source.wait_held();
    n.host.interrupt();
    w.source.lift();
    n.host.stop();
    assert_eq!(disk.durable_locator(), Some(w.main[7].hash));

    let mut n = w.node(&w.main[..=10], false);
    let r = n.host.register(w.ad_on("addressindex", &disk, true)).unwrap();
    assert_eq!(n.summary(0), summary("addressindex", false, 7));
    ad_reads(&w, &*r, &w.main[..=7], "before open");
    n.host.open_all().unwrap();
    n.wait_synced(0, 10);
    ad_reads(&w, &*r, &w.main[..=10], "after the resume");
    n.host.stop();
}

/// Core's `WritesEagerly`: history and unspent rows read once the index's `best_block()` reports
/// their block, before any commit past the handoff, through the keyed view. The default
/// `keyed_reader` reads the DB, which has only the rows at L until the commit.
#[test]
fn address_rows_are_readable_once_their_block_is_reported() {
    let w = World::new();
    let mut n = w.node(&w.main[..=4], false);
    let (_vd, view) = w.ad("ad-view", true);
    let (_pd, db) = w.ad("ad-db", false);
    let viewed = n.host.register(view).unwrap();
    let plain = n.host.register(db).unwrap();
    n.host.open_all().unwrap();
    n.wait_synced(0, 4);
    n.wait_synced(1, 4);
    for b in &w.main[5..=6] {
        n.feeds.connect(*b);
    }
    n.wait_synced(0, 6);
    n.wait_synced(1, 6);
    ad_reads(&w, &*viewed, &w.main[..=6], "through the view");
    ad_reads(&w, &*plain, &w.main[..=4], "L's rows");
    n.flush();
    ad_reads(&w, &*plain, &w.main[..=6], "committed");
    n.host.stop();
}

type Dump = [Vec<(Vec<u8>, Vec<u8>)>; 2];

fn ad_dump_db(disk: &Disk) -> Dump {
    let db = disk.db();
    [HISTORY, UNSPENT].map(|cf: Cf| db.iter_prefix(cf, &[]).collect::<Result<Vec<_>, _>>().unwrap())
}

fn ad_dump_view(kept: &AdView) -> Dump {
    let view = kept.lock().unwrap().clone().expect("the keyed view");
    [HISTORY, UNSPENT].map(|cf| view.iter_prefix(cf, &[]).unwrap())
}

/// DEC-2141(b): connecting a block and rewinding it leaves both column families byte for byte as
/// they were, with the block above the locator (its journal entry is popped) and at it (Core's
/// reverse rewind runs over the DB). The block's `b` spends an output its `a` created, which a
/// forward rewind would leave behind as an unspent row.
#[test]
fn a_rewound_address_block_leaves_no_row_behind() {
    for at_l in [false, true] {
        let w = World::new();
        let mut n = w.node(&w.main[..=7], false);
        let (disk, spec) = w.ad("addressindex", true);
        let kept = Arc::clone(&spec.kept);
        n.host.register(spec).unwrap();
        n.host.open_all().unwrap();
        n.wait_synced(0, 7);
        assert_eq!(disk.locator(), Some(w.main[7].hash));
        let before = ad_dump_db(&disk);
        assert_eq!(ad_dump_view(&kept), before);
        assert!(before.iter().all(|rows| !rows.is_empty()));
        n.feeds.connect(w.main[8]);
        n.wait_synced(0, 8);
        if at_l {
            n.flush();
            assert_eq!(disk.locator(), Some(w.main[8].hash), "8 is at L");
        }
        assert_ne!(ad_dump_view(&kept), before);
        n.feeds.disconnect();
        n.settle();
        n.wait_synced(0, 7);
        n.flush();
        assert_eq!(disk.locator(), Some(w.main[7].hash));
        assert_eq!(ad_dump_view(&kept), before, "the view, block at L: {at_l}");
        assert_eq!(ad_dump_db(&disk), before, "the DB, block at L: {at_l}");
        n.host.stop();
    }
}

/// A scripted V's wait at its release point: until `done`, it serves each posted `FlushDue` with
/// W's flush at V's tip, as V's wait answers its bell (H3), and reads `wake` meanwhile. It gives
/// up after a minute with V's stop, so a broken wait fails the test instead of hanging it.
struct ServingV<'a> {
    n: &'a Node,
    waits: usize,
    flushes: usize,
}

impl ServiceWait for ServingV<'_> {
    fn wait(&mut self, _: &dashd_chainstate::chain::Barrier) -> Result<(), WaitError> {
        unreachable!("the host's hook waits only through wait_until")
    }

    fn wait_until(
        &mut self,
        wake: &crossbeam_channel::Receiver<()>,
        done: &mut dyn FnMut() -> bool,
    ) -> Result<(), WaitError> {
        self.waits += 1;
        let end = Instant::now() + Duration::from_secs(60);
        while !done() {
            if Instant::now() > end {
                return Err(WaitError::Disconnected);
            }
            if self.n.hub.take_flush_due() {
                self.n.flush();
                self.flushes += 1;
            }
            let _ = wake.recv_timeout(Duration::from_millis(5));
        }
        Ok(())
    }
}

/// BL-971's FlushDue hazard: a latched (journaled) index more than ten blocks behind V and blocked at its
/// journal limit with no commit cap posts `FlushDue` while V waits for it at the release point.
/// The wait serves the flush, the index commits, catches up to V's tip, and the hook returns.
#[test]
fn a_release_point_wait_serves_a_latched_index_blocked_at_its_limit() {
    let w = World::new();
    let mut n = w.node(&[], false);
    let disk = w.ts_disk("timestampindex");
    let ts = TsSpec {
        config: DriverConfig {
            d_max: Some(1),
            ..config()
        },
        ..w.ts("timestampindex", &disk, true)
    };
    n.host.register(ts).unwrap();
    n.host.open_all().unwrap();
    assert_eq!(n.summary(0), summary("timestampindex", true, 0), "latched");
    let signals = ValidationSignals::default();
    n.host.listen(&signals);
    w.source.hold_from(0);
    for b in &w.main {
        n.feeds.connect(*b);
    }
    w.source.wait_held();
    w.source.lift();
    wait_for("FlushDue at the index's limit", || n.hub.flush_due());
    let blocked = n.summary(0).best_block_height;
    let mut v = ServingV {
        n: &n,
        waits: 0,
        flushes: 0,
    };
    let r = signals.release_point(&mut v);
    let (waits, flushes) = (v.waits, v.flushes);
    let tip = u32::try_from(HEIGHTS - 1).unwrap();
    assert!(tip - blocked > 10, "blocked at {blocked}, more than ten behind {tip}");
    assert_eq!((r, waits), (Ok(()), 1), "the hook waited once and returned");
    assert!(flushes >= 1, "the wait served the index's FlushDue");
    assert_eq!(n.summary(0).best_block_height, tip, "the index reached V's tip");
    n.host.stop();
}
