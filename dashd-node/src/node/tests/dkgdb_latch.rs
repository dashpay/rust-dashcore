//! BL-1060 (DEC-2357): the dkgdb fails stop on the node's latch, which every other store of the
//! node shares (dash-kv `latch.rs`): its write failure refuses the node's later writes, and a
//! failure elsewhere refuses its writes. Core has no such latch: a dkgdb fault throws, and a
//! phase thread's ends the process.
// Core: v24.0.2 src/dbwrapper.cpp:261-268, src/util/thread.cpp:16-27

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt};

use dash_evo::types::ProTxHash;
use dash_kv::{AbortMark, Commit, ErrorKind, KvBatch as _, KvEngine, MemoryEngine, RecordingSink};
use dash_llmq::dkg::bls::{BlsPkValue, BlsSchemeKind, BlsSkValue, secret_to_public};
use dash_params::LlmqType;
use dash_primitives::{BlockHash, QuorumHash};
use dash_types::Numeric as _;
use dashd_chainstate::flush::{DKGDB_BARRIER_SITE, DKGDB_READ_SITE, DKGDB_WRITE_SITE, kept_site};
use dashd_quorums::dkg::seams::DkgStore;
use dashd_quorums::traits::{DkgChain, VerifiedContributions};
use dashd_quorums::{DKGDB_SCHEMA, DkgDb};
use dashd_store::{Cf, KvRead, RocksConfig, RocksEngine};

use super::txindex::started;
use super::*;

const OBSERVER: [&str; 3] = ["-dnsseed=0", "-fixedseeds=0", "-watchquorums=1"];

fn dkgdb_dir(dir: &Path) -> PathBuf {
    dir.join("regtest").join(init::dkg::DKGDB_DIR)
}

fn base() -> QuorumHash {
    QuorumHash::from([0x52; 32])
}

fn who(n: u32) -> ProTxHash {
    let mut bytes = [0xa0; 32];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    ProTxHash::from(bytes)
}

fn vvec(len: usize) -> Vec<BlsPkValue> {
    let sk = BlsSkValue::from_canonical(&[7; 32], BlsSchemeKind::Basic).unwrap();
    vec![secret_to_public(&sk); len]
}

/// The dkgdb's row column family.
fn rows_cf() -> Cf {
    let rows = DKGDB_SCHEMA.cfs.iter().position(|cf| cf.name == "dkg").unwrap();
    Cf::new(u16::try_from(rows).unwrap())
}

/// A `qdkg_V` row for `who` at [`base`] whose vvec does not read: a count of one, no key.
fn put_malformed_vvec(engine: &impl KvEngine, who: &ProTxHash) {
    let mut key = vec![6];
    key.extend_from_slice(b"qdkg_V");
    key.push(LlmqType::LlmqTest.to_base());
    key.extend_from_slice(base().as_bytes());
    key.extend_from_slice(who.as_bytes());
    let mut batch = engine.batch();
    batch.put(rows_cf(), &key, &[1]);
    engine.write(batch, Commit::Durable).unwrap();
}

/// The vvec read of `who` at [`base`] the quorum build makes.
fn verified(db: &impl VerifiedContributions, who: ProTxHash) -> bool {
    let base = BlockHash::from(*base().as_bytes());
    db.verified(LlmqType::LlmqTest, &base, &[who], &[true]).is_some()
}

/// A chain the dkgdb's writers and vvec reads never ask.
struct NoChain;

impl DkgChain for NoChain {
    fn members(&self, _: LlmqType, _: &BlockHash) -> Result<Vec<ProTxHash>, dash_dml::StoreError> {
        unreachable!("members")
    }

    fn height(&self, _: &BlockHash) -> Option<u32> {
        unreachable!("height")
    }

    fn active_height(&self) -> Option<i32> {
        unreachable!("active_height")
    }
}

fn chmod(dir: &Path, mode: u32) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The dkgdb's rows, read from its directory once the node has closed it.
fn stored_rows(dir: &Path) -> usize {
    let (engine, _) = RocksEngine::open(dir, &DKGDB_SCHEMA, &RocksConfig::default()).unwrap();
    engine.iter_prefix(rows_cf(), &[]).count()
}

/// A dkgdb write that fails (its directory read-only, so its memtable cannot be switched or
/// flushed) trips the node's latch with its own failure and its one `AbortNode`; the chainstate's
/// next write, the WAL sync of `ForceFlushStateToDisk`, is refused with that failure. The failure
/// is Core's uncaught throw on a DKG phase thread, one of its asserts (DEC-2364): neither shutdown
/// flush reports it again.
#[test]
fn a_dkgdb_write_failure_trips_the_node_latch_and_refuses_a_chainstate_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &OBSERVER);
    let dkgdb = dkgdb_dir(dir.path());
    let vvec = vvec(1024);
    {
        let mut store = &**node.dkg.as_ref().expect("an observer's DKG").db();
        chmod(&dkgdb, 0o555);
        let mut n = 0;
        while node.abort.reports() == 0 && n < 512 {
            store.write_vvec(LlmqType::LlmqTest, &base(), &who(n), &vvec);
            n += 1;
        }
        chmod(&dkgdb, 0o755);
        assert_eq!(node.abort.reports(), 1, "a write into a read-only directory fails (root?)");
        store.write_vvec(LlmqType::LlmqTest, &base(), &who(n), &vvec);
    }
    assert_eq!(node.abort.reports(), 1, "a refused write reports nothing");
    let failure = node.steps.latch().unwrap().tripped().cloned().expect("the node's latch");
    assert_eq!(failure.site, DKGDB_WRITE_SITE);
    assert_eq!(node.steps.chainstate().latched_kept(), Some(Kept::Assert));
    let refused = node.steps.chainstate().force_flush().expect_err("the chainstate's write");
    assert_eq!(refused, failure.message);
    node.interrupt();
    node.shutdown();
    assert_eq!(node.abort.reports(), 1, "the dkgdb's report alone, through shutdown");
}

/// Once a failure elsewhere has tripped the node's latch, a dkgdb write is refused: nothing is
/// written, and the refusal reports nothing (the failure's own report was made where it tripped).
#[test]
fn a_tripped_node_latch_refuses_a_dkgdb_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &OBSERVER);
    node.steps.chainstate().trip_latch(WRITE_SITE, "an earlier chainstate failure");
    {
        let mut store = &**node.dkg.as_ref().expect("an observer's DKG").db();
        store.write_vvec(LlmqType::LlmqTest, &base(), &who(0), &vvec(1));
    }
    assert_eq!(node.abort.reports(), 0, "a refused write reports nothing");
    node.interrupt();
    node.shutdown();
    drop(node);
    assert_eq!(stored_rows(&dkgdb_dir(dir.path())), 0, "the refused write wrote nothing");
}

/// DEC-2364: the flush table's dkgdb sites are the ones `DkgDb` latches at, each one of Core's
/// asserts. A write that fails latches at the write site and a vvec row that does not read at the
/// read site. `DkgDb` never makes a barrier call, so its barrier site is tied by `Sites`' naming
/// (`"<database> barrier"`), which the other two are checked to follow.
#[test]
fn the_flush_tables_dkgdb_sites_are_the_dkgdbs() {
    let latched = |engine: MemoryEngine, f: &dyn Fn(&DkgDb<MemoryEngine, NoChain>)| {
        let latch = dash_kv::GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let params = crate::chain::tests::regtest();
        let db = DkgDb::open(engine, false, params, NoChain, latch.clone(), sink.clone()).unwrap();
        f(&db);
        (latch.tripped().map(|f| f.site), sink.marks())
    };
    let engine = MemoryEngine::new(&DKGDB_SCHEMA);
    engine.inject_failure(ErrorKind::Io);
    let (site, marks) = latched(engine, &|db| {
        let mut store = db;
        store.write_vvec(LlmqType::LlmqTest, &base(), &who(0), &vvec(1));
    });
    assert_eq!(site, Some(DKGDB_WRITE_SITE));
    assert!(matches!(marks[..], [AbortMark::AbortNode { .. }]), "{marks:?}");
    let engine = MemoryEngine::new(&DKGDB_SCHEMA);
    put_malformed_vvec(&engine, &who(0));
    let (site, marks) = latched(engine, &|db| assert!(!verified(db, who(0))));
    assert_eq!(site, Some(DKGDB_READ_SITE));
    assert!(matches!(marks[..], [AbortMark::ReadFailed(_)]), "{marks:?}");
    let name = DKGDB_SCHEMA.name;
    let sites = [DKGDB_WRITE_SITE, DKGDB_BARRIER_SITE, DKGDB_READ_SITE];
    assert_eq!(
        sites.map(String::from),
        ["write", "barrier", "read"].map(|s| format!("{name} {s}"))
    );
    for site in sites {
        assert_eq!(kept_site(site), Kept::Assert, "{site}");
    }
}

/// r1 m1 (DEC-2364): a vvec row that does not read, met after another store's failure tripped the
/// node's latch, loses the trip: nothing is reported and nothing aborts (`read_failed`). The
/// earlier failure stands, reported where it latched.
#[test]
fn a_malformed_vvec_row_after_a_node_trip_reports_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dkgdb = dkgdb_dir(dir.path());
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dkgdb).unwrap();
    {
        let (engine, _) =
            RocksEngine::open(&dkgdb, &DKGDB_SCHEMA, &RocksConfig::default()).unwrap();
        put_malformed_vvec(&engine, &who(0));
    }
    let mut node = started(dir.path(), &OBSERVER);
    node.steps.chainstate().trip_latch(WRITE_SITE, "an earlier chainstate failure");
    assert!(!verified(&**node.dkg.as_ref().expect("an observer's DKG").db(), who(0)));
    assert_eq!(node.abort.reports(), 0, "the losing trip reports nothing");
    let failure = node.steps.latch().unwrap().tripped().cloned().expect("the node's latch");
    assert_eq!(
        (failure.site, failure.message.as_str()),
        (WRITE_SITE, "an earlier chainstate failure")
    );
    node.interrupt();
    node.shutdown();
}
