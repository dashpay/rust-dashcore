//! The masternode subscriber: `commit_mn`'s batch with its locator, read back through
//! `mn_read`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use dash_mnlist::{CaptureRig, MasternodeListEngine, MnWrites, Mode};

use super::*;
use crate::client::chain::{open_mn_engine, MnOpenError, MnOpened, MnResetReason};
use crate::storage::block_headers::mark_refused;
use crate::storage::damage_tests::{damage_at, At};

/// The capture's block the engine's lists are synced to.
const TIP: u32 = 1_574_496;

/// The engine synced to [`TIP`], its retention run there.
fn rig() -> CaptureRig {
    let mut rig = CaptureRig::testnet(TIP);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
    rig
}

/// The rows of the engine's tables, by table and key.
type Rows = BTreeMap<(Cf, Vec<u8>), Vec<u8>>;

/// Every row the engine's first writes hold, and their locator.
fn first_writes() -> &'static (Rows, (BlockHash, u32)) {
    static ROWS: OnceLock<(Rows, (BlockHash, u32))> = OnceLock::new();
    ROWS.get_or_init(|| {
        let w = rig().engine.take_dirty();
        (rows(&written(&w)), w.locator().expect("a retention ran"))
    })
}

/// `w` written into an empty database.
fn written(w: &MnWrites) -> MemoryEngine {
    let db = MemoryEngine::new(&SPV_SCHEMA);
    let mut b = db.batch();
    w.write_into(&mut b, Subscriber::MN_CFS);
    db.write(b, Commit::Durable).unwrap();
    db
}

/// Every row of the engine's tables in `db`.
fn rows(db: &impl KvRead) -> Rows {
    let cfs = Subscriber::MN_CFS;
    [cfs.lists, cfs.quorums, cfs.snapshots]
        .into_iter()
        .flat_map(|cf| db.iter_prefix(cf, &[]).map(move |r| r.map(|(k, v)| ((cf, k), v))))
        .collect::<dash_kv::Result<_>>()
        .unwrap()
}

/// A store whose active chain reaches [`TIP`], in `state`.
fn anchored<E: KvEngine + 'static>(s: Store<E>, state: AnchorState) -> Store<E> {
    let from = TIP - 5;
    s.reset(ChainMeta {
        anchor: (BlockHash::from(hash(from, 0)), from),
        ..candidate()
    })
    .unwrap();
    step(&s, &chain(0, from, 6, 0, None), tail(diff(from, 5, TIP, 0), meta(5, 6))).unwrap();
    if state == AnchorState::Established {
        s.establish().unwrap();
    }
    s
}

fn mn_locator<E: KvEngine + 'static>(s: &Store<E>) -> Option<([u8; 32], u32)> {
    s.locator(Subscriber::Masternodes).unwrap()
}

/// `s`'s rows load on the capture's chain to an engine holding what was committed.
fn assert_loads<E: KvEngine + 'static>(s: &Store<E>, rig: &CaptureRig) {
    let (expect, (hash, height)) = first_writes();
    assert_eq!(&rows(&s.mn_read()), expect);
    assert_eq!(mn_locator(s), Some((*hash.as_bytes(), *height)));
    let mut loaded =
        MasternodeListEngine::load(&s.mn_read(), Subscriber::MN_CFS, Mode::Client, &rig.chain)
            .unwrap();
    let again = loaded.take_dirty();
    assert!(again.is_empty(), "the loaded engine holds what was committed");
    assert_eq!(again.locator(), Some((*hash, *height)));
}

on_both!(a_masternode_commit_round_trips_through_mn_read, |mk| {
    let s = anchored(mk(), AnchorState::Established);
    let mut rig = rig();
    s.commit_mn(rig.engine.take_dirty(), Commit::Buffered).unwrap();
    assert_loads(&s, &rig);
});

#[test]
fn a_durable_masternode_commit_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let s = anchored(sqlite_store(&dir), AnchorState::Established);
    let mut rig = rig();
    s.commit_mn(rig.engine.take_dirty(), Commit::Durable).unwrap();
    drop(s);
    assert_loads(&sqlite_store(&dir), &rig);
}

on_both!(a_masternode_commit_is_refused_in_candidate, |mk| {
    let s = anchored(mk(), AnchorState::Candidate);
    let r = s.commit_mn(rig().engine.take_dirty(), Commit::Buffered);
    assert!(matches!(r, Err(Error::Refused(_))), "{r:?}");
    assert!(rows(&s.mn_read()).is_empty());
    assert_eq!(mn_locator(&s), None);
});

on_both!(an_empty_masternode_write_commits_nothing, |mk| {
    let s = anchored(mk(), AnchorState::Established);
    s.sync_wal().unwrap();
    s.commit_mn(MnWrites::default(), Commit::Buffered).unwrap();
    assert!(!s.has_buffered(), "no row and no locator: nothing written");

    let mut rig = rig();
    s.commit_mn(rig.engine.take_dirty(), Commit::Buffered).unwrap();
    s.sync_wal().unwrap();
    let w = rig.engine.take_dirty();
    assert!(w.is_empty());
    assert_eq!(w.locator(), Some(first_writes().1));
    s.commit_mn(w, Commit::Buffered).unwrap();
    assert!(!s.has_buffered(), "no row and the same locator: nothing written");
    assert_eq!(&rows(&s.mn_read()), &first_writes().0);
});

// A reset's write set, which names no block, clears the rows and the locator.
on_both!(a_reset_write_clears_the_rows_and_the_locator, |mk| {
    let s = anchored(mk(), AnchorState::Established);
    s.commit_mn(rig().engine.take_dirty(), Commit::Buffered).unwrap();
    let w = MasternodeListEngine::reset(&s.mn_read(), Subscriber::MN_CFS).unwrap();
    assert_eq!(w.len(), first_writes().0.len());
    s.commit_mn(w, Commit::Durable).unwrap();
    assert!(rows(&s.mn_read()).is_empty());
    assert_eq!(mn_locator(&s), None);
});

/// The masternode subscriber has no height-keyed rows: the range writes refuse it.
#[test]
fn range_writes_refuse_the_masternode_subscriber() {
    let dir = tempfile::tempdir().unwrap();
    let s = anchored(mem_store(&dir), AnchorState::Established);
    let mn = Subscriber::Masternodes;
    for (what, r) in [
        ("put", s.put_sub(mn, TIP, &[&[1; 32]])),
        ("truncate", s.truncate_sub(mn, TIP)),
        ("clear", s.clear_sub(mn, Commit::Buffered)),
        ("range", s.sub_range(mn, TIP..TIP + 1).map(drop)),
        ("get", s.sub_get(mn, TIP).map(drop)),
    ] {
        assert!(matches!(r, Err(Error::Refused(_))), "{what}: {r:?}");
    }
    assert!(s.view().sub(mn).is_empty());
}

/// The refusals a reset leaves noted do not mark the store later: their rows are gone.
fn assert_unmarked<E: KvEngine, F: HdrIo>(s: &Store<E, F>) {
    assert!(!mark_refused(s));
    assert!(!s.storage_path().join("version.json").exists());
}

/// BL-1282: flipping the stored `state` ("verified") byte of a quorum row directly in `kv.sqlite`
/// is refused as `ErrorKind::Corruption` on reload instead of being believed, and the open resets
/// the masternode rows, and nothing else.
#[test]
fn damaged_quorum_verified_byte_in_sqlite_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut rig = rig();
    let quorum_val = {
        let s = anchored(sqlite_store(&dir), AnchorState::Established);
        s.commit_mn(rig.engine.take_dirty(), Commit::Durable).unwrap();
        let val = s
            .mn_read()
            .iter_prefix(Subscriber::MN_CFS.quorums, b"Q")
            .map(Result::unwrap)
            .find_map(|(_, v)| (v.len() > 6 && matches!(v[5], 1 | 2)).then_some(v))
            .expect("at least one verified/unverified quorum row");
        s.db().unwrap().engine().flush_memtables().unwrap();
        val
    };

    let db_file = dir.path().join("spv").join(dash_kv_sqlite::FILE);
    let mut bytes = std::fs::read(&db_file).unwrap();
    let hits: Vec<usize> = bytes
        .windows(quorum_val.len())
        .enumerate()
        .filter_map(|(i, w)| (w == quorum_val.as_slice()).then_some(i))
        .collect();
    assert_eq!(hits.len(), 1, "quorum row value appears once in checkpointed kv.sqlite");
    // Byte 5 is the quorum record's `state` byte (1 = Verified, 2 = Unverified).
    bytes[hits[0] + 5] = if bytes[hits[0] + 5] == 1 {
        2
    } else {
        1
    };
    std::fs::write(&db_file, &bytes).unwrap();

    let s = sqlite_store(&dir);
    let err =
        MasternodeListEngine::load(&s.mn_read(), Subscriber::MN_CFS, Mode::Client, &rig.chain)
            .map(drop)
            .unwrap_err();
    match err {
        dash_mnlist::MnLoadError::Store(e) => {
            assert_eq!(e.kind(), Some(dash_kv::ErrorKind::Corruption), "{e}");
            assert!(e.to_string().contains("mn_quorums"), "{e}");
        }
        other => panic!("expected Store(Corruption), got {other:?}"),
    }

    let (engine, how) = open_mn_engine(&s, &rig.chain).unwrap();
    let MnOpened::Reset(MnResetReason::Damaged(why)) = how else {
        panic!("{how:?}");
    };
    assert!(why.contains("mn_quorums"), "{why}");
    assert_eq!(engine.progress(), 0);
    assert!(rows(&s.mn_read()).is_empty());
    assert_eq!(mn_locator(&s), None);
    assert_unmarked(&s);
    drop(s);
    let (_, how) = open_mn_engine(&sqlite_store(&dir), &rig.chain).unwrap();
    assert_eq!(how, MnOpened::New);
}

/// A masternode locator SQLite refuses as damaged, in its value or its checksum, resets the rows
/// as a damaged row does. A locator read that fails otherwise deletes nothing.
#[test]
fn a_damaged_masternode_locator_resets() {
    for at in [At::Value, At::Checksum] {
        let dir = tempfile::tempdir().unwrap();
        let mut rig = rig();
        {
            let s = anchored(sqlite_store(&dir), AnchorState::Established);
            s.commit_mn(rig.engine.take_dirty(), Commit::Durable).unwrap();
        }
        damage_at(dir.path(), LOCATORS, at, |_, k| k == Subscriber::Masternodes.locator_key());

        let s = sqlite_store(&dir);
        s.fail_next_read(ErrorKind::Io);
        let failed = open_mn_engine(&s, &rig.chain).map(drop);
        assert!(matches!(failed, Err(MnOpenError::Store(Error::Kv(_)))), "{at:?}: {failed:?}");
        assert!(!rows(&s.mn_read()).is_empty(), "{at:?}: nothing was reset");

        let (engine, how) = open_mn_engine(&s, &rig.chain).unwrap();
        let MnOpened::Reset(MnResetReason::Damaged(why)) = how else {
            panic!("{at:?}: {how:?}");
        };
        assert!(why.contains("locators"), "{at:?}: {why}");
        assert_eq!(engine.progress(), 0);
        assert!(rows(&s.mn_read()).is_empty());
        assert_unmarked(&s);
        drop(s);
        let (_, how) = open_mn_engine(&sqlite_store(&dir), &rig.chain).unwrap();
        assert_eq!(how, MnOpened::New, "{at:?}");
    }
}
