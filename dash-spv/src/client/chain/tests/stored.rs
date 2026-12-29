//! The stored-anchor open rules on the SQLite store, through the host open: an Established store
//! opens from its own window, and a damaged, broken or pre-DGW window fails the open with its
//! typed reason. The store without a window is in `reanchor`.

use dash_chain::BlockId;

use super::*;
use crate::client::anchor::StoredAnchorError;

type Disk = Arc<Store<dash_kv_sqlite::SqliteEngine>>;

fn disk(dir: &tempfile::TempDir) -> Disk {
    Arc::new(Store::open_dir(dir.path()).unwrap())
}

/// An Established store at the pack at 20000: its anchor active, ids 0..24 its context records.
fn established(dir: &tempfile::TempDir) -> (Disk, AnchorPack) {
    drop(open_chain(&disk(dir), &setup(false, None)).unwrap());
    let h = disk(dir);
    let a = pack(20000, 1_000_000);
    assert_anchored(&*h, &a, AnchorState::Established);
    (h, a)
}

fn stored_anchor_error(out: Result<(Chain<Disk>, InitialSync), SpvError>) -> StoredAnchorError {
    match out.map(drop).unwrap_err() {
        SpvError::StoredAnchor(e) => e,
        e => panic!("not a stored-anchor failure: {e:?}"),
    }
}

#[test]
fn an_established_store_opens_from_its_own_window_without_a_pack() {
    let dir = tempfile::tempdir().unwrap();
    let (h, a) = established(&dir);
    let opened = (meta(&*h), h.max_id().unwrap());
    let mut s = setup(true, None);
    s.packs.clear();
    let (chain, sync) = open_chain(&h, &s).unwrap();
    assert_eq!(sync.phase(), &Phase::Established);
    assert_eq!(tip(&chain), a.hash);
    assert_eq!((meta(&*h), h.max_id().unwrap()), opened, "nothing is written");
    assert!(!s.fail.is_tripped());
}

#[test]
fn a_corrupted_window_body_under_an_intact_hash_fails_the_open() {
    for k in [0, 10, 24] {
        let dir = tempfile::tempdir().unwrap();
        let (h, a) = established(&dir);
        h.corrupt_row(BlockId(k));
        let err = stored_anchor_error(open_chain(&h, &setup(false, None)));
        let intact = Header::new(a.headers[k as usize]).hash();
        assert!(
            matches!(
                err,
                StoredAnchorError::Rehash { height, stored, .. }
                    if height == 19976 + k && stored == intact
            ),
            "{err:?}"
        );
    }
}

#[test]
fn a_window_that_does_not_lead_to_the_anchor_fails_the_open() {
    for (gone, broken) in [(23, 19999), (12, 19988)] {
        let dir = tempfile::tempdir().unwrap();
        let (h, _) = established(&dir);
        h.lose_offchain(BlockId(gone));
        let err = stored_anchor_error(open_chain(&h, &setup(false, None)));
        assert!(
            matches!(err, StoredAnchorError::Broken { height } if height == broken),
            "lost {gone}: {err:?}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let (h, _) = established(&dir);
    h.rekey_offchain(BlockId(23), [0xee; 32]);
    let err = stored_anchor_error(open_chain(&h, &setup(false, None)));
    assert!(
        matches!(
            err,
            StoredAnchorError::Broken {
                height: 19999
            }
        ),
        "{err:?}"
    );
}

/// A store anchored at a window below the DGW era, by the store's re-anchor with no floor: the
/// host's re-anchor skips such a pack.
#[test]
fn a_window_below_the_dgw_era_fails_the_open() {
    let mut s = setup(false, None);
    let floor = s.llmq.params().consensus.pow_dgw_height.to_u32() + 24;
    let low = pack(floor - 1, 1_000_000);
    s.packs = vec![low.clone()];
    let raw: Vec<_> =
        low.headers.iter().map(|b| (*Header::new(*b).hash().as_bytes(), header_bytes(b))).collect();
    let written = |dir: &tempfile::TempDir| {
        let h = disk(dir);
        h.put_headers(low.height - 24, &raw).unwrap();
        h.sync_wal().unwrap();
        h
    };

    let dir = tempfile::tempdir().unwrap();
    let h = written(&dir);
    let start = (low.height - 24, Header::new(low.headers[0]).hash());
    let (_, seen) = notices(&s, |s| open_chain(&h, s).unwrap());
    let m = meta(&*h);
    let reset = LegacyOpen::Reset {
        from: start,
        to: (m.anchor.1, m.anchor.0),
        why: crate::storage::store::NoReanchor::NoWindow,
    };
    assert_eq!(seen, logged(reset), "the host's re-anchor skips the pack");
    drop(h);

    let dir = tempfile::tempdir().unwrap();
    let h = written(&dir);
    h.reanchor(&s.packs, 0).unwrap().unwrap();
    assert_eq!(meta(&*h).anchor, (low.hash, low.height));
    drop(h);
    for _ in 0..2 {
        let err = stored_anchor_error(open_chain(&disk(&dir), &s));
        assert!(
            matches!(
                err,
                StoredAnchorError::BelowDgw { height, floor: f } if height == floor - 1 && f == floor
            ),
            "{err:?}"
        );
    }
}
