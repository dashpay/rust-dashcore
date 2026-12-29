//! The host open's re-anchor of a store whose `meta` is derived, on the SQLite store: at its
//! highest held checkpoint window, then opened from that window; every other legacy store takes
//! the legacy reset.

use dash_chain::Parker;
use dash_chain::Work;
use dash_clock::NodeSeconds;
use dash_consensus::primitives::decode_header;
use dash_primitives::{BlockHeader, MerkleRoot};

use super::step::{batch, mine};
use super::*;
use crate::client::anchor::StoredAnchorError;
use crate::client::chain::step;
use crate::storage::store::{NoReanchor, Reanchored};

type Disk = Arc<Store<dash_kv_sqlite::SqliteEngine>>;

/// The lower checkpoint, the higher one, and the store's first height.
const A: u32 = 10000;
pub(super) const B: u32 = 10040;
pub(super) const LO: u32 = A - 24;
/// The mined headers above `B`.
const ABOVE: u32 = 6;
/// The start's time, above every other time in the fork.
const START_TIME: u32 = 1_500_000;
/// `B − 1`'s time, above `B`'s.
const B_PARENT_TIME: u32 = 1_000_100;

fn disk(dir: &tempfile::TempDir) -> Disk {
    Arc::new(Store::open_dir(dir.path()).unwrap())
}

/// Linked headers at `lo..lo + n` at powLimit's bits, 150 s apart, the last at 1_000_000, but
/// for the heights `time` gives a time.
fn linked(lo: u32, n: u32, time: impl Fn(u32) -> Option<u32>) -> Vec<BlockHeader> {
    let mut prev = BlockHash::from([0; 32]);
    (0..n)
        .map(|k| {
            let time = time(lo + k).unwrap_or(1_000_000 - (n - 1 - k) * 150);
            let header =
                BlockHeader::new(1, prev, MerkleRoot::from([7; 32]), time, 0x207f_ffff, lo + k);
            prev = Header::new(header).hash();
            header
        })
        .collect()
}

/// The pack at `height` of `chain` from `lo`, its work `work`.
fn pack_of(chain: &[BlockHeader], lo: u32, height: u32, work: Work) -> AnchorPack {
    let i = (height - 24 - lo) as usize;
    let headers: [BlockHeader; 25] = chain[i..i + 25].try_into().unwrap();
    AnchorPack {
        height,
        hash: Header::new(headers[24]).hash(),
        chain_work: work,
        headers,
    }
}

fn work(height: u32) -> Work {
    Work::from(u64::from(height) * 1_000)
}

/// The fork's checkpoint chain: `LO..=B` with packs at `A` and `B`, then `ABOVE` mined headers.
/// The start's time is [`START_TIME`], and `B`'s is below its parent's.
pub(super) struct Fork {
    pub(super) raw: Vec<([u8; 32], [u8; 80])>,
    pub(super) a: AnchorPack,
    pub(super) b: AnchorPack,
    pub(super) mined: Vec<Header>,
}

pub(super) fn fork() -> Fork {
    let chain = linked(LO, B - LO + 1, |h| match h {
        LO => Some(START_TIME),
        _ if h == B - 1 => Some(B_PARENT_TIME),
        _ => None,
    });
    let a = pack_of(&chain, LO, A, work(A));
    let b = pack_of(&chain, LO, B, work(B));
    let mined = mine(b.hash, 1_000_000, ABOVE, 1);
    let mut raw: Vec<_> =
        chain.iter().map(|h| (*Header::new(*h).hash().as_bytes(), header_bytes(h))).collect();
    raw.extend(mined.iter().map(|h| (*h.hash().as_bytes(), header_bytes(h.raw()))));
    Fork {
        raw,
        a,
        b,
        mined,
    }
}

/// `raw` from `lo` through the legacy writes, with filter-header rows and their locator, made
/// durable with no truncation and no `meta` row.
pub(super) fn fork_written<E: KvEngine + 'static, F: HdrIo>(
    h: &Store<E, F>,
    lo: u32,
    raw: &[([u8; 32], [u8; 80])],
) {
    h.put_headers(lo, raw).unwrap();
    let rows = vec![[1u8; 32]; raw.len()];
    let rows: Vec<&[u8]> = rows.iter().map(|r| &r[..]).collect();
    h.put_sub(Subscriber::FilterHeaders, lo, &rows).unwrap();
    h.sync_wal().unwrap();
    assert!(!h.meta_stored() && !h.marker_stored(), "a store with derived meta");
    assert_eq!(h.legacy_start(), Some(lo));
}

pub(super) fn with_packs(packs: &[&AnchorPack]) -> ChainHostSetup {
    let mut s = setup(false, None);
    s.packs = packs.iter().map(|&p| p.clone()).collect();
    s
}

pub(super) fn hash_at(raw: &[([u8; 32], [u8; 80])], lo: u32, h: u32) -> BlockHash {
    BlockHash::from(raw[(h - lo) as usize].0)
}

/// What the store holds that the re-anchor keeps: the headers, the subscriber rows and locators.
pub(super) fn kept<E: KvEngine + 'static, F: HdrIo>(
    h: &Store<E, F>,
) -> impl PartialEq + std::fmt::Debug {
    let v = h.view();
    let locators: Vec<_> = Subscriber::ALL.iter().map(|&s| h.locator(s).unwrap()).collect();
    let headers = h.headers(v.active.lo.unwrap()..v.active.hi.unwrap() + 1).unwrap();
    (v.active, v.subs, locators, headers)
}

pub(super) fn assert_reanchored<E: KvEngine + 'static, F: HdrIo>(h: &Store<E, F>, at: &AnchorPack) {
    let m = meta(h);
    assert_eq!((m.anchor, m.anchor_state), ((at.hash, at.height), AnchorState::Established));
    assert!(h.marker_stored() && h.meta_stored());
    assert_eq!(h.legacy_start(), None);
}

fn assert_legacy_reset<E: KvEngine + 'static, F: HdrIo>(
    h: &Store<E, F>,
    from: (u32, BlockHash),
    why: NoReanchor,
    seen: &[LegacyOpen],
) {
    let m = meta(h);
    let reset = LegacyOpen::Reset {
        from,
        to: (m.anchor.1, m.anchor.0),
        why,
    };
    assert_eq!(seen, logged(reset));
    assert!(h.by_hash(&from.1).unwrap().is_none(), "the legacy headers are cleared");
    assert_no_subs(h);
}

#[test]
fn a_fork_written_checkpoint_store_reanchors_at_its_highest_held_window_and_reopens_there() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, &f.raw);
    let h = disk(&dir);
    let before = kept(&*h);
    let s = with_packs(&[&f.a, &f.b]);
    let ((chain, sync), seen) = notices(&s, |s| open_chain(&h, s).unwrap());
    let done = Reanchored {
        from: (LO, hash_at(&f.raw, LO, LO)),
        to: (B, f.b.hash),
    };
    assert_eq!(seen, logged(LegacyOpen::Reanchored(done)));
    assert_eq!(sync.phase(), &Phase::Established);
    let top = f.mined.last().unwrap().hash();
    assert_eq!(tip(&chain), top);
    assert_reanchored(&*h, &f.b);
    assert_eq!(kept(&*h), before, "no header, subscriber row or locator changed");
    let opened = (meta(&*h), h.max_id().unwrap());
    drop((chain, h));

    let h = disk(&dir);
    let s = with_packs(&[]);
    let ((chain, sync), seen) = notices(&s, |s| open_chain(&h, s).unwrap());
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!(sync.phase(), &Phase::Established);
    assert_eq!(tip(&chain), top);
    assert_eq!((meta(&*h), h.max_id().unwrap()), opened, "opened from its own window");
    assert_eq!(kept(&*h), before);
    assert!(!s.fail.is_tripped());
}

/// The work the store gives at `B` is the pack's, and every work at `B` and above is what a
/// checkpoint store built at `B` with the same headers gives. Their `time_max` differ: the
/// re-anchored store's runs from its start, whose time is above every later one, and the
/// checkpoint store's from `B − 24`.
#[test]
fn a_reanchored_store_gives_the_checkpoint_stores_work_and_time() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, &f.raw);
    drop(open_chain(&disk(&dir), &with_packs(&[&f.a, &f.b])).unwrap());
    let r = disk(&dir);

    let built = tempfile::tempdir().unwrap();
    let k = disk(&built);
    let s = with_packs(&[&f.b]);
    let (mut chain, _) = open_chain(&k, &s).unwrap();
    assert_anchored(&*k, &f.b, AnchorState::Established);
    step::step_parked(&mut chain, &k, batch(&f.mined), &Parker::new(), NodeSeconds(2_000_000))
        .unwrap();
    assert_eq!(tip(&chain), f.mined.last().unwrap().hash());
    drop(chain);

    let at_b = r.by_hash(&f.b.hash).unwrap().unwrap();
    assert_eq!(at_b.chain_work, f.b.chain_work, "the pack's work, not a sum");
    let mut k_time_max = B_PARENT_TIME;
    let at_b = (f.b.hash, f.b.headers[24].time());
    for (hash, time) in std::iter::once(at_b).chain(f.mined.iter().map(|h| (h.hash(), h.time()))) {
        let (got, want) = (r.by_hash(&hash).unwrap().unwrap(), k.by_hash(&hash).unwrap().unwrap());
        assert_eq!((got.height, got.chain_work), (want.height, want.chain_work));
        k_time_max = k_time_max.max(time);
        assert_eq!((got.time_max, want.time_max), (START_TIME, k_time_max), "at {}", got.height);
    }
}

/// The re-anchored store stepped through the host to `B + ABOVE + 4`, whose skip heights fall on
/// both sides of `B − 24`: no override row but the start's is written, and every row read back
/// is the derived one.
#[test]
fn a_reanchored_store_steps_across_its_skip_floor_with_no_override_row() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, &f.raw);
    drop(open_chain(&disk(&dir), &with_packs(&[&f.a, &f.b])).unwrap());
    let h = disk(&dir);
    let start = h.by_hash(&hash_at(&f.raw, LO, LO)).unwrap().unwrap().id.0;
    assert_eq!(h.override_ids(), [start]);

    let (mut chain, _) = open_chain(&h, &with_packs(&[])).unwrap();
    let top = f.mined.last().unwrap();
    let more = mine(top.hash(), top.time(), 4, 1);
    step::step_parked(&mut chain, &h, batch(&more), &Parker::new(), NodeSeconds(2_000_000))
        .unwrap();
    assert_eq!(tip(&chain), more.last().unwrap().hash());
    drop(chain);

    assert_eq!(h.override_ids(), [start], "the stepped records derive");
    // The skip heights of B + 7 ..= B + 10 are B + 1, B − 56, B − 311 and B + 8.
    let skips: Vec<bool> =
        (B + ABOVE + 1..=B + ABOVE + 4).map(|at| h.read_and_derived(at).0.skip.is_some()).collect();
    assert_eq!(skips, [true, false, false, true]);
    for at in B - 24..=B + ABOVE + 4 {
        let (read, derived) = h.read_and_derived(at);
        assert_eq!(read, derived, "at {at}");
    }
}

#[test]
fn a_checkpoint_work_below_the_held_proofs_takes_the_legacy_reset() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, &f.raw);
    let h = disk(&dir);
    let low = AnchorPack {
        chain_work: Work::from(2u64 * u64::from(B - LO)),
        ..f.b.clone()
    };
    let (_, seen) = notices(&with_packs(&[&f.a, &low]), |s| open_chain(&h, s).unwrap());
    let from = (LO, hash_at(&f.raw, LO, LO));
    assert_legacy_reset(
        &*h,
        from,
        NoReanchor::WorkBelowStart {
            height: B,
        },
        &seen,
    );
}

/// A v0.46.0 checkpoint store, migrated through V2to4.
#[tokio::test]
async fn a_v2_checkpoint_store_migrated_through_v2to4_reanchors() {
    use crate::test_utils::v2_fixture::{synthetic_chain, V2Fixture};
    let dir = tempfile::tempdir().unwrap();
    let (lo, hi) = (19_990, 20_100);
    V2Fixture {
        lo,
        hi,
        filter_every: 1,
        blocks: vec![],
    }
    .write(dir.path())
    .unwrap();
    let config = ClientConfig::new(Network::Devnet).with_storage_path(dir.path());
    drop(crate::storage::DiskStorageManager::new(&config).await.unwrap());
    let raw = synthetic_chain(lo, hi - lo);
    let headers: Vec<BlockHeader> = raw
        .iter()
        .map(|(_, b)| {
            *dash_consensus::primitives::decode_header(&mut &b[..]).unwrap().value().raw()
        })
        .collect();
    let big = Work::from_u128(1 << 100);
    let (c1, c2) = (pack_of(&headers, lo, 20_020, big), pack_of(&headers, lo, 20_060, big));
    let h = disk(&dir);
    assert!(!h.meta_stored() && !h.marker_stored(), "V2to4 leaves the meta derived");
    let ((chain, _), seen) = notices(&with_packs(&[&c1, &c2]), |s| open_chain(&h, s).unwrap());
    let done = Reanchored {
        from: (lo, BlockHash::from(raw[0].0)),
        to: (c2.height, c2.hash),
    };
    assert_eq!(seen, logged(LegacyOpen::Reanchored(done)));
    assert_reanchored(&*h, &c2);
    assert_eq!(chain.private_tip().unwrap().0.height, h.view().active.hi.unwrap());
}

#[test]
fn a_prepend_written_store_is_not_reanchored_and_takes_the_legacy_reset() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    {
        let h = disk(&dir);
        h.put_headers(LO + 10, &f.raw[10..]).unwrap();
        h.sync_wal().unwrap();
        h.put_headers(LO, &f.raw[..10]).unwrap();
        h.sync_wal().unwrap();
        assert!(h.meta_stored() && !h.marker_stored(), "the prepend wrote meta rows");
        assert_eq!(h.legacy_start(), Some(LO));
    }
    let h = disk(&dir);
    let (_, seen) = notices(&with_packs(&[&f.a, &f.b]), |s| open_chain(&h, s).unwrap());
    let from = (LO, hash_at(&f.raw, LO, LO));
    assert_legacy_reset(&*h, from, NoReanchor::Refused("a meta row is stored"), &seen);
}

#[test]
fn a_store_with_no_held_checkpoint_window_takes_the_legacy_reset() {
    let f = fork();
    // Too short: the store starts above B − 24.
    let short = B - 20;
    let mut unlinked = f.raw.clone();
    // Unlinked: B − 10 is another header, stored under its own hash.
    let other =
        BlockHeader::new(1, BlockHash::from([3; 32]), MerkleRoot::from([7; 32]), 1, 0x207f_ffff, 0);
    unlinked[(B - 10 - LO) as usize] =
        (*Header::new(other).hash().as_bytes(), header_bytes(&other));
    let short = (short, f.raw[(short - LO) as usize..].to_vec(), NoReanchor::NoWindow);
    for (lo, raw, why) in [short, (LO, unlinked, NoReanchor::Unlinked)] {
        let dir = tempfile::tempdir().unwrap();
        fork_written(&disk(&dir), lo, &raw);
        let h = disk(&dir);
        // A's window is below the start, or held: only B's is asked for.
        let (_, seen) = notices(&with_packs(&[&f.b]), |s| open_chain(&h, s).unwrap());
        assert_legacy_reset(&*h, (lo, hash_at(&raw, lo, lo)), why, &seen);
    }
}

/// A stored header at B that does not re-hash to B's hash: B is not held. A is, but the header
/// at B lies above it, so the store takes the legacy reset; with only B's pack, no window is held.
/// The intact store re-anchors at B.
#[test]
fn a_checkpoint_header_that_does_not_rehash_is_not_anchored_at() {
    let f = fork();
    let mut raw = f.raw.clone();
    raw[(B - LO) as usize].1[76] ^= 1;
    let corrupt = NoReanchor::Corrupt {
        height: B,
    };
    for (packs, why) in [(vec![&f.a, &f.b], corrupt), (vec![&f.b], NoReanchor::NoWindow)] {
        let dir = tempfile::tempdir().unwrap();
        fork_written(&disk(&dir), LO, &raw);
        let h = disk(&dir);
        let (_, seen) = notices(&with_packs(&packs), |s| open_chain(&h, s).unwrap());
        assert_legacy_reset(&*h, (LO, hash_at(&raw, LO, LO)), why, &seen);
    }

    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, &f.raw);
    let h = disk(&dir);
    drop(open_chain(&h, &with_packs(&[&f.a, &f.b])).unwrap());
    assert_reanchored(&*h, &f.b);
}

/// A header above the highest held checkpoint that does not re-hash (between it and the tip, or
/// at the tip) or does not link to the one below: no re-anchor, and the legacy reset names its
/// height.
#[test]
fn a_corrupt_header_above_the_checkpoint_takes_the_legacy_reset() {
    let f = fork();
    let flipped = |height: u32| {
        let mut raw = f.raw.clone();
        raw[(height - LO) as usize].1[76] ^= 1;
        raw
    };
    let mut unlinked = f.raw.clone();
    let other =
        BlockHeader::new(1, BlockHash::from([3; 32]), MerkleRoot::from([7; 32]), 1, 0x207f_ffff, 0);
    unlinked[(B + 2 - LO) as usize] = (*Header::new(other).hash().as_bytes(), header_bytes(&other));
    let corrupt = |height| NoReanchor::Corrupt {
        height,
    };
    for (why, raw) in [
        (corrupt(B + 3), flipped(B + 3)),
        (corrupt(B + ABOVE), flipped(B + ABOVE)),
        (NoReanchor::Unlinked, unlinked),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fork_written(&disk(&dir), LO, &raw);
        let h = disk(&dir);
        let (_, seen) = notices(&with_packs(&[&f.a, &f.b]), |s| open_chain(&h, s).unwrap());
        assert_legacy_reset(&*h, (LO, hash_at(&raw, LO, LO)), why, &seen);
    }
}

/// A link break below `B`'s window: `S + 5`'s stored `prev` changed, or `B − 25` another header
/// on `B − 26`, so the break lies exactly between `B − 25` and `B − 24`. `B`'s window and every
/// header above it are held, yet the store is not re-anchored: the legacy reset with `Unlinked`,
/// and no fail-stop.
#[test]
fn a_store_with_a_link_break_below_the_window_takes_the_legacy_reset() {
    let f = fork();
    let mut at_s5 = f.raw.clone();
    at_s5[5].1[4] ^= 1;
    let mut below_window = f.raw.clone();
    let i = (B - 25 - LO) as usize;
    below_window[i].1[76] ^= 1;
    let other = *decode_header(&mut &below_window[i].1[..]).unwrap().value().raw();
    below_window[i].0 = *Header::new(other).hash().as_bytes();
    assert_eq!(&below_window[i].1[4..36], &f.raw[i - 1].0[..], "B − 25 links to B − 26");
    assert_ne!(&below_window[i + 1].1[4..36], &below_window[i].0[..], "B − 24 does not link");
    for raw in [at_s5, below_window] {
        let dir = tempfile::tempdir().unwrap();
        fork_written(&disk(&dir), LO, &raw);
        let h = disk(&dir);
        let s = with_packs(&[&f.a, &f.b]);
        let (_, seen) = notices(&s, |s| open_chain(&h, s).unwrap());
        assert_legacy_reset(&*h, (LO, hash_at(&raw, LO, LO)), NoReanchor::Unlinked, &seen);
        assert!(!s.fail.is_tripped());
    }
}

/// A store holding an off-chain header, its tip truncated off, and no `meta` row (the truncation
/// writes them; they are deleted): not re-anchored, the legacy reset with `OffChain`.
#[test]
fn a_store_with_an_off_chain_header_takes_the_legacy_reset() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    {
        let h = disk(&dir);
        fork_written(&*h, LO, &f.raw);
        h.truncate_headers(B + ABOVE - 1).unwrap();
        h.sync_wal().unwrap();
        h.drop_meta_rows();
        assert!(!h.meta_stored() && !h.marker_stored(), "a store with derived meta");
    }
    let h = disk(&dir);
    assert!(h.by_hash(&f.mined.last().unwrap().hash()).unwrap().is_some(), "held off-chain");
    let s = with_packs(&[&f.a, &f.b]);
    let (_, seen) = notices(&s, |s| open_chain(&h, s).unwrap());
    assert_legacy_reset(&*h, (LO, hash_at(&f.raw, LO, LO)), NoReanchor::OffChain, &seen);
    assert!(!s.fail.is_tripped());
}

#[test]
fn a_store_establish_wrote_without_the_marker_keeps_its_anchor_off_every_checkpoint() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    {
        let h = disk(&dir);
        fork_written(&*h, LO, &f.raw);
        h.establish().unwrap();
        assert!(h.meta_stored() && !h.marker_stored());
        assert_eq!(meta(&*h).anchor, (hash_at(&f.raw, LO, LO), LO), "nothing below its anchor");
    }
    let h = disk(&dir);
    let (_, seen) = notices(&with_packs(&[&f.a, &f.b]), |s| open_chain(&h, s).unwrap());
    let from = (LO, hash_at(&f.raw, LO, LO));
    assert_legacy_reset(&*h, from, NoReanchor::Refused("a meta row is stored"), &seen);
    assert_eq!(meta(&*h).anchor.1, 0, "no checkpoint is at or below its start");
}

#[test]
fn a_store_with_the_marker_and_no_window_fails_the_open_and_is_not_reanchored() {
    let dir = tempfile::tempdir().unwrap();
    let a = pack(20000, 1_000_000);
    let s = setup(false, None);
    drop(open_chain(&disk(&dir), &s).unwrap());
    let h = disk(&dir);
    for id in 0..24 {
        h.lose_offchain(dash_chain::BlockId(id));
    }
    let before = (meta(&*h), h.max_id().unwrap());
    let (out, seen) = notices(&s, |s| open_chain(&h, s).map(drop));
    let err = out.unwrap_err();
    assert!(
        matches!(
            err,
            SpvError::StoredAnchor(StoredAnchorError::LegacyAnchor {
                height: 20000
            })
        ),
        "{err:?}"
    );
    assert!(seen.is_empty(), "{seen:?}");
    assert_eq!((meta(&*h), h.max_id().unwrap()), before);
    assert_eq!(meta(&*h).anchor, (a.hash, a.height));
}
