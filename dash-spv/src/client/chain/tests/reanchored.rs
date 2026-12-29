//! The chain of the fork-written store re-anchored at `B`, against the chain of a checkpoint store
//! built at `B` from the same pack and headers: the window's kinds, no row below the window, and
//! each peer header's verdict and peer consequence through the host.

use dash_chain::{BlockId, HeaderStop, RecordKind, Work};
use dash_consensus::primitives::decode_header;
use dash_types::Numeric as _;

use super::reanchor::{fork, fork_written, hash_at, with_packs, Fork, B, LO};
use super::step::{bridged, mine, PEER};
use super::*;

type Disk = Arc<Store<dash_kv_sqlite::SqliteEngine>>;

fn disk(dir: &tempfile::TempDir) -> Disk {
    Arc::new(Store::open_dir(dir.path()).unwrap())
}

/// One store and the host open on it.
struct Side {
    h: Disk,
    host: SpvChainHost,
    s: ChainHostSetup,
    _dir: tempfile::TempDir,
}

/// What a peer's batch did: the stop, the refusal (a `getheaders` locator when unconnecting),
/// the misbehaviour, and the last header accepted or known, by hash.
type Outcome = (Option<HeaderStop>, Option<Refused>, Option<HeaderMisbehaviour>, Option<BlockHash>);

impl Side {
    async fn offer(&self, headers: &[Header]) -> Outcome {
        let r = self.host.handle().headers(PEER, bridged(headers)).await.unwrap();
        let last = r.last_accepted.map(|id| self.h.by_id(id).unwrap().unwrap().hash);
        (r.stop, r.refused, r.misbehaviour, last)
    }

    fn kind(&self, at: u32, raw: &[([u8; 32], [u8; 80])]) -> Option<RecordKind> {
        self.h.by_hash(&hash_at(raw, LO, at)).unwrap().map(|r| r.kind)
    }

    /// The record the chain reads under the hash at `at`.
    fn chain_reads(&self, at: u32, raw: &[([u8; 32], [u8; 80])]) -> Option<HeaderRecord> {
        SpvChainStore(self.h.clone()).by_hash(&hash_at(raw, LO, at)).unwrap()
    }
}

/// `raw`, fork-written and re-anchored at `B` through the host.
async fn reanchored(f: &Fork, raw: &[([u8; 32], [u8; 80])]) -> Side {
    let dir = tempfile::tempdir().unwrap();
    fork_written(&disk(&dir), LO, raw);
    let (h, s) = (disk(&dir), with_packs(&[&f.a, &f.b]));
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    assert!(matches!(s.legacy_opens.lock()[..], [LegacyOpen::Reanchored(r)] if r.to.0 == B));
    Side {
        h,
        host,
        s,
        _dir: dir,
    }
}

/// A checkpoint store built at `B` from `f.b`, stepped through the fork's headers above it.
async fn checkpoint(f: &Fork) -> Side {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (disk(&dir), with_packs(&[&f.b]));
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    let side = Side {
        h,
        host,
        s,
        _dir: dir,
    };
    let top = Some(f.mined.last().unwrap().hash());
    assert_eq!(side.offer(&f.mined).await, (None, None, None, top));
    side
}

/// A valid header on `prev`, after `time`.
fn on(prev: BlockHash, time: u32, salt: u8) -> Header {
    mine(prev, time, 1, salt)[0]
}

fn header_of(raw: &[([u8; 32], [u8; 80])], at: u32) -> Header {
    let bytes = &raw[(at - LO) as usize].1;
    Header::new(*decode_header(&mut &bytes[..]).unwrap().value().raw())
}

/// `o` is an unconnecting refusal, with `getheaders` asked from a locator that starts at the
/// fork's top, and no misbehaviour.
fn assert_unconnecting(o: &Outcome, f: &Fork) {
    let top = f.mined.last().unwrap().hash();
    match o {
        (
            None,
            Some(Refused::Unconnecting {
                locator,
            }),
            None,
            None,
        ) => assert_eq!(locator.first(), Some(&top)),
        o => panic!("not unconnecting: {o:?}"),
    }
}

/// `B − 24 ..= B` are the window: context below `B`, as the checkpoint store holds them. A row
/// in `S ..= B − 25` stays stored as context, and the chain reads none there. A header in the
/// window, one on a window parent and one on a parent below the window get the checkpoint
/// store's verdict and peer consequence.
#[tokio::test]
async fn a_reanchored_stores_chain_holds_the_checkpoint_stores_window() {
    let f = fork();
    let (r, k) = (reanchored(&f, &f.raw).await, checkpoint(&f).await);

    let window: Vec<_> = (B - 24..=B).map(|at| (r.kind(at, &f.raw), k.kind(at, &f.raw))).collect();
    let mut want = vec![(Some(RecordKind::Context), Some(RecordKind::Context)); 24];
    want.push((Some(RecordKind::Accepted), Some(RecordKind::Accepted)));
    assert_eq!(window, want);
    let below = B - 30;
    assert_eq!((r.kind(below, &f.raw), k.kind(below, &f.raw)), (Some(RecordKind::Context), None));
    assert_eq!((r.chain_reads(below, &f.raw), k.chain_reads(below, &f.raw)), (None, None));

    let stored = Header::new(f.b.headers[14]);
    let on_window = on(Header::new(f.b.headers[19]).hash(), 1_000_000, 9);
    let on_below = on(hash_at(&f.raw, LO, below), 1_000_000, 10);
    let below_anchor = Some(HeaderStop::BelowAnchor {
        index: 0,
    });
    for (n, (header, want)) in
        [(stored, (None, None, None, None)), (on_window, (below_anchor, None, None, None))]
            .into_iter()
            .enumerate()
    {
        let (got, at_k) = (r.offer(&[header]).await, k.offer(&[header]).await);
        assert_eq!((&got, &at_k), (&want, &want), "header {}", n + 1);
    }
    let (got, at_k) = (r.offer(&[on_below]).await, k.offer(&[on_below]).await);
    assert_unconnecting(&at_k, &f);
    assert_eq!(got, at_k, "header 3");
    assert!(!r.s.fail.is_tripped() && !k.s.fail.is_tripped());
}

/// A valid header on the store's `S + 1`, below the window: the checkpoint store's verdict and
/// peer consequence.
#[tokio::test]
async fn a_header_on_a_parent_at_the_start_gets_the_checkpoint_stores_verdict() {
    let f = fork();
    let (r, k) = (reanchored(&f, &f.raw).await, checkpoint(&f).await);
    let header = on(hash_at(&f.raw, LO, LO + 1), 1_000_000, 11);
    let (got, at_k) = (r.offer(&[header]).await, k.offer(&[header]).await);
    assert_unconnecting(&at_k, &f);
    assert_eq!(got, at_k);
    assert!(!r.s.fail.is_tripped());
}

/// A store re-anchored at `B` whose row at `S + 5` does not re-hash keeps running as the
/// checkpoint store does: that row's header, and a header on its stored hash, get the checkpoint
/// store's verdict and peer consequence with no fail-stop, and the next header on the tip is
/// accepted.
#[tokio::test]
async fn a_row_below_the_window_that_does_not_rehash_is_not_read_by_the_chain() {
    let f = fork();
    let at = LO + 5;
    let mut raw = f.raw.clone();
    raw[(at - LO) as usize].1[76] ^= 1;
    let (r, k) = (reanchored(&f, &raw).await, checkpoint(&f).await);
    assert_eq!(r.chain_reads(at, &raw), None);

    let own = header_of(&f.raw, at);
    let child = on(hash_at(&raw, LO, at), 1_000_000, 12);
    for header in [own, child] {
        let (got, at_k) = (r.offer(&[header]).await, k.offer(&[header]).await);
        assert_unconnecting(&at_k, &f);
        assert_eq!(got, at_k);
        assert!(!r.s.fail.is_tripped() && !k.s.fail.is_tripped());
    }
    let top = f.mined.last().unwrap();
    let next = on(top.hash(), top.time(), 13);
    let want = (None, None, None, Some(next.hash()));
    assert_eq!((r.offer(&[next]).await, k.offer(&[next]).await), (want.clone(), want));
}

/// A store re-anchored at `B` through the store's own re-anchor with rule 1 bypassed, holding an
/// off-chain leaf below the window: a branch on `S + 7` truncated off and replaced, and the
/// `meta` rows the truncation wrote deleted. It reopens
/// through the host with no fail-stop to the checkpoint store's tip, and the chain lists no leaf
/// below the window.
#[tokio::test]
async fn a_reanchored_store_with_an_off_chain_leaf_below_the_window_reopens() {
    let f = fork();
    let dir = tempfile::tempdir().unwrap();
    let branch: Vec<_> = mine(hash_at(&f.raw, LO, LO + 7), 1_000_000, 3, 15)
        .iter()
        .map(|h| (*h.hash().as_bytes(), header_bytes(h.raw())))
        .collect();
    {
        let h = disk(&dir);
        h.put_headers(LO, &f.raw[..8]).unwrap();
        h.put_headers(LO + 8, &branch).unwrap();
        h.truncate_headers(LO + 7).unwrap();
        h.put_headers(LO + 8, &f.raw[8..]).unwrap();
        h.sync_wal().unwrap();
        h.drop_meta_rows();
    }
    {
        let h = disk(&dir);
        let packs = [f.a.clone(), f.b.clone()];
        let done = h.rule_1_bypassed(|| h.reanchor(&packs, 0)).unwrap().unwrap();
        assert_eq!(done.to, (B, f.b.hash));
    }
    let h = disk(&dir);
    let leaf = h.by_hash(&BlockHash::from(branch[2].0)).unwrap().unwrap();
    assert!(leaf.height < B - 24, "an off-chain leaf below the window");

    let s = with_packs(&[]);
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    let r = Side {
        h,
        host,
        s,
        _dir: dir,
    };
    let k = checkpoint(&f).await;
    let top = f.mined.last().unwrap();
    let next = on(top.hash(), top.time(), 14);
    let want = (None, None, None, Some(next.hash()));
    assert_eq!((r.offer(&[next]).await, k.offer(&[next]).await), (want.clone(), want));
    assert!(!r.s.fail.is_tripped());

    let mut out = [(BlockId(0), Work::ZERO); 4];
    let n = SpvChainStore(r.h.clone()).leaves_from(BlockId(0), &mut out).unwrap();
    let heights: Vec<_> =
        out[..n].iter().map(|l| r.h.by_id(l.0).unwrap().unwrap().height).collect();
    assert_eq!(heights, [B + f.mined.len() as u32 + 1]);
}
