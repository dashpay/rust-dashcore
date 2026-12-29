//! The pinned chain view (PLAN-r1 §6): one publication's chain, read as the writer reads it.

use dash_chain::test_util::SpvRig;
use dash_chain::{AncestryError, AnchoredAncestry, BlockId, FeedConfig, Needs, ReadKind, Refused};

use super::step::{bridged, mine, PEER};
use super::*;

fn rig() -> SpvRig {
    SpvRig::new(64, FeedConfig::spv(), 1, false)
}

fn pin(rig: &SpvRig) -> PinnedChain {
    PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::default())
}

/// Every height of the snapshot's chain, resident and cold, answers as the writer's
/// ancestry; after a reorg, the old pin still answers its own chain.
#[test]
fn pinned_chain_answers_as_the_writer_for_its_snapshot() {
    let mut rig = rig();
    let a = rig.mine_on_anchor(0, 200);
    rig.extend(&a);
    let old = pin(&rig);
    let w = rig.chain.anchored();
    let (floor, tip) = (w.floor(), old.snap.tip.tip);
    assert_eq!(old.floor(), floor);
    let mut ids = Vec::new();
    for h in floor..=old.snap.tip.tip_height {
        let id = w.ancestor(tip, h).unwrap().unwrap();
        assert_eq!(old.at_height(h).unwrap(), Some(id), "height {h}");
        assert_eq!(old.header(id).unwrap(), w.header(id).unwrap(), "height {h}");
        assert_eq!(old.prev(id), w.prev(id), "height {h}");
        assert_eq!(old.ancestor(tip, h).unwrap(), Some(id));
        ids.push((id, w.header(id).unwrap(), w.prev(id)));
    }
    assert_eq!(old.at_height(floor - 1).unwrap(), None);
    assert_eq!(old.at_height(old.snap.tip.tip_height + 1).unwrap(), None);
    assert_eq!(
        old.ancestor(tip, floor - 1),
        Err(AncestryError::BelowFloor {
            height: floor - 1
        })
    );

    let b = rig.mine(a[99].hash(), a[99].time() + 157, 150);
    rig.extend(&b);
    assert_eq!(rig.chain.snapshot().tip.tip_hash, b[149].hash());
    let fork = old.snap.tip.tip_height - 100;
    for (h, (id, header, prev)) in (floor..).zip(&ids) {
        assert_eq!(old.at_height(h).unwrap(), Some(*id), "the old pin's own chain at {h}");
        assert_eq!(old.header(*id).as_ref(), Ok(header), "height {h}");
        assert_eq!(old.prev(*id), *prev, "height {h}");
        assert_eq!(old.ancestor(tip, h), Ok(Some(*id)), "height {h}");
    }
    let side = ids.iter().filter(|(_, header, _)| header.height > fork);
    assert_eq!(side.count(), 100, "the old tip's branch is a side branch now");
    let new = pin(&rig);
    assert_eq!(new.at_height(fork).unwrap(), old.at_height(fork).unwrap());
    assert_ne!(new.at_height(fork + 1).unwrap(), old.at_height(fork + 1).unwrap());
}

/// A cold read that fails is a storage error and trips the latch.
#[test]
fn pinned_chain_reads_are_fallible() {
    let mut rig = rig();
    rig.extend(&rig.mine_on_anchor(0, 200));
    let p = pin(&rig);
    let cold = p.at_height(p.floor() + 30).unwrap().unwrap();
    let other = p.at_height(p.floor() + 40).unwrap().unwrap();
    p.header(other).unwrap();
    assert!(rig.chain.reader().entry(cold).is_none(), "a cold entry");
    rig.store.faults(|f| f.fail_read(ReadKind::ById, 1));
    let read = p.header(cold);
    assert!(matches!(read, Err(AncestryError::Storage(_))), "{read:?}");
    assert_eq!(rig.chain.feeds().register(Needs::default()).err(), Some(Refused::Latched));
}

/// The host pins its latest publication, of its generation.
#[tokio::test]
async fn the_host_pins_its_latest_publication() {
    let dir = tempfile::tempdir().unwrap();
    let host = SpvChainHost::open_on(mem(&dir), setup(false, None)).await.unwrap();
    let at = pack(20000, 1_000_000);
    let reply =
        host.handle().headers(PEER, bridged(&mine(at.hash, 1_000_000, 5, 1))).await.unwrap();
    let p = host.pinned().expect("live");
    assert_eq!((p.gen, p.snap.tip_seq), (ChainGen(1), reply.snap.tip_seq));
    assert_eq!(p.at_height(20005).unwrap(), Some(reply.snap.tip.tip));
    assert_eq!(p.header(reply.snap.tip.tip).unwrap().hash, reply.snap.tip.tip_hash);
}

/// A Candidate host whose window is 64, with 300 headers on its anchor: a pin, the id of the
/// 30th header (cold, and never read) and the tip's.
pub(super) async fn pinned_host(
    h: &Mem,
    s: &ChainHostSetup,
) -> (SpvChainHost, PinnedChain, BlockId, BlockId) {
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    let headers = mine(pack(20000, 1_000_000).hash, 1_000_000, 300, 1);
    let mut last = Vec::new();
    for part in [&headers[..30], &headers[30..]] {
        let reply = host.handle().headers(PEER, bridged(part)).await.unwrap();
        last.push(reply.last_accepted.unwrap());
    }
    let SourceState::Live {
        reader,
        ..
    } = host.source().borrow().state.clone()
    else {
        panic!("not live");
    };
    assert!(reader.entry(last[0]).is_none(), "a cold entry");
    let p = host.pinned().unwrap();
    (host, p, last[0], last[1])
}

/// The hash of the header `pinned_host` returns as cold.
pub(super) fn cold_hash() -> BlockHash {
    mine(pack(20000, 1_000_000).hash, 1_000_000, 30, 1)[29].hash()
}

/// Holds the next reset where it waits for the writer, before its first write: `reached` then,
/// until `release`. Only a write while `host`'s source is `Replacing` is held, so a tick's
/// write before the replacement does not take the hold.
fn hold_reset(
    h: &Mem,
    host: &SpvChainHost,
) -> (tokio::sync::oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
    fn arm(
        h: &Store<MemoryEngine>,
        source: watch::Receiver<ChainSource>,
        reached: tokio::sync::oneshot::Sender<()>,
        wait: std::sync::mpsc::Receiver<()>,
    ) {
        h.interleave(Point::WriterWaiting, move |h| {
            if !matches!(source.borrow().state, SourceState::Replacing) {
                return arm(h, source, reached, wait);
            }
            reached.send(()).unwrap();
            wait.recv().unwrap();
        });
    }
    let (reached, at_reset) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    arm(h, host.source(), reached, wait);
    (at_reset, release)
}

fn replace_to_10000(host: &SpvChainHost) -> tokio::task::JoinHandle<ReplaceOutcome> {
    let (handle, anchor) = (host.handle(), pack_anchor(&pack(10000, 1_000_000)));
    tokio::spawn(async move { handle.replace(anchor).await })
}

pub(super) fn small_window() -> ChainHostSetup {
    ChainHostSetup {
        window: 64,
        ..setup(true, None)
    }
}

fn assert_retired(p: &PinnedChain, id: BlockId, s: &ChainHostSetup) {
    assert_eq!(p.header(id), Err(AncestryError::Retired));
    assert_eq!(p.prev(id), Err(AncestryError::Retired));
    assert_eq!(p.ancestor(id, p.floor()), Err(AncestryError::Retired));
    assert!(!s.fail.is_tripped());
}

/// A pin held across a replacement reads `Retired`, cold or not, with nothing tripped: its
/// store is reset under it.
#[tokio::test]
async fn a_pin_held_across_a_replacement_reads_retired() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, old, cold, tip) = pinned_host(&h, &s).await;
    let out = host.handle().replace(pack_anchor(&pack(10000, 1_000_000))).await;
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    assert_retired(&old, cold, &s);
    assert_retired(&old, tip, &s);
    assert_eq!(old.at_height(old.snap.tip.tip_height), Err(AncestryError::Retired));
    assert_eq!(old.ancestor(tip, old.floor() - 1), Err(AncestryError::Retired));
    assert_eq!(old.lookup(&cold_hash()), Err(AncestryError::Retired));
    assert_eq!(old.entry(cold), Err(AncestryError::Retired));
    let now = host.pinned().unwrap();
    let anchor = now.snap.tip.tip;
    assert_eq!(now.lookup(&pack(10000, 1_000_000).hash), Ok(Some(anchor)));
    assert_eq!(now.entry(anchor).map(|e| e.hash), Ok(now.snap.tip.tip_hash));
    assert!(!s.fail.is_tripped());
}

/// The mark is set before the reset's first write: a read while the reset waits is `Retired`.
#[tokio::test]
async fn the_mark_precedes_the_reset() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, old, cold, _) = pinned_host(&h, &s).await;
    let (at_reset, release) = hold_reset(&h, &host);
    let replace = replace_to_10000(&host);
    at_reset.await.unwrap();
    assert_eq!(old.header(cold), Err(AncestryError::Retired));
    assert!(!s.fail.is_tripped());
    release.send(()).unwrap();
    let out = replace.await.unwrap();
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
}

/// A read holds the guard to its end: the replacement waits in `retire()` for it, and the read
/// sees the store as it was.
#[tokio::test]
async fn a_read_in_flight_holds_back_the_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, old, cold, _) = pinned_host(&h, &s).await;
    let (parked, at_read) = tokio::sync::oneshot::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    old.on_read(move || {
        parked.send(()).unwrap();
        wait.recv().unwrap();
    });
    let reading = {
        let old = old.clone();
        tokio::task::spawn_blocking(move || old.header(cold))
    };
    at_read.await.unwrap();
    let replace = replace_to_10000(&host);
    host.source().wait_for(|now| matches!(now.state, SourceState::Replacing)).await.unwrap();
    let (mut at_reset, release) = hold_reset(&h, &host);
    let early = tokio::time::timeout(std::time::Duration::from_secs(1), &mut at_reset).await;
    assert!(early.is_err(), "the reset waits for the read in flight");
    go.send(()).unwrap();
    assert_eq!(reading.await.unwrap().map(|e| e.hash), Ok(cold_hash()));
    at_reset.await.unwrap();
    release.send(()).unwrap();
    let out = replace.await.unwrap();
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    assert_eq!(old.header(cold), Err(AncestryError::Retired));
    assert!(!s.fail.is_tripped());
}

/// The reviewer's repro: a pin held while the next generation issues its ids again never reads
/// the next generation's block.
#[tokio::test]
async fn a_pin_held_while_ids_are_reissued_reads_retired() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, old, cold, _) = pinned_host(&h, &s).await;
    let new = pack(10000, 1_000_000);
    host.handle().replace(pack_anchor(&new)).await;
    let reply = host.handle().headers(PEER, bridged(&mine(new.hash, 1_000_000, 300, 2))).await;
    let now = host.pinned().unwrap();
    assert_eq!((now.gen, now.snap.tip_seq), (ChainGen(2), reply.unwrap().snap.tip_seq));
    assert!(now.header(cold).is_ok(), "the next generation issued {cold:?} again");
    assert_retired(&old, cold, &s);
}

/// MGR's caller contract: an id belongs to one generation. A pin of the next generation
/// reads an id it issued again as its own block, never the older generation's.
#[tokio::test]
async fn a_reissued_older_id_reads_the_new_block() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, _, cold, _) = pinned_host(&h, &s).await;
    let new = pack(10000, 1_000_000);
    host.handle().replace(pack_anchor(&new)).await;
    let headers = mine(new.hash, 1_000_000, 300, 2);
    host.handle().headers(PEER, bridged(&headers)).await.unwrap();
    let now = host.pinned().unwrap();
    assert_eq!(now.gen, ChainGen(2));
    let e = now.entry(cold).unwrap();
    assert_ne!(e.hash, cold_hash());
    assert!(headers.iter().any(|h| h.hash() == e.hash), "gen 2's block at {cold:?}");
    assert_eq!(now.header(cold).map(|c| c.hash), Ok(e.hash));
    assert_eq!(now.lookup(&e.hash), Ok(Some(cold)));
    assert!(!s.fail.is_tripped());
}

/// An id this generation has not issued (an older one's tip) is `Retired`, not a panic.
#[tokio::test]
async fn an_unissued_id_reads_retired() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, _, _, tip) = pinned_host(&h, &s).await;
    host.handle().replace(pack_anchor(&pack(10000, 1_000_000))).await;
    let now = host.pinned().unwrap();
    assert_eq!(now.gen, ChainGen(2));
    assert_retired(&now, tip, &s);
    assert!(now.header(now.snap.tip.tip).is_ok(), "the new pin is live");
}

/// The host pins nothing while it replaces the chain, and pins the next generation after.
#[tokio::test]
async fn the_host_pins_the_current_generation() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), setup(true, None));
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    let (at_reset, release) = hold_reset(&h, &host);
    let replace = replace_to_10000(&host);
    at_reset.await.unwrap();
    assert!(host.pinned().is_none(), "nothing is pinned while Replacing");
    release.send(()).unwrap();
    let out = replace.await.unwrap();
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    let p = host.pinned().unwrap();
    assert_eq!((p.gen, p.snap.tip.tip_hash), (ChainGen(2), pack(10000, 1_000_000).hash));
}

/// F9: a block the chain holds above an older pin's tip descends from that tip, so data built
/// on it has not left the pinned chain.
#[test]
fn a_block_above_the_pinned_tip_is_on_the_pinned_chain() {
    let mut rig = rig();
    let a = rig.mine_on_anchor(0, 20);
    rig.extend(&a[..10]);
    let old = pin(&rig);
    rig.extend(&a[10..]);
    assert_eq!(old.fork_below(&a[15].hash()).unwrap(), Departure::OnChain);
}

/// A block's ancestor by hash follows the block's own branch, whichever branch is active: a
/// side branch's tip reads its own blocks above the fork and the shared ones below it, cold
/// ones too. Nothing above the block, below the floor or for an unknown hash; a retired pin
/// reads retired.
#[test]
fn ancestor_hash_follows_the_blocks_own_branch() {
    let mut rig = rig();
    let a = rig.mine_on_anchor(0, 200);
    rig.extend(&a);
    let b = rig.mine(a[99].hash(), a[99].time() + 157, 20);
    rig.extend(&b);
    let guard = Arc::new(GenGuard::default());
    let p = PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::clone(&guard));
    assert_eq!(p.tip().hash, a[199].hash(), "B is a side branch");
    let (fork, floor) = (a[99].hash(), p.floor());
    let height = |hash| p.entry(p.lookup(hash).unwrap().unwrap()).unwrap().height;
    let fork_height = height(&fork);

    assert_eq!(p.ancestor_hash(&b[19].hash(), fork_height + 5).unwrap(), Some(b[4].hash()));
    assert_eq!(p.ancestor_hash(&a[199].hash(), fork_height + 5).unwrap(), Some(a[104].hash()));
    assert_eq!(p.ancestor_hash(&b[19].hash(), fork_height).unwrap(), Some(fork));
    assert_eq!(p.ancestor_hash(&b[19].hash(), fork_height + 20).unwrap(), Some(b[19].hash()));
    let cold = p.ancestor_hash(&b[19].hash(), floor).unwrap().expect("a cold ancestor");
    assert_eq!(Some(cold), p.hash_at(floor).unwrap());
    assert_eq!(p.ancestor_hash(&b[19].hash(), fork_height + 21).unwrap(), None, "above it");
    assert_eq!(p.ancestor_hash(&b[19].hash(), floor - 1).unwrap(), None, "below the floor");
    assert_eq!(p.ancestor_hash(&BlockHash::from([7; 32]), floor).unwrap(), None, "unknown");

    guard.retire();
    assert_eq!(p.ancestor_hash(&b[19].hash(), fork_height), Err(AncestryError::Retired));
}

/// `pinned_host`'s cold record (below the window, never read since the open) damaged as the
/// store reads it, and in the committed file too when `on_disk`.
async fn damaged_cold(
    dir: &tempfile::TempDir,
    on_disk: bool,
) -> (Mem, ChainHostSetup, SpvChainHost, PinnedChain, BlockId) {
    let (h, s) = (mem(dir), small_window());
    let (host, p, cold, _) = pinned_host(&h, &s).await;
    h.damage_resident(20030).unwrap();
    h.integrity.force_damaged.store(on_disk, std::sync::atomic::Ordering::Relaxed);
    (h, s, host, p, cold)
}

/// The store's mark (D52), if `dir`'s version file holds one.
fn mismatch(dir: &tempfile::TempDir) -> Option<u64> {
    mismatch_at(dir.path())
}

fn mismatch_at(dir: &std::path::Path) -> Option<u64> {
    let bytes = std::fs::read(dir.join("version.json")).ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["mismatch"].as_u64()
}

/// D52, DEC-2487 (E6 2): a record below the window, damaged on disk, that a pinned read meets
/// first after the open: the read fails, trips the fail-stop, and has the damage confirmed and
/// the store marked. The next open doesn't read the record, so it would never mark it.
#[tokio::test]
async fn damage_a_pinned_read_meets_after_the_open_is_marked() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s, _host, p, cold) = damaged_cold(&dir, true).await;
    assert!(matches!(p.header(cold), Err(AncestryError::Storage(_))));
    assert!(s.fail.is_tripped());
    assert_eq!(mismatch(&dir), Some(h.generation()));
}

/// D52, DEC-2487 (E6 2): the same record, met first by the header task on a batch built on it:
/// the batch fails, and the store is marked.
#[tokio::test]
async fn damage_the_header_task_meets_after_the_open_is_marked() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s, host, _p, _) = damaged_cold(&dir, true).await;
    let on = mine(cold_hash(), 2_000_000, 2, 9);
    assert!(host.handle().headers(PEER, bridged(&on)).await.is_err());
    assert!(s.fail.is_tripped());
    assert_eq!(mismatch(&dir), Some(h.generation()));
}

/// DEC-2479 (2), DEC-2487: the record damaged only as read, sound in the committed file: the
/// read fails and trips the fail-stop, and nothing is marked.
#[tokio::test]
async fn damage_met_after_the_open_sound_on_disk_marks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s, _host, p, cold) = damaged_cold(&dir, false).await;
    assert!(matches!(p.header(cold), Err(AncestryError::Storage(_))));
    assert!(s.fail.is_tripped());
    assert_eq!(mismatch(&dir), None);
    assert_eq!(h.integrity.writes.load(std::sync::atomic::Ordering::Relaxed), 0);
}

/// DEC-2488 (2): once a failed read has marked the store at its generation, another failing read
/// of the record through the chain's store fails the same way and doesn't scan the store again.
#[tokio::test]
async fn a_marked_store_is_not_scanned_again() {
    let dir = tempfile::tempdir().unwrap();
    let (h, _s, _host, p, cold) = damaged_cold(&dir, true).await;
    let scans = || h.integrity.scans.load(std::sync::atomic::Ordering::Relaxed);
    assert!(matches!(p.header(cold), Err(AncestryError::Storage(_))));
    assert_eq!(mismatch(&dir), Some(h.generation()));
    assert_eq!(scans(), 1);
    let again = SpvChainStore(h.clone()).by_id(cold);
    assert!(matches!(again, Err(dash_chain::StoreError::Corrupt(_))), "{again:?}");
    assert_eq!(scans(), 1, "a marked store is not scanned again");
}

/// A window-64 host on `h` with 300 headers on the 20000 pack and a four-header side branch off
/// the 10th, reopened so the side branch is cold: the host, its setup, and the side branch's
/// first record (its id and hash), which the open does not read as it reads the leaf and its parent.
async fn cold_side_branch<H: StoreHandle>(
    h: &H,
) -> (SpvChainHost, ChainHostSetup, BlockId, BlockHash) {
    let host = SpvChainHost::open_on(h.clone(), small_window()).await.unwrap();
    let headers = mine(pack(20000, 1_000_000).hash, 1_000_000, 300, 1);
    host.handle().headers(PEER, bridged(&headers)).await.unwrap();
    let side = mine(headers[9].hash(), 2_000_000, 4, 7);
    let reply = host.handle().headers(PEER, bridged(&side)).await.unwrap();
    assert_eq!(reply.snap.tip.tip_hash, headers[299].hash(), "the side branch stays off the chain");
    let id = host.pinned().unwrap().lookup(&side[0].hash()).unwrap().expect("stored");
    drop(host);
    let s = small_window();
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    assert!(host.pinned().unwrap().snap.tip.tip_height - 64 > 20013, "below the window");
    (host, s, id, side[0].hash())
}

/// DEC-2488 (3): a cold off-chain row below the window, its stored hash damaged on disk and met
/// by hash after the open: the store's own read fails, which is confirmed and marks the store,
/// and the next open clears it and anchors a fresh chain with one typed event.
#[tokio::test]
async fn a_damaged_cold_side_branch_row_met_by_hash_marks_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let config = ClientConfig::new(Network::Devnet).with_storage_path(dir.path());
    let storage = crate::storage::DiskStorageManager::new(&config).await.unwrap();
    let h = storage.store().clone();
    let (host, s, id, hash) = cold_side_branch(&h).await;
    h.store().damage_row_with(id, |row| row.hash[0] ^= 1).unwrap();
    let read = host.pinned().unwrap().lookup(&hash);
    assert!(matches!(read, Err(AncestryError::Storage(_))), "{read:?}");
    assert!(s.fail.is_tripped());
    let generation = h.store().generation();
    assert_eq!(mismatch_at(dir.path()), Some(generation));
    let mut source = host.source();
    drop((host, h, storage));
    source.wait_for(|now| matches!(now.state, SourceState::Stopped)).await.unwrap();

    let storage = crate::storage::DiskStorageManager::new(&config).await.unwrap();
    assert_eq!(mismatch_at(dir.path()), None, "the clear removed the mark");
    assert_eq!(storage.store().store().generation(), generation + 1);
    let s = small_window();
    let host = SpvChainHost::open_on(storage.store().clone(), s.clone()).await.unwrap();
    let opens = s.legacy_opens.lock().clone();
    assert!(matches!(opens[..], [LegacyOpen::Anchored((20000, _))]), "{opens:?}");
    assert_eq!(host.pinned().unwrap().snap.tip.tip_height, 20000, "a fresh chain at the pack");
    drop(host);
}

/// DEC-2479 (2), DEC-2488 (3): the same row, sound on disk, its hash damaged only as read by
/// hash: the read fails, and nothing is marked.
#[tokio::test]
async fn a_cold_side_branch_row_damaged_only_as_read_marks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, s, id, hash) = cold_side_branch(&h).await;
    *h.integrity.damage_read.lock().unwrap() = Some(id.0);
    let read = host.pinned().unwrap().lookup(&hash);
    assert!(matches!(read, Err(AncestryError::Storage(_))), "{read:?}");
    assert!(s.fail.is_tripped());
    assert_eq!(mismatch(&dir), None);
    assert_eq!(
        h.integrity.scans.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the read was confirmed"
    );
    assert_eq!(h.integrity.writes.load(std::sync::atomic::Ordering::Relaxed), 0);
}
