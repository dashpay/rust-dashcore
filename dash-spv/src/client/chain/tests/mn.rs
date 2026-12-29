//! The pinned chain as the masternode engine reads it (SB15 §2.3).

use dash_chain::test_util::SpvRig;
use dash_chain::{AncestryError, AnchoredAncestry, BlockId, FeedConfig, ReadKind};
use dash_mnlist::MnChain;
use dash_primitives::MerkleRoot;

use super::pinned::{cold_hash, pinned_host, small_window};
use super::step::{mine, PEER};
use super::*;

/// The engine's view of `p`, anchored where `h`'s chain is.
fn mn_chain(h: &Mem, p: PinnedChain) -> PinnedMnChain {
    PinnedMnChain::new(p, meta(h).anchor.1)
}

/// Each read answers as the writer's own chain answers the engine.
#[test]
fn the_view_answers_as_the_writer() {
    let mut rig = SpvRig::new(64, FeedConfig::spv(), 1, false);
    rig.extend(&rig.mine_on_anchor(0, 200));
    let w: &dyn MnChain = &rig.chain;
    let p = PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::default());
    let v = PinnedMnChain::new(p, w.anchor());
    assert_eq!(v.active_tip(), w.active_tip());
    let tip = w.active_tip().unwrap();
    assert_eq!(v.ancestry().floor(), w.ancestry().floor());
    for h in [v.ancestry().floor(), v.anchor(), tip.height - 100, tip.height] {
        let id = w.ancestry().ancestor(tip.id, h).unwrap().unwrap();
        let hash = w.ancestry().header(id).unwrap().hash;
        assert_eq!(v.lookup(&hash), Ok(Some(id)), "height {h}");
        assert_eq!(v.lookup(&hash), w.lookup(&hash), "height {h}");
        assert_eq!(v.merkle_root(id), w.merkle_root(id), "height {h}");
        assert!(v.merkle_root(id).unwrap().is_some(), "height {h}");
        assert_eq!(v.ancestry().header(id), w.ancestry().header(id), "height {h}");
        assert_eq!(v.ancestry().prev(id), w.ancestry().prev(id), "height {h}");
    }
    assert_eq!(v.lookup(&BlockHash::from([9; 32])), Ok(None));
}

/// The tip is the publication's: a later header step leaves the view's tip where it was.
#[test]
fn the_tip_is_fixed_for_the_views_life() {
    let mut rig = SpvRig::new(64, FeedConfig::spv(), 1, false);
    let a = rig.mine_on_anchor(0, 20);
    rig.extend(&a);
    let p = PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::default());
    let v = PinnedMnChain::new(p, MnChain::anchor(&rig.chain));
    let before = v.active_tip().unwrap();
    assert_eq!(before.hash, a[19].hash());
    let b = rig.mine(a[19].hash(), a[19].time() + 157, 5);
    rig.extend(&b);
    assert_eq!(MnChain::active_tip(&rig.chain).unwrap().hash, b[4].hash());
    assert_eq!(v.active_tip(), Ok(before));
    assert_eq!(v.lookup(&b[4].hash()).map(|id| id.is_some()), Ok(true), "any accepted header");
}

/// A failed store read is `Storage`.
#[test]
fn a_failed_read_is_a_storage_error() {
    let mut rig = SpvRig::new(64, FeedConfig::spv(), 1, false);
    rig.extend(&rig.mine_on_anchor(0, 200));
    let p = PinnedChain::new(&rig.chain.reader(), ChainGen(1), Arc::default());
    let cold = p.at_height(p.floor() + 30).unwrap().unwrap();
    assert!(rig.chain.reader().entry(cold).is_none(), "a cold entry");
    let v = PinnedMnChain::new(p, MnChain::anchor(&rig.chain));
    rig.store.faults(|f| f.fail_read(ReadKind::ById, 1));
    let read = v.merkle_root(cold);
    assert!(matches!(read, Err(AncestryError::Storage(_))), "{read:?}");
}

/// The host's pin as the engine's view: the store's anchor, the pin's generation, its tip, and
/// its headers, resident and cold.
#[tokio::test]
async fn the_hosts_pin_reads_through_the_view() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (_host, p, cold, tip) = pinned_host(&h, &s).await;
    let v = mn_chain(&h, p.clone());
    assert_eq!((v.gen(), v.anchor()), (p.gen, pack(20000, 1_000_000).height));
    assert_eq!(v.active_tip().map(|t| (t.id, t.hash)), Ok((tip, p.snap.tip.tip_hash)));
    assert_eq!(v.lookup(&cold_hash()), Ok(Some(cold)));
    let salt = MerkleRoot::from([1; 32]);
    assert_eq!((v.merkle_root(cold), v.merkle_root(tip)), (Ok(Some(salt)), Ok(Some(salt))));
    assert!(!s.fail.is_tripped());
}

/// Every read of a view held across a replacement is `Retired`, never `Storage`, and trips
/// nothing.
#[tokio::test]
async fn a_view_held_across_a_replacement_reads_retired() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let (host, p, cold, tip) = pinned_host(&h, &s).await;
    let old = mn_chain(&h, p);
    let out = host.handle().replace(pack_anchor(&pack(10000, 1_000_000))).await;
    assert!(matches!(out, ReplaceOutcome::Replaced(ChainGen(2))), "{out:?}");
    assert_eq!(old.active_tip(), retired());
    assert_eq!(old.lookup(&cold_hash()), retired());
    assert_eq!(old.lookup(&BlockHash::from([9; 32])), retired());
    for id in [cold, tip, BlockId(u32::MAX)] {
        assert_eq!(old.merkle_root(id), retired(), "{id:?}");
        assert_eq!(old.ancestry().header(id).map(drop), retired(), "{id:?}");
        assert_eq!(old.ancestry().prev(id), retired(), "{id:?}");
        assert_eq!(old.ancestry().ancestor(id, old.ancestry().floor()), retired(), "{id:?}");
    }
    assert_eq!(old.gen(), ChainGen(1));
    assert!(!s.fail.is_tripped());
}

fn retired<T>() -> Result<T, AncestryError> {
    Err(AncestryError::Retired)
}

/// The view carries its pin's generation.
#[tokio::test]
async fn the_view_carries_its_pins_generation() {
    let dir = tempfile::tempdir().unwrap();
    let (h, s) = (mem(&dir), small_window());
    let host = SpvChainHost::open_on(h.clone(), s).await.unwrap();
    let first = host.pinned().unwrap();
    assert_eq!(mn_chain(&h, first.clone()).gen(), first.gen);
    let new = pack(10000, 1_000_000);
    host.handle().replace(pack_anchor(&new)).await;
    host.handle().headers(PEER, step::bridged(&mine(new.hash, 1_000_000, 3, 2))).await.unwrap();
    let now = host.pinned().unwrap();
    let v = mn_chain(&h, now.clone());
    assert_eq!((v.gen(), first.gen), (now.gen, ChainGen(1)));
    assert_eq!((v.gen(), v.anchor()), (ChainGen(2), new.height));
    assert_eq!(v.active_tip().map(|t| t.height), Ok(new.height + 3));
}
