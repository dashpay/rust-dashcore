//! The Reanchor (DEC-2198, DEC-2513): an Established anchor lowered for a wallet born below
//! it, posted through the filters manager's [`BirthReanchor`].

use dash_chain::{AncestryError, ChainLockRef};
use dashcore::network::constants::NetworkExt as _;

use super::step::{bridged, mine, PEER};
use super::*;
use crate::error::AnchorFailure;
use crate::storage::SpvStore;

const T: u32 = 1_000_000;

fn old() -> AnchorPack {
    pack(20000, T)
}

fn low() -> AnchorPack {
    pack(10000, T)
}

/// A host on `h` opened with `s`, and the filters manager's Reanchor on it.
async fn host(h: &Mem, s: &ChainHostSetup) -> (SpvChainHost, BirthReanchor) {
    let host = SpvChainHost::open_on(h.clone(), s.clone()).await.unwrap();
    let reanchor = BirthReanchor::new(&host.handle());
    (host, reanchor)
}

/// Whether a lowering reset reached its commit, from now on.
fn reset_commits(h: &Mem) -> Arc<std::sync::atomic::AtomicBool> {
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&reached);
    h.interleave(Point::ResetCommitted, move |_| seen.store(true, Ordering::SeqCst));
    reached
}

use std::sync::atomic::Ordering;

/// Condition (2): a birth whose anchor is not strictly below the stored one writes and
/// publishes nothing.
#[tokio::test]
async fn reanchor_birth_at_or_above_anchor_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    let committed = reset_commits(&h);
    for birth in [20000, 25000, 40000] {
        assert!(!reanchor.lowers(birth).await.unwrap(), "{birth}");
        let out = reanchor.reanchor(birth).await;
        assert!(matches!(out, ReanchorOutcome::Unchanged), "{birth}: {out:?}");
    }
    assert!(!committed.load(Ordering::SeqCst), "a reset was committed");
    assert_eq!(live_tip(&host.source().borrow()), (ChainGen(1), old().hash));
    assert_anchored(&h, &old(), AnchorState::Established);
    assert!(!s.fail.is_tripped());
}

/// Condition (2): a birth below the Established anchor lowers it to the newest compiled pack at
/// or below the birth, in the next generation, Established, with no subscriber row left.
#[tokio::test]
async fn reanchor_established_birth_below_lowers_the_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    put_subs(&h, old().height);
    let committed = reset_commits(&h);
    assert!(reanchor.lowers(15000).await.unwrap());
    assert!(!committed.load(Ordering::SeqCst), "asking lowered it");
    assert_anchored(&h, &old(), AnchorState::Established);
    let out = reanchor.reanchor(15000).await;
    assert!(matches!(out, ReanchorOutcome::Lowered(20000, 10000)), "{out:?}");
    assert!(!reanchor.lowers(15000).await.unwrap());
    assert_eq!(live_tip(&host.source().borrow()), (ChainGen(2), low().hash));
    let status = *host.status().borrow();
    assert_eq!((status.gen, status.established), (ChainGen(2), true));
    assert_anchored(&h, &low(), AnchorState::Established);
    assert!(h.by_hash(&old().hash).unwrap().is_none());
    assert_no_subs(&h);
    assert!(!s.fail.is_tripped());
}

/// DEC-2216 Q6: a birth below every compiled pack lowers the anchor to Genesis.
#[tokio::test]
async fn reanchor_below_every_pack_lowers_to_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    let out = reanchor.reanchor(5000).await;
    assert!(matches!(out, ReanchorOutcome::Lowered(20000, 0)), "{out:?}");
    let genesis = s.llmq.params().consensus.hash_genesis_block;
    let m = meta(&h);
    assert_eq!((m.anchor, m.anchor_state), ((genesis.into(), 0), AnchorState::Established));
    assert_eq!(live_tip(&host.source().borrow()).0, ChainGen(2));
    assert!(!s.fail.is_tripped());
}

/// The client's own floor holds for a birth below it, and mainnet has one by default.
#[tokio::test]
async fn reanchor_stops_at_the_floor_of_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let mut s = setup(false, None);
    s.config.start_floor = Some(15000);
    let (_host, reanchor) = host(&h, &s).await;
    let out = reanchor.reanchor(5000).await;
    assert!(matches!(out, ReanchorOutcome::Lowered(20000, 10000)), "{out:?}");

    let mut mainnet = ClientConfig::mainnet();
    assert_eq!(mainnet.birth_floor(), Network::Mainnet.hd_wallet_sync_floor());
    assert!(mainnet.birth_floor() > 0);
    mainnet.start_floor = Some(0);
    assert_eq!(mainnet.birth_floor(), 0);
}

/// Q-2: before Established the initial sync owns the anchor, so a Reanchor is refused and the
/// task runs on.
#[tokio::test]
async fn reanchor_before_established_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(true, None);
    let (host, reanchor) = host(&h, &s).await;
    let committed = reset_commits(&h);
    assert!(!reanchor.lowers(5000).await.unwrap());
    let out = reanchor.reanchor(5000).await;
    assert!(matches!(out, ReanchorOutcome::Refused), "{out:?}");
    assert!(!committed.load(Ordering::SeqCst));
    assert_anchored(&h, &old(), AnchorState::Candidate);
    assert_eq!(live_tip(&host.source().borrow()), (ChainGen(1), old().hash));
    assert!(!s.fail.is_tripped());
}

/// Q-3, DEC-2479 (1): a client that starts from an explicit height never lowers its anchor.
#[tokio::test]
async fn reanchor_with_an_explicit_start_height_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let mut s = setup(false, None);
    s.config.start_from_height = Some(25000);
    let (host, reanchor) = host(&h, &s).await;
    assert_anchored(&h, &old(), AnchorState::Established);
    assert!(!reanchor.lowers(5000).await.unwrap());
    let out = reanchor.reanchor(5000).await;
    assert!(matches!(out, ReanchorOutcome::Unchanged), "{out:?}");
    assert_anchored(&h, &old(), AnchorState::Established);
    assert_eq!(live_tip(&host.source().borrow()), (ChainGen(1), old().hash));
}

/// Condition (3), DEC-2216, review M-2: the pack check runs before the lowering reset, so a
/// compiled pack it refuses is the typed `PackRefused`, which trips the fail-stop and writes
/// nothing, masternodes on or off: the store stays Established at the old anchor, and the next
/// open succeeds there.
#[tokio::test]
async fn a_refused_compiled_pack_is_a_typed_pack_refused_and_writes_nothing() {
    for mn in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let h = mem(&dir);
        drop(open_chain(&h, &setup(false, None)).unwrap());
        let mut s = setup(mn, None);
        s.packs[0].headers[3] = s.packs[0].headers[4];
        let reached = reset_commits(&h);
        let (host, reanchor) = host(&h, &s).await;
        let out = reanchor.reanchor(15000).await;
        let refused = |out: &ReanchorOutcome| {
            matches!(
                out,
                ReanchorOutcome::Failed(SpvError::Anchor(AnchorFailure::PackRefused {
                    height: 10000,
                    ..
                }))
            )
        };
        assert!(refused(&out), "mn {mn}: {out:?}");
        let cause = s.fail.cause().expect("tripped");
        assert_eq!(cause.source, FailStopSource::Chain, "mn {mn}: {cause}");
        assert!(!reached.load(Ordering::SeqCst), "mn {mn}: the reset committed");
        let mut source = host.source();
        drop(host);
        source.wait_for(|now| matches!(now.state, SourceState::Stopped)).await.unwrap();
        assert_anchored(&h, &old(), AnchorState::Established);
        let (chain, sync) = open_chain(&h, &setup(mn, None)).unwrap();
        assert_eq!(sync.phase(), &Phase::Established, "mn {mn}");
        assert_eq!(tip(&chain), old().hash, "mn {mn}");
    }
}

/// Condition (3): the lowered store reopens through open's stored-meta path, its window
/// re-hashed, at the lower anchor.
#[tokio::test]
async fn reanchor_reopens_through_the_anchored_open() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    assert!(matches!(reanchor.reanchor(15000).await, ReanchorOutcome::Lowered(..)));
    let mut source = host.source();
    drop(host);
    source.wait_for(|now| matches!(now.state, SourceState::Stopped)).await.unwrap();
    assert!(StoredChain::read(&*h).unwrap().is_some());
    let (chain, sync) = open_chain(&h, &s).unwrap();
    assert_eq!(sync.phase(), &Phase::Established);
    assert_eq!(tip(&chain), low().hash);
    assert_anchored(&h, &low(), AnchorState::Established);
}

/// Condition (5): open never lowers an Established anchor, whatever the wallets' birth.
#[test]
fn open_never_lowers_an_established_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    drop(open_chain(&h, &setup(false, None)).unwrap());
    let (chain, _) = open_chain(&h, &setup(false, Some(5000))).unwrap();
    assert_eq!(tip(&chain), old().hash);
    assert_anchored(&h, &old(), AnchorState::Established);
}

/// Conditions (5) and (6): the lowering reset is refused unless the store is Established at the
/// anchor it names and the new one is strictly below; plain and legacy resets still refuse an
/// Established store.
#[test]
fn a_lowering_reset_is_refused_unless_established_above_its_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(true, None);
    drop(open_chain(&h, &s).unwrap());
    let to = candidate(&s, &pack_anchor(&low()));
    let from = (old().hash, old().height);
    let refused = h.reset_lower(to, from).map(|_| ()).map_err(|e| e.to_string());
    assert!(refused.as_ref().is_err_and(|e| e.contains("lowering")), "a Candidate: {refused:?}");
    h.establish().unwrap();
    let higher = candidate(&s, &pack_anchor(&pack(30000, T)));
    for (meta, from) in
        [(to, (low().hash, 20000)), (higher, from), (candidate(&s, &pack_anchor(&old())), from)]
    {
        let refused = h.reset_lower(meta, from).map(|_| ()).map_err(|e| e.to_string());
        assert!(refused.as_ref().is_err_and(|e| e.contains("lowering")), "{refused:?}");
    }
    assert!(h.reset(to).unwrap_err().to_string().contains("Established"));
    assert!(h.reset_legacy(to).unwrap_err().to_string().contains("legacy reset"));
    assert_anchored(&h, &old(), AnchorState::Established);
    h.reset_lower(to, from).unwrap();
    assert_eq!(meta(&h).anchor, (low().hash, low().height));
}

/// Q-4: the lowering keeps the stored best ChainLock and the observed spork state, which the
/// new chain and the next open read as any open does; the floor goes with its chain.
#[tokio::test]
async fn a_reanchor_keeps_the_best_chainlock_and_the_observed_spork() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    let a = mine(old().hash, T, 3, 1);
    host.handle().headers(PEER, bridged(&a)).await.unwrap();
    let lock = ChainLockRef {
        height: 20002,
        hash: a[1].hash(),
    };
    host.handle().apply_chainlock(lock).await.unwrap();
    let before = meta(&h).cl;
    assert_eq!(before.best, Some(lock));
    assert!(before.floor.is_some());
    assert!(matches!(reanchor.reanchor(15000).await, ReanchorOutcome::Lowered(..)));
    let after = meta(&h).cl;
    assert_eq!((after.best, after.floor), (Some(lock), None));
    assert_eq!(after.enabled_observed, before.enabled_observed);
    drop(host);
    let (chain, _) = open_chain(&h, &s).unwrap();
    assert_eq!(chain.cl_state(), after, "the next open reads them");
}

/// Q-1 (c): with masternode sync on, the Reanchor resets the store to a Candidate at the lower
/// anchor, stops the task and names both heights; the next open is not yet Established there
/// and takes the initial sync.
#[tokio::test]
async fn with_masternodes_on_a_reanchor_ends_the_run_and_the_next_open_takes_the_initial_sync() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    drop(open_chain(&h, &setup(false, None)).unwrap());
    put_subs(&h, old().height);
    let s = setup(true, None);
    let (host, reanchor) = host(&h, &s).await;
    let mut source = host.source();
    let ended = reanchor.ended();
    let out = reanchor.reanchor(15000).await;
    assert!(matches!(out, ReanchorOutcome::Ended(20000, 10000)), "{out:?}");
    assert_eq!(*ended.borrow(), Some((20000, 10000)));
    source.wait_for(|now| matches!(now.state, SourceState::Stopped)).await.unwrap();
    let m = meta(&h);
    assert_eq!((m.anchor, m.anchor_state), ((low().hash, 10000), AnchorState::Candidate));
    assert_no_subs(&h);
    assert!(!s.fail.is_tripped());
    drop(host);
    let (chain, sync) = open_chain(&h, &s).unwrap();
    assert!(matches!(sync.phase(), Phase::Candidate { .. }), "{:?}", sync.phase());
    assert_eq!(tip(&chain), low().hash);
    assert_anchored(&h, &low(), AnchorState::Candidate);
}

/// A pin kept across a Reanchor answers `Retired`, never the new generation's ids.
#[tokio::test]
async fn pin_kept_across_reanchor_sees_retired() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, reanchor) = host(&h, &setup(false, None)).await;
    let pin = host.pinned().expect("live");
    assert!(pin.active_tip().is_ok());
    assert!(matches!(reanchor.reanchor(15000).await, ReanchorOutcome::Lowered(..)));
    assert!(matches!(pin.active_tip(), Err(AncestryError::Retired)));
}

/// Q9: a store closing for a stop refuses the Reanchor's job; the task stops with nothing
/// tripped.
#[tokio::test]
async fn reanchor_during_shutdown_trips_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = SpvStore::open(dir.path()).unwrap();
    let s = setup(false, None);
    let host = SpvChainHost::open(store.clone(), s.clone()).await.unwrap();
    let reanchor = BirthReanchor::new(&host.handle());
    let mut source = host.source();
    let closed = store.close();
    let out = reanchor.reanchor(15000).await;
    assert!(
        matches!(out, ReanchorOutcome::Failed(SpvError::Storage(StorageError::ShuttingDown))),
        "{out:?}"
    );
    source.wait_for(|now| matches!(now.state, SourceState::Stopped)).await.unwrap();
    assert!(!s.fail.is_tripped());
    drop(closed);
}

/// Q9: a Reanchor queued as the stop fires gets the stopped answer, which trips nothing.
#[tokio::test]
async fn a_reanchor_queued_at_the_stop_trips_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let s = setup(false, None);
    let (host, reanchor) = host(&h, &s).await;
    let committed = reset_commits(&h);
    host.stop_task();
    let out = reanchor.reanchor(15000).await;
    let ReanchorOutcome::Failed(e) = out else {
        panic!("{out:?}");
    };
    assert!(crate::client::chain::is_stop(&e), "{e}");
    assert!(!committed.load(Ordering::SeqCst));
    assert_anchored(&h, &old(), AnchorState::Established);
    assert!(!s.fail.is_tripped());
}

/// DEC-2267: a guarded establish of the old generation, queued behind a Reanchor, ends
/// `Stale` with the new generation's state.
#[tokio::test]
async fn a_reanchor_queued_before_a_guarded_establish_of_the_old_generation_ends_stale() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, reanchor) = host(&h, &setup(false, None)).await;
    let now = *host.status().borrow();
    let guard = EstablishGuard {
        gen: now.gen,
        tip_seq: now.tip_seq,
    };
    let handle = host.handle();
    let (lowered, guarded) =
        tokio::join!(reanchor.reanchor(15000), handle.establish_guarded(guard));
    assert!(matches!(lowered, ReanchorOutcome::Lowered(..)), "{lowered:?}");
    let GuardedEstablish::Stale(state) = guarded else {
        panic!("{guarded:?}");
    };
    assert_eq!(state.gen, ChainGen(2));
}
