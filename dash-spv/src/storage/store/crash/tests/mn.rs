//! The masternode subscriber's commits, and the engine's open, under the store harness.

use dash_chain::{AncestryError, AnchoredAncestry, BlockRef};
use dash_consensus::HeaderCtx;
use dash_kv::faulty::MarkKind;
use dash_kv::MemoryEngine;
use dash_mnlist::{LlmqConfig, MasternodeListEngine, MnChain, MnLoadError, MnWrites, Mode};
use dash_num::{Arith256, CompactTarget};
use dash_params::{ChainParamsBuilder, Network as Net, Release};
use dash_primitives::MerkleRoot;
use dash_types::Numeric as _;

use super::*;
use crate::client::chain::{
    commit_mn_writes, open_mn_engine, MnOpenError, MnOpened, MnResetReason,
};

/// A write set deleting one masternode row: a batch that names no block.
fn deleting_one_row() -> MnWrites {
    let db = MemoryEngine::new(&SPV_SCHEMA);
    let mut b = db.batch();
    b.put(Subscriber::MN_CFS.lists, b"L", b"row");
    db.write(b, Commit::Durable).unwrap();
    let w = MasternodeListEngine::reset(&db, Subscriber::MN_CFS).unwrap();
    assert_eq!(w.len(), 1);
    w
}

/// A masternode commit whose write fails returns the engine's error, typed.
#[test]
fn a_failed_masternode_write_is_a_typed_error() {
    let world = World::new(WorldConfig {
        faults: vec![Fault {
            at: EventSel::AfterMark {
                mark: MarkKind::BestEffortBegin,
                occurrence: 0,
                n: 0,
            },
            kind: FaultKind::Io,
            outcome: FaultOutcome::NotApplied,
        }],
        ..WorldConfig::default()
    });
    let sys = reopen(&world, &Config::default());
    world.mark(Mark::BestEffortBegin);
    let r = sys.store.commit_mn(deleting_one_row(), Commit::Buffered);
    assert!(world.fault_fired());
    assert!(matches!(r, Err(Error::Kv(_))), "{r:?}");
}

/// The active chain of a harness store as the engine reads it: ids are heights from 0.
struct Hashes(Vec<BlockHash>);

impl Hashes {
    fn of(sys: &System) -> Self {
        assert_eq!(sys.lo(), 0, "the step path's chain starts at 0");
        Self(sys.chain().unwrap().into_iter().map(BlockHash::from).collect())
    }

    fn tip(&self) -> (BlockHash, u32) {
        (*self.0.last().expect("the anchor"), self.0.len() as u32 - 1)
    }

    fn at(&self, id: BlockId) -> Result<&BlockHash, AncestryError> {
        Ok(self.0.get(id.0 as usize).expect("an issued id"))
    }
}

impl AnchoredAncestry for Hashes {
    fn floor(&self) -> u32 {
        0
    }

    fn header(&self, id: BlockId) -> Result<HeaderCtx, AncestryError> {
        Ok(HeaderCtx {
            height: id.0,
            hash: *self.at(id)?,
            time: 1_000 + id.0,
            bits: CompactTarget::new(0x207f_ffff),
            version: 1,
            mtp: 1_000,
            chain_work: Arith256::ZERO,
        })
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Result<Option<BlockId>, AncestryError> {
        self.at(id)?;
        Ok((height <= id.0).then_some(BlockId(height)))
    }

    fn prev(&self, id: BlockId) -> Result<Option<BlockId>, AncestryError> {
        self.at(id)?;
        Ok(id.0.checked_sub(1).map(BlockId))
    }
}

impl MnChain for Hashes {
    fn ancestry(&self) -> &dyn AnchoredAncestry {
        self
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, AncestryError> {
        Ok(self.0.iter().position(|h| h == hash).map(|i| BlockId(i as u32)))
    }

    fn active_tip(&self) -> Result<BlockRef, AncestryError> {
        let (hash, height) = self.tip();
        Ok(BlockRef {
            id: BlockId(height),
            hash,
            height,
        })
    }

    fn merkle_root(&self, id: BlockId) -> Result<Option<MerkleRoot>, AncestryError> {
        self.at(id)?;
        Ok(Some(MerkleRoot::from([0; 32])))
    }
}

fn llmq() -> LlmqConfig {
    let params = ChainParamsBuilder::new(Net::Regtest, Release::V24_0).build().unwrap();
    LlmqConfig::new(std::sync::Arc::new(params)).unwrap()
}

/// A new engine's retention on `chain`, committed: its rows reach `chain`'s tip.
fn commit_retention(store: &Store<FaultyEngine, FaultyIo>, chain: &Hashes) {
    let mut engine = MasternodeListEngine::new(Mode::Client);
    engine.tip_changed(chain, &llmq()).unwrap();
    let w = engine.take_dirty();
    assert_eq!(w.locator(), Some(chain.tip()));
    store.commit_mn(w, Commit::Buffered).unwrap();
}

fn mn_rows(store: &Store<FaultyEngine, FaultyIo>) -> usize {
    let cfs = Subscriber::MN_CFS;
    let read = store.mn_read();
    [cfs.lists, cfs.quorums, cfs.snapshots]
        .into_iter()
        .map(|cf| read.iter_prefix(cf, &[]).count())
        .sum()
}

/// A store whose rows reach A6, its chain then reorganised at 3 to B7: the rows' locator is off
/// the active chain.
fn reorganised(world: &World, cfg: &Config) -> (StoreSut, Hashes) {
    let sut = StoreSut::open(world, cfg).unwrap();
    sut.sys.header_step(u32::MAX, 6, 0).unwrap();
    let a = Hashes::of(&sut.sys);
    commit_retention(&sut.sys.store, &a);
    sut.sys.boundary().unwrap();
    sut.sys.header_step(3, 4, 1).unwrap();
    let b = Hashes::of(&sut.sys);
    assert_eq!(b.lookup(&a.tip().0), Ok(None), "the locator left the chain");
    (sut, b)
}

/// After a reopen, the harness's checks pass, and the engine's rows either reach the active
/// chain (they load) or are gone with their locator (the engine opens new, or resets them).
fn assert_reopens_clean(world: &World, cfg: &Config, what: &str) -> MnOpened {
    assert_eq!(StoreSut::store_check(world, cfg), Vec::new(), "{what}");
    let sut = StoreSut::open(world, cfg).unwrap();
    let chain = Hashes::of(&sut.sys);
    let store = &sut.sys.store;
    let locator = store.locator(Subscriber::Masternodes).unwrap();
    let (_, how) = open_mn_engine(store, &chain).unwrap();
    match &how {
        MnOpened::New => assert_eq!((mn_rows(store), locator), (0, None), "{what}"),
        MnOpened::Loaded => {
            let (hash, height) = chain.tip();
            assert_eq!(locator, Some((*hash.as_bytes(), height)), "{what}");
        }
        MnOpened::Reset(_) => {
            assert_eq!(mn_rows(store), 0, "{what}");
            assert_eq!(store.locator(Subscriber::Masternodes).unwrap(), None, "{what}");
        }
    }
    how
}

/// The reset is Durable: a cut or a kill after it, before or after the next Buffered commit,
/// reopens to a clean state, and the rows the next commit wrote load only if it survived.
#[test]
fn a_crash_after_the_reset_reopens_clean() {
    let cfg = Config::default();
    for (what, later, crash, expect) in [
        ("cut before the next commit", false, CrashKind::PowerLoss, MnOpened::New),
        ("cut after the next commit", true, CrashKind::PowerLoss, MnOpened::New),
        ("kill after the next commit", true, CrashKind::ProcessKill, MnOpened::Loaded),
    ] {
        let world = World::new(WorldConfig::default());
        let (sut, b) = reorganised(&world, &cfg);
        let (_, how) = open_mn_engine(&sut.sys.store, &b).unwrap();
        assert!(matches!(how, MnOpened::Reset(MnResetReason::UnknownLocator { .. })), "{how:?}");
        assert_eq!(mn_rows(&sut.sys.store), 0);
        if later {
            commit_retention(&sut.sys.store, &b);
        }
        drop(sut);
        world.crash_in_place(crash, Box::new(LoseAll));
        assert_eq!(assert_reopens_clean(&world, &cfg, what), expect, "{what}");
    }
}

/// A kill right after the reset's write, then a cut: the reset survives, or the reopen resets
/// again, and the rows are gone either way.
#[test]
fn a_kill_at_the_resets_write_reopens_clean() {
    let cfg = Config::default();
    let kill = Killer::default();
    let world = kill.world();
    let (sut, b) = reorganised(&world, &cfg);
    kill.arm("spv", OpKind::Append(CommitKind::Durable), "", 0);
    assert!(open_mn_engine(&sut.sys.store, &b).is_err(), "the process died");
    drop(sut);
    world.crash_in_place(CrashKind::ProcessKill, Box::new(LoseAll));
    world.crash_in_place(CrashKind::PowerLoss, Box::new(LoseAll));
    let what = "kill at the reset's write, then a cut";
    let how = assert_reopens_clean(&world, &cfg, what);
    assert!(
        matches!(how, MnOpened::New | MnOpened::Reset(MnResetReason::UnknownLocator { .. })),
        "{how:?}"
    );
    assert_eq!(assert_reopens_clean(&world, &cfg, what), MnOpened::New);
}

/// A failed read of the engine's rows is a typed error: nothing is reset.
#[test]
fn a_failed_row_read_is_an_error_not_a_reset() {
    let cfg = Config::default();
    for n in 0..10_000 {
        let world = World::new(WorldConfig {
            faults: vec![Fault {
                at: EventSel::Nth {
                    store: StoreSel::Engine("spv".into()),
                    op: OpKind::Read,
                    n,
                },
                kind: FaultKind::Io,
                outcome: FaultOutcome::NotApplied,
            }],
            ..WorldConfig::default()
        });
        let Ok(sut) = StoreSut::open(&world, &cfg) else {
            continue;
        };
        let set_up = sut.sys.header_step(u32::MAX, 6, 0).is_ok() && {
            let a = Hashes::of(&sut.sys);
            let mut engine = MasternodeListEngine::new(Mode::Client);
            engine.tip_changed(&a, &llmq()).unwrap();
            sut.sys.store.commit_mn(engine.take_dirty(), Commit::Buffered).is_ok()
        };
        if !set_up || world.fault_fired() {
            continue;
        }
        let chain = Hashes::of(&sut.sys);
        match open_mn_engine(&sut.sys.store, &chain).map(|(_, how)| how) {
            // The locator's read: typed too, before any row.
            Err(MnOpenError::Store(_)) => continue,
            Err(MnOpenError::Load(MnLoadError::Store(_))) => {
                assert!(world.fault_fired());
                assert!(mn_rows(&sut.sys.store) > 0, "the rows stay");
                assert!(sut.sys.store.locator(Subscriber::Masternodes).unwrap().is_some());
                return;
            }
            other => panic!("read {n}: {other:?}"),
        }
    }
    panic!("no read of the engine's rows failed");
}

/// Picks the `n`-th choice of every crash decision, or the last one.
struct Pick(u32);

impl Decider for Pick {
    fn choose(&mut self, var: &Var) -> u32 {
        self.0.min(var.domain - 1)
    }
}

/// The engine's rows and their locator, as the store holds them.
type MnState = (Vec<(Cf, Vec<u8>, Vec<u8>)>, Option<(Hash32, u32)>);

fn mn_state(store: &Store<FaultyEngine, FaultyIo>) -> MnState {
    let cfs = Subscriber::MN_CFS;
    let read = store.mn_read();
    let rows = [cfs.lists, cfs.quorums, cfs.snapshots]
        .into_iter()
        .flat_map(|cf| {
            read.iter_prefix(cf, &[]).map(move |r| r.unwrap()).map(move |(k, v)| (cf, k, v))
        })
        .collect();
    (rows, store.locator(Subscriber::Masternodes).unwrap())
}

/// The owner's commit step after an engine's retention on `chain`: it commits.
fn retention_committed(
    store: &Store<FaultyEngine, FaultyIo>,
    engine: &mut MasternodeListEngine,
    chain: &Hashes,
) -> Result<Option<bool>, Error> {
    engine.tip_changed(chain, &llmq()).unwrap();
    commit_mn_writes(store, || engine.take_dirty())
}

/// A store whose engine committed its retention at A6 before the Durable barrier, and whose
/// chain then grew to A8, with the engine's retention there not yet committed. The state at
/// the barrier is returned.
fn after_the_barrier(world: &World, cfg: &Config) -> (StoreSut, MasternodeListEngine, MnState) {
    let sut = StoreSut::open(world, cfg).unwrap();
    sut.sys.header_step(u32::MAX, 6, 0).unwrap();
    let mut engine = MasternodeListEngine::new(Mode::Client);
    let a = Hashes::of(&sut.sys);
    assert_eq!(retention_committed(&sut.sys.store, &mut engine, &a).unwrap(), Some(true));
    sut.sys.store.sync_wal().unwrap();
    let durable = mn_state(&sut.sys.store);
    assert_eq!(durable.1, Some((*a.tip().0.as_bytes(), 6)));
    sut.sys.header_step(u32::MAX, 2, 0).unwrap();
    (sut, engine, durable)
}

/// After a reopen the harness's checks pass, the engine's rows and locator are `expect`, and
/// they load on the active chain.
fn reopens_to(world: &World, cfg: &Config, expect: &MnState, what: &str) {
    assert_eq!(StoreSut::store_check(world, cfg), Vec::new(), "{what}");
    let sut = StoreSut::open(world, cfg).unwrap();
    let store = &sut.sys.store;
    assert_eq!(&mn_state(store), expect, "{what}");
    let (_, how) = open_mn_engine(store, &Hashes::of(&sut.sys)).unwrap();
    assert_eq!(how, MnOpened::Loaded, "{what}");
}

/// A cut after a Buffered masternode commit and before the barrier reopens to the rows and
/// locator of the last Durable point; a cut after the barrier reopens to the last input's.
#[test]
fn a_crash_reopens_to_the_rows_of_the_last_durable_point() {
    let cfg = Config::default();
    for barrier in [false, true] {
        let world = World::new(WorldConfig::default());
        let (sut, mut engine, durable) = after_the_barrier(&world, &cfg);
        let b = Hashes::of(&sut.sys);
        let committed = retention_committed(&sut.sys.store, &mut engine, &b).unwrap();
        assert_eq!(committed, Some(true));
        let last = mn_state(&sut.sys.store);
        assert_ne!(last, durable);
        assert_eq!(last.1, Some((*b.tip().0.as_bytes(), 8)));
        if barrier {
            sut.sys.store.sync_wal().unwrap();
        }
        drop(sut);
        world.crash_in_place(CrashKind::PowerLoss, Box::new(LoseAll));
        let (expect, what) = match barrier {
            false => (&durable, "a cut before the barrier"),
            true => (&last, "a cut after the barrier"),
        };
        reopens_to(&world, &cfg, expect, what);
    }
}

/// A masternode commit whose write fails not applied, applied or torn, then a kill or a cut
/// deciding each pending write either way: the rows and the locator reopen from one batch or the
/// other, never a mix, and they load.
#[test]
fn a_crash_inside_the_commit_keeps_one_batch_or_the_other() {
    let cfg = Config::default();
    let last = {
        let world = World::new(WorldConfig::default());
        let (sut, mut engine, _) = after_the_barrier(&world, &cfg);
        let b = Hashes::of(&sut.sys);
        retention_committed(&sut.sys.store, &mut engine, &b).unwrap();
        mn_state(&sut.sys.store)
    };
    let mut seen = Vec::new();
    for outcome in [
        FaultOutcome::NotApplied,
        FaultOutcome::Applied,
        FaultOutcome::Partial(1),
        FaultOutcome::Partial(2),
    ] {
        for (crash, pick) in [
            (CrashKind::ProcessKill, 0),
            (CrashKind::PowerLoss, 0),
            (CrashKind::PowerLoss, 1),
            (CrashKind::PowerLoss, u32::MAX),
        ] {
            let world = World::new(WorldConfig {
                faults: vec![Fault {
                    at: EventSel::AfterMark {
                        mark: MarkKind::BestEffortBegin,
                        occurrence: 0,
                        n: 0,
                    },
                    kind: FaultKind::Io,
                    outcome,
                }],
                ..WorldConfig::default()
            });
            let (sut, mut engine, durable) = after_the_barrier(&world, &cfg);
            let b = Hashes::of(&sut.sys);
            world.mark(Mark::BestEffortBegin);
            let r = retention_committed(&sut.sys.store, &mut engine, &b);
            assert!(world.fault_fired() && r.is_err(), "the commit's write failed: {r:?}");
            drop(sut);
            world.crash_in_place(crash, Box::new(Pick(pick)));
            let what = format!("{outcome:?}, {crash:?}, choice {pick}");
            assert_eq!(StoreSut::store_check(&world, &cfg), Vec::new(), "{what}");
            let sut = StoreSut::open(&world, &cfg).unwrap();
            let got = mn_state(&sut.sys.store);
            match got.1.map(|(_, height)| height) {
                Some(6) => assert_eq!(got, durable, "{what}: the barrier's batch whole"),
                Some(8) => assert_eq!(got, last, "{what}: the failed batch whole"),
                other => panic!("{what}: a locator at {other:?}"),
            }
            let (_, how) = open_mn_engine(&sut.sys.store, &Hashes::of(&sut.sys)).unwrap();
            assert_eq!(how, MnOpened::Loaded, "{what}");
            seen.push(got.1.map(|(_, height)| height));
        }
    }
    assert!(seen.contains(&Some(6)) && seen.contains(&Some(8)), "both batches: {seen:?}");
}

/// A2′'s first point: a cut between the Durable `establish` the harness's open makes and the
/// owner's first `commit_mn`, as a process kill and as power losses deciding each pending write
/// either way. The store reopens Established with no masternode row or locator, the harness's
/// checks pass, and the owner's open is `new`.
#[test]
fn a_cut_between_the_establish_and_the_first_mn_commit_reopens_established() {
    let cfg = Config::default();
    for (crash, pick) in [
        (CrashKind::ProcessKill, 0),
        (CrashKind::PowerLoss, 0),
        (CrashKind::PowerLoss, 1),
        (CrashKind::PowerLoss, u32::MAX),
    ] {
        let world = World::new(WorldConfig::default());
        let sut = StoreSut::open(&world, &cfg).unwrap();
        let state = sut.sys.store.view().meta.map(|m| m.anchor_state);
        assert_eq!(state, Some(dash_chain::AnchorState::Established));
        assert_eq!(sut.sys.store.locator(Subscriber::Masternodes).unwrap(), None);
        drop(sut);
        world.crash_in_place(crash, Box::new(Pick(pick)));
        let what = format!("{crash:?}, choice {pick}");
        assert_eq!(StoreSut::store_check(&world, &cfg), Vec::new(), "{what}");
        let booted = open_store(&world, &cfg).unwrap();
        let state = booted.view().meta.map(|m| m.anchor_state);
        assert_eq!(state, Some(dash_chain::AnchorState::Established), "{what}");
        let rows = (mn_rows(&booted), booted.locator(Subscriber::Masternodes).unwrap());
        assert_eq!(rows, (0, None), "{what}");
        drop(booted);
        let sut = StoreSut::open(&world, &cfg).unwrap();
        let (_, how) = open_mn_engine(&sut.sys.store, &Hashes::of(&sut.sys)).unwrap();
        assert_eq!(how, MnOpened::New, "{what}");
    }
}

#[test]
fn cut_between_step7_and_pending_clear() {
    use crate::client::chain::tests::pending_cl::{before_step7, replay_step7};
    let world = World::new(WorldConfig::default());
    let cfg = Config::default();
    before_step7(Arc::new(open_store(&world, &cfg).unwrap()));
    let mut sut = StoreSut::open(&world, &cfg).unwrap();
    sut.apply(&Op::Step7Commit).unwrap();
    let cl = sut.sys.store.view().meta.unwrap().cl;
    assert!(cl.floor.is_some(), "step 7 committed");
    let mark = |s: &Store<FaultyEngine, FaultyIo>| {
        s.mn_read().get(Subscriber::MN_CFS.snapshots, b"Mpending_cl").unwrap()
    };
    let pending = mark(&sut.sys.store).expect("the mark stays after step 7");
    sut.apply(&Op::PendingClClear).unwrap();
    assert_eq!(mark(&sut.sys.store), None);
    drop(sut);
    world.crash_in_place(CrashKind::PowerLoss, Box::new(Pick(1)));
    let sut = StoreSut::open(&world, &cfg).unwrap();
    assert_eq!(sut.sys.store.view().meta.unwrap().cl, cl, "step 7 survived");
    assert_eq!(mark(&sut.sys.store), Some(pending), "the later clear was lost");
    replay_step7(Arc::clone(&sut.sys.store));
}

#[test]
fn cut_inside_lock_only_commit_mn() {
    let cfg = Config::default();
    let capture = dash_mnlist::CaptureRig::testnet(1_574_496);
    let cl = capture.chainlock(1_574_516).unwrap();
    for (outcome, present) in [(FaultOutcome::NotApplied, false), (FaultOutcome::Applied, true)] {
        let world = World::new(WorldConfig {
            faults: vec![Fault {
                at: EventSel::AfterMark {
                    mark: MarkKind::BestEffortBegin,
                    occurrence: 0,
                    n: 0,
                },
                kind: FaultKind::Io,
                outcome,
            }],
            ..WorldConfig::default()
        });
        let sut = StoreSut::open(&world, &cfg).unwrap();
        sut.sys.header_step(u32::MAX, 6, 0).unwrap();
        let chain = Hashes::of(&sut.sys);
        let mut engine = MasternodeListEngine::new(Mode::Client);
        assert_eq!(retention_committed(&sut.sys.store, &mut engine, &chain).unwrap(), Some(true));
        sut.sys.store.sync_wal().unwrap();
        let before = mn_state(&sut.sys.store);
        assert_eq!(
            engine.verify_chainlock(&cl, &chain, &llmq()),
            Err(dash_mnlist::LockOutcome::Pending)
        );
        let writes = engine.take_dirty();
        assert_eq!(writes.len(), 1, "only the pending mark changed");
        world.mark(Mark::BestEffortBegin);
        let r = sut.sys.store.commit_mn(writes, Commit::Buffered);
        assert!(matches!(r, Err(Error::Kv(_))) && world.fault_fired());
        drop(sut);
        world.crash_in_place(CrashKind::PowerLoss, Box::new(Pick(0)));
        let sut = StoreSut::open(&world, &cfg).unwrap();
        let after = mn_state(&sut.sys.store);
        assert_eq!(after.1, before.1);
        let (loaded, how) = open_mn_engine(&sut.sys.store, &chain).unwrap();
        assert_eq!(how, MnOpened::Loaded);
        let mut full = dash_mnlist::CaptureRig::testnet(1_574_496);
        full.chain.set_tip(1_574_520);
        assert_eq!(
            loaded.pending_chainlock_ready(&full.chain).unwrap(),
            present.then(|| cl.clone())
        );
        let without_mark: Vec<_> =
            after.0.into_iter().filter(|(_, k, _)| k != b"Mpending_cl").collect();
        assert_eq!(without_mark, before.0);
    }
}
