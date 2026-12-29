//! Pruned entries and the startup hold (DEC-1620 (DEC-2134)): `CheckBlockIndex` over entries a
//! real prune clear left without data, with and without the hold, an automatic prune at the
//! hold's first Core-placed flush, and the later armed checks of a long startup ABC in the hold.

use super::super::support::{regtest_keep, sorted};
use super::*;
use crate::chain::check::check_block_index_holding;
use crate::chain::load::LoadPrune;
use crate::chain::{ImportKind, NodeBlockIndex, load_chain_tip};

/// The padded blocks under the forks: several `-fastprune` files below `MinBlocksToKeep()`.
const BASE: u32 = 400;

/// [`BASE`] padded blocks, then forks `[main, side, other]` of two blocks on them, every block
/// accepted and main's the tip. As [`three_forks`](super::super::failure::three_forks), the side's
/// headers go first and the other's last, so after a load the side's blocks outrank the main's at
/// the same height, which outrank the other's.
fn forked(s: &Stores, seams: Seams) -> (Rig, [Vec<Mined>; 3]) {
    forked_on(s, seams, BASE)
}

/// [`forked`] on `base` padded blocks.
fn forked_on(s: &Stores, seams: Seams, base: u32) -> (Rig, [Vec<Mined>; 3]) {
    let rig = Rig::with(s.config_with(seams));
    let base = padded_branch(&rig.p, &rig.genesis, base);
    for m in &base {
        rig.accept(m);
    }
    let top = base.last().expect("a base");
    let forks = [0, 1, 2].map(|salt| branch(&rig.p, top, 2, salt));
    let [main, side, other] = &forks;
    for headers in [side, main, other] {
        rig.headers(headers);
    }
    for m in forks.iter().flatten() {
        rig.accept(m);
    }
    assert_eq!(tip(&rig), rig.id(&main[1]));
    (rig, forks)
}

/// The files Core's automatic selection takes at `tip` with every byte over target: those whose
/// blocks are all at least `MinBlocksToKeep()` below it.
fn prunable(s: &Stores, tip: u32) -> Vec<u32> {
    let plan =
        s.files.read(|f| f.plan_files_to_prune(1, 0, regtest_keep(), Some(tip), tip as i32, false));
    assert!(!plan.files.is_empty(), "files below MinBlocksToKeep()");
    plan.files
}

/// The block file of `m` in `chain`, and whether its data is there.
fn data_of(chain: &HeaderChain, m: &Mined) -> (Option<i32>, bool) {
    let r = chain.reader();
    let e = r.entry(r.lookup(&m.hash()).expect("indexed")).expect("an entry");
    (e.file, e.status.has(Status::HAVE_DATA))
}

/// `load_chain_tip` at `a2` on `chain`, as the restart runs it: the tied-candidate fallback, whose
/// recorded candidate set this returns with the index.
fn tied_fallback(chain: &mut HeaderChain, a2: BlockId) -> NodeBlockIndex {
    let mut idx = NodeBlockIndex::load(chain);
    let kept = chain.private_tip().is_some_and(|(t, _)| t.id == a2);
    load_chain_tip(chain, &mut idx, a2).expect("the tied-candidate fallback");
    if kept {
        let reader = chain.reader();
        LoadPrune::decide(&reader, &idx, a2)
            .expect("the tied-candidate fallback")
            .run(&mut idx, &reader, a2);
    }
    idx
}

/// `CheckBlockIndex` with `have_pruned` over entries a real prune clear left without data,
/// on the files Core's automatic selection takes. Without the startup hold it passes; it fails
/// without `have_pruned`, so the pruned rules ran. In the startup hold, built as the merged
/// tied-candidate fallback tests build it, it passes too, and still fails on the recorded
/// candidate set once the hold is off: the hold's exemption is unchanged over pruned entries.
#[test]
fn check_block_index_passes_over_pruned_entries_with_and_without_the_startup_hold() {
    let never_pruned = "if we've never pruned, HAVE_DATA should be equivalent to nTx > 0";

    let s = Stores::pruned();
    let (mut rig, [main, ..]) = forked(&s, Seams::default());
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    let (mut chain, mut idx) = (exit.chain, exit.idx);
    let files = prunable(&s, main[1].height);
    let cleared = idx.prune_clear(&mut chain, &files).expect("the clear");
    assert!(!cleared.is_empty());
    let check = |idx: &NodeBlockIndex, have_pruned, holding| {
        check_block_index_holding(&chain, idx, have_pruned, holding).map_err(|e| e.what)
    };
    assert_eq!(check(&idx, true, false), Ok(()));
    assert_eq!(check(&idx, false, false), Err(never_pruned));

    let s = Stores::pruned();
    let (mut rig, [main, side, other]) = forked(&s, Seams::default());
    let [a2, b2, c2] = [&main[1], &side[1], &other[1]].map(|m| rig.id(m));
    assert!(b2 < a2 && a2 < c2);
    assert_eq!(rig.v.invalidate_block(main[0].hash()).recv(), Ok(Ok(())));
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    let mut chain = exit.chain;
    let mut idx = tied_fallback(&mut chain, a2);
    assert_eq!(sorted(idx.tied_kept().iter().copied()), [c2]);
    let files = prunable(&s, main[1].height);
    let cleared = idx.prune_clear(&mut chain, &files).expect("the clear");
    assert!(!cleared.is_empty());
    assert!(data_of(&chain, &other[1]).1, "the recorded candidate keeps its data");
    let check = |idx: &NodeBlockIndex, have_pruned, holding| {
        check_block_index_holding(&chain, idx, have_pruned, holding).map_err(|e| (e.what, e.id))
    };
    assert_eq!(check(&idx, true, true), Ok(()));
    let rule = "a block worse than the tip, or with an unseen parent, is a candidate";
    assert_eq!(check(&idx, true, false), Err((rule, c2)));
    assert!(matches!(check(&idx, false, true), Err((what, _)) if what == never_pruned));
}

/// In the startup hold (the tied-candidate fallback, its recorded candidate set `{c2}`), the
/// first Core-placed flush of startup's ABC takes the armed automatic check. Its selection, Core's
/// `FindFilesToPrune` at that step's tip, prunes the files below `MinBlocksToKeep()` and none
/// holding a block of the recorded candidate set. That selection is the ABC's only one;
/// `CheckBlockIndex` passes over the pruned entries after the ABC, which ends on the side's tip
/// with the candidate's data kept. The test covers the hold's first flush only.
/// The startup hold is built as the merged tied-candidate fallback tests build it.
#[test]
fn an_automatic_prune_at_the_startup_holds_first_flush_keeps_the_recorded_candidate_set() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let (mut rig, [main, side, other]) = forked(&s, seams);
    let [a1, a2, b2, c2] = [&main[0], &main[1], &side[1], &other[1]].map(|m| rig.id(m));
    assert!(b2 < a2 && a2 < c2);
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let mut exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(!exit.have_pruned, "nothing pruned before the restart");
    let mut ix = exit.chain.node_index().expect("node");
    ix.modify(a1, |g| g.status = Status(g.status.bits() | Status::FAILED_VALID));
    ix.modify(a2, |g| g.status = Status(g.status.bits() | Status::FAILED_CHILD));
    let recorded = tied_fallback(&mut exit.chain, a2).tied_kept().clone();
    assert_eq!(sorted(recorded.iter().copied()), [c2]);
    let (c2_file, _) = data_of(&exit.chain, &other[1]);
    let c2_file = u32::try_from(c2_file.expect("stored")).expect("a file");
    // Core's selection at the first step's flush, at a2's height.
    let first = prunable(&s, main[1].height);
    assert!(!first.contains(&c2_file));
    s.files
        .mutate(|f| {
            f.rearm_check_for_pruning();
            Ok(())
        })
        .expect("armed");

    let obs = Arc::new(RecordingObserver::default());
    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: 0,
            min_blocks_to_keep: regtest_keep(),
        }),
        obs: obs.clone(),
        ..Seams::default()
    };
    let files = Box::new(s.block_files());
    let mut rig = Rig::restart_with(exit, files, a2, s.config_with(seams)).expect("V restarts");
    assert_eq!(rig.init, Ok(Ok(())));
    assert_eq!(tip(&rig), rig.id(&side[1]));
    let marks = obs.marks();
    let picked: Vec<(Vec<u32>, u32)> = marks
        .iter()
        .filter_map(|m| match m {
            ObsMark::PruneSelected {
                files,
                bound,
                ..
            } => Some((files.clone(), *bound)),
            _ => None,
        })
        .collect();
    let bound = main[1].height - regtest_keep();
    assert_eq!(picked, [(first.clone(), bound)], "one prune, at the first step");
    assert!(!first.contains(&c2_file), "{first:?} holds no recorded candidate");
    rig.assert_check_block_index();
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(exit.have_pruned);
    assert!(first.iter().all(|&f| unlinked(&s, f)));
    assert_eq!(data_of(&exit.chain, &other[1]), (Some(c2_file as i32), true));
}

/// [`padded_branch`] with coinbase salt `salt` and `pad` bytes of padding, so branches on one
/// parent differ.
fn salted_padded_branch(
    p: &ChainSetup,
    parent: &Mined,
    n: u32,
    salt: u32,
    pad: usize,
) -> Vec<Mined> {
    let mut out: Vec<Mined> = Vec::new();
    for _ in 0..n {
        let prev = out.last().unwrap_or(parent);
        let height = prev.height + 1;
        let cb = coinbase_with_padding(&cb_script(height, salt), pad);
        let block = mine(p, prev.hash(), prev.time() + SPACING, vec![cb]);
        out.push(Mined {
            block,
            height,
        });
    }
    out
}

/// At one automatic prune decision: whether V held for startup's ABC (`None` before V started),
/// and the watched entry's file and data.
type AtDecision = (Option<bool>, Option<i32>, bool);

/// Each automatic prune decision's [`AtDecision`].
struct AtDecisions {
    inner: Arc<RecordingObserver>,
    v: Arc<std::sync::OnceLock<crate::chain::ChainHandle>>,
    watch: BlockId,
    seen: Mutex<Vec<AtDecision>>,
}

impl FlushObserver for AtDecisions {
    fn mark(&self, m: ObsMark) {
        if let ObsMark::PruneDecision {
            manual: None,
            ..
        } = &m
        {
            let at = self.v.get().map(|v| {
                let e = v.reader().entry(self.watch).expect("an entry");
                (v.holds_for_startup_abc(), e.file, e.status.has(Status::HAVE_DATA))
            });
            self.seen.lock().expect("seen").push(match at {
                Some((holding, file, data)) => (Some(holding), file, data),
                None => (None, None, false),
            });
        }
        self.inner.mark(m);
    }
}

/// In the startup hold (the tied-candidate fallback, its recorded candidate set `{cN}`) over long
/// forks, each spanning several `-fastprune` files, with the recorded candidate's file before the
/// last one. Startup's ABC disconnects and connects
/// a fork's length, and its connects arm the automatic check again in fresh rev files. Asserted:
/// the first automatic decision selects the files `MinBlocksToKeep()` below its tip allows, at
/// that bound; every later armed decision in the hold selects nothing; at each decision V holds,
/// and the recorded candidate keeps its file and data, as after the stop; each cleared entry
/// loses `HAVE_DATA`, `HAVE_UNDO` and its file; the ABC ends with the
/// hold over on the side's tip, with no abort or fatal and `CheckBlockIndex` passing.
/// The startup hold is built as the merged tied-candidate fallback tests build it.
#[test]
fn a_long_startup_hold_prunes_only_at_its_first_flush_and_keeps_the_recorded_candidate_set() {
    let keep = regtest_keep();
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let mut rig = Rig::with(s.config_with(seams));
    let base = padded_branch(&rig.p, &rig.genesis, BASE);
    for m in &base {
        rig.accept(m);
    }
    let top = base.last().expect("a base");
    let n = rig.p.consensus.dip0003_height.to_u32() - 1 - top.height;
    let forks = [1, 2, 3].map(|salt| salted_padded_branch(&rig.p, top, n, salt, 6000));
    let [main, side, other] = &forks;
    for headers in [side, main, other] {
        rig.headers(headers);
    }
    for m in [main, other, side].into_iter().flatten() {
        rig.accept(m);
    }
    let ids = |b: &[Mined]| b.iter().map(|m| rig.id(m)).collect::<Vec<_>>();
    let (a, b, c) = (ids(main), ids(side), ids(other));
    let (an, bn, cn) = (a[a.len() - 1], b[b.len() - 1], c[c.len() - 1]);
    assert_eq!(tip(&rig), an);
    let r = rig.v.reader().clone();
    let cn_file = r.entry(cn).expect("an entry").file.expect("stored");
    let cn_file = u32::try_from(cn_file).expect("a file");
    assert!(cn_file < s.files.read(|f| f.last_file()), "cN's file is not the last");
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let mut exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(!exit.have_pruned, "nothing pruned before the restart");
    let mut ix = exit.chain.node_index().expect("node");
    ix.modify(a[0], |g| g.status = Status(g.status.bits() | Status::FAILED_VALID));
    for &id in &a[1..] {
        ix.modify(id, |g| g.status = Status(g.status.bits() | Status::FAILED_CHILD));
    }
    let recorded = tied_fallback(&mut exit.chain, an).tied_kept().clone();
    assert_eq!(sorted(recorded.iter().copied()), [cn]);
    let a_top = main.last().expect("aN").height;
    let first = prunable(&s, a_top);
    assert!(!first.contains(&cn_file));
    let before: Vec<(BlockId, u32)> = {
        let r = exit.chain.reader();
        let mut out = Vec::new();
        let mut at = r.lookup(&top.hash());
        while let Some(id) = at {
            let e = r.entry(id).expect("an entry");
            if e.file.is_some_and(|f| first.contains(&u32::try_from(f).expect("a file"))) {
                out.push((id, e.status.bits()));
            }
            at = e.prev;
        }
        out
    };
    assert!(!before.is_empty());
    s.files
        .mutate(|f| {
            f.rearm_check_for_pruning();
            Ok(())
        })
        .expect("armed");

    let handle = Arc::new(std::sync::OnceLock::new());
    let tap = Arc::new(AtDecisions {
        inner: Arc::new(RecordingObserver::default()),
        v: handle.clone(),
        watch: cn,
        seen: Mutex::default(),
    });
    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: 0,
            min_blocks_to_keep: keep,
        }),
        obs: tap.clone(),
        ..Seams::default()
    };
    let cfg = RigConfig {
        before_init: Some(Box::new(move |v: &crate::chain::ChainHandle| {
            assert!(v.holds_for_startup_abc());
            assert!(handle.set(v.clone()).is_ok());
        })),
        ..s.config_with(seams)
    };
    let files = Box::new(s.block_files());
    let mut rig = Rig::restart_with(exit, files, an, cfg).expect("V restarts");
    assert_eq!(rig.init, Ok(Ok(())));
    assert!(!rig.v.holds_for_startup_abc(), "the hold is over");
    assert_eq!(tip(&rig), bn);
    assert!(rig.abort.messages().is_empty(), "{:?}", rig.abort.messages());

    let marks = tap.inner.marks();
    let decisions: Vec<Vec<u32>> = marks
        .iter()
        .filter_map(|m| match m {
            ObsMark::PruneDecision {
                files,
                manual: None,
                ..
            } => Some(files.clone()),
            _ => None,
        })
        .collect();
    let picked: Vec<(Vec<u32>, u32)> = marks
        .iter()
        .filter_map(|m| match m {
            ObsMark::PruneSelected {
                files,
                bound,
                ..
            } => Some((files.clone(), *bound)),
            _ => None,
        })
        .collect();
    let bound = a_top - keep;
    assert_eq!(picked, [(first.clone(), bound)], "one prune, at the first decision");
    let (head, later) = decisions.split_first().expect("a decision");
    assert_eq!(head, &first);
    assert!(!later.is_empty(), "later armed decisions in the hold");
    assert!(later.iter().all(Vec::is_empty), "{later:?}");
    let seen = tap.seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), decisions.len());
    assert!(
        seen.iter().all(|&(holding, file, data)| holding == Some(true)
            && file == Some(cn_file as i32)
            && data),
        "{seen:?}"
    );

    rig.assert_check_block_index();
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(exit.have_pruned);
    assert!(first.iter().all(|&f| unlinked(&s, f)));
    let r = exit.chain.reader();
    for &(id, bits) in &before {
        let e = r.entry(id).expect("an entry");
        assert_eq!(e.status.bits(), bits & !(Status::HAVE_DATA | Status::HAVE_UNDO), "{id:?}");
        assert_eq!(e.file, None, "{id:?}");
    }
    assert_eq!(data_of(&exit.chain, other.last().expect("cN")), (Some(cn_file as i32), true));
}

/// The selections the observer saw: each automatic or manual prune's files and bound.
fn selections(marks: &[ObsMark]) -> Vec<(Vec<u32>, u32)> {
    marks
        .iter()
        .filter_map(|m| match m {
            ObsMark::PruneSelected {
                files,
                bound,
                ..
            } => Some((files.clone(), *bound)),
            _ => None,
        })
        .collect()
}

/// Init step 10's `PruneAndFlush`, sent in the startup hold (the tied-candidate fallback, its
/// recorded candidate set `{c2}`) before startup's ABC, with the automatic check disarmed: V
/// serves it while it holds and arms the check itself. Its selection, Core's `FindFilesToPrune`
/// at the loaded tip's height, takes the files below `MinBlocksToKeep()` and none holding a block
/// of the recorded candidate set; the reply comes with them cleared in V's index and unlinked.
/// Startup's ABC selects nothing more and ends on the side's tip with the candidate's data kept
/// and `CheckBlockIndex` passing. The startup hold is built as the merged tied-candidate fallback
/// tests build it.
// Core: v24.0.2 src/init.cpp:2338-2347, src/validation.cpp:3152-3159
#[test]
fn step_tens_prune_in_the_startup_hold_keeps_the_recorded_candidate_set() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let (mut rig, [main, side, other]) = forked(&s, seams);
    let [a1, a2, b2, c2] = [&main[0], &main[1], &side[1], &other[1]].map(|m| rig.id(m));
    assert!(b2 < a2 && a2 < c2);
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let mut exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(!exit.have_pruned, "nothing pruned before the restart");
    let mut ix = exit.chain.node_index().expect("node");
    ix.modify(a1, |g| g.status = Status(g.status.bits() | Status::FAILED_VALID));
    ix.modify(a2, |g| g.status = Status(g.status.bits() | Status::FAILED_CHILD));
    let recorded = tied_fallback(&mut exit.chain, a2).tied_kept().clone();
    assert_eq!(sorted(recorded.iter().copied()), [c2]);
    let (c2_file, _) = data_of(&exit.chain, &other[1]);
    let c2_file = u32::try_from(c2_file.expect("stored")).expect("a file");
    let first = prunable(&s, main[1].height);
    assert!(!first.contains(&c2_file));
    let cleared = exit.chain.reader().lookup(&main[0].hash()).expect("indexed");
    let cleared = {
        let r = exit.chain.reader();
        let mut at = r.entry(cleared).expect("an entry").prev;
        while let Some(id) = at {
            let e = r.entry(id).expect("an entry");
            if e.file.is_some_and(|f| first.contains(&u32::try_from(f).expect("a file"))) {
                break;
            }
            at = e.prev;
        }
        at.expect("a block in a selected file")
    };
    s.files.mutate(|f| Ok(f.take_check_for_pruning())).expect("disarmed");
    assert!(!s.files.read(|f| f.check_for_pruning()));

    let obs = Arc::new(RecordingObserver::default());
    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: 0,
            min_blocks_to_keep: regtest_keep(),
        }),
        obs: obs.clone(),
        ..Seams::default()
    };
    let at_step_10 = Arc::new(Mutex::new(None));
    let (seen, tap, dir) = (at_step_10.clone(), obs.clone(), s.blocks_dir());
    let gone = first.clone();
    let cfg = RigConfig {
        before_init: Some(Box::new(move |v: &crate::chain::ChainHandle| {
            assert!(v.holds_for_startup_abc());
            assert_eq!(v.prune_and_flush().recv(), Ok(()));
            let r = v.reader();
            let (e, c) = (r.entry(cleared).expect("an entry"), r.entry(c2).expect("an entry"));
            let unlinked = gone.iter().all(|f| {
                ["blk", "rev"].iter().all(|k| !dir.join(format!("{k}{f:05}.dat")).exists())
            });
            *seen.lock().expect("seen") = Some((
                v.holds_for_startup_abc(),
                selections(&tap.marks()),
                unlinked,
                (e.file, e.status.has(Status::HAVE_DATA)),
                (c.file, c.status.has(Status::HAVE_DATA)),
            ));
        })),
        ..s.config_with(seams)
    };
    let files = Box::new(s.block_files());
    let mut rig = Rig::restart_with(exit, files, a2, cfg).expect("V restarts");
    assert_eq!(rig.init, Ok(Ok(())));
    let bound = main[1].height - regtest_keep();
    let at_step_10 = at_step_10.lock().expect("seen").take().expect("step 10 ran");
    assert_eq!(
        at_step_10,
        (true, vec![(first.clone(), bound)], true, (None, false), (Some(c2_file as i32), true)),
        "the hold held, one selection, its files unlinked and cleared, c2's data kept"
    );
    assert!(!rig.v.holds_for_startup_abc(), "the hold is over");
    assert_eq!(tip(&rig), rig.id(&side[1]));
    assert_eq!(selections(&obs.marks()), [(first.clone(), bound)], "the ABC selects nothing");
    assert!(rig.abort.messages().is_empty(), "{:?}", rig.abort.messages());
    rig.assert_check_block_index();
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(exit.have_pruned);
    assert_eq!(data_of(&exit.chain, &other[1]), (Some(c2_file as i32), true));
}

/// Init step 10's `PruneAndFlush` whose prune write fails: W's failure is the flush's
/// `AbortNode`, its one report; V stops on it, so the reply disconnects, nothing is unlinked.
/// Init exits at step 10's shutdown check and never sends its ABC; were one sent, the reaper would
/// answer it `Ok` with no step (D240).
// Core: v24.0.2 src/validation.cpp:3152-3159, :3075-3078; src/init.cpp:2353-2358
#[test]
fn a_failed_write_in_step_tens_prune_stops_v_with_one_report() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let (mut rig, [main, ..]) = forked(&s, seams);
    let a2 = rig.id(&main[1]);
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    let first = prunable(&s, main[1].height);

    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: 0,
            min_blocks_to_keep: regtest_keep(),
        }),
        ..Seams::default()
    };
    let replied = Arc::new(Mutex::new(None));
    let (reply, db) = (replied.clone(), s.db());
    let cfg = RigConfig {
        stops_at_init: true,
        before_init: Some(Box::new(move |v: &crate::chain::ChainHandle| {
            assert!(!v.holds_for_startup_abc());
            db.inner().crash_at_write(1);
            *reply.lock().expect("replied") = Some(v.prune_and_flush().recv());
        })),
        ..s.config_with(seams)
    };
    let files = Box::new(s.block_files());
    let mut rig = Rig::restart_with(exit, files, a2, cfg).expect("V restarts");
    assert_eq!(*replied.lock().expect("replied"), Some(Err(WaitError::Disconnected)));
    assert_eq!(rig.init, Ok(Ok(())), "the reaper's answer (D240)");
    let exit = rig.stop();
    let fatal = exit.fatal.clone().expect("V stopped on W's failure");
    assert!(fatal.is_abort_node(), "{fatal:?}");
    assert_eq!(s.sink.reports().len(), 1, "{:?}", s.sink.reports());
    assert!(first.iter().all(|&f| !unlinked(&s, f)), "nothing unlinked");
    assert_eq!(exit.chain.private_tip().map(|(t, _)| t.id), Some(a2), "no step");
}

/// Init step 10's `PruneAndFlush` whose index write, the one after its selection's first durable
/// write, fails: the selection was made, V stops on W's failure with one report, the reply
/// disconnects, and no file is unlinked.
// Core: v24.0.2 src/validation.cpp:3152-3159, :3075-3078, :3085
#[test]
fn a_failed_index_write_after_step_tens_selection_unlinks_nothing() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let (mut rig, [main, ..]) = forked(&s, seams);
    let a2 = rig.id(&main[1]);
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    let first = prunable(&s, main[1].height);

    let obs = Arc::new(RecordingObserver::default());
    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: 0,
            min_blocks_to_keep: regtest_keep(),
        }),
        obs: obs.clone(),
        ..Seams::default()
    };
    let replied = Arc::new(Mutex::new(None));
    let (reply, db) = (replied.clone(), s.db());
    let cfg = RigConfig {
        stops_at_init: true,
        before_init: Some(Box::new(move |v: &crate::chain::ChainHandle| {
            db.inner().crash_at_write(2);
            *reply.lock().expect("replied") = Some(v.prune_and_flush().recv());
        })),
        ..s.config_with(seams)
    };
    let files = Box::new(s.block_files());
    let mut rig = Rig::restart_with(exit, files, a2, cfg).expect("V restarts");
    assert_eq!(*replied.lock().expect("replied"), Some(Err(WaitError::Disconnected)));
    let exit = rig.stop();
    let fatal = exit.fatal.clone().expect("V stopped on W's failure");
    assert!(fatal.is_abort_node(), "{fatal:?}");
    assert_eq!(s.sink.reports().len(), 1, "{:?}", s.sink.reports());
    let order: Vec<&str> = obs
        .marks()
        .iter()
        .filter_map(|m| match m {
            ObsMark::Durable {
                ..
            } => Some("durable"),
            ObsMark::PruneSelected {
                files,
                ..
            } => {
                assert_eq!(*files, first);
                Some("selected")
            }
            ObsMark::StoreFailed {
                ..
            } => Some("failed"),
            _ => None,
        })
        .collect();
    assert_eq!(order, ["durable", "selected", "failed"]);
    assert!(first.iter().all(|&f| !unlinked(&s, f)), "nothing unlinked");
    assert_eq!(exit.chain.private_tip().map(|(t, _)| t.id), Some(a2), "no step");
}

/// The padded base of the starts below, which keeps the forks under regtest's `-fastprune`
/// `PruneAfterHeight()`.
const LOW_BASE: u32 = 40;

/// Coinbase padding that fills a `-fastprune` blk file with one block.
const FILL: usize = 65_500;

/// Regtest's `PruneAfterHeight()` under `-fastprune`.
fn fastprune_after() -> u64 {
    dash_chain::ChainPolicy::new(dash_params::Network::Regtest, true).prune_after_height
}

/// A stopped node whose restart at the main fork's tip a2 takes the startup hold (the
/// tied-candidate fallback, its recorded candidate set `{c2}`), built as the merged tests build
/// it, on [`LOW_BASE`] padded blocks and `-fastprune` files. On the side's tip b2 sits a run:
/// its first block b3 a header only, the rest stored and unlinked.
struct HeldStart {
    s: Stores,
    exit: crate::chain::actor::VExit,
    forks: [Vec<Mined>; 3],
    run: Vec<Mined>,
}

/// A [`HeldStart`] whose run on b2 `run` builds.
fn held_start(run: impl FnOnce(&ChainSetup, &Mined) -> Vec<Mined>) -> HeldStart {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let seams = Seams {
        prune: s.prune_host(1, &off),
        ..Seams::default()
    };
    let (mut rig, forks) = forked_on(&s, seams, LOW_BASE);
    let [main, side, other] = &forks;
    let run = run(&rig.p, &side[1]);
    rig.headers(&run);
    for m in &run[1..] {
        let imported = rig.v.import_block(m.block.clone(), None, ImportKind::Child, false).recv();
        assert!(matches!(imported, Ok(Ok(_))), "{imported:?}");
    }
    let [a1, a2, c2] = [&main[0], &main[1], &other[1]].map(|m| rig.id(m));
    assert_eq!(tip(&rig), a2, "nothing connected");
    rig.on_v(|v| v.flush_now(FlushStateMode::Always));
    let mut exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    {
        let mut ix = exit.chain.node_index().expect("node");
        ix.modify(a1, |g| g.status = Status(g.status.bits() | Status::FAILED_VALID));
        ix.modify(a2, |g| g.status = Status(g.status.bits() | Status::FAILED_CHILD));
    }
    let recorded = tied_fallback(&mut exit.chain, a2).tied_kept().clone();
    assert_eq!(sorted(recorded.iter().copied()), [c2]);
    HeldStart {
        s,
        exit,
        forks,
        run,
    }
}

/// Each file's `(n, height_first, height_last)`, and the last file's number.
fn layout(s: &Stores) -> (u32, Vec<(u32, u32, u32)>) {
    s.files.read(|f| {
        let last = f.last_file();
        let infos = (0..=last)
            .filter_map(|n| f.file_info(n).map(|i| (n, i.height_first, i.height_last)))
            .collect();
        (last, infos)
    })
}

/// A flush-site call made while V held for startup's ABC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Site(FlushStateMode),
    Flush(FlushStateMode),
    AfterStep,
    Service,
    AnswerDue,
    Other,
}

/// What a held call saw: V's working tip's height as it began, the blocks that lost their data
/// in it, those of them that were candidates or on the path to the best candidate as it began,
/// and at a PERIODIC site `CheckBlockIndex` over V's tables with the hold on.
#[derive(Clone, Debug)]
struct HeldCall {
    call: Call,
    tip: Option<u32>,
    cleared: Vec<BlockId>,
    cleared_in_use: Vec<BlockId>,
    checked: Option<Result<(), &'static str>>,
}

/// The blocks from `a` and from `b` back to their last common ancestor, that ancestor excluded:
/// with `a` V's tip and `b` the best candidate, what the activation still disconnects and
/// connects.
fn off_the_fork(r: &dash_chain::ChainReader, mut a: BlockId, mut b: BlockId) -> Vec<BlockId> {
    let entry = |id| r.entry(id).expect("an entry");
    let mut out = Vec::new();
    while a != b {
        let (ea, eb) = (entry(a), entry(b));
        if ea.height >= eb.height {
            out.push(a);
            a = ea.prev.expect("a common ancestor");
        } else {
            out.push(b);
            b = eb.prev.expect("a common ancestor");
        }
    }
    out
}

/// The node's flush site, forwarding every call unchanged; each call made while V holds for
/// startup's ABC is recorded as a [`HeldCall`], from V's tables read before and after it.
struct HeldReads {
    inner: Box<dyn FlushSite>,
    v: Arc<std::sync::OnceLock<crate::chain::ChainHandle>>,
    watch: Vec<BlockId>,
    calls: Arc<Mutex<Vec<HeldCall>>>,
}

impl HeldReads {
    fn around<T>(
        &mut self,
        call: Call,
        host: &mut FlushHost<'_>,
        f: impl FnOnce(&mut dyn FlushSite, &mut FlushHost<'_>) -> T,
    ) -> T {
        if !self.v.get().is_some_and(crate::chain::ChainHandle::holds_for_startup_abc) {
            return f(&mut *self.inner, host);
        }
        let (chain, idx, have_pruned) = host.tables();
        let r = chain.reader();
        let tip = chain.private_tip().map(|(t, _)| t);
        let mut in_use: HashSet<BlockId> = idx.candidates().collect();
        if let (Some(tip), Some(best)) = (tip, idx.best_candidate()) {
            in_use.extend(off_the_fork(&r, tip.id, best));
        }
        let data = |r: &dash_chain::ChainReader, id| {
            r.entry(id).is_some_and(|e| e.status.has(Status::HAVE_DATA))
        };
        let had: Vec<BlockId> =
            self.watch.iter().chain(&in_use).copied().filter(|&id| data(&r, id)).collect();
        let checked = matches!(call, Call::Site(FlushStateMode::Periodic))
            .then(|| check_block_index_holding(chain, idx, have_pruned, true).map_err(|e| e.what));
        let out = f(&mut *self.inner, host);
        let r = host.tables().0.reader();
        let mut cleared: Vec<BlockId> = had.into_iter().filter(|&id| !data(&r, id)).collect();
        cleared.sort();
        cleared.dedup();
        let cleared_in_use = cleared.iter().copied().filter(|id| in_use.contains(id)).collect();
        self.calls.lock().expect("calls").push(HeldCall {
            call,
            tip: tip.map(|t| t.height),
            cleared,
            cleared_in_use,
            checked,
        });
        out
    }
}

impl FlushSite for HeldReads {
    fn attach(&mut self, bell: crate::chain::FlushBell) {
        self.inner.attach(bell);
    }

    fn at_site(
        &mut self,
        mode: FlushStateMode,
        host: &mut FlushHost<'_>,
    ) -> Result<SiteDecision, Fatal> {
        self.around(Call::Site(mode), host, |s, h| s.at_site(mode, h))
    }

    fn after_step(&mut self, decided: SiteDecision, host: &mut FlushHost<'_>) -> Result<(), Fatal> {
        self.around(Call::AfterStep, host, |s, h| s.after_step(decided, h))
    }

    fn service(&mut self, host: &mut FlushHost<'_>) -> Result<(), Fatal> {
        self.around(Call::Service, host, |s, h| s.service(h))
    }

    fn answer_due(&mut self, host: &mut FlushHost<'_>) -> Result<(), Fatal> {
        self.around(Call::AnswerDue, host, |s, h| s.answer_due(h))
    }

    fn move_prune_locks_back(&mut self, height: u32) {
        self.inner.move_prune_locks_back(height);
    }

    fn lift_prune_caps(&mut self) {
        self.inner.lift_prune_caps();
    }

    fn settled(&mut self, tip: BlockRef, tip_seq: u64) {
        self.inner.settled(tip, tip_seq);
    }

    fn flush(
        &mut self,
        mode: FlushStateMode,
        manual_prune_height: Option<u32>,
        host: &mut FlushHost<'_>,
    ) -> Result<(), Fatal> {
        self.around(Call::Flush(mode), host, |s, h| s.flush(mode, manual_prune_height, h))
    }

    fn reindex_clear(&mut self, host: &mut FlushHost<'_>) -> Result<Result<(), Fatal>, Fatal> {
        self.around(Call::Other, host, |s, h| s.reindex_clear(h))
    }

    fn coins_stats(
        &mut self,
        hash_type: CoinStatsHashType,
        interrupted: Arc<dyn Fn() -> bool + Send + Sync>,
        dump: Option<CoinsDump>,
        host: &mut FlushHost<'_>,
    ) -> Result<Option<CoinsStatsJob>, Fatal> {
        self.around(Call::Other, host, |s, h| s.coins_stats(hash_type, interrupted, dump, h))
    }

    fn coins_scan(
        &mut self,
        scan: CoinsScan,
        host: &mut FlushHost<'_>,
    ) -> Result<Option<CoinsScanJob>, Fatal> {
        self.around(Call::Other, host, |s, h| s.coins_scan(scan, h))
    }

    fn prune_and_flush(&mut self, host: &mut FlushHost<'_>) -> Result<(), Fatal> {
        self.around(Call::Other, host, |s, h| s.prune_and_flush(h))
    }

    #[cfg(feature = "test-support")]
    fn staged_record(
        &mut self,
        key: &BlockHash,
        host: &mut FlushHost<'_>,
    ) -> Result<Option<StagedRecord>, Fatal> {
        self.around(Call::Other, host, |s, h| s.staged_record(key, h))
    }

    fn stop(&mut self, host: &mut FlushHost<'_>) -> Result<(), Fatal> {
        self.around(Call::Other, host, |s, h| s.stop(h))
    }

    fn abort(&mut self, cause: AbortCause, host: &mut FlushHost<'_>) -> bool {
        self.around(Call::Other, host, |s, h| s.abort(cause, h))
    }

    fn latched(&self) -> Option<Fatal> {
        self.inner.latched()
    }

    fn admit(&self) -> Result<(), Fatal> {
        self.inner.admit()
    }

    fn cache_usage(&self) -> CacheUsage {
        self.inner.cache_usage()
    }

    #[cfg(feature = "test-support")]
    fn settle(&mut self, host: &mut FlushHost<'_>) -> Result<Quiet, Fatal> {
        self.around(Call::Other, host, |s, h| s.settle(h))
    }

    #[cfg(feature = "test-support")]
    fn label(&mut self, label: Option<Arc<str>>) {
        self.inner.label(label);
    }

    #[cfg(feature = "test-support")]
    fn arm(&mut self, arm: crate::chain::FlushArm) {
        self.inner.arm(arm);
    }

    #[cfg(feature = "test-support")]
    fn panic_w_at_next_step(&mut self) {
        self.inner.panic_w_at_next_step();
    }

    #[cfg(feature = "test-support")]
    fn panic_at_next_flush(&mut self, at: crate::chain::FlushPanic) {
        self.inner.panic_at_next_flush(at);
    }
}

/// What a restart of a [`HeldStart`] saw.
struct Activated {
    s: Stores,
    rig: Rig,
    /// b3's activation reply, and whether V still held after it.
    reply: (Result<Result<(), String>, WaitError>, bool),
    calls: Vec<HeldCall>,
    obs: Arc<RecordingObserver>,
    sink: Arc<RecordingAbort>,
}

/// Restarts `st` in prune mode, its automatic check armed, on regtest's `-fastprune`
/// `PruneAfterHeight()` and `MinBlocksToKeep()`, through [`HeldReads`]. In the startup hold,
/// before init's ABC, b3 is imported as the first processed record and activated. With `stops`,
/// V stops before init's ABC takes a step, and runs no `CheckBlockIndex`.
fn activate_b3(st: HeldStart, stops: bool) -> Activated {
    let HeldStart {
        s,
        exit,
        forks,
        run,
    } = st;
    let r = exit.chain.reader();
    let watch: Vec<BlockId> =
        forks.iter().flatten().chain(&run).filter_map(|m| r.lookup(&m.hash())).collect();
    let a2 = r.lookup(&forks[0][1].hash()).expect("indexed");
    s.files
        .mutate(|f| {
            f.rearm_check_for_pruning();
            Ok(())
        })
        .expect("armed");
    let obs = Arc::new(RecordingObserver::default());
    let seams = Seams {
        prune: Box::new(FilesPruneHost {
            files: s.files.clone(),
            target: 1,
            prune_after_height: fastprune_after(),
            min_blocks_to_keep: regtest_keep(),
        }),
        obs: obs.clone(),
        ..Seams::default()
    };
    let mut cfg = s.config_with(seams);
    let v = Arc::new(std::sync::OnceLock::new());
    let calls = Arc::new(Mutex::new(Vec::new()));
    cfg.flush = Some(Box::new(HeldReads {
        inner: cfg.flush.take().expect("the node's flush"),
        v: v.clone(),
        watch,
        calls: calls.clone(),
    }));
    let sink = Arc::new(RecordingAbort::default());
    let replied = Arc::new(Mutex::new(None));
    let (seen, b3) = (replied.clone(), run[0].block.clone());
    cfg.before_init = Some(Box::new(move |h: &crate::chain::ChainHandle| {
        assert!(v.set(h.clone()).is_ok());
        assert!(h.holds_for_startup_abc());
        let imported = h.import_block(b3, None, ImportKind::Record, false).recv();
        assert!(matches!(imported, Ok(Ok(_))), "{imported:?}");
        let reply = h.activate_best_chain().recv();
        *seen.lock().expect("seen") = Some((reply, h.holds_for_startup_abc()));
    }));
    cfg.abort = Some(sink.clone());
    cfg.stops_at_init = stops;
    cfg.no_check_block_index = stops;
    let rig = Rig::restart_with(exit, Box::new(s.block_files()), a2, cfg).expect("V restarts");
    let reply = replied.lock().expect("seen").take().expect("b3 activated");
    let calls = calls.lock().expect("calls").clone();
    Activated {
        s,
        rig,
        reply,
        calls,
        obs,
        sink,
    }
}

/// Run on b2: b3 small; b4 alone in its file; small blocks up to H + `MinBlocksToKeep()` + 9 in
/// one file; one block alone in the next file; then a small tail, the last file.
fn past_the_keep_window(p: &ChainSetup, b2: &Mined) -> Vec<Mined> {
    let opens = b2.height + regtest_keep() + 10;
    let mut run = branch(p, b2, 1, 5);
    let more = |run: &mut Vec<Mined>, f: &dyn Fn(&Mined) -> Vec<Mined>| {
        let last = run.last().expect("a block").clone();
        run.extend(f(&last));
    };
    more(&mut run, &|m| salted_padded_branch(p, m, 1, 5, FILL));
    more(&mut run, &|m| branch(p, m, opens - 1 - m.height, 5));
    more(&mut run, &|m| salted_padded_branch(p, m, 1, 5, FILL));
    more(&mut run, &|m| branch(p, m, 20, 5));
    run
}

/// In the startup hold (the tied-candidate fallback, its recorded candidate set `{c2}`), b3 is
/// imported as the first processed record and its activation connects the stored run on it,
/// past `MinBlocksToKeep()` above the recorded candidate's file, in prune mode on `-fastprune`
/// files. No file opens at a tip where Core's bound `min(prune height, tip -
/// MinBlocksToKeep())` is negative, so every selection keeps the last `MinBlocksToKeep()` blocks.
/// An automatic selection runs in the hold, Core's rule unchanged. At each flush-site call in the
/// hold, from V's tables read through the site as the call began and after it:
/// - no block that lost its data in the call was a candidate, or on the path from V's tip to the
///   best candidate;
/// - at the PERIODIC site after the activation's `CheckBlockIndex`, that check over V's tables
///   with the hold on passes, and V reports no `CheckBlockIndex` failure;
/// - the hold ends with the activation, on the tip it connected;
/// - each call's mode is the one the site was called with.
///
/// The startup hold is built as the merged tied-candidate fallback tests build it.
// Core: v24.0.2 src/node/blockstorage.cpp:191-248; src/validation.cpp:3469, :3858, :3865
#[test]
fn a_held_selection_clears_no_candidate_and_no_block_the_activation_still_reads() {
    let keep = regtest_keep();
    let after = u32::try_from(fastprune_after()).expect("small");
    let st = held_start(past_the_keep_window);
    let r = st.exit.chain.reader();
    let c2_file = r.entry(r.lookup(&st.forks[2][1].hash()).expect("c2")).expect("c2").file;
    let top = st.run.last().expect("a run").clone();
    let (last, files) = layout(&st.s);
    let c2_last = files
        .iter()
        .find(|f| Some(f.0 as i32) == c2_file && f.0 < last)
        .map(|f| f.2)
        .expect("c2 before the last file");
    assert!(files.iter().all(|f| f.1 < after + 2 || f.1 > keep), "{files:?}");
    assert!(files.iter().any(|f| f.0 < last && f.1 > c2_last + keep), "{files:?}");
    assert!(files.iter().any(|f| f.0 == last && f.2 == top.height), "{files:?}");

    let a = activate_b3(st, false);
    assert_eq!(a.reply, (Ok(Ok(())), false), "the activation ends the hold");
    assert_eq!(tip(&a.rig), a.rig.id(&top));
    let held_sites: Vec<(FlushStateMode, Option<u32>)> = a
        .calls
        .iter()
        .filter_map(|c| match c.call {
            Call::Site(mode) => Some((mode, c.tip)),
            _ => None,
        })
        .collect();
    assert_eq!(held_sites.first().map(|s| s.0), Some(FlushStateMode::None), "b3's accept");
    assert_eq!(held_sites.last(), Some(&(FlushStateMode::Periodic, Some(top.height))));
    let periodic: Vec<_> = a.calls.iter().filter_map(|c| c.checked).collect();
    assert_eq!(periodic, [Ok(())], "one PERIODIC site in the hold, its check passing");
    assert!(
        held_sites[1..held_sites.len() - 1].iter().all(|s| s.0 == FlushStateMode::IfNeeded),
        "{held_sites:?}"
    );
    let cleared: Vec<_> = a.calls.iter().filter(|c| !c.cleared.is_empty()).collect();
    assert!(!cleared.is_empty(), "a selection in the hold");
    assert!(a.calls.iter().all(|c| c.cleared_in_use.is_empty()), "{cleared:?}");
    let held = selections(&a.obs.marks());
    assert!(!held.is_empty());
    assert!(held.iter().all(|s| (s.1 as i32) >= 0), "non-wrapping bounds: {held:?}");
    assert!(a.sink.messages().is_empty(), "{:?}", a.sink.messages());
    assert!(a.s.sink.reports().is_empty(), "{:?}", a.s.sink.reports());
    let exit = { a.rig }.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(exit.have_pruned);
}

/// Core's `FindFilesToPrune` on `-fastprune` regtest at a tip between `PruneAfterHeight()` and
/// `MinBlocksToKeep()`: its bound `min(prune height, tip - MinBlocksToKeep())` is negative before
/// the unsigned cast, so it takes every file but the last, with blocks the activation has yet to
/// connect, and the next `ConnectTip` fails with `AbortNode("Failed to read block")`. Run in the
/// startup hold, built as the merged tests build it.
// Core: v24.0.2 src/node/blockstorage.cpp:197-201, :220-236; src/validation.cpp:3423-3424
#[test]
fn a_negative_prune_bound_takes_every_file_but_the_last_and_fails_to_read_block() {
    let st = held_start(|p, b2| padded_branch(p, b2, regtest_keep() + 50));
    let (last, _) = layout(&st.s);
    let a = activate_b3(st, true);
    assert_eq!(a.reply, (Ok(Err("Failed to read block".to_owned())), true));
    assert_eq!(a.sink.messages(), ["Failed to read block"]);
    let selected = selections(&a.obs.marks());
    assert_eq!(selected.len(), 1, "{selected:?}");
    assert_eq!(selected[0].0, (0..last).collect::<Vec<_>>());
    assert!((selected[0].1 as i32) < 0, "the bound before its cast: {}", selected[0].1);
    assert!((0..last).all(|f| unlinked(&a.s, f)));
    let exit = { a.rig }.stop();
    assert!(exit.fatal.is_some_and(|f| f.is_abort_node()));
}
