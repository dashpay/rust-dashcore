//! `PruneBlockFilesManual` through V's `Flush` command, and `GetFirstStoredBlock` after it, on
//! `-fastprune` block files. Every history here is clean.

use super::super::support::regtest_keep;
use super::*;

/// The padded blocks: several files, the lowest more than `MinBlocksToKeep()` below the tip.
const BLOCKS: u32 = 400;

/// Each file's size and last height, the current file last.
fn file_facts(s: &Stores) -> Vec<(u64, u32)> {
    s.files.read(|f| {
        (0..=f.last_file())
            .map(|n| f.file_info(n).map_or((0, 0), |i| (i.size, i.height_last)))
            .collect()
    })
}

// Core: v24.0.2 src/node/blockstorage.cpp:167-189 FindFilesToPruneManual
/// The files Core's manual selection takes at `tip` for `height`: every file but the current one,
/// with data, whose last block is at most `min(height, tip − MinBlocksToKeep())`.
fn manual_selection(files: &[(u64, u32)], height: u32, tip: u32) -> Vec<u32> {
    let bound = height.min(tip - regtest_keep());
    let current = u32::try_from(files.len() - 1).expect("a file count");
    (0..current)
        .filter(|&n| {
            let (size, last) = files[n as usize];
            size != 0 && last <= bound
        })
        .collect()
}

/// What a class R read sees after a call.
#[derive(Debug)]
struct Facts {
    have_pruned: bool,
    /// `GetFirstStoredBlock(tip)`'s height and hash.
    first: Option<(u32, BlockHash)>,
    /// Each block's `BLOCK_HAVE_DATA`, by height.
    data: Vec<bool>,
}

/// One class R read over `hashes`, genesis first and the tip last.
fn facts(rig: &Rig, hashes: &[BlockHash]) -> Facts {
    let hashes = hashes.to_vec();
    let read = rig.v.query(move |q| {
        let r = q.chain.reader();
        let ids: Vec<BlockId> = hashes.iter().map(|h| r.lookup(h).expect("indexed")).collect();
        let tip = *ids.last().expect("a tip");
        Facts {
            have_pruned: q.have_pruned,
            first: q.first_stored_block(tip).map(|e| (e.height, e.hash)),
            data: ids
                .iter()
                .map(|&id| r.entry(id).expect("an entry").status.has(Status::HAVE_DATA))
                .collect(),
        }
    });
    read.recv().expect("V answers")
}

/// Genesis and `chain`'s hashes, by height.
fn hashes(rig: &Rig, chain: &[Mined]) -> Vec<BlockHash> {
    std::iter::once(&rig.genesis).chain(chain).map(Mined::hash).collect()
}

/// After a prune of `picked`, the files' state before any prune being `files`: those files are
/// unlinked and the others kept, the blocks they held have no data and the rest keep theirs,
/// `have_pruned` and the stored `pruned_files` flag are set, and the first stored block from the
/// tip is the lowest block above them.
fn assert_pruned(
    s: &Stores,
    rig: &Rig,
    hashes: &[BlockHash],
    files: &[(u64, u32)],
    picked: &[u32],
) {
    let top = picked.iter().map(|&n| files[n as usize].1).max().expect("a selection");
    for n in 0..u32::try_from(files.len()).expect("a file count") {
        assert_eq!(unlinked(s, n), picked.contains(&n), "file {n}");
    }
    let after = facts(rig, hashes);
    assert!(after.have_pruned);
    for (height, &data) in after.data.iter().enumerate() {
        assert_eq!(data, height > top as usize, "height {height}");
    }
    let above = top as usize + 1;
    assert_eq!(after.first, Some((top + 1, hashes[above])));
    assert!(Meta::read(&*s.db).expect("meta").pruned_files);
}

/// Before any prune, `GetFirstStoredBlock(tip)` is genesis. A manual prune at a height below
/// `tip − MinBlocksToKeep()` takes the files up to that height, and its reply is held while W is
/// at the prune's unlink: it comes once the files are unlinked, the cleared entries have no data,
/// `have_pruned` is set and `pruned_files` is stored, and the first stored block is then the one
/// above the pruned files. A second at the tip is bounded by `MinBlocksToKeep()` instead.
#[test]
fn a_manual_prune_replies_once_its_files_are_unlinked_and_cleared() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let (mut rig, chain, obs) = pruned_node(&s, BLOCKS, 0, &off);
    let tip = chain.last().expect("a tip").height;
    let (files, hashes) = (file_facts(&s), hashes(&rig, &chain));
    let before = facts(&rig, &hashes);
    assert!(!before.have_pruned);
    assert!(before.data.iter().all(|&d| d), "every block stored");
    assert_eq!(before.first, Some((0, hashes[0])), "genesis before any prune");
    assert!(!Meta::read(&*s.db).expect("meta").pruned_files);

    let height = files[0].1;
    assert!(height < tip - regtest_keep(), "the manual height binds");
    let picked = manual_selection(&files, height, tip);
    assert_eq!(picked, [0]);
    s.fs.unlink.arm();
    let held = ReleaseOnDrop(&s.fs.unlink);
    let reply = rig.v.prune_block_files_manual(height);
    assert!(s.fs.unlink.wait_held(), "W at the prune's unlink");
    assert!(reply.recv_timeout(Duration::from_millis(200)).is_none(), "no reply before the unlink");
    s.fs.unlink.release();
    drop(held);
    assert_eq!(reply.recv_timeout(PROMPT), Some(Ok(())));
    assert_pruned(&s, &rig, &hashes, &files, &picked);

    let wider = manual_selection(&files, tip, tip);
    assert!(wider.len() > picked.len(), "MinBlocksToKeep() allows more: {wider:?}");
    assert_eq!(rig.v.prune_block_files_manual(tip).recv(), Ok(()));
    let rest: Vec<u32> = wider.iter().copied().filter(|n| !picked.contains(n)).collect();
    assert_eq!(selected(&obs.marks()), [picked.clone(), rest], "the second takes only the rest");
    assert_pruned(&s, &rig, &hashes, &files, &wider);
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(exit.have_pruned);
    rig.assert_no_abort();
}

/// A manual height of 0 is none, as Core's `nManualPruneHeight > 0` reads it, and so is a plain
/// NONE flush: with the automatic check off, neither decides, selects or unlinks anything, and
/// the first stored block stays genesis.
#[test]
fn a_manual_height_of_0_and_none_prune_nothing() {
    let s = Stores::pruned();
    let off = Arc::new(AtomicBool::new(false));
    let (mut rig, chain, obs) = pruned_node(&s, BLOCKS, 0, &off);
    let tip = chain.last().expect("a tip").height;
    let (files, hashes) = (file_facts(&s), hashes(&rig, &chain));
    assert!(!manual_selection(&files, tip, tip).is_empty(), "a manual height would prune");
    assert_eq!(rig.v.prune_block_files_manual(0).recv(), Ok(()));
    assert_eq!(rig.v.flush(FlushStateMode::None).recv(), Ok(()));
    let marks = obs.marks();
    assert!(!marks.iter().any(|m| matches!(m, ObsMark::PruneDecision { .. })), "{marks:?}");
    assert!(selected(&marks).is_empty());
    for n in 0..u32::try_from(files.len()).expect("a file count") {
        assert!(!unlinked(&s, n), "file {n}");
    }
    let after = facts(&rig, &hashes);
    assert!(!after.have_pruned);
    assert!(after.data.iter().all(|&d| d), "every block stored");
    assert_eq!(after.first, Some((0, hashes[0])));
    assert!(!Meta::read(&*s.db).expect("meta").pruned_files);
    let exit = rig.stop();
    assert!(exit.fatal.is_none(), "{:?}", exit.fatal);
    assert!(!exit.have_pruned);
    rig.assert_no_abort();
}
