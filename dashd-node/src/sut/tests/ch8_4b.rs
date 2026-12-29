//! CH8-4b: `-loadblock` in prune mode through the production start. Each start takes the parsed
//! value directly, on CH8-1's small block files. Every history here is clean.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::OnceLock;

use super::ch8_1::{blocks, mine, next_start};
use super::*;
use crate::chain::{BlkFiles, BlkOpen, BlocksDir};
use crate::init::flags::Prune;

/// Below the usage the next allocation would bring, so every file `MinBlocksToKeep()` allows goes.
const TARGET: Prune = Prune::Target(1 << 20);

/// Each blk file's first and last height on the active chain, by number, from the index entries
/// that still name a file.
type FileHeights = BTreeMap<u32, (u32, u32)>;

/// What V showed as a `-loadblock` path was opened: its tip's height, once it has one, the numbers
/// of its own blk files still present, and their heights.
#[derive(Debug)]
struct AtOpen {
    tip: Option<u32>,
    present: Vec<u32>,
    heights: FileHeights,
}

/// The blocks directory's blk files, and each `-loadblock` path opened from disk once V's state
/// at its open is recorded.
struct Recording {
    files: BlocksDir,
    v: Arc<OnceLock<ChainHandle>>,
    seen: Arc<Mutex<Vec<AtOpen>>>,
}

impl BlkFiles for Recording {
    fn open(&self, file: u32) -> BlkOpen {
        self.files.open(file)
    }

    fn open_external(&self, path: &Path) -> Option<Box<dyn Read + Send>> {
        let v = self.v.get().expect("set at step 11's start");
        let snap = &v.view().snap;
        let tip = snap.has_tip().then_some(snap.tip.tip_height);
        let present = present(&self.files.0);
        let heights = file_heights(v);
        self.seen.lock().unwrap().push(AtOpen {
            tip,
            present,
            heights,
        });
        std::fs::File::open(path).ok().map(|f| Box::new(f) as _)
    }
}

fn blocks_dir(dir: &Path) -> PathBuf {
    dir.join("regtest").join("blocks")
}

/// The numbers of the blk files in `blocks`, in order.
fn present(blocks: &Path) -> Vec<u32> {
    let mut files: Vec<u32> = std::fs::read_dir(blocks)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_prefix("blk")?.strip_suffix(".dat")?.parse().ok()
        })
        .collect();
    files.sort_unstable();
    files
}

/// The node's own [`FileHeights`] now.
fn file_heights(v: &ChainHandle) -> FileHeights {
    let heights = v.query(|q| {
        let reader = q.chain.reader();
        let mut files = FileHeights::new();
        let Some((tip, _)) = q.chain.private_tip() else {
            return files;
        };
        for h in 0..=tip.height {
            let e = reader.entry(reader.ancestor(tip.id, h).expect("active")).expect("indexed");
            if let Some(file) = e.file {
                let file = u32::try_from(file).unwrap();
                let (first, last) = files.entry(file).or_insert((e.height, e.height));
                *first = (*first).min(e.height);
                *last = (*last).max(e.height);
            }
        }
        files
    });
    heights.recv().expect("V runs")
}

/// The last height each of the node's blk files stored, from what it showed at each open and after
/// its import: the files' heights run on from genesis to `tip` with no gap, so no file's blocks
/// went unseen.
fn own_last(seen: &[AtOpen], after: FileHeights, tip: u32) -> Vec<u32> {
    let mut all = after;
    for (&file, &(first, last)) in seen.iter().flat_map(|at| &at.heights) {
        let (f, l) = all.entry(file).or_insert((first, last));
        *f = (*f).min(first);
        *l = (*l).max(last);
    }
    let mut next = 0;
    for (n, (&file, &(first, last))) in all.iter().enumerate() {
        assert_eq!((file, first), (u32::try_from(n).unwrap(), next), "{all:?}");
        next = last + 1;
    }
    assert_eq!(next, tip + 1, "{all:?}");
    all.values().map(|&(_, last)| last).collect()
}

fn argv(extra: &[String]) -> Vec<String> {
    let base = ["-regtest", "-printtoconsole=0", "-noconsensusxcheck"];
    base.iter().map(|a| (*a).to_owned()).chain(extra.iter().cloned()).collect()
}

/// An unpruned node's blk files after it mined past the prune-after height and
/// `MinBlocksToKeep()`, and the last height each holds.
fn source(dir: &Path) -> (Vec<PathBuf>, Vec<u32>) {
    let (ui, _) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = argv(&[]);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut sut = NodeSut::unopened(dir, &argv, MOCKTIME, ui, coins).expect("accepted");
    next_start(&mut sut, Prune::Off);
    sut.open();
    loaded(&sut);
    mine(&sut, blocks(&sut));
    let files = sut.chain().unwrap().query(|q| {
        let reader = q.chain.reader();
        let (tip, _) = q.chain.private_tip().expect("a tip");
        let mut last: Vec<u32> = Vec::new();
        for h in 0..=tip.height {
            let e = reader.entry(reader.ancestor(tip.id, h).expect("active")).expect("indexed");
            let file = usize::try_from(e.file.expect("stored")).unwrap();
            last.resize(last.len().max(file + 1), 0);
            last[file] = last[file].max(e.height);
        }
        last
    });
    let last = files.recv().expect("V runs");
    sut.teardown(Teardown::Clean);
    let paths = (0..last.len()).map(|f| blocks_dir(dir).join(format!("blk{f:05}.dat"))).collect();
    (paths, last)
}

/// A fresh node in `prune` started with `-loadblock` for each of `paths`: what it showed at each
/// path's open, and the node after the import, with its first stored block's height and the last
/// height each of its own blk files stored.
fn load(dir: &Path, paths: &[PathBuf], prune: Prune) -> (Vec<AtOpen>, NodeSut, u32, Vec<u32>) {
    let (ui, _) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let loadblock: Vec<String> =
        paths.iter().map(|p| format!("-loadblock={}", p.display())).collect();
    let argv = argv(&loadblock);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut sut = NodeSut::unopened(dir, &argv, MOCKTIME, ui, coins).expect("accepted");
    next_start(&mut sut, prune);
    let seen = Arc::new(Mutex::new(Vec::new()));
    sut.next_blk_files = Some(Box::new(Recording {
        files: BlocksDir(blocks_dir(dir)),
        v: v_at_next_import(&mut sut),
        seen: Arc::clone(&seen),
    }));
    sut.open();
    loaded(&sut);
    let first = sut.chain().unwrap().query(|q| {
        let (tip, _) = q.chain.private_tip().expect("a tip");
        q.first_stored_block(tip.id).expect("stored").height
    });
    let first = first.recv().expect("V runs");
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    let tip = sut.chain().unwrap().view().snap.tip.tip_height;
    let own = own_last(&seen, file_heights(sut.chain().unwrap()), tip);
    (seen, sut, first, own)
}

/// `-loadblock` in prune mode activates each block it imports, so the tip follows the import and
/// the automatic prune runs during it: as each later file opens, the tip is the last height of
/// the files before it, and the files gone are the oldest, each within Core's bound of the tip
/// less `MinBlocksToKeep()`; the first stored block is the one after the last file pruned. Out of
/// prune mode the tip stays at genesis until startup's ABC and nothing is pruned.
// Core: v24.0.2 src/validation.cpp:5558-5578; src/node/blockstorage.cpp:191-248
#[test]
fn a_loadblock_start_in_prune_mode_prunes_during_its_import() {
    let src = tempfile::tempdir().unwrap();
    let (paths, last) = source(src.path());
    let tip = *last.last().expect("files");
    assert!(paths.len() > 2, "{last:?}");

    let pruned = tempfile::tempdir().unwrap();
    let (seen, mut sut, first, own) = load(pruned.path(), &paths, TARGET);
    let keep = sut.params().policy.min_blocks_to_keep;
    assert_eq!(sut.chain().unwrap().view().snap.tip.tip_height, tip);
    assert_eq!(seen.len(), paths.len(), "{seen:?}");
    assert_eq!(seen[0].tip, None, "no ABC before the first record");
    for (at, before) in seen.iter().skip(1).zip(&last) {
        let height = at.tip.unwrap_or_else(|| panic!("{seen:?}"));
        assert_eq!(height, *before, "the tip followed the import: {seen:?}");
        let gone = at.present.first().copied().unwrap_or_else(|| panic!("{seen:?}"));
        let expected: Vec<u32> = (gone..gone + u32::try_from(at.present.len()).unwrap()).collect();
        assert_eq!(at.present, expected, "only the oldest files go: {seen:?}");
        let bound = height.checked_sub(keep);
        for f in 0..gone {
            let within = bound.is_some_and(|b| own[f as usize] <= b);
            assert!(within, "file {f} within the bound: {seen:?}");
        }
    }
    let gone = seen.last().unwrap().present[0];
    assert!(gone > 0, "pruned before the import ended: {seen:?}");
    let now = present(&blocks_dir(pruned.path()));
    let gone = now[0] as usize;
    assert_eq!(first, own[gone - 1] + 1, "{now:?}: {own:?}");
    assert!(own[gone - 1] <= tip - keep);
    sut.teardown(Teardown::Clean);

    let unpruned = tempfile::tempdir().unwrap();
    let (seen, mut sut, first, _) = load(unpruned.path(), &paths, Prune::Off);
    assert_eq!(sut.chain().unwrap().view().snap.tip.tip_height, tip);
    assert_eq!(seen[0].tip, None);
    for at in &seen[1..] {
        assert_eq!(at.tip, Some(0), "genesis's activation only: {seen:?}");
        assert_eq!(at.present[0], 0, "nothing pruned: {seen:?}");
    }
    assert_eq!(first, 0);
    sut.teardown(Teardown::Clean);
}
