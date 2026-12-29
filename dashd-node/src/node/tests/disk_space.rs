//! Step 11's disk-space checks in a node's start.

use dashd_store::flatfile::MIN_DISK_SPACE;

use super::*;

const LOW: &str = "Error: Error: Disk space is low for ";
const MAY_NOT_FIT: &str = "may not accommodate the block files. Approximately ";

/// A start under `argv` whose filesystems report `free`, and whether step 11 imported.
fn start_with(
    dir: &Path,
    argv: &[&str],
    free: impl Fn(&Path) -> u64 + Send + 'static,
) -> (Node, Lines, Arc<AtomicBool>) {
    let (mut node, _, stderr) = start(dir, argv);
    node.steps.free_space = Some(Box::new(move |dir| Ok(free(dir))));
    let imported = Arc::new(AtomicBool::new(false));
    let ran = Arc::clone(&imported);
    node.steps.before_import = Some(Box::new(move |_, _, _| ran.store(true, Ordering::SeqCst)));
    (node, stderr, imported)
}

/// Under Core's minimum in the network directory, or in a `-blocksdir` elsewhere, the start ends
/// with Core's error naming that directory, and nothing is imported.
// Core: v24.0.7 src/init.cpp:2388-2395
#[test]
fn a_start_on_a_full_disk_is_refused_before_the_import() {
    let dir = tempfile::tempdir().unwrap();
    let away = tempfile::tempdir().unwrap();
    let blocksdir = format!("-blocksdir={}", away.path().display());
    let net = dir.path().join("regtest");
    let blocks = away.path().join("regtest").join("blocks");
    for full in [net, blocks] {
        let low = full.clone();
        let free = move |dir: &Path| MIN_DISK_SPACE - u64::from(dir == low);
        let (mut node, stderr, imported) = start_with(dir.path(), &[&blocksdir], free);
        assert!(node.app_init_early() && !node.app_init_main());
        let error = format!("{LOW}\"{}\"\n", full.display());
        assert_eq!(*stderr.lock().unwrap(), [error]);
        assert!(!imported.load(Ordering::SeqCst), "step 11 never imported");
        node.shutdown();
    }
}

/// No reindex checks the room for the blocks: not `-reindex`, not a stored one a start resumes, not
/// `-reindex-chainstate`. A first start reads the free space a third time for it.
// Core: v24.0.7 src/init.cpp:2399-2400
#[test]
fn a_reindex_never_checks_the_room_for_the_blocks() {
    for (argv, stored, reads) in [
        (&[][..], false, 3),
        (&["-reindex"][..], false, 2),
        (&[][..], true, 2),
        (&["-reindex-chainstate"][..], false, 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        if stored {
            config(dir.path(), &[]).1.unwrap();
            let net = dir.path().join("regtest");
            chainstate_put(&net, |put| dashd_chainstate::store::Meta::put_reindexing(put, true));
        }
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let (mut node, stderr, _) = start_with(dir.path(), argv, move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            1 << 40
        });
        assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
        assert!(node.steps.join_import());
        assert_eq!(count.load(Ordering::SeqCst), reads, "{argv:?}, stored: {stored}");
        node.shutdown();
    }
}

/// Without room for the prune target, a start warns and goes on until the chain has a second
/// block; a reindex does not warn.
// Core: v24.0.7 src/init.cpp:2397-2415
#[test]
fn only_a_first_start_warns_of_too_little_room_for_the_blocks() {
    let dir = tempfile::tempdir().unwrap();
    for (extra, mine, warns) in
        [(None, 1, true), (Some("-reindex"), 0, false), (None, 1, true), (None, 0, false)]
    {
        let argv: Vec<&str> = std::iter::once("-prune=550").chain(extra).collect();
        let (mut node, stderr, imported) = start_with(dir.path(), &argv, |_| 550 << 20);
        assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
        assert!(imported.load(Ordering::SeqCst) && node.steps.join_import());
        assert_eq!(has(&stderr, MAY_NOT_FIT), warns, "{argv:?}: {:?}", stderr.lock().unwrap());
        generate(&node, dir.path(), mine);
        node.shutdown();
    }
}
