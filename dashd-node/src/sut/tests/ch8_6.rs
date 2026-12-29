//! CH8-6: `-fastprune` through the production start. The block files follow it: 64 KiB blk
//! files, and a block over that size gets a file of its own. `-prune` stays off.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

/// `-fastprune`'s blk file size.
const FASTPRUNE_FILE: usize = 0x1_0000;
const OP_RETURN: u8 = 0x6a;
const OP_PUSHDATA4: u8 = 0x4e;

/// An `OP_RETURN` output script pushing `len` zero bytes.
fn data_script(len: usize) -> Vec<u8> {
    let n = u32::try_from(len).expect("a push length");
    [&[OP_RETURN, OP_PUSHDATA4][..], &n.to_le_bytes(), &vec![0; len]].concat()
}

/// The `blkNNNNN.dat` files in the node's blocks directory, in order.
fn blk_files(dir: &Path) -> Vec<String> {
    let blocks = dir.join("regtest").join("blocks");
    let mut names: Vec<String> = std::fs::read_dir(blocks)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("blk") && n.ends_with(".dat"))
        .collect();
    names.sort();
    names
}

/// A node started with `extra` takes two small blocks, one over `-fastprune`'s file size, and one
/// small block after it. Returns the block files' `fastprune` at the open and the blk files left.
fn files_after_a_big_block(extra: &[&str]) -> (bool, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let (ui, _lines) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = [&["-regtest", "-printtoconsole=0", "-noconsensusxcheck"][..], extra].concat();
    let mut sut = NodeSut::unopened(dir.path(), &argv, MOCKTIME, ui, coins).expect("accepted");
    let seen = Arc::new(AtomicBool::new(false));
    let at_open = Arc::clone(&seen);
    sut.next_open = Some((
        Box::new(move |opening| at_open.store(opening.blocks_config().fastprune, Ordering::SeqCst)),
        crate::chain::ImportHooks::default(),
    ));
    sut.open();
    loaded(&sut);

    let p = sut.params.chain.clone();
    let mut tip = dashd_chainstate::chain::genesis_block(&p);
    let t0 = tip.header().time();
    let big = data_script(FASTPRUNE_FILE);
    for h in 1..=4 {
        let outputs: &[(i64, &[u8])] = if h == 3 {
            &[(0, &[0x51]), (0, &big)]
        } else {
            &[(0, &[0x51])]
        };
        tip = mine(&p, tip.header(), h, t0 + h, outputs, vec![]);
        submit(&sut, &tip);
    }
    assert_eq!(sut.chain().unwrap().tip_watch().get(), Some(tip.hash()), "connected");
    sut.teardown(Teardown::Clean);
    (seen.load(Ordering::SeqCst), blk_files(dir.path()))
}

/// Core's `FindBlockPos` under `-fastprune`: the block over 64 KiB moves to a new file sized for
/// it alone, and the next block to the file after it. Without the flag one 128 MiB file holds
/// them all, as with a later `-nofastprune`.
// Core: v24.0.2 src/node/blockstorage.cpp:635-639, :674-681
#[test]
fn fastprune_sizes_the_block_files() {
    let (fast, files) = files_after_a_big_block(&["-fastprune"]);
    assert!(fast, "the block files take -fastprune");
    assert_eq!(files, ["blk00000.dat", "blk00001.dat", "blk00002.dat"]);

    let (fast, files) = files_after_a_big_block(&[]);
    assert!(!fast);
    assert_eq!(files, ["blk00000.dat"]);

    let (fast, files) = files_after_a_big_block(&["-fastprune", "-nofastprune"]);
    assert!(!fast, "a later negation turns it off");
    assert_eq!(files, ["blk00000.dat"]);
}
