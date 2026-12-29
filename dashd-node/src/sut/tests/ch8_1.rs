//! CH8-1: the production composition in prune mode. Each start takes the parsed value directly,
//! on block files the store's `fastprune` sizes (64 KiB blk files), never the `-fastprune`
//! argument, as regtest's `-prune` takes no target this small. Every history here is clean.

use dash_chain::ChainPolicy;
use dashd_chainstate::chain::{PREVIOUSLY_PRUNED, PRUNED_DATADIR};
use dashd_mining::{BlockTemplateSource as _, ChainTemplateSource, Grind, TemplateTxs, grind};

use super::*;
use crate::init::flags::Prune;

const OP_TRUE: [u8; 1] = [0x51];
/// Blocks mined past the prune-after height and `MinBlocksToKeep()` together.
const PAST: u32 = 112;
/// Below the usage the next allocation would bring, so every file `MinBlocksToKeep()` allows goes.
const TARGET: Prune = Prune::Target(1 << 20);

/// The blocks to mine: past the network's prune-after height by more than its `MinBlocksToKeep()`.
pub(super) fn blocks(sut: &NodeSut) -> u32 {
    let policy = ChainPolicy::for_setup(sut.params(), false);
    u32::try_from(policy.prune_after_height).expect("a height") + policy.min_blocks_to_keep + PAST
}

/// The next open runs with `prune` on small block files.
pub(super) fn next_start(sut: &mut NodeSut, prune: Prune) {
    sut.interaction.flags.prune = prune;
    sut.next_open = Some((
        Box::new(|opening| opening.blocks_config().fastprune = true),
        crate::chain::ImportHooks::default(),
    ));
}

/// Mines `n` blocks on the node's tip from its own templates.
pub(super) fn mine(sut: &NodeSut, n: u32) {
    let chain = sut.chain().expect("V runs").clone();
    let clock: Arc<dyn Clock> = sut.clock().clone();
    let source = ChainTemplateSource::new(chain, Arc::new(sut.params().clone()), clock, None);
    let pow = *source.pow().expect("regtest's PoW");
    for _ in 0..n {
        let mut block = source.create_new_block(&OP_TRUE, TemplateTxs::None).expect("a template");
        let mut tries = u64::MAX;
        assert_eq!(grind(&mut block.block, &pow, &mut tries, &|| false), Grind::Found);
        submit(sut, &Arc::new(block.block));
    }
}

/// The log's line after "Setting nMinimumChainWork=" is `line`, after its timestamp, and that one
/// follows "Validating signatures for all blocks.".
fn assert_after_signatures(lines: &Mutex<Vec<String>>, line: &str) {
    let lines = lines.lock().unwrap();
    let signatures =
        lines.iter().position(|l| l.ends_with(") Validating signatures for all blocks.\n"));
    let at = signatures.unwrap_or_else(|| panic!("{lines:#?}"));
    let work = format!("Setting nMinimumChainWork={:064}\n", 0);
    for (n, line) in [(1, work.as_str()), (2, line)] {
        let next = lines.get(at + n).map(String::as_str).unwrap_or_default();
        let stamp = next.find(") ").map_or(0, |i| i + 2);
        assert_eq!(&next[stamp..], line, "{lines:#?}");
    }
}

fn file(dir: &Path, kind: &str, n: u32) -> PathBuf {
    dir.join("regtest").join("blocks").join(format!("{kind}{n:05}.dat"))
}

/// BL-129, BL-523: a node in prune mode past the prune-after height and `MinBlocksToKeep()` prunes
/// its oldest files automatically: they are unlinked and `pruned_files` is stored. Its restart in
/// prune mode logs the target line after the signature line, runs the startup scan (its line, and
/// a file left behind is removed), loads, starts V with the stored flag, and connects on with
/// `-checkblockindex` over the pruned entries. A restart with `-prune` off refuses with Core's
/// reindex error.
#[test]
fn a_pruned_node_restarts_in_prune_mode_and_refuses_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let (ui, lines) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = ["-regtest", "-printtoconsole=0", "-noconsensusxcheck"];
    let mut sut = NodeSut::unopened(dir.path(), &argv, MOCKTIME, ui, coins).expect("accepted");
    next_start(&mut sut, TARGET);
    sut.open();
    loaded(&sut);
    assert_eq!(sut.chain().unwrap().query(|q| q.have_pruned).recv(), Ok(false));
    let blocks = blocks(&sut);
    mine(&sut, blocks);
    sut.teardown(Teardown::Clean);
    assert!(!file(dir.path(), "blk", 0).exists() && !file(dir.path(), "rev", 0).exists());
    assert_eq!(sut.coins.get(meta_cf(), b"pruned_files").unwrap(), Some(vec![1]));

    // A file the startup scan removes: the infos record it pruned.
    std::fs::write(file(dir.path(), "blk", 0), [0; 8]).unwrap();
    lines.lock().unwrap().clear();
    next_start(&mut sut, TARGET);
    let ((), load) = crate::test_log::logged(|| sut.open());
    loaded(&sut);
    assert!(load.iter().any(|(_, l)| l == PREVIOUSLY_PRUNED), "{load:?}");
    assert!(!file(dir.path(), "blk", 0).exists(), "the startup scan removed it");
    assert_after_signatures(
        &lines,
        "Prune configured to target 1 MiB on disk for block and undo files.\n",
    );
    let v = sut.chain().unwrap();
    assert_eq!(v.query(|q| q.have_pruned).recv(), Ok(true));
    assert_eq!(v.view().snap.tip.tip_height, blocks);
    mine(&sut, 1);
    assert!(!sut.shutdown.aborted(), "CheckBlockIndex passed over the pruned entries");
    assert_eq!(sut.down(), None);

    sut.teardown(Teardown::Clean);
    next_start(&mut sut, Prune::Off);
    sut.open();
    assert_eq!(sut.down(), Some(reindex_question(PRUNED_DATADIR).as_str()));
    assert!(sut.chain().is_none(), "V never started");
}

/// `-prune=1`'s line follows the signature line, and that mode prunes nothing on its own.
#[test]
fn a_manual_prune_node_logs_cores_line_and_prunes_nothing_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (ui, lines) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = ["-regtest", "-printtoconsole=0", "-noconsensusxcheck"];
    let mut sut = NodeSut::unopened(dir.path(), &argv, MOCKTIME, ui, coins).expect("accepted");
    next_start(&mut sut, Prune::Manual);
    sut.open();
    loaded(&sut);
    assert_after_signatures(
        &lines,
        "Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and \
         undo files.\n",
    );
    mine(&sut, blocks(&sut));
    sut.teardown(Teardown::Clean);
    assert!(file(dir.path(), "blk", 0).exists() && file(dir.path(), "rev", 0).exists());
    assert_eq!(sut.coins.get(meta_cf(), b"pruned_files").unwrap(), None);
}
