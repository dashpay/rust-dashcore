//! CH8-3: `pruneblockchain`, `getblockchaininfo`'s prune fields and the P2P read's
//! `IsBlockPruned` on the production composition. Each start takes the parsed value directly, on
//! the small block files of CH8-1's starts. Every history here is clean.

use dashd_p2p::processing::seams::{BlockRead, ChainAccess as _, TreeRead as _};

use super::ch8_1::{blocks, mine, next_start};
use super::*;
use crate::init::flags::Prune;
use crate::p2p::NodeChain;

/// `-prune=550`'s target in bytes.
const TARGET_550: u64 = 550 * 1024 * 1024;

const CLOSE_TO_TIP: &str =
    "Attempt to prune blocks close to the tip.  Retaining the minimum number of blocks.";

fn regtest_sut(dir: &Path, extra: &[&str]) -> NodeSut {
    let (ui, _) = logged_ui();
    let coins = Arc::new(MemoryEngine::new(&CHAINSTATE_SCHEMA));
    let argv = [&["-regtest", "-printtoconsole=0", "-noconsensusxcheck"], extra].concat();
    NodeSut::unopened(dir, &argv, MOCKTIME, ui, coins).expect("accepted")
}

fn call(sut: &NodeSut, method: &str, params: &str) -> Result<String, (i32, String)> {
    sut.rpc(method, params).expect("V runs")
}

/// `getblockchaininfo` from `pruned` to before `warnings`.
fn prune_fields(sut: &NodeSut) -> String {
    let info = call(sut, "getblockchaininfo", "[]").expect("an answer");
    let from = info.find(r#""pruned""#).expect("pruned");
    let to = info.find(r#","warnings""#).expect("warnings");
    info[from..to].to_owned()
}

/// V's `GetFirstStoredBlock(tip)` height.
fn first_stored(sut: &NodeSut) -> u32 {
    let first = sut.chain().unwrap().query(|q| {
        let (tip, _) = q.chain.private_tip().expect("a tip");
        q.first_stored_block(tip.id).expect("indexed").height
    });
    first.recv().expect("V runs")
}

/// Step 6's services follow `-prune`: any value other than 0 is prune mode.
// Core: v24.0.2 src/init.cpp:1329-1349, :2338-2351
#[test]
fn the_network_setup_is_pruned_for_any_prune_value_but_0() {
    for (extra, pruned) in [
        (&[][..], false),
        (&["-prune=0"][..], false),
        (&["-prune=1"][..], true),
        (&["-prune=550"][..], true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let sut = regtest_sut(dir.path(), extra);
        assert_eq!(sut.interaction.net.pruned, pruned, "{extra:?}");
        assert_eq!(sut.interaction.flags.prune.enabled(), pruned, "{extra:?}");
    }
}

/// `pruned` alone with `-prune` off; `pruneheight` and `automatic_pruning` in prune mode, false
/// for `-prune=1`, which reports no target; with a target, `prune_target_size` is `-prune`'s.
// Core: v24.0.2 src/rpc/blockchain.cpp:1612-1622
#[test]
fn getblockchaininfo_reports_the_prune_fields_of_each_mode() {
    let dir = tempfile::tempdir().unwrap();
    let mut sut = regtest_sut(dir.path(), &[]);
    next_start(&mut sut, Prune::Off);
    sut.open();
    loaded(&sut);
    assert_eq!(prune_fields(&sut), r#""pruned":false"#);

    sut.teardown(Teardown::Clean);
    next_start(&mut sut, Prune::Manual);
    sut.open();
    loaded(&sut);
    assert_eq!(prune_fields(&sut), r#""pruned":true,"pruneheight":0,"automatic_pruning":false"#);

    sut.teardown(Teardown::Clean);
    next_start(&mut sut, Prune::Target(TARGET_550));
    sut.open();
    loaded(&sut);
    assert_eq!(
        prune_fields(&sut),
        format!(
            r#""pruned":true,"pruneheight":0,"automatic_pruning":true,"prune_target_size":{TARGET_550}"#
        )
    );
}

/// `pruneblockchain` on a `-prune=1` node: too short below the prune-after height; a time more
/// than two hours past the tip's time max finds no block; past the prune-after height, a time
/// prunes the files at or below the first block whose time max reaches it less two hours,
/// and the tip is lowered to the last height outside `MinBlocksToKeep()` with Core's line. Each
/// answer is V's first stored block less one, which `getblockchaininfo` reports plus one. The
/// P2P read of a pruned block is `IsBlockPruned`'s, and a stored one is read.
// Core: v24.0.2 src/rpc/blockchain.cpp:1077-1135, :1614; src/node/blockstorage.cpp:446-460
#[test]
fn pruneblockchain_prunes_and_answers_the_first_stored_block_less_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut sut = regtest_sut(dir.path(), &[]);
    next_start(&mut sut, Prune::Manual);
    sut.open();
    loaded(&sut);
    assert_eq!(
        call(&sut, "pruneblockchain", "[0]"),
        Err((-1, r#"{"code":-1,"message":"Blockchain is too short for pruning."}"#.to_owned()))
    );
    let tip = blocks(&sut);
    mine(&sut, tip);
    let keep = sut.params().policy.min_blocks_to_keep;
    let v = sut.chain().unwrap().clone();

    let times = v.query(|q| {
        let reader = q.chain.reader();
        let (tip, _) = q.chain.private_tip().expect("a tip");
        let at = |h| reader.entry(reader.ancestor(tip.id, h).expect("active")).expect("indexed");
        (0..=tip.height).map(|h| at(h).time_max).collect::<Vec<_>>()
    });
    let times = times.recv().expect("V runs");
    let past = i64::from(*times.last().expect("the tip")) + 2 * 60 * 60 + 1;
    assert_eq!(
        call(&sut, "pruneblockchain", &format!("[{past}]")),
        Err((
            -8,
            r#"{"code":-8,"message":"Could not find block with at least the specified timestamp."}"#
                .to_owned()
        ))
    );
    let asked = ((tip - keep) / 2) as usize;
    let earliest = times.iter().position(|&t| t >= times[asked]).expect("asked's own") as i64;
    let time = i64::from(times[asked]) + 2 * 60 * 60;
    let by_time: i64 =
        call(&sut, "pruneblockchain", &format!("[{time}]")).unwrap().parse().unwrap();
    assert_eq!(by_time, i64::from(first_stored(&sut)) - 1);
    assert!((0..=earliest).contains(&by_time), "{by_time} after {earliest}");
    assert!(!dir.path().join("regtest/blocks/blk00000.dat").exists());
    let again = call(&sut, "pruneblockchain", &format!("[{earliest}]")).unwrap();
    assert_eq!(again, by_time.to_string(), "the time's prune reached {earliest}'s files");

    let (answer, lines) =
        crate::test_log::logged(|| call(&sut, "pruneblockchain", &format!("[{tip}]")));
    let at_tip: i64 = answer.unwrap().parse().unwrap();
    assert_eq!(at_tip, i64::from(first_stored(&sut)) - 1);
    assert!(by_time < at_tip && at_tip <= i64::from(tip - keep), "{at_tip}");
    let close: Vec<_> = lines.iter().filter(|(_, l)| l == CLOSE_TO_TIP).collect();
    assert_eq!(close, [&(tracing::Level::DEBUG, CLOSE_TO_TIP.to_owned())], "{lines:?}");
    assert_eq!(
        prune_fields(&sut),
        format!(r#""pruned":true,"pruneheight":{},"automatic_pruning":false"#, at_tip + 1)
    );

    let chain = NodeChain::new(v.clone(), sut.steps.test_files.take()).with_prune_mode(true);
    assert!(chain.prune_mode());
    let tip_id = chain.lookup(&v.view().snap.tip.tip_hash).expect("indexed");
    let at = |h: i64| chain.ancestor(tip_id, u32::try_from(h).unwrap()).expect("active");
    assert!(matches!(chain.read_block(at(1)), BlockRead::Pruned));
    assert!(matches!(chain.read_block(at(at_tip)), BlockRead::Pruned));
    assert!(chain.read_block(at(at_tip + 1)).block().is_some());
}
