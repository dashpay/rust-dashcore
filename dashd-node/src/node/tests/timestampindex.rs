//! IX2-2: the timestamp index an in-process regtest node starts at Step 8 with
//! `-timestampindex`, and `getblockhashes` over it. Core citations are v24.0.2.

use dashd_indexes::timestampindex::{StoredTimestampIndex, TIMESTAMPINDEX_DB};
use dashd_indexes::{IndexStatus, TimestampIndexReader as _};
use dashd_store::RocksEngine;

use super::txindex::{indexed_at, started};
use super::*;
use crate::indexes::{TimestampIndexHandle, timestampindex_dir};

fn timestamps(node: &Node) -> TimestampIndexHandle {
    node.steps.indexes().and_then(|i| i.timestamps()).expect("the timestamp index runs")
}

fn wait_indexed(node: &Node, height: u32) {
    let index = timestamps(node);
    let end = Instant::now() + Duration::from_secs(120);
    while !indexed_at(&index, height) {
        assert!(Instant::now() < end, "{:?}, not synced at {height}", index.summary());
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The hashes the stored rows alone list, over the DB opened read-only.
fn stored(dir: &Path, status: Arc<dyn IndexStatus>) -> Vec<String> {
    let path = timestampindex_dir(&dir.join("regtest"));
    let db = RocksEngine::open_read_only(&path, &TIMESTAMPINDEX_DB).unwrap().expect("the DB");
    let rows = StoredTimestampIndex::read_only(Arc::new(db), status);
    let mut hashes: Vec<_> =
        rows.block_hashes(u32::MAX, 0).unwrap().iter().map(ToString::to_string).collect();
    hashes.sort();
    hashes
}

/// `getblockhashes` over every time, sorted.
fn listed(node: &Node, dir: &Path) -> Vec<String> {
    let table = command_table(node, dir);
    let out = crate::chain::tests::rpc(&table, "getblockhashes", "[-1, 0]").expect("listed");
    let mut hashes: Vec<String> = serde_json::from_str(&out).unwrap();
    hashes.sort();
    hashes
}

/// The node's spec reads through the driver's keyed view: the last mined block is listed once the
/// index reports it, while the DB has no row of it before the index's next locator commit (block
/// 1's flush on leaving initial block download may have stored earlier rows); the stop's final
/// commit stores them all.
// Core: src/index/timestampindex.cpp:57-67, :90-93; src/rpc/blockchain.cpp:536-576
#[test]
fn a_mined_block_is_listed_before_the_index_commits_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &["-timestampindex"]);
    wait_indexed(&node, 0);
    let mut mined = generate(&node, dir.path(), 3);
    let last = mined[2].clone();
    mined.sort();
    wait_indexed(&node, 3);
    assert_eq!(listed(&node, dir.path()), mined);
    let status = timestamps(&node) as Arc<dyn IndexStatus>;
    assert!(!stored(dir.path(), Arc::clone(&status)).contains(&last), "{last} is not committed");
    node.shutdown();
    drop(node);
    assert_eq!(stored(dir.path(), status), mined);
}
