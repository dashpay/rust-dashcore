//! IX2-5: the spent index an in-process regtest node starts at Step 8 with `-spentindex`.

use dashd_indexes::spentindex::{SPENTINDEX_DB, StoredSpentIndex};
use dashd_indexes::{IndexStatus, SpentIndexKey, SpentIndexReader, SpentIndexValue};
use dashd_store::RocksEngine;

use super::mining::{accept, matured, mine, spend};
use super::txindex::indexed_at;
use super::*;
use crate::indexes::{SpentIndexHandle, spentindex_dir};

fn spent(node: &Node) -> SpentIndexHandle {
    node.steps.indexes().and_then(|i| i.spent()).expect("the spent index runs")
}

fn wait_indexed(node: &Node, height: u32) {
    let index = spent(node);
    let end = Instant::now() + Duration::from_secs(120);
    while !indexed_at(&index, height) {
        assert!(Instant::now() < end, "{:?}, not synced at {height}", index.summary());
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `key`'s row stored on disk, over the DB opened read-only.
fn stored(
    dir: &Path,
    status: Arc<dyn IndexStatus>,
    key: &SpentIndexKey,
) -> Option<SpentIndexValue> {
    let path = spentindex_dir(&dir.join("regtest"));
    let db = RocksEngine::open_read_only(&path, &SPENTINDEX_DB).unwrap().expect("the DB");
    StoredSpentIndex::read_only(Arc::new(db), status).spent_info(key).unwrap()
}

/// The node's spec reads through the driver's keyed view: a mined spend's row is read once the
/// index reports its block, while the DB has no row of it before the index's next locator
/// commit; the stop's final commit stores it.
// Core: v24.0.2 src/index/spentindex.cpp:61-119, :160-163; src/init.cpp:2301-2306
#[test]
fn a_mined_spend_is_read_before_the_index_commits_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut node, table, coins) = matured(dir.path(), &["-spentindex"]);
    wait_indexed(&node, 104);
    let tx = spend(coins[0], 1_000);
    accept(&node, &tx);
    mine(&table, 1);
    wait_indexed(&node, 105);
    let key = SpentIndexKey {
        txid: coins[0].0.txid(),
        index: coins[0].0.index(),
    };
    let index = spent(&node);
    let row = index.spent_info(&key).unwrap().expect("the spend's row");
    assert_eq!(
        (row.txid, row.input_index, row.height, row.amount),
        (tx.txid(), 0, 105, coins[0].1)
    );
    let status = Arc::clone(&index) as Arc<dyn IndexStatus>;
    assert_eq!(stored(dir.path(), Arc::clone(&status), &key), None, "not committed");
    drop(table);
    node.shutdown();
    drop(node);
    assert_eq!(stored(dir.path(), status, &key), Some(row));
}
