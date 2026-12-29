//! IX2-8: the address index an in-process regtest node starts at Step 8 with `-addressindex`.
//! Core citations are v24.0.2.

use dash_consensus::script::AddressType;
use dashd_indexes::addressindex::AddressHash;
use dashd_indexes::addressindex_db::{ADDRESSINDEX_DB, StoredAddressIndex};
use dashd_indexes::{AddressIndexReader, IndexStatus};
use dashd_rpc::key_io::{Destination, decode_destination};
use dashd_store::RocksEngine;

use super::txindex::{indexed_at, started};
use super::*;
use crate::indexes::{AddressIndexHandle, addressindex_dir};

/// `generate`'s address.
const MINER: &str = "yWziQMcwmKjRdzi7eWjwiQX8EjWcd6dSg6";

fn addresses(node: &Node) -> AddressIndexHandle {
    node.steps.indexes().and_then(|i| i.addresses()).expect("the address index runs")
}

fn wait_indexed(node: &Node, height: u32) {
    let index = addresses(node);
    let end = Instant::now() + Duration::from_secs(120);
    while !indexed_at(&index, height) {
        assert!(Instant::now() < end, "{:?}, not synced at {height}", index.summary());
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn miner(node: &Node) -> AddressHash {
    let key_io = crate::rpc::key_io_params(&node.params.chain);
    let Some(Destination::PkHash(bytes)) = decode_destination(MINER, &key_io) else {
        panic!("{MINER} is a key hash");
    };
    AddressHash::new(bytes)
}

/// The heights of the miner's history rows in `index`.
fn heights(index: &dyn AddressIndexReader, miner: AddressHash) -> Vec<i32> {
    let rows = index.address_index(AddressType::P2pkOrP2pkh, miner, 0, 0).unwrap();
    rows.iter().map(|(key, _)| key.block_height).collect()
}

/// The miner's history rows stored on disk, over the DB opened read-only.
fn stored(dir: &Path, status: Arc<dyn IndexStatus>, miner: AddressHash) -> Vec<i32> {
    let path = addressindex_dir(&dir.join("regtest"));
    let db = RocksEngine::open_read_only(&path, &ADDRESSINDEX_DB).unwrap().expect("the DB");
    heights(&StoredAddressIndex::read_only(Arc::new(db), status), miner)
}

/// The node's spec reads through the driver's keyed view: the last mined coinbase's row is read
/// once the index reports its block, while the DB has no row of it before the index's next
/// locator commit; the stop's final commit stores them all.
// Core: src/index/addressindex.cpp:49-82; src/init.cpp:2287-2292
#[test]
fn a_mined_coinbase_is_read_before_the_index_commits_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = started(dir.path(), &["-addressindex"]);
    wait_indexed(&node, 0);
    let miner = miner(&node);
    generate(&node, dir.path(), 3);
    wait_indexed(&node, 3);
    let index = addresses(&node);
    assert_eq!(heights(&*index, miner), [1, 2, 3]);
    let status = Arc::clone(&index) as Arc<dyn IndexStatus>;
    assert!(!stored(dir.path(), Arc::clone(&status), miner).contains(&3), "3 is not committed");
    node.shutdown();
    drop(node);
    assert_eq!(stored(dir.path(), status, miner), [1, 2, 3]);
}
