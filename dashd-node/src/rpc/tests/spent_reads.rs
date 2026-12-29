// SPDX-License-Identifier: MIT

use dashd_chainstate::chain::genesis_block;
use dashd_chainstate::flush::SubscriberHub;
use dashd_chainstate::store::{GlobalFailStop, GuardedEngine, ProbeEngine, RecordingSink};
use dashd_chainstate::subscriber::{DriverConfig, ScriptedFeeds, SubscriberDriver, TreeIndex};
use dashd_indexes::spentindex::{SPENT, SPENTINDEX_DB, SpentIndexData, StoredSpentIndex};
use dashd_indexes::testing::{MemBlockSource, MemTxIndex};
use dashd_store::{ErrorKind, KvEngine};

use super::*;
use crate::chain::tests::regtest;

struct SpentChain(Arc<StoredSpentIndex>);

impl NodeChainState for SpentChain {
    fn chain_state(&self) -> Option<Box<dyn ChainState>> {
        None
    }

    fn spent_index(&self) -> Option<Box<dyn SpentIndexView>> {
        Some(Box::new(NodeSpent(self.0.clone())))
    }
}

fn rpc_read(
    index: StoredSpentIndex,
) -> Result<Option<dashd_rpc::core_write::SpentInfoMap>, RpcError> {
    let seams = SpentSeams {
        chain: Arc::new(SpentChain(Arc::new(index))),
        pool: Arc::new(ChainSlot::default()),
    };
    seams.tx_spent_info(&genesis_block(&regtest()).txs()[0])
}

type Driver = SubscriberDriver<SpentIndexData<ProbeEngine>>;

fn driver(db: &Arc<GuardedEngine<ProbeEngine>>, height: usize) -> Driver {
    let tree = TreeIndex::new();
    let mut chain = vec![tree.genesis()];
    chain.extend(tree.branch(chain[0], height));
    let tip = *chain.last().unwrap();
    let genesis = genesis_block(&regtest());
    let mut blocks = MemBlockSource::default();
    for at in &chain {
        blocks.blocks.insert(at.hash, genesis.clone());
        blocks.undos.insert(at.hash, vec![0]);
    }
    let feeds = ScriptedFeeds::new(1, chain);
    let seq = feeds.tip_seq();
    let hub = Arc::new(SubscriberHub::with_feeds(Arc::new(feeds), Arc::new(tree)));
    hub.publish_durable(1, tip, seq);
    SubscriberDriver::open(
        SpentIndexData::new(),
        db.clone(),
        hub,
        Arc::new(blocks),
        DriverConfig {
            journal_budget: 1 << 20,
            unbounded_delete_span: 64,
            d_max: None,
            cadence: 1,
        },
    )
    .unwrap()
}

fn failing_db() -> ProbeEngine {
    let db = ProbeEngine::new(&SPENTINDEX_DB);
    db.fail_cf_reads(SPENT, Some(ErrorKind::Io));
    db
}

fn keyed_error(earlier: bool) -> RpcError {
    let latch = GlobalFailStop::new();
    let db = Arc::new(GuardedEngine::new(
        failing_db(),
        latch.clone(),
        Arc::new(RecordingSink::default()),
    ));
    let driver = driver(&db, 0);
    if earlier {
        let earlier_store = ProbeEngine::new(&SPENTINDEX_DB);
        earlier_store.fail_next_barrier("sync_wal");
        let other =
            GuardedEngine::new(earlier_store, latch.clone(), Arc::new(RecordingSink::default()));
        other.sync_wal().unwrap_err();
    }
    let index = StoredSpentIndex::keyed(driver.keyed_view(), Arc::new(MemTxIndex::default()));
    let error = rpc_read(index).unwrap_err();
    assert!(latch.check().is_err());
    error
}

#[test]
fn keyed_spent_read_reports_its_store_failure() {
    assert_eq!(
        keyed_error(false),
        RpcError::new(-1, "Fatal LevelDB error: probe error (Io): injected row read failure")
    );
}

#[test]
fn keyed_spent_read_reports_the_failure_latched_first() {
    assert_eq!(
        keyed_error(true),
        RpcError::new(-1, "Fatal LevelDB error: probe error (Io): barrier failed")
    );
}

#[test]
fn read_only_spent_read_reports_its_store_failure() {
    let index =
        StoredSpentIndex::read_only(Arc::new(failing_db()), Arc::new(MemTxIndex::default()));
    assert_eq!(
        rpc_read(index).unwrap_err(),
        RpcError::new(-1, "Fatal LevelDB error: probe error (Io): injected row read failure")
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn keyed_spent_read_retries_after_64_commits() {
    use dashd_indexes::SpentIndexValue;
    use dashd_indexes::addressindex::{AddressHash, AddressType};
    use dashd_store::{Commit, KvBatch};

    fn commit_on_read(
        db: Arc<GuardedEngine<ProbeEngine>>,
        driver: Arc<Mutex<Driver>>,
        left: usize,
    ) {
        let next = db.clone();
        db.engine().before_next_read(move || {
            driver.lock().unwrap().sync_step().unwrap();
            if left > 1 {
                commit_on_read(next, driver, left - 1);
            }
        });
    }

    let db = Arc::new(GuardedEngine::new(
        ProbeEngine::new(&SPENTINDEX_DB),
        GlobalFailStop::new(),
        Arc::new(RecordingSink::default()),
    ));
    let key = SpentIndexKey {
        txid: genesis_block(&regtest()).txs()[0].txid(),
        index: 0,
    };
    let value = SpentIndexValue {
        txid: [3; 32].into(),
        input_index: 2,
        height: 5,
        amount: 10,
        address_type: AddressType::Unknown,
        address_hash: AddressHash::new([0; 20]),
    };
    let mut batch = db.batch();
    batch.put(SPENT, &key.encode(), &value.encode());
    db.write(batch, Commit::Durable).unwrap();
    let mut driver = driver(&db, 64);
    driver.sync_step().unwrap();
    let index = StoredSpentIndex::keyed(driver.keyed_view(), Arc::new(MemTxIndex::default()));
    let driver = Arc::new(Mutex::new(driver));
    db.engine().watch_rows(SPENT);
    commit_on_read(db.clone(), driver.clone(), 64);
    let rows = rpc_read(index).unwrap().unwrap();
    assert_eq!(rows[&OutPoint::new(key.txid, key.index)].txid, value.txid);
    assert_eq!(db.engine().take_row_reads().len(), 65);
    assert_eq!(driver.lock().unwrap().durable().unwrap().height, 64);
}
