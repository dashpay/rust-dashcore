// SPDX-License-Identifier: MIT

use std::sync::atomic::{AtomicUsize, Ordering};

use dashd_chainstate::chain::{MemBlockFiles, RecordingAbort, genesis_block};
use dashd_chainstate::flush::SubscriberHub;
use dashd_chainstate::store::{GuardedEngine, RecordingSink};
use dashd_chainstate::subscriber::{BlockSource, DriverConfig, RowSchema};
use dashd_indexes::blockfilter::BlockFilterData;
use dashd_indexes::blockfilter::data::{BLOCKFILTER_DB, BLOCKFILTER_ROWS};
use dashd_indexes::host::{IndexHost, IndexSpec};
use dashd_indexes::txindex::{TXINDEX_DB, TXINDEX_ROWS, TxIndexData};
use dashd_indexes::{
    Ancestry, BlockFilter, BlockRef as IndexBlockRef, FilterHash, FilterHeader, FilterIndexReader,
    IndexError, IndexStatus, IndexSummary, IndexedTx, TxIndexReader, Txid,
};
use dashd_store::MemoryEngine;

use super::*;
use crate::chain::tests::{fresh, regtest};

struct TestFilterSpec(Arc<dyn FilterIndexReader>);

impl IndexSpec for TestFilterSpec {
    type Data = BlockFilterData<MemoryEngine>;
    type ReadOnly = MemoryEngine;
    type Reader = dyn FilterIndexReader;

    fn name(&self) -> &'static str {
        "basic block filter index"
    }

    fn db_dir(&self) -> PathBuf {
        PathBuf::new()
    }

    fn rows(&self) -> &'static RowSchema {
        &BLOCKFILTER_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<MemoryEngine>>, IndexError> {
        Ok(Some(Arc::new(MemoryEngine::new(&BLOCKFILTER_DB))))
    }

    fn read_only_reader(
        &self,
        _: Arc<MemoryEngine>,
        _: Arc<dyn IndexStatus>,
    ) -> Arc<dyn FilterIndexReader> {
        Arc::clone(&self.0)
    }

    fn engine(&self) -> Result<Arc<GuardedEngine<MemoryEngine>>, IndexError> {
        unreachable!()
    }

    fn data(&self, _: &Arc<GuardedEngine<MemoryEngine>>) -> Result<Self::Data, IndexError> {
        unreachable!()
    }

    fn reader(
        &self,
        _: Arc<GuardedEngine<MemoryEngine>>,
        _: Arc<dyn IndexStatus>,
    ) -> Arc<dyn FilterIndexReader> {
        unreachable!()
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        unreachable!()
    }

    fn config(&self) -> DriverConfig {
        unreachable!()
    }
}

struct TestTxSpec(Arc<dyn TxIndexReader>);

impl IndexSpec for TestTxSpec {
    type Data = TxIndexData<MemoryEngine>;
    type ReadOnly = MemoryEngine;
    type Reader = dyn TxIndexReader;

    fn name(&self) -> &'static str {
        "txindex"
    }

    fn db_dir(&self) -> PathBuf {
        PathBuf::new()
    }

    fn rows(&self) -> &'static RowSchema {
        &TXINDEX_ROWS
    }

    fn open_read_only(&self) -> Result<Option<Arc<MemoryEngine>>, IndexError> {
        Ok(Some(Arc::new(MemoryEngine::new(&TXINDEX_DB))))
    }

    fn read_only_reader(
        &self,
        _: Arc<MemoryEngine>,
        _: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TxIndexReader> {
        Arc::clone(&self.0)
    }

    fn engine(&self) -> Result<Arc<GuardedEngine<MemoryEngine>>, IndexError> {
        unreachable!()
    }

    fn data(&self, _: &Arc<GuardedEngine<MemoryEngine>>) -> Result<Self::Data, IndexError> {
        unreachable!()
    }

    fn reader(
        &self,
        _: Arc<GuardedEngine<MemoryEngine>>,
        _: Arc<dyn IndexStatus>,
    ) -> Arc<dyn TxIndexReader> {
        unreachable!()
    }

    fn blocks(&self) -> Arc<dyn BlockSource> {
        unreachable!()
    }

    fn config(&self) -> DriverConfig {
        unreachable!()
    }
}

pub(in crate::rpc) fn filter_handle(
    reader: Arc<dyn FilterIndexReader>,
) -> (FilterIndexHandle, IndexHost) {
    let mut host =
        IndexHost::new(Arc::new(SubscriberHub::new()), Arc::new(RecordingSink::default()), false);
    let handle = host.register(TestFilterSpec(reader)).unwrap();
    (handle, host)
}

pub(in crate::rpc) fn tx_handle(reader: Arc<dyn TxIndexReader>) -> (TxIndexHandle, IndexHost) {
    let mut host =
        IndexHost::new(Arc::new(SubscriberHub::new()), Arc::new(RecordingSink::default()), false);
    let handle = host.register(TestTxSpec(reader)).unwrap();
    (handle, host)
}

struct ScriptedFilter {
    filter: fn(&IndexBlockRef) -> Result<Option<BlockFilter>, IndexError>,
    header: fn(&IndexBlockRef) -> Result<Option<FilterHeader>, IndexError>,
    filter_calls: AtomicUsize,
    header_calls: AtomicUsize,
}

impl IndexStatus for ScriptedFilter {
    fn summary(&self) -> IndexSummary {
        IndexSummary {
            name: "basic block filter index",
            synced: true,
            best_block_height: 0,
        }
    }

    fn block_until_synced(&self) -> bool {
        true
    }
}

impl FilterIndexReader for ScriptedFilter {
    fn filter(&self, block: &IndexBlockRef) -> Result<Option<BlockFilter>, IndexError> {
        self.filter_calls.fetch_add(1, Ordering::SeqCst);
        (self.filter)(block)
    }

    fn filter_header(&self, block: &IndexBlockRef) -> Result<Option<FilterHeader>, IndexError> {
        self.header_calls.fetch_add(1, Ordering::SeqCst);
        (self.header)(block)
    }

    fn filter_range(
        &self,
        _: u32,
        _: &IndexBlockRef,
        _: &dyn Ancestry,
    ) -> Result<Option<Vec<BlockFilter>>, IndexError> {
        unreachable!()
    }

    fn filter_hash_range(
        &self,
        _: u32,
        _: &IndexBlockRef,
        _: &dyn Ancestry,
    ) -> Result<Option<Vec<FilterHash>>, IndexError> {
        unreachable!()
    }
}

struct FailingTx(IndexError);

impl IndexStatus for FailingTx {
    fn summary(&self) -> IndexSummary {
        IndexSummary {
            name: "txindex",
            synced: true,
            best_block_height: 0,
        }
    }

    fn block_until_synced(&self) -> bool {
        true
    }
}

impl TxIndexReader for FailingTx {
    fn find_tx(&self, _: &Txid) -> Result<Option<IndexedTx>, IndexError> {
        Err(self.0.clone())
    }

    fn has_tx(&self, _: &Txid) -> Result<bool, IndexError> {
        Err(self.0.clone())
    }

    fn has_tx_within(&self, _: &Txid, _: &mut u32) -> Result<bool, IndexError> {
        Err(self.0.clone())
    }
}

fn slot_with_genesis(
    txindex: Option<TxIndexHandle>,
    filters: Option<FilterIndexHandle>,
) -> (ChainSlot, crate::chain::Chain, BlockHash) {
    let p = regtest();
    let clock: Arc<dyn dash_clock::Clock> = Arc::new(dash_clock::MockClock::at(1_296_688_662));
    let abort = Arc::new(RecordingAbort::default());
    let files = Box::new(MemBlockFiles::default());
    let v = crate::chain::Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
    let signals = ValidationSignals::default();
    let slot = ChainSlot::default();
    slot.attach(v.handle(), &signals, None, None, None);
    slot.attach_indexes(txindex, filters, None);
    (slot, v, genesis_block(&p).hash())
}

#[test]
fn chain_slot_filter_store_error_is_thrown() {
    let reader = Arc::new(ScriptedFilter {
        filter: |_| Err(IndexError::Store("IO error: disk".into())),
        header: |_| unreachable!("header not read after filter error"),
        filter_calls: AtomicUsize::new(0),
        header_calls: AtomicUsize::new(0),
    });
    let (handle, _host) = filter_handle(reader);
    let (slot, mut v, genesis) = slot_with_genesis(None, Some(handle));
    assert_eq!(
        slot.try_block_filter(None, Some(&genesis)),
        Err("Fatal LevelDB error: IO error: disk".into())
    );
    assert!(v.stop().is_some_and(|e| e.fatal.is_none()));

    let header_err = Arc::new(ScriptedFilter {
        filter: |b| Ok(Some(BlockFilter::from_encoded(&b.hash, vec![0], false).unwrap())),
        header: |_| Err(IndexError::Store("IO error: header".into())),
        filter_calls: AtomicUsize::new(0),
        header_calls: AtomicUsize::new(0),
    });
    let (handle, _host) = filter_handle(header_err);
    let (slot, mut v, genesis) = slot_with_genesis(None, Some(handle));
    assert_eq!(
        slot.try_block_filter(None, Some(&genesis)),
        Err("Fatal LevelDB error: IO error: header".into())
    );
    assert!(v.stop().is_some_and(|e| e.fatal.is_none()));

    let io_err = Arc::new(ScriptedFilter {
        filter: |_| Err(IndexError::Io("missing filter file".into())),
        header: |_| unreachable!("header not read after filter miss"),
        filter_calls: AtomicUsize::new(0),
        header_calls: AtomicUsize::new(0),
    });
    let (handle, _host) = filter_handle(Arc::clone(&io_err) as _);
    let (slot, mut v, genesis) = slot_with_genesis(None, Some(handle));
    assert_eq!(
        slot.try_block_filter(None, Some(&genesis)),
        Ok(BlockFilterRead::Looked {
            ready: false,
            filter: None,
            header: None,
        })
    );
    assert_eq!(io_err.filter_calls.load(Ordering::SeqCst), 1);
    assert!(v.stop().is_some_and(|e| e.fatal.is_none()));
}

#[test]
fn chain_slot_filter_miss_skips_failing_header_store() {
    let reader = Arc::new(ScriptedFilter {
        filter: |_| Ok(None),
        header: |_| Err(IndexError::Store("IO error: header".into())),
        filter_calls: AtomicUsize::new(0),
        header_calls: AtomicUsize::new(0),
    });
    let (handle, _host) = filter_handle(Arc::clone(&reader) as _);
    let (slot, mut v, genesis) = slot_with_genesis(None, Some(handle));
    assert_eq!(
        slot.try_block_filter(None, Some(&genesis)),
        Ok(BlockFilterRead::Looked {
            ready: false,
            filter: None,
            header: None,
        })
    );
    assert_eq!(reader.filter_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reader.header_calls.load(Ordering::SeqCst), 0);
    assert!(v.stop().is_some_and(|e| e.fatal.is_none()));
}

#[test]
fn chain_slot_txindex_store_error_is_thrown() {
    let (tx, _host) =
        tx_handle(Arc::new(FailingTx(IndexError::Store("Corruption: bad txindex".into()))));
    let (slot, mut v, genesis) = slot_with_genesis(Some(tx), None);
    let txid = TxHash::from([7; 32]);
    let want = Err("Fatal LevelDB error: Corruption: bad txindex".into());
    assert_eq!(slot.try_get_transaction(None, &txid), want);
    assert_eq!(slot.try_get_transaction(Some(&genesis), &txid), want);
    assert_eq!(slot.get_transaction(None, &txid), None);
    assert_eq!(slot.get_transaction(Some(&genesis), &txid), None);
    assert_eq!(slot.try_find_tx(&txid), Err("Fatal LevelDB error: Corruption: bad txindex".into()));
    assert_eq!(dashd_rpc::indexes::TxLookup::find_tx(&slot, &txid), None);
    assert!(v.stop().is_some_and(|e| e.fatal.is_none()));
}

#[test]
fn node_tx_source_answers_a_txindex_store_error_as_a_miss() {
    let (tx, _host) =
        tx_handle(Arc::new(FailingTx(IndexError::Store("Corruption: bad txindex".into()))));
    let txid = TxHash::from([8; 32]);
    assert_eq!(
        crate::indexes::try_get_transaction(None, Some(&tx), &txid),
        Err(IndexError::Store("Corruption: bad txindex".into()))
    );
    let source = crate::locks::signers::NodeTxSource {
        mempool: None,
        txindex: Some(tx),
    };
    let cleanup = dashd_locks::signing::TxSource::get_transaction(&source, &txid);
    assert!(matches!(cleanup, Ok(None)), "the ChainLock cleanup's read");
    let signer = dashd_locks::is::signer::IsTxSource::get_tx(&source, &txid);
    assert!(matches!(signer, Ok(None)), "the InstantSend signer's read");
    let processor = dashd_locks::is::seams::TxLookup::get_transaction(&source, &txid);
    assert!(processor.is_none(), "the InstantSend processor's read");
}
