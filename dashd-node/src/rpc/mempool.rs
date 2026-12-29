//! `getrawmempool`'s, `getmempoolentry`'s and `getmempoolinfo`'s reads of the node's pool: one
//! pool read lock, off V, as Core's `LOCK(pool.cs)` (PLAN-MP1a §3, a pool.cs-only site).
//! `sendrawtransaction`'s and `submitpackage`'s `BroadcastTransaction` over the pool's admission
//! path and the peer manager's relay, and the pool calls of `testmempoolaccept` (one transaction
//! or a package), `submitpackage` and `prioritisetransaction`.

use std::sync::Arc;

use dash_consensus::script::AddressType;
use dash_consensus::{Tx, TxRef, TxValidationError};
use dash_primitives::{OutPoint, TxHash};
use dashd_chainstate::chain::Blocking;
use dashd_chainstate::chain::mempool_turn::{LockOrderGuard, LockRank};
use dashd_mempool::CallerCatches;
use dashd_mempool::api::{MempoolHandle, MempoolRead};
use dashd_mempool::fee::{
    ALL_FEE_ESTIMATE_HORIZONS, EstimationResult, EstimatorBucket, FeeCalculation, FeeEstimator,
};
use dashd_mempool::pool::{PoolEntry, PoolState};
use dashd_mempool::types::{
    Broadcast as PoolBroadcast, MempoolAcceptResult, MempoolAcceptResultType,
    PackageValidationResult,
};
use dashd_rpc::core_write::SpentInfo;
use dashd_rpc::mempool::{
    AcceptedTx, Broadcast, FeeBucket, FeeEstimation, FeeEstimatorView, MempoolAddressRow,
    MempoolDump, MempoolDumpResult, MempoolEntryView, MempoolInfo, MempoolView, NoVerdict,
    PackageOutcome, PackageProcessed, Processed, RawFeeEstimate, Relatives, TxBroadcast,
};

use super::{ChainSlot, NetSlot};
use crate::mempool::NodeMempool;

impl ChainSlot {
    /// `f` under one read lock of the node's pool, with its load-tried flag. The slot's own lock
    /// is released first. Before step 7 attaches the pool (and after shutdown detaches it) `f`
    /// reads a fresh, empty pool, not loaded, as Core's pool is before `LoadMempool`.
    // Core: txmempool.h:337, txmempool.cpp:2166-2170 at v24.0.0
    fn read_pool<R>(&self, f: impl FnOnce(bool, &PoolState) -> R) -> R {
        let mempool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        match mempool {
            Some(mempool) => {
                let _order = LockOrderGuard::enter(LockRank::Mempool);
                let state = mempool.pool().read();
                f(mempool.load_tried(), &state)
            }
            None => f(false, &PoolState::default()),
        }
    }
}

/// `entryToJSON`'s reads of `e`.
// Core: rpc/mempool.cpp:268-313 at v24.0.0
fn entry_view(pool: &PoolState, e: &PoolEntry) -> MempoolEntryView {
    let txid = e.txid();
    let (meta, ancestors, descendants) = (e.metadata(), e.ancestors(), e.descendants());
    MempoolEntryView {
        txid,
        vsize: e.vsize(),
        time: meta.time,
        height: meta.height,
        descendant_count: descendants.count,
        descendant_size: descendants.size,
        ancestor_count: ancestors.count,
        ancestor_size: ancestors.size,
        fee: meta.fee,
        modified_fee: e.modified_fee(),
        ancestor_fees: ancestors.modified_fees,
        descendant_fees: descendants.modified_fees,
        depends: e
            .tx()
            .inputs()
            .iter()
            .map(|txin| txin.prevout().txid())
            .filter(|parent| pool.exists(parent))
            .collect(),
        spent_by: e.children().iter().copied().collect(),
        unbroadcast: pool.is_unbroadcast_tx(&txid),
    }
}

// Core: rpc/mempool.cpp:315-352, :657-677 at v24.0.0
impl MempoolView for ChainSlot {
    fn txids_and_sequence(&self) -> (Vec<TxHash>, u64) {
        self.read_pool(|_, pool| (pool.entries().keys().copied().collect(), pool.sequence()))
    }

    fn entries(&self) -> Vec<MempoolEntryView> {
        self.read_pool(|_, pool| pool.entries().values().map(|e| entry_view(pool, e)).collect())
    }

    fn bytes_per_sigop(&self) -> u32 {
        self.read_pool(|_, pool| pool.options().bytes_per_sigop)
    }

    // Core: v24.0.2 src/rpc/mempool.cpp:540-575
    fn entry(&self, txid: &TxHash) -> Option<MempoolEntryView> {
        self.read_pool(|_, pool| pool.entries().get(txid).map(|e| entry_view(pool, e)))
    }

    // Core: txmempool.cpp CTxMemPool::get
    fn transaction(&self, txid: &TxHash) -> Option<Arc<Tx>> {
        self.read_pool(|_, pool| pool.get(txid))
    }

    // Core: v24.0.7 src/rpc/mempool.cpp:441-448, :505-515
    fn relatives(&self, txid: &TxHash, which: Relatives) -> Option<Vec<MempoolEntryView>> {
        self.read_pool(|_, pool| {
            pool.entries().get(txid)?;
            let ids = match which {
                Relatives::Ancestors => {
                    let mut ids = MempoolRead::ancestors_no_limits(pool, txid);
                    ids.sort_unstable();
                    ids
                }
                Relatives::Descendants => {
                    let mut set = pool.calculate_descendants(*txid);
                    set.remove(txid);
                    set.into_iter().collect()
                }
            };
            Some(ids.iter().map(|id| entry_view(pool, &pool.entries()[id])).collect())
        })
    }

    // Core: v24.0.7 src/rpc/mempool.cpp:636-652; src/txmempool.cpp:1930-1934
    fn spenders(&self, outpoints: &[OutPoint]) -> Vec<Option<TxHash>> {
        self.read_pool(|_, pool| {
            outpoints.iter().map(|op| pool.get_conflict_tx(op).map(|tx| tx.txid())).collect()
        })
    }

    fn info(&self) -> MempoolInfo {
        self.read_pool(|loaded, pool| {
            let options = pool.options();
            MempoolInfo {
                loaded,
                size: pool.size() as u64,
                bytes: pool.total_vsize(),
                usage: pool.dynamic_memory_usage() as u64,
                total_fee: pool.total_fee(),
                max_mempool: options.max_size_bytes,
                min_fee_per_k: pool.get_min_fee(),
                min_relay_fee_per_k: options.min_relay_feerate,
                instant_send_min_fee_per_k: pool.instant_send_min_fee(),
                unbroadcast_count: pool.get_unbroadcast_txs().len() as u64,
                pending_asset_unlocks: pool.pending_asset_unlock_amount(),
            }
        })
    }

    // Core: v24.0.2 src/txmempool.cpp:586-594
    fn spent_info(&self, outpoint: &OutPoint) -> Option<SpentInfo> {
        let value = self.read_pool(|_, pool| pool.spent_info(outpoint))?;
        Some(SpentInfo {
            txid: value.txid,
            input_index: value.input_index,
            height: value.height,
            amount: value.amount,
            address_type: value.address_type,
            address_bytes: value.address_bytes,
        })
    }

    // Core: v24.0.2 src/txmempool.cpp:529-541
    fn address_deltas(&self, addresses: &[(AddressType, [u8; 20])]) -> Vec<MempoolAddressRow> {
        let rows = self.read_pool(|_, pool| pool.address_deltas(addresses));
        rows.into_iter()
            .map(|(key, delta)| MempoolAddressRow {
                address_type: key.address_type,
                address_bytes: key.address_bytes,
                txid: key.txid,
                index: key.index,
                time: delta.time,
                amount: delta.amount,
                prev_txid: delta.prev_txid,
                prev_out: delta.prev_out,
            })
            .collect()
    }
}

/// The pool's estimator as the fee commands read it, under its own lock alone.
struct PoolEstimator(Arc<FeeEstimator>);

fn bucket(b: EstimatorBucket) -> FeeBucket {
    FeeBucket {
        start: b.start,
        end: b.end,
        within_target: b.within_target,
        total_confirmed: b.total_confirmed,
        in_mempool: b.in_mempool,
        left_mempool: b.left_mempool,
    }
}

impl FeeEstimatorView for PoolEstimator {
    fn highest_target_tracked(&self, horizon: usize) -> u32 {
        self.0.highest_target_tracked(ALL_FEE_ESTIMATE_HORIZONS[horizon])
    }

    fn estimate_smart_fee(&self, conf_target: u32, conservative: bool) -> (i64, i32) {
        let mut calc = FeeCalculation::default();
        let fee = self.0.estimate_smart_fee(conf_target as i32, Some(&mut calc), conservative);
        (fee, calc.returned_target)
    }

    fn estimate_raw_fee(&self, conf_target: u32, threshold: f64, horizon: usize) -> RawFeeEstimate {
        let mut result = EstimationResult::default();
        let horizon = ALL_FEE_ESTIMATE_HORIZONS[horizon];
        let fee =
            self.0.estimate_raw_fee(conf_target as i32, threshold, horizon, Some(&mut result));
        RawFeeEstimate {
            fee_per_k: fee,
            decay: result.decay,
            scale: result.scale,
            pass: bucket(result.pass),
            fail: bucket(result.fail),
        }
    }
}

// Core: rpc/server_util.cpp:100-111, rpc/fees.cpp:86-87 at v24.0.2
impl FeeEstimation for ChainSlot {
    fn fee_estimator(&self) -> Option<Arc<dyn FeeEstimatorView>> {
        let estimator = self.read_pool(|_, pool| pool.fee_estimator().cloned())?;
        Some(Arc::new(PoolEstimator(estimator)))
    }

    fn fee_floors(&self) -> (i64, i64) {
        self.read_pool(|_, pool| (pool.get_min_fee(), pool.options().min_relay_feerate))
    }
}

impl MempoolDump for ChainSlot {
    fn dump_mempool(&self) -> MempoolDumpResult {
        let mempool = self.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(mempool) = mempool else {
            return MempoolDumpResult::NotLoaded;
        };
        if !mempool.load_tried() {
            return MempoolDumpResult::NotLoaded;
        }
        let dump = self.mempool_dump.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some((path, logger)) = dump else {
            return MempoolDumpResult::Failed;
        };
        if mempool.dump(&path, &logger) {
            MempoolDumpResult::Saved(path.to_string_lossy().into_owned())
        } else {
            MempoolDumpResult::Failed
        }
    }
}

/// `BroadcastTransaction`'s node: the pool [`ChainSlot`] holds from step 7, V's signals queue
/// the pool raises its events on, and the peer manager [`NetSlot`] holds from step 12.
pub(super) struct NodeBroadcast {
    pub(super) chain: Arc<ChainSlot>,
    pub(super) net: Arc<NetSlot>,
}

impl NodeBroadcast {
    fn pool(&self) -> Option<Arc<NodeMempool>> {
        self.chain.mempool.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

// Core: v24.0.2 src/validation.h:158-221
pub(crate) fn map_accept_result(result: MempoolAcceptResult) -> Processed {
    let accepted = || AcceptedTx {
        vsize: result.vsize,
        base_fee: result.base_fee,
        effective_feerate: result.effective_feerate,
        effective_includes: result.txids_fee_calculations,
    };
    match result.result_type {
        MempoolAcceptResultType::Valid => Processed::Valid(accepted()),
        MempoolAcceptResultType::Invalid => Processed::Invalid(
            TxValidationError::new(result.validation_result, result.reason)
                .with_debug(result.debug_message),
        ),
        MempoolAcceptResultType::MempoolEntry => Processed::MempoolEntry(accepted()),
        // Any exception out of `ProcessTransaction` is the RPC's `RPC_MISC_ERROR` with its `what`.
        // Core: v24.0.6 src/rpc/server.cpp:540-541
        MempoolAcceptResultType::Unavailable | MempoolAcceptResultType::DbError => {
            Processed::Unavailable(result.reason)
        }
    }
}

/// `handle`'s package acceptance as [`TxBroadcast::process_new_package`] answers it.
fn process_new_package(
    handle: &dyn MempoolHandle,
    txns: Vec<TxRef>,
    test_accept: bool,
) -> Result<PackageProcessed, NoVerdict> {
    let result = handle.process_new_package(txns, test_accept).map_err(|_| NoVerdict::Aborted)?;
    if let Some(what) = result.unavailable {
        return Err(NoVerdict::Unavailable(what));
    }
    let outcome = match result.state.result {
        PackageValidationResult::Unset => PackageOutcome::Unset,
        PackageValidationResult::Policy => PackageOutcome::Policy,
        PackageValidationResult::Tx => PackageOutcome::Tx,
        PackageValidationResult::MempoolError => PackageOutcome::MempoolError,
    };
    let tx_results =
        result.tx_results.into_iter().map(|(k, v)| (k, map_accept_result(v))).collect();
    Ok(PackageProcessed {
        outcome,
        reject_reason: result.state.reason,
        tx_results,
    })
}

// Core: v24.0.2 src/node/transaction.cpp:33-125
impl TxBroadcast for NodeBroadcast {
    fn has_mempool(&self) -> bool {
        self.pool().is_some()
    }

    fn has_peerman(&self) -> bool {
        self.net.shared().is_some()
    }

    /// The pool's admission path, MP1a-11's: its reply comes once the admission's events are on
    /// V's signals queue. The slot holds the pool only while its admission worker runs (attached
    /// after the load that attaches it, detached at shutdown before it stops), so a dropped reply
    /// is V's `Fatal` or `AbortNode`.
    fn broadcast(
        &self,
        tx: &TxRef,
        bypass_limits: bool,
        max_tx_fee: Option<i64>,
    ) -> Result<Broadcast, NoVerdict> {
        let pool = self.pool().ok_or(NoVerdict::NoMempool)?;
        let outcome = CallerCatches(Arc::clone(pool.pool()))
            .broadcast(Arc::clone(tx), bypass_limits, max_tx_fee)
            .map_err(|_| NoVerdict::Aborted)?;
        Ok(match outcome {
            PoolBroadcast::InChain => Broadcast::InChain,
            PoolBroadcast::InPool => Broadcast::InPool,
            PoolBroadcast::Processed(result) => Broadcast::Processed(map_accept_result(result)),
        })
    }

    /// A dropped reply means what it does for [`TxBroadcast::broadcast`].
    fn test_accept(&self, tx: &TxRef) -> Result<Processed, NoVerdict> {
        let handle = self.pool().ok_or(NoVerdict::NoMempool)?.caller_catches();
        let result = handle.test_accept(Arc::clone(tx), false).map_err(|_| NoVerdict::Aborted)?;
        Ok(map_accept_result(result))
    }

    // Core: v24.0.2 src/validation.cpp:1763-1790
    fn process_new_package(
        &self,
        txns: Vec<TxRef>,
        test_accept: bool,
    ) -> Result<PackageProcessed, NoVerdict> {
        let handle = self.pool().ok_or(NoVerdict::NoMempool)?.caller_catches();
        process_new_package(&*handle, txns, test_accept)
    }

    // Core: v24.0.2 src/txmempool.cpp:1878-1903
    fn prioritise(&self, txid: &TxHash, fee_delta: i64) -> bool {
        let Some(pool) = self.pool() else {
            return false;
        };
        pool.handle().prioritise(txid, fee_delta);
        true
    }

    fn add_unbroadcast(&self, txid: &TxHash) {
        if let Some(pool) = self.pool() {
            pool.handle().add_unbroadcast(txid);
        }
    }

    /// `CallFunctionInValidationInterfaceQueue` and its wait: a barrier on V's signals queue,
    /// behind the admission's `TransactionAddedToMempool`. A stopped signals thread has nothing
    /// left to run.
    // Core: v24.0.2 src/node/transaction.cpp:99-118
    fn sync_with_validation_queue(&self) {
        if let Some(pool) = self.pool() {
            let _ = pool.pool().signals().sync(&mut Blocking);
        }
        self.chain.drain_wallets();
    }

    fn relay_transaction(&self, txid: &TxHash) {
        if let Some(shared) = self.net.shared() {
            shared.relay_transaction(txid);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use dash_consensus::Amount;
    use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxOut, TxType};
    use dashd_chainstate::chain::{ActorReply, WaitError};
    use dashd_mempool::api::RelayRead;
    use dashd_mempool::testkit::FakeIsMempool;
    use dashd_mempool::types::{Package, PackageMempoolAcceptResult};

    use super::*;

    #[test]
    fn savemempool_refuses_before_load_is_tried() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mempool.dat");
        std::fs::write(&path, b"previous").unwrap();
        let slot = ChainSlot::default();
        let logger = Arc::new(crate::logging::Logger::new());
        slot.set_mempool_dump(path.clone(), &logger);
        assert!(matches!(slot.dump_mempool(), MempoolDumpResult::NotLoaded));
        slot.attach_mempool(Arc::new(NodeMempool::new(
            Default::default(),
            Default::default(),
            Arc::new(dash_clock::SystemClock),
        )));
        assert!(matches!(slot.dump_mempool(), MempoolDumpResult::NotLoaded));
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert!(!dir.path().join("mempool.dat.new").exists());
    }

    /// A pool whose package acceptance answers `package`, recording each call's `test_accept`.
    struct Packaged {
        reads: FakeIsMempool,
        package: PackageMempoolAcceptResult,
        asked: Mutex<Vec<bool>>,
    }

    impl MempoolHandle for Packaged {
        fn accept_async(&self, tx: TxRef, from: Option<u64>) -> ActorReply<MempoolAcceptResult> {
            self.reads.accept_async(tx, from)
        }

        fn accept(&self, tx: TxRef, bypass: bool) -> Result<MempoolAcceptResult, WaitError> {
            self.reads.accept(tx, bypass)
        }

        fn test_accept(&self, tx: TxRef, bypass: bool) -> Result<MempoolAcceptResult, WaitError> {
            self.reads.test_accept(tx, bypass)
        }

        fn test_accept_after(
            &self,
            tx: TxRef,
            first: dashd_mempool::api::TurnStart,
        ) -> ActorReply<Option<MempoolAcceptResult>> {
            self.reads.test_accept_after(tx, first)
        }

        fn accept_capped_async(&self, tx: TxRef, max: Amount) -> ActorReply<MempoolAcceptResult> {
            self.reads.accept_capped_async(tx, max)
        }

        fn process_new_package(
            &self,
            _: Package,
            test_accept: bool,
        ) -> Result<PackageMempoolAcceptResult, WaitError> {
            self.asked.lock().unwrap().push(test_accept);
            Ok(self.package.clone())
        }

        fn prioritise(&self, txid: &TxHash, fee_delta: Amount) {
            self.reads.prioritise(txid, fee_delta);
        }

        fn post_prioritise(&self, txid: &TxHash, fee_delta: Amount) {
            self.reads.post_prioritise(txid, fee_delta);
        }

        fn add_unbroadcast(&self, txid: &TxHash) {
            self.reads.add_unbroadcast(txid);
        }

        fn remove_unbroadcast(&self, txid: &TxHash, unchecked: bool) {
            self.reads.remove_unbroadcast(txid, unchecked);
        }

        fn with_relay_read(&self, f: &mut dyn FnMut(&dyn RelayRead)) {
            self.reads.with_relay_read(f);
        }
    }

    /// A package result carrying the pool's unavailable text is no verdict with that text, from
    /// a test-accept and from a submission alike.
    #[test]
    fn a_package_the_pool_cannot_answer_is_no_verdict_with_its_text() {
        let pool = Packaged {
            reads: FakeIsMempool::default(),
            package: PackageMempoolAcceptResult {
                unavailable: Some("package unavailable".into()),
                ..PackageMempoolAcceptResult::default()
            },
            asked: Mutex::default(),
        };
        let txns = vec![Arc::new(tx(2, TxType::Spend, vec![], vec![]))];
        for test_accept in [true, false] {
            assert_eq!(
                process_new_package(&pool, txns.clone(), test_accept),
                Err(NoVerdict::Unavailable("package unavailable".into())),
                "test_accept {test_accept}"
            );
        }
        assert_eq!(*pool.asked.lock().unwrap(), [true, false]);
    }

    fn tx(version: i16, tx_type: TxType, inputs: Vec<TxIn>, payload: Vec<u8>) -> Tx {
        let outputs = vec![TxOut::from_duffs(10_000, vec![0x51].into())];
        Tx::new(Transaction::new(version, tx_type, inputs, outputs, 0, payload))
    }

    // Core: v24.0.7 src/rpc/mempool.cpp:441-448, :505-515, :636-652
    #[test]
    fn relatives_and_spenders_read_diamond_pool_in_txid_order() {
        use std::collections::BTreeSet;

        use dashd_mempool::pool::EntryMetadata;

        let make = |inputs: &[OutPoint], outputs: usize| {
            let ins = inputs.iter().map(|op| TxIn::new(*op, vec![].into(), u32::MAX)).collect();
            let outs = (0..outputs)
                .map(|i| TxOut::from_duffs(10_000 + i as i64, vec![0x51].into()))
                .collect();
            Arc::new(Tx::new(Transaction::new(1, TxType::Spend, ins, outs, 0, vec![])))
        };

        let ext1 = OutPoint::new(TxHash::from([1; 32]), 0);
        let ext2 = OutPoint::new(TxHash::from([2; 32]), 0);
        let a = make(&[ext1], 2);
        let b = make(&[OutPoint::new(a.txid(), 0)], 1);
        let c = make(&[OutPoint::new(a.txid(), 1)], 1);
        let d = make(&[OutPoint::new(b.txid(), 0), OutPoint::new(c.txid(), 0)], 1);
        let e = make(&[OutPoint::new(d.txid(), 0)], 1);
        let f = make(&[ext2], 1);

        let slot = ChainSlot::default();
        assert_eq!(slot.relatives(&a.txid(), Relatives::Ancestors), None);
        assert_eq!(slot.spenders(&[ext1]), vec![None]);

        let node = Arc::new(NodeMempool::new(
            Default::default(),
            Default::default(),
            Arc::new(dash_clock::SystemClock),
        ));
        {
            let mut state = node.pool().write();
            let mn_list = dash_dml::MnList::default_pre_dip3();
            for tx in [&a, &b, &c, &d, &e, &f] {
                let entry = state.new_entry(Arc::clone(tx), EntryMetadata::default());
                state.add_unchecked(entry, &mn_list);
            }
        }
        slot.attach_mempool(node);

        let ids = |which: Relatives, txid: TxHash| -> Vec<TxHash> {
            let list = slot.relatives(&txid, which).expect("tx in pool");
            assert!(list.windows(2).all(|w| w[0].txid < w[1].txid), "txid order");
            list.into_iter().map(|v| v.txid).collect()
        };
        let sorted = |xs: &[TxHash]| -> Vec<TxHash> {
            xs.iter().copied().collect::<BTreeSet<_>>().into_iter().collect()
        };

        let (ta, tb, tc, td, te, tf) = (a.txid(), b.txid(), c.txid(), d.txid(), e.txid(), f.txid());
        let expected = [
            (ta, vec![], vec![tb, tc, td, te]),
            (tb, vec![ta], vec![td, te]),
            (tc, vec![ta], vec![td, te]),
            (td, vec![ta, tb, tc], vec![te]),
            (te, vec![ta, tb, tc, td], vec![]),
            (tf, vec![], vec![]),
        ];
        for (txid, anc, desc) in expected {
            assert_eq!(ids(Relatives::Ancestors, txid), sorted(&anc), "ancestors of {txid}");
            let got_desc = ids(Relatives::Descendants, txid);
            assert!(!got_desc.contains(&txid), "root excluded from descendants");
            assert_eq!(got_desc, sorted(&desc), "descendants of {txid}");
        }

        let missing = TxHash::from([9; 32]);
        assert_eq!(slot.relatives(&missing, Relatives::Ancestors), None);
        assert_eq!(slot.relatives(&missing, Relatives::Descendants), None);

        let queried = [
            OutPoint::new(ta, 0),
            OutPoint::new(ta, 1),
            OutPoint::new(te, 0),
            OutPoint::new(ta, 0),
            OutPoint::new(tb, 0),
            OutPoint::new(tc, 0),
            OutPoint::new(td, 0),
            OutPoint::new(tf, 0),
            ext1,
            ext2,
            OutPoint::new(missing, 0),
        ];
        assert_eq!(
            slot.spenders(&queried),
            vec![
                Some(tb),
                Some(tc),
                None,
                Some(tb),
                Some(td),
                Some(td),
                Some(te),
                None,
                Some(ta),
                Some(tf),
                None,
            ]
        );
    }
}
