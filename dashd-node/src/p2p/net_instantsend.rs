//! LK1b-IN: `NetInstantSend` in the node, the first of Core's `m_handlers`. Step 7c builds it
//! over the load's InstantSend parts ([`IsNetParts`]) once the processor's shared half exists,
//! and registers its `isdlock` handler before `NetQuorum` and `NetDKG`; step 10a starts its
//! `isman` worker, which `InterruptHandlers` interrupts and `StopHandlers` joins.
// Core: v24.0.0 src/init.cpp:2198, :2360, :291-293, :337; src/net_processing.cpp:1690-1729;
// src/instantsend/net_instantsend.cpp:238-301, :425-445

use std::fmt;
use std::sync::Arc;
use std::thread::JoinHandle;

use dash_chain::ChainReader;
use dash_consensus::Tx;
use dash_consensus::primitives::TxHash;
use dash_evo::locks::{QuorumScanView, ScanLookup, isdlock_hash};
use dash_kv::{ErrorKind, GlobalFailStop, StoreError};
use dash_num::Hash256;
use dash_p2p::CommandString;
use dash_p2p::policy::{DBWRAPPER_ERROR, Throw};
use dash_p2p_core::{InvType, Inventory, IsdLock};
use dash_params::{ChainSetup, LlmqType};
use dash_primitives::{BlockHash, QuorumHash};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec as _;
use dashd_chainstate::chain::{ChainHandle, ValidationSignals, WeakSignals};
use dashd_chainstate::store::AbortSink;
use dashd_chainstate::store::sites::UNCAUGHT_SITE;
use dashd_locks::is::batch::{IsPassView, PassBody};
use dashd_locks::is::db::is_latch_echo;
use dashd_locks::is::listener::IsFaults;
use dashd_locks::is::manager::IsManager;
use dashd_locks::is::manager::NodeId;
use dashd_locks::is::net::{IsNetError, NetInstantSend};
use dashd_locks::is::process::{IsNotify, IsProcessor, IsProcessorParts, VChain};
use dashd_locks::is::seams::{ChainLockReads, IsPeers, TxLookup};
use dashd_locks::is::verify::{NodeQuorumView, NodeViewError};
use dashd_locks::is::worker::ThreadInterrupt;
use dashd_locks::is::{IsLockHash, IsTipCache};
use dashd_mempool::is::IsMempool;
use dashd_p2p::processing::registry::CoreHandler;
use dashd_p2p::processing::relay::Related;
use dashd_p2p::processing::seams::IsLockLookup;
use dashd_p2p::{HandlerCx, NetHandler, Shared};

use crate::host::{print_exception_continue, trace_thread};
use crate::instantsend::{IsParts, KeptRead, trip_and_abort};
use crate::signing::shares::StrongRng;

const COMMANDS: [CommandString; 1] = [CommandString::ISDLOCK];

fn inv(hash: &IsLockHash) -> Inventory {
    Inventory::new(InvType::IsdLock, Hash256::from_lendian(*hash))
}

/// What step 7c builds `NetInstantSend` from, besides the processor's shared half.
pub struct IsNetParts {
    pub is: IsParts,
    pub params: Arc<ChainSetup>,
    pub chain: ChainHandle,
    pub chainlocks: Arc<dyn ChainLockReads>,
    pub txs: Arc<dyn TxLookup>,
    /// NetInstantSend's `m_mempool`.
    pub mempool: Option<Arc<dyn IsMempool>>,
    /// `active_ctx`: whether NetInstantSend has an `m_signer`.
    pub masternode: bool,
    /// The message thread's IS store reads.
    pub reads: Arc<IsPeerReads>,
    /// The node's signals, which take `NotifyTransactionLock`.
    pub signals: ValidationSignals,
}

impl IsNetParts {
    /// The peer manager's `m_isman` reads over these parts.
    pub fn peer_lookup(&self) -> NodeIsLocks {
        NodeIsLocks {
            manager: Arc::clone(&self.is.manager),
            reads: Arc::clone(&self.reads),
        }
    }

    /// `m_isman.TransactionIsRemoved` for the transaction intake's rejections.
    pub fn tx_removal(&self) -> IsTxRemoval {
        IsTxRemoval {
            is: self.is.clone(),
            reads: Arc::clone(&self.reads),
        }
    }

    /// `NetInstantSend` over these parts, reaching peers through `shared`, its handler and its
    /// worker, not started. Its lock processor asks V through `chain`, finds transactions through
    /// `txs`, removes the pool's conflicts from `mempool` and queues its lock signal on `signals`;
    /// on a masternode `m_signer` is [`IsParts::signer`], which step 7c sets.
    pub fn build(self, shared: &Arc<Shared>) -> (NetIsHandler, IsWorker) {
        let peers: Arc<dyn IsPeers> = Arc::new(NodeIsPeers(Arc::clone(shared)));
        // Core: v24.0.0 src/init.cpp:2198
        let signer = self.masternode.then(|| self.is.signer.seam()).flatten();
        let processor = Arc::new(IsProcessor::new(IsProcessorParts {
            manager: Arc::clone(&self.is.manager),
            txs: self.txs,
            chain: Arc::new(VChain(self.chain.clone())),
            chainlocks: self.chainlocks,
            recsigs: Arc::clone(&self.is.recsigs) as _,
            peers: Arc::clone(&peers),
            signer: signer.clone(),
            mempool: self.mempool,
            notify: Arc::new(QueuedIsNotify(self.signals.downgrade())),
            resolving: Arc::clone(&self.is.resolving),
            is_llmq: self.params.consensus.llmq_type_dip0024_instant_send,
        }));
        let net = Arc::new(NetInstantSend::new(
            Arc::clone(&self.params),
            Arc::clone(&self.is.manager),
            peers,
            Arc::clone(&self.is.recsigs) as _,
            processor,
            signer,
        ));
        let handler = NetIsHandler {
            net: Arc::clone(&net),
            tree: TreeView(self.chain.reader().clone()),
            reads: self.reads,
        };
        let worker = IsWorker {
            net,
            passes: NodePasses {
                chain: self.chain,
                params: self.params,
                tip: self.is.tip.clone(),
            },
            interrupt: Arc::default(),
            thread: None,
        };
        (handler, worker)
    }
}

/// `GetMainSignals().NotifyTransactionLock(tx, islock)` from the lock processor's worker: queued,
/// never waiting on V or the signals thread. Held weakly, as a listener may hold the processor.
// Core: v24.0.3 src/instantsend/net_instantsend.cpp:411; src/validationinterface.cpp:279-285
pub struct QueuedIsNotify(pub WeakSignals);

impl IsNotify for QueuedIsNotify {
    fn notify_transaction_lock(&self, tx: &Arc<Tx>, islock: &Arc<IsdLock>) {
        if let Some(signals) = self.0.upgrade() {
            signals.notify_transaction_lock(Arc::clone(tx), Arc::clone(islock));
        }
    }
}

/// `TransactionIsRemoved` from the transaction intake: an unlocked transaction stops being
/// tracked; a locked one keeps its lock. A store failure is the `dbwrapper_error`
/// [`IsPeerReads`] throws, which `ProcessMessages` catches.
// Core: v24.0.5 src/instantsend/instantsend.cpp:133-146; src/net_processing.cpp:5031, :5065, :5958-5959
pub struct IsTxRemoval {
    is: IsParts,
    reads: Arc<IsPeerReads>,
}

impl IsTxRemoval {
    pub fn transaction_is_removed(&self, tx: &Tx) -> Result<(), Throw> {
        self.reads.read(self.is.manager.transaction_is_removed(tx))
    }
}

/// `m_peer_manager` as NetInstantSend reaches it, from the message thread and the worker.
pub struct NodeIsPeers(pub Arc<Shared>);

impl IsPeers for NodeIsPeers {
    // Core: v24.0.0 src/net_processing.cpp:6919-6923 PeerMisbehaving
    fn misbehaving(&self, node: NodeId, score: i32) {
        self.0.misbehaving(node, score, "");
    }

    // Core: v24.0.0 src/net_processing.cpp:6930-6935 PeerEraseObjectRequest
    fn erase_object_request(&self, node: NodeId, hash: &IsLockHash) {
        self.0.erase_object_request(node, &inv(hash));
    }

    // Core: v24.0.0 src/net_processing.cpp:6974-6977 PeerForgetObjectRequest
    fn forget_object_request(&self, hash: &IsLockHash) {
        self.0.forget_object_request(&inv(hash));
    }

    // Core: v24.0.0 src/net_processing.cpp:6989-6992 PeerRelayInvFiltered
    fn relay_inv_filtered_tx(&self, hash: &IsLockHash, tx: &Arc<Tx>) {
        self.0.relay_inv_filtered(&inv(hash), Related::Tx(tx));
    }

    // Core: v24.0.0 src/net_processing.cpp:6989-6992 PeerRelayInvFiltered
    fn relay_inv_filtered_txid(&self, hash: &IsLockHash, txid: &TxHash) {
        self.0.relay_inv_filtered(&inv(hash), Related::Hash(*txid));
    }

    // Core: v24.0.0 src/net_processing.cpp:7009-7012 PeerAskPeersForTransaction
    fn ask_peers_for_transaction(&self, txid: &TxHash) {
        self.0.handle().ask_peers_for_transaction(*txid);
    }
}

/// The message checks' view: `ResolveCycleHeight`'s `LookupBlockIndex` over V's block tree,
/// read past V, which is all they read.
// Core: v24.0.0 src/instantsend/net_instantsend.cpp:40-55, :74-88
struct TreeView(ChainReader);

fn unread() -> NodeViewError {
    NodeViewError::Inconsistent("the message checks read no quorum".to_owned())
}

impl QuorumScanView for TreeView {
    type Error = NodeViewError;

    fn tip_height(&self) -> u32 {
        0
    }

    fn scan(&self, _: LlmqType, _: u32) -> Result<ScanLookup, NodeViewError> {
        Err(unread())
    }

    fn scan_at_tip(&self, _: LlmqType, _: usize) -> Result<ScanLookup, NodeViewError> {
        Err(unread())
    }

    fn block_height(&self, hash: &BlockHash) -> Result<Option<u32>, NodeViewError> {
        let chain = |e: dash_chain::ChainError| NodeViewError::Chain(e.to_string());
        let Some(id) = self.0.try_lookup(hash).map_err(chain)? else {
            return Ok(None);
        };
        Ok(self.0.try_entry(id).map_err(chain)?.map(|e| e.height))
    }

    fn quorum(
        &self,
        _: LlmqType,
        _: &QuorumHash,
    ) -> Result<Option<dash_evo::locks::QuorumStatus>, NodeViewError> {
        Err(unread())
    }
}

/// The thread a read that escaped `ProcessMessages`' catch ends, as `TraceThread` names it.
// Core: v24.0.2 src/net.cpp:4126
const MSGHAND: &str = "msghand";

/// A fault inside `ProcessMessage`: Core's `ProcessMessages` catches the thrown store or chain
/// error and logs it, and the peer stays unscored.
// Core: v24.0.0 src/net_processing.cpp:5945-5962 ProcessMessages; src/dbwrapper.h:46
fn thrown<E: fmt::Display>(e: &IsNetError<E>) -> Throw {
    let type_name = match e {
        IsNetError::Store(_) => DBWRAPPER_ERROR,
        IsNetError::View(_) | IsNetError::UnknownLlmqType(_) => "St13runtime_error",
    };
    Throw {
        what: format!("NetInstantSend: {e}").into(),
        type_name,
    }
}

/// NetInstantSend's `ProcessMessage`.
pub struct NetIsHandler {
    net: Arc<NetInstantSend>,
    tree: TreeView,
    reads: Arc<IsPeerReads>,
}

impl NetHandler for NetIsHandler {
    fn commands(&self) -> &'static [CommandString] {
        &COMMANDS
    }

    fn core_handler(&self) -> Option<CoreHandler> {
        Some(CoreHandler::NetInstantSend)
    }

    /// The gate and the read at Core's read point, so a payload that does not decode is the
    /// exception boundary's, then the rest under the read's BLS scheme.
    // Core: v24.0.0 src/instantsend/net_instantsend.cpp:238-289
    fn process_message(
        &mut self,
        cx: &mut HandlerCx<'_>,
        _cmd: &CommandString,
        payload: &[u8],
    ) -> Result<(), Throw> {
        if !self.net.manager().is_instant_send_enabled() {
            return Ok(());
        }
        let _: IsdLock = cx.read(&mut &payload[..])?;
        let read = cx.ctx.bls();
        self.net
            .process_message(&self.tree, cx.id(), payload, read)
            .map(drop)
            .map_err(|e| thrown(&e))
    }

    // Core: v24.0.2 src/net_processing.cpp:2446-2447; src/instantsend/instantsend.cpp:355-364
    fn try_already_have(&self, inv: &Inventory) -> Result<bool, Throw> {
        if inv.inv_type() != InvType::IsdLock {
            return Ok(false);
        }
        self.reads.read(self.net.manager().already_have(&inv.inv_hash().to_lendian()))
    }
}

/// The IS store's reads on the message thread. A failed one is the `dbwrapper_error` Core's
/// `CDBWrapper` throws, logged as it logs one. The error is kept: when it escapes
/// `ProcessMessages`' catch, it ends the node through `faults`, as `TraceThread`'s rethrow ends
/// dashd.
// Core: v24.0.2 src/dbwrapper.h:292-297; src/util/thread.cpp:18-25
pub struct IsPeerReads {
    faults: Arc<dyn IsFaults>,
    kept: KeptRead,
}

impl IsPeerReads {
    /// The reads over `kept`, which the pool's accept reads share: an orphan's admission throws
    /// outside `ProcessMessage`'s catch too.
    pub fn new(faults: Arc<dyn IsFaults>, kept: KeptRead) -> Arc<Self> {
        Arc::new(Self {
            faults,
            kept,
        })
    }

    fn read<T>(&self, read: Result<T, StoreError>) -> Result<T, Throw> {
        read.map_err(|e| self.kept.throw(e))
    }

    /// `thrown` left the message thread: `TraceThread`'s banner without its stack, then the
    /// kept read's error (or `thrown`'s text when no read is kept) ends the node.
    // Core: v24.0.2 src/util/system.cpp:783-788; src/stacktraces.cpp:685-726
    pub(crate) fn uncaught(&self, thrown: &Throw) {
        let what = format!("Exception: type=dbwrapper_error, what=\"{}\"", thrown.what);
        print_exception_continue(MSGHAND, &what);
        let e = self.kept.take(&thrown.what).unwrap_or_else(|| {
            StoreError::engine("llmq/isdb", ErrorKind::Other, thrown.what.to_string())
        });
        self.faults.failed(MSGHAND, &e);
    }
}

/// The peer manager's reads of `m_isman`: `getdata`'s lock by hash, the locks after a filtered
/// block's matched transactions, the `mempool` reply's lock invs, and a transaction's
/// `AlreadyHave`, each through [`IsPeerReads`].
// Core: v24.0.2 src/net_processing.cpp:2404-2406, :2862-2864, :3054-3058, :6659-6664;
// src/instantsend/instantsend.cpp:366-426
pub struct NodeIsLocks {
    manager: Arc<IsManager>,
    reads: Arc<IsPeerReads>,
}

impl NodeIsLocks {
    fn by_txid(&self, txid: &TxHash) -> Result<Option<IsdLock>, Throw> {
        self.reads.read(self.manager.get_instant_send_lock_by_txid(txid))
    }
}

fn encoded(islock: &IsdLock) -> Vec<u8> {
    let mut out = Vec::new();
    islock.encode(&mut out);
    out
}

impl IsLockLookup for NodeIsLocks {
    fn islock_by_txid(&self, txid: &TxHash) -> Result<Option<Vec<u8>>, Throw> {
        Ok(self.by_txid(txid)?.as_ref().map(encoded))
    }

    fn islock_hash_by_txid(&self, txid: &TxHash) -> Result<Option<[u8; 32]>, Throw> {
        Ok(self.by_txid(txid)?.as_ref().map(isdlock_hash))
    }

    fn islock_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, Throw> {
        Ok(self.reads.read(self.manager.get_instant_send_lock_by_hash(hash))?.as_ref().map(encoded))
    }

    fn is_waiting_for_tx(&self, txid: &TxHash) -> bool {
        self.manager.is_waiting_for_tx(txid)
    }

    fn is_locked(&self, txid: &TxHash) -> Result<bool, Throw> {
        self.reads.read(self.manager.is_locked(txid))
    }

    fn uncaught(&self, thrown: Throw) {
        self.reads.uncaught(&thrown);
    }
}

/// A pass's view: [`NodeQuorumView`] with the InstantSend tip cache, in one `OnV` turn, under
/// V's published BLS scheme; the quorums its scans meet are built after the turn (BL-1072).
// Core: v24.0.0 src/instantsend/net_instantsend.cpp:116-160
#[derive(Clone)]
pub struct NodePasses {
    chain: ChainHandle,
    params: Arc<ChainSetup>,
    tip: IsTipCache,
}

#[cfg(feature = "test-support")]
impl NodePasses {
    /// The passes over `chain` with the InstantSend tip cache `tip`: the SUT's ISLOCK op runs its
    /// batch on them.
    pub(crate) fn new(chain: ChainHandle, params: Arc<ChainSetup>, tip: IsTipCache) -> NodePasses {
        NodePasses {
            chain,
            params,
            tip,
        }
    }
}

impl IsPassView for NodePasses {
    type Error = NodeViewError;

    fn with_pass<T: Send + 'static>(
        &self,
        f: impl PassBody<NodeViewError, T>,
    ) -> Result<T, IsNetError<NodeViewError>> {
        let (params, tip) = (Arc::clone(&self.params), self.tip.clone());
        self.chain
            .on_v_built(move |o, q| {
                let view =
                    NodeQuorumView::new(o, q, &params).map_err(IsNetError::View)?.with_is_tip(&tip);
                let scheme = view.bls();
                f(&view, scheme)
            })
            .recv()
            .map_err(|_| IsNetError::View(NodeViewError::Chain(V_STOPPED.to_owned())))?
            .map_err(|e| IsNetError::View(NodeViewError::Members(e)))?
    }
}

const V_STOPPED: &str = "the chainstate has stopped";

/// The `isman` worker: [`NetInstantSend::work_thread_main`] on its own thread.
pub struct IsWorker {
    net: Arc<NetInstantSend>,
    passes: NodePasses,
    interrupt: Arc<ThreadInterrupt>,
    thread: Option<JoinHandle<()>>,
}

impl IsWorker {
    /// `NetInstantSend::Interrupt`, for `InterruptHandlers`.
    // Core: v24.0.0 src/instantsend/net_instantsend.h:65
    pub fn interrupter(&self) -> Arc<dyn Fn() + Send + Sync> {
        let interrupt = Arc::clone(&self.interrupt);
        Arc::new(move || interrupt.interrupt())
    }

    /// `NetInstantSend::Start`: the `isman` thread. A tick's fault ends it, but for V having
    /// stopped or a latched IsDb's echo (`worker_ended`). Core's `TraceThread` rethrows, so the
    /// process ends there:
    /// the fault trips `latch` at [`UNCAUGHT_SITE`] and, when that trip won, aborts the node once
    /// through `abort` (BL-1025).
    ///
    /// # Errors
    ///
    /// The thread could not be spawned.
    ///
    /// # Panics
    ///
    /// On a second start.
    // Core: v24.0.0 src/instantsend/net_instantsend.cpp:291-299; v24.0.2 src/util/thread.cpp:18-25
    pub fn start(
        &mut self,
        latch: GlobalFailStop,
        abort: Arc<dyn AbortSink>,
    ) -> std::io::Result<()> {
        assert!(self.thread.is_none(), "isman started twice");
        let (net, interrupt) = (Arc::clone(&self.net), Arc::clone(&self.interrupt));
        let passes = self.passes.clone();
        self.thread = Some(trace_thread("isman", move || {
            let mut rng = StrongRng::default();
            let ended = net.work_thread_main(&passes, &*interrupt, &mut rng);
            worker_ended(ended, &latch, &*abort);
        })?);
        Ok(())
    }

    /// Stops `isman` where its running tick ends. [`Self::start`] starts it again.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn stop(&mut self) {
        self.interrupt.interrupt();
        self.thread.take().expect("isman runs").join().expect("isman ends");
        self.interrupt.reset();
    }
}

/// What `isman`'s end reports: nothing for a clean stop, for V having stopped, whose fault V
/// reported, or for a latched IsDb's echo, whose cause reports it; any other fault trips `latch`
/// at [`UNCAUGHT_SITE`] and aborts once.
fn worker_ended(
    ended: Result<(), IsNetError<NodeViewError>>,
    latch: &GlobalFailStop,
    abort: &dyn AbortSink,
) {
    let e = match ended {
        Ok(()) => return,
        Err(IsNetError::View(NodeViewError::Chain(e))) if e == V_STOPPED => return,
        Err(IsNetError::Store(e)) if is_latch_echo(&e) => return,
        Err(e) => e,
    };
    let kind = match &e {
        IsNetError::Store(e) => e.kind().unwrap_or(ErrorKind::Other),
        _ => ErrorKind::Other,
    };
    let message = format!("NetInstantSend::WorkThreadMain: {e}");
    trip_and_abort(latch, abort, UNCAUGHT_SITE, kind, message);
}

/// `NetInstantSend::Stop`: interrupts `isman`, then joins it.
// Core: v24.0.0 src/instantsend/net_instantsend.cpp:301-311
impl Drop for IsWorker {
    fn drop(&mut self) {
        self.interrupt.interrupt();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use dash_evo::spork::SporkId;
    use dash_kv::{
        AbortMark, Cf, Commit, DbSchema, ErrorKind, GlobalFailStop, KvEngine, KvRead, MemoryBatch,
        MemoryEngine, MemorySnapshot, RecordingSink, Result as KvResult,
    };
    use dashd_chainstate::chain::{Blocking, RecordingAbort, SignalsThread, ValidationInterface};
    use dashd_chainstate::flush::{Kept, kept};
    use dashd_locks::is::db::{IsDb, SCHEMA};
    use dashd_locks::is::lock_inputs;
    use dashd_mempool::is::IsReadFault;

    use super::*;

    /// A memory IS store whose point reads fail while `failing` is set.
    pub(crate) struct FailingReads {
        inner: MemoryEngine,
        pub(crate) failing: AtomicBool,
    }

    /// IS parts over a [`FailingReads`] store, InstantSend enabled.
    pub(crate) fn failing_parts() -> (IsParts, Arc<FailingReads>) {
        let p = crate::chain::tests::regtest();
        let clock = crate::chain::tests::clock_at(&p);
        let args = crate::init::test_args(&[
            "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        ]);
        let sporks = crate::sporks::spork_manager(&args, &p, Arc::clone(&clock)).expect("sporks");
        sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).expect("signed");
        let engine = Arc::new(FailingReads {
            inner: MemoryEngine::new(&SCHEMA),
            failing: AtomicBool::new(false),
        });
        let db = Arc::new(IsDb::open(Arc::clone(&engine)).unwrap());
        (IsParts::new(db as _, sporks, Arc::default(), clock as _), engine)
    }

    impl FailingReads {
        fn check(&self) -> KvResult<()> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(StoreError::engine("memory", ErrorKind::Io, "injected read"));
            }
            Ok(())
        }
    }

    impl KvRead for FailingReads {
        fn get(&self, cf: Cf, key: &[u8]) -> KvResult<Option<Vec<u8>>> {
            self.check()?;
            self.inner.get(cf, key)
        }

        fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> KvResult<Vec<Option<Vec<u8>>>> {
            self.check()?;
            self.inner.multi_get(cf, keys)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: Cf,
            prefix: &[u8],
        ) -> impl Iterator<Item = KvResult<(Vec<u8>, Vec<u8>)>> + 'a {
            self.inner.iter_prefix(cf, prefix)
        }
    }

    impl KvEngine for FailingReads {
        type Batch = MemoryBatch;
        type Snapshot<'a> = MemorySnapshot;

        fn schema(&self) -> &'static DbSchema {
            self.inner.schema()
        }

        fn batch(&self) -> MemoryBatch {
            self.inner.batch()
        }

        fn write(&self, batch: MemoryBatch, commit: Commit) -> KvResult<()> {
            self.inner.write(batch, commit)
        }

        fn sync_wal(&self) -> KvResult<()> {
            self.inner.sync_wal()
        }

        fn flush_memtables(&self) -> KvResult<()> {
            self.inner.flush_memtables()
        }

        fn snapshot(&self) -> MemorySnapshot {
            self.inner.snapshot()
        }

        fn approximate_size(&self, cf: Cf) -> KvResult<u64> {
            self.inner.approximate_size(cf)
        }
    }

    /// A failed read of the IS store is Core's `dbwrapper_error`, the node running on while
    /// `ProcessMessages` catches it; one that escapes the catch trips the latch and aborts once.
    // Core: v24.0.2 src/dbwrapper.cpp:261-269; src/net_processing.cpp:5945-5961;
    // src/util/thread.cpp:18-25
    #[test]
    fn a_failed_lock_read_throws_and_only_an_uncaught_one_ends_the_node() {
        let p = crate::chain::tests::regtest();
        let (parts, engine) = failing_parts();
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let locks = NodeIsLocks {
            manager: Arc::clone(&parts.manager),
            reads: IsPeerReads::new(
                crate::instantsend::node_faults(latch.clone(), Arc::clone(&sink) as _),
                parts.kept.clone(),
            ),
        };
        let txid = TxHash::from([5; 32]);
        assert_eq!(locks.islock_by_hash(&[3; 32]), Ok(None), "the store reads");

        engine.failing.store(true, Ordering::SeqCst);
        let thrown = Throw {
            what: "Fatal LevelDB error: memory error (Io): injected read".into(),
            type_name: "15dbwrapper_error",
        };
        assert_eq!(locks.islock_by_hash(&[4; 32]), Err(thrown.clone()));
        assert_eq!(locks.islock_by_txid(&txid), Err(thrown.clone()));
        assert_eq!(locks.islock_hash_by_txid(&txid), Err(thrown.clone()));
        assert_eq!(locks.is_locked(&txid), Err(thrown.clone()));
        assert_eq!(latch.tripped(), None, "a caught read leaves the node running");
        assert!(sink.marks().is_empty());

        locks.uncaught(thrown.clone());
        let tripped = latch.tripped().expect("the uncaught read latched the node");
        assert_eq!(tripped.message, "msghand: memory error (Io): injected read");
        // `msghand`'s rethrow ends Core's process: no shutdown flush runs (BL-1022).
        assert_eq!(kept(tripped), Kept::Assert);
        let marks = sink.marks();
        assert_eq!(marks.len(), 1, "{marks:?}");
        assert!(matches!(&marks[0], AbortMark::AbortNode { log, .. } if *log == tripped.message));
        locks.uncaught(thrown.clone());
        assert_eq!(sink.marks().len(), 1, "the latch has tripped: no second abort");

        // BL-1026: thrown, the pool's conflict and evidence reads trip nothing and keep the read
        // for an uncaught report; reported, as the mining and pin reads are, they keep the
        // store's class.
        let caught = GlobalFailStop::new();
        let hooks = parts.accept_hooks(
            p.consensus.llmq_type_dip0024_instant_send,
            caught.clone(),
            Arc::new(RecordingSink::default()),
        );
        let tx = spending(txid);
        let what = thrown.what.to_string();
        assert_eq!(hooks.conflicting_lock(&tx, IsReadFault::Throw), Err(what.clone()));
        assert_eq!(hooks.has_instant_send_evidence(&tx, IsReadFault::Throw), Err(what));
        assert_eq!(caught.tripped(), None);
        let kept_read = parts.kept.take(&thrown.what).map(|e| e.to_string());
        assert_eq!(kept_read.as_deref(), Some("memory error (Io): injected read"));
        for read in 0..3 {
            let reported = GlobalFailStop::new();
            let hooks = parts.accept_hooks(
                p.consensus.llmq_type_dip0024_instant_send,
                reported.clone(),
                Arc::new(RecordingSink::default()),
            );
            match read {
                0 => assert_eq!(hooks.is_locked(&txid, IsReadFault::Report), Ok(false)),
                1 => assert_eq!(hooks.conflicting_lock(&tx, IsReadFault::Report), Ok(None)),
                _ => {
                    assert_eq!(hooks.has_instant_send_evidence(&tx, IsReadFault::Report), Ok(false))
                }
            }
            assert_eq!(reported.tripped().map(kept), Some(Kept::Store), "read {read}");
        }
    }

    fn spending(txid: TxHash) -> Tx {
        use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};
        let input = TxIn::new(OutPoint::new(txid, 0), Default::default(), u32::MAX);
        Tx::new(Transaction::new(1, TxType::new(0), vec![input], vec![], 0, vec![]))
    }

    /// BL-1026: an orphan's admission throws outside `ProcessMessage`'s catch. The node ends on
    /// the error the pool's read kept, at the uncaught site; a latched IsDb's echo reports
    /// nothing, as its own caller reported the failure.
    // Core: v24.0.6 src/net_processing.cpp:5904, :5945; src/util/thread.cpp:16-25
    #[test]
    fn an_uncaught_admission_ends_the_node_on_its_kept_read() {
        let kept_read = KeptRead::default();
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let reads = IsPeerReads::new(
            crate::instantsend::node_faults(latch.clone(), Arc::clone(&sink) as _),
            kept_read.clone(),
        );
        let thrown = kept_read.throw(crate::instantsend::latch_echo());
        reads.uncaught(&Throw::dbwrapper_error(thrown.what.into_owned()));
        assert_eq!(latch.tripped(), None, "an echo reports nothing");

        let e = StoreError::engine("memory", ErrorKind::Io, "injected read");
        let thrown = kept_read.throw(e);
        reads.uncaught(&Throw::dbwrapper_error(thrown.what.into_owned()));
        let tripped = latch.tripped().expect("the uncaught admission latched the node");
        assert_eq!((tripped.kind, tripped.site), (ErrorKind::Io, UNCAUGHT_SITE));
        assert_eq!(tripped.message, "msghand: memory error (Io): injected read");
        assert_eq!(kept(tripped), Kept::Assert);
        assert_eq!(sink.marks().len(), 1);
    }

    /// BL-1198: a read a caught throw kept is not the one a later uncaught throw names: the report
    /// reads the uncaught throw's own text.
    #[test]
    fn an_uncaught_throw_does_not_name_a_caught_throws_kept_read() {
        let kept_read = KeptRead::default();
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let reads = IsPeerReads::new(
            crate::instantsend::node_faults(latch.clone(), Arc::clone(&sink) as _),
            kept_read.clone(),
        );
        let _caught = kept_read.throw(StoreError::engine("memory", ErrorKind::Io, "caught read"));
        reads.uncaught(&Throw::dbwrapper_error("Fatal LevelDB error: later read"));
        let tripped = latch.tripped().expect("the uncaught throw latched the node");
        assert_eq!((tripped.kind, tripped.site), (ErrorKind::Other, UNCAUGHT_SITE));
        let message = "msghand: llmq/isdb error (Other): Fatal LevelDB error: later read";
        assert_eq!(tripped.message, message);
    }

    /// The pool's accept hooks read the recovered signatures bound to these parts, under the
    /// chain's DIP0024 InstantSend type: a recovered input-lock signature over the transaction is
    /// evidence, one over another txid on the same input is not.
    // Core: v24.0.5 src/evo/chainhelper.cpp:99-109
    #[test]
    fn the_accept_hooks_read_the_bound_recovered_sigs_under_the_dip0024_type() {
        use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};
        use dash_params::LlmqType;
        use dash_pkc::bls::BlsSigBytes;
        use dash_primitives::QuorumHash;
        use dashd_locks::is::listener::input_lock_request_id;
        use dashd_locks::is::seams::{RecoveredSigs, SignRequestId};

        struct OneRecSig {
            llmq_type: LlmqType,
            id: SignRequestId,
            msg_hash: [u8; 32],
        }
        impl RecoveredSigs for OneRecSig {
            fn truncate(&self, _: LlmqType, _: &SignRequestId) -> KvResult<()> {
                Ok(())
            }
            fn get_recovered_sig(
                &self,
                llmq_type: LlmqType,
                id: &SignRequestId,
                msg_hash: &[u8; 32],
            ) -> Option<(QuorumHash, BlsSigBytes)> {
                (llmq_type == self.llmq_type && *id == self.id && *msg_hash == self.msg_hash)
                    .then(|| (QuorumHash::default(), [0; 96].into()))
            }
        }

        let spend = |prevout: OutPoint, lock_time: u32| {
            let input = TxIn::new(prevout, Default::default(), 0);
            let tx = Transaction::new(1, TxType::new(0), vec![input], vec![], lock_time, vec![]);
            Arc::new(Tx::new(tx))
        };
        let p = crate::chain::tests::regtest();
        let is_llmq = p.consensus.llmq_type_dip0024_instant_send;
        assert_ne!(is_llmq, LlmqType::LlmqNone);
        let clock = crate::chain::tests::clock_at(&p);
        let args = crate::init::test_args(&[
            "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        ]);
        let sporks = crate::sporks::spork_manager(&args, &p, Arc::clone(&clock)).expect("sporks");
        sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).expect("signed");
        let db = Arc::new(IsDb::open(Arc::new(MemoryEngine::new(&SCHEMA))).unwrap());
        let parts = IsParts::new(db as _, sporks, Arc::default(), clock as _);

        let prevout = OutPoint::new(TxHash::from([6; 32]), 0);
        let tx = spend(prevout, 0);
        let other = spend(prevout, 1);
        parts.recsigs.bind(Arc::new(OneRecSig {
            llmq_type: is_llmq,
            id: input_lock_request_id(&prevout),
            msg_hash: *tx.txid().as_bytes(),
        }));
        let hooks =
            parts.accept_hooks(is_llmq, GlobalFailStop::new(), Arc::new(RecordingSink::default()));
        assert_eq!(hooks.has_instant_send_evidence(&tx, IsReadFault::Throw), Ok(true), "bound");
        assert_eq!(hooks.has_instant_send_evidence(&other, IsReadFault::Throw), Ok(false));
    }

    /// A rejection reaches the InstantSend manager through `NodeTxIntake`: a tracked, unlocked
    /// transaction is released; a locked one keeps its lock, and the lock chained on it stays
    /// too; a failed store read is the `dbwrapper_error` `ProcessMessages` catches, the node
    /// running on.
    // Core: v24.0.5 src/net_processing.cpp:5031, :5065, :5958-5959;
    // src/instantsend/instantsend.cpp:133-146; src/test/evo_islock_tests.cpp:268-276
    #[test]
    fn a_rejection_releases_a_tracked_transaction_and_keeps_a_locked_ones_lock() {
        use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};
        use dash_evo::locks::isdlock_hash;
        use dashd_p2p::processing::seams::TxIntakeHooks;

        let spend = |prevout: OutPoint| {
            let input = TxIn::new(prevout, Default::default(), 0);
            Arc::new(Tx::new(Transaction::new(1, TxType::new(0), vec![input], vec![], 0, vec![])))
        };
        let lock = |tx: &Tx| {
            let inputs = tx.inputs().iter().map(|i| i.prevout()).collect();
            let lock = IsdLock::new(1, inputs, tx.txid(), Default::default(), [0; 96].into());
            (isdlock_hash(&lock), lock)
        };
        let p = crate::chain::tests::regtest();
        let clock = crate::chain::tests::clock_at(&p);
        let args = crate::init::test_args(&[
            "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        ]);
        let sporks = crate::sporks::spork_manager(&args, &p, Arc::clone(&clock)).expect("sporks");
        sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).expect("signed");
        let engine = Arc::new(FailingReads {
            inner: MemoryEngine::new(&SCHEMA),
            failing: AtomicBool::new(false),
        });
        let db = Arc::new(IsDb::open(Arc::clone(&engine)).unwrap());
        let parts = IsParts::new(Arc::clone(&db) as _, sporks, Arc::default(), clock as _);
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let removal = IsTxRemoval {
            is: parts.clone(),
            reads: IsPeerReads::new(
                crate::instantsend::node_faults(latch.clone(), Arc::clone(&sink) as _),
                parts.kept.clone(),
            ),
        };
        let pool = Arc::new(dashd_mempool::pool::Mempool::default());
        let intake = super::super::txpool::NodeTxIntake(pool as _, Some(removal));

        let unlocked = spend(OutPoint::new(TxHash::from([1; 32]), 0));
        parts.manager.add_non_locked_tx(&unlocked, None);
        assert_ne!(parts.manager.counts().unwrap().unprotected_tx, 0);
        assert_eq!(intake.transaction_is_removed(&unlocked), Ok(()));
        assert_eq!(parts.manager.counts().unwrap().unprotected_tx, 0, "released");

        let locked = spend(OutPoint::new(TxHash::from([2; 32]), 0));
        let child = spend(OutPoint::new(locked.txid(), 0));
        let (root, child_lock) = (lock(&locked), lock(&child));
        db.write_new(&root.0, &root.1).unwrap();
        db.write_new(&child_lock.0, &child_lock.1).unwrap();
        assert_eq!(intake.transaction_is_removed(&locked), Ok(()));
        assert!(parts.manager.is_locked(&locked.txid()).unwrap(), "the lock stays");
        let stored = parts.manager.get_instant_send_lock_by_txid(&locked.txid()).unwrap();
        assert_eq!(stored.map(|l| isdlock_hash(&l)), Some(root.0), "the same lock");
        assert!(db.by_hash(&child_lock.0, false).unwrap().is_some(), "so does its chained lock");
        assert_eq!(latch.tripped(), None);

        engine.failing.store(true, Ordering::SeqCst);
        let failed = spend(OutPoint::new(TxHash::from([3; 32]), 0));
        let thrown = Throw {
            what: "Fatal LevelDB error: memory error (Io): injected read".into(),
            type_name: "15dbwrapper_error",
        };
        assert_eq!(intake.transaction_is_removed(&failed), Err(thrown));
        assert_eq!(latch.tripped(), None, "a caught read leaves the node running");
        assert!(sink.marks().is_empty());
        engine.failing.store(false, Ordering::SeqCst);
        assert_eq!(intake.transaction_is_removed(&failed), Ok(()), "the next call runs");
    }

    /// BL-1025: an `isman` fault ends Core's process, as `TraceThread` rethrows: it latches as an
    /// assert and aborts once. A clean stop, V having stopped, or a latched IsDb's echo reports
    /// nothing.
    // Core: v24.0.2 src/instantsend/net_instantsend.cpp:298; src/util/thread.cpp:18-25
    #[test]
    fn an_isman_fault_ends_the_node_and_v_stopping_reports_nothing() {
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        worker_ended(Ok(()), &latch, &*sink);
        let stopped = IsNetError::View(NodeViewError::Chain(V_STOPPED.to_owned()));
        worker_ended(Err(stopped), &latch, &*sink);
        worker_ended(Err(IsNetError::Store(crate::instantsend::latch_echo())), &latch, &*sink);
        assert_eq!(latch.tripped(), None);
        assert!(sink.marks().is_empty());

        let e = StoreError::engine("memory", ErrorKind::Io, "injected write");
        let text = format!("NetInstantSend::WorkThreadMain: InstantSend store: {e}");
        worker_ended(Err(IsNetError::Store(e)), &latch, &*sink);
        let tripped = latch.tripped().expect("the fault latched the node");
        assert_eq!((tripped.kind, tripped.site), (ErrorKind::Io, UNCAUGHT_SITE));
        assert_eq!(tripped.message, text);
        assert_eq!(kept(tripped), Kept::Assert);
        worker_ended(Err(IsNetError::UnknownLlmqType(9)), &latch, &*sink);
        assert_eq!(sink.marks().len(), 1, "the latch has tripped: no second abort");
    }

    /// The processor's seams as a lock for `tx` reaches them: the transaction once it is set,
    /// no block, no ChainLock, no peers.
    #[derive(Default)]
    struct Seams(Mutex<Option<Arc<Tx>>>);

    impl TxLookup for Seams {
        fn get_transaction(&self, _: &TxHash) -> Option<(Arc<Tx>, Option<BlockHash>)> {
            self.0.lock().unwrap().clone().map(|tx| (tx, None))
        }
    }

    impl dashd_locks::is::process::IsChain for Seams {
        fn block_height(&self, _: &BlockHash) -> Option<u32> {
            None
        }

        fn resolve_block_conflicts(&self, _: &IsLockHash, _: &TxHash) {}
    }

    impl ChainLockReads for Seams {
        fn has_chain_lock(&self, _: i32, _: &BlockHash) -> bool {
            false
        }
    }

    impl IsPeers for Seams {
        fn misbehaving(&self, _: NodeId, _: i32) {}

        fn erase_object_request(&self, _: NodeId, _: &IsLockHash) {}

        fn forget_object_request(&self, _: &IsLockHash) {}
    }

    /// Each queued `NotifyTransactionLock`: the transaction's id and the lock's hash.
    #[derive(Default)]
    struct Locks(Mutex<Vec<(TxHash, IsLockHash)>>);

    impl ValidationInterface for Locks {
        fn notify_transaction_lock(&self, tx: &dash_consensus::TxRef, islock: &Arc<IsdLock>) {
            self.0.lock().unwrap().push((tx.txid(), isdlock_hash(islock)));
        }
    }

    fn locked_spend(tag: u8) -> (Arc<Tx>, Arc<IsdLock>, IsLockHash) {
        use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};

        let input = TxIn::new(OutPoint::new(TxHash::from([tag; 32]), 0), Default::default(), 0);
        let tx =
            Arc::new(Tx::new(Transaction::new(1, TxType::new(0), vec![input], vec![], 0, vec![])));
        let lock = IsdLock::new(1, lock_inputs(&tx), tx.txid(), Default::default(), [0; 96].into());
        let hash = isdlock_hash(&lock);
        (tx, Arc::new(lock), hash)
    }

    /// The node's signals with `Locks` registered and their thread running.
    fn lock_signals() -> (ValidationSignals, Arc<Locks>, SignalsThread) {
        let signals = ValidationSignals::default();
        let locks = Arc::new(Locks::default());
        signals.register(Arc::clone(&locks) as _);
        let thread = signals.start(Arc::new(RecordingAbort::default())).unwrap();
        (signals, locks, thread)
    }

    /// ZQ1-7: the node's `IsNotify` queues `NotifyTransactionLock` and returns, the signals
    /// thread not yet running; the thread then hands it to the listeners.
    // Core: v24.0.3 src/instantsend/net_instantsend.cpp:411; src/validationinterface.cpp:279-285
    #[test]
    fn the_lock_notify_queues_the_signal_without_waiting() {
        let signals = ValidationSignals::default();
        let locks = Arc::new(Locks::default());
        signals.register(Arc::clone(&locks) as _);
        let (tx, islock, hash) = locked_spend(1);
        QueuedIsNotify(signals.downgrade()).notify_transaction_lock(&tx, &islock);
        assert_eq!(signals.callbacks_pending(), 1);
        assert!(locks.0.lock().unwrap().is_empty());

        let thread = signals.start(Arc::new(RecordingAbort::default())).unwrap();
        signals.sync(&mut Blocking).unwrap();
        assert_eq!(*locks.0.lock().unwrap(), [(tx.txid(), hash)]);
        signals.unregister(&(locks as Arc<dyn ValidationInterface>));
        thread.stop().unwrap().unwrap();
    }

    /// ZQ1-7: a lock for a transaction the node lacks is parked with no signal; when the
    /// transaction arrives the lock goes back to the received queue, and its second pass through
    /// the processor queues `NotifyTransactionLock` once. Another copy of the stored lock queues
    /// nothing.
    // Core: v24.0.3 src/instantsend/net_instantsend.cpp:359-411, :447-463;
    // src/instantsend/instantsend.cpp:87-92, :116-129, :160-175
    #[test]
    fn a_parked_lock_notifies_once_when_its_transaction_arrives() {
        use dashd_locks::is::seams::IsLockProcessor as _;

        let p = crate::chain::tests::regtest();
        let clock = crate::chain::tests::clock_at(&p);
        let args = crate::init::test_args(&[
            "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        ]);
        let sporks = crate::sporks::spork_manager(&args, &p, Arc::clone(&clock)).expect("sporks");
        sporks.update_spork(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0).expect("signed");
        let db = Arc::new(IsDb::open(Arc::new(MemoryEngine::new(&SCHEMA))).unwrap());
        let parts = IsParts::new(db as _, sporks, Arc::default(), clock as _);
        let (signals, locks, thread) = lock_signals();
        let seams = Arc::new(Seams::default());
        let processor = IsProcessor::new(IsProcessorParts {
            manager: Arc::clone(&parts.manager),
            txs: Arc::clone(&seams) as _,
            chain: Arc::clone(&seams) as _,
            chainlocks: Arc::clone(&seams) as _,
            recsigs: Arc::clone(&parts.recsigs) as _,
            peers: Arc::clone(&seams) as _,
            signer: None,
            mempool: None,
            notify: Arc::new(QueuedIsNotify(signals.downgrade())),
            resolving: Arc::clone(&parts.resolving),
            is_llmq: LlmqType::LlmqTest,
        });
        let (tx, islock, hash) = locked_spend(2);

        processor.process_instant_send_lock(3, &hash, &islock, false).unwrap();
        assert!(parts.manager.is_waiting_for_tx(&tx.txid()), "parked");
        signals.sync(&mut Blocking).unwrap();
        assert!(locks.0.lock().unwrap().is_empty(), "no signal without the transaction");

        *seams.0.lock().unwrap() = Some(Arc::clone(&tx));
        assert!(parts.manager.attach_is_lock_to_tx(&tx).is_some(), "the parked lock");
        let pending = parts.manager.fetch_pending_locks().pending_is;
        assert_eq!(pending.len(), 1);
        for e in &pending {
            processor
                .process_instant_send_lock(e.node_id, &e.islock_hash, &e.islock, e.legacy)
                .unwrap();
        }
        processor.process_instant_send_lock(4, &hash, &islock, false).unwrap();
        signals.sync(&mut Blocking).unwrap();
        assert_eq!(*locks.0.lock().unwrap(), [(tx.txid(), hash)]);
        assert!(parts.manager.attach_is_lock_to_tx(&tx).is_none(), "the tx arriving again");
        assert!(parts.manager.fetch_pending_locks().pending_is.is_empty());
        signals.sync(&mut Blocking).unwrap();
        assert_eq!(*locks.0.lock().unwrap(), [(tx.txid(), hash)]);
        signals.unregister(&(locks as Arc<dyn ValidationInterface>));
        thread.stop().unwrap().unwrap();
    }

    /// An uncaught `Throw` with no read kept still ends the node, on its own text.
    #[test]
    fn an_uncaught_throw_without_a_kept_read_ends_the_node_on_its_text() {
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingSink::default());
        let reads = IsPeerReads::new(
            crate::instantsend::node_faults(latch.clone(), Arc::clone(&sink) as _),
            KeptRead::default(),
        );
        reads.uncaught(&Throw {
            what: "Fatal LevelDB error: gone".into(),
            type_name: DBWRAPPER_ERROR,
        });
        let tripped = latch.tripped().expect("the throw latched the node");
        assert!(tripped.message.starts_with("msghand: "), "{tripped:?}");
        assert!(tripped.message.ends_with("Fatal LevelDB error: gone"), "{tripped:?}");
        assert_eq!(sink.marks().len(), 1);
    }
}
