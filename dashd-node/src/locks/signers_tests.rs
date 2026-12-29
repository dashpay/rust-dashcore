use std::sync::mpsc;
use std::time::Instant;

use dash_clock::MockClock;
use dash_consensus::primitives::canonical::ASSET_UNLOCK_PAYLOAD_SIZE;
use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxType};
use dash_evo::locks::ChainLockSig;
use dash_kv::{AbortMark, GlobalFailStop, MemoryEngine, RecordingSink};
use dash_llmq::signing::api::SigningFault;
use dash_num::Hash256;
use dash_types::Numeric as _;
use dashd_chainstate::chain::{NoFlush, NullConnector, RecordingAbort, genesis_block};
use dashd_chainstate::flush::{Kept, kept};
use dashd_locks::chainlock::ChainLockHandler;
use dashd_locks::chainlock::first_seen::WAIT_FOR_ISLOCK_TIMEOUT;
use dashd_locks::is::db::{IsDb, SCHEMA};
use dashd_locks::is::seams::IsSignerSeam as _;
use dashd_locks::is::unlock_check::{IsUnlockCheck as _, UnlockFault, UnlockLock};
use dashd_locks::signing_fake::FakeSignShares;
use dashd_masternode::sync::NodeSyncNotifier;
use dashd_mempool::Mempool;
use dashd_mempool::options::MemPoolOptions;
use dashd_mempool::testkit::FakeIsMempool;

use super::*;
use crate::chain::Chain;
use crate::chain::tests::{SharedFiles, branch, fresh, imported, regtest, startup_over};
use crate::locks::{NodeClChain, NodeClVerify};

const SPORK_KEY: &str = "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK";

struct Quiet;

impl NodeSyncNotifier for Quiet {
    fn sync_reset(&self) {}

    fn sync_finished(&self) {}
}

/// A regtest V over block files the test keeps, with `n` blocks connected on genesis.
struct Rig {
    params: Arc<ChainSetup>,
    clock: Arc<dyn Clock>,
    abort: Arc<RecordingAbort>,
    files: SharedFiles,
    chain: Chain,
    blocks: Vec<Arc<Block>>,
}

impl Rig {
    fn new(n: u32) -> Rig {
        let params = regtest();
        let genesis = genesis_block(&params);
        let clock: Arc<dyn Clock> =
            Arc::new(MockClock::at(i64::from(genesis.header().raw().time()) + 3600));
        let abort = Arc::new(RecordingAbort::default());
        let files = SharedFiles::default();
        let mut chain =
            Chain::start(fresh(&params, &clock, &abort, Box::new(files.clone()))).expect("V");
        startup_over(&mut chain, Box::new(NullConnector), Box::new(NoFlush));
        imported(&mut chain);
        let blocks = branch(&params, &genesis, 0, n, 0);
        for block in &blocks {
            let r = chain.handle().process_block(Arc::clone(block), true, None, true).recv();
            assert!(r.expect("V answers").accepted);
        }
        Rig {
            params,
            clock,
            abort,
            files,
            chain,
            blocks,
        }
    }

    fn hash(&self, height: usize) -> BlockHash {
        self.blocks[height - 1].hash()
    }

    fn connect_next(&mut self) {
        let height = u32::try_from(self.blocks.len()).unwrap();
        let next = branch(&self.params, self.blocks.last().unwrap(), height, 1, 0).pop().unwrap();
        let r = self.chain.handle().process_block(Arc::clone(&next), true, None, true).recv();
        assert!(r.expect("V answers").accepted);
        self.blocks.push(next);
    }

    /// `UpdateBestChainlock` for the block at `height`, the signature taken as valid.
    fn lock(&self, height: i32) {
        let sig = Arc::new(ChainLockSig {
            height,
            block_hash: self.hash(usize::try_from(height).unwrap()),
            sig: ChainLockSig::null().sig,
        });
        let hash = Hash256::from_lendian([9; 32]);
        self.chain.handle().record_chainlock(sig, hash, None).recv().expect("V answers");
        let floor = self.chain.handle().view().snap.cl_floor.map(|f| i64::from(f.height));
        assert_eq!(floor, Some(i64::from(height)), "V's best lock");
    }

    /// A spork manager with `values` signed.
    fn sporks(&self, values: &[(SporkId, i64)]) -> Arc<SporkManager> {
        let args = crate::init::test_args(&[SPORK_KEY]);
        let sporks = crate::sporks::spork_manager(&args, &self.params, Arc::clone(&self.clock))
            .expect("sporks");
        for &(id, value) in values {
            sporks.update_spork(id, value).expect("signed");
        }
        sporks
    }

    fn sync(&self) -> Arc<MasternodeSync> {
        Arc::new(MasternodeSync::new(Arc::clone(&self.clock), Box::new(Quiet)))
    }

    fn reads(&self, sporks: Arc<SporkManager>) -> NodeLockReads {
        NodeLockReads {
            view: self.chain.handle().view_handle(),
            loading: Arc::clone(self.chain.handle().loading()),
            sporks,
            sync: self.sync(),
            files: Some(Arc::new(self.files.clone())),
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.chain.stop();
    }
}

fn tx(tag: u8) -> TxRef {
    let input = TxIn::new(OutPoint::new(TxHash::from([tag; 32]), 0), Default::default(), 0);
    Arc::new(Tx::new(Transaction::new(1, TxType::new(0), vec![input], vec![], 0, vec![])))
}

/// While SPORK_19 is off, no block is ChainLocked or conflicting, for either signer, though V
/// holds a best lock; with it at 0, the lock covers its block and its ancestors, conflicts with
/// another block at its height, and signing is enabled. The best height is never gated.
// Core: v24.0.2 src/chainlock/chainlock.cpp:33-35, :49-96
#[test]
fn chainlock_reads_answer_nothing_while_chainlocks_are_disabled() {
    let rig = Rig::new(3);
    rig.lock(2);
    let (b1, b2, b3, other) = (rig.hash(1), rig.hash(2), rig.hash(3), BlockHash::from([7; 32]));

    let off = rig.reads(rig.sporks(&[]));
    assert!(!off.enabled() && !off.signing_enabled());
    assert_eq!(off.best_height(), 2);
    assert!(!ClReads::has_chainlock(&off, 2, &b2));
    assert!(!off.has_conflicting_chainlock(2, &other));
    assert!(!IsReads::has_chain_lock(&off, 1, &b1));

    let on = rig.reads(rig.sporks(&[(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0)]));
    assert!(on.enabled() && on.signing_enabled());
    assert!(ClReads::has_chainlock(&on, 2, &b2) && ClReads::has_chainlock(&on, 1, &b1));
    assert!(!ClReads::has_chainlock(&on, 3, &b3), "above the lock");
    assert!(on.has_conflicting_chainlock(2, &other) && !on.has_conflicting_chainlock(2, &b2));
    assert!(IsReads::has_chain_lock(&on, 1, &b1));

    let active = rig.reads(rig.sporks(&[(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 1)]));
    assert!(active.enabled() && !active.signing_enabled(), "IsSigningEnabled is value 0");
}

/// The tree reads are V's published chain: the tip with its parent, lookups, ancestors, block
/// heights and the block files; an unknown block reads as none. Mempool signing needs SPORK_2's
/// value at 0.
// Core: v24.0.2 src/instantsend/signing.cpp:120-123; src/node/blockstorage.cpp:837-850
#[test]
fn the_tree_reads_follow_the_published_chain() {
    let rig = Rig::new(3);
    let reads = rig.reads(rig.sporks(&[]));
    let tip = ChainReads::tip(&reads).expect("a tip");
    assert_eq!((tip.hash, tip.height, tip.prev), (rig.hash(3), 3, Some(rig.hash(2))));
    assert_eq!(ChainReads::lookup(&reads, &rig.hash(1)).map(|e| e.height), Some(1));
    assert_eq!(ChainReads::ancestor_hash(&reads, &rig.hash(3), 1), Some(rig.hash(1)));
    assert_eq!(IsReads::block_height(&reads, &rig.hash(2)), Some(2));
    assert_eq!(reads.read_block(&rig.hash(2)).map(|b| b.hash()), Some(rig.hash(2)));
    let unknown = BlockHash::from([7; 32]);
    assert!(ChainReads::lookup(&reads, &unknown).is_none() && reads.read_block(&unknown).is_none());
    assert!(!reads.mempool_signing_enabled(), "SPORK_2 is off by default");

    let spork2 = rig.reads(rig.sporks(&[(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0)]));
    assert!(spork2.mempool_signing_enabled());
    let spork2 = rig.reads(rig.sporks(&[(SporkId::SPORK_2_INSTANTSEND_ENABLED, 1)]));
    assert!(!spork2.mempool_signing_enabled());
}

/// A mempool transaction is `Some(None)` with its body, an unknown one `None`; without a txindex
/// nothing is mined, and the first-seen cleanup is never held back.
// Core: v24.0.2 src/node/transaction.cpp:126-156 GetTransaction
#[test]
fn the_tx_source_reads_the_mempool_and_misses_the_unknown() {
    let pool = Arc::new(FakeIsMempool::default());
    let pooled = tx(1);
    pool.insert(Arc::clone(&pooled));
    let txs = NodeTxSource {
        mempool: Some(pool as _),
        txindex: None,
    };
    assert_eq!(TxSource::get_transaction(&txs, &pooled.txid()).unwrap(), Some(None));
    let (body, block) = txs.get_tx(&pooled.txid()).unwrap().expect("pooled");
    assert_eq!((body.txid(), block), (pooled.txid(), None));
    let unknown = tx(2).txid();
    assert_eq!(TxSource::get_transaction(&txs, &unknown).unwrap(), None);
    assert!(txs.get_tx(&unknown).unwrap().is_none());
    assert!(txs.indexed(None));
    txs.wait_synced();
}

/// A transaction's block is read once while the block is on the active chain, and again once a
/// reorganisation takes it off. An unknown transaction is asked for each time.
#[test]
fn a_mined_parent_is_read_again_only_off_the_active_chain() {
    let rig = Rig::new(3);
    let mined = MinedParents::new(rig.chain.handle().view_handle());
    let parent = tx(1).txid();
    let found = |block| move || Some(block);
    let unread = || panic!("the block is remembered");
    assert_eq!(mined.block_of(&parent, || None), None);
    assert_eq!(mined.block_of(&parent, found(rig.hash(3))), Some(rig.hash(3)));
    assert_eq!(mined.block_of(&parent, unread), Some(rig.hash(3)));

    rig.chain.handle().invalidate_block(rig.hash(3)).recv().expect("V").expect("in the index");
    assert_eq!(mined.block_of(&parent, || None), None);
    assert_eq!(mined.block_of(&parent, found(rig.hash(2))), Some(rig.hash(2)));
    assert_eq!(mined.block_of(&parent, unread), Some(rig.hash(2)));

    for n in 1..MINED_MAX {
        mined.block_of(&numbered(n), found(rig.hash(1)));
    }
    assert_eq!(mined.block_of(&parent, unread), Some(rig.hash(2)), "it has one place");
}

fn numbered(n: usize) -> TxHash {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&(n as u64).to_le_bytes());
    TxHash::from(bytes)
}

/// A transaction in the mempool is unmined, whatever block is remembered for it.
#[test]
fn the_signers_source_asks_the_mempool_before_the_remembered_blocks() {
    let rig = Rig::new(1);
    let pool = Arc::new(FakeIsMempool::default());
    let txs = SignerTxSource {
        txs: NodeTxSource {
            mempool: Some(Arc::clone(&pool) as _),
            txindex: None,
        },
        mined: MinedParents::new(rig.chain.handle().view_handle()),
    };
    let parent = tx(1);
    let txid = parent.txid();
    assert_eq!(txs.get_transaction(&txid).unwrap(), None);
    txs.mined.block_of(&txid, || Some(rig.hash(1)));
    assert_eq!(txs.get_transaction(&txid).unwrap(), Some(Some(rig.hash(1))));
    pool.insert(parent);
    assert_eq!(txs.get_transaction(&txid).unwrap(), Some(None));
}

/// The oldest of more than [`MINED_MAX`] transactions is forgotten, and no other.
#[test]
fn mined_parents_forget_the_oldest() {
    let rig = Rig::new(1);
    let mined = MinedParents::new(rig.chain.handle().view_handle());
    let block = rig.hash(1);
    for n in 0..=MINED_MAX {
        assert_eq!(mined.block_of(&numbered(n), || Some(block)), Some(block));
    }
    for n in 1..=MINED_MAX {
        assert_eq!(mined.block_of(&numbered(n), || panic!("{n} is remembered")), Some(block));
    }
    assert_eq!(mined.block_of(&numbered(0), || None), None);
}

/// A first-seen map over `rig`'s clock, as the node builds it at step 7.
fn first_seen(rig: &Rig) -> Arc<TxFirstSeen> {
    let abort: Abort = Arc::new(|e: &str| panic!("{e}"));
    Arc::new(TxFirstSeen::new(Arc::clone(&rig.clock), Arc::new(|| true), abort))
}

/// The signers over `rig` and the node's `first_seen`, subscribing to `signing` and `signals`.
fn signers(
    rig: &Rig,
    signing: &Arc<FakeSignShares>,
    signals: &ValidationSignals,
    first_seen: &Arc<TxFirstSeen>,
) -> LockSigners {
    let sporks = rig.sporks(&[]);
    let store = Arc::new(IsDb::open(Arc::new(MemoryEngine::new(&SCHEMA))).unwrap());
    let v = rig.chain.handle();
    let is = IsParts::new(store as _, Arc::clone(&sporks), Arc::clone(v.loading()), {
        Arc::clone(&rig.clock)
    });
    let abort: Arc<dyn AbortSink> = Arc::clone(&rig.abort) as _;
    let handler = ChainLockHandler::new(
        NodeClChain::new(v.clone(), Arc::clone(&abort)),
        NodeClVerify::new(Arc::clone(&rig.params), v.clone()),
        Arc::clone(&rig.clock),
        || false,
    );
    LockSigners::new(LockSignerParts {
        params: &rig.params,
        chain: v.clone(),
        signals: signals.clone(),
        sporks,
        sync: rig.sync(),
        is: &is,
        signing: Arc::clone(signing) as _,
        chainlocks: SharedHandler::new(handler),
        first_seen: Arc::clone(first_seen),
        mempool: None,
        txindex: None,
        files: None,
        clock: Arc::clone(&rig.clock),
        latch: GlobalFailStop::new(),
        abort,
    })
    .expect("the threads start")
}

/// The signer's question about an asset unlock is a turn of V over the node's mempool, and has no
/// answer once V has stopped. A version 1 unlock is refused without V.
// Core: v24.0.7 src/instantsend/signing.cpp:212-263
#[test]
fn an_asset_unlock_check_runs_on_v() {
    let mut rig = Rig::new(1);
    let unlocks = ChainUnlockCheck {
        chain: rig.chain.handle().clone(),
        pool: Some(Arc::new(Mempool::new(MemPoolOptions::default())) as _),
    };
    let unlock = |version: u8| {
        let mut payload = vec![0; ASSET_UNLOCK_PAYLOAD_SIZE];
        payload[0] = version;
        Tx::new(Transaction::new(3, TxType::AssetUnlock, vec![], vec![], 0, payload))
    };
    let refused = |reason: &str| Ok(UnlockLock::Refused(reason.to_owned()));
    assert_eq!(unlocks.check(&unlock(1)), refused("version 1"));
    let published = rig.chain.handle().view().view_seq;
    assert_eq!(unlocks.check(&unlock(2)), refused("not in mempool"));
    assert_eq!(rig.chain.handle().view().view_seq, published, "a read, not an admission");
    rig.chain.stop();
    assert_eq!(unlocks.check(&unlock(1)), refused("version 1"));
    assert_eq!(unlocks.check(&unlock(2)), Err(UnlockFault::Stopped));
}

/// Transactions past [`TX_JOBS_MAX_BYTES`] are dropped while the thread is busy, no other job is,
/// and the queue takes transactions again once it has run.
#[test]
fn a_full_signer_queue_drops_transactions_only() {
    let queue = SignerQueue::start().expect("the thread starts");
    let (release, gate) = mpsc::channel::<()>();
    queue.post(Box::new(move || gate.recv().unwrap()));
    let (ran, heard) = mpsc::channel();
    let job = |tag: &'static str| {
        let ran = ran.clone();
        Box::new(move || ran.send(tag).unwrap())
    };
    let half = u32::try_from(TX_JOBS_MAX_BYTES / 2).unwrap() - 256;
    queue.post_tx(half, job("first"));
    queue.post_tx(half, job("second"));
    queue.post_tx(0, job("over"));
    queue.post(job("clear"));
    release.send(()).unwrap();
    let next = || heard.recv_timeout(Duration::from_secs(60)).expect("a job runs");
    assert_eq!([next(), next(), next()], ["first", "second", "clear"]);
    queue.post_tx(half, job("again"));
    assert_eq!(next(), "again");
    queue.stop();
    queue.post_tx(half, job("stopped"));
    assert_eq!(queue.tx_bytes.load(Ordering::Relaxed), 0);
}

/// The recovered-signature listeners are the ChainLock then the IS signer; `subscribe` puts the
/// ChainLock signer on the signals and `unsubscribe` takes it off; `stop` joins `cls-schdlr` and
/// the IS queue, so a job posted after it is dropped unrun. A second `stop` (the drop's) does
/// nothing.
// Core: v24.0.2 src/active/context.cpp:55-73; src/chainlock/signing.cpp:55-59
#[test]
fn lock_signers_subscribe_on_start_and_stop_joins_their_threads() {
    let rig = Rig::new(1);
    let signing = FakeSignShares::new();
    let signals = ValidationSignals::default();
    let signers = signers(&rig, &signing, &signals, &first_seen(&rig));
    assert!(!signals.has_listeners(), "built idle");
    let held = (Arc::strong_count(&signers.cl), Arc::strong_count(&signers.is));
    let listeners = signers.recovered_sig_listeners();
    assert_eq!((Arc::strong_count(&signers.cl), Arc::strong_count(&signers.is)), held, "weak");
    drop(listeners);

    signers.start();
    assert!(!signals.has_listeners(), "start leaves the hooks to subscribe");
    signers.subscribe();
    signers.subscribe();
    assert!(signals.has_listeners());
    let (ran, heard) = mpsc::channel();
    let queue = Arc::clone(&signers.queue);
    queue.post(Box::new(move || ran.send(()).unwrap()));
    heard.recv_timeout(Duration::from_secs(60)).expect("the queue runs a posted job");
    let end = Instant::now() + Duration::from_secs(60);
    while !signers.scheduler.are_threads_servicing_queue() {
        assert!(Instant::now() < end, "cls-schdlr never serviced its queue");
        std::thread::sleep(Duration::from_millis(5));
    }

    signers.unsubscribe();
    assert!(!signals.has_listeners());
    signers.subscribe();
    signers.stop();
    assert!(!signals.has_listeners(), "stop unsubscribes what is left");
    assert!(!signers.scheduler.are_threads_servicing_queue(), "cls-schdlr joined");
    assert!(signers.queue.joined(), "is-signer joined");
    let late = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&late);
    queue.post(Box::new(move || flag.store(true, Ordering::SeqCst)));
    assert_eq!(Arc::strong_count(&late), 1, "dropped at the post");
    assert!(!late.load(Ordering::SeqCst));
    drop(signers);
    assert_eq!((signing.listener_count(), signals.has_listeners()), (0, false));
}

/// Without a signer the worker makes no list, so an asset unlock's retry stays with the manager.
// Core: v24.0.7 src/instantsend/net_instantsend.cpp:443-445
#[test]
fn an_empty_slot_takes_no_retry() {
    assert!(!SignerSlot::default().takes_retry());
}

/// BL-996: the ChainLock signer reads the map the node hands it and builds none: it holds that
/// map, never puts it on the signals (the node does), and the map keeps its entries after the
/// signers stop and drop.
// Core: v24.0.2 src/chainlock/signing.cpp:258, :320; src/init.cpp:2145-2146, :347
#[test]
fn the_signers_read_the_nodes_first_seen_map_which_outlives_them() {
    let rig = Rig::new(1);
    let signing = FakeSignShares::new();
    let signals = ValidationSignals::default();
    let map = first_seen(&rig);
    let signers = signers(&rig, &signing, &signals, &map);
    assert_eq!(Arc::strong_count(&map), 2, "the ChainLock signer holds the node's map");
    signers.start();
    signers.subscribe();
    let listener: Arc<dyn ValidationInterface> = Arc::clone(&map) as _;
    assert!(!signals.is_registered(&listener), "the node registers its map, not the signers");
    drop(listener);
    let txid = tx(1).txid();
    map.update([txid], rig.clock.node_now().secs() - WAIT_FOR_ISLOCK_TIMEOUT);
    signers.stop();
    drop(signers);
    assert_eq!(Arc::strong_count(&map), 1, "released by the stopped signers");
    assert!(map.is_tx_safe_for_mining(&txid), "the entry outlives the signers");
}

/// The store the node hands the signers' lock view answers through the txid's lock hash, so a
/// lock removed as confirmed is still locked while its txid cache and archive marker stand.
// Core: v24.0.2 src/instantsend/db.cpp:148-154, :286-297; src/instantsend/instantsend.cpp:400-407
#[test]
fn the_node_store_keeps_a_confirmed_lock_locked_for_the_signers() {
    let rig = Rig::new(1);
    let store = crate::instantsend::engine_opener(Arc::new(MemoryEngine::new(&SCHEMA)))(false)
        .expect("the store");
    let sporks = rig.sporks(&[(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0)]);
    let is = IsParts::new(store, sporks, Arc::default(), Arc::clone(&rig.clock));
    let input = OutPoint::new(TxHash::from([2; 32]), 0);
    let txid = TxHash::from([1; 32]);
    let lock = LockedTx::new(1, vec![input], txid, Default::default(), [0; 96].into());
    let hash = dash_evo::locks::isdlock_hash(&lock);
    is.store.write_new(&hash, &lock).unwrap();
    is.store.write_mined(&hash, 5).unwrap();
    assert_eq!(is.store.remove_confirmed(5).unwrap().len(), 1);
    let view = StoreLockView {
        store: Arc::clone(&is.store),
        gate: Arc::clone(&is.gate),
    };
    assert!(view.is_locked(&txid).unwrap());
}

fn signers_with(
    rig: &Rig,
    sporks: Arc<SporkManager>,
    sync: Arc<MasternodeSync>,
    is: &IsParts,
    signing: &Arc<FakeSignShares>,
    latch: GlobalFailStop,
    abort: Arc<dyn AbortSink>,
) -> LockSigners {
    let v = rig.chain.handle();
    let handler = ChainLockHandler::new(
        NodeClChain::new(v.clone(), Arc::clone(&abort)),
        NodeClVerify::new(Arc::clone(&rig.params), v.clone()),
        Arc::clone(&rig.clock),
        || false,
    );
    LockSigners::new(LockSignerParts {
        params: &rig.params,
        chain: v.clone(),
        signals: ValidationSignals::default(),
        sporks,
        sync,
        is,
        signing: Arc::clone(signing) as _,
        chainlocks: SharedHandler::new(handler),
        first_seen: first_seen(rig),
        mempool: None,
        txindex: None,
        files: None,
        clock: Arc::clone(&rig.clock),
        latch,
        abort,
    })
    .expect("the threads start")
}

/// The node's IS signer over a store holding `tx(1)`'s parent lock, with its latch and sink.
fn is_signer_rig() -> (Rig, LockSigners, Arc<FakeSignShares>, GlobalFailStop, Arc<RecordingSink>) {
    let rig = Rig::new(1);
    let sporks = rig.sporks(&[(SporkId::SPORK_2_INSTANTSEND_ENABLED, 0)]);
    let sync = rig.sync();
    sync.switch_to_next_asset();
    let store = Arc::new(IsDb::open(Arc::new(MemoryEngine::new(&SCHEMA))).unwrap());
    let is = IsParts::new(
        store as _,
        Arc::clone(&sporks),
        Arc::clone(rig.chain.handle().loading()),
        Arc::clone(&rig.clock),
    );
    let parent_txid = TxHash::from([1; 32]);
    let parent_lock = LockedTx::new(
        1,
        vec![OutPoint::new(TxHash::from([9; 32]), 0)],
        parent_txid,
        Default::default(),
        [0; 96].into(),
    );
    is.store.write_new(&dash_evo::locks::isdlock_hash(&parent_lock), &parent_lock).unwrap();

    let signing = FakeSignShares::new();
    let latch = GlobalFailStop::new();
    let sink = Arc::new(RecordingSink::default());
    let signers = signers_with(&rig, sporks, sync, &is, &signing, latch.clone(), sink.clone());
    (rig, signers, signing, latch, sink)
}

/// The node passes the `sigsh-work` task mark: an IS signer fault on a task is logged and neither
/// trips nor aborts, and the same fault off a task latches and aborts once.
// Core: v24.0.6 src/llmq/net_signing.cpp:348-350; src/ctpl_stl.h `push`
#[test]
fn an_is_signer_fault_on_a_sigsh_work_task_is_logged_and_aborts_off_one() {
    let (_rig, signers, signing, latch, sink) = is_signer_rig();
    signing.set_fault(Some(SigningFault::Storage("disk".into())));
    let expected = "InstantSend signer: recovered-signature storage fault: disk";
    let is = Arc::clone(&signers.is);
    let lines = crate::signing::shares::tests::on_a_sigsh_work_task(move || {
        crate::test_log::logged(|| is.process_tx(&tx(1), true)).1
    });
    assert_eq!(lines, [(tracing::Level::ERROR, expected.to_owned())]);
    assert_eq!(latch.tripped(), None);
    assert!(sink.marks().is_empty());

    signers.is.process_tx(&tx(1), true);
    assert_eq!(latch.tripped().expect("latched off the task").site, UNCAUGHT_SITE);
    assert_eq!(sink.marks().len(), 1);
}

/// An IS signer signing fault latches at `UNCAUGHT_SITE` with the fault's text and aborts once;
/// `Stopped` neither trips nor aborts, and a second fault adds no abort.
/// The `Stopped` part is a liveness check only.
// Core: v24.0.6 src/instantsend/signing.cpp:431, :557, :567;
// src/instantsend/net_instantsend.cpp:464, :564; src/init.cpp:1571; src/util/thread.cpp:16-25
#[test]
fn an_is_signer_fault_latches_uncaught_and_aborts_once() {
    let (_rig, signers, signing, latch, sink) = is_signer_rig();
    let child = tx(1);

    signing.set_fault(Some(SigningFault::Stopped));
    signers.is.process_tx(&child, true);
    assert_eq!(latch.tripped(), None);
    assert!(sink.marks().is_empty());

    signing.set_fault(Some(SigningFault::Storage("disk".into())));
    signers.is.process_tx(&child, true);
    let expected = "InstantSend signer: recovered-signature storage fault: disk";
    let tripped = latch.tripped().expect("IS signer fault latched");
    assert_eq!((tripped.kind, tripped.site), (ErrorKind::Other, UNCAUGHT_SITE));
    assert_eq!(tripped.message, expected);
    assert_eq!(kept(tripped), Kept::Assert);
    assert_eq!(
        sink.marks(),
        [AbortMark::AbortNode {
            log: expected.to_owned(),
            user: None,
        }]
    );

    signing.set_fault(Some(SigningFault::Lookup("tree".into())));
    signers.is.process_tx(&child, true);
    assert_eq!(sink.marks().len(), 1, "a second fault adds no abort");
}

/// A ChainLock signer fault latches at `UNCAUGHT_SITE` with the fault's text and aborts once;
/// `Stopped` neither trips nor aborts, and a second fault adds no abort.
/// The `Stopped` part is a liveness check only.
// Core: v24.0.6 src/chainlock/signing.cpp:36-37, :45-49, :71-73; src/util/thread.cpp:16-25
#[test]
fn a_chainlock_signer_fault_latches_uncaught_and_aborts_once() {
    let mut rig = Rig::new(1);
    let sporks = rig.sporks(&[(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0)]);
    let sync = rig.sync();
    sync.switch_to_next_asset();
    let store = Arc::new(IsDb::open(Arc::new(MemoryEngine::new(&SCHEMA))).unwrap());
    let is = IsParts::new(
        store as _,
        Arc::clone(&sporks),
        Arc::clone(rig.chain.handle().loading()),
        Arc::clone(&rig.clock),
    );
    let signing = FakeSignShares::new();
    let latch = GlobalFailStop::new();
    let sink = Arc::new(RecordingSink::default());
    let signers = signers_with(&rig, sporks, sync, &is, &signing, latch.clone(), sink.clone());

    signing.set_sign_result(Err(SigningFault::Stopped));
    signers.cl.try_sign_chain_tip();
    assert_eq!(signing.sign_requests().len(), 1);
    assert_eq!(latch.tripped(), None);
    assert!(sink.marks().is_empty());

    rig.connect_next();
    signing.set_sign_result(Err(SigningFault::Storage("disk".into())));
    signers.cl.try_sign_chain_tip();
    assert_eq!(signing.sign_requests().len(), 2);
    let expected = "recovered-signature storage fault: disk";
    let tripped = latch.tripped().expect("ChainLock signer fault latched");
    assert_eq!((tripped.kind, tripped.site), (ErrorKind::Other, UNCAUGHT_SITE));
    assert_eq!(tripped.message, expected);
    assert_eq!(kept(tripped), Kept::Assert);
    assert_eq!(
        sink.marks(),
        [AbortMark::AbortNode {
            log: expected.to_owned(),
            user: None,
        }]
    );

    rig.connect_next();
    signing.set_sign_result(Err(SigningFault::Lookup("tree".into())));
    signers.cl.try_sign_chain_tip();
    assert_eq!(signing.sign_requests().len(), 3);
    assert_eq!(sink.marks().len(), 1, "a second fault adds no abort");
}
