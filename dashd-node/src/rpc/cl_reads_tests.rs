use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;

use dash_clock::Clock;
use dash_consensus::BlockId;
use dash_dml::MnList;
use dash_dml::StoreError;
use dash_dml::creditpool::{CreditPool, CreditPoolInfo, PoolError, PoolState, RangesSet};
use dash_evo::cbtx::historical::{Carrier, CarrierEntry};
use dash_num::Hash256;
use dash_params::LlmqType;
use dash_pkc::bls::{BlsScIetf, BlsSecretKey};
use dash_primitives::QuorumHash;
use dash_types::Numeric as _;
use dashd_chainstate::chain::{
    BlockConnector, BlockStatusWriter, ClSigs, ConnectCx, ConnectOutcome, DisconnectResult,
    EhfRows, EvoReadCx, EvoReads, Fatal, MemBlockFiles, NoEvoReads, NoFlush, NullConnector,
    ProposalChecks, RecordingAbort, ScratchParent, ScratchView, VContext, ViewTarget,
};

use super::*;
use crate::chain::Chain;
use crate::chain::tests::{SharedFiles, branch, fresh, id, imported, regtest, rpc, startup_over};

const BLS: BlsCtx = BlsCtx::BASIC;
/// The fixture's committed scheme: not the regtest height rule's basic.
const COMMITTED: BlsCtx = BlsCtx::LEGACY;

fn block_ref(id: u32, height: u32) -> BlockRef {
    BlockRef {
        id: BlockId(id),
        hash: BlockHash::from([u8::try_from(id).unwrap(); 32]),
        height,
    }
}

pub(super) fn lock_at(height: i32, hash: BlockHash) -> Arc<ChainLockSig> {
    Arc::new(ChainLockSig {
        height,
        block_hash: hash,
        sig: ChainLockSig::null().sig,
    })
}

/// A chain of ids 0..=6 at heights 0..=6, the tip at 6.
fn active(h: u32) -> Option<BlockId> {
    (h <= 6).then_some(BlockId(h))
}

/// `pBlockIndexBestCL` reads the best lock's height on the tip's chain, never its hash, and
/// only without a best lock, or with Core's null one, the tip's coinbase.
// Core: rpc/rawtransaction.cpp:851-864
#[test]
fn the_chainlock_block_is_the_best_locks_height_else_the_coinbases() {
    let tip = block_ref(6, 6);
    let unread = || -> Result<Option<u32>, ()> { panic!("the coinbase is read with a best lock") };
    let other_branch = lock_at(4, BlockHash::from([0xee; 32]));
    assert_eq!(cl_block(Some(&other_branch), unread, &tip, active), Ok(Some(BlockId(4))));
    let above = lock_at(7, BlockHash::from([0xee; 32]));
    assert_eq!(cl_block(Some(&above), unread, &tip, active), Ok(None));
    let at_tip = lock_at(6, tip.hash);
    assert_eq!(cl_block(Some(&at_tip), unread, &tip, active), Ok(Some(tip.id)));
    // A lock at -1 on a nonzero hash is not Core's null one: its ancestor is none.
    let below = lock_at(-1, BlockHash::from([0xee; 32]));
    assert_eq!(cl_block(Some(&below), unread, &tip, active), Ok(None));

    let diff = |d: Option<u32>| move || -> Result<Option<u32>, ()> { Ok(d) };
    assert_eq!(cl_block(None, diff(Some(0)), &tip, active), Ok(Some(BlockId(5))));
    assert_eq!(cl_block(None, diff(Some(2)), &tip, active), Ok(Some(BlockId(3))));
    assert_eq!(cl_block(None, diff(Some(5)), &tip, active), Ok(Some(BlockId(0))));
    assert_eq!(cl_block(None, diff(Some(6)), &tip, active), Ok(None));
    assert_eq!(cl_block(None, diff(Some(u32::MAX)), &tip, active), Ok(None));
    assert_eq!(cl_block(None, diff(None), &tip, active), Ok(None));
    let null = ChainLockSig::null();
    assert_eq!(cl_block(Some(&null), diff(Some(0)), &tip, active), Ok(Some(BlockId(5))));
    assert_eq!(cl_block(None, || Err("store"), &tip, active), Err("store"));
}

/// A source of `ancestors` whose every carrier embeds `entry`.
struct Certified {
    ancestors: Vec<Carrier>,
    entry: CarrierEntry,
}

impl CarrierSource for Certified {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        self.ancestors.get(usize::try_from(height).ok()?).copied()
    }

    fn load(&mut self, _: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        Ok(self.entry)
    }

    fn interrupted(&self) -> bool {
        false
    }
}

fn signed_entry() -> CarrierEntry {
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[7; 32]).expect("a key");
    CarrierEntry {
        height_diff: 0,
        signature: key.sign_message(b"bl-689a").to_bytes(),
    }
}

fn certified(chain: &ChainHandle, blocks: &[Arc<Block>]) -> Certified {
    let reader = chain.reader();
    let genesis = reader.ancestor(reader.lookup(&blocks[0].hash()).unwrap(), 0).unwrap();
    let ancestors = std::iter::once(genesis)
        .chain(blocks.iter().map(|b| reader.lookup(&b.hash()).unwrap()))
        .enumerate()
        .map(|(height, id)| Carrier {
            height: i32::try_from(height).unwrap(),
            hash: reader.entry(id).unwrap().hash,
            id,
        })
        .collect();
    Certified {
        ancestors,
        entry: signed_entry(),
    }
}

/// A started V over `files` on `n` blocks of regtest, with the coins attached through
/// `connector`.
fn started(
    files: Box<dyn BlockFiles>,
    connector: Box<dyn BlockConnector>,
    n: u32,
) -> (Chain, Vec<Arc<Block>>, Arc<RecordingAbort>) {
    let p = regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let time = i64::from(genesis.header().raw().time()) + 3600;
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(time));
    let abort = Arc::new(RecordingAbort::default());
    let mut chain = Chain::start(fresh(&p, &clock, &abort, files)).expect("V starts");
    startup_over(&mut chain, connector, Box::new(NoFlush));
    imported(&mut chain);
    let blocks = branch(&p, &genesis, 0, n, 0);
    (chain, blocks, abort)
}

fn connect(chain: &Chain, block: &Arc<Block>) {
    let r = chain.handle().process_block(Arc::clone(block), true, None, true).recv();
    assert!(r.expect("V answers").accepted);
}

/// Holds V in a query turn until the returned sender is dropped or sent to; returns once V is
/// held.
pub(crate) fn hold_v(chain: &ChainHandle) -> mpsc::Sender<()> {
    let (release, held) = mpsc::channel::<()>();
    let (entered, inside) = mpsc::channel();
    let _turn = chain.query(move |_| {
        entered.send(()).expect("the test waits");
        let _ = held.recv();
    });
    inside.recv().expect("V runs the turn");
    release
}

/// The found carrier's active-chain membership is read after the search and before
/// `Signed()`: a carrier that left the active chain is ChainChanged, with no signature decoded;
/// a V that no longer answers is the server's abort.
// Core: rpc/quorums.cpp:1442-1451
#[test]
fn a_carrier_off_the_active_chain_is_chain_changed_before_the_signature() {
    let (mut chain, blocks, abort) =
        started(Box::new(MemBlockFiles::default()), Box::new(NullConnector), 6);
    for b in &blocks {
        connect(&chain, b);
    }
    let handle = chain.handle().clone();
    let active =
        |carrier| handle.query(move |q| q.chain.active_contains_private(carrier)).recv().ok();
    let up = Cell::new(false);
    let bls_read = Cell::new(0);
    let decode = |cl: &HistoricalCl| {
        bls_read.set(bls_read.get() + 1);
        cl.signed(BLS, None)
    };

    let found = chainlock_lookup(4, 6, 1, certified(&handle, &blocks), &up, active, decode);
    let want = HistoricalChainLock {
        block_hash: blocks[3].hash(),
        signature: signed_entry().signature,
        carrier_height: 5,
    };
    assert_eq!(found, Ok(want));
    assert_eq!(bls_read.get(), 1);

    let invalidated = handle.invalidate_block(blocks[4].hash()).recv().expect("V answers");
    assert_eq!(invalidated, Ok(()));
    let source = certified(&handle, &blocks);
    assert_eq!(source.ancestor(5).map(|c| c.hash), Some(blocks[4].hash()), "still readable");
    let changed = chainlock_lookup(4, 6, 1, source, &up, active, decode);
    assert_eq!(changed, Err(ClLookupError::ChainChanged));
    let gone = chainlock_lookup(4, 6, 1, certified(&handle, &blocks), &up, |_| None, decode);
    assert_eq!(gone, Err(ClLookupError::Failed(aborted())));
    assert_eq!(bls_read.get(), 1, "no signature decoded off the active chain");

    chain.stop();
    assert!(abort.messages().is_empty(), "{:?}", abort.messages());
}

/// Each carrier's position is read in a V query turn: a load waits while V is held. Its block
/// is then read from the files: a version-1 coinbase is no CbTx, so the read block is
/// `InvalidCoinbase`, and without files it is unavailable. The fixed tip's ancestry stays
/// readable after it leaves the active chain.
// Core: rpc/quorums.cpp:1437-1441; node/blockstorage.cpp:833-846; chainlock/clsig.cpp:128-150
#[test]
fn each_carrier_position_is_read_in_a_v_turn() {
    let files = SharedFiles::default();
    let (mut chain, blocks, abort) = started(Box::new(files.clone()), Box::new(NullConnector), 6);
    for b in &blocks {
        connect(&chain, b);
    }
    let handle = chain.handle().clone();
    let tip = id(&handle, &blocks[5]);
    let up = Cell::new(false);
    let memos = ProofMemos::default();
    let mut source = NodeCarriers {
        chain: &handle,
        tip,
        files: Some(&files),
        v_gone: &up,
        memos: &memos,
    };
    let at = |source: &NodeCarriers<'_>, h| source.ancestor(h).expect("an ancestor");
    assert_eq!(at(&source, 3).hash, blocks[2].hash());
    assert_eq!(source.ancestor(7), None);
    assert_eq!(source.ancestor(-1), None);
    let carrier = at(&source, 3);
    assert_eq!(source.load(&carrier), Err(HistoricalClError::InvalidCoinbase));

    let release = hold_v(&handle);
    std::thread::scope(|scope| {
        let (done, loaded) = mpsc::channel();
        let (chain, files) = (&handle, &files);
        scope.spawn(move || {
            let up = Cell::new(false);
            let mut source = NodeCarriers {
                chain,
                tip,
                files: Some(files),
                v_gone: &up,
                memos: &ProofMemos::default(),
            };
            done.send(source.load(&carrier)).expect("the test waits");
        });
        let waited = loaded.recv_timeout(Duration::from_millis(300));
        assert!(waited.is_err(), "the position waits for V: {waited:?}");
        release.send(()).expect("V is held");
        let load = loaded.recv_timeout(Duration::from_secs(60)).expect("V released");
        assert_eq!(load, Err(HistoricalClError::InvalidCoinbase));
    });

    let invalidated = handle.invalidate_block(blocks[3].hash()).recv().expect("V answers");
    assert_eq!(invalidated, Ok(()));
    let off = at(&source, 6);
    assert_eq!(off.hash, blocks[5].hash());
    assert_eq!(source.load(&off), Err(HistoricalClError::InvalidCoinbase), "still read");
    let mut unfiled = NodeCarriers {
        files: None,
        ..source
    };
    assert_eq!(unfiled.load(&carrier), Err(HistoricalClError::Unavailable));
    assert!(!up.get());

    let reconsidered = handle.reconsider_block(blocks[3].hash(), false).recv().expect("V answers");
    assert_eq!(reconsidered, Ok(()));
    let invalid = HistoricalClError::InvalidCoinbase.to_string();
    let lookup = chainlock_lookup(2, 6, 1, source, &up, |_| Some(true), |cl| cl.signed(BLS, None));
    assert_eq!(lookup, Err(ClLookupError::Failed(invalid)), "carrier 3 is read first");
    // Regtest's V20 is above this chain, so the node's own lookup reads no carrier.
    let none = node_chainlock_by_height(&handle, Some(&files), &memos, 2);
    assert_eq!(none, Err(ClLookupError::NotFound));

    chain.stop();
    assert!(abort.messages().is_empty(), "{:?}", abort.messages());
}

/// A V that answers no more during the search is the server's abort, not missing block data:
/// the carrier's position turn has no answer.
// Core: rpc/server.cpp (the server's abort text, RP1a D9)
#[test]
fn a_v_gone_during_the_search_is_the_servers_abort() {
    let files = SharedFiles::default();
    let (mut chain, blocks, _abort) = started(Box::new(files.clone()), Box::new(NullConnector), 6);
    for b in &blocks {
        connect(&chain, b);
    }
    let handle = chain.handle().clone();
    let tip = id(&handle, &blocks[5]);
    chain.stop();
    let gone = Cell::new(false);
    let memos = ProofMemos::default();
    let mut source = NodeCarriers {
        chain: &handle,
        tip,
        files: Some(&files),
        v_gone: &gone,
        memos: &memos,
    };
    let carrier = source.ancestor(3).expect("the index outlives V");
    assert_eq!(source.load(&carrier), Err(HistoricalClError::Unavailable));
    assert!(gone.get());
    gone.set(false);
    // A carrier read before needs no V and no file; the failed read above was not kept.
    let kept = source.ancestor(4).expect("the index outlives V");
    let read: Result<_, HistoricalClError> = memos.carrier(&kept.hash, || Ok(signed_entry()));
    assert_eq!(source.load(&kept), read);
    assert!(!gone.get());
    let lookup =
        chainlock_lookup(2, 6, 1, source, &gone, |_| Some(true), |cl| cl.signed(BLS, None));
    assert_eq!(lookup, Err(ClLookupError::Failed(aborted())));
    let lookup = node_chainlock_by_height(&handle, Some(&files), &memos, 2);
    assert_eq!(lookup, Err(ClLookupError::Failed(aborted())), "the tip turn too");
}

/// One evo read V's turn made: a pool after the block at a height, or the tip coinbase's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    Pool(u32),
    Coinbase(u32, BlsCtx),
}

/// Evo reads from tables: an index is in the pool after every block from its unlock height;
/// each height's coinbase embeds the lock of its table row. Every read is logged.
struct FixtureReads {
    unlocks: Vec<(u64, u32)>,
    coinbase: BTreeMap<u32, u32>,
    log: Arc<Mutex<Vec<Read>>>,
    probe: Arc<Mutex<Probe>>,
}

/// A test's hold on [`FixtureReads`]' pool reads: `hook` runs in the first one after it is set;
/// each read logs whether V's index holds `watch` by then.
#[derive(Default)]
struct Probe {
    hook: Option<Box<dyn FnOnce() + Send>>,
    watch: Option<BlockHash>,
    seen: Vec<bool>,
}

impl EvoReads for FixtureReads {
    fn list_at(&self, cx: EvoReadCx<'_>, at: BlockId) -> Result<Arc<MnList>, StoreError> {
        NoEvoReads.list_at(cx, at)
    }

    fn credit_pool_after(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
    ) -> Result<Option<Arc<PoolState>>, StoreError> {
        let height = cx.reader.entry(at).expect("resident").height;
        self.log.lock().unwrap().push(Read::Pool(height));
        let mut probe = self.probe.lock().unwrap();
        if let Some(watch) = probe.watch {
            let seen = cx.reader.lookup(&watch).is_some();
            probe.seen.push(seen);
        }
        if let Some(hook) = probe.hook.take() {
            hook();
        }
        let mut indexes = RangesSet::default();
        for (index, _) in self.unlocks.iter().filter(|(_, h)| *h <= height) {
            indexes.add(*index);
        }
        Ok(Some(Arc::new(Ok(CreditPool {
            indexes,
            ..CreditPool::default()
        }))))
    }

    fn credit_pool_info(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
        window_blocks: i32,
    ) -> Result<Result<CreditPoolInfo, PoolError>, StoreError> {
        NoEvoReads.credit_pool_info(cx, at, window_blocks)
    }

    fn has_mined_commitment(
        &self,
        cx: EvoReadCx<'_>,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        tip: BlockId,
    ) -> Result<bool, StoreError> {
        NoEvoReads.has_mined_commitment(cx, llmq_type, quorum_hash, tip)
    }

    fn coinbase_chainlock_at(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
        bls: BlsCtx,
    ) -> Result<Option<u32>, StoreError> {
        let height = cx.reader.entry(at).expect("resident").height;
        self.log.lock().unwrap().push(Read::Coinbase(height, bls));
        Ok(self.coinbase.get(&height).copied())
    }
}

/// [`NullConnector`]'s connects, publishing [`COMMITTED`] as the committed scheme, with
/// [`FixtureReads`] as V's evo reads.
struct FixtureConnector(FixtureReads);

impl BlockConnector for FixtureConnector {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, check_pow, check_merkle)
    }

    fn published_bls(&self) -> Option<BlsCtx> {
        Some(COMMITTED)
    }

    fn evo_reads(&self) -> &dyn EvoReads {
        &self.0
    }

    fn ehf_rows(&self) -> Option<Arc<dyn EhfRows>> {
        NullConnector.ehf_rows()
    }

    fn verify_scratch(
        &mut self,
        parent: ScratchParent,
    ) -> Result<Option<Box<dyn ScratchView>>, Fatal> {
        NullConnector.verify_scratch(parent)
    }

    fn take_scratch_refusal(&mut self) -> Option<String> {
        NullConnector.take_scratch_refusal()
    }

    fn take_undo_fault(&mut self) -> Option<Fatal> {
        NullConnector.take_undo_fault()
    }
}

/// The tip's height in every fixture.
const T: u32 = 6;

/// One fixture: a real V on `T` blocks over [`FixtureReads`], the node's command table on it,
/// and the block `T + 1` not yet connected.
struct Fixture {
    chain: Chain,
    blocks: Vec<Arc<Block>>,
    slot: Arc<ChainSlot>,
    table: Arc<RpcServer>,
    log: Arc<Mutex<Vec<Read>>>,
    probe: Arc<Mutex<Probe>>,
    abort: Arc<RecordingAbort>,
}

impl Fixture {
    fn new(unlocks: &[(u64, u32)], coinbase: &[(u32, u32)]) -> Fixture {
        let log = Arc::new(Mutex::new(Vec::new()));
        let probe = Arc::new(Mutex::new(Probe::default()));
        let reads = FixtureReads {
            unlocks: unlocks.to_vec(),
            coinbase: coinbase.iter().copied().collect(),
            log: Arc::clone(&log),
            probe: Arc::clone(&probe),
        };
        let files = Box::new(MemBlockFiles::default());
        let (chain, blocks, abort) = started(files, Box::new(FixtureConnector(reads)), T + 1);
        for b in &blocks[..T as usize] {
            connect(&chain, b);
        }
        let p = regtest();
        let slot = Arc::new(ChainSlot::default());
        slot.attach(chain.handle(), chain.signals(), None, None, None);
        let clock = Arc::new(MockClock::at(1_296_688_662 + 3600));
        let table = command_table(
            &p,
            &Arc::new(Logger::new()),
            &Arc::new(ShutdownState::new()),
            &clock,
            (true, &Scheduler::new()),
            &slot,
            &Arc::default(),
            &Arc::default(),
            &Arc::default(),
            Default::default(),
            std::env::temp_dir(),
        );
        table.start();
        table.set_warmup_finished();
        log.lock().unwrap().clear();
        Fixture {
            chain,
            blocks,
            slot,
            table,
            log,
            probe,
            abort,
        }
    }

    /// The block at `height` on the fixture's chain.
    fn block(&self, height: u32) -> &Block {
        &self.blocks[height as usize - 1]
    }

    /// `UpdateBestChainlock` for a lock on `hash` at `height`, then the reads it made dropped.
    fn record(&self, height: u32, hash: BlockHash) {
        self.record_sig(lock_at(i32::try_from(height).unwrap(), hash));
    }

    /// `UpdateBestChainlock` for `sig`, then the reads it made dropped.
    fn record_sig(&self, sig: Arc<ChainLockSig>) {
        let hash = sig.block_hash;
        let mut b = *hash.as_bytes();
        b[0] ^= 0x5a;
        let sig_hash = Hash256::from_lendian(b);
        let reply = self.chain.handle().record_chainlock(sig, sig_hash, None).recv();
        assert!(reply.is_ok(), "V records the lock");
        // The publish after the lock reads the tip's pool for the view, not for the RPC.
        self.chain.handle().query(|_| ()).recv().expect("V answers");
        self.take_reads();
    }

    /// `getassetunlockstatuses` for `indexes`, at `height` if given: each index's status.
    fn statuses(&self, indexes: &[u64], height: Option<u32>) -> Vec<&'static str> {
        let list: Vec<String> = indexes.iter().map(|i| format!(r#""{i}""#)).collect();
        let params = match height {
            Some(h) => format!("[[{}], {h}]", list.join(",")),
            None => format!("[[{}]]", list.join(",")),
        };
        let reply = rpc(&self.table, "getassetunlockstatuses", &params).expect("statuses");
        let parsed = dashd_rpc::UniValue::read(reply.as_bytes()).expect("JSON");
        let mut out = Vec::new();
        for (i, row) in parsed.get_values().expect("an array").iter().enumerate() {
            let want = format!(r#"{{"index":{},"status":"#, indexes[i]);
            let written = row.write();
            assert!(written.starts_with(&want), "{written}");
            let status = ["chainlocked", "mined", "unknown"]
                .into_iter()
                .find(|s| written == format!(r#"{want}"{s}"}}"#))
                .unwrap_or_else(|| panic!("an exact status row: {written}"));
            out.push(status);
        }
        out
    }

    fn take_reads(&self) -> Vec<Read> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }

    /// V's lock state and the published view's: no best lock, no known one, the zero hash.
    fn assert_no_best_lock(&self) {
        fn unset(cl: &ClSigs) -> bool {
            cl.best.is_none() && cl.best_known.is_none() && cl.best_hash == Hash256::ZERO
        }
        let v = self.chain.handle().query(|q| unset(q.cl)).recv().expect("V answers");
        assert!(v, "V's ClSigs");
        assert!(unset(&self.chain.handle().view_handle().cl()), "the published ClSigs");
        assert!(self.chain.handle().view().best_chainlock().is_none(), "the published view");
        let none = r#"{"code":-32603,"message":"Unable to find any ChainLock"}"#.to_owned();
        assert_eq!(rpc(&self.table, "getbestchainlock", "[]"), Err((-32603, none)));
    }

    fn finish(mut self) {
        self.slot.detach();
        self.table.interrupt();
        self.chain.stop();
        assert!(self.abort.messages().is_empty(), "{:?}", self.abort.messages());
    }
}

/// Whether Core's answer with a ChainLock block at `l_d` and rdashd's at `l_r` (-1: none) differ
/// for an index unlocked at `h` (`None`: never) on a tip at [`T`].
fn interval_differs(l_d: i64, l_r: i64, h: Option<u32>) -> bool {
    h.is_some_and(|h| l_d.min(l_r) < i64::from(h) && i64::from(h) <= l_d.max(l_r))
}

/// The best lock each case records, by height, on its own fresh fixture.
#[derive(Clone, Copy, Debug)]
enum Best {
    Unset,
    At(u32),
    UnknownAbove,
}

/// With no best ChainLock recorded, `getassetunlockstatuses` takes Core's own null-lock path, the
/// tip coinbase's lock; a fixture with a best lock recorded is Core's answer with one. The two
/// differ exactly for an index unlocked above the lower of the two lock heights and at or below
/// the higher; with a height every case agrees; no best lock is ever derived.
// Core: rpc/rawtransaction.cpp:827-899
#[test]
fn no_best_chainlock_takes_the_coinbase_path() {
    const C: u32 = T - 1;
    // Fixture B: the tip's coinbase certifies C (diff 0); a, b, d unlocked at T, C, C - 1.
    let b_unlocks = [(101, T), (102, C), (103, C - 1)];
    let b_coinbase = [(T, 0), (T + 1, 0)];
    let b_indexes = [101, 102, 103, 999];
    let b_heights = [Some(T), Some(C), Some(C - 1), None];
    let b_cases: [(Best, [&str; 4]); 5] = [
        (Best::Unset, ["mined", "chainlocked", "chainlocked", "unknown"]),
        (Best::At(T), ["chainlocked", "chainlocked", "chainlocked", "unknown"]),
        (Best::At(C), ["mined", "chainlocked", "chainlocked", "unknown"]),
        (Best::At(C - 1), ["mined", "mined", "chainlocked", "unknown"]),
        (Best::UnknownAbove, ["mined", "mined", "mined", "unknown"]),
    ];
    // Fixture A: no certificate at the tip; x, y unlocked at T - 2 and T.
    let a_unlocks = [(201, T - 2), (202, T)];
    let a_coinbase = [(T + 1, 0)];
    let a_indexes = [201, 202, 999];
    let a_heights = [Some(T - 2), Some(T), None];
    let a_cases: [(Best, [&str; 3]); 2] = [
        (Best::Unset, ["mined", "mined", "unknown"]),
        (Best::At(T), ["chainlocked", "chainlocked", "unknown"]),
    ];

    run_fixture(&b_unlocks, &b_coinbase, i64::from(C), &b_indexes, &b_heights, &b_cases);
    run_fixture(&a_unlocks, &a_coinbase, -1, &a_indexes, &a_heights, &a_cases);
}

/// Each case on its own fixture: the no-height answer, the reads behind it, the interval rule
/// against the unset case, and every height's answer, equal across cases. The unset case then
/// shows no best lock is written through repeated calls and a tip advance whose coinbase
/// carries a newer lock.
fn run_fixture<const N: usize>(
    unlocks: &[(u64, u32)],
    coinbase: &[(u32, u32)],
    l_r: i64,
    indexes: &[u64; N],
    unlocked_at: &[Option<u32>; N],
    cases: &[(Best, [&str; N])],
) {
    let unset = cases[0].1;
    let mut by_height: Option<Vec<Vec<&str>>> = None;
    for (best, want) in cases {
        let f = Fixture::new(unlocks, coinbase);
        let l_d = match best {
            Best::Unset => None,
            Best::At(h) => {
                f.record(*h, f.block(*h).hash());
                Some(i64::from(*h))
            }
            Best::UnknownAbove => {
                f.record(T + 1, BlockHash::from([0x77; 32]));
                Some(-1)
            }
        };
        assert_eq!(f.statuses(indexes, None), want, "{best:?}");
        let reads = f.take_reads();
        let cl_height = match best {
            Best::Unset => u32::try_from(l_r).ok(),
            Best::At(h) => Some(*h),
            Best::UnknownAbove => None,
        };
        let mut want_reads = Vec::new();
        if matches!(best, Best::Unset) {
            want_reads.push(Read::Coinbase(T, COMMITTED));
        }
        want_reads.extend(cl_height.map(Read::Pool));
        if cl_height != Some(T) {
            want_reads.push(Read::Pool(T));
        }
        assert_eq!(reads, want_reads, "{best:?}: the coinbase only without a best lock");

        if let Some(l_d) = l_d {
            for (i, h) in unlocked_at.iter().enumerate() {
                let differs = want[i] != unset[i];
                assert_eq!(
                    differs,
                    interval_differs(l_d, l_r, *h),
                    "{best:?} index {}",
                    indexes[i]
                );
                if differs {
                    let (rdashd, core) = if l_d > l_r {
                        ("mined", "chainlocked")
                    } else {
                        ("chainlocked", "mined")
                    };
                    assert_eq!(
                        (unset[i], want[i]),
                        (rdashd, core),
                        "{best:?} index {}",
                        indexes[i]
                    );
                }
            }
        }

        let heights: Vec<Vec<&str>> = (0..=T).map(|h| f.statuses(indexes, Some(h))).collect();
        for (h, answer) in heights.iter().enumerate() {
            for (i, at) in unlocked_at.iter().enumerate() {
                let locked = at.is_some_and(|at| at as usize <= h);
                assert_eq!(
                    answer[i],
                    if locked {
                        "chainlocked"
                    } else {
                        "unknown"
                    },
                    "{h}"
                );
            }
        }
        match &by_height {
            Some(first) => assert_eq!(&heights, first, "{best:?}: a height's answer"),
            None => by_height = Some(heights),
        }

        if matches!(best, Best::Unset) {
            f.assert_no_best_lock();
            // Core's null lock is stale against no best lock: nothing records it.
            f.record_sig(Arc::new(ChainLockSig::null()));
            f.assert_no_best_lock();
            assert_eq!(f.statuses(indexes, None), *want, "after a null lock");
            for _ in 0..3 {
                assert_eq!(f.statuses(indexes, None), *want);
            }
            f.assert_no_best_lock();
            connect(&f.chain, &f.blocks[T as usize]);
            let advanced: Vec<&str> = unlocked_at
                .iter()
                .map(|h| {
                    if h.is_some() {
                        "chainlocked"
                    } else {
                        "unknown"
                    }
                })
                .collect();
            for _ in 0..2 {
                assert_eq!(f.statuses(indexes, None), advanced, "{best:?} at T + 1");
            }
            f.assert_no_best_lock();
        }
        f.finish();
    }
}

/// `Writer::asset_unlock_pools` reads in one V turn: a block sent to V during its first pool
/// read connects only after the call, so both pools are the state before it, and the call
/// answers as on that state; then V connects it.
// Core: rpc/rawtransaction.cpp:827-876
#[test]
fn the_unlock_pools_are_one_v_turn() {
    const C: u32 = T - 1;
    let f = Fixture::new(&[(101, T), (102, C), (103, C - 1)], &[(T, 0), (T + 1, 0)]);
    let next = Arc::clone(&f.blocks[T as usize]);
    let handle = f.chain.handle().clone();
    let (sent, reply) = mpsc::channel();
    {
        let mut probe = f.probe.lock().unwrap();
        probe.watch = Some(next.hash());
        probe.hook = Some(Box::new(move || {
            let r = handle.process_block(next, true, None, true);
            sent.send(r).expect("the test waits");
        }));
    }
    let indexes = [101, 102, 103, 999];
    assert_eq!(f.statuses(&indexes, None), ["mined", "chainlocked", "chainlocked", "unknown"]);
    let block = reply.recv().expect("the hook ran").recv().expect("V answers");
    assert!(block.accepted, "V connects it after the call");
    // The call's reads, then the connect's own.
    let reads = f.take_reads();
    assert_eq!(reads[..3], [Read::Coinbase(T, COMMITTED), Read::Pool(C), Read::Pool(T)]);
    let seen = f.probe.lock().unwrap().seen.clone();
    assert_eq!(seen[..2], [false, false], "both pools before the block: {seen:?}");
    let tip = f.chain.handle().query(|q| q.chain.private_tip().map(|(t, _)| t.height));
    assert_eq!(tip.recv().expect("V answers"), Some(T + 1));
    f.finish();
}

/// A best lock naming a block V indexed off the active chain, at another height, is resolved by
/// its height on the tip's chain: the active block there, never the named one.
// Core: rpc/rawtransaction.cpp:851-855; chainlock/chainlock.cpp:115-125
#[test]
fn a_best_lock_on_another_branch_is_the_active_block_at_its_height() {
    const H: u32 = T - 1;
    const SIDE: u32 = 3;
    let f = Fixture::new(&[(301, SIDE), (302, SIDE + 1), (303, H), (304, T)], &[]);
    let genesis = dashd_chainstate::chain::genesis_block(&regtest());
    let side = branch(&regtest(), &genesis, 0, SIDE, 1);
    for b in &side {
        connect(&f.chain, b);
    }
    let named = side[SIDE as usize - 1].hash();
    let handle = f.chain.handle().clone();
    let placed = handle.query(move |q| {
        let id = q.chain.reader().lookup(&named).expect("indexed");
        let height = q.chain.reader().entry(id).expect("resident").height;
        (height, q.chain.active_contains_private(id), q.chain.private_tip().map(|(t, _)| t.height))
    });
    assert_eq!(placed.recv().expect("V answers"), (SIDE, false, Some(T)));
    assert_ne!(f.block(H).hash(), named);
    f.take_reads();

    f.record(H, named);
    let sigs = handle.query(|q| (q.cl.best.clone(), q.cl.best_known.is_none())).recv();
    let (best, unknown) = sigs.expect("V answers");
    assert_eq!(best.map(|b| (b.height, b.block_hash)), Some((i32::try_from(H).unwrap(), named)));
    assert!(unknown, "a height mismatch moves no floor");

    let indexes = [301, 302, 303, 304];
    assert_eq!(f.statuses(&indexes, None), ["chainlocked", "chainlocked", "chainlocked", "mined"]);
    assert_eq!(f.take_reads(), [Read::Pool(H), Read::Pool(T)]);
    f.finish();
}

fn test_bls_sigs() -> ([u8; 96], [u8; 96]) {
    use dash_pkc::bls::core::BlsSigValue;
    use dash_pkc::bls::{BlsSchemeKind, BlsSigId};

    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[7; 32]).expect("key");
    let sig = key.sign_with(&[7; 32], BlsSigId::Basic);
    let val = BlsSigValue::from_canonical(&sig.to_bytes(), BlsSchemeKind::Basic).expect("valid");
    let basic = val.to_bytes(BlsSchemeKind::Basic);
    let legacy = val.to_bytes(BlsSchemeKind::Legacy);
    assert!(dash_llmq::sigenv::recovered_sig_readable(&basic, false));
    assert!(!dash_llmq::sigenv::recovered_sig_readable(&basic, true));
    assert!(dash_llmq::sigenv::recovered_sig_readable(&legacy, true));
    assert!(!dash_llmq::sigenv::recovered_sig_readable(&legacy, false));
    (basic, legacy)
}

fn regtest_with_v19(v19: u32) -> Arc<ChainSetup> {
    use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};

    Arc::new(
        ChainParamsBuilder::new(Network::Regtest, Release::V24_0)
            .arg(ChainOption::TestActivationHeight, format!("v19@{v19}"))
            .build()
            .expect("regtest"),
    )
}

struct ProcessBlsConnector(BlsCtx);

impl BlockConnector for ProcessBlsConnector {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, check_pow, check_merkle)
    }

    fn published_bls(&self) -> Option<BlsCtx> {
        Some(self.0)
    }

    fn evo_reads(&self) -> &dyn EvoReads {
        &NoEvoReads
    }

    fn ehf_rows(&self) -> Option<Arc<dyn EhfRows>> {
        NullConnector.ehf_rows()
    }

    fn verify_scratch(
        &mut self,
        parent: ScratchParent,
    ) -> Result<Option<Box<dyn ScratchView>>, Fatal> {
        NullConnector.verify_scratch(parent)
    }

    fn take_scratch_refusal(&mut self) -> Option<String> {
        NullConnector.take_scratch_refusal()
    }

    fn take_undo_fault(&mut self) -> Option<Fatal> {
        NullConnector.take_undo_fault()
    }
}

/// V19 boundary for `verifychainlock`'s read scheme: block height `V19 - 2` reads legacy and
/// `V19 - 1` reads basic, strictly from the block's height and never from the process flag.
// Core: rpc/quorums.cpp:1244-1256; deploymentstatus.h:14-18
#[test]
fn verifychainlock_v19_boundary_uses_block_height_not_process_flag() {
    const V19: u32 = 4;
    let (basic, legacy) = test_bls_sigs();

    assert_eq!(
        cl_read_scheme(&legacy, Some(V19 - 2), V19, recovered_sig_readable),
        Some(BlsCtx::LEGACY)
    );
    assert_eq!(cl_read_scheme(&basic, Some(V19 - 2), V19, recovered_sig_readable), None);
    assert_eq!(
        cl_read_scheme(&basic, Some(V19 - 1), V19, recovered_sig_readable),
        Some(BlsCtx::BASIC)
    );
    assert_eq!(cl_read_scheme(&legacy, Some(V19 - 1), V19, recovered_sig_readable), None);

    // Through ChainSlot::chainman with the process flag set to the OPPOSITE scheme.
    for (block_height, process_bls, accepted, rejected) in
        [(V19 - 2, BlsCtx::BASIC, legacy, basic), (V19 - 1, BlsCtx::LEGACY, basic, legacy)]
    {
        let params = regtest_with_v19(V19);
        let genesis = dashd_chainstate::chain::genesis_block(&params);
        let clock: Arc<dyn Clock> =
            Arc::new(MockClock::at(i64::from(genesis.header().raw().time()) + 3600));
        let abort = Arc::new(RecordingAbort::default());
        let mut chain =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .expect("V");
        startup_over(&mut chain, Box::new(ProcessBlsConnector(process_bls)), Box::new(NoFlush));
        imported(&mut chain);
        assert_eq!(chain.handle().view().bls, process_bls);

        let slot = ChainSlot::default();
        slot.attach(chain.handle(), chain.signals(), None, None, None);
        let runtime = dashd_locks::signing_fake::FakeSignShares::new();
        slot.set_sign(crate::rpc::evo::RpcSign::new(
            Arc::clone(&params),
            Box::new(move || process_bls.is_legacy()),
            Arc::clone(&runtime) as _,
            Arc::new(dash_llmq::sigenv::fakes::FakeLookup::default()) as _,
            None,
        ));
        drop(runtime);
        let cm = slot.chainman().expect("attached");
        let h = i32::try_from(block_height).unwrap();
        // Readable under the block's scheme -> proceeds past step c and hits NoLlmq.
        assert_eq!(
            cm.verify_chainlock(h, &genesis.hash(), &accepted, Some(block_height)),
            Err(ClVerifyError::NoLlmq),
            "height {block_height}, process_bls {process_bls:?}"
        );
        // Unreadable under the block's scheme -> refused at step c as BadSignature.
        assert_eq!(
            cm.verify_chainlock(h, &genesis.hash(), &rejected, Some(block_height)),
            Err(ClVerifyError::BadSignature),
            "height {block_height}, process_bls {process_bls:?}"
        );
        chain.stop();
    }
}

/// With no block (`block_height: None`), basic is tried first and legacy only if basic fails.
// Core: rpc/quorums.cpp:1250-1256
#[test]
fn verifychainlock_no_block_tries_basic_first() {
    let (basic, legacy) = test_bls_sigs();

    let mut tried = Vec::new();
    let got = cl_read_scheme(&basic, None, 4, |_, is_legacy| {
        tried.push(is_legacy);
        !is_legacy
    });
    assert_eq!(got, Some(BlsCtx::BASIC));
    assert_eq!(tried, [false], "basic succeeds without trying legacy");

    tried.clear();
    let got = cl_read_scheme(&legacy, None, 4, |_, is_legacy| {
        tried.push(is_legacy);
        is_legacy
    });
    assert_eq!(got, Some(BlsCtx::LEGACY));
    assert_eq!(tried, [false, true], "basic tried first, then legacy");

    tried.clear();
    let got = cl_read_scheme(&[0; 96], None, 4, |_, is_legacy| {
        tried.push(is_legacy);
        false
    });
    assert_eq!(got, None);
    assert_eq!(tried, [false, true]);

    assert_eq!(cl_read_scheme(&basic, None, 4, recovered_sig_readable), Some(BlsCtx::BASIC));
    assert_eq!(cl_read_scheme(&legacy, None, 4, recovered_sig_readable), Some(BlsCtx::LEGACY));
    assert_eq!(cl_read_scheme(&[0; 96], None, 4, recovered_sig_readable), None);
}

/// Missing/dropped LLMQ context gives `NoLlmq` (after signature read); a running V with a
/// facade and no evo tip gives `Failed("the active tip is not available")`; a stopped V gives
/// `Failed(ABORTED)`.
#[test]
fn verifychainlock_no_llmq_no_evo_tip_and_stopped_v() {
    use dash_llmq::sigenv::fakes::FakeLookup;
    use dashd_locks::signing_fake::FakeSignShares;

    let (basic, _) = test_bls_sigs();
    let params = regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&params);
    let (mut chain, _abort) = crate::locks::v_with_facade_over(Default::default());

    let slot = ChainSlot::default();
    slot.attach(chain.handle(), chain.signals(), None, None, None);

    let runtime = FakeSignShares::new();
    let lookup = Arc::new(FakeLookup::default());
    slot.set_sign(crate::rpc::evo::RpcSign::new(
        Arc::clone(&params),
        Box::new(|| false),
        Arc::clone(&runtime) as _,
        Arc::clone(&lookup) as _,
        None,
    ));

    // With live runtime and V with facade but no tip: departure from Core -> "the active tip is not available".
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.verify_chainlock(8, &genesis.hash(), &basic, None),
        Err(ClVerifyError::Failed("the active tip is not available".into()))
    );

    // Once V stops: Failed(ABORTED).
    chain.stop();
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.verify_chainlock(8, &genesis.hash(), &basic, None),
        Err(ClVerifyError::Failed(aborted()))
    );

    // Once LLMQ runtime drops: BadSignature still wins over NoLlmq; valid sig gives NoLlmq.
    drop(runtime);
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.verify_chainlock(8, &genesis.hash(), &[0; 96], None),
        Err(ClVerifyError::BadSignature)
    );
    assert_eq!(cm.verify_chainlock(8, &genesis.hash(), &basic, None), Err(ClVerifyError::NoLlmq));
}

/// V19 boundary for `verifyislock`'s read scheme: block height `V19 - 2` reads legacy and
/// `V19 - 1` reads basic, strictly from the block's height and never from the process flag.
// Core: rpc/quorums.cpp:1327-1333; deploymentstatus.h:14-18
#[test]
fn verifyislock_v19_boundary_uses_block_height_not_process_flag() {
    const V19: u32 = 4;
    let (basic, legacy) = test_bls_sigs();
    let id = [0x11; 32];
    let txid = TxHash::from([0x22; 32]);

    for (block_height, process_bls, accepted, rejected) in
        [(V19 - 2, BlsCtx::BASIC, legacy, basic), (V19 - 1, BlsCtx::LEGACY, basic, legacy)]
    {
        let params = regtest_with_v19(V19);
        let genesis = dashd_chainstate::chain::genesis_block(&params);
        let clock: Arc<dyn Clock> =
            Arc::new(MockClock::at(i64::from(genesis.header().raw().time()) + 3600));
        let abort = Arc::new(RecordingAbort::default());
        let mut chain =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .expect("V");
        startup_over(&mut chain, Box::new(ProcessBlsConnector(process_bls)), Box::new(NoFlush));
        imported(&mut chain);
        assert_eq!(chain.handle().view().bls, process_bls);

        let slot = ChainSlot::default();
        slot.attach(chain.handle(), chain.signals(), None, None, None);
        let runtime = dashd_locks::signing_fake::FakeSignShares::new();
        slot.set_sign(crate::rpc::evo::RpcSign::new(
            Arc::clone(&params),
            Box::new(move || process_bls.is_legacy()),
            Arc::clone(&runtime) as _,
            Arc::new(dash_llmq::sigenv::fakes::FakeLookup::default()) as _,
            None,
        ));
        drop(runtime);
        let cm = slot.chainman().expect("attached");
        let h = i32::try_from(block_height).unwrap();
        // Readable under the block's scheme -> proceeds past step g and hits NoLlmq.
        assert_eq!(
            cm.verify_islock(h, &id, &txid, &accepted, block_height),
            Err(ClVerifyError::NoLlmq),
            "height {block_height}, process_bls {process_bls:?}"
        );
        // Unreadable under the block's scheme -> refused at step g as BadSignature.
        assert_eq!(
            cm.verify_islock(h, &id, &txid, &rejected, block_height),
            Err(ClVerifyError::BadSignature),
            "height {block_height}, process_bls {process_bls:?}"
        );
        chain.stop();
    }
}

/// Missing/dropped LLMQ context gives `NoLlmq` (after signature read); a running V with a
/// facade and no evo tip gives `Failed("the active tip is not available")`; a stopped V gives
/// `Failed(ABORTED)`.
#[test]
fn verifyislock_no_llmq_no_evo_tip_and_stopped_v() {
    use dash_llmq::sigenv::fakes::FakeLookup;
    use dashd_locks::signing_fake::FakeSignShares;

    let (basic, _) = test_bls_sigs();
    let params = regtest();
    let id = [0x11; 32];
    let txid = TxHash::from([0x22; 32]);
    let (mut chain, _abort) = crate::locks::v_with_facade_over(Default::default());

    let slot = ChainSlot::default();
    slot.attach(chain.handle(), chain.signals(), None, None, None);

    let runtime = FakeSignShares::new();
    let lookup = Arc::new(FakeLookup::default());
    slot.set_sign(crate::rpc::evo::RpcSign::new(
        Arc::clone(&params),
        Box::new(|| false),
        Arc::clone(&runtime) as _,
        Arc::clone(&lookup) as _,
        None,
    ));

    let v19 = params.consensus.deployment_height(BuriedDeployment::V19).to_u32();
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.verify_islock(-1, &id, &txid, &basic, v19),
        Err(ClVerifyError::Failed("the active tip is not available".into()))
    );

    chain.stop();
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.verify_islock(-1, &id, &txid, &basic, v19),
        Err(ClVerifyError::Failed(aborted()))
    );

    drop(runtime);
    let cm = slot.chainman().expect("attached");
    assert_eq!(cm.verify_islock(-1, &id, &txid, &[0; 96], v19), Err(ClVerifyError::BadSignature));
    assert_eq!(cm.verify_islock(-1, &id, &txid, &basic, v19), Err(ClVerifyError::NoLlmq));
}

struct FakeScanView {
    tip: u32,
    scans: BTreeMap<u32, Result<Vec<dash_evo::locks::ScannedQuorum>, String>>,
}

impl dash_evo::locks::QuorumScanView for FakeScanView {
    type Error = String;

    fn tip_height(&self) -> u32 {
        self.tip
    }

    fn scan(&self, _: LlmqType, start_height: u32) -> Result<dash_evo::locks::ScanLookup, String> {
        match self.scans.get(&start_height) {
            Some(Ok(entries)) => {
                Ok(dash_evo::locks::ScanLookup::Held(dash_evo::locks::QuorumScan {
                    rotation_enabled: false,
                    entries: entries.clone(),
                }))
            }
            Some(Err(e)) => Err(e.clone()),
            None => Ok(dash_evo::locks::ScanLookup::Held(dash_evo::locks::QuorumScan::default())),
        }
    }

    fn scan_at_tip(&self, _: LlmqType, _: usize) -> Result<dash_evo::locks::ScanLookup, String> {
        unreachable!("verify_latest_quorums scans by start_height")
    }

    fn block_height(&self, _: &BlockHash) -> Result<Option<u32>, String> {
        Ok(None)
    }

    fn quorum(
        &self,
        _: LlmqType,
        _: &QuorumHash,
    ) -> Result<Option<dash_evo::locks::QuorumStatus>, String> {
        Ok(None)
    }
}

fn is_fixture_setup() -> (ChainSetup, LlmqType, i32, BTreeMap<u8, dash_evo::locks::ScannedQuorum>) {
    use dashd_locks::is::s3_fixtures;

    let p = s3_fixtures::params();
    let t = s3_fixtures::is_type();
    let dkg = i32::from(p.consensus.llmq(t).expect("IS llmq").dkg_interval);
    let view = s3_fixtures::FakeView::with_quorums(3);
    let mut entries = BTreeMap::new();
    for n in 1..=3_u8 {
        let q = view.quorums.get(&s3_fixtures::quorum_hash(n)).expect("quorum").clone();
        entries.insert(n, dash_evo::locks::ScannedQuorum::verified(BlockId(u32::from(n)), q));
    }
    (p, t, dkg, entries)
}

fn sign_for_quorum(
    t: LlmqType,
    q_n: u8,
    id: &[u8; 32],
    msg: &[u8; 32],
    bls: BlsCtx,
) -> dash_pkc::bls::core::BlsSigValue {
    use dashd_locks::is::s3_fixtures;

    let hash =
        dash_evo::locks::sign_hash(t, &QuorumHash::from(s3_fixtures::quorum_hash(q_n)), id, msg);
    dash_pkc::bls::core::sign(&s3_fixtures::secret(q_n), &hash, bls.scheme())
}

/// Case (a): signature from the quorum selected at offset 0 returns `Ok(true)`.
// Core: rpc/quorums.cpp:658-668; llmq/quorumsman.cpp:803-947
#[test]
fn verify_latest_quorums_accepts_offset_zero() {
    let (p, t, dkg, q) = is_fixture_setup();
    let (id, msg) = ([0xaa; 32], [0xbb; 32]);
    let view = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([
            (100, Ok(vec![q[&1].clone()])),
            (100 - dkg as u32, Ok(vec![q[&2].clone()])),
        ]),
    };
    let sig = sign_for_quorum(t, 1, &id, &msg, BlsCtx::BASIC);
    assert_eq!(
        verify_latest_quorums(&p, &view, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig),
        Ok(true)
    );
}

/// Case (b): signature from the `start - dkgInterval` quorum returns `Ok(true)` through the
/// second offset, both when offset 0 rejects the signature and when offset 0 has no quorum.
// Core: rpc/quorums.cpp:658-668; llmq/quorumsman.cpp:803-947
#[test]
fn verify_latest_quorums_falls_back_to_dkg_interval_offset() {
    let (p, t, dkg, q) = is_fixture_setup();
    let (id, msg) = ([0xaa; 32], [0xbb; 32]);
    let sig = sign_for_quorum(t, 2, &id, &msg, BlsCtx::BASIC);

    let both = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([
            (100, Ok(vec![q[&1].clone()])),
            (100 - dkg as u32, Ok(vec![q[&2].clone()])),
        ]),
    };
    assert_eq!(
        verify_latest_quorums(&p, &both, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig),
        Ok(true)
    );

    let no_offset_zero = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([(100, Ok(vec![])), (100 - dkg as u32, Ok(vec![q[&2].clone()]))]),
    };
    assert_eq!(
        verify_latest_quorums(&p, &no_offset_zero, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig),
        Ok(true)
    );
}

/// Case (c): signature matching neither offset's quorum returns `Ok(false)`.
// Core: rpc/quorums.cpp:658-668
#[test]
fn verify_latest_quorums_rejects_when_neither_offset_verifies() {
    let (p, t, dkg, q) = is_fixture_setup();
    let (id, msg) = ([0xaa; 32], [0xbb; 32]);
    let view = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([
            (100, Ok(vec![q[&1].clone()])),
            (100 - dkg as u32, Ok(vec![q[&2].clone()])),
        ]),
    };
    let sig = sign_for_quorum(t, 3, &id, &msg, BlsCtx::BASIC);
    assert_eq!(
        verify_latest_quorums(&p, &view, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig),
        Ok(false)
    );
}

/// Case (d): a view scan error (at offset 0 or offset `dkgInterval`) or `UnknownLlmqType`
/// returns `Err(ClVerifyError::Failed(_))`, never `Ok(false)`.
#[test]
fn verify_latest_quorums_maps_view_and_non_reject_errors() {
    let (p, t, dkg, q) = is_fixture_setup();
    let (id, msg) = ([0xaa; 32], [0xbb; 32]);
    let sig = sign_for_quorum(t, 3, &id, &msg, BlsCtx::BASIC);

    let err_zero = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([(100, Err("offset-0 scan failed".into()))]),
    };
    match verify_latest_quorums(&p, &err_zero, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig) {
        Err(ClVerifyError::Failed(text)) => {
            assert!(text.contains("offset-0 scan failed"), "{text}")
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    let err_second = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([
            (100, Ok(vec![q[&1].clone()])),
            (100 - dkg as u32, Err("offset-dkg scan failed".into())),
        ]),
    };
    match verify_latest_quorums(&p, &err_second, BlsCtx::BASIC, (t, dkg, 100), (&id, &msg), &sig) {
        Err(ClVerifyError::Failed(text)) => {
            assert!(text.contains("offset-dkg scan failed"), "{text}");
        }
        other => panic!("expected Failed on second offset, got {other:?}"),
    }

    let ok_view = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([(100, Ok(vec![q[&1].clone()]))]),
    };
    match verify_latest_quorums(
        &p,
        &ok_view,
        BlsCtx::BASIC,
        (LlmqType::LlmqNone, dkg, 100),
        (&id, &msg),
        &sig,
    ) {
        Err(ClVerifyError::Failed(text)) => assert!(text.contains("unknown LLMQ type"), "{text}"),
        other => panic!("expected Failed on UnknownLlmqType, got {other:?}"),
    }
}

/// Case (e): verification uses the `check` scheme, not the scheme the signature was read under:
/// a basic signature read from its legacy encoding verifies under `check = BASIC` and gives
/// `Ok(false)` under `check = LEGACY`, and the reverse for a legacy signature read from basic.
// Core: rpc/quorums.cpp:1327-1340; bls/bls.cpp:323-325
#[test]
fn verify_latest_quorums_uses_check_scheme_not_read_scheme() {
    use dash_pkc::bls::BlsSchemeKind;

    let (p, t, dkg, q) = is_fixture_setup();
    let (id, msg) = ([0xaa; 32], [0xbb; 32]);
    let view = FakeScanView {
        tip: 200,
        scans: BTreeMap::from([(100, Ok(vec![q[&1].clone()]))]),
    };

    let basic_sig = sign_for_quorum(t, 1, &id, &msg, BlsCtx::BASIC);
    let SigRead::Valid(basic_read_as_legacy) =
        locks::read_lazy_sig(&basic_sig.to_bytes(BlsSchemeKind::Legacy), BlsCtx::LEGACY)
    else {
        panic!("legacy encoding of basic sig must decode under legacy");
    };
    assert_eq!(
        verify_latest_quorums(
            &p,
            &view,
            BlsCtx::BASIC,
            (t, dkg, 100),
            (&id, &msg),
            &basic_read_as_legacy
        ),
        Ok(true)
    );
    assert_eq!(
        verify_latest_quorums(
            &p,
            &view,
            BlsCtx::LEGACY,
            (t, dkg, 100),
            (&id, &msg),
            &basic_read_as_legacy
        ),
        Ok(false)
    );

    let legacy_sig = sign_for_quorum(t, 1, &id, &msg, BlsCtx::LEGACY);
    let SigRead::Valid(legacy_read_as_basic) =
        locks::read_lazy_sig(&legacy_sig.to_bytes(BlsSchemeKind::Basic), BlsCtx::BASIC)
    else {
        panic!("basic encoding of legacy sig must decode under basic");
    };
    assert_eq!(
        verify_latest_quorums(
            &p,
            &view,
            BlsCtx::LEGACY,
            (t, dkg, 100),
            (&id, &msg),
            &legacy_read_as_basic
        ),
        Ok(true)
    );
    assert_eq!(
        verify_latest_quorums(
            &p,
            &view,
            BlsCtx::BASIC,
            (t, dkg, 100),
            (&id, &msg),
            &legacy_read_as_basic
        ),
        Ok(false)
    );
}

fn attach_sign(
    slot: &ChainSlot,
    params: &Arc<ChainSetup>,
) -> Arc<dashd_locks::signing_fake::FakeSignShares> {
    let runtime = dashd_locks::signing_fake::FakeSignShares::new();
    slot.set_sign(crate::rpc::evo::RpcSign::new(
        Arc::clone(params),
        Box::new(|| false),
        Arc::clone(&runtime) as _,
        Arc::new(dash_llmq::sigenv::fakes::FakeLookup::default()) as _,
        None,
    ));
    runtime
}

/// Step 4: at or below the best ChainLock height, `submit_chainlock` returns the best height
/// without reading the signature (even garbage or `None`).
// Core: v24.0.7 src/rpc/quorums.cpp:1368-1370
#[test]
fn submitchainlock_at_or_below_best_height_skips_signature_read() {
    let f = Fixture::new(&[], &[]);
    let params = regtest();
    let _rt = attach_sign(&f.slot, &params);
    f.record(5, f.block(5).hash());

    let cm = f.slot.chainman().expect("attached");
    assert_eq!(cm.submit_chainlock(5, &f.block(5).hash(), None), Ok(5));
    assert_eq!(cm.submit_chainlock(3, &f.block(3).hash(), Some(&[0; 96])), Ok(5));
    assert_eq!(
        rpc(&f.table, "submitchainlock", &format!(r#"["{}","not-hex",5]"#, f.block(5).hash())),
        Ok("5".into())
    );
    f.finish();
}

/// Step 5: basic is tried first, then legacy; neither gives `BadSignatureFormat`.
// Core: v24.0.7 src/rpc/quorums.cpp:1371-1374
#[test]
fn submitchainlock_reads_basic_then_legacy() {
    use dashd_rpc::blockchain::ClSubmitError;

    let (basic, legacy) = test_bls_sigs();
    let params = regtest();
    let hash = dashd_chainstate::chain::genesis_block(&params).hash();
    let (mut chain, _abort) = crate::locks::v_with_facade_over(Default::default());
    let slot = Arc::new(ChainSlot::default());
    slot.attach(chain.handle(), chain.signals(), None, None, None);
    let _rt = attach_sign(&slot, &params);
    let cm = slot.chainman().expect("attached");

    assert_eq!(cm.submit_chainlock(6, &hash, None), Err(ClSubmitError::BadSignatureFormat));
    assert_eq!(
        cm.submit_chainlock(6, &hash, Some(&[0; 96])),
        Err(ClSubmitError::BadSignatureFormat)
    );
    // Both encodings pass the read and reach the verify, which has no evo tip here.
    let no_tip = Err(ClSubmitError::Failed("the active tip is not available".into()));
    assert_eq!(cm.submit_chainlock(6, &hash, Some(&basic)), no_tip);
    assert_eq!(cm.submit_chainlock(6, &hash, Some(&legacy)), no_tip);
    chain.stop();
}

/// Step 3: missing or dropped LLMQ context answers `NoLlmq`.
// Core: v24.0.7 src/rpc/quorums.cpp:1366
#[test]
fn submitchainlock_no_llmq_context() {
    use dashd_rpc::blockchain::ClSubmitError;

    let (basic, _) = test_bls_sigs();
    let f = Fixture::new(&[], &[]);
    f.record(5, f.block(5).hash());

    let cm = f.slot.chainman().expect("attached");
    assert_eq!(cm.submit_chainlock(5, &f.block(5).hash(), None), Err(ClSubmitError::NoLlmq));

    let params = regtest();
    let rt = attach_sign(&f.slot, &params);
    drop(rt);
    let cm = f.slot.chainman().expect("attached");
    assert_eq!(
        cm.submit_chainlock(6, &f.block(6).hash(), Some(&basic)),
        Err(ClSubmitError::NoLlmq)
    );
    // A dropped runtime answers before the best height's early return.
    assert_eq!(cm.submit_chainlock(5, &f.block(5).hash(), None), Err(ClSubmitError::NoLlmq));
    f.finish();
}

/// DEC-3346: with no evo tip, `submit_chainlock` fails with `"the active tip is not available"`
/// (mapped by the handler to `RPC_MISC_ERROR`) before anything reaches the ChainLock handler or
/// the relay; once V stops it answers `Failed(aborted())`.
#[test]
fn submitchainlock_no_evo_tip_refuses_before_intake_and_relay() {
    use dashd_rpc::blockchain::ClSubmitError;

    use crate::locks::{ClGate, ClPoint, NodeClChain, NodeClVerify, NodeHandler, SharedHandler};

    let (basic, _) = test_bls_sigs();
    let params = regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&params);
    let (mut chain, abort) = crate::locks::v_with_facade_over(Default::default());

    let gate_points = Arc::new(Mutex::new(Vec::<ClPoint>::new()));
    let gate_log = Arc::clone(&gate_points);
    let gate = ClGate(Arc::new(Mutex::new(Some(Box::new(move |pt| {
        gate_log.lock().unwrap().push(pt);
    })))));
    let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_700_000_000));
    let cl_chain = NodeClChain::new(chain.handle().clone(), Arc::clone(&abort) as _).gated(&gate);
    let cl_verify = NodeClVerify::new(Arc::clone(&params), chain.handle().clone()).gated(&gate);
    let shared_handler =
        SharedHandler::new(NodeHandler::new(cl_chain, cl_verify, Arc::clone(&clock), || true));
    let identity = dashd_p2p::fingerprint::local_identity(
        &params,
        &dashd_p2p::fingerprint::IdentityOptions::new(),
    )
    .unwrap();
    let shared = dashd_p2p::Shared::new(
        identity,
        dashd_p2p::ProcessorOptions::default(),
        dashd_p2p::sim::chain::SimChain::new(Arc::clone(&params)),
        dashd_p2p::processing::seams::MasternodeSeams::default(),
    );

    let slot = Arc::new(ChainSlot::default());
    slot.attach(chain.handle(), chain.signals(), None, None, None);
    slot.attach_chainlocks(Some((shared_handler.clone(), shared)));
    let _rt = attach_sign(&slot, &params);

    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.submit_chainlock(8, &genesis.hash(), Some(&basic)),
        Err(ClSubmitError::Failed("the active tip is not available".into()))
    );
    assert!(gate_points.lock().unwrap().is_empty(), "handler must not be invoked");
    assert_eq!(shared_handler.seen_len(), 0);

    let table = command_table(
        &params,
        &Arc::new(Logger::new()),
        &Arc::new(ShutdownState::new()),
        &Arc::new(MockClock::at(1_700_000_000)),
        (true, &Scheduler::new()),
        &slot,
        &Arc::default(),
        &Arc::default(),
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    let basic_hex: String = basic.iter().map(|b| format!("{b:02x}")).collect();
    let rpc_err =
        rpc(&table, "submitchainlock", &format!(r#"["{}","{basic_hex}",8]"#, genesis.hash()));
    assert_eq!(
        rpc_err,
        Err((-1, r#"{"code":-1,"message":"the active tip is not available"}"#.to_owned()))
    );
    assert!(gate_points.lock().unwrap().is_empty(), "handler must not be invoked via RPC");
    assert_eq!(shared_handler.seen_len(), 0);

    chain.stop();
    let cm = slot.chainman().expect("attached");
    assert_eq!(
        cm.submit_chainlock(8, &genesis.hash(), Some(&basic)),
        Err(ClSubmitError::Failed(aborted()))
    );
    assert!(gate_points.lock().unwrap().is_empty());
}

/// Steps 5-8 on the recorded `feature_llmq_chainlocks` chain: `NoQuorum` vs `InvalidSignature`,
/// `P2pDisabled` without a handler, and valid locks (basic and legacy) passing through the
/// handler's no-peer intake once with the relay announcing `MSG_CLSIG` to a connected peer.
// Core: v24.0.7 src/rpc/quorums.cpp:1371-1393; chainlock/handler.cpp:144
#[test]
fn submitchainlock_verifies_relays_and_handles_p2p_disabled() {
    use std::net::TcpListener;

    use dash_evo::locks::{ClsigHashSchemes, clsig_hash};
    use dash_evo::spork::SporkId;
    use dash_p2p_core::{Inv, InvType, Inventory};
    use dash_pkc::bls::{BlsGlobalSig, BlsSchemeKind};
    use dash_types::codec::BaseCodec as _;
    use dashd_p2p::processing::seams::ChainLocks as _;
    use dashd_rpc::blockchain::ClSubmitError;

    let vec_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/statedigest/regtest-v24/feature_llmq_chainlocks/node0");
    let extract: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(vec_dir.join("extract.json")).unwrap())
            .unwrap();
    let run_args: Vec<String> = extract["chain_args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap().to_owned())
        .collect();
    let raw =
        zstd::decode_all(std::fs::File::open(vec_dir.join("blocks.dat.zst")).unwrap()).unwrap();
    let (mut rest, mut blocks) = (raw.as_slice(), Vec::new());
    while let Some((rec, tail)) = rest.split_at_checked(8) {
        let size = u32::from_le_bytes(rec[4..].try_into().unwrap()) as usize;
        let (mut bytes, tail) = tail.split_at(size);
        blocks.push(Arc::new(
            dash_consensus::primitives::decode_block(&mut bytes).unwrap().into_value(),
        ));
        rest = tail;
    }
    let lock_for = |target_h: u32| -> (BlockHash, [u8; 96]) {
        for (at, b) in (1_u32..).zip(&blocks[1..]) {
            let p = b.txs()[0].to_mutable().extra_payload().clone();
            if p.len() >= 167 && u16::from_le_bytes([p[0], p[1]]) >= 3 {
                let sig: [u8; 96] = p[71..167].try_into().unwrap();
                if sig != [0; 96] && at - 1 - u32::from(p[70]) == target_h {
                    return (blocks[target_h as usize].hash(), sig);
                }
            }
        }
        panic!("missing CbTx ChainLock for height {target_h}");
    };
    let (hash308, sig308) = lock_for(308);
    let (hash329, sig329) = lock_for(329);
    let (hash346, sig346) = lock_for(346);
    let (_, sig351) = lock_for(351);

    let now = i64::from(blocks.last().unwrap().header().raw().time()) + 60;
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = format!("-connect={}", listener.local_addr().unwrap());
    let mocktime = format!("-mocktime={now}");
    let mut argv: Vec<&str> = run_args.iter().map(String::as_str).collect();
    argv.extend([
        "-sporkkey=cP4EKFyJsHT39LDqgdcB43Y3YXjNyjb5Fuas1GQSeAtjnZWmZEQK",
        mocktime.as_str(),
        "-assumevalid=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-listen=0",
        "-v2transport=0",
        connect.as_str(),
    ]);
    let mut node = crate::p2p::amb::node(dir.path(), &argv);
    let params = Arc::new(node.params().chain.clone());
    let mut peer = crate::p2p::amb::Peer::dialled(&listener, &params, 0, now);
    let v = node.chain().expect("V runs").handle().clone();
    for block in &blocks[1..] {
        let r = v.process_block(Arc::clone(block), true, None, true).recv().expect("V");
        assert!(r.state.is_valid(), "{:?}", r.state);
        let _ = peer.poll();
    }

    let handler = node.net().and_then(crate::p2p::Net::chainlocks).expect("handler");
    let cm = node.rpc_chain().chainman().expect("attached");
    let tip_hash = blocks.last().unwrap().hash();
    let tip_height = i32::try_from(blocks.len() - 1).unwrap();

    // NoQuorum vs InvalidSignature: neither enters the handler.
    assert_eq!(
        cm.submit_chainlock(10, &blocks[10].hash(), Some(&sig351)),
        Err(ClSubmitError::NoQuorum {
            tip_height,
            tip_hash,
        })
    );
    assert_eq!(
        cm.submit_chainlock(329, &hash329, Some(&sig351)),
        Err(ClSubmitError::InvalidSignature)
    );
    assert_eq!(handler.seen_len(), 0);

    // P2pDisabled when handler/Shared is absent on a slot with live LLMQ.
    let no_p2p = ChainSlot::default();
    let ch = node.chain().expect("V runs");
    no_p2p.attach(ch.handle(), ch.signals(), None, None, None);
    let _rt = attach_sign(&no_p2p, &params);
    assert_eq!(
        no_p2p.chainman().unwrap().submit_chainlock(329, &hash329, Some(&sig351)),
        Err(ClSubmitError::InvalidSignature)
    );
    assert_eq!(
        no_p2p.chainman().unwrap().submit_chainlock(329, &hash329, Some(&sig329)),
        Err(ClSubmitError::P2pDisabled)
    );
    assert_eq!(handler.seen_len(), 0);

    // SPORK_19 off: Core's handler takes the lock without a spork check.
    assert_eq!(cm.submit_chainlock(308, &hash308, Some(&sig308)), Ok(308));
    assert_eq!(handler.seen_len(), 1);
    node.sporks().unwrap().update_spork(SporkId::SPORK_19_CHAINLOCKS_ENABLED, 0).unwrap();

    // Valid basic lock at 329: goes through no-peer intake once and relays MSG_CLSIG.
    let cl329 = ClSig::new(329, hash329, BlsSigBytes::from(sig329));
    let inv329 = clsig_hash(&cl329, ClsigHashSchemes::both(BlsCtx::BASIC)).unwrap();
    assert_eq!(cm.submit_chainlock(329, &hash329, Some(&sig329)), Ok(329));
    assert_eq!(handler.seen_len(), 2);
    assert!(handler.already_have(&inv329));

    let wait_inv = |peer: &mut crate::p2p::amb::Peer, want: [u8; 32]| {
        let inv = Inventory::new(InvType::ClSig, Hash256::from_lendian(want));
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            for (cmd, payload) in peer.poll() {
                if cmd.as_str() == "inv"
                    && Inv::decode(&mut &payload[..]).is_ok_and(|m| m.inventory().contains(&inv))
                {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("peer did not receive relayed CLSIG inv");
    };
    wait_inv(&mut peer, inv329);

    // Valid legacy-encoded lock at 346: basic fails, legacy succeeds, hashed under process flag.
    let legacy346 =
        BlsGlobalSig::decode(&sig346).unwrap().get(BlsCtx::BASIC).to_bytes(BlsSchemeKind::Legacy);
    let cl346 = ClSig::new(346, hash346, BlsSigBytes::from(legacy346));
    let inv346 = clsig_hash(
        &cl346,
        ClsigHashSchemes {
            read: BlsCtx::LEGACY,
            write: BlsCtx::BASIC,
        },
    )
    .unwrap();
    assert_eq!(cm.submit_chainlock(346, &hash346, Some(&legacy346)), Ok(346));
    assert_eq!(handler.seen_len(), 3);
    assert!(handler.already_have(&inv346));
    wait_inv(&mut peer, inv346);

    // At or below best (308 with None / garbage): returns best without touching handler.
    assert_eq!(cm.submit_chainlock(308, &hash308, None), Ok(346));
    assert_eq!(cm.submit_chainlock(346, &hash346, Some(&[0; 96])), Ok(346));
    assert_eq!(handler.seen_len(), 3);

    node.shutdown();
}
