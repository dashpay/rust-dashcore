//! BL-594, CH7b-2's entry condition: route B's production tip binding on a real V loop. An
//! `OnV` command reaches `ChainQuery::bind`, `OnVBinding::members` and `NodeEvo`'s
//! `EvoReads::with_llmq`, and answers LQ1's model over the lists the committed evo layer holds,
//! under the published scheme (B1). A call queued while an attempt holds the facade's gate
//! exclusively waits on the gate before it reads anything (B2). C9: `OnVBinding::quorum` and
//! `scan_quorums` answer the quorums mined on V's chain, through the facade's caches (B3); a
//! failed row write is reported once through each of the three calls (M-1).

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicUsize};

use dash_chain::ChainReader;
use dash_consensus::primitives::{Header, P2pCommitment};
use dash_consensus::{Block, BlockId, BlsCtx};
use dash_dml::creditpool::{CreditPool, CreditPoolInfo, PoolError};
use dash_dml::store::MinedCommitmentRecord;
use dash_dml::testkit::{numbered, numbered_operator_ikm};
use dash_dml::{Dmn, EvoDelta, MnList, StoreError};
use dash_evo::cbtx::{CoinbaseFacts, nonnull_coinbase_chainlock};
use dash_evo::llmq::reference::{ModelMembersFacade, ModelQuorumManager, ModelViews};
use dash_evo::llmq::{BasePages, CompleteChain, LlmqCtx, LlmqSource, build_commitment_hash};
use dash_evo::types::ProTxHash;
use dash_params::ChainSetup;
use dash_params::LlmqType;
use dash_pkc::bls::core::{BlsPkValue, BlsSigValue};
use dash_pkc::bls::{BlsEagerPk, BlsEagerSig, BlsScIetf, BlsSchemeKind, BlsSecretKey, BlsSigId};
use dash_primitives::{BlockHash, BlockHeader, DynBitset, QuorumHash, QuorumVvecHash};
use dash_types::Numeric as _;
use dashd_store::{ErrorKind, MemoryEngine};

use super::llmq::{wait_until, waiters};
use super::llmq_members::{MapRows, ROTATED, RecordingHook, TEST, World, params, pros};
use super::node_evo::{Store, coinbase_at, node_evo_over_blocks};
use super::node_evo_bls::other_scheme_key_bytes;
use super::support::{Mined, Rig, RigConfig, SPACING, branch, mine};
use crate::chain::{
    AbortSink, BlockConnector, BlockStatusWriter, ConnectCx, ConnectOutcome, DisconnectResult,
    EvoReadCx, EvoReads, Fatal, LlmqCall, MinedQuorumRead, NullConnector, ObserverSource,
    OlderQuorums, OnVMembersError, ProposalChecks, RecordingAbort, TipLlmq, VContext, ViewTarget,
};
use crate::connect::EvoHooks as _;
use crate::evo::RocksEvoStore;
use crate::evo::ev1::Ev1NotBuilt;
use crate::evo::node::{Ancestry, EvoBlocks, NodeEvo, SharedEvoLayer};
use crate::evo::testkit;
use crate::flush::EffectLedger;
use crate::llmq::facade::MembersFacade;
use crate::llmq::quorum::QuorumPtr;
use crate::llmq::rows::RuntimeRows;
use crate::store::{CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine};

/// DIP0003, V19, V20 and DIP0024 from here.
pub(super) const FORKS: u32 = 2;
pub(super) const TIP: u32 = 60;
/// A non-rotated base, whose work block is 40.
pub(super) const BASE: u32 = 48;
/// A rotated cycle base.
pub(super) const CYCLE: u32 = 24;
/// The quorums [`Setup`]'s chain mines, as (type, base, mining block): the non-rotated ones
/// based at 24 and [`BASE`], in their mining windows (10 to 18 past the base), and the rotated
/// cycle's index 0 (12 to 20).
const MINED: [(LlmqType, u32, u32); 3] =
    [(TEST, CYCLE, 34), (TEST, BASE, 58), (ROTATED, CYCLE, 36)];

/// Every block's coinbase is the fixture's CbTx v3 at its height, with a non-null ChainLock: past
/// V20 a work block's modifier is then the signature form, serialized under the binding's
/// scheme.
pub(super) struct CbTxBlocks;

impl EvoBlocks for CbTxBlocks {
    fn read(&self, reader: &ChainReader, id: BlockId) -> Option<Arc<Block>> {
        Some(cbtx_block(crate::chain::index::entry(reader, id).height))
    }
}

/// [`CbTxBlocks`], whose data goes away once the flag is set, as pruning takes it.
struct Prunable(Arc<AtomicBool>);

impl EvoBlocks for Prunable {
    fn read(&self, reader: &ChainReader, id: BlockId) -> Option<Arc<Block>> {
        if self.0.load(SeqCst) {
            return None;
        }
        CbTxBlocks.read(reader, id)
    }
}

/// The chain to [`TIP`]: from DIP0003 each block's coinbase is the fixture's CbTx at its height,
/// as [`CbTxBlocks`] reads it, so V connects it.
fn cbtx_branch(p: &ChainSetup) -> Vec<Mined> {
    let mut blocks = branch(p, &Mined::genesis(p), FORKS - 1, 7);
    while blocks.len() < TIP as usize {
        let parent = blocks.last().expect("a parent");
        let height = parent.height + 1;
        let cb = coinbase_at(i32::try_from(height).expect("a small height"), 0);
        let block = mine(p, parent.hash(), parent.time() + SPACING, vec![cb]);
        blocks.push(Mined {
            block,
            height,
        });
    }
    blocks
}

fn cbtx_block(height: u32) -> Arc<Block> {
    let height = i32::try_from(height).expect("a small height");
    Arc::new(Block::new(Header::new(BlockHeader::default()), vec![coinbase_at(height, 0)]))
}

/// The list after a DIP0003 block: masternodes 1 to 9.
pub(super) fn list(hash: BlockHash, height: u32) -> MnList {
    let mut list = MnList::new(hash, i32::try_from(height).expect("a small height"), 0);
    for dmn in (1..=9).map(numbered) {
        list.try_add(dmn, true).expect("distinct masternodes");
    }
    list
}

/// The committed layer: each DIP0003 block's list row, the first one a snapshot, and its credit
/// pool, an empty one, which V's view reads once V20 is active.
pub(super) fn seed(store: &Store, layer: &SharedEvoLayer, blocks: &[Mined]) {
    seed_mined(store, layer, blocks, &[]);
}

/// [`seed`], with the mined rows of `mined`'s (type, base, mining block) quorums.
pub(super) fn seed_mined(
    store: &Store,
    layer: &SharedEvoLayer,
    blocks: &[Mined],
    mined: &[(LlmqType, u32, u32)],
) {
    let mut prev = MnList::default_pre_dip3();
    for b in blocks.iter().filter(|b| b.height >= FORKS) {
        let next = list(b.hash(), b.height);
        let delta = EvoDelta {
            block: b.hash(),
            height: b.height,
            dml: Some(testkit::dml(&prev, &next, b.height == FORKS)),
            mined_commitments: mined
                .iter()
                .filter(|m| m.2 == b.height)
                .map(|&(t, base, _)| {
                    mined_row(t, &blocks[usize::try_from(base - 1).expect("small")])
                })
                .collect(),
            credit_data: None,
            credit_pool: Some(Arc::new(Ok(CreditPool::default()))),
            mnhf_signals: None,
            erased_mined: Vec::new(),
            evo_tip: Some(b.hash()),
        };
        store.commit(&mut layer.lock(), &delta).expect("the row commits");
        prev = next;
    }
}

/// The row `ProcessCommitment` writes for a non-null commitment of `llmq_type` based at `base`:
/// a rotated one at index 0.
pub(super) fn mined_row(llmq_type: LlmqType, base: &Mined) -> MinedCommitmentRecord {
    let rotation_index = (llmq_type == ROTATED).then_some(0);
    let quorum_hash = testkit::quorum_hash(&base.hash());
    let version = if rotation_index.is_some() {
        2
    } else {
        1
    };
    let mut qc = testkit::commitment(llmq_type, quorum_hash, version);
    qc = P2pCommitment::with_objects(
        qc.version(),
        qc.llmq_type(),
        qc.quorum_hash(),
        qc.quorum_index(),
        qc.signers().clone(),
        qc.valid_members().clone(),
        qc.bls().quorum_public_key.clone(),
        QuorumVvecHash::from([1; 32]),
        qc.bls().quorum_sig.clone(),
        qc.bls().members_sig.clone(),
    );
    MinedCommitmentRecord {
        llmq_type,
        quorum_hash,
        base_height: base.height,
        rotation_index,
        commitment: Arc::new(qc),
    }
}

/// The model's inputs: the seeded lists and the fixture's blocks, by V's index.
pub(super) struct Lists<'a> {
    pub(super) reader: &'a ChainReader,
}

impl LlmqSource<MnList> for Lists<'_> {
    type Error = StoreError;

    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        let e = crate::chain::index::entry(self.reader, at);
        Ok(Some(Arc::new(if e.height < FORKS {
            MnList::default_pre_dip3()
        } else {
            list(e.hash, e.height)
        })))
    }

    fn coinbase_facts(&self, at: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        let block = cbtx_block(crate::chain::index::entry(self.reader, at).height);
        Ok(Some(CoinbaseFacts::First(block.txs()[0].clone())))
    }
}

/// A source that counts the reads it serves, and fails every list read while `withheld`.
struct Counted<'a> {
    src: &'a dyn LlmqSource<MnList, Error = StoreError>,
    reads: &'a AtomicUsize,
    withheld: &'a AtomicBool,
}

impl LlmqSource<MnList> for Counted<'_> {
    type Error = StoreError;

    fn mn_list(&self, at: BlockId) -> Result<Option<Arc<MnList>>, StoreError> {
        self.reads.fetch_add(1, SeqCst);
        if self.withheld.load(SeqCst) {
            return Err(StoreError::read("the list is withheld"));
        }
        self.src.mn_list(at)
    }

    fn coinbase_facts(&self, at: BlockId) -> Result<Option<CoinbaseFacts>, StoreError> {
        self.reads.fetch_add(1, SeqCst);
        self.src.coinbase_facts(at)
    }
}

/// V's connector: [`NullConnector`]'s connects, with `NodeEvo` as V's evo reads and its scheme
/// published. Each read of the source `NodeEvo` binds is counted.
struct RouteB {
    evo: NodeEvo<MemoryEngine, Ev1NotBuilt>,
    reads: Arc<AtomicUsize>,
    withheld: Arc<AtomicBool>,
    scheme: Arc<Mutex<Option<BlsCtx>>>,
}

impl BlockConnector for RouteB {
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
        self.evo.published_bls()
    }

    fn evo_reads(&self) -> &dyn EvoReads {
        self
    }

    fn cached_lists(&self) -> Option<&dash_dml::store::LruListCache> {
        self.evo.cached_lists()
    }
}

impl EvoReads for RouteB {
    fn with_llmq(
        &self,
        cx: EvoReadCx<'_>,
        bls: BlsCtx,
        call: &mut LlmqCall<'_>,
    ) -> Result<(), OnVMembersError> {
        let bls = self.scheme.lock().expect("scheme").unwrap_or(bls);
        self.evo.with_llmq(cx, bls, &mut |at| {
            let counted = |src| Counted {
                src,
                reads: &self.reads,
                withheld: &self.withheld,
            };
            let (src, observer) = (counted(at.src), counted(at.observer.0));
            call(TipLlmq {
                src: &src,
                observer: ObserverSource(&observer),
                ..at
            })
        })
    }

    fn list_at(&self, cx: EvoReadCx<'_>, at: BlockId) -> Result<Arc<MnList>, StoreError> {
        self.evo.list_at(cx, at)
    }

    fn credit_pool_after(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
    ) -> Result<Option<Arc<dash_dml::creditpool::PoolState>>, StoreError> {
        self.evo.credit_pool_after(cx, at)
    }

    fn credit_pool_info(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
        window_blocks: i32,
    ) -> Result<Result<CreditPoolInfo, PoolError>, StoreError> {
        self.evo.credit_pool_info(cx, at, window_blocks)
    }

    fn has_mined_commitment(
        &self,
        cx: EvoReadCx<'_>,
        llmq_type: LlmqType,
        quorum_hash: &dash_primitives::QuorumHash,
        tip: BlockId,
    ) -> Result<bool, StoreError> {
        self.evo.has_mined_commitment(cx, llmq_type, quorum_hash, tip)
    }

    fn coinbase_chainlock_at(
        &self,
        cx: EvoReadCx<'_>,
        at: BlockId,
        bls: dash_consensus::BlsCtx,
    ) -> Result<Option<u32>, StoreError> {
        self.evo.coinbase_chainlock_at(cx, at, bls)
    }
}

/// A V over the seeded chain, connected to [`TIP`] through [`NullConnector`]: `NodeEvo`
/// committed to every DIP0003 block's list and [`MINED`]'s rows and publishing the basic scheme,
/// and route B's facade.
pub(super) struct Setup {
    p: Arc<ChainSetup>,
    pub(super) rig: Rig,
    pub(super) w: World,
    pub(super) blocks: Vec<Mined>,
    ids: Vec<BlockId>,
    pub(super) reads: Arc<AtomicUsize>,
    /// While set, every list read V's evo source serves fails.
    pub(super) withheld: Arc<AtomicBool>,
    /// While set, no block's data can be read, as in a pruned node.
    pub(super) pruned: Arc<AtomicBool>,
    /// While set, the scheme route B's LLMQ reads take in place of the published one.
    pub(super) scheme: Arc<Mutex<Option<BlsCtx>>>,
}

impl Setup {
    pub(super) fn new() -> Setup {
        Setup::hooked(None)
    }

    /// [`Setup::new`] with `hook`, if any, installed on route B's facade.
    pub(super) fn hooked(hook: Option<crate::llmq::quorum::SharedQuorumHook>) -> Setup {
        let p = Arc::new(params(FORKS, FORKS));
        let w = super::llmq_members::world_hooked(&p, hook);
        Setup::over(p, w, None)
    }

    /// [`Setup::new`] with `w`'s facade as route B's, and `abort`, if any, as V's `AbortNode`
    /// sink.
    fn over(p: Arc<ChainSetup>, w: World, abort: Option<Arc<dyn AbortSink>>) -> Setup {
        Setup::over_mined(p, w, abort, &MINED)
    }

    /// [`Setup::over`] with `mined` seeded in place of [`MINED`].
    fn over_mined(
        p: Arc<ChainSetup>,
        w: World,
        abort: Option<Arc<dyn AbortSink>>,
        mined: &[(LlmqType, u32, u32)],
    ) -> Setup {
        let blocks = cbtx_branch(&p);
        let pruned = Arc::new(AtomicBool::new(false));
        let files = Box::new(Prunable(pruned.clone()));
        let (evo, layer, store) = node_evo_over_blocks(&p, BlsCtx::BASIC, Ev1NotBuilt, files, None);
        seed_mined(&store, &layer, &blocks, mined);
        let reads = Arc::new(AtomicUsize::new(0));
        let withheld = Arc::new(AtomicBool::new(false));
        let scheme = Arc::new(Mutex::new(None));
        let rig_sink = abort.is_none();
        let rig = Rig::with(RigConfig {
            params: Some(p.clone()),
            connector: Some(Box::new(RouteB {
                evo,
                reads: reads.clone(),
                withheld: withheld.clone(),
                scheme: scheme.clone(),
            })),
            facade: Some(w.facade.clone()),
            abort,
            ..RigConfig::default()
        });
        rig.headers(&blocks);
        for b in &blocks {
            rig.accept(b);
        }
        if rig_sink {
            rig.assert_no_abort();
        }
        let ids = rig.ids(&blocks);
        Setup {
            p,
            rig,
            w,
            blocks,
            ids,
            reads,
            withheld,
            pruned,
            scheme,
        }
    }

    pub(super) fn at(&self, height: u32) -> BlockId {
        self.ids[usize::try_from(height - 1).expect("small")]
    }

    pub(super) fn hash(&self, height: u32) -> BlockHash {
        self.blocks[usize::try_from(height - 1).expect("small")].hash()
    }

    pub(super) fn quorum_hash(&self, height: u32) -> QuorumHash {
        testkit::quorum_hash(&self.hash(height))
    }

    /// LQ1's model of `calls` in order, on V over V's index and deployments, the seeded lists
    /// and the basic scheme: the rosters, and the rows it stored.
    pub(super) fn model(&self, calls: Vec<(LlmqType, BlockId)>) -> (Vec<Vec<ProTxHash>>, MapRows) {
        let p = self.p.clone();
        let out = Arc::new(std::sync::Mutex::new(None));
        let put = out.clone();
        self.rig.on_v(move |v| {
            let chain = Ancestry(&v.reader);
            let complete = CompleteChain::<StoreError>::new(&chain);
            let deployments = v.deployments.view();
            let ctx = LlmqCtx::new(&p, &complete, &deployments, BlsCtx::BASIC).expect("in domain");
            let src = Lists {
                reader: &v.reader,
            };
            let mut facade = ModelMembersFacade::new(&p);
            let mut rows = MapRows::default();
            let rosters = calls
                .into_iter()
                .map(|(t, base)| facade.members(&ctx, &src, &mut rows, t, base, false))
                .map(|r| r.map(|(m, _)| pros(&m)).expect("the model answers"))
                .collect();
            *put.lock().expect("out") = Some((rosters, rows));
            Ok(())
        });
        out.lock().expect("out").take().expect("V ran it")
    }
}

/// Route B's call: `GetAllQuorumMembers(t, base, false)` through the tip binding.
type Call = Result<Vec<ProTxHash>, String>;

fn route_b(s: &Setup, t: LlmqType, base: BlockId) -> crate::chain::ActorReply<Call> {
    s.rig.v.on_v(move |on_v, q| {
        q.bind(on_v).members(t, base, false).map(|m| pros(&m)).map_err(|e| e.to_string())
    })
}

/// Route B's `GetQuorum(t, hash)`.
fn quorum_b(s: &Setup, t: LlmqType, hash: QuorumHash) -> crate::chain::ActorReply<Quorum> {
    s.rig.v.on_v(move |on_v, q| q.bind(on_v).quorum(t, &hash).map_err(|e| e.to_string()))
}

/// Route B's `ScanQuorums(t, start, count)`.
pub(super) fn scan_b(
    s: &Setup,
    t: LlmqType,
    start: BlockId,
    count: usize,
) -> crate::chain::ActorReply<Scan> {
    s.rig
        .v
        .on_v(move |on_v, q| q.bind(on_v).scan_quorums(t, start, count).map_err(|e| e.to_string()))
}

fn scan_with_rotation_b(
    s: &Setup,
    t: LlmqType,
    start: BlockId,
    count: usize,
) -> crate::chain::ActorReply<Result<(Vec<QuorumPtr>, bool), String>> {
    s.rig.v.on_v(move |on_v, q| {
        q.bind(on_v).scan_quorums_with_rotation(t, start, count).map_err(|e| e.to_string())
    })
}

type Quorum = Result<Option<QuorumPtr>, String>;
pub(super) type Scan = Result<Vec<QuorumPtr>, String>;

pub(super) fn bases(quorums: &[QuorumPtr]) -> Vec<BlockId> {
    quorums.iter().map(|q| q.base).collect()
}

/// B1: through the binding, a non-rotated and a rotated call answer the model's rosters over the
/// committed layer's lists and the published scheme; the rotation writes its row to the runtime
/// rows inline, and a second call hits the cache without a read or a write.
#[test]
fn the_tip_binding_answers_the_model_over_the_committed_layer() {
    let s = Setup::new();
    // The work block's ChainLock serializes differently under the block-1 scheme, so a binding
    // that took it would answer another roster.
    let work = CoinbaseFacts::First(cbtx_block(BASE - 8).txs()[0].clone());
    let cl = |bls: BlsCtx| {
        nonnull_coinbase_chainlock(&work, BASE - 8, true, bls)
            .map(|(s, _)| s.to_bytes(bls.scheme()))
    };
    assert!(cl(BlsCtx::BASIC).is_some(), "a ChainLock under the published scheme");
    assert_ne!(cl(BlsCtx::BASIC), cl(BlsCtx::LEGACY), "the schemes agree");

    let (want, rows) = s.model(vec![(TEST, s.at(BASE)), (ROTATED, s.at(CYCLE))]);
    let got = route_b(&s, TEST, s.at(BASE)).recv().expect("served");
    assert_eq!(got.as_deref(), Ok(&want[0][..]), "the non-rotated roster");
    assert_eq!(want[0].len(), 3, "a full roster");

    assert_eq!(s.w.store.writes.load(SeqCst), 0);
    let got = route_b(&s, ROTATED, s.at(CYCLE)).recv().expect("served");
    assert_eq!(got.as_deref(), Ok(&want[1][..]), "the rotated roster");
    let key = (ROTATED.to_base(), s.hash(CYCLE));
    assert_eq!(s.w.store.writes.load(SeqCst), 1, "the row, written inline");
    assert_eq!(s.w.store.rows.lock().get(&key), rows.0.get(&key), "the model's row");
    assert!(rows.0.contains_key(&key));

    let reads = s.reads.load(SeqCst);
    let again = route_b(&s, ROTATED, s.at(CYCLE)).recv().expect("served");
    assert_eq!(again, got, "the cached roster");
    assert_eq!(s.reads.load(SeqCst), reads, "a cache hit reads no source");
    assert_eq!(s.w.store.writes.load(SeqCst), 1, "a cache hit writes no row");
}

/// B2: with the facade's gate held exclusively, as an attempt holds it, a route-B call queued on
/// V waits on the gate before its binding reads anything, and answers once the gate is free.
#[test]
fn a_route_b_call_waits_on_a_held_gate_before_it_reads() {
    let s = Setup::new();
    let (want, _) = s.model(vec![(TEST, s.at(BASE))]);
    let before = s.reads.load(SeqCst);
    let gate = s.w.facade.gate().write();
    let reply = route_b(&s, TEST, s.at(BASE));
    wait_until("the route-B call waits on the gate", || waiters(&s.w.facade) == 1);
    assert_eq!(s.reads.load(SeqCst), before, "a source read under the held gate");
    assert!(reply.try_recv().is_none(), "a reply under the held gate");
    drop(gate);
    let got = reply.recv().expect("served");
    assert_eq!(got.as_deref(), Ok(&want[0][..]));
    assert!(s.reads.load(SeqCst) > before, "the call read its inputs");
}

/// B3 (C9): route B's `GetQuorum(type, hash)` at V's tip 60 builds a quorum mined on V's chain
/// from its mined row and the facade's members (the model's roster), and caches it: a second call
/// answers the same object without a source read. A block no mined quorum of the type is based
/// at, and an unknown hash, give none. `ScanQuorums` from the tip answers the mined quorums newest first,
/// taking the cached object, and writes them to the scan cache under its store block, the tip,
/// inside base 48's mining window (58 to 66); from 50, before it, the store block is the previous
/// window's end, 42, where only base 24 is mined. A scan reads the cache under its store block.
#[test]
fn route_b_gets_and_scans_the_quorums_mined_on_vs_chain() {
    let s = Setup::new();
    let (want, _) = s.model(vec![(TEST, s.at(BASE)), (TEST, s.at(CYCLE))]);
    let quorum = |t, h| quorum_b(&s, t, h).recv().expect("served").expect("no fault");

    let q = quorum(TEST, s.quorum_hash(BASE)).expect("mined at 58");
    assert_eq!((q.base, q.base_hash, q.mined_block), (s.at(BASE), s.hash(BASE), s.hash(58)));
    let row = mined_row(TEST, &s.blocks[usize::try_from(BASE - 1).expect("small")]);
    assert_eq!(*q.commitment, *row.commitment, "the mined row's commitment");
    assert_eq!(pros(&q.members), want[0], "the facade's roster");
    let reads = s.reads.load(SeqCst);
    let again = quorum(TEST, s.quorum_hash(BASE)).expect("mined at 58");
    assert!(Arc::ptr_eq(&again.0, &q.0), "the cached object");
    assert_eq!(s.reads.load(SeqCst), reads, "a cache hit reads no source");
    for (t, h) in [(TEST, s.quorum_hash(36)), (ROTATED, s.quorum_hash(BASE))] {
        assert!(quorum(t, h).is_none(), "{t:?} based at {h}: nothing mined");
    }
    assert!(quorum(TEST, QuorumHash::from([7; 32])).is_none(), "no such block");

    let scan =
        |start, count| scan_b(&s, TEST, start, count).recv().expect("served").expect("no fault");
    let scanned = scan(s.at(TIP), 2);
    assert_eq!(bases(&scanned), [s.at(BASE), s.at(CYCLE)], "newest first");
    assert!(Arc::ptr_eq(&scanned[0].0, &q.0), "the object `GetQuorum` cached");
    assert_eq!(pros(&scanned[1].members), want[1]);
    let cached = |store: u32| {
        let mut quorums = s.w.facade.test_quorums().expect("free");
        quorums.scans.get(TEST, &s.hash(store)).map(|c| bases(c))
    };
    assert_eq!(cached(TIP), Some(vec![s.at(BASE), s.at(CYCLE)]), "the store block's entry");
    assert_eq!(bases(&scan(s.at(50), 2)), [s.at(CYCLE)], "base 48 is mined after 42");
    assert_eq!(cached(42), Some(vec![s.at(CYCLE)]));

    let older = scanned[1].clone();
    s.w.facade.test_quorums().expect("free").scans.insert(TEST, s.hash(TIP), vec![older]);
    let reads = s.reads.load(SeqCst);
    assert_eq!(bases(&scan(s.at(TIP), 1)), [s.at(CYCLE)], "the cache's entry");
    assert_eq!(s.reads.load(SeqCst), reads, "a cache hit reads no source");
}

/// A scan past the quorums its cache holds: the later turns build theirs without
/// `populate_cache`, and it ends once a reorg has left the block it started from.
#[test]
fn route_b_goes_on_with_a_scan() {
    let s = Setup::new();
    let tip = s.at(TIP);
    let whole = Setup::new();
    let whole = scan_b(&whole, TEST, tip, 2).recv().expect("served").expect("no fault");
    let newest = |count| {
        let read = s.rig.v.on_v(move |on_v, q| {
            q.bind(on_v).scan_newest(TEST, tip, count).map_err(|e| e.to_string())
        });
        read.recv().expect("served").expect("no fault")
    };
    let bases = |quorums: &[QuorumPtr]| quorums.iter().map(|q| q.base).collect::<Vec<_>>();
    // The type keeps more quorums than are mined, so its scan ends in the first turn.
    let (quorums, pages) = newest(99);
    assert_eq!(bases(&quorums), [s.at(BASE), s.at(CYCLE)]);
    assert_eq!(pages, None);
    let (quorums, pages) = newest(0);
    assert_eq!((bases(&quorums), pages), (Vec::new(), None));

    let start = s.rig.v.on_v(move |on_v, q| {
        q.bind(on_v)
            .at_tip(|at, _| BasePages::after::<_, QuorumPtr>(at.ctx, at.mined, TEST, tip, &[], 1))
    });
    let start = start.recv().expect("served").expect("no fault");
    let older = |mut pages: BasePages| {
        let next = s.rig.v.on_v(move |on_v, q| {
            let scanned = q.bind(on_v).scan_older(TEST, &mut pages, 1);
            scanned.map(|scanned| (scanned, pages))
        });
        next.recv().expect("served").expect("no fault")
    };
    let hashes = |mut pages: BasePages, max| {
        let next = s.rig.v.on_v(move |on_v, q| q.bind(on_v).older_hashes(TEST, &mut pages, max));
        next.recv().expect("served").expect("no fault")
    };
    let reads = s.reads.load(SeqCst);
    assert!(matches!(hashes(start.clone(), 9), OlderQuorums::Read(h) if h == [s.hash(CYCLE)]));
    assert!(matches!(hashes(start.clone(), 0), OlderQuorums::Read(h) if h.is_empty()));
    assert_eq!(s.reads.load(SeqCst), reads, "no members are computed");
    let (OlderQuorums::Read(quorums), pages) = older(start.clone()) else {
        panic!("mined");
    };
    assert_eq!(bases(&quorums), [s.at(CYCLE)]);
    assert_eq!(pros(&quorums[0].members), pros(&whole[1].members));
    assert_eq!(*quorums[0].commitment, *whole[1].commitment);
    assert!(matches!(older(pages).0, OlderQuorums::Read(end) if end.is_empty()));

    // Without the tip the blocks the walk goes on from are still on the chain.
    assert_eq!(s.rig.v.invalidate_block(s.hash(TIP)).recv(), Ok(Ok(())));
    assert!(matches!(hashes(start.clone(), 9), OlderQuorums::ChainLeft));
    assert!(matches!(older(start).0, OlderQuorums::ChainLeft));
}

/// The newest quorums built ahead of their scan, one a turn: the scan then takes these objects
/// and computes no members itself, and with its cache entry nothing is left to build.
#[test]
fn route_b_builds_a_scans_quorums_ahead() {
    let s = Setup::new();
    let tip = s.at(TIP);
    let unbuilt = |count| {
        let read = s.rig.v.on_v(move |on_v, q| q.bind(on_v).unbuilt_newest(TEST, tip, count));
        read.recv().expect("served").expect("no fault")
    };
    assert_eq!(unbuilt(0), []);
    assert_eq!(unbuilt(1), [s.at(BASE), s.at(CYCLE)], "as many as the scan cache keeps");
    for (base, left) in [(s.at(BASE), vec![s.at(CYCLE)]), (s.at(CYCLE), Vec::new())] {
        let built = s.rig.v.on_v(move |on_v, q| q.bind(on_v).build_quorums(TEST, &[base]));
        built.recv().expect("served").expect("no fault");
        assert_eq!(unbuilt(1), left);
    }
    let reads = s.reads.load(SeqCst);
    let scanned = scan_b(&s, TEST, tip, 2).recv().expect("served").expect("no fault");
    assert_eq!(scanned.iter().map(|q| q.base).collect::<Vec<_>>(), [s.at(BASE), s.at(CYCLE)]);
    assert_eq!(s.reads.load(SeqCst), reads, "the scan finds them built");
    s.w.facade.test_quorums().expect("free").objects.clear(TEST);
    assert_eq!(unbuilt(2), [], "the scan cache has the entry");
}

/// Core evaluates `IsQuorumRotationEnabled` at the scan start block, alongside the scan itself.
/// A rotated type must therefore carry the enabled flag into the verifier's `QuorumScan`, while
/// the ordinary ChainLock type keeps it disabled.
#[test]
fn route_b_scan_reports_rotation_at_its_start_height() {
    let s = Setup::new();
    let (_, ordinary_rotation) =
        scan_with_rotation_b(&s, TEST, s.at(TIP), 2).recv().expect("served").expect("no fault");
    assert!(!ordinary_rotation, "the ordinary test type does not rotate");

    let (_, rotated_rotation) =
        scan_with_rotation_b(&s, ROTATED, s.at(TIP), 1).recv().expect("served").expect("no fault");
    assert!(rotated_rotation, "the rotated type is enabled at the scan start");
}

/// OD-CP-14 M-1: route B's rotated row write fails in the node's guarded engine (an injected I/O
/// failure, as `a_failed_snapshot_write_is_reported_once`), in the build `call` makes. The rows'
/// store reports it as it fails (`write_failed`), so that is the one `AbortNode`: the facade's
/// trip finds the latch tripped, the call answers the read fault `InlineRows` maps it to, nothing
/// is cached, and V reports nothing more, nor as it stops.
fn reported_once(call: impl FnOnce(&Setup) -> Result<(), String>) {
    let p = Arc::new(params(FORKS, FORKS));
    let engine = MemoryEngine::new(&CHAINSTATE_SCHEMA);
    engine.inject_failure(ErrorKind::Io);
    let sink = Arc::new(RecordingAbort::default());
    let latch = GlobalFailStop::new();
    let db = Arc::new(GuardedEngine::new(engine, latch.clone(), sink.clone()));
    let store = Arc::new(RocksEvoStore::new(db, testkit::codec(), testkit::genesis()));
    let rows = Arc::new(RuntimeRows::new(store, Arc::new(EffectLedger::default())));
    let facade = MembersFacade::new(&p, rows.clone(), latch.clone()).expect("in domain");
    let w = World {
        facade: Arc::new(facade),
        rows,
        store: Arc::default(),
        latch: latch.clone(),
    };
    let mut s = Setup::over(p, w, Some(sink.clone()));
    let got = call(&s);
    let failure = latch.tripped().expect("the guard latched it").clone();
    assert_eq!(failure.site, "chainstate raw write");
    let text = format!("System error while flushing: {}", failure.message);
    let err = got.expect_err("no answer");
    assert!(err.contains(&text), "{err}");
    assert_eq!(sink.reports(), [(text.clone(), None)], "the store's report");
    assert_eq!(s.w.rows.peek(ROTATED, &s.hash(CYCLE)), None, "a cached row");
    let caches = s.w.facade.test_caches();
    assert!(caches.by_base.cache(ROTATED).is_none_or(|c| c.is_empty()));
    assert!(caches.by_cycle_index.cache(ROTATED).is_none_or(|c| c.is_empty()));
    drop(caches);
    let mut quorums = s.w.facade.test_quorums().expect("free");
    assert!(quorums.objects.get(ROTATED, &s.hash(CYCLE)).is_none(), "a cached quorum");
    assert!(quorums.scans.get(ROTATED, &s.hash(TIP)).is_none(), "a cached scan");
    drop(quorums);
    s.rig.stop();
    assert_eq!(sink.reports(), [(text, None)], "reported once");
}

#[test]
fn a_failed_route_b_write_in_the_guarded_store_is_reported_once() {
    reported_once(|s| route_b(s, ROTATED, s.at(CYCLE)).recv().expect("served").map(|_| ()));
}

/// M-1 through C9's `GetQuorum`: the rotated quorum mined at 36 is built, and its members call
/// writes the row.
#[test]
fn a_failed_route_b_write_through_get_quorum_is_reported_once() {
    reported_once(|s| {
        let got = quorum_b(s, ROTATED, s.quorum_hash(CYCLE)).recv().expect("served");
        got.map(|q| assert!(q.is_none(), "{q:?}"))
    });
}

/// M-1 through C9's `ScanQuorums`: the scan from the tip builds the same quorum, so the scan
/// answers the fault and writes no scan cache.
#[test]
fn a_failed_route_b_write_through_a_scan_is_reported_once() {
    reported_once(|s| {
        let got = scan_b(s, ROTATED, s.at(TIP), 1).recv().expect("served");
        got.map(|q| assert!(q.is_empty(), "{q:?}"))
    });
}

/// [`Setup`] with a recording hook installed on route B's facade, and the hook.
fn hooked() -> (Setup, Arc<RecordingHook>) {
    let hook = Arc::new(RecordingHook::default());
    (Setup::hooked(Some(hook.clone())), hook)
}

/// Route B's `mined_quorum(t, hash)`.
fn mined_b(s: &Setup, t: LlmqType, hash: QuorumHash) -> Option<MinedQuorumRead> {
    let reply =
        s.rig.v.on_v(move |on_v, q| q.bind(on_v).mined_quorum(t, &hash).map_err(|e| e.to_string()));
    reply.recv().expect("served").expect("no fault")
}

/// Route B's `cached_quorum(t, hash)`.
fn cached_b(s: &Setup, t: LlmqType, hash: QuorumHash) -> Option<QuorumPtr> {
    s.rig.v.on_v(move |on_v, q| q.bind(on_v).cached_quorum(t, &hash)).recv().expect("served")
}

/// QM1a-4a: route B's builds run the facade's installed hook, as Core's `GetQuorum(type, hash)`
/// and `ScanQuorums` build through the one `CQuorumManager` (`quorumsman.cpp:491-545`,
/// `:164-169` at v24.0.0): one call per build, with `populate_cache` and V's published scheme
/// (basic here); a cached object runs none. Fails with `OnVBinding::materializer` back on
/// `NoQuorumHook`.
#[test]
fn route_b_builds_run_the_installed_hook() {
    let (s, hook) = hooked();
    assert!(s.w.facade.has_quorum_hook());
    let quorum = |t, h| quorum_b(&s, t, h).recv().expect("served").expect("no fault");
    let basic = BlsSchemeKind::Basic;
    let q = quorum(TEST, s.quorum_hash(BASE)).expect("mined at 58");
    assert_eq!(hook.calls(), [(TEST, s.hash(BASE), true, basic)]);
    let again = quorum(TEST, s.quorum_hash(BASE)).expect("cached");
    assert!(Arc::ptr_eq(&again.0, &q.0));
    assert_eq!(hook.calls().len(), 1, "a cached object runs no hook");
    let scanned = scan_b(&s, TEST, s.at(TIP), 2).recv().expect("served").expect("no fault");
    assert_eq!(bases(&scanned), [s.at(BASE), s.at(CYCLE)]);
    let want = [(TEST, s.hash(BASE), true, basic), (TEST, s.hash(CYCLE), true, basic)];
    assert_eq!(hook.calls(), want, "the scan built only the uncached quorum");
}

/// QM1a-4a: a facade with no hook installed builds through `NoQuorumHook`: route B's quorum is
/// built and cached with no contributions, as before the manager.
#[test]
fn an_uninstalled_facade_runs_no_hook() {
    let s = Setup::new();
    assert!(!s.w.facade.has_quorum_hook());
    let q = quorum_b(&s, TEST, s.quorum_hash(BASE)).recv().expect("served").expect("no fault");
    let q = q.expect("mined at 58");
    let keys = q.keys.lock().expect("keys");
    assert!(!keys.has_vvec() && keys.sk_share().is_none(), "no hook set keys");
    drop(keys);
    let cached =
        s.w.facade.test_quorums().expect("free").objects.peek(TEST, &s.hash(BASE)).cloned();
    assert!(cached.is_some_and(|c| Arc::ptr_eq(&c.0, &q.0)), "the object is cached");
}

/// QM1a-4a: `mined_quorum` answers the mined commitment and the facade's roster for a quorum V's
/// chain mined, and none for an unmined base, another type or an unknown block; `cached_quorum`
/// answers none before a build and the cached object after it. Neither builds: no hook call and
/// no cached object until route B's `GetQuorum` builds one.
#[test]
fn the_accessors_read_mined_and_cached_quorums_without_building() {
    let (s, hook) = hooked();
    let (want, _) = s.model(vec![(TEST, s.at(BASE))]);
    let object =
        || s.w.facade.test_quorums().expect("free").objects.peek(TEST, &s.hash(BASE)).is_some();

    let (commitment, members) = mined_b(&s, TEST, s.quorum_hash(BASE)).expect("mined at 58");
    let row = mined_row(TEST, &s.blocks[usize::try_from(BASE - 1).expect("small")]);
    assert_eq!(*commitment, *row.commitment, "the mined row's commitment");
    assert_eq!(pros(&members), want[0], "the facade's roster");
    for (t, h) in [
        (TEST, s.quorum_hash(36)),
        (ROTATED, s.quorum_hash(BASE)),
        (TEST, QuorumHash::from([7; 32])),
    ] {
        assert!(mined_b(&s, t, h).is_none(), "{t:?} at {h}: not mined");
    }
    assert!(cached_b(&s, TEST, s.quorum_hash(BASE)).is_none(), "not built yet");
    assert!(hook.calls().is_empty(), "neither accessor builds");
    assert!(!object(), "nor caches an object");

    let q = quorum_b(&s, TEST, s.quorum_hash(BASE)).recv().expect("served").expect("no fault");
    let q = q.expect("mined at 58");
    assert_eq!(hook.calls().len(), 1, "route B's build");
    let hit = cached_b(&s, TEST, s.quorum_hash(BASE)).expect("cached");
    assert!(Arc::ptr_eq(&hit.0, &q.0), "the cached object");
    assert!(cached_b(&s, TEST, s.quorum_hash(36)).is_none(), "an unbuilt base");
    assert!(mined_b(&s, TEST, s.quorum_hash(BASE)).is_some());
    assert_eq!(hook.calls().len(), 1, "reads after the build build nothing");
}

/// `mined_quorum` is `None` before genesis is connected: V has no tip, so no quorum is on its
/// chain.
#[test]
fn mined_quorum_is_none_before_v_has_a_tip() {
    let p = Arc::new(params(FORKS, FORKS));
    let w = super::llmq_members::world_hooked(&p, None);
    let seen = Arc::new(Mutex::new(None));
    let put = seen.clone();
    let _rig = Rig::with(RigConfig {
        params: Some(p),
        facade: Some(w.facade),
        before_init: Some(Box::new(move |v: &crate::chain::ChainHandle| {
            let hash = QuorumHash::from([1; 32]);
            let got = v.on_v(move |on_v, q| {
                q.bind(on_v).mined_quorum(TEST, &hash).map_err(|e| e.to_string())
            });
            *put.lock().expect("seen") = Some(got.recv());
        })),
        ..RigConfig::default()
    });
    let answer = seen.lock().expect("seen").take().expect("before_init ran");
    assert!(answer.expect("V serves").expect("no fault").is_none());
}

/// A base indexed off V's active chain is not a mined quorum: the header is in the index, the
/// active chain holds another block at that height, and `mined_quorum` builds nothing.
#[test]
fn mined_quorum_is_none_for_a_base_off_the_active_chain() {
    let (s, hook) = hooked();
    let side = branch(&s.p, &s.blocks[0], 1, 9);
    s.rig.headers(&side);
    let side_id = s.rig.id(&side[0]);
    let height = s.rig.v.reader().entry(side_id).expect("indexed").height;
    let active = s.rig.v.view().snap.active.at(height);
    assert_ne!(active, Some(side_id), "the side block is off the active chain");
    assert!(mined_b(&s, TEST, testkit::quorum_hash(&side[0].hash())).is_none());
    assert!(hook.calls().is_empty(), "an off-chain base builds nothing");
    assert!(mined_b(&s, TEST, s.quorum_hash(BASE)).is_some(), "the active chain's quorum stays");
}

/// #8102 "fix: don't cache quorum scans computed against another chain" (v24.0.3
/// `src/llmq/quorumsman.cpp:295-307`) on route B, whose scans run against V's tip: a scan from
/// 61', a block off V's active chain in base 48's mining window, answers the quorums mined in its
/// ancestry and writes no scan-cache entry. Once V's chain holds 61', a selection for signing that
/// starts there misses the scan cache, builds its quorums again and writes the entry.
#[test]
fn route_b_does_not_cache_quorum_scans_computed_against_another_chain() {
    let (s, hook) = hooked();
    // 60', 61' and 62' off 59, each coinbase the fixture's CbTx at its height, a second later.
    let mut side: Vec<Mined> = Vec::new();
    for _ in 0..3 {
        let parent = side.last().unwrap_or(&s.blocks[58]);
        let height = parent.height + 1;
        let cb = coinbase_at(i32::try_from(height).expect("a small height"), 0);
        let block = mine(&s.p, parent.hash(), parent.time() + SPACING + 1, vec![cb]);
        side.push(Mined {
            block,
            height,
        });
    }
    s.rig.headers(&side);
    let (start, store) = (s.rig.id(&side[1]), side[1].hash());
    let cached = |hash: BlockHash| {
        let mut quorums = s.w.facade.test_quorums().expect("free");
        quorums.scans.get(TEST, &hash).map(|c| bases(c))
    };

    let off = scan_b(&s, TEST, start, 2).recv().expect("served").expect("no fault");
    assert_eq!(bases(&off), [s.at(BASE), s.at(CYCLE)]);
    assert_eq!(cached(store), None, "off V's active chain: no entry");

    for b in &side {
        s.rig.accept(b);
    }
    let tip = s.rig.v.on_v(|_, q| q.evo.tip).recv().expect("served");
    assert_eq!(tip, Some(s.rig.id(&side[2])), "V's chain holds 61'");
    s.w.facade.test_quorums().expect("free").objects.clear(TEST);
    let builds = hook.of_type(TEST);
    // One below V's tip, 62': the start block is 61'.
    let (ours, model) = select_twin(&s, (TEST, [7; 32], -1, 1));
    assert_eq!(ours, model);
    assert!(ours.expect("no fault").is_some(), "a quorum is selected");
    assert_eq!(hook.of_type(TEST) - builds, 2, "the scan missed and built both quorums");
    assert_eq!(cached(store), Some(vec![s.at(BASE), s.at(CYCLE)]), "and wrote its entry");
}

/// `cached_quorum` restamps the entry, as Core's `unordered_lru_cache::get` does: after two
/// builds the older object's stamp moves past the newer one's, and the unread stamp stays.
#[test]
fn cached_quorum_refreshes_recency() {
    let s = Setup::new();
    let base = s.hash(BASE);
    let cycle = s.hash(CYCLE);
    let built = |hash| {
        quorum_b(&s, TEST, testkit::quorum_hash(&hash)).recv().expect("served").expect("no fault")
    };
    let older = built(base).expect("mined at 58");
    let newer = built(cycle).expect("mined at 34");
    let stamp = |hash: &BlockHash| {
        s.w.facade
            .test_quorums()
            .expect("free")
            .objects
            .cache(TEST)
            .expect("the type")
            .stamp(hash)
            .expect("cached")
    };
    let (before_older, before_newer) = (stamp(&base), stamp(&cycle));
    assert!(before_older < before_newer, "the later build is the more recent");
    let peeked = s.w.facade.test_quorums().expect("free").objects.peek(TEST, &cycle).cloned();
    assert!(peeked.is_some_and(|q| Arc::ptr_eq(&q.0, &newer.0)), "peek leaves the object");
    let hit = cached_b(&s, TEST, testkit::quorum_hash(&base)).expect("cached");
    assert!(Arc::ptr_eq(&hit.0, &older.0));
    let (after_older, after_newer) = (stamp(&base), stamp(&cycle));
    assert!(after_older > before_older, "the read restamped the entry");
    assert_eq!(after_newer, before_newer, "the unread entry keeps its stamp");
    assert!(after_older > after_newer, "the older entry is now the more recent");
}

/// Route B's `SelectQuorumForSigning` for `(t, id, sign_height, sign_offset)` and LQ1's model's
/// over the views of the same V turn, each as the selected quorum's base.
fn select_twin(
    s: &Setup,
    (t, id, sign_height, sign_offset): (LlmqType, [u8; 32], i32, i32),
) -> (Result<Option<BlockId>, String>, Result<Option<BlockId>, String>) {
    let p = s.p.clone();
    let reply = s.rig.v.on_v(move |on_v, q| {
        let ours = q.bind(on_v).select_quorum_for_signing(t, &id, sign_height, sign_offset);
        let ours = ours.map(|o| o.map(|q| q.base)).map_err(|e| e.to_string());
        let evo = &q.evo;
        let tip = evo.tip.expect("V has a tip");
        let cx = EvoReadCx {
            reader: evo.reader,
            deployments: &q.deployments,
        };
        let mut model = None;
        let served = evo.reads.with_llmq(cx, evo.bls, &mut |at| {
            let views = ModelViews {
                ctx: at.ctx,
                src: at.src,
                reader: at.mined,
                tip,
            };
            let mut manager = ModelQuorumManager::<Arc<Dmn>>::new(&p);
            let mut rows = MapRows::default();
            let chosen = manager.select_quorum_for_signing(
                &views,
                &mut rows,
                t,
                &id,
                sign_height,
                sign_offset,
            );
            model = Some(chosen.map(|q| q.map(|q| q.base)).map_err(|e| format!("{e:?}")));
            Ok(())
        });
        served.expect("the model's views");
        (ours, model.expect("the model ran"))
    });
    reply.recv().expect("served")
}

/// W1-3's L1 twin (`dash_evo::llmq::reference` `select_quorum_for_signing`): over random ids,
/// sign heights and offsets, route B selects the model's quorum for the non-rotated type (by
/// score) and the rotated one (by signer index), refusals included.
#[test]
fn route_b_selects_the_models_quorum_for_signing() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    let s = Setup::new();
    let tip = i32::try_from(TIP).expect("small");
    let strategy = (
        prop::sample::select(vec![TEST, ROTATED]),
        any::<[u8; 32]>(),
        prop_oneof![Just(-1), -1..=tip + 2],
        prop_oneof![Just(8), -2..=tip + 2],
    );
    let mut runner = TestRunner::new(Config {
        cases: 128,
        ..Config::default()
    });
    runner
        .run(&strategy, |call| {
            let (ours, model) = select_twin(&s, call);
            prop_assert_eq!(&ours, &model, "{:?}", call);
            Ok(())
        })
        .expect("route B agrees with the model");

    let mut chosen = std::collections::BTreeMap::<(u8, Option<BlockId>), usize>::new();
    for n in 0..32u8 {
        for t in [TEST, ROTATED] {
            // Offset 0: the start is the tip, past base 48's mining block (58).
            let (ours, model) = select_twin(&s, (t, [n.wrapping_mul(37); 32], -1, 0));
            assert_eq!(ours, model, "{t:?} {n}");
            *chosen.entry((t.to_base(), ours.expect("no fault"))).or_default() += 1;
        }
    }
    let test = |base| chosen.get(&(TEST.to_base(), Some(s.at(base)))).copied().unwrap_or(0);
    assert!(test(BASE) > 0 && test(CYCLE) > 0, "the score picks both quorums: {chosen:?}");
    let rotated = |base| chosen.get(&(ROTATED.to_base(), base)).copied().unwrap_or(0);
    assert!(rotated(Some(s.at(CYCLE))) > 0, "signer 0, the mined index: {chosen:?}");
    assert!(rotated(None) > 0, "signer 1, no quorum with that index: {chosen:?}");
}

/// [`Setup`] with LLMQ_TEST a single-member type (regtest `-llmqtestparams=1:1`).
fn single_member() -> Setup {
    single_member_mined(&MINED)
}

/// [`single_member`] with `mined` seeded in place of [`MINED`].
fn single_member_mined(mined: &[(LlmqType, u32, u32)]) -> Setup {
    let mut p = params(FORKS, FORKS);
    let test = p.consensus.llmq_mut(TEST).expect("configured");
    (test.size, test.min_size, test.threshold) = (1, 1, 1);
    let p = Arc::new(p);
    let w = super::llmq_members::world_hooked(&p, None);
    Setup::over_mined(p, w, None, mined)
}

fn secret(ikm: &[u8; 32]) -> BlsSecretKey<BlsScIetf> {
    BlsSecretKey::from_ikm(ikm).expect("a key")
}

/// LLMQ_TEST's commitment at [`BASE`] of `version` from its one member, valid and signing:
/// `membersSig` that member's operator signature, `quorumSig` the quorum key's, both over the
/// commitment hash in the basic scheme, with a null vvec hash (allowed for a single member).
fn single_member_commitment(s: &Setup, version: u16) -> P2pCommitment {
    let member = route_b(s, TEST, s.at(BASE)).recv().expect("served").expect("a roster");
    let [member] = member[..] else {
        panic!("one member: {member:?}")
    };
    let operator = (1..=9).find(|&i| numbered(i).pro_tx_hash == member).expect("listed");
    let operator = secret(&numbered_operator_ikm(operator));
    let quorum = secret(&[99; 32]);
    let pk = BlsPkValue::from_canonical(&quorum.public_key().to_bytes(), BlsSchemeKind::Basic)
        .expect("canonical");
    let pk = BlsEagerPk::new(pk, BlsSchemeKind::Basic);
    let one = DynBitset::new(1, vec![1]).expect("one bit");
    let quorum_hash = s.quorum_hash(BASE);
    let vvec_hash = QuorumVvecHash::from([0; 32]);
    let hash =
        build_commitment_hash(TEST, &quorum_hash, &one, &pk, vvec_hash.as_bytes(), BlsCtx::BASIC);
    let sig = |key: &BlsSecretKey<BlsScIetf>| {
        let sig = key.sign_with(&hash, BlsSigId::Basic).to_bytes();
        let sig = BlsSigValue::from_canonical(&sig, BlsSchemeKind::Basic).expect("canonical");
        BlsEagerSig::new(sig, BlsSchemeKind::Basic)
    };
    P2pCommitment::with_objects(
        version,
        TEST,
        quorum_hash,
        None,
        one.clone(),
        one,
        pk,
        vvec_hash,
        sig(&quorum),
        sig(&operator),
    )
}

/// Route B's `CFinalCommitment::Verify(chainman, base, checkSigs = true)`.
fn verify_b(s: &Setup, qc: P2pCommitment, base: BlockId) -> Result<bool, String> {
    s.rig
        .v
        .on_v(move |on_v, q| q.bind(on_v).verify_commitment(&qc, base).map_err(|e| e.to_string()))
        .recv()
        .expect("served")
}

/// DK1-L3 r1 m2: route B's `Verify` answers true for a valid single-member commitment (version 3:
/// non-rotated, the basic scheme from V19 at 2), false for one of version 1, which Core rejects
/// before any members read, and an error, never false, where the members cannot be read.
// Core: v24.0.0 src/llmq/commitment.cpp:130-137, :165, :177, :201
#[test]
fn route_b_verifies_a_single_member_commitment() {
    let s = single_member();
    assert_eq!(verify_b(&s, single_member_commitment(&s, 3), s.at(BASE)), Ok(true));
    assert_eq!(verify_b(&s, single_member_commitment(&s, 1), s.at(BASE)), Ok(false));
    let qc = single_member_commitment(&s, 3);
    let withheld = single_member();
    withheld.withheld.store(true, SeqCst);
    let err = verify_b(&withheld, qc, withheld.at(BASE)).expect_err("no verdict");
    assert!(err.contains("the list is withheld"), "{err}");
}

/// [`single_member`] without LLMQ_TEST's commitment at [`BASE`] mined, so a `qfcommit` for it is
/// still mineable.
fn unmined_base() -> Setup {
    single_member_mined(&[MINED[0], MINED[2]])
}

/// The mineable pool's state: its best commitment per quorum and its commitments by hash.
fn pool(s: &Setup) -> String {
    format!("{:?}", *s.w.facade.mineable())
}

/// Route B's `qfcommit` intake (QF1) from a peer at `QFCOMMIT_STALE_REPROP_BAN_VERSION`.
fn qfcommit_b(
    s: &Setup,
    qc: P2pCommitment,
) -> Result<dash_dml::blockprocessor::pool::QfcommitOutcome, String> {
    let version = dash_dml::blockprocessor::pool::QFCOMMIT_STALE_REPROP_BAN_VERSION;
    s.rig
        .v
        .on_v(move |on_v, q| {
            let verdict = q.bind(on_v).process_qfcommit(&qc, version).map_err(|e| e.to_string())?;
            verdict.map_err(|e| e.to_string())
        })
        .recv()
        .expect("served")
}

/// QF1: route B takes a valid commitment for an unmined quorum into the pool and answers its
/// hash, the inv Core relays. The same commitment again has no more signers than the pool's, so
/// Core drops it before `Verify`; a mined quorum's is dropped too.
// Core: v24.0.3 src/llmq/blockprocessor.cpp:174-180, :182-192, :194-211, :852-879
#[test]
fn route_b_takes_a_valid_qfcommit_into_the_pool_once() {
    use dash_dml::blockprocessor::pool::QfcommitOutcome::{Accepted, Ignored};
    let s = unmined_base();
    let qc = single_member_commitment(&s, 3);
    let hash = dash_dml::blockprocessor::commitment_hash(&qc);
    assert_eq!(qfcommit_b(&s, qc.clone()), Ok(Accepted(Some(hash))));
    assert!(s.w.facade.mineable().has(&hash));
    assert_eq!(qfcommit_b(&s, qc.clone()), Ok(Ignored), "no more signers than the pool's");
    let mined = single_member();
    assert_eq!(qfcommit_b(&mined, single_member_commitment(&mined, 3)), Ok(Ignored), "mined");
    assert!(!mined.w.facade.mineable().has(&hash));
}

/// QF1: a commitment `Verify` rejects is punished and stays out of the pool; one whose members
/// cannot be read is an error, never a verdict.
// Core: v24.0.3 src/llmq/blockprocessor.cpp:194-200, src/llmq/commitment.cpp:130-137
#[test]
fn route_b_punishes_an_invalid_qfcommit_and_errs_on_a_failed_read() {
    use dash_dml::blockprocessor::pool::QfcommitOutcome::Misbehaving;
    let s = unmined_base();
    let v1 = single_member_commitment(&s, 1);
    let before = pool(&s);
    assert_eq!(qfcommit_b(&s, v1), Ok(Misbehaving(100)));
    assert_eq!(pool(&s), before, "not pooled");
    let qc = single_member_commitment(&s, 3);
    let withheld = unmined_base();
    withheld.withheld.store(true, SeqCst);
    let err = qfcommit_b(&withheld, qc).expect_err("no verdict");
    assert!(err.contains("the list is withheld"), "{err}");
}

/// Q-4b-0 (DEC-1949 relay row): a `qfcommit` for an unmined quorum whose quorum public key is
/// replaced by its bytes under the other BLS scheme ([`other_scheme_key_bytes`]), read as the
/// node's `qfcommit` read reads it ([`P2pCommitment::decode`], which dash-p2p's
/// `the_qfcommit_handler_read_is_the_side_car_decode` pins to the handler read), gets the verdict
/// below and stays out of the pool.
#[test]
fn a_qfcommit_whose_key_is_in_the_other_scheme() {
    use dash_dml::blockprocessor::pool::QfcommitOutcome::Misbehaving;
    let s = unmined_base();
    let bytes =
        other_scheme_key_bytes(&single_member_commitment(&s, 3)).expect("the key qualifies");
    let mut rest = bytes.as_slice();
    let read = P2pCommitment::decode(&mut rest).expect("the payload reads");
    assert!(rest.is_empty(), "one commitment");
    let before = pool(&s);
    assert_eq!(qfcommit_b(&s, read), Ok(Misbehaving(100)));
    assert_eq!(pool(&s), before, "not pooled");
}

/// DK1-L3 r1 m2: route B's `IsQuorumTypeEnabled` at [`BASE`]'s parent (height 47): LLMQ_TEST is
/// always enabled; LLMQ_TEST_INSTANTSEND is not, with DIP0024 active and its quorums from 2
/// (regtest `dip0024@2` sets both heights) and LLMQ_TEST_DIP0024 the DIP0024 InstantSend type.
// Core: v24.0.0 src/validation.cpp:6678-6732, src/chainparams.cpp:965, :1081-1082
#[test]
fn route_b_answers_whether_a_type_is_enabled_at_a_bases_parent() {
    let s = Setup::new();
    let prev = s.at(BASE - 1);
    let enabled = |t: LlmqType| {
        s.rig
            .v
            .on_v(move |on_v, q| {
                q.bind(on_v).quorum_type_enabled(t, prev).map_err(|e| e.to_string())
            })
            .recv()
            .expect("served")
    };
    assert_eq!(enabled(TEST), Ok(true));
    assert_eq!(enabled(LlmqType::LlmqTestInstantsend), Ok(false));
}
