//! The `getqrinfo` adapter: `build_qrinfo` over V captures, then the block reads in build order.
//! [`World`] is a regtest chain (`C` = 24) whose inner diffs are pre-V20 captures; the reference
//! is `build_qrinfo` over the builder's own `mnlistdiff` source with the same inputs.

use std::collections::BTreeSet;

use dash_consensus::ChainAncestry as _;
use dash_dml::qrinfo::{QrInfoParams, QrInfoSource, build_qrinfo};
use dash_dml::testkit::MemChain;
use dash_evo::llmq::{
    MemberError, MinedCommitment, MinedCommitmentReader, MinedFamily, MinedIndexEntry,
    QuorumSnapshot,
};
use dash_p2p_core::{GetQrInfo, ProtocolVersion};
use dash_params::{ChainParamsBuilder, ChainSetup, LlmqType, Network, Release};
use dash_primitives::QuorumHash;
use dash_types::Numeric as _;
use dashd_chainstate::chain::OnVMembersError;
use dashd_p2p::processing::seams::{EvoServe as _, QrInfoError};

use super::super::qrinfo::{
    CapturedDiff, NodeQrInfoServe, NodeQrInfoVSource, QrInfoCapture, QrInfoVSource, plan,
    qrinfo_error, serve_captured_qrinfo,
};
use super::*;

const T: LlmqType = LlmqType::LlmqTestDip0024;
const C: u32 = 24;
const TIP: u32 = 6 * C + 6;
const REQUEST: u32 = 5 * C + 10;

/// The quorum new at a faulted capture's target.
fn new_quorum() -> QuorumKey {
    (T.to_base(), [7; 32])
}

/// Every `mnlistdiff` band edge and the legacy construction's.
const QRINFO_BANDS: [i32; 9] = [70224, 70225, 70227, 70228, 70229, 70230, 70235, 70236, 70242];

#[derive(Clone, Copy)]
enum VFault {
    Refused,
    Unavailable,
    Missing,
    NoCommitment,
    NoQuorum,
}

struct World {
    setup: ChainSetup,
    chain: MemChain,
    active: Vec<BlockId>,
    no_data: BTreeSet<u32>,
    no_snapshot: BTreeSet<u32>,
    snapshot_fault: bool,
    snapshot_reads: AtomicUsize,
    missing_commitment: bool,
    /// `(quorum index, mined height, base height)`.
    mined: Vec<(i16, u32, u32)>,
    faults: BTreeMap<u32, VFault>,
}

impl World {
    /// An active chain to [`TIP`], a snapshot row at every cycle block, and both indices of the
    /// cycle at `4C` mined at `4C + 12`.
    fn new() -> World {
        let setup = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        assert_eq!(setup.consensus.llmq_type_dip0024_instant_send, T);
        let mut chain = MemChain::new();
        let mut active = vec![chain.genesis()];
        for _ in 0..TIP {
            let tip = chain.child(*active.last().unwrap());
            active.push(tip);
        }
        World {
            setup,
            chain,
            active,
            no_data: BTreeSet::new(),
            no_snapshot: BTreeSet::new(),
            snapshot_fault: false,
            snapshot_reads: AtomicUsize::new(0),
            missing_commitment: false,
            mined: vec![(0, 4 * C + 12, 4 * C), (1, 4 * C + 12, 4 * C + 1)],
            faults: BTreeMap::new(),
        }
    }

    fn h(&self, height: u32) -> BlockHash {
        self.chain.hash(self.active[height as usize])
    }

    fn height_of(&self, hash: &BlockHash) -> Option<u32> {
        (0..=TIP).find(|h| self.h(*h) == *hash)
    }

    fn params(&self) -> QrInfoParams<'_> {
        QrInfoParams {
            llmq_type: T,
            params: self.setup.consensus.llmq(T).unwrap(),
            genesis_hash: self.h(0),
        }
    }

    fn capture(
        &self,
        base: &BlockHash,
        block: &BlockHash,
    ) -> Result<DiffCapture, MnListDiffError<StoreError>> {
        let height = self.height_of(block).unwrap();
        let mut capture = DiffCapture {
            requested_base: *base,
            base_block: *base,
            base_list: list(*base, 1, 0..2),
            list: list(*block, height as i32, 1..2 + height % 4),
            v20_active_after: false,
            target: CapturedBlock {
                id: self.active[height as usize],
                hash: *block,
                height,
                pos: Some(FlatFilePos {
                    file: 1,
                    pos: height.into(),
                }),
            },
            bls: BlsCtx::BASIC,
            quorums: QuorumReads {
                active: vec![Ok(BTreeSet::new()), Ok(BTreeSet::new())],
                ..QuorumReads::default()
            },
        };
        match self.faults.get(&height) {
            None => {}
            Some(VFault::Refused) => return Err(MnListDiffError::UnknownBlock(*block)),
            Some(VFault::Unavailable) => return Err(MnListDiffError::ListUnavailable(*block)),
            Some(fault @ (VFault::Missing | VFault::NoCommitment | VFault::NoQuorum)) => {
                let key = new_quorum();
                capture.v20_active_after = true;
                capture.quorums.active[1].as_mut().unwrap().insert(key);
                if let VFault::NoCommitment = fault {
                    capture.quorums.mined.insert(key, Ok(None));
                    return Ok(capture);
                }
                capture.quorums.mined.insert(key, Ok(Some(vec![7; 3])));
                let base = match fault {
                    VFault::NoQuorum => Ok(None),
                    _ => {
                        let missing = MemberError::Missing(BlockId(3));
                        Err(sml::store_error(OnVMembersError::Members(missing)))
                    }
                };
                capture.quorums.bases.insert(key, base);
            }
        }
        Ok(capture)
    }
}

impl MinedCommitmentReader for World {
    type Error = StoreError;

    fn chain(&self) -> &dyn dash_consensus::ChainAncestry {
        &self.chain
    }

    fn mined_commitment(
        &self,
        _: LlmqType,
        _: &QuorumHash,
        _: BlockId,
    ) -> Result<Option<MinedCommitment>, StoreError> {
        unreachable!("the builder reads commitments through QrInfoSource::commitment")
    }

    fn mined_index(
        &self,
        llmq_type: LlmqType,
        family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, StoreError> {
        assert_eq!(llmq_type, T);
        let MinedFamily::Rotated {
            quorum_index,
        } = family
        else {
            return Ok(Vec::new());
        };
        let cap = max_mined_height.min(self.chain.header(chain_end).height);
        Ok(self
            .mined
            .iter()
            .filter(|(index, mined, _)| *index == quorum_index && *mined <= cap)
            .take(limit)
            .map(|(_, mined_height, base_height)| MinedIndexEntry {
                mined_height: *mined_height,
                base_height: *base_height,
            })
            .collect())
    }
}

type MakeDiff<'a, D> = &'a dyn Fn(&BlockHash, &BlockHash) -> Result<D, MnListDiffError<StoreError>>;

struct Src<'a, D> {
    world: &'a World,
    diff: MakeDiff<'a, D>,
}

impl<D> QrInfoSource for Src<'_, D> {
    type Error = StoreError;
    type Diff = D;

    fn lookup(&self, hash: &BlockHash) -> Option<BlockId> {
        self.world.height_of(hash).map(|h| self.world.active[h as usize])
    }

    fn active_genesis(&self) -> Option<BlockId> {
        Some(self.world.active[0])
    }

    fn active_tip(&self) -> Option<BlockId> {
        Some(self.world.active[TIP as usize])
    }

    fn in_active_chain(&self, _: BlockId) -> bool {
        true
    }

    fn have_data(&self, id: BlockId) -> bool {
        !self.world.no_data.contains(&self.world.chain.header(id).height)
    }

    fn quorum_snapshot(
        &self,
        _: LlmqType,
        cycle: &BlockHash,
    ) -> Result<Option<Arc<QuorumSnapshot>>, StoreError> {
        self.world.snapshot_reads.fetch_add(1, Ordering::SeqCst);
        if self.world.snapshot_fault {
            return Err(StoreError::read("snapshot row"));
        }
        let height = self.world.height_of(cycle).unwrap();
        assert_eq!(height % C, 0, "a cycle block");
        Ok((!self.world.no_snapshot.contains(&height)).then(|| {
            Arc::new(QuorumSnapshot {
                active_quorum_members: vec![true, false, true],
                skip_list_mode: 0,
                skip_list: vec![height as i32],
            })
        }))
    }

    fn mined(&self) -> &dyn MinedCommitmentReader<Error = StoreError> {
        self.world
    }

    fn commitment(&self, quorum: &QuorumKey) -> Result<Option<Vec<u8>>, StoreError> {
        Ok((!self.world.missing_commitment).then(|| quorum.1[..4].to_vec()))
    }

    fn mnlistdiff(
        &self,
        base: &BlockHash,
        block: &BlockHash,
    ) -> Result<D, MnListDiffError<StoreError>> {
        (self.diff)(base, block)
    }
}

fn request(w: &World, bases: &[u32], block: BlockHash, extra_share: bool) -> GetQrInfo {
    GetQrInfo::new(bases.iter().map(|h| w.h(*h)).collect(), block, extra_share)
}

/// Unsorted, with a duplicate, so the two constructions differ.
fn standard(w: &World, extra_share: bool) -> GetQrInfo {
    request(w, &[53, 5, 53], w.h(REQUEST), extra_share)
}

fn captured(w: &World, req: &GetQrInfo, legacy: bool) -> QrInfoCapture {
    let diff = |base: &BlockHash, block: &BlockHash| {
        Ok(CapturedDiff {
            base: *base,
            block: *block,
            capture: w.capture(base, block)?,
        })
    };
    plan(
        &Src {
            world: w,
            diff: &diff,
        },
        &w.params(),
        req,
        legacy,
    )
}

fn served(
    w: &World,
    req: &GetQrInfo,
    legacy: bool,
    reader: &FakeReader,
    proto: i32,
) -> Result<Vec<u8>, ServeRefusal> {
    serve_captured_qrinfo(captured(w, req, legacy), reader, proto)
}

/// `build_qrinfo`'s bytes over the builder's own `mnlistdiff` source with the same inputs.
fn reference_bytes(w: &World, req: &GetQrInfo, legacy: bool, proto: i32) -> Vec<u8> {
    let diff = |base: &BlockHash, block: &BlockHash| {
        let data = w.capture(base, block)?;
        let source = Reference {
            data: &data,
            sigs: BTreeMap::new(),
        };
        let request = MnListDiffRequest {
            requested_base: data.requested_base,
            base_block: data.base_block,
            base_list: &data.base_list,
            block: data.target.hash,
            list: &data.list,
            v20_active_after: data.v20_active_after,
        };
        Ok(build_mnlistdiff(&request, &source).unwrap())
    };
    let request = dash_dml::qrinfo::QrInfoRequest {
        base_block_hashes: req.base_block_hashes(),
        block_request_hash: req.block_request_hash(),
        extra_share: req.extra_share(),
    };
    build_qrinfo(
        &Src {
            world: w,
            diff: &diff,
        },
        &w.params(),
        &request,
        legacy,
    )
    .unwrap()
    .to_bytes(proto)
}

fn refusal_of(w: &World, req: &GetQrInfo, legacy: bool, reader: &FakeReader) -> QrInfoError {
    qrinfo_error(served(w, req, legacy, reader, 70242).unwrap_err())
}

/// The served reply is `build_qrinfo`'s bytes at every band, built the legacy way below 70236,
/// with and without `extraShare`, and every captured diff's target is read once.
#[test]
fn the_reply_is_the_builders_bytes_at_every_band() {
    let w = World::new();
    for extra_share in [false, true] {
        let req = standard(&w, extra_share);
        for proto in QRINFO_BANDS {
            let legacy = proto < 70236;
            let reader = FakeReader::default();
            let reply = served(&w, &req, legacy, &reader, proto).unwrap();
            assert_eq!(reply, reference_bytes(&w, &req, legacy, proto), "{proto} {extra_share}");
            assert_eq!(
                reader.calls.lock().unwrap().len(),
                6,
                "tip, H, 3 cycles and one list diff; or tip, H, 4 cycles with extraShare"
            );
        }
        assert_ne!(
            reference_bytes(&w, &req, true, 70235),
            reference_bytes(&w, &req, false, 70235),
            "the constructions differ for this request"
        );
    }
}

/// A builder refusal keeps Core's text: unscored for unavailable block data and a store fault,
/// score 1 for every other.
#[test]
fn each_builder_refusal_has_its_outcome() {
    let reader = FakeReader::default();
    let mut w = World::new();
    let unknown = BlockHash::from([8; 32]);
    let refused = |w: &World, req: GetQrInfo| refusal_of(w, &req, false, &reader);
    assert_eq!(
        refused(&w, request(&w, &[], unknown, false)),
        QrInfoError::Refused("block not found".into())
    );
    let bad_base = GetQrInfo::new(vec![unknown], w.h(REQUEST), false);
    assert_eq!(
        refused(&w, bad_base),
        QrInfoError::Refused(format!("block {} not found", "08".repeat(32)))
    );
    w.no_snapshot.insert(4 * C);
    assert_eq!(
        refused(&w, standard(&w, false)),
        QrInfoError::Refused("Cannot find quorum snapshot".into())
    );
    w.no_snapshot.clear();
    w.missing_commitment = true;
    assert_eq!(refused(&w, standard(&w, false)), QrInfoError::Refused(String::new()));
    w.missing_commitment = false;
    w.snapshot_fault = true;
    assert_eq!(
        refused(&w, standard(&w, false)),
        QrInfoError::Unavailable(StoreError::read("snapshot row").to_string())
    );
    w.snapshot_fault = false;
    w.no_data.insert(TIP);
    let QrInfoError::Unavailable(text) = refused(&w, standard(&w, false)) else {
        panic!("unscored");
    };
    assert!(text.contains("is not available (pruned or below an unvalidated snapshot base)"));
    assert!(reader.calls.lock().unwrap().is_empty(), "no refusal here builds a diff");
}

/// An inner diff's refusal from the V capture keeps its own outcome: score 1, or unscored for a
/// list the node cannot rebuild.
#[test]
fn an_inner_diff_refusal_keeps_its_outcome() {
    let mut w = World::new();
    let req = standard(&w, false);
    w.faults.insert(5 * C - 8, VFault::Refused);
    let expected = MnListDiffError::<StoreError>::UnknownBlock(w.h(5 * C - 8)).to_string();
    assert_eq!(refusal_of(&w, &req, true, &FakeReader::default()), QrInfoError::Refused(expected));
    w.faults.insert(5 * C - 8, VFault::Unavailable);
    let QrInfoError::Unavailable(_) = refusal_of(&w, &req, true, &FakeReader::default()) else {
        panic!("unscored");
    };
}

/// `Missing` from the member read under an inner diff is unavailable and unscored.
#[test]
fn a_missing_member_read_is_unavailable_and_unscored() {
    let mut w = World::new();
    w.faults.insert(5 * C - 8, VFault::Missing);
    for legacy in [false, true] {
        let reader = FakeReader::default();
        let refusal = served(&w, &standard(&w, false), legacy, &reader, 70242).unwrap_err();
        let missing = sml::store_error(OnVMembersError::Members(MemberError::Missing(BlockId(3))));
        assert_eq!(refusal.score, None);
        assert!(refusal.text.contains(&missing.to_string()), "{}", refusal.text);
    }
}

/// The V turn stops at the first capture carrying a deferred error, a store fault or a missing
/// commitment or quorum, which stays last in `built`: no later diff is captured and no later
/// snapshot row read.
// Core: v24.0.2 src/evo/smldiff.cpp:56-61, :80-85, :216-224; src/llmq/snapshot.cpp:166-169
#[test]
fn the_v_turn_stops_at_a_deferred_capture_error() {
    for fault in [VFault::Missing, VFault::NoCommitment, VFault::NoQuorum] {
        let mut w = World::new();
        w.faults.insert(5 * C - 8, fault);
        let captures = AtomicUsize::new(0);
        let diff = |base: &BlockHash, block: &BlockHash| {
            captures.fetch_add(1, Ordering::SeqCst);
            Ok(CapturedDiff {
                base: *base,
                block: *block,
                capture: w.capture(base, block)?,
            })
        };
        let src = Src {
            world: &w,
            diff: &diff,
        };
        let QrInfoCapture::Refused {
            built,
            ..
        } = plan(&src, &w.params(), &standard(&w, false), true)
        else {
            panic!("refused");
        };
        let blocks: Vec<BlockHash> = built.iter().map(|d| d.block).collect();
        assert_eq!(blocks, [w.h(TIP), w.h(5 * C - 8)], "the tip diff, then the faulted H diff");
        assert_eq!(captures.load(Ordering::SeqCst), 2);
        assert_eq!(w.snapshot_reads.load(Ordering::SeqCst), 0);
    }
}

/// A missing commitment or quorum under an inner diff is that diff's own refusal, scored 1, in
/// both constructions.
// Core: v24.0.2 src/evo/smldiff.cpp:216-224; src/net_processing.cpp:5696-5702
#[test]
fn a_missing_commitment_or_quorum_is_the_inner_diffs_refusal() {
    let quorums_diff = MnListDiffError::<StoreError>::QuorumsDiff(new_quorum());
    let chainlock_info = MnListDiffError::<StoreError>::QuorumChainlockInfo(new_quorum());
    for (fault, error) in [(VFault::NoCommitment, quorums_diff), (VFault::NoQuorum, chainlock_info)]
    {
        let mut w = World::new();
        w.faults.insert(5 * C - 8, fault);
        for legacy in [false, true] {
            let refusal = refusal_of(&w, &standard(&w, false), legacy, &FakeReader::default());
            assert_eq!(refusal, QrInfoError::Refused(error.to_string()), "legacy {legacy}");
        }
    }
}

/// The diffs built before a refusal are read first, in build order: a failed read of an earlier
/// diff wins over the refusal after it, the prune race unscored.
#[test]
fn an_earlier_diffs_block_read_wins_over_a_later_refusal() {
    let mut w = World::new();
    let req = standard(&w, false);
    w.no_snapshot.insert(5 * C - C);
    let tip = w.h(TIP);
    let plain = FakeReader::default();
    assert_eq!(
        refusal_of(&w, &req, true, &plain),
        QrInfoError::Refused("Cannot find quorum snapshot".into())
    );
    assert_eq!(plain.calls.lock().unwrap().len(), 2, "the tip and H diffs");
    let failed = FakeReader {
        failed: [tip].into(),
        ..FakeReader::default()
    };
    assert_eq!(
        refusal_of(&w, &req, true, &failed),
        QrInfoError::Refused(MnListDiffError::<StoreError>::BlockRead(tip).to_string())
    );
    assert_eq!(failed.calls.lock().unwrap().len(), 1, "stops at the failed read");
    let pruned = FakeReader {
        pruned: [tip].into(),
        ..FakeReader::default()
    };
    assert_eq!(
        refusal_of(&w, &req, true, &pruned),
        QrInfoError::Unavailable(
            MnListDiffError::<StoreError>::BlockDataUnavailable(tip).to_string()
        )
    );
    w.faults.insert(5 * C - 8, VFault::Refused);
    assert_eq!(
        refusal_of(&w, &req, true, &failed),
        QrInfoError::Refused(MnListDiffError::<StoreError>::BlockRead(tip).to_string()),
        "over a later diff's V refusal too"
    );
}

/// A reader over the node's block files that counts its reads.
struct CountingReader {
    inner: NodeBlockReader,
    reads: AtomicUsize,
}

impl EvoBlockReader for CountingReader {
    fn read(
        &self,
        block: &CapturedBlock,
        chainlock_height: Option<i32>,
        bls: BlsCtx,
    ) -> EvoBlockRead {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(block, chainlock_height, bls)
    }
}

/// The node source builds on a real V: Core's refusals before any diff, and on the legacy path
/// the tip and H diffs captured and read from V's block files before the first cycle's missing
/// snapshot refuses the request.
#[test]
fn the_node_source_builds_on_v() {
    let dir = tempfile::tempdir().unwrap();
    let p = amb::regtest();
    let mut node = amb::node(dir.path(), &["-connect=0", "-dnsseed=0", "-fixedseeds=0"]);
    node.stop_net();
    let main = amb::branch(&p, *genesis_block(&p).header(), 0, &[1; 50], 0x2f);
    let v = node.chain().unwrap().handle().clone();
    for b in &main {
        v.process_block(Arc::clone(b), true, None, true).recv().expect("V");
    }
    let files = node.take_test_block_files().expect("step 7");
    let reader = Arc::new(CountingReader {
        inner: NodeBlockReader {
            chain: Arc::new(NodeChain::new(v.clone(), Some(files))),
        },
        reads: AtomicUsize::new(0),
    });
    let serve =
        NodeQrInfoServe::with_sources(v, Arc::new(NodeQrInfoVSource), Arc::clone(&reader) as _);
    let version = ProtocolVersion::new(70242);
    let block = main[48].hash();

    let unknown = GetQrInfo::new(Vec::new(), BlockHash::from([8; 32]), false);
    assert_eq!(
        serve.qrinfo(&unknown, version, false),
        Err(QrInfoError::Refused("block not found".into()))
    );
    let bad_base = GetQrInfo::new(vec![BlockHash::from([8; 32])], block, false);
    assert_eq!(
        serve.qrinfo(&bad_base, version, false),
        Err(QrInfoError::Refused(format!("block {} not found", "08".repeat(32))))
    );
    let req = GetQrInfo::new(Vec::new(), block, false);
    let no_snapshot = Err(QrInfoError::Refused("Cannot find quorum snapshot".into()));
    assert_eq!(serve.qrinfo(&req, version, false), no_snapshot);
    assert_eq!(reader.reads.load(Ordering::SeqCst), 0);
    assert_eq!(serve.qrinfo(&req, ProtocolVersion::new(70235), true), no_snapshot);
    assert_eq!(reader.reads.load(Ordering::SeqCst), 2, "the tip and H diffs");
}

struct FakeQrInfoVSource {
    capture: Mutex<Option<QrInfoCapture>>,
    calls: AtomicUsize,
    caller: std::thread::ThreadId,
}

impl QrInfoVSource for FakeQrInfoVSource {
    fn capture(
        &self,
        _: &OnV<'_>,
        _: &ChainQuery<'_>,
        req: &GetQrInfo,
        use_legacy_construction: bool,
    ) -> QrInfoCapture {
        assert_ne!(std::thread::current().id(), self.caller, "on V's thread");
        assert!(use_legacy_construction);
        assert_eq!(req.base_block_hashes().len(), 3);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.capture.lock().unwrap().take().unwrap()
    }
}

/// One V turn per request, the reads after it, and the reply at the peer's version.
#[test]
fn node_qrinfo_serve_captures_in_one_v_turn() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = amb::node(dir.path(), &["-connect=0", "-dnsseed=0"]);
    node.stop_net();
    let v = node.chain().unwrap().handle().clone();
    let w = World::new();
    let req = standard(&w, true);
    let source = Arc::new(FakeQrInfoVSource {
        capture: Mutex::new(Some(captured(&w, &req, true))),
        calls: AtomicUsize::new(0),
        caller: std::thread::current().id(),
    });
    let reader = Arc::new(FakeReader::default());
    let serve =
        NodeQrInfoServe::with_sources(v, Arc::clone(&source) as _, Arc::clone(&reader) as _);
    let reply = serve.qrinfo(&req, ProtocolVersion::new(70230), true);
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    assert_eq!(reply, Ok(Some(reference_bytes(&w, &req, true, 70230))));
    assert_eq!(reader.calls.lock().unwrap().len(), 2 + 4);
}

/// With V gone the request is dropped silently: no answer and no made-up refusal.
#[test]
fn node_qrinfo_serve_drops_the_request_when_v_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = amb::node(dir.path(), &["-connect=0", "-dnsseed=0"]);
    node.stop_net();
    let v = node.chain().unwrap().handle().clone();
    let w = World::new();
    let req = standard(&w, true);
    let source = Arc::new(FakeQrInfoVSource {
        capture: Mutex::new(None),
        calls: AtomicUsize::new(0),
        caller: std::thread::current().id(),
    });
    let serve = NodeQrInfoServe::with_sources(
        v.clone(),
        Arc::clone(&source) as _,
        Arc::new(FakeReader::default()),
    );
    v.shutdown();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while v.query(|_| ()).recv().is_ok() {
        assert!(std::time::Instant::now() < deadline, "V stops");
        std::thread::yield_now();
    }
    assert_eq!(serve.qrinfo(&req, ProtocolVersion::new(70230), true), Ok(None));
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
}
