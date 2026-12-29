use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use dash_consensus::merkle::compute_merkle_root;
use dash_consensus::primitives::{
    Block, BlockHash, BlockHeader, Header, MerkleRoot, OutPoint, P2pCommitment, Transaction, Tx,
    TxHash, TxIn, TxOut, TxRef, TxType, commitment_hash, header_bytes, write_commitment,
    write_varint,
};
use dash_consensus::{BlockId, ChainAncestry, HeaderCtx};
use dash_num::{Arith256, CompactTarget};
use dash_params::{BuriedDeployment, ChainSetup, LlmqType, Network};
use dash_primitives::QuorumHash;
use dash_types::Numeric as _;

use crate::bls::bls_ctx_after;
use crate::cbtx::CBTX_VERSION_CLSIG_AND_BALANCE;
use crate::cbtx::historical::{
    Carrier, CarrierEntry, CarrierSource, HistoricalClError, load_carrier,
};
use crate::llmq::{
    CompleteChain, LlmqCtx, LlmqError, MemberError, MinedCommitment, MinedCommitmentReader,
    MinedFamily, MinedIndexEntry, QuorumMaterializer, SIGN_HEIGHT_OFFSET, ScanCache, ScanEntry,
    scan_quorums_from,
};
use crate::sml::SmlEntry;

use super::build_tests::{
    TestDeployments, TestErr, assert_proof_err, make_commitment, network_params,
};
use super::memo::memo_key;
use super::parse::parse_commitment_with;
use super::parse_tests::sign_test_cert_bytes;
use super::{
    ChainLockTarget, MAX_PROOF_HEADERS, ProofBuildError, ProofError, ProofHeader, ProofMemos,
    ProofMerklePath, ProofProjection, ProofSource, ProofState, QuorumProofBuilder,
    QuorumProofChain, parse_transaction,
};

struct SynthChain {
    first_height: u32,
    main: Vec<HeaderCtx>,
    forks: BTreeMap<BlockId, (HeaderCtx, BlockId)>,
}

impl SynthChain {
    fn new(first_height: u32) -> Self {
        Self {
            first_height,
            main: Vec::new(),
            forks: BTreeMap::new(),
        }
    }

    fn push_main(&mut self, block: &Block, height: u32) -> BlockId {
        assert_eq!(self.first_height + self.main.len() as u32, height);
        let id = BlockId(height);
        let raw = block.header().raw();
        let hash = BlockHash::from_lendian(ProofHeader(header_bytes(raw)).hash());
        self.main.push(HeaderCtx {
            height,
            hash,
            time: raw.time(),
            bits: CompactTarget::new(raw.bits()),
            version: raw.version(),
            mtp: i64::from(raw.time()),
            chain_work: Arith256::ZERO,
        });
        id
    }

    fn add_fork(&mut self, id: BlockId, parent: BlockId, height: u32, hash: BlockHash) {
        self.forks.insert(
            id,
            (
                HeaderCtx {
                    height,
                    hash,
                    time: 1_700_000_000 + height,
                    bits: CompactTarget::new(0x207f_ffff),
                    version: 1,
                    mtp: 1_700_000_000 + i64::from(height),
                    chain_work: Arith256::ZERO,
                },
                parent,
            ),
        );
    }

    fn at(&self, height: u32) -> BlockId {
        assert!(height >= self.first_height);
        assert!((height - self.first_height) < self.main.len() as u32);
        BlockId(height)
    }

    fn tip(&self) -> BlockId {
        BlockId(self.first_height + self.main.len() as u32 - 1)
    }
}

impl ChainAncestry for SynthChain {
    fn header(&self, id: BlockId) -> HeaderCtx {
        if let Some((hdr, _)) = self.forks.get(&id) {
            return *hdr;
        }
        self.main[(id.0 - self.first_height) as usize]
    }

    fn ancestor(&self, mut id: BlockId, height: u32) -> Option<BlockId> {
        while let Some((hdr, parent)) = self.forks.get(&id) {
            if hdr.height == height {
                return Some(id);
            }
            if hdr.height < height {
                return None;
            }
            id = *parent;
        }
        if height < self.first_height || height > id.0 {
            return None;
        }
        Some(BlockId(height))
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        if let Some((_, parent)) = self.forks.get(&id) {
            return Some(*parent);
        }
        id.0.checked_sub(1).filter(|&h| h >= self.first_height).map(BlockId)
    }
}

struct SynthMined<'a> {
    chain: &'a SynthChain,
    rows: Vec<(LlmqType, u32, u32)>,
    commitments: BTreeMap<(u8, [u8; 32]), MinedCommitment>,
}

impl<'a> SynthMined<'a> {
    fn new(chain: &'a SynthChain) -> Self {
        Self {
            chain,
            rows: Vec::new(),
            commitments: BTreeMap::new(),
        }
    }

    fn add(&mut self, ty: LlmqType, base_h: u32, mined_h: u32, qc: P2pCommitment) {
        self.rows.push((ty, mined_h, base_h));
        let base_hash = *self.chain.header(self.chain.at(base_h)).hash.as_bytes();
        let mined_hash = self.chain.header(self.chain.at(mined_h)).hash;
        self.commitments.insert((ty.to_base(), base_hash), (Arc::new(qc), mined_hash));
    }

    fn remove(&mut self, ty: LlmqType, quorum_hash: &QuorumHash, mined_h: u32) {
        self.commitments.remove(&(ty.to_base(), *quorum_hash.as_bytes()));
        self.rows.retain(|&(t, mh, _)| !(t == ty && mh == mined_h));
    }
}

impl MinedCommitmentReader for SynthMined<'_> {
    type Error = TestErr;

    fn chain(&self) -> &dyn ChainAncestry {
        self.chain
    }

    fn mined_commitment(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        _at: BlockId,
    ) -> Result<Option<MinedCommitment>, TestErr> {
        Ok(self.commitments.get(&(llmq_type.to_base(), *quorum_hash.as_bytes())).cloned())
    }

    fn mined_index(
        &self,
        llmq_type: LlmqType,
        family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, TestErr> {
        if family != MinedFamily::NonRotated {
            return Ok(Vec::new());
        }
        let cap = max_mined_height.min(self.chain.header(chain_end).height);
        let mut rows: Vec<MinedIndexEntry> = self
            .rows
            .iter()
            .filter(|&&(t, mh, _)| t == llmq_type && (1..=cap).contains(&mh))
            .map(|&(_, mined_height, base_height)| MinedIndexEntry {
                mined_height,
                base_height,
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.mined_height));
        rows.truncate(limit);
        Ok(rows)
    }
}

#[derive(Default)]
struct SynthSource {
    blocks: BTreeMap<BlockId, Arc<Block>>,
    headers: BTreeMap<BlockId, ProofHeader>,
    by_hash: BTreeMap<[u8; 32], BlockId>,
}

impl SynthSource {
    fn insert(&mut self, id: BlockId, hash: BlockHash, block: Arc<Block>) {
        self.headers.insert(id, ProofHeader(header_bytes(block.header().raw())));
        self.by_hash.insert(*hash.as_bytes(), id);
        self.blocks.insert(id, block);
    }
}

impl ProofSource for SynthSource {
    type Error = TestErr;

    fn read_block(&self, id: BlockId) -> Result<Option<Arc<Block>>, TestErr> {
        Ok(self.blocks.get(&id).cloned())
    }

    fn masternode_list(&self, _id: BlockId) -> Result<Vec<SmlEntry>, TestErr> {
        Ok(Vec::new())
    }

    fn active_contains(&self, _id: BlockId) -> Result<bool, TestErr> {
        Ok(true)
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, TestErr> {
        Ok(self.by_hash.get(hash.as_bytes()).copied())
    }

    fn header(&self, id: BlockId) -> Result<ProofHeader, TestErr> {
        Ok(*self.headers.get(&id).expect("header"))
    }

    fn interrupted(&self) -> bool {
        false
    }
}

struct BlockCarrierSource<'a> {
    chain: &'a SynthChain,
    source: &'a SynthSource,
    tip: BlockId,
}

impl CarrierSource for BlockCarrierSource<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        let h = u32::try_from(height).ok()?;
        let id = self.chain.ancestor(self.tip, h)?;
        Some(Carrier {
            height,
            hash: self.chain.header(id).hash,
            id,
        })
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        load_carrier(self.source.blocks.get(&carrier.id).map(Arc::as_ref), carrier.height)
    }

    fn interrupted(&self) -> bool {
        false
    }
}

#[derive(Default)]
struct CarrierLog {
    ancestors: Vec<i32>,
    loads: Vec<i32>,
}

struct CountingCarrierSource<'a> {
    inner: BlockCarrierSource<'a>,
    log: Rc<RefCell<CarrierLog>>,
    max_calls: usize,
}

impl<'a> CountingCarrierSource<'a> {
    fn new(inner: BlockCarrierSource<'a>, max_calls: usize) -> (Self, Rc<RefCell<CarrierLog>>) {
        let log = Rc::new(RefCell::new(CarrierLog::default()));
        (
            Self {
                inner,
                log: Rc::clone(&log),
                max_calls,
            },
            log,
        )
    }
}

impl CarrierSource for CountingCarrierSource<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        let mut log = self.log.borrow_mut();
        log.ancestors.push(height);
        assert!(
            log.ancestors.len() <= self.max_calls,
            "carrier source exceeded call limit ({})",
            self.max_calls
        );
        self.inner.ancestor(height)
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        let mut log = self.log.borrow_mut();
        log.loads.push(carrier.height);
        assert!(
            log.loads.len() <= self.max_calls,
            "carrier source exceeded load limit ({})",
            self.max_calls
        );
        self.inner.load(carrier)
    }

    fn interrupted(&self) -> bool {
        self.inner.interrupted()
    }
}

fn cbtx_with_cl(
    height: u32,
    quorum_root: [u8; 32],
    diff: u64,
    sig: [u8; 96],
    extra_outputs: usize,
) -> TxRef {
    let mut payload = Vec::new();
    payload.extend_from_slice(&CBTX_VERSION_CLSIG_AND_BALANCE.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&quorum_root);
    write_varint(diff, &mut payload);
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(&0i64.to_le_bytes());
    let mut script_sig = vec![0x04];
    script_sig.extend_from_slice(&height.to_le_bytes());
    script_sig.push(0x00);
    let input = TxIn::new(
        OutPoint::new(TxHash::from_lendian([0; 32]), u32::MAX),
        script_sig.into(),
        u32::MAX,
    );
    let mut vout = vec![TxOut::from_duffs(0, vec![0x51].into())];
    if extra_outputs > 0 {
        vout.resize(extra_outputs, TxOut::from_duffs(0, vec![0x51].into()));
    }
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::CoinbaseCommitment,
        vec![input],
        vout,
        0,
        payload,
    )))
}

fn commitment_tx(
    version: i16,
    lock_time: u32,
    vin: Vec<TxIn>,
    vout: Vec<TxOut>,
    height: u32,
    qc: &P2pCommitment,
) -> TxRef {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    write_commitment(qc, &mut payload);
    Arc::new(Tx::new(Transaction::new(
        version,
        TxType::QuorumCommitment,
        vin,
        vout,
        lock_time,
        payload,
    )))
}

fn build_synth_block(prev_hash: BlockHash, height: u32, txs: Vec<TxRef>) -> Arc<Block> {
    let leaves: Vec<[u8; 32]> = txs.iter().map(|tx| *tx.txid().as_bytes()).collect();
    let (root, _) = compute_merkle_root(leaves);
    let raw = BlockHeader::new(
        1,
        prev_hash,
        MerkleRoot::from_lendian(root),
        1_700_000_000 + height,
        0x207f_ffff,
        height,
    );
    Arc::new(Block::new(Header::new(raw), txs))
}

struct BuiltFixture {
    params: ChainSetup,
    chain: SynthChain,
    records: Vec<(u32, u32, u8, P2pCommitment)>,
    source: SynthSource,
    checkpoint_height: u32,
    handoff_height: u32,
    v20_height: i32,
}

// Builds Core's QuorumProofGenerationSetup history (testnet params with signingActiveQuorumCount=1).
fn build_generation_fixture(mine_nonstandard_handoff: bool, extra_handoffs: u32) -> BuiltFixture {
    build_branch_fixture(mine_nonstandard_handoff, extra_handoffs, None)
}

// The same history, with other blocks above `fork_height`.
fn build_branch_fixture(
    mine_nonstandard_handoff: bool,
    extra_handoffs: u32,
    fork_height: Option<u32>,
) -> BuiltFixture {
    let mut params = network_params(Network::Testnet3);
    let kind = params.consensus.llmq_type_chain_locks;
    params.consensus.llmq_mut(kind).expect("chainlock llmq").signing_active_quorum_count = 1;
    let llmq = *params.consensus.llmq(kind).expect("chainlock llmq");
    let v20 = params.consensus.deployment_height(BuriedDeployment::V20).to_u32();
    let dkg = u32::from(llmq.dkg_interval);
    let win_start = u32::from(llmq.dkg_mining_window_start);
    let checkpoint_height = ((v20 + 2 * dkg) / dkg) * dkg + win_start;
    let mut first_height = checkpoint_height;
    for (_, qp) in params.consensus.llmq_params() {
        let interval = u32::from(qp.dkg_interval);
        first_height = first_height.min(checkpoint_height - 2 * interval);
    }
    let handoff_height = checkpoint_height + dkg;
    let last_mined = if extra_handoffs > 0 {
        checkpoint_height + extra_handoffs * dkg
    } else if mine_nonstandard_handoff {
        handoff_height
    } else {
        checkpoint_height
    };
    let last_height = last_mined + SIGN_HEIGHT_OFFSET + 1;

    let mut chain = SynthChain::new(first_height);
    let mut source = SynthSource::default();
    let mut mined_records: Vec<(u32, u32, u8, P2pCommitment)> = Vec::new();
    let mut prev_hash = BlockHash::from_lendian([0u8; 32]);

    for height in first_height..=last_height {
        let mut txs = Vec::new();
        let mut sig = [0u8; 96];
        if height > checkpoint_height + 1 {
            // Select the active commitment at height - 1 - SIGN_HEIGHT_OFFSET (signingActiveQuorumCount=1 => newest mined at or before that height).
            let sign_at = height - 1 - SIGN_HEIGHT_OFFSET;
            let (_, _, seed, signer_qc) = mined_records
                .iter()
                .rev()
                .find(|(_, mh, _, _)| *mh <= sign_at)
                .expect("active signer");
            let prev_id = chain.at(height - 1);
            let prev_hdr = source.header(prev_id).expect("prev header");
            let ikm = [*seed; 32];
            sig = sign_test_cert_bytes(&ikm, height - 1, prev_hdr, kind, &signer_qc.quorum_hash());
        }

        let is_extra_mining = extra_handoffs > 0
            && height > checkpoint_height
            && (height - checkpoint_height).is_multiple_of(dkg)
            && (height - checkpoint_height) / dkg <= extra_handoffs;
        let mining = height == checkpoint_height - dkg
            || height == checkpoint_height
            || (mine_nonstandard_handoff && height == handoff_height)
            || is_extra_mining;

        let mut quorum_root =
            mined_records.last().map(|(_, _, _, qc)| commitment_hash(qc)).unwrap_or([0u8; 32]);

        let mut mined_txs = Vec::new();
        if mining {
            let seed = (mined_records.len() as u8) + 1;
            let base_h = height - win_start;
            let base_hash = chain.header(chain.at(base_h)).hash;
            let qc = make_commitment(&params, kind, base_hash, None, seed);
            quorum_root = commitment_hash(&qc);
            if mine_nonstandard_handoff && height == handoff_height {
                // Decoy 0: same quorum_hash under another type.
                let decoy0 = make_commitment(&params, LlmqType::Llmq400_60, base_hash, None, seed);
                mined_txs.push(commitment_tx(3, 0, vec![], vec![], height, &decoy0));
                // Decoy 1: another quorum_hash under the same type.
                let mut one = [0u8; 32];
                one[0] = 1;
                let decoy1 =
                    make_commitment(&params, kind, BlockHash::from_lendian(one), None, seed);
                mined_txs.push(commitment_tx(3, 0, vec![], vec![], height, &decoy1));
                let nonstd_in =
                    TxIn::new(OutPoint::new(TxHash::from_lendian(one), 0), vec![].into(), u32::MAX);
                let nonstd_out = TxOut::from_duffs(0, vec![0x51].into());
                mined_txs.push(commitment_tx(4, 1, vec![nonstd_in], vec![nonstd_out], height, &qc));
            } else {
                mined_txs.push(commitment_tx(3, 0, vec![], vec![], height, &qc));
            }
            mined_records.push((base_h, height, seed, qc));
        }

        let extra_outs = if mine_nonstandard_handoff && height > checkpoint_height {
            4097
        } else if fork_height.is_some_and(|fork| height > fork) {
            2
        } else {
            0
        };
        txs.push(cbtx_with_cl(height, quorum_root, 0, sig, extra_outs));
        txs.extend(mined_txs);

        let block = build_synth_block(prev_hash, height, txs);
        let id = chain.push_main(&block, height);
        prev_hash = chain.header(id).hash;
        source.insert(id, prev_hash, block);
    }

    BuiltFixture {
        params,
        chain,
        records: mined_records,
        source,
        checkpoint_height,
        handoff_height,
        v20_height: v20 as i32,
    }
}

fn fill_mined<'a>(
    chain: &'a SynthChain,
    kind: LlmqType,
    records: &[(u32, u32, u8, P2pCommitment)],
) -> SynthMined<'a> {
    let mut mined = SynthMined::new(chain);
    for (base_h, mined_h, _, qc) in records {
        mined.add(kind, *base_h, *mined_h, qc.clone());
    }
    mined
}

fn make_target(
    chain: &SynthChain,
    source: &SynthSource,
    height: u32,
    kind: LlmqType,
    seed: u8,
    signer_qh: &QuorumHash,
) -> ChainLockTarget {
    let id = chain.at(height);
    let hdr = source.header(id).expect("header");
    let sig = sign_test_cert_bytes(&[seed; 32], height, hdr, kind, signer_qh);
    ChainLockTarget {
        height: height as i32,
        block_hash: chain.header(id).hash,
        signature: sig,
    }
}

#[test]
fn build_rejects_checkpoint_target_not_on_chain_all_four_parts() {
    let BuiltFixture {
        params,
        mut chain,
        records,
        source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let fork_id = BlockId(u32::MAX - 1);
    chain.add_fork(fork_id, chain.at(cp_h - 1), cp_h, BlockHash::from_lendian([0xfe; 32]));
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    let valid_h = cp_h + SIGN_HEIGHT_OFFSET;
    let target =
        make_target(&chain, &source, valid_h, kind, records[1].2, &records[1].3.quorum_hash());

    // Part 1: checkpoint is None.
    assert_proof_err(builder.build(&mut reader, None, &target), "checkpoint/target not on chain");

    // Part 2: targetIndex does not exist (negative height and above tip).
    let neg_target = ChainLockTarget {
        height: -1,
        ..target
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &neg_target),
        "checkpoint/target not on chain",
    );
    let above_tip = ChainLockTarget {
        height: chain.header(tip).height as i32 + 1,
        ..target
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &above_tip),
        "checkpoint/target not on chain",
    );

    // Part 3: checkpoint not on tip's branch.
    assert_proof_err(
        builder.build(&mut reader, Some(fork_id), &target),
        "checkpoint/target not on chain",
    );

    // Part 4: checkpoint height >= target height (equal and greater).
    let eq_target = ChainLockTarget {
        height: cp_h as i32,
        block_hash: chain.header(cp).hash,
        signature: [0u8; 96],
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &eq_target),
        "checkpoint/target not on chain",
    );
    let below_cp = ChainLockTarget {
        height: (cp_h - 1) as i32,
        block_hash: chain.header(chain.at(cp_h - 1)).hash,
        signature: [0u8; 96],
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &below_cp),
        "checkpoint/target not on chain",
    );
}

#[test]
fn build_rejects_target_block_mismatch_and_unavailable_signer_and_final_block() {
    let BuiltFixture {
        params,
        chain,
        records,
        mut source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let valid_h = cp_h + SIGN_HEIGHT_OFFSET;
    let target =
        make_target(&chain, &source, valid_h, kind, records[1].2, &records[1].3.quorum_hash());
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    // target ChainLock block mismatch.
    let mined = fill_mined(&chain, kind, &records);
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    let wrong_hash = ChainLockTarget {
        block_hash: BlockHash::from_lendian([0xaa; 32]),
        ..target
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &wrong_hash),
        "target ChainLock block mismatch",
    );

    // target signer unavailable (no mined commitments at target - SIGN_HEIGHT_OFFSET).
    let mut only_cp_mined = SynthMined::new(&chain);
    only_cp_mined.add(kind, records[1].0, records[1].1, records[1].3.clone());
    let early_target =
        make_target(&chain, &source, cp_h + 1, kind, records[1].2, &records[1].3.quorum_hash());
    let builder_no_signer = QuorumProofBuilder::new(ctx, &only_cp_mined, &source, tip);
    let mut reader2 = builder_no_signer.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    assert_proof_err(
        builder_no_signer.build(&mut reader2, Some(cp), &early_target),
        "target signer unavailable",
    );

    // final block unavailable.
    source.blocks.remove(&chain.at(valid_h));
    let builder_no_final = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader3 = builder_no_final.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    assert_proof_err(
        builder_no_final.build(&mut reader3, Some(cp), &target),
        "final block unavailable",
    );
}

#[test]
fn build_rejects_malformed_target_signature() {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let valid_h = cp_h + SIGN_HEIGHT_OFFSET;
    let valid_id = chain.at(valid_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    let malformed = ChainLockTarget {
        height: valid_h as i32,
        block_hash: chain.header(valid_id).hash,
        signature: [0xff; 96],
    };
    assert_eq!(
        builder.build(&mut reader, Some(cp), &malformed),
        Err(ProofBuildError::ChainLock(HistoricalClError::InvalidSignature)),
    );
}

#[test]
fn build_passes_through_route_none_and_checks_verified_state_match() {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );

    // Route returns Ok(None) for retired signer (mined before checkpoint).
    let retired_target =
        make_target(&chain, &source, cp_h + 1, kind, records[0].2, &records[0].3.quorum_hash());
    assert_eq!(builder.build(&mut reader, Some(cp), &retired_target).unwrap(), None);

    // Verify error propagates out of build with its own text (bad target signature).
    let valid_h = cp_h + SIGN_HEIGHT_OFFSET;
    let valid_id = chain.at(valid_h);
    let bad_sig_target = ChainLockTarget {
        height: valid_h as i32,
        block_hash: chain.header(valid_id).hash,
        signature: [0u8; 96],
    };
    assert_proof_err(
        builder.build(&mut reader, Some(cp), &bad_sig_target),
        "final ChainLock signature/height",
    );

    // Constructed proof does not match chain: target header hashes differently from chain index hash,
    // while target_sig signs that alternate header and target_block's coinbase matches its merkle root.
    let mut alt_source = SynthSource {
        blocks: source.blocks.clone(),
        headers: source.headers.clone(),
        by_hash: source.by_hash.clone(),
    };
    let orig_block = alt_source.blocks[&valid_id].clone();
    let alt_hdr_raw = *orig_block.header().raw();
    let alt_hdr_raw = BlockHeader::new(
        alt_hdr_raw.version(),
        chain.header(chain.at(valid_h - 1)).hash,
        alt_hdr_raw.merkle_root(),
        alt_hdr_raw.time(),
        alt_hdr_raw.bits(),
        alt_hdr_raw.nonce().wrapping_add(1),
    );
    let alt_hdr = ProofHeader(header_bytes(&alt_hdr_raw));
    assert!(alt_hdr.hash() != *chain.header(valid_id).hash.as_bytes());
    let alt_block = Arc::new(Block::new(Header::new(alt_hdr_raw), orig_block.txs().to_vec()));
    alt_source.headers.insert(valid_id, alt_hdr);
    alt_source.blocks.insert(valid_id, alt_block);
    let sig = sign_test_cert_bytes(
        &[records[1].2; 32],
        valid_h,
        alt_hdr,
        kind,
        &records[1].3.quorum_hash(),
    );
    let mismatch_target = ChainLockTarget {
        height: valid_h as i32,
        block_hash: chain.header(valid_id).hash,
        signature: sig,
    };
    let alt_builder = QuorumProofBuilder::new(ctx, &mined, &alt_source, tip);
    let mut reader2 = alt_builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &alt_source,
            tip,
        },
    );
    assert_proof_err(
        alt_builder.build(&mut reader2, Some(cp), &mismatch_target),
        "constructed proof does not match chain",
    );
}

#[test]
fn build_multi_hop_proof_verifies_in_seed_to_target_order() {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 2);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );

    let target_h = chain.header(tip).height - 1;
    let last_rec = records.last().expect("last record");
    let target =
        make_target(&chain, &source, target_h, kind, last_rec.2, &last_rec.3.quorum_hash());
    let proof = builder.build(&mut reader, Some(cp), &target).unwrap().expect("proof built");
    assert_eq!(proof.links.len(), 2);
    assert!(proof.links[0].certificate.height < proof.links[1].certificate.height);
    assert!(proof.links[1].certificate.height < proof.target.height);

    let anchor = builder.state_at(Some(cp)).unwrap();
    let expected = builder.state_at(Some(chain.at(target_h))).unwrap();
    let verified = proof.verify(&anchor).expect("proof verifies");
    assert_eq!(verified, expected);
    assert!(verified.block_hash == *chain.header(chain.at(target_h)).hash.as_bytes());
    let encoded = proof.encode().expect("encode");
    assert_eq!(QuorumProofChain::decode(&encoded).expect("decode"), proof);
}

/// [`SynthSource`] and its carriers over `memos`, listing what reaches the chain's data.
struct LoggedSource<'a> {
    source: &'a SynthSource,
    blocks: RefCell<Vec<BlockId>>,
    selections: Cell<usize>,
    /// How many times a block is on the active chain before it leaves it.
    active_for: usize,
}

impl ProofSource for LoggedSource<'_> {
    type Error = TestErr;

    fn read_block(&self, id: BlockId) -> Result<Option<Arc<Block>>, TestErr> {
        self.blocks.borrow_mut().push(id);
        self.source.read_block(id)
    }

    fn masternode_list(&self, id: BlockId) -> Result<Vec<SmlEntry>, TestErr> {
        self.source.masternode_list(id)
    }

    fn active_contains(&self, id: BlockId) -> Result<bool, TestErr> {
        self.selections.set(self.selections.get() + 1);
        Ok(self.selections.get() <= self.active_for && self.source.active_contains(id)?)
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, TestErr> {
        self.source.lookup(hash)
    }

    fn header(&self, id: BlockId) -> Result<ProofHeader, TestErr> {
        self.source.header(id)
    }

    fn interrupted(&self) -> bool {
        false
    }
}

struct MemoCarriers<'a> {
    inner: BlockCarrierSource<'a>,
    memos: Option<&'a ProofMemos>,
    loads: &'a Cell<usize>,
}

impl CarrierSource for MemoCarriers<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        self.inner.ancestor(height)
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        let mut load = || {
            self.loads.set(self.loads.get() + 1);
            self.inner.load(carrier)
        };
        match self.memos {
            Some(memos) => memos.carrier(&carrier.hash, load),
            None => load(),
        }
    }

    fn interrupted(&self) -> bool {
        false
    }
}

struct Proved {
    proof: QuorumProofChain,
    anchor: ProofState,
    target: BlockId,
    blocks: Vec<BlockId>,
    selections: usize,
    loads: usize,
}

/// The proof from the fixture's checkpoint to the block below its tip.
fn prove(fixture: &BuiltFixture, memos: Option<&ProofMemos>) -> Proved {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        ..
    } = fixture;
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let mined = fill_mined(chain, kind, records);
    let view = CompleteChain::<TestErr>::new(chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let logged = LoggedSource {
        source,
        blocks: RefCell::default(),
        selections: Cell::default(),
        active_for: usize::MAX,
    };
    let mut builder = QuorumProofBuilder::new(ctx, &mined, &logged, tip);
    if let Some(memos) = memos {
        builder = builder.with_memos(memos);
    }
    let loads = Cell::new(0);
    let carriers = MemoCarriers {
        inner: BlockCarrierSource {
            chain,
            source,
            tip,
        },
        memos,
        loads: &loads,
    };
    let mut reader = builder.chainlock_reader(fixture.v20_height, carriers);
    let checkpoint = Some(chain.at(fixture.checkpoint_height));
    let height = chain.header(tip).height - 1;
    let (_, _, seed, signer) = records.last().expect("last record");
    let target = make_target(chain, source, height, kind, *seed, &signer.quorum_hash());
    let proof = builder.build(&mut reader, checkpoint, &target).unwrap().expect("proof built");
    let anchor = builder.state_at(checkpoint).unwrap();
    builder.masternode_leaves_at(checkpoint).unwrap();
    Proved {
        proof,
        anchor,
        target: chain.at(height),
        blocks: logged.blocks.take(),
        selections: logged.selections.get(),
        loads: loads.get(),
    }
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:732-742, the final block is read for every proof
#[test]
fn a_repeated_proof_reads_only_its_final_block() {
    let fixture = build_generation_fixture(false, 2);
    let memos = ProofMemos::default();
    let plain = prove(&fixture, None);
    let first = prove(&fixture, Some(&memos));
    assert_eq!(first.proof, plain.proof);
    assert_eq!(first.proof.links.len(), 2);
    assert!(first.loads > 0 && first.selections > 0 && first.blocks.len() > 1);
    let inserts = memos.inserts();
    assert!(inserts.iter().all(|n| *n > 0), "{inserts:?}");

    let again = prove(&fixture, Some(&memos));
    assert_eq!(again.proof, plain.proof);
    assert_eq!(again.anchor, plain.anchor);
    assert_eq!(again.blocks, [again.target]);
    assert_eq!((again.loads, again.selections), (0, 0));
    assert_eq!(memos.inserts(), inserts, "every table answered");
}

/// `ask` of a builder at the fixture's tip, over `mined` and `source`.
fn with_builder<R>(
    fixture: &BuiltFixture,
    mined: &SynthMined<'_>,
    source: &dyn ProofSource<Error = TestErr>,
    memos: &ProofMemos,
    ask: impl FnOnce(&QuorumProofBuilder<'_, TestErr>) -> R,
) -> R {
    let tip = fixture.chain.tip();
    let view = CompleteChain::<TestErr>::new(&fixture.chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&fixture.params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    ask(&QuorumProofBuilder::new(ctx, mined, source, tip).with_memos(memos))
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:614-618
#[test]
fn a_mining_block_off_the_branch_is_not_used() {
    let mut fixture = build_generation_fixture(false, 2);
    let kind = fixture.params.consensus.llmq_type_chain_locks;
    let (_, height, _, qc) = fixture.records.last().expect("last record").clone();
    let (fork, fork_hash) = (BlockId(u32::MAX - 3), BlockHash::from_lendian([0xfd; 32]));
    fixture.chain.add_fork(fork, fixture.chain.at(height - 1), height, fork_hash);
    fixture.source.by_hash.insert(*fork_hash.as_bytes(), fork);
    let mined = fill_mined(&fixture.chain, kind, &fixture.records);
    let memos = ProofMemos::default();
    let key = memo_key(&[&[kind.to_base()], qc.quorum_hash().as_bytes()]);
    memos.mined_in.insert(key, fork_hash);
    let block = with_builder(&fixture, &mined, &fixture.source, &memos, |b| {
        b.mined_commitment_block(kind, &qc.quorum_hash()).unwrap()
    });
    let main = fixture.chain.at(height);
    assert_eq!(block, Some(main));
    assert_eq!(memos.mined_in.get(&key), Some(fixture.chain.header(main).hash));
}

// Core: v24.0.7 src/llmq/quorumproofs.cpp:571-598
#[test]
fn a_signer_is_kept_for_its_start_block_only() {
    let old = build_generation_fixture(false, 2);
    let &(base, mined, ..) = old.records.last().expect("last record");
    let new = build_branch_fixture(false, 2, Some(base + (mined - base) / 2));
    let kind = old.params.consensus.llmq_type_chain_locks;
    let height = (mined + SIGN_HEIGHT_OFFSET) as i32;
    let memos = ProofMemos::default();
    let signer = |fixture: &BuiltFixture, mined: &SynthMined<'_>| {
        with_builder(fixture, mined, &fixture.source, &memos, |b| {
            b.chainlock_signing_commitment(height).unwrap()
        })
    };
    let expected = old.records.last().map(|r| r.3.clone());
    assert_eq!(signer(&old, &fill_mined(&old.chain, kind, &old.records)), expected);
    assert_eq!(signer(&old, &SynthMined::new(&old.chain)), expected, "the kept one");
    assert_eq!(signer(&new, &SynthMined::new(&new.chain)), None, "another start block");
}

// Core selects under one `cs_main` (v24.0.7 src/llmq/quorumproofs.cpp:583-590).
#[test]
fn a_signer_chosen_while_the_chain_moved_is_refused() {
    let fixture = build_generation_fixture(false, 2);
    let kind = fixture.params.consensus.llmq_type_chain_locks;
    let mined = fill_mined(&fixture.chain, kind, &fixture.records);
    let height = (fixture.records.last().expect("last record").1 + SIGN_HEIGHT_OFFSET) as i32;
    let memos = ProofMemos::default();
    for active_for in 0..2 {
        let source = LoggedSource {
            source: &fixture.source,
            blocks: RefCell::default(),
            selections: Cell::default(),
            active_for,
        };
        let signer = with_builder(&fixture, &mined, &source, &memos, |b| {
            b.chainlock_signing_commitment(height)
        });
        assert_proof_err(signer, "proof chain changed during construction");
        assert_eq!(source.selections.get(), active_for + 1);
    }
    assert_eq!((memos.signers.len(), memos.signer_commitments.len()), (0, 0));
}

#[test]
fn a_kept_commitment_or_signature_counts_for_its_own_type_and_key_only() {
    let fixture = build_generation_fixture(false, 2);
    let kind = fixture.params.consensus.llmq_type_chain_locks;
    let (base, _, _, signer) = fixture.records.last().expect("last record");
    let memos = ProofMemos::default();
    let proof = prove(&fixture, Some(&memos)).proof;

    let mut bytes = Vec::new();
    write_commitment(signer, &mut bytes);
    assert_eq!(parse_commitment_with(&bytes, kind, Some(&memos)).as_ref(), Ok(signer));
    for memos in [None, Some(&memos)] {
        let other = parse_commitment_with(&bytes, LlmqType::Llmq400_60, memos);
        assert_eq!(other, Err(ProofError("unexpected quorum type")));
    }

    let quorum = fixture.chain.header(fixture.chain.at(*base)).hash;
    let other_key = make_commitment(&fixture.params, kind, quorum, None, 77);
    assert_eq!(other_key.quorum_hash(), signer.quorum_hash());
    assert!(proof.target.verify_with(signer, 0, kind, Some(&memos)));
    assert!(!proof.target.verify_with(&other_key, 0, kind, Some(&memos)));
}

// The second handoff's quorum is mined on both branches, in different blocks, and the target is
// above the fork: nothing of the old branch may enter the new branch's proof.
// Core: v24.0.7 src/llmq/quorumproofs.cpp:606-625
#[test]
fn a_proof_after_a_reorg_is_the_new_branchs() {
    let old = build_generation_fixture(false, 2);
    let &(base, mined, ..) = old.records.last().expect("last record");
    let new = build_branch_fixture(false, 2, Some(base + (mined - base) / 2));
    assert_eq!(old.records.last(), new.records.last(), "one quorum, mined at one height");
    let hash = |f: &BuiltFixture, height| f.chain.header(f.chain.at(height)).hash;
    assert_eq!(hash(&old, base), hash(&new, base));
    assert_ne!(hash(&old, mined), hash(&new, mined));
    let (plain_old, plain_new) = (prove(&old, None), prove(&new, None));
    assert_ne!(plain_old.proof, plain_new.proof);
    assert_ne!(plain_old.proof.links[1].mining.path, ProofMerklePath::default());

    let memos = ProofMemos::default();
    assert_eq!(prove(&old, Some(&memos)).proof, plain_old.proof);
    for (fixture, plain) in [(&new, &plain_new), (&old, &plain_old), (&new, &plain_new)] {
        let proved = prove(fixture, Some(&memos));
        assert_eq!(proved.proof, plain.proof);
        assert_eq!(
            proved.proof.verify_with(&proved.anchor, Some(&memos)),
            proved.proof.verify(&proved.anchor)
        );
    }
}

type Change = fn(&mut QuorumProofChain);

#[test]
fn a_changed_proof_fails_with_the_memos_as_without() {
    let fixture = build_generation_fixture(false, 2);
    let memos = ProofMemos::default();
    let Proved {
        proof,
        anchor,
        ..
    } = prove(&fixture, Some(&memos));
    let good = proof.verify(&anchor);
    assert!(good.is_ok());
    let changes: [(&str, Change); 8] = [
        ("target header", |p| p.target.header.0[70] ^= 1),
        ("target height", |p| p.target.height += 1),
        ("target signature", |p| p.target.signature = p.links[0].certificate.signature.clone()),
        ("link signature", |p| {
            p.links[1].certificate.signature = p.links[0].certificate.signature.clone();
        }),
        ("links swapped", |p| p.links.swap(0, 1)),
        ("mining transaction", |p| p.links[0].mining = p.links[1].mining.clone()),
        ("coinbase", |p| *p.coinbase.transaction.last_mut().expect("bytes") ^= 1),
        ("seed", |p| p.seed[50] ^= 1),
    ];
    for (what, change) in changes {
        let mut bad = proof.clone();
        change(&mut bad);
        let plain = bad.verify(&anchor);
        assert!(plain.is_err(), "{what}");
        for _ in 0..2 {
            assert_eq!(bad.verify_with(&anchor, Some(&memos)), plain, "{what}");
        }
        assert_eq!(proof.verify_with(&anchor, Some(&memos)), good, "after {what}");
    }
}

#[test]
fn generate_budget_errors_minimum_zero_and_retry_and_best_fallback_matrix() {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let tip_h = chain.header(tip).height;
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Site 1: start > tip_height -> "No archived certificate within search budget".
    let mut r = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    assert_proof_err(
        builder.generate(&mut r, tip, 0, None),
        "No archived certificate within search budget",
    );
    assert_proof_err(
        builder.generate(&mut r, cp, tip_h as i32 + 1, None),
        "No archived certificate within search budget",
    );

    // minimum == 0 reads tip once, zero find calls, succeeds with carrier == tip and target == tip - 1.
    let (counting0, log0) = CountingCarrierSource::new(
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
        8,
    );
    let mut r_min0 = builder.chainlock_reader(v20, counting0);
    let gen0 = builder.generate(&mut r_min0, cp, 0, None).expect("minimum 0 succeeds");
    assert_eq!(gen0.target, chain.at(tip_h - 1));
    assert_eq!(gen0.target_guard, tip);
    assert_eq!(log0.borrow().loads, vec![tip_h as i32]);
    assert_eq!(log0.borrow().ancestors, vec![tip_h as i32, (tip_h - 1) as i32]);

    // minimum > checkpoint retries past retired signer at cp_h + 1 and succeeds at cp_h + SIGN_HEIGHT_OFFSET.
    let gen_min = builder.generate(&mut r, cp, (cp_h + 1) as i32, None).expect("retry succeeds");
    assert_eq!(gen_min.target, chain.at(cp_h + SIGN_HEIGHT_OFFSET));
    assert_eq!(gen_min.target_guard, chain.at(cp_h + SIGN_HEIGHT_OFFSET + 1));

    // minimum == 0 stops after one pass on build() == Ok(None) -> "No bridge to snapshot within search budget".
    let early_tip = chain.at(cp_h + 2);
    let early_builder = QuorumProofBuilder::new(ctx, &mined, &source, early_tip);
    let (counting_early, log_early) = CountingCarrierSource::new(
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip: early_tip,
        },
        8,
    );
    let mut r_early = early_builder.chainlock_reader(v20, counting_early);
    assert_proof_err(
        early_builder.generate(&mut r_early, cp, 0, None),
        "No bridge to snapshot within search budget",
    );
    assert_eq!(log_early.borrow().loads, vec![(cp_h + 2) as i32]);
    assert_eq!(log_early.borrow().ancestors, vec![(cp_h + 2) as i32, (cp_h + 1) as i32]);

    // Site 2: archived carrier embeds a ChainLock at or below checkpoint -> rejected.
    let mut r_cp_check = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    assert_proof_err(
        builder.generate(&mut r_cp_check, chain.at(tip_h - 1), 0, None),
        "No archived certificate within search budget",
    );

    // Set v20 above tip_h so reader.read / reader.find returns Ok(None), exercising site 2 and best-ChainLock fallback cases.
    let v20_above = tip_h as i32 + 100;
    let mut r_none = builder.chainlock_reader(
        v20_above,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );

    // Site 2: no carrier and no best -> "No archived certificate within search budget".
    assert_proof_err(
        builder.generate(&mut r_none, cp, 0, None),
        "No archived certificate within search budget",
    );
    assert_proof_err(
        builder.generate(&mut r_none, cp, (cp_h + 1) as i32, None),
        "No archived certificate within search budget",
    );

    // Best-ChainLock fallback:
    let best_tip =
        make_target(&chain, &source, tip_h, kind, records[1].2, &records[1].3.quorum_hash());

    // Case 1: minimum == 0 with no archived entry -> uses best, guard == tip.
    let gen_best0 =
        builder.generate(&mut r_none, cp, 0, Some(&best_tip)).expect("best fallback min 0");
    assert_eq!(gen_best0.target, tip);
    assert_eq!(gen_best0.target_guard, tip);

    // Case 2: minimum == 0 with archived entry at tip_h - 1, best at tip_h (> archived) -> best replaces it!
    let mut r_arch = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    let gen_best_newer = builder
        .generate(&mut r_arch, cp, 0, Some(&best_tip))
        .expect("best newer replaces archived");
    assert_eq!(gen_best_newer.target, tip);
    assert_eq!(gen_best_newer.target_guard, tip);

    // Case 3: minimum == 0 with archived entry at tip_h - 1, best at tip_h - 1 (not > current) -> keeps archived!
    let best_same =
        make_target(&chain, &source, tip_h - 1, kind, records[1].2, &records[1].3.quorum_hash());
    let gen_keep_arch = builder
        .generate(&mut r_arch, cp, 0, Some(&best_same))
        .expect("keeps archived when not newer");
    assert_eq!(gen_keep_arch.target, chain.at(tip_h - 1));
    assert_eq!(gen_keep_arch.target_guard, tip);

    // Case 4: minimum > 0 with no archived entry -> uses best within budget.
    let gen_best_min = builder
        .generate(&mut r_none, cp, (cp_h + 1) as i32, Some(&best_tip))
        .expect("best fallback min > 0");
    assert_eq!(gen_best_min.target, tip);
    assert_eq!(gen_best_min.target_guard, tip);

    // Case 5: minimum > 0 when archived entry IS found -> best does NOT replace it even though best is higher.
    let gen_found_no_replace = builder
        .generate(&mut r_arch, cp, (cp_h + SIGN_HEIGHT_OFFSET) as i32, Some(&best_tip))
        .expect("archived entry kept when minimum > 0");
    assert_eq!(gen_found_no_replace.target, chain.at(cp_h + SIGN_HEIGHT_OFFSET));
    assert_eq!(gen_found_no_replace.target_guard, chain.at(cp_h + SIGN_HEIGHT_OFFSET + 1));

    // Case 6: best height has no ancestor (above tip or negative).
    let best_above = ChainLockTarget {
        height: tip_h as i32 + 1,
        ..best_tip
    };
    assert_proof_err(
        builder.generate(&mut r_none, cp, 0, Some(&best_above)),
        "No archived certificate within search budget",
    );
    let best_neg = ChainLockTarget {
        height: -1,
        ..best_tip
    };
    assert_proof_err(
        builder.generate(&mut r_none, cp, 0, Some(&best_neg)),
        "No archived certificate within search budget",
    );

    // Case 7: best block hash mismatch.
    let best_bad_hash = ChainLockTarget {
        block_hash: BlockHash::from_lendian([0x55; 32]),
        ..best_tip
    };
    assert_proof_err(
        builder.generate(&mut r_none, cp, 0, Some(&best_bad_hash)),
        "No archived certificate within search budget",
    );

    // Case 8: best height < next (e.g., best at cp_h + 1, minimum at cp_h + 2; or best <= checkpoint).
    let best_below_next =
        make_target(&chain, &source, cp_h + 1, kind, records[0].2, &records[0].3.quorum_hash());
    assert_proof_err(
        builder.generate(&mut r_none, cp, (cp_h + 2) as i32, Some(&best_below_next)),
        "No archived certificate within search budget",
    );
    let best_at_cp = ChainLockTarget {
        height: cp_h as i32,
        block_hash: chain.header(cp).hash,
        signature: [0u8; 96],
    };
    assert_proof_err(
        builder.generate(&mut r_none, cp, 0, Some(&best_at_cp)),
        "No archived certificate within search budget",
    );

    // Case 9: minimum > 0 and best.height > maximum (tested in generate_rejects_best_above_budget_and_bridge_exhaustion_on_retry).
}

#[test]
fn generate_rejects_best_above_budget_and_bridge_exhaustion_on_retry() {
    let mut params = network_params(Network::Testnet3);
    let kind = params.consensus.llmq_type_chain_locks;
    params.consensus.llmq_mut(kind).expect("llmq").signing_active_quorum_count = 1;
    let llmq = *params.consensus.llmq(kind).expect("llmq");
    let v20 = params.consensus.deployment_height(BuriedDeployment::V20).to_u32();
    let dkg = u32::from(llmq.dkg_interval);
    let win_start = u32::from(llmq.dkg_mining_window_start);
    let cp_h = ((v20 + 2 * dkg) / dkg) * dkg + win_start;
    let mut first_h = cp_h;
    for (_, qp) in params.consensus.llmq_params() {
        first_h = first_h.min(cp_h - 2 * u32::from(qp.dkg_interval));
    }
    let tip_h = cp_h + 1 + MAX_PROOF_HEADERS as u32 + 5;
    let mut chain = SynthChain::new(first_h);
    let mut source = SynthSource::default();
    let mut prev_hash = BlockHash::from_lendian([0u8; 32]);
    let mut mined_records = Vec::new();
    for h in first_h..=tip_h {
        let mut txs = Vec::new();
        let mut qr = mined_records
            .last()
            .map(|(_, _, _, qc): &(u32, u32, u8, P2pCommitment)| commitment_hash(qc))
            .unwrap_or([0u8; 32]);
        if h == cp_h - dkg || h == cp_h {
            let seed = (mined_records.len() as u8) + 1;
            let base_h = h - win_start;
            let qc =
                make_commitment(&params, kind, chain.header(chain.at(base_h)).hash, None, seed);
            qr = commitment_hash(&qc);
            mined_records.push((base_h, h, seed, qc));
        }
        txs.push(cbtx_with_cl(h, qr, 0, [0u8; 96], 0));
        let blk = build_synth_block(prev_hash, h, txs);
        let id = chain.push_main(&blk, h);
        prev_hash = chain.header(id).hash;
        source.insert(id, prev_hash, blk);
    }
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &mined_records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut r_none = builder.chainlock_reader(
        tip_h as i32 + 10,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    // best at tip_h > cp_h + 1 + MAX_PROOF_HEADERS -> rejected when minimum > 0, accepted when minimum == 0.
    let best_tip = make_target(
        &chain,
        &source,
        tip_h,
        kind,
        mined_records[1].2,
        &mined_records[1].3.quorum_hash(),
    );
    assert_proof_err(
        builder.generate(&mut r_none, cp, (cp_h + 1) as i32, Some(&best_tip)),
        "No archived certificate within search budget",
    );
    let gen0 =
        builder.generate(&mut r_none, cp, 0, Some(&best_tip)).expect("min 0 ignores maximum cap");
    assert_eq!(gen0.target, tip);

    // Retry exhaustion when loop exits (next > maximum) after build() returns Ok(None) at maximum ->
    // "No bridge to snapshot within search budget".
    let best_retired = make_target(
        &chain,
        &source,
        cp_h + 1,
        kind,
        mined_records[0].2,
        &mined_records[0].3.quorum_hash(),
    );
    let short_tip = chain.at(cp_h + 1);
    let short_builder = QuorumProofBuilder::new(ctx, &mined, &source, short_tip);
    let mut r_short = short_builder.chainlock_reader(
        tip_h as i32 + 10,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip: short_tip,
        },
    );
    assert_proof_err(
        short_builder.generate(&mut r_short, cp, (cp_h + 1) as i32, Some(&best_retired)),
        "No bridge to snapshot within search budget",
    );
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:286-319
#[test]
fn generation_retries_retired_checkpoint_signer() {
    let BuiltFixture {
        params,
        chain,
        records,
        mut source,
        checkpoint_height: cp_h,
        v20_height: v20,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );

    let first =
        reader.find((cp_h + 1) as i32, chain.header(tip).height as i32).unwrap().expect("first");
    assert_eq!(first.height, (cp_h + 1) as i32);
    let first_target = ChainLockTarget {
        height: first.height,
        block_hash: first.block_hash,
        signature: first.signed(ctx.bls(), None).unwrap(),
    };
    assert!(builder.build(&mut reader, Some(cp), &first_target).unwrap().is_none());

    let generated = builder.generate(&mut reader, cp, (cp_h + 1) as i32, None).expect("generate");
    let encoded = generated.proof.encode().expect("encode");
    let decoded = QuorumProofChain::decode(&encoded).expect("decode");
    let anchor = builder.state_at(Some(cp)).expect("anchor");
    assert_eq!(decoded.verify(&anchor).expect("verify").height, cp_h + SIGN_HEIGHT_OFFSET);
    assert!(decoded.links.is_empty());

    // Exhaustion on shortened tip must not return the unbound target.
    let short_tip = chain.at(cp_h + 2);
    let short_builder = QuorumProofBuilder::new(ctx, &mined, &source, short_tip);
    let mut short_reader = short_builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip: short_tip,
        },
    );
    assert_proof_err(
        short_builder.generate(&mut short_reader, cp, (cp_h + 1) as i32, None),
        "No archived certificate within search budget",
    );
    assert_proof_err(
        short_builder.generate(&mut short_reader, cp, 0, None),
        "No bridge to snapshot within search budget",
    );

    // Missing checkpoint block data is a hard error, not a reason to skip to another target.
    source.blocks.remove(&cp);
    let cold_builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut cold_reader = cold_builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );
    assert_proof_err(
        cold_builder.generate(&mut cold_reader, cp, (cp_h + 1) as i32, None),
        "historical block unavailable",
    );
}

#[derive(Clone)]
struct TestScanned(BlockId, Arc<P2pCommitment>);

impl ScanEntry for TestScanned {
    fn base(&self) -> BlockId {
        self.0
    }
    fn quorum_hash(&self) -> QuorumHash {
        self.1.quorum_hash()
    }
    fn quorum_index(&self) -> i16 {
        self.1.quorum_index().unwrap_or(0)
    }
}

struct TestMat<'a>(&'a SynthChain, &'a SynthMined<'a>, BlockId);

impl QuorumMaterializer for TestMat<'_> {
    type Quorum = TestScanned;
    type Error = TestErr;

    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        _populate_cache: bool,
    ) -> Result<Option<Self::Quorum>, LlmqError<TestErr>> {
        let qh = QuorumHash::from(*self.0.header(base).hash.as_bytes());
        let found = self.1.mined_commitment(llmq_type, &qh, self.2).map_err(MemberError::View)?;
        Ok(found.filter(|(qc, _)| !qc.is_null()).map(|(qc, _)| TestScanned(base, qc)))
    }
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:320-367
#[test]
fn scan_from_stale_fork_block_is_rescanned_once_active() {
    let BuiltFixture {
        params,
        mut chain,
        records,
        checkpoint_height: cp_h,
        ..
    } = build_generation_fixture(false, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    assert_eq!(records.len(), 2);
    let previous = &records[0].3;
    let newest = &records[1].3;
    let main_tip = chain.tip();

    // Competing block at checkpoint_height without newest commitment.
    let fork_id = BlockId(u32::MAX - 2);
    let mut one = [0u8; 32];
    one[0] = 1;
    chain.add_fork(fork_id, chain.at(cp_h - 1), cp_h, BlockHash::from_lendian(one));
    let mut mined = fill_mined(&chain, kind, &records);

    let dep = TestDeployments {
        dip24_active: true,
    };

    // Scanned while the other branch is still active: scan must not populate cache off-branch.
    {
        let view = CompleteChain::<TestErr>::new(&chain);
        let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(main_tip))).unwrap();
        let mut mat = TestMat(&chain, &mined, main_tip);
        let stale =
            scan_quorums_from(&ctx, &mined, kind, main_tip, fork_id, 2, ScanCache::Miss, &mut mat)
                .expect("stale scan");
        assert!(stale.cache_write.is_none());
    }

    // Reorg onto the competing block: newest commitment is no longer mined.
    mined.remove(kind, &newest.quorum_hash(), cp_h);
    let view = CompleteChain::<TestErr>::new(&chain);
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(fork_id))).unwrap();
    let mut mat = TestMat(&chain, &mined, fork_id);
    let cached_scan =
        scan_quorums_from(&ctx, &mined, kind, fork_id, fork_id, 2, ScanCache::Miss, &mut mat)
            .expect("active scan");
    let bypass_scan =
        scan_quorums_from(&ctx, &mined, kind, fork_id, fork_id, 2, ScanCache::Bypass, &mut mat)
            .expect("bypass scan");
    let got_cached: Vec<QuorumHash> = cached_scan.result.iter().map(|q| q.quorum_hash()).collect();
    let got_bypass: Vec<QuorumHash> = bypass_scan.result.iter().map(|q| q.quorum_hash()).collect();
    assert_eq!(got_cached.len(), 1);
    assert!(got_cached[0] == previous.quorum_hash());
    assert_eq!(got_bypass.len(), 1);
    assert!(got_bypass[0] == previous.quorum_hash());
    assert!(cached_scan.cache_write.is_some());
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:368-432
#[test]
fn consensus_valid_envelopes_are_provable() {
    let BuiltFixture {
        params,
        chain,
        records,
        source,
        checkpoint_height: cp_h,
        handoff_height: handoff_h,
        v20_height: v20,
    } = build_generation_fixture(true, 0);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip = chain.tip();
    let cp = chain.at(cp_h);
    let mined = fill_mined(&chain, kind, &records);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = builder.chainlock_reader(
        v20,
        BlockCarrierSource {
            chain: &chain,
            source: &source,
            tip,
        },
    );

    let entry = reader
        .find((handoff_h + SIGN_HEIGHT_OFFSET) as i32, chain.header(tip).height as i32)
        .unwrap()
        .expect("entry");
    let target = ChainLockTarget {
        height: entry.height,
        block_hash: entry.block_hash,
        signature: entry.signed(ctx.bls(), None).unwrap(),
    };
    let proof = builder.build(&mut reader, Some(cp), &target).unwrap().expect("proof");
    assert_eq!(proof.links.len(), 1);

    let mining = parse_transaction(&proof.links[0].mining.transaction).expect("parse mining tx");
    // Two decoy commitments were mined ahead of it in the same block.
    assert_eq!(proof.links[0].mining.path.index, 3);
    assert_eq!(mining.version(), 4);
    assert_eq!(mining.lock_time(), 1);
    assert!(!mining.inputs().is_empty());
    assert!(!mining.outputs().is_empty());

    let anchor = builder.state_at(Some(cp)).expect("anchor");
    let state = proof.verify(&anchor).expect("verify");
    assert_eq!(state.height, entry.height as u32);
    assert_eq!(state, builder.state_at(Some(chain.at(state.height))).expect("target state"));
    assert!(state.block_hash == proof.target.header.hash());

    let active = builder.active_commitments(Some(cp)).expect("active");
    let active_leaves: Vec<[u8; 32]> = active.iter().map(commitment_hash).collect();
    assert!(active_leaves.is_sorted());
    assert!(compute_merkle_root(active_leaves).0 == anchor.quorum_root);

    let target_set = builder.active_commitments(Some(chain.at(state.height))).expect("target set");
    assert!(!target_set.is_empty());
    let leaves: Vec<[u8; 32]> = target_set.iter().map(commitment_hash).collect();
    let mut raw = Vec::new();
    write_commitment(&target_set[0], &mut raw);
    let record = ProofProjection {
        kind: 0,
        leaf: raw,
        path: ProofMerklePath::build(&leaves, 0).expect("record path"),
    };
    assert_eq!(
        proof.encode_bootstrap(std::slice::from_ref(&record)).expect("encode_bootstrap"),
        proof
            .encode_bootstrap_with(&state, std::slice::from_ref(&record))
            .expect("encode_bootstrap_with"),
    );
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut wrong = state;
    wrong.quorum_root = one;
    assert_eq!(
        proof.encode_bootstrap_with(&wrong, std::slice::from_ref(&record)).unwrap_err().to_string(),
        "state does not match proof target",
    );
    let mut wrong = state;
    wrong.height -= 1;
    assert_eq!(
        proof.encode_bootstrap_with(&wrong, std::slice::from_ref(&record)).unwrap_err().to_string(),
        "state does not match proof target",
    );
}
