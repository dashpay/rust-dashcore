use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use dash_consensus::ctx::{Deployment, DeploymentView};
use dash_consensus::hash::sha256d;
use dash_consensus::merkle::compute_merkle_root;
use dash_consensus::primitives::{
    Block, BlockHash, BlockHeader, Header, MerkleRoot, OutPoint, P2pCommitment, Transaction, Tx,
    TxHash, TxIn, TxOut, TxRef, TxType, commitment_hash, core_serialize, header_bytes,
    write_commitment, write_varint,
};
use dash_consensus::{BlockId, ChainAncestry};
use dash_params::{
    BuriedDeployment, ChainOption, ChainParamsBuilder, ChainSetup, LlmqType, Network, Release,
};
use dash_pkc::bls::{BlsPkBytes, BlsSigBytes};
use dash_primitives::{
    AddrV1, Commitment, NetInfo, NetInfoV1, PlatformNodeId, QuorumHash, QuorumVvecHash, ServiceV1,
};
use dash_types::Numeric as _;

use crate::bls::bls_ctx_after;
use crate::cbtx::CBTX_VERSION_CLSIG_AND_BALANCE;
use crate::llmq::{
    BrokenInvariant, CompleteChain, LlmqCtx, LlmqError, MinedCommitment, MinedCommitmentReader,
    MinedFamily, MinedIndexEntry, SIGN_HEIGHT_OFFSET, scan_store_block,
};
use crate::locks::chainlock_request_id;
use crate::sml::SmlEntry;
use crate::testkit::MemChain;
use crate::types::{ProTxHash, RawMnType};

use super::parse_tests::{bitset_with_ones, test_public_key};
use super::{ProofBuildError, ProofHeader, ProofSource, ProofTransaction, QuorumProofBuilder};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestErr {
    Invariant(BrokenInvariant),
    Fault,
}

impl From<BrokenInvariant> for TestErr {
    fn from(err: BrokenInvariant) -> Self {
        Self::Invariant(err)
    }
}

impl fmt::Display for TestErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invariant(err) => err.fmt(f),
            Self::Fault => f.write_str("store fault"),
        }
    }
}

impl std::error::Error for TestErr {}

pub(super) struct TestDeployments {
    pub(super) dip24_active: bool,
}

impl DeploymentView for TestDeployments {
    fn active_after(&self, _prev: Option<BlockId>, deployment: Deployment) -> bool {
        match deployment {
            Deployment::Buried(BuriedDeployment::Dip0024) => self.dip24_active,
            Deployment::Buried(_) => true,
            Deployment::Versionbits(_) => false,
        }
    }

    fn active_at(&self, _block: BlockId, deployment: Deployment) -> bool {
        self.active_after(None, deployment)
    }
}

#[derive(Default)]
pub(super) struct MockSource {
    pub(super) blocks: BTreeMap<BlockId, Option<Arc<Block>>>,
    pub(super) mn_lists: BTreeMap<BlockId, Vec<SmlEntry>>,
    pub(super) inactive: BTreeSet<BlockId>,
    pub(super) by_hash: BTreeMap<[u8; 32], BlockId>,
    pub(super) headers: BTreeMap<BlockId, ProofHeader>,
    pub(super) is_interrupted: bool,
    pub(super) read_block_fault: bool,
    pub(super) mn_list_fault: bool,
    pub(super) active_fault: bool,
    pub(super) lookup_fault: bool,
    pub(super) header_fault: bool,
}

impl ProofSource for MockSource {
    type Error = TestErr;

    fn read_block(&self, id: BlockId) -> Result<Option<Arc<Block>>, TestErr> {
        if self.read_block_fault {
            return Err(TestErr::Fault);
        }
        Ok(self.blocks.get(&id).cloned().flatten())
    }

    fn masternode_list(&self, id: BlockId) -> Result<Vec<SmlEntry>, TestErr> {
        if self.mn_list_fault {
            return Err(TestErr::Fault);
        }
        Ok(self.mn_lists.get(&id).cloned().unwrap_or_default())
    }

    fn active_contains(&self, id: BlockId) -> Result<bool, TestErr> {
        if self.active_fault {
            return Err(TestErr::Fault);
        }
        Ok(!self.inactive.contains(&id))
    }

    fn lookup(&self, hash: &BlockHash) -> Result<Option<BlockId>, TestErr> {
        if self.lookup_fault {
            return Err(TestErr::Fault);
        }
        Ok(self.by_hash.get(hash.as_bytes()).copied())
    }

    fn header(&self, id: BlockId) -> Result<ProofHeader, TestErr> {
        if self.header_fault {
            return Err(TestErr::Fault);
        }
        Ok(self.headers.get(&id).copied().unwrap_or(ProofHeader([0; 80])))
    }

    fn interrupted(&self) -> bool {
        self.is_interrupted
    }
}

pub(super) struct MinedRow {
    pub(super) llmq_type: LlmqType,
    pub(super) family: MinedFamily,
    pub(super) mined_height: u32,
    pub(super) base_height: u32,
}

pub(super) struct MockMined<'a> {
    pub(super) chain: &'a MemChain,
    pub(super) rows: Vec<MinedRow>,
    pub(super) commitments: BTreeMap<(u8, [u8; 32]), Option<MinedCommitment>>,
    pub(super) expected_tip: Option<BlockId>,
}

impl<'a> MockMined<'a> {
    pub(super) fn new(chain: &'a MemChain) -> Self {
        Self {
            chain,
            rows: Vec::new(),
            commitments: BTreeMap::new(),
            expected_tip: None,
        }
    }

    pub(super) fn add(
        &mut self,
        llmq_type: LlmqType,
        family: MinedFamily,
        base_height: u32,
        mined_height: u32,
        tip: BlockId,
        commitment: Option<P2pCommitment>,
    ) {
        self.rows.push(MinedRow {
            llmq_type,
            family,
            mined_height,
            base_height,
        });
        let base_id = self.chain.ancestor(tip, base_height).expect("base ancestor");
        let mined_id = self.chain.ancestor(tip, mined_height).expect("mined ancestor");
        let base_hash = *self.chain.hash(base_id).as_bytes();
        let mined_hash = self.chain.hash(mined_id);
        self.commitments.insert(
            (llmq_type.to_base(), base_hash),
            commitment.map(|qc| (Arc::new(qc), mined_hash)),
        );
    }
}

impl MinedCommitmentReader for MockMined<'_> {
    type Error = TestErr;

    fn chain(&self) -> &dyn ChainAncestry {
        self.chain
    }

    fn mined_commitment(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        at: BlockId,
    ) -> Result<Option<MinedCommitment>, TestErr> {
        if let Some(expected) = self.expected_tip {
            assert_eq!(at, expected, "mined_commitment must be queried at tip");
        }
        Ok(self.commitments.get(&(llmq_type.to_base(), *quorum_hash.as_bytes())).cloned().flatten())
    }

    fn mined_index(
        &self,
        llmq_type: LlmqType,
        family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, TestErr> {
        let cap = max_mined_height.min(self.chain.header(chain_end).height);
        let mut rows: Vec<MinedIndexEntry> = self
            .rows
            .iter()
            .filter(|r| {
                r.llmq_type == llmq_type
                    && r.family == family
                    && (1..=cap).contains(&r.mined_height)
            })
            .map(|r| MinedIndexEntry {
                mined_height: r.mined_height,
                base_height: r.base_height,
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.mined_height));
        rows.truncate(limit);
        Ok(rows)
    }
}

pub(super) fn network_params(network: Network) -> ChainSetup {
    let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
    if network == Network::Devnet {
        builder = builder.arg(ChainOption::Devnet, "test");
    }
    builder.build().expect("network params")
}

fn cbtx_payload(
    version: u16,
    height: u32,
    mn_root: [u8; 32],
    quorum_root: [u8; 32],
    best_cl_height_diff: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&mn_root);
    out.extend_from_slice(&quorum_root);
    if version >= CBTX_VERSION_CLSIG_AND_BALANCE {
        write_varint(best_cl_height_diff, &mut out);
        out.extend_from_slice(&[0u8; 96]);
        out.extend_from_slice(&0i64.to_le_bytes());
    }
    out
}

pub(super) fn make_coinbase_tx(
    version: u16,
    height: u32,
    mn_root: [u8; 32],
    quorum_root: [u8; 32],
    best_cl_height_diff: u64,
) -> TxRef {
    let input = TxIn::new(
        OutPoint::new(TxHash::from_lendian([0; 32]), u32::MAX),
        vec![0x01, 0x01].into(),
        u32::MAX,
    );
    let output = TxOut::from_duffs(500_000_000, vec![0x51].into());
    let payload = cbtx_payload(version, height, mn_root, quorum_root, best_cl_height_diff);
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::CoinbaseCommitment,
        vec![input],
        vec![output],
        0,
        payload,
    )))
}

pub(super) fn make_spend_tx(tag: u8) -> TxRef {
    let mut prev = [0u8; 32];
    prev[0] = tag;
    let input = TxIn::new(OutPoint::new(TxHash::from_lendian(prev), 0), vec![0x51].into(), 0);
    let output = TxOut::from_duffs(10_000 + i64::from(tag), vec![0x51, tag].into());
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, vec![input], vec![output], 0, vec![])))
}

pub(super) fn make_block(txs: Vec<TxRef>, nonce: u32) -> Arc<Block> {
    let leaves: Vec<[u8; 32]> = txs.iter().map(|tx| *tx.txid().as_bytes()).collect();
    let (root, _) = compute_merkle_root(leaves);
    let raw = BlockHeader::new(
        1,
        BlockHash::from_lendian([0x11; 32]),
        MerkleRoot::from_lendian(root),
        1_700_000_000,
        0x1d00_ffff,
        nonce,
    );
    Arc::new(Block::new(Header::new(raw), txs))
}

pub(super) fn make_commitment(
    params: &ChainSetup,
    llmq_type: LlmqType,
    quorum_hash: BlockHash,
    quorum_index: Option<i16>,
    seed: u8,
) -> P2pCommitment {
    let llmq = params.consensus.llmq(llmq_type).expect("configured llmq");
    let size = u64::from(llmq.size);
    let ones = usize::from(llmq.threshold);
    let version = if quorum_index.is_some() {
        4
    } else {
        3
    };
    let bits = bitset_with_ones(size, ones);
    let ikm = [seed.max(1); 32];
    let pk = test_public_key(&ikm);
    let qc = Commitment::new(
        version,
        llmq_type,
        QuorumHash::from(*quorum_hash.as_bytes()),
        quorum_index,
        bits.clone(),
        bits,
        BlsPkBytes::from_bytes(pk),
        QuorumVvecHash::from([seed; 32]),
        BlsSigBytes::from_bytes([0; 96]),
        BlsSigBytes::from_bytes([0; 96]),
    );
    P2pCommitment::new(qc).expect("valid commitment")
}

pub(super) fn make_null_commitment(
    params: &ChainSetup,
    llmq_type: LlmqType,
    quorum_hash: BlockHash,
) -> P2pCommitment {
    let llmq = params.consensus.llmq(llmq_type).expect("configured llmq");
    let bits = bitset_with_ones(u64::from(llmq.size), 0);
    let qc = Commitment::new(
        3,
        llmq_type,
        QuorumHash::from(*quorum_hash.as_bytes()),
        None,
        bits.clone(),
        bits,
        BlsPkBytes::from_bytes([0; 48]),
        QuorumVvecHash::from([0; 32]),
        BlsSigBytes::from_bytes([0; 96]),
        BlsSigBytes::from_bytes([0; 96]),
    );
    P2pCommitment::new(qc).expect("null commitment")
}

fn make_sml_entry(pro_tx: [u8; 32], is_valid: bool, seed: u8) -> SmlEntry {
    SmlEntry {
        version: 2,
        pro_reg_tx_hash: ProTxHash::from(pro_tx),
        confirmed_hash: BlockHash::from_lendian([seed; 32]),
        net_info: NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(
            AddrV1::from_bytes([seed; 16]),
            9999,
        ))),
        operator_key: [seed; 48],
        voting_key_id: [seed; 20],
        is_valid,
        mn_type: RawMnType::REGULAR,
        platform_http_port: 0,
        platform_node_id: PlatformNodeId::from_lendian([0; 20]),
    }
}

pub(super) fn assert_proof_err<T>(res: Result<T, ProofBuildError<TestErr>>, expected: &str) {
    match res {
        Err(ProofBuildError::Proof(err)) => assert_eq!(err.to_string(), expected),
        Err(other) => panic!("expected ProofError({expected:?}), got {other:?}"),
        Ok(_) => panic!("expected ProofError({expected:?}), got Ok"),
    }
}

fn rotated_signer_for_height(height: i32, signing_active_quorum_count: u16) -> u64 {
    let sel = chainlock_request_id(height);
    let n = u32::from(signing_active_quorum_count).ilog2();
    let word: [u8; 8] = sel[24..].try_into().expect("8 bytes");
    let b = u64::from_le_bytes(word);
    ((1u64 << n) - 1) & (b >> (64 - n - 1))
}

pub(super) fn non_rotated_score(
    llmq_type: LlmqType,
    quorum_hash: &QuorumHash,
    height: i32,
) -> [u8; 32] {
    let sel = chainlock_request_id(height);
    let mut data = [0u8; 1 + 32 + 32];
    data[0] = llmq_type.to_base();
    data[1..33].copy_from_slice(quorum_hash.as_bytes());
    data[33..].copy_from_slice(&sel);
    sha256d(&data)
}

#[test]
fn proof_tx_build_index_zero_and_middle_verify() {
    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 50, [0x11; 32], [0x22; 32], 0);
    let tx1 = make_spend_tx(1);
    let tx2 = make_spend_tx(2);
    let block = make_block(vec![cb.clone(), tx1.clone(), tx2], 1);
    let header = ProofHeader(header_bytes(block.header().raw()));

    let p0 = ProofTransaction::build(&block, 0).expect("index 0 builds");
    assert!(p0.verify(&header));
    assert_eq!(p0.path.index, 0);
    assert_eq!(p0.path.count, 3);
    assert_eq!(p0.transaction, core_serialize(cb.as_ref()));

    let p1 = ProofTransaction::build(&block, 1).expect("middle index builds");
    assert!(p1.verify(&header));
    assert_eq!(p1.path.index, 1);
    assert_eq!(p1.path.count, 3);
    assert_eq!(p1.transaction, core_serialize(tx1.as_ref()));
}

#[test]
fn proof_tx_build_index_out_of_range() {
    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, [0x11; 32], [0x22; 32], 0);
    let tx1 = make_spend_tx(1);
    let block = make_block(vec![cb, tx1], 1);
    let err = ProofTransaction::build(&block, 2).unwrap_err();
    assert_eq!(err.to_string(), "transaction index");

    let empty = make_block(vec![], 2);
    let empty_err = ProofTransaction::build(&empty, 0).unwrap_err();
    assert_eq!(empty_err.to_string(), "transaction index");
}

#[test]
fn proof_tx_build_root_mismatch() {
    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, [0x11; 32], [0x22; 32], 0);
    let bad_header = BlockHeader::new(
        1,
        BlockHash::from_lendian([0x11; 32]),
        MerkleRoot::from_lendian([0x99; 32]),
        1_700_000_000,
        0x1d00_ffff,
        1,
    );
    let block = Block::new(Header::new(bad_header), vec![cb]);
    let err = ProofTransaction::build(&block, 0).unwrap_err();
    assert_eq!(err.to_string(), "transaction root mismatch");
}

#[test]
fn proof_tx_build_mutated_merkle_tree() {
    let tx = make_spend_tx(7);
    let block = make_block(vec![tx.clone(), tx], 1);
    let err = ProofTransaction::build(&block, 0).unwrap_err();
    assert_eq!(err.to_string(), "mutated merkle tree");
}

#[test]
fn state_at_invalid_checkpoint_block() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 10);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(builder.state_at(None), "invalid checkpoint block");
    assert_proof_err(builder.state_at(Some(chain.genesis())), "invalid checkpoint block");
}

#[test]
fn state_at_unsupported_networks() {
    for network in [Network::Regtest, Network::Devnet] {
        let params = network_params(network);
        let mut chain = MemChain::new();
        let tip = chain.extend(chain.genesis(), 10);
        let view = CompleteChain::<TestErr>::new(&chain);
        let dep = TestDeployments {
            dip24_active: true,
        };
        let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
        let mined = MockMined::new(&chain);
        let source = MockSource::default();
        let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

        assert_proof_err(builder.state_at(Some(tip)), "proofs support mainnet/testnet");
        // Core checks the height before the network.
        assert_proof_err(builder.state_at(Some(chain.genesis())), "invalid checkpoint block");
    }
}

#[test]
fn state_at_historical_block_unavailable() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 10);
    let pruned = chain.ancestor(tip, 5).unwrap();
    let empty_id = chain.ancestor(tip, 6).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    source.blocks.insert(pruned, None);
    source.blocks.insert(empty_id, Some(make_block(vec![], 1)));
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(builder.state_at(Some(pruned)), "historical block unavailable");
    assert_proof_err(builder.state_at(Some(empty_id)), "historical block unavailable");
}

#[test]
fn state_at_propagates_coinbase_and_view_errors() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 10);
    let zero_qroot = chain.ancestor(tip, 5).unwrap();
    let bad_env = chain.ancestor(tip, 6).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    source.blocks.insert(
        zero_qroot,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 5, [0xaa; 32], [0; 32], 0)],
            1,
        )),
    );
    source.blocks.insert(bad_env, Some(make_block(vec![make_spend_tx(3)], 2)));
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(builder.state_at(Some(zero_qroot)), "coinbase payload");
    assert_proof_err(builder.state_at(Some(bad_env)), "coinbase envelope");

    source.read_block_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_eq!(
        builder.state_at(Some(tip)),
        Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

#[test]
fn state_at_mainnet_and_testnet() {
    for (network, expected_net) in [(Network::Main, 0u8), (Network::Testnet3, 1u8)] {
        let params = network_params(network);
        let mut chain = MemChain::new();
        let tip = chain.extend(chain.genesis(), 12);
        let at = chain.ancestor(tip, 10).unwrap();
        let mn_root = [0x31; 32];
        let q_root = [0x42; 32];
        let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mn_root, q_root, 1);
        let block = make_block(vec![cb, make_spend_tx(9)], 7);

        let view = CompleteChain::<TestErr>::new(&chain);
        let dep = TestDeployments {
            dip24_active: true,
        };
        let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
        let mined = MockMined::new(&chain);
        let mut source = MockSource::default();
        source.blocks.insert(at, Some(block));
        let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

        let state = builder.state_at(Some(at)).expect("state_at succeeds");
        assert_eq!(state.network, expected_net);
        assert_eq!(state.height, 10);
        assert!(state.block_hash == *chain.hash(at).as_bytes());
        assert!(state.masternode_root == mn_root);
        assert!(state.quorum_root == q_root);
    }
}

#[test]
fn active_commitments_missing_index_and_missing_commitment() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 60);
    let at = chain.ancestor(tip, 50).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: false,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    mined.expected_tip = Some(tip);
    mined.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, None);
    let source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(builder.active_commitments(None), "missing block index");
    assert_proof_err(builder.active_commitments(Some(at)), "missing active commitment");

    // A null commitment is also refused with "missing active commitment".
    let base_hash = chain.hash(chain.ancestor(tip, 24).unwrap());
    let null_qc = make_null_commitment(&params, LlmqType::Llmq50_60, base_hash);
    let mut mined_null = MockMined::new(&chain);
    mined_null.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, Some(null_qc));
    let builder = QuorumProofBuilder::new(ctx, &mined_null, &source, tip);
    assert_proof_err(builder.active_commitments(Some(at)), "missing active commitment");

    // A commitment whose mined block hash is null is refused the same way.
    let qc = make_commitment(&params, LlmqType::Llmq50_60, base_hash, None, 1);
    let mut mined_zero = MockMined::new(&chain);
    mined_zero.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, None);
    mined_zero.commitments.insert(
        (LlmqType::Llmq50_60.to_base(), *base_hash.as_bytes()),
        Some((Arc::new(qc), BlockHash::from_lendian([0; 32]))),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined_zero, &source, tip);
    assert_proof_err(builder.active_commitments(Some(at)), "missing active commitment");
}

#[test]
fn active_commitments_root_mismatch_mutated_and_state_propagation() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 80);
    let at = chain.ancestor(tip, 70).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: false,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    let base24 = chain.hash(chain.ancestor(tip, 24).unwrap());
    let qc1 = make_commitment(&params, LlmqType::Llmq50_60, base24, None, 1);

    // StateAt text propagates when block is unavailable.
    let mut mined = MockMined::new(&chain);
    mined.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, Some(qc1.clone()));
    let mut source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_proof_err(builder.active_commitments(Some(at)), "historical block unavailable");

    // Wrong coinbase quorum root gives "active quorum root mismatch".
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 70, [0xaa; 32], [0xee; 32], 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_proof_err(builder.active_commitments(Some(at)), "active quorum root mismatch");

    // Mutated tree: two identical commitments yield equal hashes; even when coinbase quorum root
    // matches the computed mutated root, `!mutated` refuses it with "active quorum root mismatch".
    let mut mined_dup = MockMined::new(&chain);
    mined_dup.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, Some(qc1.clone()));
    mined_dup.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 44, tip, Some(qc1.clone()));
    let h = commitment_hash(&qc1);
    let (mutated_root, mutated) = compute_merkle_root(vec![h, h]);
    assert!(mutated);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 70, [0xaa; 32], mutated_root, 0)],
            2,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined_dup, &source, tip);
    assert_proof_err(builder.active_commitments(Some(at)), "active quorum root mismatch");
}

#[test]
fn active_commitments_mixed_non_rotated_and_rotated_sorted() {
    let mut params = network_params(Network::Testnet3);
    params
        .consensus
        .llmq_mut(LlmqType::Llmq50_60)
        .expect("Llmq50_60")
        .signing_active_quorum_count = 2;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 400);
    let at = chain.ancestor(tip, 350).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    // Non-rotated Llmq50_60 (2 commitments) + rotated Llmq60_75 (quorum indices 0 and 2, with 1
    // missing so skipped). Pick seeds so read order differs from sorted commitment_hash order.
    let mut mined = MockMined::new(&chain);
    mined.expected_tip = Some(tip);
    let mut all_qcs = Vec::new();
    for (base_h, mined_h, seed) in [(24, 34, 10u8), (48, 58, 11u8)] {
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, LlmqType::Llmq50_60, base_hash, None, seed);
        mined.add(
            LlmqType::Llmq50_60,
            MinedFamily::NonRotated,
            base_h,
            mined_h,
            tip,
            Some(qc.clone()),
        );
        all_qcs.push(qc);
    }
    // Past the count of 2 (base 12), and mined after `at` (base 360): neither is active at `at`.
    for (base_h, mined_h, seed) in [(12, 20, 12u8), (360, 370, 13u8)] {
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, LlmqType::Llmq50_60, base_hash, None, seed);
        mined.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, base_h, mined_h, tip, Some(qc));
    }
    // Rotated Llmq60_75: index 0 and index 2 present, index 1 missing.
    for (qi, base_h, mined_h, seed) in [(0i16, 288, 300, 20u8), (2i16, 290, 302, 22u8)] {
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, LlmqType::Llmq60_75, base_hash, Some(qi), seed);
        mined.add(
            LlmqType::Llmq60_75,
            MinedFamily::Rotated {
                quorum_index: qi,
            },
            base_h,
            mined_h,
            tip,
            Some(qc.clone()),
        );
        all_qcs.push(qc);
    }

    let read_hashes: Vec<[u8; 32]> = all_qcs.iter().map(commitment_hash).collect();
    let mut sorted_hashes = read_hashes.clone();
    sorted_hashes.sort();
    // Confirm the test exercises actual reordering (not already sorted).
    assert!(read_hashes != sorted_hashes, "adjust seeds so read order differs from hash order");

    let (quorum_root, mutated) = compute_merkle_root(sorted_hashes.clone());
    assert!(!mutated);

    let mut source = MockSource::default();
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 350, [0xaa; 32], quorum_root, 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let out = builder.active_commitments(Some(at)).expect("active commitments succeed");
    assert_eq!(out.len(), 4);
    let out_hashes: Vec<[u8; 32]> = out.iter().map(commitment_hash).collect();
    for (got, want) in out_hashes.iter().zip(sorted_hashes.iter()) {
        assert!(*got == *want);
    }
}

#[test]
fn masternode_leaves_at_errors() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let at = chain.ancestor(tip, 10).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    let e1 = make_sml_entry([0x01; 32], true, 1);
    source.mn_lists.insert(at, vec![e1.clone()]);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, [0xff; 32], [0x22; 32], 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(builder.masternode_leaves_at(None), "missing block index");
    assert_proof_err(builder.masternode_leaves_at(Some(at)), "masternode root mismatch");

    // Duplicate entries producing a mutated merkle tree are refused even when root matches.
    let h = *e1.hash().as_bytes();
    let (mutated_root, mutated) = compute_merkle_root(vec![h, h]);
    assert!(mutated);
    source.mn_lists.insert(at, vec![e1.clone(), e1]);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mutated_root, [0x22; 32], 0)],
            2,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_proof_err(builder.masternode_leaves_at(Some(at)), "masternode root mismatch");

    source.mn_list_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert!(
        builder.masternode_leaves_at(Some(at))
            == Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

#[test]
fn masternode_leaves_at_sorts_and_keeps_invalid_entries() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let at = chain.ancestor(tip, 10).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);

    // ProTxHashes chosen to check memcmp byte order (byte 0 decides before byte 31).
    let mut h_first = [0u8; 32];
    h_first[0] = 0x01;
    h_first[31] = 0xff;
    let mut h_second = [0u8; 32];
    h_second[0] = 0x02;
    h_second[31] = 0x00;
    let mut h_third = [0u8; 32];
    h_third[0] = 0x03;

    let e_first = make_sml_entry(h_first, true, 1);
    let e_second = make_sml_entry(h_second, false, 2); // PoSe-banned (invalid), must be kept
    let e_third = make_sml_entry(h_third, true, 3);

    let expected_leaves =
        vec![*e_first.hash().as_bytes(), *e_second.hash().as_bytes(), *e_third.hash().as_bytes()];
    let (mn_root, mutated) = compute_merkle_root(expected_leaves.clone());
    assert!(!mutated);

    let mut source = MockSource::default();
    // Provide entries out of order.
    source.mn_lists.insert(at, vec![e_third.clone(), e_first.clone(), e_second.clone()]);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mn_root, [0x22; 32], 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let result = builder.masternode_leaves_at(Some(at)).expect("masternode_leaves_at succeeds");
    assert!(result.sml == vec![e_first, e_second, e_third]);
    assert!(!result.sml[1].is_valid, "PoSe-banned entry must be kept");
    assert_eq!(result.leaves.len(), 3);
    for (got, want) in result.leaves.iter().zip(expected_leaves.iter()) {
        assert!(*got == *want);
    }
}

#[test]
fn chainlock_signing_commitment_bounds_and_active_chain() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 50);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    let start = chain.ancestor(tip, 40).unwrap();
    source.inactive.insert(start);
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert!(builder.chainlock_signing_commitment(SIGN_HEIGHT_OFFSET as i32 - 1) == Ok(None));
    assert!(builder.chainlock_signing_commitment(-1) == Ok(None));
    assert!(builder.chainlock_signing_commitment(50 + SIGN_HEIGHT_OFFSET as i32 + 1) == Ok(None));
    assert_proof_err(
        builder.chainlock_signing_commitment(40 + SIGN_HEIGHT_OFFSET as i32),
        "proof chain changed during construction",
    );

    source.active_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert!(
        builder.chainlock_signing_commitment(40 + SIGN_HEIGHT_OFFSET as i32)
            == Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

#[test]
fn chainlock_signing_commitment_disabled_unconfigured_and_empty_scan() {
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 100);
    let view = CompleteChain::<TestErr>::new(&chain);
    let mined = MockMined::new(&chain);
    let source = MockSource::default();

    // Unconfigured ChainLock LLMQ type gives None.
    let mut unconfigured = network_params(Network::Testnet3);
    unconfigured.consensus.llmq_type_chain_locks = LlmqType::LlmqTest;
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&unconfigured, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert!(builder.chainlock_signing_commitment(80) == Ok(None));

    // Type not enabled at start (Llmq60_75 without DIP0024) gives None.
    let mut disabled = network_params(Network::Testnet3);
    disabled.consensus.llmq_type_chain_locks = LlmqType::Llmq60_75;
    let dep_off = TestDeployments {
        dip24_active: false,
    };
    let ctx = LlmqCtx::new(&disabled, &view, &dep_off, bls_ctx_after(&dep_off, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert!(builder.chainlock_signing_commitment(80) == Ok(None));

    // Enabled type (Llmq50_60) with empty scan gives None.
    let params = network_params(Network::Testnet3);
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert!(builder.chainlock_signing_commitment(80) == Ok(None));
}

#[test]
fn chainlock_signing_commitment_non_rotated_picks_least_score_and_handles_missing() {
    let params = network_params(Network::Testnet3);
    let llmq_type = params.consensus.llmq_type_chain_locks;
    assert_eq!(llmq_type, LlmqType::Llmq50_60);

    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 120);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    let mut mined = MockMined::new(&chain);
    mined.expected_tip = Some(tip);
    let mut qcs = Vec::new();
    for (base_h, mined_h, seed) in [(24, 34, 1u8), (48, 58, 2u8), (72, 82, 3u8)] {
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, llmq_type, base_hash, None, seed);
        mined.add(llmq_type, MinedFamily::NonRotated, base_h, mined_h, tip, Some(qc.clone()));
        qcs.push(qc);
    }
    let source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Check several heights so we confirm non-first winners are picked too.
    let mut saw_non_newest = false;
    for height in 100..115i32 {
        let picked = builder
            .chainlock_signing_commitment(height)
            .expect("selection succeeds")
            .expect("commitment selected");
        let expected = qcs
            .iter()
            .min_by_key(|qc| non_rotated_score(llmq_type, &qc.quorum_hash(), height))
            .unwrap();
        assert!(picked.quorum_hash().as_bytes() == expected.quorum_hash().as_bytes());
        assert!(commitment_hash(&picked) == commitment_hash(expected));
        if picked.quorum_hash().as_bytes() != qcs[2].quorum_hash().as_bytes() {
            saw_non_newest = true;
        }
    }
    assert!(saw_non_newest, "range should pick at least one non-newest commitment");

    // A missing commitment inside the scan gives None.
    let mut mined_missing = MockMined::new(&chain);
    let h24 = chain.hash(chain.ancestor(tip, 24).unwrap());
    let h72 = chain.hash(chain.ancestor(tip, 72).unwrap());
    mined_missing.add(
        llmq_type,
        MinedFamily::NonRotated,
        24,
        34,
        tip,
        Some(make_commitment(&params, llmq_type, h24, None, 1)),
    );
    mined_missing.add(llmq_type, MinedFamily::NonRotated, 48, 58, tip, None);
    mined_missing.add(
        llmq_type,
        MinedFamily::NonRotated,
        72,
        82,
        tip,
        Some(make_commitment(&params, llmq_type, h72, None, 3)),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined_missing, &source, tip);
    assert!(builder.chainlock_signing_commitment(100) == Ok(None));

    // A null commitment inside the scan gives None.
    let mut mined_null = MockMined::new(&chain);
    for (base_h, mined_h, seed) in [(24, 34, 1u8), (72, 82, 3u8)] {
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, llmq_type, base_hash, None, seed);
        mined_null.add(llmq_type, MinedFamily::NonRotated, base_h, mined_h, tip, Some(qc));
    }
    let h48 = chain.hash(chain.ancestor(tip, 48).unwrap());
    let null_qc = make_null_commitment(&params, llmq_type, h48);
    mined_null.add(llmq_type, MinedFamily::NonRotated, 48, 58, tip, Some(null_qc));
    let builder = QuorumProofBuilder::new(ctx, &mined_null, &source, tip);
    assert!(builder.chainlock_signing_commitment(100) == Ok(None));

    // A row mined between the store block and start is not scanned, even when it would win.
    let start = chain.ancestor(tip, 100 - SIGN_HEIGHT_OFFSET).unwrap();
    let pool = usize::from(params.consensus.llmq(llmq_type).unwrap().signing_active_quorum_count);
    let store = scan_store_block(&ctx, llmq_type, start, pool).unwrap().unwrap();
    let store_h = chain.header(store).height;
    assert!(store_h < 100 - SIGN_HEIGHT_OFFSET, "the store block must sit below start");
    let best = qcs.iter().map(|qc| non_rotated_score(llmq_type, &qc.quorum_hash(), 100)).min();
    let late_base = (1..store_h)
        .filter(|h| ![24, 48, 72].contains(h))
        .find(|&h| {
            let hash = QuorumHash::from(*chain.hash(chain.ancestor(tip, h).unwrap()).as_bytes());
            Some(non_rotated_score(llmq_type, &hash, 100)) < best
        })
        .expect("a base that would win");
    let mut mined_late = MockMined::new(&chain);
    for (i, (base_h, mined_h)) in [(24, 34), (48, 58), (72, 82)].into_iter().enumerate() {
        mined_late.add(
            llmq_type,
            MinedFamily::NonRotated,
            base_h,
            mined_h,
            tip,
            Some(qcs[i].clone()),
        );
    }
    let late_hash = chain.hash(chain.ancestor(tip, late_base).unwrap());
    let late_qc = make_commitment(&params, llmq_type, late_hash, None, 9);
    mined_late.add(llmq_type, MinedFamily::NonRotated, late_base, store_h + 1, tip, Some(late_qc));
    let builder = QuorumProofBuilder::new(ctx, &mined_late, &source, tip);
    let picked = builder.chainlock_signing_commitment(100).unwrap().expect("commitment selected");
    let expected =
        qcs.iter().min_by_key(|qc| non_rotated_score(llmq_type, &qc.quorum_hash(), 100)).unwrap();
    assert!(commitment_hash(&picked) == commitment_hash(expected));
}

#[test]
fn chainlock_signing_commitment_rotated_selection_and_edges() {
    let mut params = network_params(Network::Testnet3);
    params.consensus.llmq_type_chain_locks = LlmqType::Llmq60_75;
    let rotated = params.consensus.llmq_mut(LlmqType::Llmq60_75).expect("Llmq60_75");
    rotated.signing_active_quorum_count = 4;
    rotated.keep_old_connections = 4;
    let interval = u32::from(rotated.dkg_interval);
    let mining_start = u32::from(rotated.dkg_mining_window_start);
    let tip_height = interval + mining_start + 80;

    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), tip_height);
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let source = MockSource::default();

    // Find heights within the valid window for each signer index 0..4.
    let base_height = (interval + mining_start + SIGN_HEIGHT_OFFSET + 10) as i32;
    let height_for_signer = |want: u64| -> i32 {
        (base_height..(tip_height as i32 + SIGN_HEIGHT_OFFSET as i32))
            .find(|&h| rotated_signer_for_height(h, 4) == want)
            .expect("height with desired signer")
    };
    let h_s0 = height_for_signer(0);
    let h_s1 = height_for_signer(1);
    let h_s2 = height_for_signer(2);
    let h_s3 = height_for_signer(3);

    // Full rotated pool (indices 0, 1, 2, 3): picks the commitment matching signer index.
    let mut mined_full = MockMined::new(&chain);
    mined_full.expected_tip = Some(tip);
    let mut expected_by_qi = BTreeMap::new();
    for qi in 0..4i16 {
        let base_h = interval + qi as u32;
        let mined_h = interval + mining_start + qi as u32;
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc = make_commitment(&params, LlmqType::Llmq60_75, base_hash, Some(qi), (qi + 1) as u8);
        mined_full.add(
            LlmqType::Llmq60_75,
            MinedFamily::Rotated {
                quorum_index: qi,
            },
            base_h,
            mined_h,
            tip,
            Some(qc.clone()),
        );
        expected_by_qi.insert(qi, qc);
    }
    let builder = QuorumProofBuilder::new(ctx, &mined_full, &source, tip);
    for (h, qi) in [(h_s0, 0i16), (h_s1, 1), (h_s2, 2), (h_s3, 3)] {
        let picked = builder
            .chainlock_signing_commitment(h)
            .expect("rotated selection succeeds")
            .expect("rotated commitment selected");
        assert_eq!(picked.quorum_index(), Some(qi));
        assert!(commitment_hash(&picked) == commitment_hash(&expected_by_qi[&qi]));
    }

    // Partial rotated pool: indices 0 and 2 only (scan size = 2).
    // - signer 3 > scan size 2 -> None.
    // - signer 1 <= scan size 2, but no commitment has quorum_index 1 -> None.
    // - signer 2 == scan size 2, present -> Some(index 2).
    let mut mined_partial = MockMined::new(&chain);
    for qi in [0i16, 2i16] {
        let base_h = interval + qi as u32;
        let mined_h = interval + mining_start + qi as u32;
        let base_hash = chain.hash(chain.ancestor(tip, base_h).unwrap());
        let qc =
            make_commitment(&params, LlmqType::Llmq60_75, base_hash, Some(qi), (qi + 10) as u8);
        mined_partial.add(
            LlmqType::Llmq60_75,
            MinedFamily::Rotated {
                quorum_index: qi,
            },
            base_h,
            mined_h,
            tip,
            Some(qc),
        );
    }
    let builder = QuorumProofBuilder::new(ctx, &mined_partial, &source, tip);
    assert!(builder.chainlock_signing_commitment(h_s3) == Ok(None));
    assert!(builder.chainlock_signing_commitment(h_s1) == Ok(None));
    assert_eq!(
        builder.chainlock_signing_commitment(h_s2).unwrap().and_then(|q| q.quorum_index()),
        Some(2)
    );

    // The full pool's rows with Llmq60_75 not enabled at start (no DIP0024) give None.
    let dep_off = TestDeployments {
        dip24_active: false,
    };
    let ctx_off =
        LlmqCtx::new(&params, &view, &dep_off, bls_ctx_after(&dep_off, Some(tip))).unwrap();
    let builder = QuorumProofBuilder::new(ctx_off, &mined_full, &source, tip);
    assert!(builder.chainlock_signing_commitment(h_s0) == Ok(None));
}

fn make_evo_sml_entry(
    pro_tx: [u8; 32],
    confirmed: [u8; 32],
    is_valid: bool,
    mn_type: RawMnType,
    version: u16,
    seed: u8,
) -> SmlEntry {
    SmlEntry {
        version,
        pro_reg_tx_hash: ProTxHash::from(pro_tx),
        confirmed_hash: BlockHash::from_lendian(confirmed),
        net_info: NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(
            AddrV1::from_bytes([seed; 16]),
            9999,
        ))),
        operator_key: [seed; 48],
        voting_key_id: [seed; 20],
        is_valid,
        mn_type,
        platform_http_port: 1443 + u16::from(seed),
        platform_node_id: PlatformNodeId::from_lendian([seed; 20]),
    }
}

#[test]
fn records_quorum_found_and_not_in_target_root() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 400);
    let at = chain.ancestor(tip, 350).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    let mut mined = MockMined::new(&chain);
    let h24 = chain.hash(chain.ancestor(tip, 24).unwrap());
    let h288 = chain.hash(chain.ancestor(tip, 288).unwrap());
    let qc1 = make_commitment(&params, LlmqType::Llmq50_60, h24, None, 1);
    let qc2 = make_commitment(&params, LlmqType::Llmq60_75, h288, Some(0), 2);
    mined.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, Some(qc1.clone()));
    mined.add(
        LlmqType::Llmq60_75,
        MinedFamily::Rotated {
            quorum_index: 0,
        },
        288,
        300,
        tip,
        Some(qc2.clone()),
    );

    let mut leaves = vec![commitment_hash(&qc1), commitment_hash(&qc2)];
    leaves.sort();
    let (quorum_root, mutated) = compute_merkle_root(leaves.clone());
    assert!(!mutated);

    let mut source = MockSource::default();
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 350, [0xaa; 32], quorum_root, 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // No quorum and zero node_count returns empty without error.
    assert!(builder.records(at, None, 0).expect("empty records").is_empty());

    // Quorum found: leaf hashes to active-set leaf and path verifies against quorum_root.
    let recs = builder
        .records(at, Some((qc2.quorum_hash(), LlmqType::Llmq60_75.to_base())), 0)
        .expect("quorum found");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind, 0);
    let mut expected_leaf = Vec::new();
    write_commitment(&qc2, &mut expected_leaf);
    assert_eq!(recs[0].leaf, expected_leaf);
    let leaf_hash = sha256d(&recs[0].leaf);
    assert!(leaf_hash == commitment_hash(&qc2));
    assert!(recs[0].path.verify(leaf_hash, quorum_root));
    assert_eq!(recs[0].path.index as usize, leaves.iter().position(|h| *h == leaf_hash).unwrap());

    // Not in target root by quorum hash.
    assert_proof_err(
        builder.records(at, Some((QuorumHash::from([0xee; 32]), LlmqType::Llmq60_75.to_base())), 0),
        "Requested quorum is not in the target root",
    );

    // Not in target root by llmq type.
    assert_proof_err(
        builder.records(at, Some((qc2.quorum_hash(), LlmqType::Llmq50_60.to_base())), 0),
        "Requested quorum is not in the target root",
    );
}

#[test]
fn records_evonode_skip_conditions_and_no_eligible() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let at = chain.ancestor(tip, 10).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);

    let invalid_evo = make_evo_sml_entry([0x01; 32], [0x11; 32], false, RawMnType::EVO, 2, 1);
    let unconfirmed_evo = make_evo_sml_entry([0x02; 32], [0x00; 32], true, RawMnType::EVO, 2, 2);
    let regular_mn = make_evo_sml_entry([0x03; 32], [0x33; 32], true, RawMnType::REGULAR, 2, 3);
    let eligible_evo = make_evo_sml_entry([0x04; 32], [0x44; 32], true, RawMnType::EVO, 2, 4);

    // Each skip condition alone gives "No eligible EvoNode records at target".
    for (label, entries) in [
        ("empty list", vec![]),
        ("invalid evo", vec![invalid_evo.clone()]),
        ("unconfirmed evo", vec![unconfirmed_evo.clone()]),
        ("non-evo regular", vec![regular_mn.clone()]),
        ("all ineligible", vec![invalid_evo.clone(), unconfirmed_evo.clone(), regular_mn.clone()]),
    ] {
        let mut sorted = entries.clone();
        sorted.sort_by_key(|e| *e.pro_reg_tx_hash.as_bytes());
        let leaves: Vec<[u8; 32]> = sorted.iter().map(|e| *e.hash().as_bytes()).collect();
        let (mn_root, mutated) = compute_merkle_root(leaves);
        assert!(!mutated, "{label}");
        let mut source = MockSource::default();
        source.mn_lists.insert(at, entries);
        source.blocks.insert(
            at,
            Some(make_block(
                vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mn_root, [0x22; 32], 0)],
                1,
            )),
        );
        let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
        assert_proof_err(builder.records(at, None, 1), "No eligible EvoNode records at target");
    }

    // With all three ineligible entries plus one eligible EvoNode, only the eligible entry is
    // returned and its path verifies against mn_root at index 3.
    let entries = vec![invalid_evo, unconfirmed_evo, regular_mn, eligible_evo.clone()];
    let leaves: Vec<[u8; 32]> = entries.iter().map(|e| *e.hash().as_bytes()).collect();
    let (mn_root, mutated) = compute_merkle_root(leaves);
    assert!(!mutated);
    let mut source = MockSource::default();
    source.mn_lists.insert(at, entries);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mn_root, [0x22; 32], 0)],
            2,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let recs = builder.records(at, None, 5).expect("eligible evo returned");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind, 1);
    let mut expected_leaf = Vec::new();
    eligible_evo.write_hashed(&mut expected_leaf);
    assert_eq!(recs[0].leaf, expected_leaf);
    assert_eq!(recs[0].path.index, 3);
    assert!(recs[0].path.verify(sha256d(&recs[0].leaf), mn_root));

    // The cap counts included records, not list positions: one record past three skipped entries.
    let one = builder.records(at, None, 1).expect("one eligible evo returned");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].path.index, 3);
}

#[test]
fn records_evonode_list_order_and_node_count_cap() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let at = chain.ancestor(tip, 10).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);

    // Byte 0 decides order before byte 31 (SML sorts by internal proRegTxHash bytes).
    let mut h1 = [0u8; 32];
    h1[0] = 0x01;
    h1[31] = 0xff;
    let mut h2 = [0u8; 32];
    h2[0] = 0x02;
    let mut h3 = [0u8; 32];
    h3[0] = 0x03;
    let mut h4 = [0u8; 32];
    h4[0] = 0x04;

    let e1 = make_evo_sml_entry(h1, [0x11; 32], true, RawMnType::EVO, 2, 1);
    let e2 = make_evo_sml_entry(h2, [0x22; 32], true, RawMnType::EVO, 3, 2);
    let e3 = make_evo_sml_entry(h3, [0x33; 32], true, RawMnType::EVO, 2, 3);
    let e4 = make_evo_sml_entry(h4, [0x44; 32], true, RawMnType::EVO, 3, 4);

    let ordered = [e1.clone(), e2.clone(), e3.clone(), e4.clone()];
    let leaves: Vec<[u8; 32]> = ordered.iter().map(|e| *e.hash().as_bytes()).collect();
    let (mn_root, mutated) = compute_merkle_root(leaves);
    assert!(!mutated);

    let mut source = MockSource::default();
    // Supply out of order to verify list order.
    source.mn_lists.insert(at, vec![e3, e1, e4, e2]);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 10, mn_root, [0x22; 32], 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // node_count cap stops at 2 in sorted list order.
    let capped = builder.records(at, None, 2).expect("capped records");
    assert_eq!(capped.len(), 2);
    for (idx, (rec, entry)) in capped.iter().zip(ordered.iter()).enumerate() {
        let mut expected = Vec::new();
        entry.write_hashed(&mut expected);
        assert_eq!(rec.kind, 1);
        assert_eq!(rec.leaf, expected);
        assert_eq!(rec.path.index, idx as u32);
        assert!(rec.path.verify(sha256d(&rec.leaf), mn_root));
    }

    // Requesting more than available returns all 4 in sorted list order.
    let all = builder.records(at, None, 10).expect("all records");
    assert_eq!(all.len(), 4);
    for (idx, (rec, entry)) in all.iter().zip(ordered.iter()).enumerate() {
        let mut expected = Vec::new();
        entry.write_hashed(&mut expected);
        assert_eq!(rec.leaf, expected);
        assert_eq!(rec.path.index, idx as u32);
        assert!(rec.path.verify(sha256d(&rec.leaf), mn_root));
    }
}

#[test]
fn records_quorum_before_nodes_and_error_propagation() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 80);
    let at = chain.ancestor(tip, 70).unwrap();
    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: false,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    let h24 = chain.hash(chain.ancestor(tip, 24).unwrap());
    let qc = make_commitment(&params, LlmqType::Llmq50_60, h24, None, 1);
    let mut mined = MockMined::new(&chain);
    mined.add(LlmqType::Llmq50_60, MinedFamily::NonRotated, 24, 34, tip, Some(qc.clone()));
    let quorum_root = commitment_hash(&qc);

    let e1 = make_evo_sml_entry([0x01; 32], [0x11; 32], true, RawMnType::EVO, 2, 1);
    let e2 = make_evo_sml_entry([0x02; 32], [0x22; 32], true, RawMnType::EVO, 2, 2);
    let mn_leaves = vec![*e1.hash().as_bytes(), *e2.hash().as_bytes()];
    let (mn_root, mutated) = compute_merkle_root(mn_leaves);
    assert!(!mutated);

    let mut source = MockSource::default();
    source.mn_lists.insert(at, vec![e1, e2]);
    source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 70, mn_root, quorum_root, 0)],
            1,
        )),
    );
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Quorum records come before node records.
    let both = builder
        .records(at, Some((qc.quorum_hash(), LlmqType::Llmq50_60.to_base())), 2)
        .expect("quorum and nodes");
    assert_eq!(both.len(), 3);
    assert_eq!(both[0].kind, 0);
    assert!(both[0].path.verify(sha256d(&both[0].leaf), quorum_root));
    assert_eq!(both[1].kind, 1);
    assert!(both[1].path.verify(sha256d(&both[1].leaf), mn_root));
    assert_eq!(both[2].kind, 1);
    assert!(both[2].path.verify(sha256d(&both[2].leaf), mn_root));

    // masternode_leaves_at store fault propagates.
    let mn_fault_source = MockSource {
        blocks: source.blocks.clone(),
        mn_list_fault: true,
        ..Default::default()
    };
    let mn_fault_builder = QuorumProofBuilder::new(ctx, &mined, &mn_fault_source, tip);
    assert_eq!(
        mn_fault_builder.records(at, None, 1),
        Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );

    // masternode_leaves_at root mismatch propagates.
    let mut bad_mn_source = MockSource {
        blocks: source.blocks.clone(),
        ..Default::default()
    };
    bad_mn_source
        .mn_lists
        .insert(at, vec![make_evo_sml_entry([0x09; 32], [0x99; 32], true, RawMnType::EVO, 2, 9)]);
    let bad_mn_builder = QuorumProofBuilder::new(ctx, &mined, &bad_mn_source, tip);
    assert_proof_err(bad_mn_builder.records(at, None, 1), "masternode root mismatch");

    // active_commitments error propagates.
    let mut bad_q_source = MockSource::default();
    bad_q_source.blocks.insert(
        at,
        Some(make_block(
            vec![make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 70, mn_root, [0xee; 32], 0)],
            2,
        )),
    );
    let bad_q_builder = QuorumProofBuilder::new(ctx, &mined, &bad_q_source, tip);
    assert_proof_err(
        bad_q_builder.records(at, Some((qc.quorum_hash(), LlmqType::Llmq50_60.to_base())), 0),
        "active quorum root mismatch",
    );
}
