use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::primitives::{
    Block, BlockHash, BlockHeader, MerkleRoot, OutPoint, P2pCommitment, Transaction, Tx, TxHash,
    TxIn, TxOut, TxRef, TxType, core_serialize, header_bytes, write_commitment,
};
use dash_consensus::{BlockId, ChainAncestry, HeaderCtx};
use dash_num::{Arith256, CompactTarget};
use dash_params::{ChainSetup, LlmqType, Network};
use dash_primitives::QuorumHash;
use dash_types::Numeric as _;

use crate::bls::bls_ctx_after;
use crate::cbtx::CBTX_VERSION_CLSIG_AND_BALANCE;
use crate::cbtx::historical::{
    Carrier, CarrierEntry, CarrierSource, CoinbaseClReader, HistoricalClError,
};
use crate::llmq::{
    CompleteChain, LlmqCtx, LlmqError, MinedCommitment, MinedCommitmentReader, MinedFamily,
    MinedIndexEntry,
};
use crate::sml::SmlEntry;
use crate::testkit::MemChain;

use super::build_tests::{
    MockMined, MockSource, TestDeployments, TestErr, assert_proof_err, make_block,
    make_coinbase_tx, make_commitment, make_null_commitment, make_spend_tx, network_params,
    non_rotated_score,
};
use super::codec_tests::basic_and_legacy_sigs;
use super::parse_tests::sign_test_cert_bytes;
use super::{
    MAX_PROOF_HEADERS, ProofBuildError, ProofHeader, ProofSource, ProofTransaction,
    QuorumProofBuilder,
};

struct MockCarrierSource<'a> {
    chain: &'a MemChain,
    tip: BlockId,
    chainlocks: BTreeMap<u32, [u8; 96]>,
    errors: BTreeMap<i32, HistoricalClError>,
    is_interrupted: bool,
}

impl<'a> MockCarrierSource<'a> {
    fn new(chain: &'a MemChain, tip: BlockId) -> Self {
        Self {
            chain,
            tip,
            chainlocks: BTreeMap::new(),
            errors: BTreeMap::new(),
            is_interrupted: false,
        }
    }

    fn set(&mut self, cert_height: u32, signature: [u8; 96]) {
        self.chainlocks.insert(cert_height, signature);
    }

    fn set_err(&mut self, carrier_height: u32, err: HistoricalClError) {
        self.errors.insert(carrier_height as i32, err);
    }
}

impl CarrierSource for MockCarrierSource<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        let h = u32::try_from(height).ok()?;
        let id = self.chain.ancestor(self.tip, h)?;
        Some(Carrier {
            height,
            hash: self.chain.hash(id),
            id,
        })
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        if let Some(err) = self.errors.get(&carrier.height) {
            return Err(*err);
        }
        let carrier_h = u32::try_from(carrier.height).unwrap_or(0);
        match self.chainlocks.range(..carrier_h).next_back() {
            Some((&cert_h, &signature)) => Ok(CarrierEntry {
                height_diff: carrier_h - cert_h - 1,
                signature,
            }),
            None => Ok(CarrierEntry {
                height_diff: 0,
                signature: [0u8; 96],
            }),
        }
    }

    fn interrupted(&self) -> bool {
        self.is_interrupted
    }
}

fn commitment_payload(height: u32, qc: &P2pCommitment, trailing: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    write_commitment(qc, &mut payload);
    payload.extend_from_slice(trailing);
    payload
}

fn make_commitment_tx(height: u32, qc: &P2pCommitment, trailing: &[u8]) -> TxRef {
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::QuorumCommitment,
        vec![],
        vec![],
        0,
        commitment_payload(height, qc, trailing),
    )))
}

fn make_padded_commitment_tx(height: u32, qc: &P2pCommitment, pad_script_len: usize) -> TxRef {
    let input = TxIn::new(
        OutPoint::new(TxHash::from_lendian([0x55; 32]), 0),
        vec![0x51; pad_script_len].into(),
        0,
    );
    let output = TxOut::from_duffs(0, vec![0x6a].into());
    Arc::new(Tx::new(Transaction::new(
        3,
        TxType::QuorumCommitment,
        vec![input],
        vec![output],
        0,
        commitment_payload(height, qc, &[]),
    )))
}

fn make_header_for_height(height: u32) -> ProofHeader {
    let raw = BlockHeader::new(
        1,
        BlockHash::from_lendian([0x22; 32]),
        MerkleRoot::from_lendian([0x33; 32]),
        1_700_000_000 + height,
        0x1d00_ffff,
        height,
    );
    ProofHeader(header_bytes(&raw))
}

fn sign_cert_bytes(
    seed: u8,
    height: u32,
    header: ProofHeader,
    kind: LlmqType,
    quorum_hash: &QuorumHash,
) -> [u8; 96] {
    let ikm = [seed.max(1); 32];
    sign_test_cert_bytes(&ikm, height, header, kind, quorum_hash)
}

fn route_params(signing_active_quorum_count: u16) -> ChainSetup {
    let mut params = network_params(Network::Testnet3);
    let llmq = params.consensus.llmq_mut(LlmqType::Llmq50_60).expect("Llmq50_60");
    llmq.dkg_interval = 1;
    llmq.dkg_mining_window_start = 0;
    llmq.dkg_mining_window_end = 1;
    llmq.signing_active_quorum_count = signing_active_quorum_count;
    llmq.keep_old_connections = signing_active_quorum_count;
    llmq.keep_old_keys = signing_active_quorum_count;
    params
}

fn populate_headers_and_lookup(chain: &MemChain, tip: BlockId, source: &mut MockSource) {
    let tip_h = chain.header(tip).height;
    for h in 0..=tip_h {
        let id = chain.ancestor(tip, h).expect("ancestor");
        source.by_hash.insert(*chain.hash(id).as_bytes(), id);
        source.headers.insert(id, make_header_for_height(h));
    }
}

fn add_mined_quorum(
    params: &ChainSetup,
    tip: BlockId,
    mined: &mut MockMined<'_>,
    source: &mut MockSource,
    base_h: u32,
    mined_h: u32,
    seed: u8,
) -> P2pCommitment {
    let chain = mined.chain;
    let kind = params.consensus.llmq_type_chain_locks;
    let base_hash = chain.hash(chain.ancestor(tip, base_h).expect("base ancestor"));
    let qc = make_commitment(params, kind, base_hash, None, seed);
    mined.add(kind, MinedFamily::NonRotated, base_h, mined_h, tip, Some(qc.clone()));
    let mined_id = chain.ancestor(tip, mined_h).expect("mined ancestor");
    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, mined_h, [0xaa; 32], [0xbb; 32], 0);
    let qtx = make_commitment_tx(mined_h, &qc, &[]);
    let block = make_block(vec![cb, qtx], mined_h);
    source.headers.insert(mined_id, ProofHeader(header_bytes(block.header().raw())));
    source.blocks.insert(mined_id, Some(block));
    qc
}

fn assert_cl_err<T>(res: Result<T, ProofBuildError<TestErr>>, expected: &str) {
    match res {
        Err(ProofBuildError::ChainLock(err)) => assert_eq!(err.to_string(), expected),
        Err(other) => panic!("expected ChainLock({expected:?}), got {other:?}"),
        Ok(_) => panic!("expected ChainLock({expected:?}), got Ok"),
    }
}

#[test]
fn on_branch_tip_ancestor_fork_and_above_tip() {
    let params = network_params(Network::Testnet3);
    let mut chain = MemChain::new();
    let fork_base = chain.extend(chain.genesis(), 10);
    let tip = chain.extend(fork_base, 10); // height 20
    let fork_same_height = chain.extend(fork_base, 5); // height 15, off branch
    let fork_above_tip = chain.extend(fork_same_height, 10); // height 25, above tip

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_eq!(builder.on_branch(chain.genesis()), Ok(true));
    assert_eq!(builder.on_branch(fork_base), Ok(true));
    assert_eq!(builder.on_branch(tip), Ok(true));
    assert_eq!(builder.on_branch(fork_same_height), Ok(false));
    assert_eq!(builder.on_branch(fork_above_tip), Ok(false));
}

#[test]
fn mined_commitment_block_on_branch_off_branch_missing_null_and_unknown_hash() {
    let params = network_params(Network::Testnet3);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let fork_base = chain.extend(chain.genesis(), 10);
    let tip = chain.extend(fork_base, 20); // height 30
    let fork_block = chain.extend(fork_base, 8); // height 18, off tip's branch

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();

    let mut mined = MockMined::new(&chain);
    mined.expected_tip = Some(tip);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);
    source.by_hash.insert(*chain.hash(fork_block).as_bytes(), fork_block);

    // On tip's branch: returns Some(mined_id).
    let base_ok = chain.ancestor(tip, 12).unwrap();
    let mined_ok = chain.ancestor(tip, 20).unwrap();
    let qc_ok = make_commitment(&params, kind, chain.hash(base_ok), None, 1);
    mined.add(kind, MinedFamily::NonRotated, 12, 20, tip, Some(qc_ok.clone()));

    // Off tip's branch: lookup gives fork_block, which is not tip's ancestor at height 18.
    let base_off = chain.ancestor(tip, 13).unwrap();
    let qc_off = make_commitment(&params, kind, chain.hash(base_off), None, 2);
    mined.commitments.insert(
        (kind.to_base(), *qc_off.quorum_hash().as_bytes()),
        Some((Arc::new(qc_off.clone()), chain.hash(fork_block))),
    );

    // Null commitment: returns None.
    let base_null = chain.ancestor(tip, 14).unwrap();
    let qc_null = make_null_commitment(&params, kind, chain.hash(base_null));
    mined.add(kind, MinedFamily::NonRotated, 14, 21, tip, Some(qc_null.clone()));

    // Unknown mined hash (lookup returns None): returns None.
    let base_unk = chain.ancestor(tip, 15).unwrap();
    let qc_unk = make_commitment(&params, kind, chain.hash(base_unk), None, 3);
    mined.commitments.insert(
        (kind.to_base(), *qc_unk.quorum_hash().as_bytes()),
        Some((Arc::new(qc_unk.clone()), BlockHash::from_lendian([0x77; 32]))),
    );

    // No record at all: returns None.
    let missing_qhash = QuorumHash::from([0x88; 32]);

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_eq!(builder.mined_commitment_block(kind, &qc_ok.quorum_hash()), Ok(Some(mined_ok)));
    assert_eq!(builder.mined_commitment_block(kind, &qc_off.quorum_hash()), Ok(None));
    assert_eq!(builder.mined_commitment_block(kind, &qc_null.quorum_hash()), Ok(None));
    assert_eq!(builder.mined_commitment_block(kind, &qc_unk.quorum_hash()), Ok(None));
    assert_eq!(builder.mined_commitment_block(kind, &missing_qhash), Ok(None));

    // Store fault in lookup propagates.
    source.lookup_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_eq!(
        builder.mined_commitment_block(kind, &qc_ok.quorum_hash()),
        Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

#[test]
fn mining_transaction_block_unavailable_and_fault() {
    let params = network_params(Network::Testnet3);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let mined_id = chain.ancestor(tip, 15).unwrap();
    let qhash = QuorumHash::from(*chain.hash(chain.ancestor(tip, 10).unwrap()).as_bytes());

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(
        builder.mining_transaction(mined_id, kind, &qhash),
        "mining block unavailable",
    );

    source.read_block_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_eq!(
        builder.mining_transaction(mined_id, kind, &qhash),
        Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

#[test]
fn mining_transaction_finds_match_skipping_non_matches_and_verifies() {
    let params = network_params(Network::Testnet3);
    let kind = LlmqType::Llmq50_60;
    let other_kind = LlmqType::Llmq400_60;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 30);
    let mined_id = chain.ancestor(tip, 25).unwrap();
    let base_hash = chain.hash(chain.ancestor(tip, 15).unwrap());
    let other_hash = chain.hash(chain.ancestor(tip, 16).unwrap());

    let target_qc = make_commitment(&params, kind, base_hash, None, 4);
    let other_hash_qc = make_commitment(&params, kind, other_hash, None, 5);
    let other_kind_qc = make_commitment(&params, other_kind, base_hash, None, 6);
    let null_qc = make_null_commitment(&params, kind, base_hash);

    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, 25, [0xaa; 32], [0xbb; 32], 0);
    let spend = make_spend_tx(1);
    let short_payload = Arc::new(Tx::new(Transaction::new(
        3,
        TxType::QuorumCommitment,
        vec![],
        vec![],
        0,
        vec![1, 0, 25, 0, 0, 0],
    )));
    let wrong_kind_tx = make_commitment_tx(25, &other_kind_qc, &[]);
    let wrong_hash_tx = make_commitment_tx(25, &other_hash_qc, &[]);
    let null_tx = make_commitment_tx(25, &null_qc, &[]);
    let trailing_tx = make_commitment_tx(25, &target_qc, &[0x00]);
    let matching_tx = make_commitment_tx(25, &target_qc, &[]);
    let second_match_tx = make_padded_commitment_tx(25, &target_qc, 4);

    let block = make_block(
        vec![
            cb,
            spend,
            short_payload,
            wrong_kind_tx,
            wrong_hash_tx,
            null_tx,
            trailing_tx,
            matching_tx.clone(),
            second_match_tx,
        ],
        99,
    );
    let block_header = ProofHeader(header_bytes(block.header().raw()));

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    source.blocks.insert(mined_id, Some(block));
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    let proof_tx = builder
        .mining_transaction(mined_id, kind, &target_qc.quorum_hash())
        .expect("matching mining tx found");
    assert_eq!(proof_tx.path.index, 7);
    assert_ne!(proof_tx.path.index, 0);
    assert!(proof_tx.verify(&block_header));
    assert!(proof_tx.transaction == core_serialize(matching_tx.as_ref()));
}

#[test]
fn mining_transaction_skips_index_zero_and_reports_unavailable() {
    let params = network_params(Network::Testnet3);
    let kind = LlmqType::Llmq50_60;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 20);
    let at_zero_only = chain.ancestor(tip, 15).unwrap();
    let empty_block_id = chain.ancestor(tip, 16).unwrap();
    let decoys_only_id = chain.ancestor(tip, 17).unwrap();

    let base_hash = chain.hash(chain.ancestor(tip, 10).unwrap());
    let target_qc = make_commitment(&params, kind, base_hash, None, 7);
    let matching_tx = make_commitment_tx(15, &target_qc, &[]);
    let trailing_tx = make_commitment_tx(17, &target_qc, &[0x42]);
    let null_tx = make_commitment_tx(17, &make_null_commitment(&params, kind, base_hash), &[]);

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    source.blocks.insert(at_zero_only, Some(make_block(vec![matching_tx, make_spend_tx(2)], 1)));
    source.blocks.insert(empty_block_id, Some(make_block(vec![], 2)));
    source
        .blocks
        .insert(decoys_only_id, Some(make_block(vec![make_spend_tx(1), trailing_tx, null_tx], 3)));
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    assert_proof_err(
        builder.mining_transaction(at_zero_only, kind, &target_qc.quorum_hash()),
        "mining transaction unavailable",
    );
    assert_proof_err(
        builder.mining_transaction(empty_block_id, kind, &target_qc.quorum_hash()),
        "mining transaction unavailable",
    );
    assert_proof_err(
        builder.mining_transaction(decoys_only_id, kind, &target_qc.quorum_hash()),
        "mining transaction unavailable",
    );
}

#[test]
fn route_already_seed_and_one_and_two_links() {
    let params = route_params(1);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 120);
    let checkpoint = chain.ancestor(tip, 30).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // q0 (seed) mined at 25 (<= checkpoint 30), q1 mined at 50, q2 mined at 80.
    let q0 = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 25, 1);
    let q1 = add_mined_quorum(&params, tip, &mut mined, &mut source, 45, 50, 2);
    let q2 = add_mined_quorum(&params, tip, &mut mined, &mut source, 75, 80, 3);

    let mut seeds = BTreeSet::new();
    seeds.insert(q0.quorum_hash());

    // Already a seed -> empty links, needed unchanged.
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(120, 1, MockCarrierSource::new(&chain, tip));
    let zero_links = builder
        .route(&mut reader, checkpoint, 100, &seeds, q0.clone())
        .expect("route succeeds")
        .expect("route exists");
    assert!(zero_links.links.is_empty());
    assert!(zero_links.needed.quorum_hash() == q0.quorum_hash());

    // One-link route: needed = q1 (mined at 50), cert at 52 signed by q0.
    let mut carriers = MockCarrierSource::new(&chain, tip);
    let hdr52 = source.headers[&chain.ancestor(tip, 52).unwrap()];
    carriers.set(52, sign_cert_bytes(1, 52, hdr52, kind, &q0.quorum_hash()));
    // Two-link route also needs cert for q2 (mined at 80) at 81 signed by q1.
    let hdr81 = source.headers[&chain.ancestor(tip, 81).unwrap()];
    carriers.set(81, sign_cert_bytes(2, 81, hdr81, kind, &q1.quorum_hash()));

    let mut reader = CoinbaseClReader::new(120, 1, carriers);
    let one = builder
        .route(&mut reader, checkpoint, 70, &seeds, q1.clone())
        .expect("one-link route succeeds")
        .expect("one-link route exists");
    assert_eq!(one.links.len(), 1);
    assert_eq!(one.links[0].certificate.height, 52);
    assert!(one.links[0].certificate.verify(&q0, 30, kind));
    assert_eq!(one.links[0].ancestors.len(), 2);
    assert!(one.needed.quorum_hash() == q0.quorum_hash());

    let two = builder
        .route(&mut reader, checkpoint, 100, &seeds, q2)
        .expect("two-link route succeeds")
        .expect("two-link route exists");
    assert_eq!(two.links.len(), 2);
    // Links are in loop order (target side first, seed side last).
    assert_eq!(two.links[0].certificate.height, 81);
    assert!(two.links[0].certificate.verify(&q1, 30, kind));
    assert_eq!(two.links[1].certificate.height, 52);
    assert!(two.links[1].certificate.verify(&q0, 30, kind));
    assert!(two.needed.quorum_hash() == q0.quorum_hash());
}

#[test]
fn route_returns_none_when_needed_mined_at_or_below_checkpoint() {
    let params = route_params(1);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 80);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    let q_below = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 35, 1);
    let q_at = add_mined_quorum(&params, tip, &mut mined, &mut source, 25, 40, 2);
    let seeds = BTreeSet::new();

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(80, 1, MockCarrierSource::new(&chain, tip));
    assert!(builder.route(&mut reader, checkpoint, 70, &seeds, q_below) == Ok(None));
    assert!(builder.route(&mut reader, checkpoint, 70, &seeds, q_at) == Ok(None));
}

#[test]
fn route_errors_unavailable_interrupted_no_route_and_reader_propagation() {
    let params = route_params(1);
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 100);
    let checkpoint = chain.ancestor(tip, 30).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    let q_seed = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 25, 1);
    let q_ok = add_mined_quorum(&params, tip, &mut mined, &mut source, 45, 50, 2);
    let q_unmined = make_commitment(
        &params,
        params.consensus.llmq_type_chain_locks,
        chain.hash(chain.ancestor(tip, 60).unwrap()),
        None,
        3,
    );
    let mut seeds = BTreeSet::new();
    seeds.insert(q_seed.quorum_hash());

    // 1. "mining block unavailable" when mined_commitment_block returns None.
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(100, 1, MockCarrierSource::new(&chain, tip));
    assert_proof_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_unmined),
        "mining block unavailable",
    );

    // 2. "no B-only route within proof budget" when there are no ChainLocks.
    assert_proof_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok.clone()),
        "no B-only route within proof budget",
    );

    // 3. "proof construction interrupted" when source.interrupted() is true.
    source.is_interrupted = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    assert_proof_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok.clone()),
        "proof construction interrupted",
    );
    source.is_interrupted = false;

    // 4. Reader interrupted error propagates with Core's exact text.
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut interrupted_carriers = MockCarrierSource::new(&chain, tip);
    interrupted_carriers.is_interrupted = true;
    let mut reader = CoinbaseClReader::new(100, 1, interrupted_carriers);
    assert_cl_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok.clone()),
        "ChainLock lookup interrupted",
    );

    // 5. Reader budget exhausted error propagates with Core's exact text.
    let mut budget_carriers = MockCarrierSource::new(&chain, tip);
    budget_carriers.set_err(51, HistoricalClError::BudgetExhausted);
    let mut reader = CoinbaseClReader::new(100, 1, budget_carriers);
    assert_cl_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok.clone()),
        "ChainLock lookup budget exhausted",
    );

    // 6. Entry.signed() malleable and invalid-scheme signature errors propagate with Core's texts.
    let mut bad_sig_carriers = MockCarrierSource::new(&chain, tip);
    bad_sig_carriers.set(50, [0xff; 96]);
    let mut reader = CoinbaseClReader::new(100, 1, bad_sig_carriers);
    assert_cl_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok.clone()),
        "malleable BLS object",
    );

    let (_, legacy_sig) = basic_and_legacy_sigs();
    let mut legacy_sig_carriers = MockCarrierSource::new(&chain, tip);
    legacy_sig_carriers.set(50, legacy_sig);
    let mut reader = CoinbaseClReader::new(100, 1, legacy_sig_carriers);
    assert_cl_err(
        builder.route(&mut reader, checkpoint, 90, &seeds, q_ok),
        "Invalid historical ChainLock signature",
    );
}

#[test]
fn route_choice_lower_score_wins() {
    let params = route_params(2);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 180);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // q_far (seed) mined at 35 (<= checkpoint 40 -> progress = 120 - 40 = 80).
    // q_near mined at 105 (progress = 120 - 105 = 15).
    // needed mined at 120.
    // Find base_near so that at height 120 q_near is selected and at height 121 q_far is selected.
    let q_far_hash = QuorumHash::from(*chain.hash(chain.ancestor(tip, 30).unwrap()).as_bytes());
    let base_near_h = (50..95u32)
        .find(|&bh| {
            let near_hash =
                QuorumHash::from(*chain.hash(chain.ancestor(tip, bh).unwrap()).as_bytes());
            non_rotated_score(kind, &near_hash, 120) < non_rotated_score(kind, &q_far_hash, 120)
                && non_rotated_score(kind, &q_far_hash, 121)
                    < non_rotated_score(kind, &near_hash, 121)
        })
        .expect("base height giving q_near at 120 and q_far at 121");

    let q_far = add_mined_quorum(&params, tip, &mut mined, &mut source, 30, 35, 1);
    let q_near = add_mined_quorum(&params, tip, &mut mined, &mut source, base_near_h, 105, 2);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 115, 120, 3);

    // Both q_far and q_near are in seeds so the route terminates in 1 link regardless of winner.
    let mut seeds = BTreeSet::new();
    seeds.insert(q_far.quorum_hash());
    seeds.insert(q_near.quorum_hash());

    let mut carriers = MockCarrierSource::new(&chain, tip);
    let hdr120 = source.headers[&chain.ancestor(tip, 120).unwrap()];
    let hdr121 = source.headers[&chain.ancestor(tip, 121).unwrap()];
    // Height 120: cost = base, progress = 15 -> higher score (~27).
    carriers.set(120, sign_cert_bytes(2, 120, hdr120, kind, &q_near.quorum_hash()));
    // Height 121: cost = base + 80, progress = 80 -> much lower score (~6).
    carriers.set(121, sign_cert_bytes(1, 121, hdr121, kind, &q_far.quorum_hash()));

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(180, 1, carriers);
    let route = builder
        .route(&mut reader, checkpoint, 150, &seeds, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    assert_eq!(route.links[0].certificate.height, 121);
    assert!(route.needed.quorum_hash() == q_far.quorum_hash());
}

#[test]
fn route_choice_progress_floors_at_checkpoint() {
    let params = route_params(2);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 180);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // needed is mined at 120 with base cost C. q_near, mined at 45, scores C / 75 at 120.
    // q_far, a seed mined at 5 below checkpoint 40, scores (C + 80) / 80 at 121, so q_near wins
    // while C < 1200. Measuring q_far's progress from its own height (115) would pick it for C > 150.
    let hash_at =
        |h: u32| QuorumHash::from(*chain.hash(chain.ancestor(tip, h).unwrap()).as_bytes());
    let (far_base, near_base) = (1..5u32)
        .flat_map(|f| (6..45u32).map(move |n| (f, n)))
        .find(|&(f, n)| {
            non_rotated_score(kind, &hash_at(n), 120) < non_rotated_score(kind, &hash_at(f), 120)
                && non_rotated_score(kind, &hash_at(f), 121)
                    < non_rotated_score(kind, &hash_at(n), 121)
        })
        .expect("base heights giving q_near at 120 and q_far at 121");

    let q_far = add_mined_quorum(&params, tip, &mut mined, &mut source, far_base, 5, 1);
    let q_near = add_mined_quorum(&params, tip, &mut mined, &mut source, near_base, 45, 2);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 115, 120, 3);

    let needed_block = source.blocks[&chain.ancestor(tip, 120).unwrap()].clone().unwrap();
    let mining = ProofTransaction::build(&needed_block, 1).expect("mining tx");
    let cost = 180 + 4 + mining.transaction.len() + 9 + 32 * mining.path.siblings.len() + 2;
    assert!(150 < cost && cost < 1200, "base cost {cost} must lie in (150, 1200)");

    let mut seeds = BTreeSet::new();
    seeds.insert(q_far.quorum_hash());
    seeds.insert(q_near.quorum_hash());

    let hdr120 = source.headers[&chain.ancestor(tip, 120).unwrap()];
    let hdr121 = source.headers[&chain.ancestor(tip, 121).unwrap()];
    let carriers = || {
        let mut carriers = MockCarrierSource::new(&chain, tip);
        carriers.set(120, sign_cert_bytes(2, 120, hdr120, kind, &q_near.quorum_hash()));
        carriers.set(121, sign_cert_bytes(1, 121, hdr121, kind, &q_far.quorum_hash()));
        carriers
    };

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(180, 1, carriers());
    let route = builder
        .route(&mut reader, checkpoint, 150, &seeds, q_needed.clone())
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    assert_eq!(route.links[0].certificate.height, 120);
    assert!(route.needed.quorum_hash() == q_near.quorum_hash());

    source.header_fault = true;
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(180, 1, carriers());
    assert_eq!(
        builder.route(&mut reader, checkpoint, 150, &seeds, q_needed),
        Err(ProofBuildError::Llmq(LlmqError::View(TestErr::Fault)))
    );
}

fn equal_cost_route(extra: usize) -> (u32, bool) {
    let params = route_params(2);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 250);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // Make needed's mining link base cost 80 * k + extra.
    // Cost at height M is: 180 + 4 + tx.len() + 9 + 32 * 1 + 2 = 227 + tx.len().
    // We want 227 + tx.len() == 480 => tx.len() == 253 (or 560 => 333, etc.).
    let needed_h = 200u32;
    let needed_id = chain.ancestor(tip, needed_h).unwrap();
    let needed_base = chain.hash(chain.ancestor(tip, 195).unwrap());
    let q_needed = make_commitment(&params, kind, needed_base, None, 3);
    let unpadded_len =
        core_serialize(make_padded_commitment_tx(needed_h, &q_needed, 0).as_ref()).len();
    let base_without_pad = 180 + 4 + unpadded_len + 9 + 32 + 2;
    let target_cost = ((base_without_pad / 80) + 1) * 80 + extra;
    let pad = target_cost - base_without_pad;
    let cb = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, needed_h, [0xaa; 32], [0xbb; 32], 0);
    let qtx = make_padded_commitment_tx(needed_h, &q_needed, pad);
    let block = make_block(vec![cb, qtx], needed_h);
    let proof_tx = ProofTransaction::build(&block, 1).expect("padded mining tx");
    let cost0 = 180 + 4 + proof_tx.transaction.len() + 9 + 32 * proof_tx.path.siblings.len() + 2;
    assert_eq!(cost0 % 80, extra, "base cost must be 80 * k + extra");
    let k = (cost0 / 80) as u32;
    // Route 1 at needed_h (cost = 80*k + extra) with progress = 10*k: score 8.0 when extra is 0.
    // Route 2 at needed_h + 1 (cost = 80*(k+1) + extra) with progress = 10*(k+1): 8.0 as well.
    let prev_first_h = needed_h - 10 * k;
    let prev_second_h = needed_h - 10 * (k + 1);
    assert!(prev_second_h > 40, "both previous heights must sit above checkpoint");

    // Pick base heights so prev_first wins at needed_h and prev_second wins at needed_h + 1.
    let base_second_h = 45u32;
    let second_qhash =
        QuorumHash::from(*chain.hash(chain.ancestor(tip, base_second_h).unwrap()).as_bytes());
    let base_first_h = (46..prev_second_h)
        .find(|&bh| {
            let first_qhash =
                QuorumHash::from(*chain.hash(chain.ancestor(tip, bh).unwrap()).as_bytes());
            non_rotated_score(kind, &first_qhash, needed_h as i32)
                < non_rotated_score(kind, &second_qhash, needed_h as i32)
                && non_rotated_score(kind, &second_qhash, (needed_h + 1) as i32)
                    < non_rotated_score(kind, &first_qhash, (needed_h + 1) as i32)
        })
        .expect("base height giving equal-score tie across needed_h and needed_h + 1");

    let q_second =
        add_mined_quorum(&params, tip, &mut mined, &mut source, base_second_h, prev_second_h, 1);
    let q_first =
        add_mined_quorum(&params, tip, &mut mined, &mut source, base_first_h, prev_first_h, 2);
    mined.add(kind, MinedFamily::NonRotated, 195, needed_h, tip, Some(q_needed.clone()));
    source.headers.insert(needed_id, ProofHeader(header_bytes(block.header().raw())));
    source.blocks.insert(needed_id, Some(block));

    let mut seeds = BTreeSet::new();
    seeds.insert(q_first.quorum_hash());
    seeds.insert(q_second.quorum_hash());

    let mut carriers = MockCarrierSource::new(&chain, tip);
    let hdr0 = source.headers[&chain.ancestor(tip, needed_h).unwrap()];
    let hdr1 = source.headers[&chain.ancestor(tip, needed_h + 1).unwrap()];
    carriers.set(needed_h, sign_cert_bytes(2, needed_h, hdr0, kind, &q_first.quorum_hash()));
    carriers
        .set(needed_h + 1, sign_cert_bytes(1, needed_h + 1, hdr1, kind, &q_second.quorum_hash()));

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(250, 1, carriers);
    let route = builder
        .route(&mut reader, checkpoint, 230, &seeds, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    (route.links[0].certificate.height, route.needed.quorum_hash() == q_first.quorum_hash())
}

#[test]
fn route_choice_equal_score_keeps_first() {
    assert_eq!(equal_cost_route(0), (200, true));
}

// One byte more scores (80k + 1) / 10k at 200 and (80k + 81) / 10(k + 1) at 201, so 201 wins;
// a cost sum short by one or more bytes ties or keeps 200.
#[test]
fn route_choice_one_byte_more_takes_the_later_height() {
    assert_eq!(equal_cost_route(1), (201, false));
}

#[test]
fn route_choice_plus_eight_window_stops_only_after_best_found() {
    let params = route_params(3);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 200);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // needed mined at M = 120. At heights 128 and 129, start >= 120 so q_needed enters the
    // 3-quorum active pool alongside q_near and q_far.
    // Pick base heights so q_near wins at 121 (inside +8), and q_far wins over both q_near and
    // q_needed at 128 (boundary +8) and 129 (outside +8).
    let q_far_hash = QuorumHash::from(*chain.hash(chain.ancestor(tip, 30).unwrap()).as_bytes());
    let base_near_h = (50..105u32)
        .find(|&bh| {
            let near_hash =
                QuorumHash::from(*chain.hash(chain.ancestor(tip, bh).unwrap()).as_bytes());
            non_rotated_score(kind, &near_hash, 121) < non_rotated_score(kind, &q_far_hash, 121)
                && non_rotated_score(kind, &q_far_hash, 128)
                    < non_rotated_score(kind, &near_hash, 128)
                && non_rotated_score(kind, &q_far_hash, 129)
                    < non_rotated_score(kind, &near_hash, 129)
        })
        .expect("base height for q_near");
    let base_needed_h = (111..120u32)
        .chain(41..50u32)
        .find(|&bh| {
            let needed_hash =
                QuorumHash::from(*chain.hash(chain.ancestor(tip, bh).unwrap()).as_bytes());
            non_rotated_score(kind, &q_far_hash, 128) < non_rotated_score(kind, &needed_hash, 128)
                && non_rotated_score(kind, &q_far_hash, 129)
                    < non_rotated_score(kind, &needed_hash, 129)
        })
        .expect("base height for q_needed");

    let q_far = add_mined_quorum(&params, tip, &mut mined, &mut source, 30, 35, 1);
    let q_near = add_mined_quorum(&params, tip, &mut mined, &mut source, base_near_h, 110, 2);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, base_needed_h, 120, 3);

    let mut seeds = BTreeSet::new();
    seeds.insert(q_far.quorum_hash());
    seeds.insert(q_near.quorum_hash());

    let hdr121 = source.headers[&chain.ancestor(tip, 121).unwrap()];
    let hdr128 = source.headers[&chain.ancestor(tip, 128).unwrap()];
    let hdr129 = source.headers[&chain.ancestor(tip, 129).unwrap()];
    let sig121 = sign_cert_bytes(2, 121, hdr121, kind, &q_near.quorum_hash());
    let sig128 = sign_cert_bytes(1, 128, hdr128, kind, &q_far.quorum_hash());
    let sig129 = sign_cert_bytes(1, 129, hdr129, kind, &q_far.quorum_hash());

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // 1. Best exists inside +8 (at 121): search stops before 129 even though 129 scores lower.
    let mut c1 = MockCarrierSource::new(&chain, tip);
    c1.set(121, sig121);
    c1.set(129, sig129);
    let mut r1 = CoinbaseClReader::new(200, 1, c1);
    let out1 = builder
        .route(&mut r1, checkpoint, 160, &seeds, q_needed.clone())
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(out1.links[0].certificate.height, 121);
    assert!(out1.needed.quorum_hash() == q_near.quorum_hash());

    // 2. No best exists inside +8: search continues past M + 8 and picks 129.
    let mut c2 = MockCarrierSource::new(&chain, tip);
    c2.set(129, sig129);
    let mut r2 = CoinbaseClReader::new(200, 1, c2);
    let out2 = builder
        .route(&mut r2, checkpoint, 160, &seeds, q_needed.clone())
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(out2.links[0].certificate.height, 129);
    assert!(out2.needed.quorum_hash() == q_far.quorum_hash());

    // 3. Exactly M + 8 (128) is still inside the window and beats 121.
    let mut c3 = MockCarrierSource::new(&chain, tip);
    c3.set(121, sig121);
    c3.set(128, sig128);
    let mut r3 = CoinbaseClReader::new(200, 1, c3);
    let out3 = builder
        .route(&mut r3, checkpoint, 160, &seeds, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(out3.links[0].certificate.height, 128);
    assert!(out3.needed.quorum_hash() == q_far.quorum_hash());
}

#[test]
fn route_choice_skips_signer_equal_to_needed_and_previous_at_or_above_mined() {
    let params = route_params(1);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 140);
    let checkpoint = chain.ancestor(tip, 30).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // q_seed mined at 25.
    // q_needed mined at 60.
    // q_same_h mined at 60 (previous height == mined height).
    // q_after mined at 62 (previous height > mined height).
    // At height 60: start = 52 -> active signer is q_seed.
    // At height 68: start = 60 -> active signer is q_needed (same as needed -> skipped).
    // At height 70: start = 62 -> active signer is q_after (previous > mined -> skipped).
    let q_seed = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 25, 1);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 55, 60, 2);
    let q_after = add_mined_quorum(&params, tip, &mut mined, &mut source, 56, 62, 3);
    let mut seeds = BTreeSet::new();
    seeds.insert(q_seed.quorum_hash());
    seeds.insert(q_after.quorum_hash());

    let hdr68 = source.headers[&chain.ancestor(tip, 68).unwrap()];
    let hdr70 = source.headers[&chain.ancestor(tip, 70).unwrap()];
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Only signer == needed (at 68) and previous > mined (at 70) -> both skipped -> no route.
    let mut c_skip = MockCarrierSource::new(&chain, tip);
    c_skip.set(68, sign_cert_bytes(2, 68, hdr68, kind, &q_needed.quorum_hash()));
    c_skip.set(70, sign_cert_bytes(3, 70, hdr70, kind, &q_after.quorum_hash()));
    let mut r_skip = CoinbaseClReader::new(140, 1, c_skip);
    assert_proof_err(
        builder.route(&mut r_skip, checkpoint, 100, &seeds, q_needed.clone()),
        "no B-only route within proof budget",
    );

    // Also isolate previous height == mined height (another quorum mined in the same block 60).
    let mut mined_eq = MockMined::new(&chain);
    let mut source_eq = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source_eq);
    let q_needed_eq = add_mined_quorum(&params, tip, &mut mined_eq, &mut source_eq, 55, 60, 2);
    // Register q_peer as mined at 60 as well, and put it ahead in mined_index for height 68.
    let q_peer_hash = chain.hash(chain.ancestor(tip, 57).unwrap());
    let q_peer = make_commitment(&params, kind, q_peer_hash, None, 4);
    mined_eq.add(kind, MinedFamily::NonRotated, 57, 60, tip, Some(q_peer.clone()));
    // Remove q_needed_eq's row from mined_index so scan at 68 uniquely picks q_peer (mined at 60).
    mined_eq.rows.retain(|r| r.base_height != 55);
    let mut seeds_eq = BTreeSet::new();
    seeds_eq.insert(q_peer.quorum_hash());
    let mut c_eq = MockCarrierSource::new(&chain, tip);
    let hdr68_eq = source_eq.headers[&chain.ancestor(tip, 68).unwrap()];
    c_eq.set(68, sign_cert_bytes(4, 68, hdr68_eq, kind, &q_peer.quorum_hash()));
    let mut r_eq = CoinbaseClReader::new(140, 1, c_eq);
    let builder_eq = QuorumProofBuilder::new(ctx, &mined_eq, &source_eq, tip);
    assert_proof_err(
        builder_eq.route(&mut r_eq, checkpoint, 100, &seeds_eq, q_needed_eq),
        "no B-only route within proof budget",
    );
}

#[test]
fn route_choice_previous_at_or_below_checkpoint_seed_vs_non_seed() {
    let params = route_params(1);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 120);
    let checkpoint = chain.ancestor(tip, 40).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    // q_old mined at 35 (< checkpoint), q_at mined at 40 (== checkpoint), q_needed mined at 60.
    let q_old = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 35, 1);
    let q_at = add_mined_quorum(&params, tip, &mut mined, &mut source, 30, 40, 2);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 50, 60, 3);

    // At height 60, active signer is q_at (mined at 40 == checkpoint).
    let hdr60 = source.headers[&chain.ancestor(tip, 60).unwrap()];
    let sig60 = sign_cert_bytes(2, 60, hdr60, kind, &q_at.quorum_hash());
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Not in seeds -> skipped -> no route.
    let mut c1 = MockCarrierSource::new(&chain, tip);
    c1.set(60, sig60);
    let mut r1 = CoinbaseClReader::new(120, 1, c1);
    let mut only_old = BTreeSet::new();
    only_old.insert(q_old.quorum_hash());
    assert_proof_err(
        builder.route(&mut r1, checkpoint, 90, &only_old, q_needed.clone()),
        "no B-only route within proof budget",
    );

    // In seeds -> kept -> succeeds!
    let mut with_at = BTreeSet::new();
    with_at.insert(q_at.quorum_hash());
    let mut c2 = MockCarrierSource::new(&chain, tip);
    c2.set(60, sig60);
    let mut r2 = CoinbaseClReader::new(120, 1, c2);
    let route = builder
        .route(&mut r2, checkpoint, 90, &with_at, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    assert!(route.needed.quorum_hash() == q_at.quorum_hash());

    // Strictly below checkpoint (35 < 40): non-seed is skipped, seed is kept.
    let mut mined_below = MockMined::new(&chain);
    let mut source_below = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source_below);
    let q_below = add_mined_quorum(&params, tip, &mut mined_below, &mut source_below, 20, 35, 1);
    let q_needed2 = add_mined_quorum(&params, tip, &mut mined_below, &mut source_below, 50, 60, 3);
    let hdr60_b = source_below.headers[&chain.ancestor(tip, 60).unwrap()];
    let sig60_b = sign_cert_bytes(1, 60, hdr60_b, kind, &q_below.quorum_hash());
    let builder_below = QuorumProofBuilder::new(ctx, &mined_below, &source_below, tip);

    let mut c3 = MockCarrierSource::new(&chain, tip);
    c3.set(60, sig60_b);
    let mut r3 = CoinbaseClReader::new(120, 1, c3);
    assert_proof_err(
        builder_below.route(&mut r3, checkpoint, 90, &BTreeSet::new(), q_needed2.clone()),
        "no B-only route within proof budget",
    );

    let mut with_below = BTreeSet::new();
    with_below.insert(q_below.quorum_hash());
    let mut c4 = MockCarrierSource::new(&chain, tip);
    c4.set(60, sig60_b);
    let mut r4 = CoinbaseClReader::new(120, 1, c4);
    let route_below = builder_below
        .route(&mut r4, checkpoint, 90, &with_below, q_needed2)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route_below.links.len(), 1);
    assert!(route_below.needed.quorum_hash() == q_below.quorum_hash());
}

#[test]
fn route_choice_skips_invalid_certificate_verify() {
    let params = route_params(1);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 100);
    let checkpoint = chain.ancestor(tip, 30).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    let q_seed = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 25, 1);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 45, 50, 2);
    let mut seeds = BTreeSet::new();
    seeds.insert(q_seed.quorum_hash());

    let hdr50 = source.headers[&chain.ancestor(tip, 50).unwrap()];
    let hdr51 = source.headers[&chain.ancestor(tip, 51).unwrap()];
    // Height 50 signed with wrong key (seed 9 instead of 1): valid BLS point so signed() succeeds,
    // but cert.verify returns false. Height 51 signed with right key (seed 1).
    let bad_sig = sign_cert_bytes(9, 50, hdr50, kind, &q_seed.quorum_hash());
    let good_sig = sign_cert_bytes(1, 51, hdr51, kind, &q_seed.quorum_hash());

    let mut carriers = MockCarrierSource::new(&chain, tip);
    carriers.set(50, bad_sig);
    carriers.set(51, good_sig);
    let mut reader = CoinbaseClReader::new(100, 1, carriers);
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    let route = builder
        .route(&mut reader, checkpoint, 80, &seeds, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    assert_eq!(route.links[0].certificate.height, 51);
}

#[test]
fn route_choice_bounded_by_later_minus_one_and_ancestors_exact() {
    let params = route_params(1);
    let kind = params.consensus.llmq_type_chain_locks;
    let mut chain = MemChain::new();
    let tip = chain.extend(chain.genesis(), 100);
    let checkpoint = chain.ancestor(tip, 30).unwrap();

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = MockMined::new(&chain);
    let mut source = MockSource::default();
    populate_headers_and_lookup(&chain, tip, &mut source);

    let q_seed = add_mined_quorum(&params, tip, &mut mined, &mut source, 20, 25, 1);
    let q_needed = add_mined_quorum(&params, tip, &mut mined, &mut source, 45, 50, 2);
    let mut seeds = BTreeSet::new();
    seeds.insert(q_seed.quorum_hash());

    // Only ChainLock is at height 54 (4 ancestors: 50, 51, 52, 53).
    let hdr54 = source.headers[&chain.ancestor(tip, 54).unwrap()];
    let sig54 = sign_cert_bytes(1, 54, hdr54, kind, &q_seed.quorum_hash());
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // target_height == 54 => maximum = 53 < 54 => excluded.
    let mut c1 = MockCarrierSource::new(&chain, tip);
    c1.set(54, sig54);
    let mut r1 = CoinbaseClReader::new(100, 1, c1);
    assert_proof_err(
        builder.route(&mut r1, checkpoint, 54, &seeds, q_needed.clone()),
        "no B-only route within proof budget",
    );

    // target_height == 55 => maximum = 54 => included, ancestors are exact headers 50..54.
    let mut c2 = MockCarrierSource::new(&chain, tip);
    c2.set(54, sig54);
    let mut r2 = CoinbaseClReader::new(100, 1, c2);
    let route = builder
        .route(&mut r2, checkpoint, 55, &seeds, q_needed)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 1);
    let link = &route.links[0];
    assert_eq!(link.certificate.height, 54);
    assert!(link.certificate.header == hdr54);
    let expected_ancestors: Vec<ProofHeader> =
        (50..54u32).map(|h| source.headers[&chain.ancestor(tip, h).unwrap()]).collect();
    assert_eq!(link.ancestors.len(), 4);
    assert!(link.ancestors == expected_ancestors);
    assert!(link.mining.verify(&link.ancestors[0]));
}

/// Fast O(1) chain for tests spanning thousands of blocks (remaining header budget & cert budget).
struct FlatChain {
    headers: Vec<HeaderCtx>,
}

impl FlatChain {
    fn new(tip_height: u32) -> Self {
        let headers = (0..=tip_height)
            .map(|h| {
                let mut hash = [0u8; 32];
                hash[..4].copy_from_slice(&h.to_le_bytes());
                hash[31] = 0xe1;
                HeaderCtx {
                    height: h,
                    hash: BlockHash::from(hash),
                    time: 0,
                    bits: CompactTarget::new(0),
                    version: 0,
                    mtp: 0,
                    chain_work: Arith256::ZERO,
                }
            })
            .collect();
        Self {
            headers,
        }
    }

    fn tip(&self) -> BlockId {
        BlockId((self.headers.len() - 1) as u32)
    }

    fn hash(&self, height: u32) -> BlockHash {
        self.headers[height as usize].hash
    }
}

impl ChainAncestry for FlatChain {
    fn header(&self, id: BlockId) -> HeaderCtx {
        self.headers[id.0 as usize]
    }

    fn ancestor(&self, id: BlockId, height: u32) -> Option<BlockId> {
        (height <= id.0).then_some(BlockId(height))
    }

    fn prev(&self, id: BlockId) -> Option<BlockId> {
        id.0.checked_sub(1).map(BlockId)
    }
}

struct FlatMined<'a> {
    chain: &'a FlatChain,
    /// Sorted ascending by mined_height.
    mined_heights: Vec<u32>,
    base_heights: Vec<u32>,
    commitments: BTreeMap<[u8; 32], MinedCommitment>,
}

impl<'a> FlatMined<'a> {
    fn new(chain: &'a FlatChain) -> Self {
        Self {
            chain,
            mined_heights: Vec::new(),
            base_heights: Vec::new(),
            commitments: BTreeMap::new(),
        }
    }

    fn push(&mut self, base_h: u32, mined_h: u32, qc: P2pCommitment) {
        self.mined_heights.push(mined_h);
        self.base_heights.push(base_h);
        let qhash = *qc.quorum_hash().as_bytes();
        self.commitments.insert(qhash, (Arc::new(qc), self.chain.hash(mined_h)));
    }
}

impl MinedCommitmentReader for FlatMined<'_> {
    type Error = TestErr;

    fn chain(&self) -> &dyn ChainAncestry {
        self.chain
    }

    fn mined_commitment(
        &self,
        _llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        _at: BlockId,
    ) -> Result<Option<MinedCommitment>, TestErr> {
        Ok(self.commitments.get(quorum_hash.as_bytes()).cloned())
    }

    fn mined_index(
        &self,
        _llmq_type: LlmqType,
        _family: MinedFamily,
        chain_end: BlockId,
        max_mined_height: u32,
        limit: usize,
    ) -> Result<Vec<MinedIndexEntry>, TestErr> {
        let cap = max_mined_height.min(chain_end.0);
        let idx = self.mined_heights.partition_point(|&h| h <= cap);
        let start = idx.saturating_sub(limit);
        Ok((start..idx)
            .rev()
            .map(|i| MinedIndexEntry {
                mined_height: self.mined_heights[i],
                base_height: self.base_heights[i],
            })
            .collect())
    }
}

struct FlatSource {
    by_hash: BTreeMap<[u8; 32], BlockId>,
    blocks: BTreeMap<BlockId, Arc<Block>>,
}

impl FlatSource {
    fn new(chain: &FlatChain) -> Self {
        let mut by_hash = BTreeMap::new();
        for (h, hdr) in chain.headers.iter().enumerate() {
            by_hash.insert(*hdr.hash.as_bytes(), BlockId(h as u32));
        }
        Self {
            by_hash,
            blocks: BTreeMap::new(),
        }
    }

    fn add_mining_block(&mut self, height: u32, qc: &P2pCommitment) {
        let cb =
            make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, height, [0xaa; 32], [0xbb; 32], 0);
        let qtx = make_commitment_tx(height, qc, &[]);
        self.blocks.insert(BlockId(height), make_block(vec![cb, qtx], height));
    }

    fn header_of(&self, id: BlockId) -> ProofHeader {
        if let Some(block) = self.blocks.get(&id) {
            ProofHeader(header_bytes(block.header().raw()))
        } else {
            make_header_for_height(id.0)
        }
    }
}

impl ProofSource for FlatSource {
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
        Ok(self.header_of(id))
    }

    fn interrupted(&self) -> bool {
        false
    }
}

struct FlatCarrierSource<'a> {
    chain: &'a FlatChain,
    chainlocks: BTreeMap<u32, [u8; 96]>,
}

impl<'a> FlatCarrierSource<'a> {
    fn new(chain: &'a FlatChain) -> Self {
        Self {
            chain,
            chainlocks: BTreeMap::new(),
        }
    }

    fn set(&mut self, cert_h: u32, signature: [u8; 96]) {
        self.chainlocks.insert(cert_h, signature);
    }
}

impl CarrierSource for FlatCarrierSource<'_> {
    fn ancestor(&self, height: i32) -> Option<Carrier> {
        let h = u32::try_from(height).ok()?;
        let id = self.chain.ancestor(self.chain.tip(), h)?;
        Some(Carrier {
            height,
            hash: self.chain.hash(h),
            id,
        })
    }

    fn load(&mut self, carrier: &Carrier) -> Result<CarrierEntry, HistoricalClError> {
        let carrier_h = u32::try_from(carrier.height).unwrap_or(0);
        match self.chainlocks.range(..carrier_h).next_back() {
            Some((&cert_h, &signature)) => Ok(CarrierEntry {
                height_diff: carrier_h - cert_h - 1,
                signature,
            }),
            None => Ok(CarrierEntry {
                height_diff: 0,
                signature: [0u8; 96],
            }),
        }
    }

    fn interrupted(&self) -> bool {
        false
    }
}

#[test]
fn route_choice_bounded_by_remaining_header_budget() {
    let params = route_params(2);
    let kind = params.consensus.llmq_type_chain_locks;
    let tip_h = 4500u32;
    let chain = FlatChain::new(tip_h);
    let tip = chain.tip();
    let checkpoint = BlockId(30);

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = FlatMined::new(&chain);
    let mut source = FlatSource::new(&chain);

    // q0 (seed) mined at 25.
    // q1 mined at 100.
    // q2 (needed) mined at 200.
    // Pick base for q2 so q1 beats q2 at cert_h2 = 200 + 4094 = 4294 (spends 4094 ancestors,
    // leaving remaining = 2!).
    let q0 = make_commitment(&params, kind, chain.hash(20), None, 1);
    let q1 = make_commitment(&params, kind, chain.hash(90), None, 2);
    let q2_base = (150..199u32)
        .find(|&bh| {
            let q2_hash = QuorumHash::from(*chain.hash(bh).as_bytes());
            non_rotated_score(kind, &q1.quorum_hash(), 4294)
                < non_rotated_score(kind, &q2_hash, 4294)
        })
        .expect("base for q2 so q1 signs 4294");
    let q2 = make_commitment(&params, kind, chain.hash(q2_base), None, 3);

    mined.push(20, 25, q0.clone());
    mined.push(90, 100, q1.clone());
    mined.push(q2_base, 200, q2.clone());
    source.add_mining_block(25, &q0);
    source.add_mining_block(100, &q1);
    source.add_mining_block(200, &q2);

    let mut seeds = BTreeSet::new();
    seeds.insert(q0.quorum_hash());

    let hdr4294 = source.header_of(BlockId(4294));
    let sig4294 = sign_cert_bytes(2, 4294, hdr4294, kind, &q1.quorum_hash());
    let hdr103 = source.header_of(BlockId(103));
    let sig103 = sign_cert_bytes(1, 103, hdr103, kind, &q0.quorum_hash());
    let hdr102 = source.header_of(BlockId(102));
    let sig102 = sign_cert_bytes(1, 102, hdr102, kind, &q0.quorum_hash());

    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);

    // Link 1 spends 4094 ancestors -> remaining = 2. For q1 (mined at 100), maximum = 102.
    // A ChainLock at 103 (> 102) is outside remaining budget -> fails.
    let mut c_over = FlatCarrierSource::new(&chain);
    c_over.set(4294, sig4294);
    c_over.set(103, sig103);
    let mut r_over = CoinbaseClReader::new(tip_h as i32, 1, c_over);
    assert_proof_err(
        builder.route(&mut r_over, checkpoint, 4400, &seeds, q2.clone()),
        "no B-only route within proof budget",
    );

    // Moving q1's ChainLock to 102 (== 100 + remaining) succeeds with exact total 4096 headers.
    let mut c_fit = FlatCarrierSource::new(&chain);
    c_fit.set(4294, sig4294);
    c_fit.set(102, sig102);
    let mut r_fit = CoinbaseClReader::new(tip_h as i32, 1, c_fit);
    let route = builder
        .route(&mut r_fit, checkpoint, 4400, &seeds, q2)
        .expect("route succeeds")
        .expect("route exists");
    assert_eq!(route.links.len(), 2);
    assert_eq!(route.links[0].ancestors.len(), 4094);
    assert_eq!(route.links[1].ancestors.len(), 2);
    assert_eq!(route.links[0].ancestors.len() + route.links[1].ancestors.len(), MAX_PROOF_HEADERS);
}

#[test]
fn route_error_certificate_budget_exhausted() {
    let params = route_params(2);
    let kind = params.consensus.llmq_type_chain_locks;
    // 8300 quorums spaced by 8 blocks + 4096 ancestors on link 1.
    let quorum_count = 8300u32;
    let last_mined_h = 20 + 8 * (quorum_count - 1);
    let first_cert_h = last_mined_h + MAX_PROOF_HEADERS as u32;
    let tip_h = first_cert_h + 10;
    let chain = FlatChain::new(tip_h);
    let tip = chain.tip();
    let checkpoint = BlockId(10);

    let view = CompleteChain::<TestErr>::new(&chain);
    let dep = TestDeployments {
        dip24_active: true,
    };
    let ctx = LlmqCtx::new(&params, &view, &dep, bls_ctx_after(&dep, Some(tip))).unwrap();
    let mut mined = FlatMined::new(&chain);
    let mut source = FlatSource::new(&chain);

    // Reuse one valid key across all quorums to keep setup fast; each quorum has a unique hash.
    let mut quorums: Vec<P2pCommitment> = Vec::with_capacity(quorum_count as usize);
    for m in 0..quorum_count {
        let mined_h = 20 + 8 * m;
        let base_h = if m + 1 == quorum_count {
            let prev_qhash = quorums[(m - 1) as usize].quorum_hash();
            (mined_h - 7..mined_h)
                .find(|&bh| {
                    let cand = QuorumHash::from(*chain.hash(bh).as_bytes());
                    non_rotated_score(kind, &prev_qhash, first_cert_h as i32)
                        < non_rotated_score(kind, &cand, first_cert_h as i32)
                })
                .expect("base for last quorum so penultimate signs first_cert_h")
        } else {
            mined_h - 1
        };
        let qc = make_commitment(&params, kind, chain.hash(base_h), None, 1);
        mined.push(base_h, mined_h, qc.clone());
        quorums.push(qc);
    }

    // Walk backwards 4095 hops to materialize only the visited mining blocks and carrier sigs.
    let mut carriers = FlatCarrierSource::new(&chain);
    let last_idx = (quorum_count - 1) as usize;
    source.add_mining_block(last_mined_h, &quorums[last_idx]);
    let prev_q = &quorums[last_idx - 1];
    let first_hdr = source.header_of(BlockId(first_cert_h));
    carriers.set(
        first_cert_h,
        sign_cert_bytes(1, first_cert_h, first_hdr, kind, &prev_q.quorum_hash()),
    );

    let mut cur = last_idx - 1;
    for _ in 1..4095 {
        let cur_h = 20 + 8 * (cur as u32);
        source.add_mining_block(cur_h, &quorums[cur]);
        // At cur_h, active pool is [cur - 1, cur - 2] (mined at cur_h - 8 and cur_h - 16).
        let q_a = &quorums[cur - 1];
        let q_b = &quorums[cur - 2];
        let next = if non_rotated_score(kind, &q_a.quorum_hash(), cur_h as i32)
            < non_rotated_score(kind, &q_b.quorum_hash(), cur_h as i32)
        {
            cur - 1
        } else {
            cur - 2
        };
        let hdr = source.header_of(BlockId(cur_h));
        carriers.set(cur_h, sign_cert_bytes(1, cur_h, hdr, kind, &quorums[next].quorum_hash()));
        cur = next;
    }

    let seeds = BTreeSet::new();
    let builder = QuorumProofBuilder::new(ctx, &mined, &source, tip);
    let mut reader = CoinbaseClReader::new(tip_h as i32, 1, carriers);
    assert_proof_err(
        builder.route(&mut reader, checkpoint, first_cert_h + 1, &seeds, quorums[last_idx].clone()),
        "certificate budget exhausted",
    );
}
