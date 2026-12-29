use dash_consensus::hash::sha256d;
use dash_consensus::primitives::{P2pCommitment, core_serialize, write_commitment};
use dash_params::LlmqType;
use dash_pkc::bls::core::BlsSigValue;
use dash_pkc::bls::{BlsEagerSig, BlsPkBytes, BlsSchemeKind};
use dash_primitives::{Commitment, QuorumHash, Transaction, TxType};
use serde_json::Value;

use super::codec_tests::decode_hex;
use super::parse_tests::{
    bitset_with_ones, recorded_fixture, sign_test_cert, test_public_key, uint256_from_hex,
};
use super::{
    MAX_PROOF_CERTIFICATES, MAX_PROOF_HEADERS, ProofHeader, ProofLink, ProofMerklePath, ProofState,
    ProofTransaction, QuorumProofChain, parse_commitment, parse_transaction,
};

fn recorded_proof() -> (QuorumProofChain, Vec<u8>, Value) {
    let fixture = recorded_fixture();
    let bytes = decode_hex(fixture["proof_hex"].as_str().expect("proof_hex"));
    let proof = QuorumProofChain::decode(&bytes).expect("decode recorded proof");
    (proof, bytes, fixture)
}

fn uint256_one() -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = 1;
    h
}

fn invalid_sig() -> BlsEagerSig {
    BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic)
}

fn make_commitment(
    template: &P2pCommitment,
    llmq_type: LlmqType,
    quorum_hash: QuorumHash,
    pk: [u8; 48],
    size: u64,
    ones: usize,
) -> (P2pCommitment, Vec<u8>) {
    let bits = bitset_with_ones(size, ones);
    let qc = Commitment::new(
        3,
        llmq_type,
        quorum_hash,
        None,
        bits.clone(),
        bits,
        BlsPkBytes::from_bytes(pk),
        template.quorum_vvec_hash(),
        template.quorum_sig(),
        template.members_sig(),
    );
    let p2p = P2pCommitment::new(qc).expect("valid commitment");
    let mut wire = Vec::new();
    write_commitment(&p2p, &mut wire);
    (p2p, wire)
}

fn make_header(prev_hash: [u8; 32], merkle_root: [u8; 32], nonce: u32) -> ProofHeader {
    let mut raw = [0u8; 80];
    raw[0..4].copy_from_slice(&1u32.to_le_bytes());
    raw[4..36].copy_from_slice(&prev_hash);
    raw[36..68].copy_from_slice(&merkle_root);
    raw[76..80].copy_from_slice(&nonce.to_le_bytes());
    ProofHeader(raw)
}

fn make_mining_tx(payload_version: u16, height: u32, commitment_wire: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6 + commitment_wire.len());
    payload.extend_from_slice(&payload_version.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend_from_slice(commitment_wire);
    let tx = Transaction::new(3, TxType::QuorumCommitment, vec![], vec![], 0, payload);
    core_serialize(&tx)
}

fn make_coinbase_tx(recorded: &QuorumProofChain, target_height: u32) -> Vec<u8> {
    let base = parse_transaction(&recorded.coinbase.transaction)
        .expect("parse recorded coinbase")
        .to_mutable();
    let mut extra = base.extra_payload().clone();
    extra[2..6].copy_from_slice(&target_height.to_le_bytes());
    let tx = Transaction::new(
        base.version(),
        base.tx_type(),
        base.inputs().clone(),
        base.outputs().clone(),
        base.lock_time(),
        extra,
    );
    core_serialize(&tx)
}

struct SyntheticOpts {
    network: u8,
    anchor_height: u32,
    link_height: u32,
    mining_tx: Option<Vec<u8>>,
    mining_index: u32,
    next_qhash: QuorumHash,
    target_height: u32,
}

fn build_synthetic_proof(opts: SyntheticOpts) -> QuorumProofChain {
    let (recorded, _, _) = recorded_proof();
    let template = parse_commitment(&recorded.seed, LlmqType::Llmq50_60).expect("seed");
    let (kind, size, ones) = if opts.network == 0 {
        (LlmqType::Llmq400_60, 400, 240)
    } else {
        (LlmqType::Llmq50_60, 50, 30)
    };

    let seed_ikm = [1u8; 32];
    let next_ikm = [2u8; 32];
    let seed_qhash = QuorumHash::from([0x11; 32]);
    let seed_pk = test_public_key(&seed_ikm);
    let next_pk = test_public_key(&next_ikm);

    let (_, seed_wire) = make_commitment(&template, kind, seed_qhash, seed_pk, size, ones);
    let (_, next_wire) = make_commitment(&template, kind, opts.next_qhash, next_pk, size, ones);

    let seed_leaf = sha256d(&seed_wire);
    let seed_path = ProofMerklePath::build(&[seed_leaf], 0).expect("seed path");

    let mining_tx =
        opts.mining_tx.unwrap_or_else(|| make_mining_tx(1, opts.link_height, &next_wire));
    let mining_leaf = sha256d(&mining_tx);
    let (mining_path, link_merkle_root) = if opts.mining_index == 0 {
        (ProofMerklePath::build(&[mining_leaf], 0).expect("index 0 path"), mining_leaf)
    } else {
        let cb_leaf = [0xaa; 32];
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&cb_leaf);
        pair[32..].copy_from_slice(&mining_leaf);
        let root = sha256d(&pair);
        let path = ProofMerklePath::build(&[cb_leaf, mining_leaf], 1).expect("index 1 path");
        (path, root)
    };
    let link_header = make_header([0x22; 32], link_merkle_root, 1);
    let link_cert = sign_test_cert(&seed_ikm, opts.link_height, link_header, kind, &seed_qhash);

    let coinbase_tx = make_coinbase_tx(&recorded, opts.target_height);
    let coinbase_leaf = sha256d(&coinbase_tx);
    let coinbase_path = ProofMerklePath::build(&[coinbase_leaf], 0).expect("cb path");
    let target_header = make_header(link_header.hash(), coinbase_leaf, 2);
    let target_cert =
        sign_test_cert(&next_ikm, opts.target_height, target_header, kind, &opts.next_qhash);

    QuorumProofChain {
        anchor: ProofState {
            network: opts.network,
            height: opts.anchor_height,
            block_hash: [0x33; 32],
            masternode_root: [0x44; 32],
            quorum_root: seed_leaf,
        },
        seed: seed_wire,
        seed_path,
        links: vec![ProofLink {
            certificate: link_cert,
            mining: ProofTransaction {
                transaction: mining_tx,
                path: mining_path,
            },
            ancestors: vec![],
        }],
        target: target_cert,
        coinbase: ProofTransaction {
            transaction: coinbase_tx,
            path: coinbase_path,
        },
    }
}

fn default_synthetic_opts() -> SyntheticOpts {
    SyntheticOpts {
        network: 1,
        anchor_height: 905_100,
        link_height: 905_101,
        mining_tx: None,
        mining_index: 1,
        next_qhash: QuorumHash::from([0x55; 32]),
        target_height: 905_102,
    }
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:433-443
#[test]
fn real_testnet_wire_and_crypto() {
    let (proof, bytes, fixture) = recorded_proof();
    assert_eq!(proof.encode().expect("encode"), bytes);
    let target = proof.verify(&proof.anchor).expect("verify recorded proof");
    assert_eq!(target.height, 1_549_547);
    assert_eq!(target.block_hash, proof.target.header.hash());

    let expected = &fixture["target"];
    assert_eq!(u64::from(target.network), expected["network"].as_u64().unwrap());
    assert_eq!(u64::from(target.height), expected["height"].as_u64().unwrap());
    assert_eq!(target.block_hash, uint256_from_hex(expected["block_hash"].as_str().unwrap()));
    assert_eq!(
        target.masternode_root,
        uint256_from_hex(expected["masternode_root"].as_str().unwrap())
    );
    assert_eq!(target.quorum_root, uint256_from_hex(expected["quorum_root"].as_str().unwrap()));

    let mut trusted = proof.anchor;
    trusted.block_hash = uint256_one();
    assert_eq!(proof.verify(&trusted).unwrap_err().to_string(), "untrusted snapshot");
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:456-473
#[test]
fn tampering_cannot_authenticate_state() {
    let (base, bytes, _) = recorded_proof();
    let trusted = base.anchor;
    for pos in [8usize, 13, 120, 600, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[pos] ^= 1;
        let result = QuorumProofChain::decode(&bad).and_then(|p| p.verify(&trusted));
        assert!(result.is_err(), "bit flip at {pos} should fail");
    }

    let mut proof = base.clone();
    proof.target.signature = invalid_sig();
    assert_eq!(proof.verify(&trusted).unwrap_err().to_string(), "final ChainLock signature/height");

    let mut proof = base.clone();
    proof.links[1].ancestors.clear();
    assert_eq!(proof.verify(&trusted).unwrap_err().to_string(), "mining inclusion");

    let mut proof = base;
    proof.links[2].ancestors[0].0[76] ^= 1;
    assert_eq!(proof.verify(&trusted).unwrap_err().to_string(), "ancestor continuity");
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:515-538
#[test]
fn warm_proof_cache_preserves_context_checks() {
    let (proof, _, _) = recorded_proof();
    let target = proof.verify(&proof.anchor).expect("verify recorded proof");

    let mut changed = proof.clone();
    changed.seed_path.siblings[0] = uint256_one();
    assert_eq!(changed.verify(&proof.anchor).unwrap_err().to_string(), "seed membership");

    let mut changed = proof.clone();
    changed.seed.push(0);
    assert_eq!(
        changed.verify(&proof.anchor).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    let mut changed = proof.clone();
    changed.anchor.height = proof.links[0].certificate.height;
    assert_eq!(
        changed.verify(&changed.anchor).unwrap_err().to_string(),
        "ChainLock signature/height"
    );

    let mut changed = proof.clone();
    changed.links[1].mining.path.siblings[0] = uint256_one();
    assert_eq!(changed.verify(&proof.anchor).unwrap_err().to_string(), "mining inclusion");

    let mut changed = proof.clone();
    changed.links[1].ancestors.clear();
    assert_eq!(changed.verify(&proof.anchor).unwrap_err().to_string(), "mining inclusion");

    let mut changed = proof.clone();
    changed.coinbase.path.siblings[0] = uint256_one();
    assert_eq!(changed.verify(&proof.anchor).unwrap_err().to_string(), "coinbase inclusion");

    assert_eq!(proof.verify(&proof.anchor).expect("re-verify unchanged"), target);
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:539-544
#[test]
fn v20_checkpoint_height_is_supported() {
    let (mut proof, _, _) = recorded_proof();
    proof.anchor.height = 905_100;
    let target = proof.verify(&proof.anchor).expect("v20 checkpoint height");
    assert_eq!(target.height, 1_549_547);
}

#[test]
fn verify_untrusted_snapshot_conditions() {
    let (base, _, _) = recorded_proof();

    // anchor != trusted
    let mut wrong_trusted = base.anchor;
    wrong_trusted.masternode_root[0] ^= 1;
    assert_eq!(base.verify(&wrong_trusted).unwrap_err().to_string(), "untrusted snapshot");

    // network 0 below 1987776
    let mut net0_low = base.clone();
    net0_low.anchor.network = 0;
    net0_low.anchor.height = 1_987_775;
    assert_eq!(net0_low.verify(&net0_low.anchor).unwrap_err().to_string(), "untrusted snapshot");

    // network 1 at 905099
    let mut net1_low = base.clone();
    net1_low.anchor.network = 1;
    net1_low.anchor.height = 905_099;
    assert_eq!(net1_low.verify(&net1_low.anchor).unwrap_err().to_string(), "untrusted snapshot");

    // network 2 below 905100 hits untrusted snapshot before unsupported proof network
    let mut net2_low = base.clone();
    net2_low.anchor.network = 2;
    net2_low.anchor.height = 905_099;
    assert_eq!(net2_low.verify(&net2_low.anchor).unwrap_err().to_string(), "untrusted snapshot");

    // height above i32::MAX
    let mut high = base.clone();
    high.anchor.height = i32::MAX as u32 + 1;
    assert_eq!(high.verify(&high.anchor).unwrap_err().to_string(), "untrusted snapshot");

    // null block hash
    let mut null_block = base.clone();
    null_block.anchor.block_hash = [0; 32];
    assert_eq!(
        null_block.verify(&null_block.anchor).unwrap_err().to_string(),
        "untrusted snapshot"
    );

    // null quorum root
    let mut null_quorum = base;
    null_quorum.anchor.quorum_root = [0; 32];
    assert_eq!(
        null_quorum.verify(&null_quorum.anchor).unwrap_err().to_string(),
        "untrusted snapshot"
    );
}

#[test]
fn verify_anchor_height_i32_max_passes_the_snapshot_check() {
    let (mut proof, _, _) = recorded_proof();
    proof.anchor.height = i32::MAX as u32;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ChainLock signature/height");
}

#[test]
fn verify_unsupported_proof_network() {
    let (mut proof, _, _) = recorded_proof();
    proof.anchor.network = 2;
    proof.anchor.height = 905_100;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "unsupported proof network");
}

#[test]
fn verify_seed_parse_error_and_membership() {
    let (mut proof, _, _) = recorded_proof();
    proof.anchor.network = 0;
    proof.anchor.height = 1_987_776;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "unexpected quorum type");

    let (mut proof, _, _) = recorded_proof();
    proof.seed = vec![0u8; 1025];
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "commitment size");

    let (mut proof, _, _) = recorded_proof();
    proof.anchor.quorum_root[0] ^= 1;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "seed membership");
}

#[test]
fn verify_certificate_limit() {
    let (mut proof, _, _) = recorded_proof();
    let dummy_link = proof.links[0].clone();
    proof.links.resize(MAX_PROOF_CERTIFICATES, dummy_link);
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "certificate limit");
}

#[test]
fn verify_chainlock_signature_height() {
    let (mut proof, _, _) = recorded_proof();
    proof.links[0].certificate.header.0[76] ^= 1;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ChainLock signature/height");
}

#[test]
fn verify_ancestor_budget_over_remaining() {
    let (mut proof, _, _) = recorded_proof();
    // Single link exceeding MAX_PROOF_HEADERS.
    proof.links[0].ancestors.resize(MAX_PROOF_HEADERS + 1, ProofHeader([0; 80]));
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ancestor budget/height");

    // Cumulative remaining budget across links[0..=1] and links[2].
    let (mut proof, _, _) = recorded_proof();
    let used = proof.links[0].ancestors.len() + proof.links[1].ancestors.len();
    assert!(used > 0);
    proof.links[2].ancestors.resize(MAX_PROOF_HEADERS - used + 1, ProofHeader([0; 80]));
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ancestor budget/height");

    // Exactly the remaining budget passes it and fails on continuity.
    let (mut proof, _, _) = recorded_proof();
    proof.links[2].ancestors.resize(MAX_PROOF_HEADERS - used, ProofHeader([0; 80]));
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ancestor continuity");
}

#[test]
fn verify_ancestor_continuity() {
    let (mut proof, _, _) = recorded_proof();
    proof.links[1].ancestors[0].0[76] ^= 1;
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "ancestor continuity");
}

#[test]
fn verify_synthetic_baseline_and_mainnet() {
    let testnet = build_synthetic_proof(default_synthetic_opts());
    let state = testnet.verify(&testnet.anchor).expect("synthetic testnet proof");
    assert_eq!(state.network, 1);
    assert_eq!(state.height, 905_102);

    let mainnet = build_synthetic_proof(SyntheticOpts {
        network: 0,
        anchor_height: 1_987_776,
        link_height: 1_987_777,
        target_height: 1_987_778,
        ..default_synthetic_opts()
    });
    let state = mainnet.verify(&mainnet.anchor).expect("synthetic mainnet proof");
    assert_eq!(state.network, 0);
    assert_eq!(state.height, 1_987_778);
}

#[test]
fn verify_mining_inclusion_index_zero_and_wrong_path() {
    let proof_idx0 = build_synthetic_proof(SyntheticOpts {
        mining_index: 0,
        ..default_synthetic_opts()
    });
    assert!(proof_idx0.links[0].mining.verify(&proof_idx0.links[0].certificate.header));
    assert_eq!(proof_idx0.verify(&proof_idx0.anchor).unwrap_err().to_string(), "mining inclusion");

    let mut wrong_path = build_synthetic_proof(default_synthetic_opts());
    wrong_path.links[0].mining.path.siblings[0][0] ^= 1;
    assert_eq!(wrong_path.verify(&wrong_path.anchor).unwrap_err().to_string(), "mining inclusion");
}

#[test]
fn verify_quorum_transaction_envelope() {
    // Version 2 normal transaction: valid transaction, envelope_ok == false.
    let v2_tx = core_serialize(&Transaction::new(2, TxType::Spend, vec![], vec![], 0, vec![]));
    let proof = build_synthetic_proof(SyntheticOpts {
        mining_tx: Some(v2_tx),
        ..default_synthetic_opts()
    });
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "quorum transaction envelope");
}

#[test]
fn verify_quorum_mining_height_variants() {
    let (recorded, _, _) = recorded_proof();
    let template = parse_commitment(&recorded.seed, LlmqType::Llmq50_60).expect("seed");
    let next_pk = test_public_key(&[2u8; 32]);
    let (_, next_wire) = make_commitment(
        &template,
        LlmqType::Llmq50_60,
        QuorumHash::from([0x55; 32]),
        next_pk,
        50,
        30,
    );

    // version == 2
    let proof_v2 = build_synthetic_proof(SyntheticOpts {
        mining_tx: Some(make_mining_tx(2, 905_101, &next_wire)),
        ..default_synthetic_opts()
    });
    assert_eq!(proof_v2.verify(&proof_v2.anchor).unwrap_err().to_string(), "quorum mining height");

    // height off by one (905_100 instead of 905_101)
    let proof_off = build_synthetic_proof(SyntheticOpts {
        mining_tx: Some(make_mining_tx(1, 905_100, &next_wire)),
        ..default_synthetic_opts()
    });
    assert_eq!(
        proof_off.verify(&proof_off.anchor).unwrap_err().to_string(),
        "quorum mining height"
    );

    // payload_ok == false (truncated QuorumCommitment payload)
    let bad_payload_tx = core_serialize(&Transaction::new(
        3,
        TxType::QuorumCommitment,
        vec![],
        vec![],
        0,
        vec![1, 0, 0],
    ));
    let proof_bad_payload = build_synthetic_proof(SyntheticOpts {
        mining_tx: Some(bad_payload_tx),
        ..default_synthetic_opts()
    });
    assert_eq!(
        proof_bad_payload.verify(&proof_bad_payload.anchor).unwrap_err().to_string(),
        "quorum mining height"
    );
}

#[test]
fn verify_mining_commitment_parse_error() {
    let (recorded, _, _) = recorded_proof();
    let template = parse_commitment(&recorded.seed, LlmqType::Llmq50_60).expect("seed");
    let next_pk = test_public_key(&[2u8; 32]);
    // Mainnet commitment type inside a testnet proof triggers unexpected quorum type.
    let (_, wrong_type_wire) = make_commitment(
        &template,
        LlmqType::Llmq400_60,
        QuorumHash::from([0x55; 32]),
        next_pk,
        400,
        240,
    );
    let proof = build_synthetic_proof(SyntheticOpts {
        mining_tx: Some(make_mining_tx(1, 905_101, &wrong_type_wire)),
        ..default_synthetic_opts()
    });
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "unexpected quorum type");
}

#[test]
fn verify_redundant_signer() {
    // next_qhash == seed_qhash ([0x11; 32])
    let proof = build_synthetic_proof(SyntheticOpts {
        next_qhash: QuorumHash::from([0x11; 32]),
        ..default_synthetic_opts()
    });
    assert_eq!(proof.verify(&proof.anchor).unwrap_err().to_string(), "redundant signer");
}

#[test]
fn verify_final_chainlock_signature_height_and_coinbase_error() {
    let mut bad_target = build_synthetic_proof(default_synthetic_opts());
    bad_target.target.signature = invalid_sig();
    assert_eq!(
        bad_target.verify(&bad_target.anchor).unwrap_err().to_string(),
        "final ChainLock signature/height"
    );

    let same_height = build_synthetic_proof(SyntheticOpts {
        target_height: 905_101,
        ..default_synthetic_opts()
    });
    assert_eq!(
        same_height.verify(&same_height.anchor).unwrap_err().to_string(),
        "final ChainLock signature/height"
    );

    let mut bad_cb = build_synthetic_proof(default_synthetic_opts());
    bad_cb.coinbase.path.index = 1;
    assert_eq!(bad_cb.verify(&bad_cb.anchor).unwrap_err().to_string(), "coinbase inclusion");
}
