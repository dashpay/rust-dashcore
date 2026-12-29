use std::fs;
use std::path::Path;

use dash_consensus::hash::sha256d;
use dash_consensus::primitives::{
    MAX_SIZE, P2pCommitment, core_serialize, write_commitment, write_compact_size,
};
use dash_params::LlmqType;
use dash_pkc::bls::{
    BlsEagerSig, BlsPkBytes, BlsScIetf, BlsSchemeKind, BlsSchemeSource, BlsSecretKey, BlsSigBytes,
    BlsSigId,
};
use dash_primitives::{
    CbCommitmentVersion, CoinbaseCommitment, Commitment, DynBitset, MerkleRoot, OutPoint,
    QuorumHash, QuorumVvecHash, SpecialPayload, Transaction, TxHash, TxIn, TxOut, TxType,
};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;
use serde_json::Value;

use crate::cbtx::at_version;
use crate::locks::{chainlock_request_id, sign_hash};

use super::codec_tests::{basic_and_legacy_sigs, decode_hex};
use super::{
    ProofCertificate, ProofHeader, ProofMerklePath, ProofTransaction, QuorumProofChain, coinbase,
    parse_coinbase_payload, parse_commitment, parse_mining_payload, parse_transaction,
};

pub(super) fn recorded_fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/core/0364ed626ec2/test/functional/data/quorum_proof.json");
    let raw = fs::read_to_string(&path).expect("read quorum_proof.json");
    serde_json::from_str(&raw).expect("parse quorum_proof.json")
}

fn recorded_proof() -> (QuorumProofChain, Value) {
    let fixture = recorded_fixture();
    let bytes = decode_hex(fixture["proof_hex"].as_str().expect("proof_hex"));
    let proof = QuorumProofChain::decode(&bytes).expect("decode recorded proof");
    (proof, fixture)
}

pub(super) fn uint256_from_hex(hex: &str) -> [u8; 32] {
    let mut bytes = decode_hex(hex);
    bytes.reverse();
    bytes.try_into().expect("32-byte hash")
}

fn encode_commitment(qc: &P2pCommitment) -> Vec<u8> {
    let mut out = Vec::new();
    write_commitment(qc, &mut out);
    out
}

struct SeedParts {
    version: u16,
    llmq_type: LlmqType,
    quorum_hash: QuorumHash,
    quorum_index: Option<i16>,
    signers: DynBitset,
    valid_members: DynBitset,
    quorum_public_key: BlsPkBytes,
    quorum_vvec_hash: QuorumVvecHash,
    quorum_sig: BlsSigBytes,
    members_sig: BlsSigBytes,
}

fn seed_with(seed: &P2pCommitment, edit: impl FnOnce(&mut SeedParts)) -> Vec<u8> {
    let mut parts = SeedParts {
        version: seed.version(),
        llmq_type: seed.llmq_type(),
        quorum_hash: seed.quorum_hash(),
        quorum_index: seed.quorum_index(),
        signers: seed.signers().clone(),
        valid_members: seed.valid_members().clone(),
        quorum_public_key: seed.quorum_public_key(),
        quorum_vvec_hash: seed.quorum_vvec_hash(),
        quorum_sig: seed.quorum_sig(),
        members_sig: seed.members_sig(),
    };
    edit(&mut parts);
    let qc = Commitment::new(
        parts.version,
        parts.llmq_type,
        parts.quorum_hash,
        parts.quorum_index,
        parts.signers,
        parts.valid_members,
        parts.quorum_public_key,
        parts.quorum_vvec_hash,
        parts.quorum_sig,
        parts.members_sig,
    );
    let p2p = P2pCommitment::new(qc).expect("valid non-malleable commitment");
    encode_commitment(&p2p)
}

struct TxParts {
    version: i16,
    tx_type: TxType,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
    extra_payload: Vec<u8>,
}

fn tx_with(base: &Transaction, edit: impl FnOnce(&mut TxParts)) -> Transaction {
    let mut parts = TxParts {
        version: base.version(),
        tx_type: base.tx_type(),
        inputs: base.inputs().clone(),
        outputs: base.outputs().clone(),
        lock_time: base.lock_time(),
        extra_payload: base.extra_payload().clone(),
    };
    edit(&mut parts);
    Transaction::new(
        parts.version,
        parts.tx_type,
        parts.inputs,
        parts.outputs,
        parts.lock_time,
        parts.extra_payload,
    )
}

pub(super) fn bitset_with_ones(size: u64, ones: usize) -> DynBitset {
    let mut data = vec![0u8; size.div_ceil(8) as usize];
    for i in 0..ones {
        data[i / 8] |= 1 << (i % 8);
    }
    DynBitset::new(size, data).expect("valid bitset")
}

fn header_with_merkle_root(base: &ProofHeader, root: [u8; 32]) -> ProofHeader {
    let mut raw = base.0;
    raw[36..68].copy_from_slice(&root);
    ProofHeader(raw)
}

fn single_tx_proof(
    tx_bytes: Vec<u8>,
    base_cert: &ProofCertificate,
) -> (ProofTransaction, ProofCertificate) {
    let leaf = sha256d(&tx_bytes);
    let path = ProofMerklePath::build(&[leaf], 0).expect("single-leaf path");
    let mut cert = base_cert.clone();
    cert.header = header_with_merkle_root(&base_cert.header, leaf);
    (
        ProofTransaction {
            transaction: tx_bytes,
            path,
        },
        cert,
    )
}

#[allow(
    clippy::disallowed_methods,
    reason = "test coinbase payloads re-encoded into a transaction"
)]
fn encode_cbtx(cbtx: &CoinbaseCommitment) -> Vec<u8> {
    let canonical = at_version(cbtx);
    let mut out = Vec::new();
    canonical.encode(&mut out);
    out
}

fn decode_recorded_coinbase(proof: &QuorumProofChain) -> (Transaction, CoinbaseCommitment) {
    let tx = parse_transaction(&proof.coinbase.transaction).expect("decode recorded coinbase");
    let decoded = tx.payload().expect("payload field").expect("valid payload");
    let SpecialPayload::CoinbaseCommitment(cbtx) = decoded.payload() else {
        panic!("expected coinbase payload");
    };
    (tx.to_mutable(), cbtx.clone())
}

fn cert_with_mutated_sig(
    proof: &QuorumProofChain,
    mutate: impl FnOnce(&mut [u8; 96]),
) -> ProofCertificate {
    let mut wire = proof.encode().expect("encode recorded proof");
    // Target certificate sits immediately before the final coinbase ProofTransaction.
    let cb = &proof.coinbase;
    let cb_wire_len = 4 + cb.transaction.len() + 4 + 4 + 1 + cb.path.siblings.len() * 32;
    let sig_start = wire.len() - cb_wire_len - 96;
    let mut sig: [u8; 96] = wire[sig_start..sig_start + 96].try_into().unwrap();
    mutate(&mut sig);
    wire[sig_start..sig_start + 96].copy_from_slice(&sig);
    QuorumProofChain::decode(&wire).expect("decode mutated target cert").target
}

pub(super) fn test_public_key(ikm: &[u8; 32]) -> [u8; 48] {
    BlsSecretKey::<BlsScIetf>::from_ikm(ikm).expect("valid secret key").public_key().to_bytes()
}

pub(super) fn sign_test_cert(
    ikm: &[u8; 32],
    height: u32,
    header: ProofHeader,
    kind: LlmqType,
    quorum_hash: &QuorumHash,
) -> ProofCertificate {
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(ikm).expect("valid secret key");
    let id = chainlock_request_id(height as i32);
    let msg_hash = sign_hash(kind, quorum_hash, &id, &header.hash());
    let sig_bytes = key.sign_with(&msg_hash, BlsSigId::Basic).to_bytes();
    let signature = BlsEagerSig::decode(&sig_bytes, BlsSchemeSource::Version(BlsSchemeKind::Basic))
        .expect("valid basic sig");
    ProofCertificate {
        height,
        header,
        signature,
    }
}

pub(super) fn sign_test_cert_bytes(
    ikm: &[u8; 32],
    height: u32,
    header: ProofHeader,
    kind: LlmqType,
    quorum_hash: &QuorumHash,
) -> [u8; 96] {
    sign_test_cert(ikm, height, header, kind, quorum_hash).signature.to_bytes(BlsSchemeKind::Basic)
}

fn self_signed_signer(seed: &P2pCommitment, pk: [u8; 48]) -> P2pCommitment {
    let qc = Commitment::new(
        3,
        LlmqType::Llmq50_60,
        seed.quorum_hash(),
        None,
        seed.signers().clone(),
        seed.valid_members().clone(),
        BlsPkBytes::from_bytes(pk),
        seed.quorum_vvec_hash(),
        seed.quorum_sig(),
        seed.members_sig(),
    );
    P2pCommitment::new(qc).expect("valid self-signed signer commitment")
}

#[test]
fn header_hash_matches_recorded_target_block_hash() {
    let (proof, fixture) = recorded_proof();
    let expected = uint256_from_hex(fixture["target"]["block_hash"].as_str().expect("block_hash"));
    assert_eq!(proof.target.header.hash(), expected);
}

#[test]
fn recorded_testnet_proof_walk() {
    let (proof, fixture) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let expected_mining_heights = [1_548_515u32, 1_548_827, 1_549_379];
    assert_eq!(proof.links.len(), expected_mining_heights.len());

    let mut signer = parse_commitment(&proof.seed, kind).expect("parse seed commitment");
    let mut prev_height = proof.anchor.height;
    for (idx, link) in proof.links.iter().enumerate() {
        assert!(
            link.certificate.verify(&signer, prev_height, kind),
            "link {idx} certificate verify failed"
        );
        let mining = parse_mining_payload(&link.mining.transaction).expect("parse mining payload");
        assert!(mining.envelope_ok && mining.payload_ok, "link {idx} mining payload failed");
        assert_eq!(mining.height, expected_mining_heights[idx], "link {idx} mining height");
        signer = parse_commitment(&mining.commitment, kind).expect("parse mined commitment");
        prev_height = link.certificate.height;
    }

    assert!(proof.target.verify(&signer, prev_height, kind), "target certificate verify failed");

    let cb = coinbase(&proof.coinbase, &proof.target).expect("coinbase verify");
    assert_eq!(cb.height, 1_549_547);
    assert_ne!(cb.merkle_root_quorums, [0; 32]);
    let expected_quorum_root =
        uint256_from_hex(fixture["target"]["quorum_root"].as_str().expect("quorum_root"));
    assert_eq!(cb.merkle_root_quorums, expected_quorum_root);
}

#[test]
fn certificate_verify_rejects_all_invalid_cases() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;

    let seed_signer = parse_commitment(&proof.seed, kind).expect("seed signer");
    let mut signer = seed_signer.clone();
    let mut prev_height = proof.anchor.height;
    for link in &proof.links {
        let mining = parse_mining_payload(&link.mining.transaction).expect("mining");
        signer = parse_commitment(&mining.commitment, kind).expect("mined signer");
        prev_height = link.certificate.height;
    }
    assert!(proof.target.verify(&signer, prev_height, kind));

    // height == minimum
    assert!(!proof.target.verify(&signer, proof.target.height, kind));

    // height > i32::MAX
    let mut over_max = proof.target.clone();
    over_max.height = i32::MAX as u32 + 1;
    assert!(!over_max.verify(&signer, prev_height, kind));

    // wrong kind
    assert!(!proof.target.verify(&signer, prev_height, LlmqType::Llmq400_60));

    // all-zero (invalid) signature
    let zero_sig = cert_with_mutated_sig(&proof, |s| s.fill(0));
    assert!(!zero_sig.signature.is_valid());
    assert!(!zero_sig.verify(&signer, prev_height, kind));

    // one flipped signature byte that still decodes (negates G2 point via sign bit)
    let flipped_sig = cert_with_mutated_sig(&proof, |s| s[0] ^= 0x20);
    assert!(flipped_sig.signature.is_valid());
    assert!(!flipped_sig.verify(&signer, prev_height, kind));

    // header byte flipped
    let mut bad_header = proof.target.clone();
    bad_header.header.0[0] ^= 1;
    assert!(!bad_header.verify(&signer, prev_height, kind));

    // wrong signer
    assert!(!proof.target.verify(&seed_signer, prev_height, kind));
}

#[test]
fn certificate_verify_self_signed_positive_control() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let seed = parse_commitment(&proof.seed, kind).expect("seed");
    let ikm = [9u8; 32];
    let height = proof.target.height;
    let header = proof.target.header;
    let cert = sign_test_cert(&ikm, height, header, kind, &seed.quorum_hash());
    let pk = test_public_key(&ikm);
    let signer = self_signed_signer(&seed, pk);
    assert!(cert.verify(&signer, height - 1, kind));
}

#[test]
fn certificate_verify_accepts_height_i32_max() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let seed = parse_commitment(&proof.seed, kind).expect("seed");
    let ikm = [9u8; 32];
    let height = i32::MAX as u32;
    let header = proof.target.header;
    let cert = sign_test_cert(&ikm, height, header, kind, &seed.quorum_hash());
    let pk = test_public_key(&ikm);
    let signer = self_signed_signer(&seed, pk);
    assert!(cert.verify(&signer, height - 1, kind));
}

#[test]
fn certificate_verify_isolates_height_over_i32_max() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let seed = parse_commitment(&proof.seed, kind).expect("seed");
    let ikm = [9u8; 32];
    let height = 1u32 << 31;
    let header = proof.target.header;
    let cert = sign_test_cert(&ikm, height, header, kind, &seed.quorum_hash());
    let pk = test_public_key(&ikm);
    let signer = self_signed_signer(&seed, pk);
    assert!(!cert.verify(&signer, 0, kind));
}

#[test]
fn certificate_verify_isolates_wrong_kind() {
    let (proof, _) = recorded_proof();
    let seed = parse_commitment(&proof.seed, LlmqType::Llmq50_60).expect("seed");
    let ikm = [9u8; 32];
    let height = proof.target.height;
    let header = proof.target.header;
    let wrong_kind = LlmqType::Llmq400_60;
    let cert = sign_test_cert(&ikm, height, header, wrong_kind, &seed.quorum_hash());
    let pk = test_public_key(&ikm);
    let signer = self_signed_signer(&seed, pk);
    assert!(!cert.verify(&signer, height - 1, wrong_kind));
}

#[test]
fn parse_commitment_isolates_version_5() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let mut v5 = proof.seed.clone();
    v5[..2].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(
        parse_commitment(&v5, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );
}

#[test]
fn parse_commitment_rejections() {
    let (proof, _) = recorded_proof();
    let kind = LlmqType::Llmq50_60;
    let seed = parse_commitment(&proof.seed, kind).expect("seed");

    // "commitment size" (1025 bytes) and at-limit (1024 bytes passes the size check)
    assert_eq!(
        parse_commitment(&vec![0u8; 1025], kind).unwrap_err().to_string(),
        "commitment size"
    );
    assert_eq!(
        parse_commitment(&vec![0u8; 1024], kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // Every truncation offset matches Core's stream/bitset exception text
    let signers_offset = 2 + 1 + 32;
    for len in 0..proof.seed.len() {
        let expected = if (signers_offset + 1..signers_offset + 8).contains(&len)
            || (signers_offset + 9..signers_offset + 16).contains(&len)
        {
            "ReadFixedBitSet(): declared size exceeds remaining bytes: iostream error"
        } else {
            "DataStream::read(): end of data: iostream error"
        };
        assert_eq!(
            parse_commitment(&proof.seed[..len], kind).unwrap_err().to_string(),
            expected,
            "truncation at {len}"
        );
    }

    // Malleable key (0xff * 48)
    let mut malleable_wire = proof.seed.clone();
    // Version 3: 2 (version) + 1 (type) + 32 (quorumHash) + 1+7 (signers) + 1+7 (validMembers) = 51
    let pk_offset = signers_offset + 8 + 8;
    malleable_wire[pk_offset..pk_offset + 48].fill(0xff);
    assert_eq!(
        parse_commitment(&malleable_wire, kind).unwrap_err().to_string(),
        "malleable BLS object: iostream error"
    );

    // Non-canonical ReadCompactSize in signers bitset
    let mut non_canon_cs = proof.seed[..signers_offset].to_vec();
    non_canon_cs.extend_from_slice(&[0xfd, 50, 0]);
    non_canon_cs.extend_from_slice(&proof.seed[signers_offset + 1..]);
    assert_eq!(
        parse_commitment(&non_canon_cs, kind).unwrap_err().to_string(),
        "non-canonical ReadCompactSize(): iostream error"
    );

    // ReadCompactSize size too large in signers bitset
    let mut too_large_cs = proof.seed[..signers_offset].to_vec();
    write_compact_size(MAX_SIZE as u64 + 1, &mut too_large_cs);
    too_large_cs.extend_from_slice(&proof.seed[signers_offset + 1..]);
    assert_eq!(
        parse_commitment(&too_large_cs, kind).unwrap_err().to_string(),
        "ReadCompactSize(): size too large: iostream error"
    );

    // ReadFixedBitSet: declared size exceeds remaining bytes (both 8000 and MAX_SIZE)
    for bits in [8000u64, MAX_SIZE as u64] {
        let mut exceeds_rem = proof.seed[..signers_offset].to_vec();
        write_compact_size(bits, &mut exceeds_rem);
        exceeds_rem.extend_from_slice(&proof.seed[signers_offset + 1..]);
        assert_eq!(
            parse_commitment(&exceeds_rem, kind).unwrap_err().to_string(),
            "ReadFixedBitSet(): declared size exceeds remaining bytes: iostream error",
            "bits {bits}"
        );
    }

    // Out-of-range bits set in signers bitset (50 bits -> 7 bytes, bits 2..7 of byte 6 are padding)
    let mut oob_bits = proof.seed.clone();
    oob_bits[signers_offset + 7] |= 0x04;
    assert_eq!(
        parse_commitment(&oob_bits, kind).unwrap_err().to_string(),
        "Out-of-range bits set: iostream error"
    );

    // "invalid Basic BLS commitment": trailing byte
    let mut trailing = proof.seed.clone();
    trailing.push(0);
    assert_eq!(
        parse_commitment(&trailing, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // "invalid Basic BLS commitment": version 2 (valid key from seed's BLS objects)
    let v2_p2p = P2pCommitment::with_objects(
        2,
        seed.llmq_type(),
        seed.quorum_hash(),
        Some(0),
        seed.signers().clone(),
        seed.valid_members().clone(),
        seed.bls().quorum_public_key.clone(),
        seed.quorum_vvec_hash(),
        seed.bls().quorum_sig.clone(),
        seed.bls().members_sig.clone(),
    );
    let v2 = encode_commitment(&v2_p2p);
    assert!(
        P2pCommitment::decode(&mut &v2[..]).expect("v2 decodes").bls().quorum_public_key.is_valid()
    );
    assert_eq!(
        parse_commitment(&v2, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // Check order: version 5 with type 255 hits "invalid Basic BLS commitment" before type check
    let v5_type255 = seed_with(&seed, |c| {
        c.version = 5;
        c.llmq_type = LlmqType::from_base(255);
    });
    assert_eq!(
        parse_commitment(&v5_type255, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // "invalid Basic BLS commitment": null commitment
    let empty_bits = bitset_with_ones(50, 0);
    let null_qc = seed_with(&seed, |c| {
        c.signers = empty_bits.clone();
        c.valid_members = empty_bits;
        c.quorum_public_key = BlsPkBytes::from_bytes([0; 48]);
        c.quorum_vvec_hash = QuorumVvecHash::from([0; 32]);
        c.quorum_sig = BlsSigBytes::from_bytes([0; 96]);
        c.members_sig = BlsSigBytes::from_bytes([0; 96]);
    });
    assert_eq!(
        parse_commitment(&null_qc, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // "invalid Basic BLS commitment": invalid key (all-zero key, non-null commitment)
    let zero_pk = seed_with(&seed, |c| {
        c.quorum_public_key = BlsPkBytes::from_bytes([0; 48]);
    });
    assert_eq!(
        parse_commitment(&zero_pk, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // "invalid Basic BLS commitment": null quorumHash
    let null_qhash = seed_with(&seed, |c| {
        c.quorum_hash = QuorumHash::from([0; 32]);
    });
    assert_eq!(
        parse_commitment(&null_qhash, kind).unwrap_err().to_string(),
        "invalid Basic BLS commitment"
    );

    // "unsupported quorum type": unknown byte (255) and 0 (LlmqNone)
    for bad_type in [255u8, 0u8] {
        let wire = seed_with(&seed, |c| {
            c.llmq_type = LlmqType::from_base(bad_type);
        });
        assert_eq!(
            parse_commitment(&wire, kind).unwrap_err().to_string(),
            "unsupported quorum type",
            "type {bad_type}"
        );
    }

    // Check order: type 255 with 49-bit signers hits "unsupported quorum type" before bitset size
    let type255_short_signers = seed_with(&seed, |c| {
        c.llmq_type = LlmqType::from_base(255);
        c.signers = bitset_with_ones(49, 49);
    });
    assert_eq!(
        parse_commitment(&type255_short_signers, kind).unwrap_err().to_string(),
        "unsupported quorum type"
    );

    // "noncanonical or undersized commitment": version 4 with type 1 (LLMQ_50_60)
    let v4_type1 = seed_with(&seed, |c| {
        c.version = 4;
        c.quorum_index = Some(0);
    });
    assert_eq!(
        parse_commitment(&v4_type1, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "noncanonical or undersized commitment": version 3 with type 5 (LLMQ_60_75)
    let bits60 = bitset_with_ones(60, 60);
    let v3_type5 = seed_with(&seed, |c| {
        c.llmq_type = LlmqType::Llmq60_75;
        c.signers = bits60.clone();
        c.valid_members = bits60.clone();
    });
    assert_eq!(
        parse_commitment(&v3_type5, LlmqType::Llmq60_75).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // Valid version 4 with type 5 (LLMQ_60_75) and quorumIndex 31 succeeds
    let valid_v4 = seed_with(&seed, |c| {
        c.version = 4;
        c.llmq_type = LlmqType::Llmq60_75;
        c.quorum_index = Some(31);
        c.signers = bitset_with_ones(60, 45);
        c.valid_members = bitset_with_ones(60, 45);
    });
    let parsed_v4 = parse_commitment(&valid_v4, LlmqType::Llmq60_75).expect("valid v4");
    assert_eq!(parsed_v4.quorum_index(), Some(31));

    // Every truncation offset of valid_v4 (version 4, indexed, 60-bit bitsets -> 8 bytes each)
    for len in 0..valid_v4.len() {
        let expected = if (38..=45).contains(&len) || (47..=54).contains(&len) {
            "ReadFixedBitSet(): declared size exceeds remaining bytes: iostream error"
        } else {
            "DataStream::read(): end of data: iostream error"
        };
        assert_eq!(
            parse_commitment(&valid_v4[..len], LlmqType::Llmq60_75).unwrap_err().to_string(),
            expected,
            "v4 truncation at {len}"
        );
    }

    // "noncanonical or undersized commitment": quorumIndex 32 (and -1) under v4 with type 5
    for bad_idx in [32i16, -1i16] {
        let wire = seed_with(&seed, |c| {
            c.version = 4;
            c.llmq_type = LlmqType::Llmq60_75;
            c.quorum_index = Some(bad_idx);
            c.signers = bits60.clone();
            c.valid_members = bits60.clone();
        });
        assert_eq!(
            parse_commitment(&wire, LlmqType::Llmq60_75).unwrap_err().to_string(),
            "noncanonical or undersized commitment",
            "index {bad_idx}"
        );
    }

    // "noncanonical or undersized commitment": signers sized params.size - 1
    let size_minus_1 = seed_with(&seed, |c| {
        c.signers = bitset_with_ones(49, 49);
    });
    assert_eq!(
        parse_commitment(&size_minus_1, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "noncanonical or undersized commitment": signers below threshold (29 < 30 for LLMQ_50_60)
    let below_threshold = seed_with(&seed, |c| {
        c.signers = bitset_with_ones(50, 29);
    });
    assert_eq!(
        parse_commitment(&below_threshold, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // Check order: below_threshold with unexpected type hits "noncanonical or undersized commitment" first
    assert_eq!(
        parse_commitment(&below_threshold, LlmqType::Llmq400_60).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "noncanonical or undersized commitment": validMembers sized params.size - 1
    let valid_members_size_minus_1 = seed_with(&seed, |c| {
        c.valid_members = bitset_with_ones(49, 49);
    });
    assert_eq!(
        parse_commitment(&valid_members_size_minus_1, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "noncanonical or undersized commitment": validMembers below threshold (29 < 30)
    let valid_members_below_threshold = seed_with(&seed, |c| {
        c.valid_members = bitset_with_ones(50, 29);
    });
    assert_eq!(
        parse_commitment(&valid_members_below_threshold, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "noncanonical or undersized commitment": non-canonical encoding that decodes
    // (a legacy-only signature in quorumSig under version 3 decodes as invalid and re-encodes as zeros).
    let (_, legacy_sig) = basic_and_legacy_sigs();
    let mut non_canon_wire = proof.seed.clone();
    let quorum_sig_offset = pk_offset + 48 + 32;
    non_canon_wire[quorum_sig_offset..quorum_sig_offset + 96].copy_from_slice(&legacy_sig);
    assert_eq!(
        parse_commitment(&non_canon_wire, kind).unwrap_err().to_string(),
        "noncanonical or undersized commitment"
    );

    // "unexpected quorum type": seed (LLMQ_50_60) with expected LLMQ_400_60
    assert_eq!(
        parse_commitment(&proof.seed, LlmqType::Llmq400_60).unwrap_err().to_string(),
        "unexpected quorum type"
    );
}

#[test]
fn parse_transaction_cases() {
    let (proof, _) = recorded_proof();
    let valid_tx = &proof.coinbase.transaction;
    assert!(parse_transaction(valid_tx).is_ok());

    let tx_err = |bytes: &[u8]| parse_transaction(bytes).err().expect("expected error").to_string();

    // "transaction size": 64 bytes and 100001 bytes; at-limit 100000 bytes passes size check
    assert_eq!(tx_err(&[0u8; 64]), "transaction size");
    assert_eq!(tx_err(&vec![0u8; 100_001]), "transaction size");
    assert_eq!(tx_err(&vec![0u8; 100_000]), "trailing transaction data");

    // "trailing transaction data"
    let mut trailing = valid_tx.clone();
    trailing.push(0);
    assert_eq!(tx_err(&trailing), "trailing transaction data");

    // end of data (truncated)
    assert_eq!(tx_err(&valid_tx[..10]), "DataStream::read(): end of data: iostream error");

    // "ReadCompactSize(): size too large: iostream error" (crafted input count)
    let mut too_large = 1u32.to_le_bytes().to_vec();
    write_compact_size(MAX_SIZE as u64 + 1, &mut too_large);
    assert_eq!(tx_err(&too_large), "ReadCompactSize(): size too large: iostream error");

    // MAX_SIZE count with no inputs behind it -> end of data (not size too large)
    let mut max_no_data = 1u32.to_le_bytes().to_vec();
    write_compact_size(MAX_SIZE as u64, &mut max_no_data);
    assert_eq!(tx_err(&max_no_data), "DataStream::read(): end of data: iostream error");

    // "non-canonical ReadCompactSize(): iostream error" (crafted input count: 0 as 0xfd 00 00)
    let non_canon = [1, 0, 0, 0, 0xfd, 0x00, 0x00, 0, 0, 0, 0, 0];
    assert_eq!(tx_err(&non_canon), "non-canonical ReadCompactSize(): iostream error");

    // Count above remaining bytes with valid element(s) and no CompactSize fault -> end of data
    let mut short_vin = vec![1, 0, 0, 0, 0xfc];
    short_vin.extend_from_slice(&[0u8; 36 + 1 + 4]);
    assert_eq!(tx_err(&short_vin), "DataStream::read(): end of data: iostream error");

    let mut short_vout = vec![1, 0, 0, 0, 0x00, 0xfc];
    short_vout.extend_from_slice(&[0u8; 8 + 1]);
    assert_eq!(tx_err(&short_vout), "DataStream::read(): end of data: iostream error");

    // Count within the bytes left: the script length's own non-minimal encoding
    let mut fitting_vin = vec![1, 0, 0, 0, 0x01];
    fitting_vin.extend_from_slice(&[0u8; 36]);
    fitting_vin.extend_from_slice(&[0xfd, 0x00, 0x00]);
    fitting_vin.extend_from_slice(&[0u8; 4]);
    assert_eq!(tx_err(&fitting_vin), "non-canonical ReadCompactSize(): iostream error");
}

#[test]
fn parse_transaction_short_vector_fault_in_second_element() {
    // The first element's 3-byte script holds fault-like bytes; the walk must skip its script
    // and, for an input, its nSequence before reaching the second element's script length.
    let mut vin = vec![1, 0, 0, 0, 0xfc];
    vin.extend_from_slice(&[0u8; 36]);
    vin.extend_from_slice(&[0x03, 0xfd, 0x00, 0x00]);
    vin.extend_from_slice(&[0xff; 4]);
    vin.extend_from_slice(&[0u8; 36]);
    vin.extend_from_slice(&[0xfd, 0x00, 0x00]);
    assert_eq!(vin.len(), 88);
    assert_eq!(
        parse_transaction(&vin).err().expect("expected error").to_string(),
        "non-canonical ReadCompactSize(): iostream error"
    );

    let mut vout = vec![1, 0, 0, 0, 0x00, 0xfc];
    vout.extend_from_slice(&[0u8; 8]);
    vout.extend_from_slice(&[0x03, 0xfd, 0x00, 0x00]);
    vout.extend_from_slice(&[0u8; 8]);
    vout.extend_from_slice(&[0xfd, 0x00, 0x00]);
    assert_eq!(vout.len(), 29);
    assert_eq!(
        parse_transaction(&vout).err().expect("expected error").to_string(),
        "non-canonical ReadCompactSize(): iostream error"
    );
}

#[test]
fn parse_transaction_short_vector_non_canonical_script_sig() {
    let mut wire = vec![1, 0, 0, 0, 0xfc];
    wire.extend_from_slice(&[0u8; 36]);
    wire.extend_from_slice(&[0xfd, 0x00, 0x00]);
    assert_eq!(wire.len(), 44);
    assert_eq!(
        parse_transaction(&wire).err().expect("expected error").to_string(),
        "non-canonical ReadCompactSize(): iostream error"
    );
}

#[test]
fn parse_transaction_short_vector_oversized_script_sig() {
    let mut wire = vec![1, 0, 0, 0, 0xfc];
    wire.extend_from_slice(&[0u8; 36]);
    wire.extend_from_slice(&[0xfe, 0x01, 0x00, 0x00, 0x02]);
    assert_eq!(
        parse_transaction(&wire).err().expect("expected error").to_string(),
        "ReadCompactSize(): size too large: iostream error"
    );
}

#[test]
fn parse_transaction_short_vector_non_canonical_script_pubkey() {
    let mut wire = vec![1, 0, 0, 0, 0x00, 0xfc];
    wire.extend_from_slice(&[0u8; 8]);
    wire.extend_from_slice(&[0xfd, 0x00, 0x00]);
    assert_eq!(
        parse_transaction(&wire).err().expect("expected error").to_string(),
        "non-canonical ReadCompactSize(): iostream error"
    );
}

#[test]
fn parse_transaction_short_vector_oversized_script_pubkey() {
    let mut wire = vec![1, 0, 0, 0, 0x00, 0xfc];
    wire.extend_from_slice(&[0u8; 8]);
    wire.extend_from_slice(&[0xfe, 0x01, 0x00, 0x00, 0x02]);
    assert_eq!(
        parse_transaction(&wire).err().expect("expected error").to_string(),
        "ReadCompactSize(): size too large: iostream error"
    );
}

#[test]
fn parse_mining_payload_cases() {
    let (proof, _) = recorded_proof();

    // All recorded mining transactions pass
    for (idx, link) in proof.links.iter().enumerate() {
        let m = parse_mining_payload(&link.mining.transaction).expect("recorded mining tx");
        assert!(m.envelope_ok, "link {idx} envelope_ok");
        assert!(m.payload_ok, "link {idx} payload_ok");
        assert_eq!(m.version, 1, "link {idx} version");
        assert!(m.height > 0, "link {idx} height");
        assert!(!m.commitment.is_empty(), "link {idx} commitment");
    }

    let base_tx = parse_transaction(&proof.links[0].mining.transaction)
        .expect("decode recorded mining tx")
        .to_mutable();

    // envelope_ok false for version-2 transaction
    let v2_tx = tx_with(&base_tx, |t| {
        t.version = 2;
        t.extra_payload.clear();
    });
    let m_v2 = parse_mining_payload(&core_serialize(&v2_tx)).expect("v2 tx");
    assert!(!m_v2.envelope_ok && !m_v2.payload_ok);

    // envelope_ok false for special transaction of another type (e.g. coinbase)
    let m_other = parse_mining_payload(&proof.coinbase.transaction).expect("coinbase tx");
    assert!(!m_other.envelope_ok && !m_other.payload_ok);

    // payload_ok false for payload with one extra byte
    let tx_extra = tx_with(&base_tx, |t| t.extra_payload.push(0));
    let m_extra = parse_mining_payload(&core_serialize(&tx_extra)).expect("extra payload");
    assert!(m_extra.envelope_ok && !m_extra.payload_ok);

    // payload_ok false for truncated payload
    let tx_trunc = tx_with(&base_tx, |t| {
        t.extra_payload.pop();
    });
    let m_trunc = parse_mining_payload(&core_serialize(&tx_trunc)).expect("trunc payload");
    assert!(m_trunc.envelope_ok && !m_trunc.payload_ok);

    // Invalid BLS object (legacy-only sig) in commitment re-serializes as zeros
    let (_, legacy_sig) = basic_and_legacy_sigs();
    // CFinalCommitmentTxPayload: 2 (version) + 4 (height) + commitment; membersSig is last 96 bytes
    let tx_legacy_sig = tx_with(&base_tx, |t| {
        let sig_start = t.extra_payload.len() - 96;
        t.extra_payload[sig_start..].copy_from_slice(&legacy_sig);
    });
    let m_legacy = parse_mining_payload(&core_serialize(&tx_legacy_sig)).expect("legacy sig");
    assert!(m_legacy.envelope_ok && m_legacy.payload_ok);
    assert_eq!(&m_legacy.commitment[m_legacy.commitment.len() - 96..], &[0u8; 96]);

    // Commitment re-encoding size boundary: 1024 bytes passes, 1025 bytes and 4000-bit fail
    let seed = parse_commitment(&proof.seed, LlmqType::Llmq50_60).expect("seed");
    let mining_payload_for = |qc: &[u8]| {
        let mut payload = Vec::with_capacity(6 + qc.len());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&100u32.to_le_bytes());
        payload.extend_from_slice(qc);
        parse_mining_payload(&core_serialize(&tx_with(&base_tx, |t| t.extra_payload = payload)))
            .expect("mining payload")
    };

    // Version 3 fixed fields = 307; 2840 bits = 3 + 355, 2848 bits = 3 + 356 -> 1024 bytes.
    let qc_1024 = seed_with(&seed, |c| {
        c.signers = bitset_with_ones(2840, 2840);
        c.valid_members = bitset_with_ones(2848, 2848);
    });
    assert_eq!(qc_1024.len(), 1024);
    let m_1024 = mining_payload_for(&qc_1024);
    assert!(m_1024.envelope_ok && m_1024.payload_ok);
    assert_eq!(m_1024.commitment.len(), 1024);

    // 2848 bits = 3 + 356, 2848 bits = 3 + 356 -> 307 + 359 + 359 = 1025 bytes.
    let qc_1025 = seed_with(&seed, |c| {
        c.signers = bitset_with_ones(2848, 2848);
        c.valid_members = bitset_with_ones(2848, 2848);
    });
    assert_eq!(qc_1025.len(), 1025);
    let m_1025 = mining_payload_for(&qc_1025);
    assert!(m_1025.envelope_ok && !m_1025.payload_ok);

    let big_bits = bitset_with_ones(4000, 4000);
    let big_qc = seed_with(&seed, |c| {
        c.signers = big_bits.clone();
        c.valid_members = big_bits;
    });
    assert!(big_qc.len() > 1024);
    let m_big = mining_payload_for(&big_qc);
    assert!(m_big.envelope_ok && !m_big.payload_ok);

    // CFinalCommitmentTxPayload nVersion 2 gives payload_ok true
    let tx_v2_payload = tx_with(&base_tx, |t| {
        t.extra_payload[..2].copy_from_slice(&2u16.to_le_bytes());
    });
    let m_v2_payload = parse_mining_payload(&core_serialize(&tx_v2_payload)).expect("v2 payload");
    assert!(m_v2_payload.envelope_ok && m_v2_payload.payload_ok);
    assert_eq!(m_v2_payload.version, 2);
}

#[test]
fn parse_coinbase_payload_and_coinbase_cases() {
    let (proof, _) = recorded_proof();
    let (base_tx, base_cbtx) = decode_recorded_coinbase(&proof);

    // Recorded coinbase succeeds
    let ok = coinbase(&proof.coinbase, &proof.target).expect("recorded coinbase");
    assert!(ok.envelope_ok && ok.payload_ok);
    assert_eq!(ok.height, proof.target.height as i32);

    // "coinbase inclusion": index 1 (even with valid merkle inclusion at index 1)
    let cb_leaf = sha256d(&proof.coinbase.transaction);
    let other_leaf = sha256d(&proof.links[0].mining.transaction);
    let path_idx1 = ProofMerklePath::build(&[other_leaf, cb_leaf], 1).expect("2-leaf path");
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&other_leaf);
    pair[32..].copy_from_slice(&cb_leaf);
    let mut cert_idx1 = proof.target.clone();
    cert_idx1.header = header_with_merkle_root(&proof.target.header, sha256d(&pair));
    let tx_idx1 = ProofTransaction {
        transaction: proof.coinbase.transaction.clone(),
        path: path_idx1,
    };
    assert!(tx_idx1.verify(&cert_idx1.header));
    assert_eq!(coinbase(&tx_idx1, &cert_idx1).unwrap_err().to_string(), "coinbase inclusion");

    // "coinbase inclusion": wrong merkle root
    let mut bad_root_cert = proof.target.clone();
    bad_root_cert.header.0[36] ^= 1;
    assert_eq!(
        coinbase(&proof.coinbase, &bad_root_cert).unwrap_err().to_string(),
        "coinbase inclusion"
    );

    // Check order: valid inclusion over 11 zero bytes propagates parse_transaction's error before envelope
    let (ptx_zero11, cert_zero11) = single_tx_proof(vec![0u8; 11], &proof.target);
    assert_eq!(
        coinbase(&ptx_zero11, &cert_zero11).unwrap_err().to_string(),
        "trailing transaction data"
    );
    // Inclusion is checked before the transaction parses: both faults give "coinbase inclusion"
    assert_eq!(coinbase(&ptx_zero11, &proof.target).unwrap_err().to_string(), "coinbase inclusion");

    // Helper: wrap a modified Transaction with valid single-leaf inclusion at index 0
    let check_tx_err = |tx: Transaction, expected: &str| {
        let bytes = core_serialize(&tx);
        let (ptx, cert) = single_tx_proof(bytes, &proof.target);
        assert_eq!(coinbase(&ptx, &cert).unwrap_err().to_string(), expected);
    };

    // "coinbase envelope": not coinbase (non-null prevout)
    let non_cb_input = TxIn::new(
        OutPoint::new(TxHash::from_lendian([1; 32]), 0),
        base_tx.inputs()[0].script_sig().clone(),
        base_tx.inputs()[0].sequence(),
    );
    check_tx_err(tx_with(&base_tx, |t| t.inputs = vec![non_cb_input]), "coinbase envelope");

    // "coinbase envelope": version 2
    check_tx_err(
        tx_with(&base_tx, |t| {
            t.version = 2;
            t.extra_payload.clear();
        }),
        "coinbase envelope",
    );

    // "coinbase envelope": another type
    check_tx_err(tx_with(&base_tx, |t| t.tx_type = TxType::QuorumCommitment), "coinbase envelope");

    // "coinbase envelope": empty scriptSig
    let empty_sig_input = TxIn::new(
        base_tx.inputs()[0].prevout(),
        Vec::<u8>::new().into(),
        base_tx.inputs()[0].sequence(),
    );
    check_tx_err(tx_with(&base_tx, |t| t.inputs = vec![empty_sig_input]), "coinbase envelope");

    // 100-byte scriptSig passes coinbase()
    let max_sig_input = TxIn::new(
        base_tx.inputs()[0].prevout(),
        vec![0x51u8; 100].into(),
        base_tx.inputs()[0].sequence(),
    );
    let tx_max_sig = tx_with(&base_tx, |t| t.inputs = vec![max_sig_input]);
    let (ptx_max_sig, cert_max_sig) = single_tx_proof(core_serialize(&tx_max_sig), &proof.target);
    let parsed_max_sig = coinbase(&ptx_max_sig, &cert_max_sig).expect("100-byte scriptSig");
    assert!(parsed_max_sig.envelope_ok && parsed_max_sig.payload_ok);

    // "coinbase envelope": 101-byte scriptSig
    let long_sig_input = TxIn::new(
        base_tx.inputs()[0].prevout(),
        vec![0x51u8; 101].into(),
        base_tx.inputs()[0].sequence(),
    );
    check_tx_err(tx_with(&base_tx, |t| t.inputs = vec![long_sig_input]), "coinbase envelope");

    // "coinbase envelope": no outputs
    check_tx_err(tx_with(&base_tx, |t| t.outputs.clear()), "coinbase envelope");

    // "coinbase payload": payload with an extra byte
    let extra_cb_tx = tx_with(&base_tx, |t| t.extra_payload.push(0));
    let parsed_extra = parse_coinbase_payload(&core_serialize(&extra_cb_tx)).expect("parse");
    assert!(parsed_extra.envelope_ok && !parsed_extra.payload_ok);
    check_tx_err(extra_cb_tx, "coinbase payload");

    let tx_with_cbtx =
        |cbtx: CoinbaseCommitment| tx_with(&base_tx, |t| t.extra_payload = encode_cbtx(&cbtx));

    // "coinbase payload": version 2
    check_tx_err(
        tx_with_cbtx(CoinbaseCommitment::new(
            CbCommitmentVersion::new(2),
            base_cbtx.height(),
            base_cbtx.merkle_root_mn_list(),
            base_cbtx.merkle_root_quorums(),
            None,
            None,
            None,
            None,
        )),
        "coinbase payload",
    );

    // "coinbase payload": height off by one
    check_tx_err(
        tx_with_cbtx(CoinbaseCommitment::new(
            base_cbtx.version(),
            (base_cbtx.height().to_u32() + 1).into(),
            base_cbtx.merkle_root_mn_list(),
            base_cbtx.merkle_root_quorums(),
            base_cbtx.best_cl_height_diff(),
            base_cbtx.best_cl_signature(),
            base_cbtx.credit_pool_balance(),
            base_cbtx.merkle_root_asset_unlocks(),
        )),
        "coinbase payload",
    );

    // "coinbase payload": best_cl_height_diff equal to cert height
    check_tx_err(
        tx_with_cbtx(CoinbaseCommitment::new(
            base_cbtx.version(),
            base_cbtx.height(),
            base_cbtx.merkle_root_mn_list(),
            base_cbtx.merkle_root_quorums(),
            Some(u64::from(proof.target.height)),
            base_cbtx.best_cl_signature(),
            base_cbtx.credit_pool_balance(),
            base_cbtx.merkle_root_asset_unlocks(),
        )),
        "coinbase payload",
    );

    // "coinbase payload": null quorum root
    check_tx_err(
        tx_with_cbtx(CoinbaseCommitment::new(
            base_cbtx.version(),
            base_cbtx.height(),
            base_cbtx.merkle_root_mn_list(),
            Some(MerkleRoot::from_lendian([0; 32])),
            base_cbtx.best_cl_height_diff(),
            base_cbtx.best_cl_signature(),
            base_cbtx.credit_pool_balance(),
            base_cbtx.merkle_root_asset_unlocks(),
        )),
        "coinbase payload",
    );

    // CbTx version 5 (with merkleRootAssetUnlocks present) succeeds through coinbase()
    let cbtx_v5 = CoinbaseCommitment::new(
        CbCommitmentVersion::new(5),
        base_cbtx.height(),
        base_cbtx.merkle_root_mn_list(),
        base_cbtx.merkle_root_quorums(),
        base_cbtx.best_cl_height_diff(),
        base_cbtx.best_cl_signature(),
        base_cbtx.credit_pool_balance(),
        Some(base_cbtx.merkle_root_asset_unlocks().unwrap_or_default()),
    );
    let tx_v5 = tx_with_cbtx(cbtx_v5);
    let (ptx_v5, cert_v5) = single_tx_proof(core_serialize(&tx_v5), &proof.target);
    let parsed_v5 = coinbase(&ptx_v5, &cert_v5).expect("cbtx version 5");
    assert!(parsed_v5.envelope_ok && parsed_v5.payload_ok);
    assert_eq!(parsed_v5.version, 5);
}
