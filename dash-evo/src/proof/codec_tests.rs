use std::fs;
use std::path::Path;

use dash_consensus::hash::sha256d;
use dash_consensus::merkle::compute_merkle_root;
use dash_consensus::primitives::core_serialize;
use dash_pkc::bls::core::BlsSigValue;
use dash_pkc::bls::{
    BlsEagerSig, BlsGlobalSig, BlsScIetf, BlsSchemeKind, BlsSchemeSource, BlsSecretKey,
};
use serde_json::Value;

use crate::bls::BlsCtx;
use crate::cbtx::CBTX_VERSION_CLSIG_AND_BALANCE;

use super::build_tests::make_coinbase_tx;
use super::{
    MAX_PROOF_BYTES, MAX_PROOF_CERTIFICATES, MAX_PROOF_HEADERS, ProofCertificate, ProofHeader,
    ProofLink, ProofMerklePath, ProofProjection, ProofState, ProofTransaction, QuorumProofChain,
};

pub(super) fn decode_hex(s: &str) -> Vec<u8> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs.iter().map(|&[hi, lo]| (hex_nibble(hi) << 4) | hex_nibble(lo)).collect()
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

fn empty_cert() -> ProofCertificate {
    ProofCertificate {
        height: 0,
        header: ProofHeader([0u8; 80]),
        signature: BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
    }
}

fn empty_link() -> ProofLink {
    ProofLink {
        certificate: empty_cert(),
        mining: ProofTransaction::default(),
        ancestors: vec![],
    }
}

fn minimal_chain() -> QuorumProofChain {
    let mut tx = vec![0x33u8; 80];
    tx[0..4].copy_from_slice(&1u32.to_le_bytes());
    QuorumProofChain {
        anchor: ProofState {
            network: 1,
            height: 100,
            block_hash: [0x11; 32],
            masternode_root: [0x22; 32],
            quorum_root: [0x33; 32],
        },
        seed: vec![0x44; 8],
        seed_path: ProofMerklePath {
            index: 0,
            count: 1,
            siblings: vec![],
        },
        links: vec![],
        target: empty_cert(),
        coinbase: ProofTransaction {
            transaction: tx,
            path: ProofMerklePath {
                index: 0,
                count: 1,
                siblings: vec![],
            },
        },
    }
}

pub(super) fn basic_and_legacy_sigs() -> ([u8; 96], [u8; 96]) {
    let key = BlsSecretKey::<BlsScIetf>::from_ikm(&[7; 32]).expect("valid secret key");
    let basic = key.sign_message(b"quorum-proof-sig").to_bytes();
    let legacy =
        BlsGlobalSig::decode(&basic).unwrap().get(BlsCtx::BASIC).to_bytes(BlsSchemeKind::Legacy);
    (basic, legacy)
}

fn recorded_testnet_proof_bytes() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/core/0364ed626ec2/test/functional/data/quorum_proof.json");
    let raw = fs::read_to_string(&path).expect("read quorum_proof.json");
    let json: Value = serde_json::from_str(&raw).expect("parse quorum_proof.json");
    let hex = json["proof_hex"].as_str().expect("proof_hex string");
    decode_hex(hex)
}

#[test]
fn encode_refuses_proof_blob_limit() {
    let mut chain = minimal_chain();
    chain.seed = vec![0u8; MAX_PROOF_BYTES + 1];
    assert_eq!(chain.encode().unwrap_err().to_string(), "proof blob limit");
}

#[test]
fn decode_refuses_proof_blob_length_over_limit_and_past_remaining() {
    let mut wire = minimal_chain().encode().unwrap();
    // Offset of seed length: 8 (magic) + 101 (anchor) = 109.
    let seed_len_pos = 8 + 101;
    // Over limit (1025 > 1024), with enough bytes remaining so only the limit check trips.
    wire[seed_len_pos..seed_len_pos + 4].copy_from_slice(&1025u32.to_le_bytes());
    wire.extend(std::iter::repeat_n(0u8, 2048));
    assert_eq!(QuorumProofChain::decode(&wire).unwrap_err().to_string(), "proof blob length");

    // Within limit (500 <= 1024), but longer than the bytes left.
    let mut short = minimal_chain().encode().unwrap();
    short[seed_len_pos..seed_len_pos + 4].copy_from_slice(&500u32.to_le_bytes());
    assert_eq!(QuorumProofChain::decode(&short).unwrap_err().to_string(), "proof blob length");
}

#[test]
fn encode_refuses_proof_path_limit() {
    let mut chain = minimal_chain();
    chain.seed_path.siblings = vec![[0x55; 32]; 18];
    assert_eq!(chain.encode().unwrap_err().to_string(), "proof path limit");
}

#[test]
fn decode_refuses_proof_path_length_18_and_past_remaining() {
    // Offset of seed_path sibling count: 8 (magic) + 101 (anchor) + 4 + 8 (seed) + 8 (index+count).
    let path_count_pos = 8 + 101 + 4 + 8 + 8;

    let mut over = minimal_chain().encode().unwrap();
    over[path_count_pos] = 18;
    over.extend(std::iter::repeat_n(0u8, 18 * 32));
    assert_eq!(QuorumProofChain::decode(&over).unwrap_err().to_string(), "proof path length");

    let mut short = minimal_chain().encode().unwrap();
    short.truncate(path_count_pos + 1);
    short[path_count_pos] = 1;
    short.extend(std::iter::repeat_n(0u8, 31));
    assert_eq!(QuorumProofChain::decode(&short).unwrap_err().to_string(), "proof path length");
}

#[test]
fn encode_refuses_proof_transaction_limit() {
    let mut chain = minimal_chain();
    let mut tx = vec![0x11u8; 100_001];
    tx[0..4].copy_from_slice(&1u32.to_le_bytes());
    chain.coinbase.transaction = tx;
    assert_eq!(chain.encode().unwrap_err().to_string(), "proof transaction limit");
}

#[test]
fn codec_refuses_proof_size_limit_on_decode_and_encode() {
    assert_eq!(
        QuorumProofChain::decode(&vec![0u8; MAX_PROOF_BYTES + 1]).unwrap_err().to_string(),
        "proof size limit"
    );

    // Final proof size limit check in encode.
    let mut chain = minimal_chain();
    chain.seed = vec![0u8; MAX_PROOF_BYTES];
    assert_eq!(chain.encode().unwrap_err().to_string(), "proof size limit");

    // Per-link proof size limit check in encode: it fires after link 0. Without it, link 1's
    // 4097 ancestors would give "total ancestor limit" before the final check.
    let mut chain_with_link = minimal_chain();
    chain_with_link.seed = vec![0u8; MAX_PROOF_BYTES];
    chain_with_link.links.push(empty_link());
    chain_with_link.links.push(ProofLink {
        ancestors: vec![ProofHeader([0u8; 80]); MAX_PROOF_HEADERS + 1],
        ..empty_link()
    });
    assert_eq!(chain_with_link.encode().unwrap_err().to_string(), "proof size limit");
}

#[test]
fn decode_refuses_proof_version() {
    let mut wire = minimal_chain().encode().unwrap();
    wire[7] = b'1';
    assert_eq!(QuorumProofChain::decode(&wire).unwrap_err().to_string(), "proof version");
}

#[test]
fn codec_refuses_certificate_limit_on_decode_and_encode() {
    let mut chain = minimal_chain();
    chain.links = vec![empty_link(); MAX_PROOF_CERTIFICATES];
    assert_eq!(chain.encode().unwrap_err().to_string(), "certificate limit");

    let mut wire = minimal_chain().encode().unwrap();
    // Offset of link count u16: 8 (magic) + 101 (anchor) + 4 + 8 (seed) + 9 (seed_path).
    let links_count_pos = 8 + 101 + 4 + 8 + 9;
    wire[links_count_pos..links_count_pos + 2]
        .copy_from_slice(&(MAX_PROOF_CERTIFICATES as u16).to_le_bytes());
    assert_eq!(QuorumProofChain::decode(&wire).unwrap_err().to_string(), "certificate limit");
}

#[test]
fn encode_refuses_total_ancestor_limit() {
    let mut chain = minimal_chain();
    chain.links.push(ProofLink {
        certificate: empty_cert(),
        mining: ProofTransaction::default(),
        ancestors: vec![ProofHeader([0u8; 80]); MAX_PROOF_HEADERS + 1],
    });
    assert_eq!(chain.encode().unwrap_err().to_string(), "total ancestor limit");
}

#[test]
fn decode_refuses_ancestor_length_budget_over_budget_and_past_remaining() {
    let mut chain = minimal_chain();
    chain.links.push(empty_link());
    let base = chain.encode().unwrap();
    // Offset of link[0].ancestors count u16:
    // 8 (magic) + 101 (anchor) + 4 + 8 (seed) + 9 (seed_path) + 2 (links len)
    // + 180 (cert) + 4 (tx len 0) + 9 (tx path) = 325.
    let anc_count_pos = 8 + 101 + 4 + 8 + 9 + 2 + 180 + 4 + 9;

    // Over budget (4097 > 4096), with enough trailing bytes so only budget trips.
    let mut over_budget = base.clone();
    over_budget[anc_count_pos..anc_count_pos + 2]
        .copy_from_slice(&((MAX_PROOF_HEADERS + 1) as u16).to_le_bytes());
    over_budget.extend(std::iter::repeat_n(0u8, (MAX_PROOF_HEADERS + 1) * 80));
    assert_eq!(
        QuorumProofChain::decode(&over_budget).unwrap_err().to_string(),
        "ancestor length/budget"
    );

    // Within budget (1 <= 4096), but fewer than 80 bytes left.
    let mut short = base[..anc_count_pos + 2].to_vec();
    short[anc_count_pos..anc_count_pos + 2].copy_from_slice(&1u16.to_le_bytes());
    short.extend(std::iter::repeat_n(0u8, 79));
    assert_eq!(QuorumProofChain::decode(&short).unwrap_err().to_string(), "ancestor length/budget");
}

#[test]
fn decode_refuses_transaction_over_100000_bytes() {
    // Offset of the coinbase transaction length: 8 (magic) + 101 (anchor) + 4 + 8 (seed)
    // + 9 (seed_path) + 2 (links len 0) + 180 (target certificate) = 312.
    let tx_len_pos = 8 + 101 + 4 + 8 + 9 + 2 + 180;
    let base = minimal_chain().encode().unwrap();
    let with_length = |size: u32| {
        let mut wire = base[..tx_len_pos].to_vec();
        wire.extend_from_slice(&size.to_le_bytes());
        wire.extend(std::iter::repeat_n(0u8, 100_001 + 9));
        QuorumProofChain::decode(&wire).unwrap_err().to_string()
    };
    assert_eq!(with_length(100_001), "proof blob length");
    assert_eq!(with_length(100_000), "trailing proof data");
}

#[test]
fn decode_ancestor_budget_is_cumulative_across_links() {
    let mut chain = minimal_chain();
    for count in [4000, 96] {
        chain.links.push(ProofLink {
            ancestors: vec![ProofHeader([0u8; 80]); count],
            ..empty_link()
        });
    }
    let wire = chain.encode().unwrap();
    assert_eq!(QuorumProofChain::decode(&wire).unwrap(), chain);

    // Link 1's ancestor count: 8 + 101 + 4 + 8 + 9 + 2, then link 0 (180 certificate, 4 + 9
    // transaction, 2 count, 4000 headers), then link 1's certificate and transaction.
    let link1_count_pos = 8 + 101 + 4 + 8 + 9 + 2 + (180 + 13 + 2 + 4000 * 80) + 180 + 13;
    assert_eq!(&wire[link1_count_pos..link1_count_pos + 2], &96u16.to_le_bytes());
    let mut over = wire;
    over[link1_count_pos..link1_count_pos + 2].copy_from_slice(&97u16.to_le_bytes());
    assert_eq!(QuorumProofChain::decode(&over).unwrap_err().to_string(), "ancestor length/budget");
}

#[test]
fn decode_refuses_trailing_proof_data() {
    let mut wire = minimal_chain().encode().unwrap();
    wire.push(0x00);
    assert_eq!(QuorumProofChain::decode(&wire).unwrap_err().to_string(), "trailing proof data");
}

#[test]
fn decode_refuses_end_of_data() {
    assert_eq!(
        QuorumProofChain::decode(&[]).unwrap_err().to_string(),
        "DataStream::read(): end of data: iostream error"
    );

    let wire = minimal_chain().encode().unwrap();
    // Truncated inside anchor (fixed-size read past end).
    assert_eq!(
        QuorumProofChain::decode(&wire[..50]).unwrap_err().to_string(),
        "DataStream::read(): end of data: iostream error"
    );
}

#[test]
fn certificate_bls_signature_cases_match_core() {
    let (basic, legacy) = basic_and_legacy_sigs();
    let zero = [0u8; 96];
    let malleable = [0xff; 96];

    // Confirm each test vector lands in its intended BlsEagerSig::decode case.
    let basic_src = BlsSchemeSource::Version(BlsSchemeKind::Basic);
    let legacy_src = BlsSchemeSource::Version(BlsSchemeKind::Legacy);
    assert!(BlsEagerSig::decode(&basic, basic_src).unwrap().is_valid());
    assert!(!BlsEagerSig::decode(&zero, basic_src).unwrap().is_valid());
    assert!(!BlsEagerSig::decode(&legacy, basic_src).unwrap().is_valid());
    assert!(BlsEagerSig::decode(&legacy, legacy_src).unwrap().is_valid());
    assert!(BlsEagerSig::decode(&malleable, basic_src).is_err());

    let mut base = minimal_chain().encode().unwrap();
    // Offset of target certificate signature:
    // 8 (magic) + 101 (anchor) + 4 + 8 (seed) + 9 (seed_path) + 2 (links len 0) + 4 (height) + 80 (header) = 216.
    let sig_pos = 8 + 101 + 4 + 8 + 9 + 2 + 4 + 80;

    // Valid basic signature round-trips unchanged.
    base[sig_pos..sig_pos + 96].copy_from_slice(&basic);
    let decoded = QuorumProofChain::decode(&base).unwrap();
    assert!(decoded.target.signature.is_valid());
    assert_eq!(decoded.encode().unwrap(), base);

    // All-zero signature decodes as invalid without error and re-encodes as 96 zero bytes.
    let mut zero_wire = base.clone();
    zero_wire[sig_pos..sig_pos + 96].copy_from_slice(&zero);
    let decoded_zero = QuorumProofChain::decode(&zero_wire).unwrap();
    assert!(!decoded_zero.target.signature.is_valid());
    let reencoded_zero = decoded_zero.encode().unwrap();
    assert_eq!(&reencoded_zero[sig_pos..sig_pos + 96], &zero);

    // Legacy-only signature decodes as invalid without error and re-encodes as 96 zero bytes.
    let mut legacy_wire = base.clone();
    legacy_wire[sig_pos..sig_pos + 96].copy_from_slice(&legacy);
    let decoded_legacy = QuorumProofChain::decode(&legacy_wire).unwrap();
    assert!(!decoded_legacy.target.signature.is_valid());
    let reencoded_legacy = decoded_legacy.encode().unwrap();
    assert_eq!(&reencoded_legacy[sig_pos..sig_pos + 96], &zero);

    // The identity encoding (0xc0, then zeros): SetBytes resets it, so CheckMalleable fails in
    // both schemes.
    let mut identity = [0u8; 96];
    identity[0] = 0xc0;
    let mut identity_wire = base.clone();
    identity_wire[sig_pos..sig_pos + 96].copy_from_slice(&identity);
    assert_eq!(
        QuorumProofChain::decode(&identity_wire).unwrap_err().to_string(),
        "malleable BLS object: iostream error"
    );

    // Non-canonical bytes under both schemes fail with malleable BLS object.
    let mut bad_wire = base;
    bad_wire[sig_pos..sig_pos + 96].copy_from_slice(&malleable);
    assert_eq!(
        QuorumProofChain::decode(&bad_wire).unwrap_err().to_string(),
        "malleable BLS object: iostream error"
    );
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:433-455 real_testnet_wire_and_crypto,
// all_truncations_and_old_format_rejected; :568-573 cumulative_header_budget
#[test]
fn recorded_testnet_proof_round_trip_and_mutated_rejections() {
    let bytes = recorded_testnet_proof_bytes();
    assert_eq!(bytes.len(), 3469);

    let proof = QuorumProofChain::decode(&bytes).unwrap();
    assert_eq!(proof.links.len(), 3);
    let ancestor_counts: Vec<usize> = proof.links.iter().map(|l| l.ancestors.len()).collect();
    assert_eq!(ancestor_counts, vec![0, 1, 4]);
    assert_eq!(proof.anchor.network, 1);
    assert_eq!(proof.anchor.height, 1_548_500);
    assert_eq!(proof.target.height, 1_549_547);
    assert!(proof.target.signature.is_valid());
    assert!(proof.coinbase.verify(&proof.target.header));
    assert_eq!(proof.encode().unwrap(), bytes);

    for len in 0..bytes.len() {
        assert!(QuorumProofChain::decode(&bytes[..len]).is_err(), "truncation at {len} succeeded");
    }

    let mut old = bytes.clone();
    old[7] = b'1';
    assert_eq!(QuorumProofChain::decode(&old).unwrap_err().to_string(), "proof version");

    let mut extra = bytes;
    extra.push(0);
    assert_eq!(QuorumProofChain::decode(&extra).unwrap_err().to_string(), "trailing proof data");

    let mut bloated = proof;
    bloated.links[0].ancestors.resize(MAX_PROOF_HEADERS, ProofHeader([0u8; 80]));
    assert_eq!(bloated.encode().unwrap_err().to_string(), "total ancestor limit");
}

fn proof_with_roots(mn_root: [u8; 32], quorum_root: [u8; 32]) -> (QuorumProofChain, ProofState) {
    let height = 905_200u32;
    let cb_tx = make_coinbase_tx(CBTX_VERSION_CLSIG_AND_BALANCE, height, mn_root, quorum_root, 1);
    let cb_bytes = core_serialize(cb_tx.as_ref());
    let cb_hash = sha256d(&cb_bytes);
    let mut raw_header = [0u8; 80];
    raw_header[0..4].copy_from_slice(&1u32.to_le_bytes());
    raw_header[36..68].copy_from_slice(&cb_hash);
    let header = ProofHeader(raw_header);
    let mut chain = minimal_chain();
    chain.target = ProofCertificate {
        height,
        header,
        signature: BlsEagerSig::new(BlsSigValue::invalid(), BlsSchemeKind::Basic),
    };
    chain.coinbase = ProofTransaction {
        transaction: cb_bytes,
        path: ProofMerklePath::build(&[cb_hash], 0).expect("coinbase path"),
    };
    let state = ProofState {
        network: chain.anchor.network,
        height,
        block_hash: header.hash(),
        masternode_root: mn_root,
        quorum_root,
    };
    (chain, state)
}

#[test]
fn encode_bootstrap_refuses_projection_count() {
    let leaf = vec![0xaa; 16];
    let root = sha256d(&leaf);
    let (chain, state) = proof_with_roots([0x11; 32], root);
    let rec = ProofProjection {
        kind: 0,
        leaf,
        path: ProofMerklePath::build(&[root], 0).expect("path"),
    };

    assert_eq!(
        chain.encode_bootstrap_with(&state, &[]).unwrap_err().to_string(),
        "projection count"
    );
    assert_eq!(
        chain.encode_bootstrap_with(&state, &vec![rec.clone(); 17]).unwrap_err().to_string(),
        "projection count"
    );
    assert!(chain.encode_bootstrap_with(&state, &vec![rec; 16]).is_ok());
}

#[test]
fn encode_bootstrap_refuses_state_mismatch_per_field() {
    let leaf = vec![0xaa; 16];
    let root = sha256d(&leaf);
    let (chain, state) = proof_with_roots([0x11; 32], root);
    let rec = ProofProjection {
        kind: 0,
        leaf,
        path: ProofMerklePath::build(&[root], 0).expect("path"),
    };

    type StateEdit = fn(&mut ProofState);
    let cases: [(&str, StateEdit); 5] = [
        ("network", |s| s.network ^= 1),
        ("height", |s| s.height += 1),
        ("block_hash", |s| s.block_hash[0] ^= 1),
        ("masternode_root", |s| s.masternode_root[0] ^= 1),
        ("quorum_root", |s| s.quorum_root[0] ^= 1),
    ];
    for (label, mutate) in cases {
        let mut wrong = state;
        mutate(&mut wrong);
        assert_eq!(
            chain
                .encode_bootstrap_with(&wrong, std::slice::from_ref(&rec))
                .unwrap_err()
                .to_string(),
            "state does not match proof target",
            "{label}"
        );
    }
}

#[test]
fn encode_bootstrap_refuses_projection_inclusion_per_clause() {
    // Clause 1: kind > 1 (leaf and path valid for both roots).
    {
        let leaf = vec![0xbb; 20];
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots(root, root);
        let rec = ProofProjection {
            kind: 2,
            leaf,
            path: ProofMerklePath::build(&[root], 0).expect("path"),
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }

    // Clause 2: empty leaf (hash and path match quorum root).
    {
        let leaf = Vec::new();
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots([0x11; 32], root);
        let rec = ProofProjection {
            kind: 0,
            leaf,
            path: ProofMerklePath::build(&[root], 0).expect("path"),
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }

    // Clause 3: 64-byte leaf (hash and path match quorum root).
    {
        let leaf = vec![0x42; 64];
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots([0x11; 32], root);
        let rec = ProofProjection {
            kind: 0,
            leaf,
            path: ProofMerklePath::build(&[root], 0).expect("path"),
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }

    // Clause 4 boundary: a 4096-byte leaf is accepted.
    {
        let leaf = vec![0x43; 4096];
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots([0x11; 32], root);
        let rec = ProofProjection {
            kind: 0,
            leaf,
            path: ProofMerklePath::build(&[root], 0).expect("path"),
        };
        assert!(chain.encode_bootstrap_with(&state, &[rec]).is_ok());
    }

    // Clause 4: 4097-byte leaf (hash and path match quorum root).
    {
        let leaf = vec![0x43; 4097];
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots([0x11; 32], root);
        let rec = ProofProjection {
            kind: 0,
            leaf,
            path: ProofMerklePath::build(&[root], 0).expect("path"),
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }

    // Clause 5: wrong path for valid leaf and kind.
    {
        let leaf = vec![0x44; 20];
        let root = sha256d(&leaf);
        let (chain, state) = proof_with_roots([0x11; 32], root);
        let rec = ProofProjection {
            kind: 0,
            leaf,
            path: ProofMerklePath {
                index: 0,
                count: 2,
                siblings: vec![[0x99; 32]],
            },
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }

    // Clause 6: kind-1 record whose path opens against quorum_root instead of masternode_root.
    {
        let leaf = vec![0x45; 20];
        let q_root = sha256d(&leaf);
        let mn_root = [0x22; 32];
        assert!(q_root != mn_root);
        let (chain, state) = proof_with_roots(mn_root, q_root);
        let rec = ProofProjection {
            kind: 1,
            leaf,
            path: ProofMerklePath::build(&[q_root], 0).expect("path"),
        };
        assert_eq!(
            chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
            "projection inclusion"
        );
    }
}

#[test]
fn encode_bootstrap_refuses_bootstrap_size_limit() {
    let leaf = vec![0x55; 100];
    let root = sha256d(&leaf);
    let (mut chain, state) = proof_with_roots([0x11; 32], root);
    let rec = ProofProjection {
        kind: 0,
        leaf,
        path: ProofMerklePath::build(&[root], 0).expect("path"),
    };
    chain.seed.clear();
    let base_proof_len = chain.encode().expect("base proof").len();
    // Bootstrap overhead beyond proof bytes: 4 (proof len) + 1 (count) + 1 (kind) + 4 (leaf len)
    // + 100 (leaf) + 9 (empty path) = 119 bytes.
    let overhead = 4 + 1 + 1 + 4 + 100 + 9;
    let exact_seed_len = MAX_PROOF_BYTES - base_proof_len - overhead;
    chain.seed = vec![0x77; exact_seed_len];
    let exact = chain
        .encode_bootstrap_with(&state, std::slice::from_ref(&rec))
        .expect("exact MAX_PROOF_BYTES succeeds");
    assert_eq!(exact.len(), MAX_PROOF_BYTES);

    chain.seed.push(0x77);
    assert!(chain.encode().expect("proof alone fits").len() <= MAX_PROOF_BYTES);
    assert_eq!(
        chain.encode_bootstrap_with(&state, &[rec]).unwrap_err().to_string(),
        "bootstrap size limit"
    );
}

#[test]
fn encode_bootstrap_checks_run_in_core_order() {
    let leaf = vec![0x68; 16];
    let root = sha256d(&leaf);
    let (mut chain, state) = proof_with_roots([0x11; 32], root);
    let bad_rec = ProofProjection {
        kind: 2,
        leaf,
        path: ProofMerklePath::build(&[root], 0).expect("path"),
    };
    let mut wrong = state;
    wrong.height += 1;

    // A wrong state and a bad record: the state check comes first.
    assert_eq!(
        chain
            .encode_bootstrap_with(&wrong, std::slice::from_ref(&bad_rec))
            .unwrap_err()
            .to_string(),
        "state does not match proof target"
    );

    chain.coinbase.path.index = 1;
    // No records and a bad coinbase: the count check comes first.
    assert_eq!(
        chain.encode_bootstrap_with(&state, &[]).unwrap_err().to_string(),
        "projection count"
    );
    // A bad coinbase and a wrong state: the coinbase check comes first.
    assert_eq!(
        chain.encode_bootstrap_with(&wrong, &[bad_rec]).unwrap_err().to_string(),
        "coinbase inclusion"
    );
}

#[test]
fn encode_bootstrap_propagates_coinbase_and_verify_errors() {
    let leaf = vec![0x66; 16];
    let root = sha256d(&leaf);
    let (mut chain, state) = proof_with_roots([0x11; 32], root);
    let rec = ProofProjection {
        kind: 0,
        leaf,
        path: ProofMerklePath::build(&[root], 0).expect("path"),
    };

    // 1-arg encode_bootstrap propagates verify errors.
    assert_eq!(
        chain.encode_bootstrap(std::slice::from_ref(&rec)).unwrap_err().to_string(),
        "untrusted snapshot"
    );

    // Coinbase inclusion error propagates from encode_bootstrap_with.
    chain.coinbase.path.index = 1;
    assert_eq!(
        chain.encode_bootstrap_with(&state, std::slice::from_ref(&rec)).unwrap_err().to_string(),
        "coinbase inclusion"
    );

    // Coinbase payload error propagates (zero quorum root).
    let (zero_chain, zero_state) = proof_with_roots([0x11; 32], [0; 32]);
    assert_eq!(
        zero_chain.encode_bootstrap_with(&zero_state, &[rec]).unwrap_err().to_string(),
        "coinbase payload"
    );
}

#[test]
fn encode_bootstrap_wire_layout_decoded_by_hand() {
    let q0 = vec![0x10; 12];
    let q1 = vec![0x11; 20];
    let q_leaves = [sha256d(&q0), sha256d(&q1)];
    let (q_root, q_mutated) = compute_merkle_root(q_leaves.to_vec());
    assert!(!q_mutated);

    let m0 = vec![0x20; 14];
    let m1 = vec![0x21; 18];
    let m2 = vec![0x22; 24];
    let m_leaves = [sha256d(&m0), sha256d(&m1), sha256d(&m2)];
    let (mn_root, mn_mutated) = compute_merkle_root(m_leaves.to_vec());
    assert!(!mn_mutated);

    let (chain, state) = proof_with_roots(mn_root, q_root);
    let rec0 = ProofProjection {
        kind: 0,
        leaf: q1,
        path: ProofMerklePath::build(&q_leaves, 1).expect("q1 path"),
    };
    let rec1 = ProofProjection {
        kind: 1,
        leaf: m2,
        path: ProofMerklePath::build(&m_leaves, 2).expect("m2 path"),
    };
    assert!(!rec0.path.siblings.is_empty());
    assert_eq!(rec1.path.siblings.len(), 2);

    let records = [rec0, rec1];
    let wire = chain.encode_bootstrap_with(&state, &records).expect("encode_bootstrap_with");
    let expected_proof = chain.encode().expect("proof encode");

    let mut cur = wire.as_slice();
    let take = |buf: &mut &[u8], n: usize| -> Vec<u8> {
        let (head, tail) = buf.split_at(n);
        *buf = tail;
        head.to_vec()
    };
    let read_u32 =
        |buf: &mut &[u8]| -> u32 { u32::from_le_bytes(take(buf, 4).try_into().expect("u32")) };

    let proof_len = read_u32(&mut cur) as usize;
    assert_eq!(proof_len, expected_proof.len());
    assert_eq!(take(&mut cur, proof_len), expected_proof);

    let count = take(&mut cur, 1)[0];
    assert_eq!(count, 2);

    for expected in &records {
        assert_eq!(take(&mut cur, 1)[0], expected.kind);
        let leaf_len = read_u32(&mut cur) as usize;
        assert_eq!(leaf_len, expected.leaf.len());
        assert_eq!(take(&mut cur, leaf_len), expected.leaf);
        let index = read_u32(&mut cur);
        let tree_count = read_u32(&mut cur);
        let sib_len = usize::from(take(&mut cur, 1)[0]);
        let siblings: Vec<[u8; 32]> =
            (0..sib_len).map(|_| take(&mut cur, 32).try_into().expect("32-byte sibling")).collect();
        assert_eq!(
            ProofMerklePath {
                index,
                count: tree_count,
                siblings,
            },
            expected.path
        );
    }
    assert!(cur.is_empty(), "trailing bootstrap bytes");
}
