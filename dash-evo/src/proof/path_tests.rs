use dash_consensus::hash::sha256d;

use super::{ProofHeader, ProofMerklePath, ProofTransaction};

fn uint256_u8(v: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = v;
    out
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    sha256d(&buf)
}

fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut layer = leaves.to_vec();
    while layer.len() > 1 {
        if layer.len() & 1 != 0 {
            layer.push(layer[layer.len() - 1]);
        }
        let next_len = layer.len() / 2;
        for i in 0..next_len {
            layer[i] = hash_pair(&layer[2 * i], &layer[2 * i + 1]);
        }
        layer.truncate(next_len);
    }
    layer[0]
}

fn header_with_merkle_root(root: [u8; 32]) -> ProofHeader {
    let mut raw = [0u8; 80];
    raw[0..4].copy_from_slice(&1u32.to_le_bytes());
    raw[4..36].copy_from_slice(&[0xaa; 32]);
    raw[36..68].copy_from_slice(&root);
    ProofHeader(raw)
}

fn tx_bytes(len: usize) -> Vec<u8> {
    let mut tx = vec![0x22u8; len];
    if len >= 4 {
        tx[0..4].copy_from_slice(&1u32.to_le_bytes());
    }
    tx
}

#[test]
fn header_accessors_read_prev_block_and_merkle_root() {
    let prev = [0x11; 32];
    let root = [0x22; 32];
    let mut raw = [0u8; 80];
    raw[4..36].copy_from_slice(&prev);
    raw[36..68].copy_from_slice(&root);
    let header = ProofHeader(raw);
    assert_eq!(header.0, raw);
    assert_eq!(header.hash_prev_block(), prev);
    assert_eq!(header.hash_merkle_root(), root);
}

#[test]
fn verify_refuses_count_zero() {
    let leaf = uint256_u8(1);
    let path = ProofMerklePath {
        index: 0,
        count: 0,
        siblings: vec![],
    };
    assert!(!path.verify(leaf, leaf));
}

#[test]
fn verify_refuses_count_over_limit() {
    let leaf = uint256_u8(1);
    let siblings = vec![uint256_u8(2); 17];
    let mut root = leaf;
    for sibling in &siblings {
        root = hash_pair(&root, sibling);
    }
    let path = ProofMerklePath {
        index: 0,
        count: 100_001,
        siblings,
    };
    assert!(!path.verify(leaf, root));
}

#[test]
fn verify_refuses_index_eq_count() {
    // Only the index bound refuses this path: with count 4 the same siblings verify, and with
    // count 3 every step passes the sibling rule and ends at width 1, position 0.
    let (leaf, a, b) = (uint256_u8(1), uint256_u8(2), uint256_u8(3));
    let root = hash_pair(&b, &hash_pair(&a, &leaf));
    let mut path = ProofMerklePath {
        index: 3,
        count: 4,
        siblings: vec![a, b],
    };
    assert!(path.verify(leaf, root));
    path.count = 3;
    assert!(!path.verify(leaf, root));
}

#[test]
fn verify_refuses_18_siblings() {
    let leaf = uint256_u8(1);
    let siblings = vec![uint256_u8(2); 18];
    let mut root = leaf;
    for sibling in &siblings {
        root = hash_pair(&root, sibling);
    }
    let path = ProofMerklePath {
        index: 0,
        count: 100_000,
        siblings,
    };
    assert!(!path.verify(leaf, root));
}

#[test]
fn verify_refuses_extra_sibling_past_root() {
    let leaves = [uint256_u8(1), uint256_u8(2)];
    let root = merkle_root(&leaves);
    let mut path = ProofMerklePath::build(&leaves, 0).unwrap();
    assert!(path.verify(leaves[0], root));
    // The extra sibling equals the running hash, so the duplicate rule passes and the walk would
    // end at width 1, position 0 on H(root, root): only `width <= 1` refuses it.
    path.siblings.push(root);
    assert!(!path.verify(leaves[0], hash_pair(&root, &root)));
}

#[test]
fn verify_refuses_duplicate_step_with_different_sibling() {
    let leaves = [uint256_u8(1), uint256_u8(2), uint256_u8(3)];
    let mut path = ProofMerklePath::build(&leaves, 2).unwrap();
    let bogus_sibling = uint256_u8(9);
    path.siblings[0] = bogus_sibling;
    let mutated_root = hash_pair(&path.siblings[1], &hash_pair(&leaves[2], &bogus_sibling));
    assert!(!path.verify(leaves[2], mutated_root));
}

#[test]
fn verify_refuses_non_duplicate_step_with_equal_sibling() {
    let leaf = uint256_u8(1);
    let path = ProofMerklePath {
        index: 0,
        count: 2,
        siblings: vec![leaf],
    };
    assert!(!path.verify(leaf, hash_pair(&leaf, &leaf)));
}

#[test]
fn verify_refuses_too_few_siblings() {
    let leaves = [uint256_u8(1), uint256_u8(2), uint256_u8(3), uint256_u8(4)];
    let mut path = ProofMerklePath::build(&leaves, 0).unwrap();
    path.siblings.pop();
    let partial_root = hash_pair(&leaves[0], &leaves[1]);
    assert!(!path.verify(leaves[0], partial_root));
}

#[test]
fn verify_refuses_wrong_root() {
    let leaves = [uint256_u8(1), uint256_u8(2), uint256_u8(3)];
    let mut root = merkle_root(&leaves);
    let path = ProofMerklePath::build(&leaves, 1).unwrap();
    assert!(path.verify(leaves[1], root));
    root[0] ^= 1;
    assert!(!path.verify(leaves[1], root));
}

#[test]
fn verify_accepts_every_index_for_counts_1_2_3_4_5_7() {
    for count in [1usize, 2, 3, 4, 5, 7] {
        let leaves: Vec<[u8; 32]> = (1..=count).map(|i| uint256_u8(i as u8)).collect();
        let root = merkle_root(&leaves);
        for index in 0..count {
            let path = ProofMerklePath::build(&leaves, index as u32).unwrap();
            assert!(path.verify(leaves[index], root), "count={count}, index={index}");
        }
    }
}

#[test]
fn build_refuses_merkle_index() {
    let leaves = [uint256_u8(1), uint256_u8(2)];
    let err = ProofMerklePath::build(&leaves, 2).unwrap_err();
    assert_eq!(err.to_string(), "merkle index");

    let empty_err = ProofMerklePath::build(&[], 0).unwrap_err();
    assert_eq!(empty_err.to_string(), "merkle index");
}

#[test]
fn build_refuses_mutated_merkle_tree() {
    let x = [0x33; 32];
    let err = ProofMerklePath::build(&[x, x], 0).unwrap_err();
    assert_eq!(err.to_string(), "mutated merkle tree");
}

#[test]
fn proof_transaction_verify_checks_size_and_root() {
    let tx64 = tx_bytes(64);
    let hash64 = sha256d(&tx64);
    let path64 = ProofMerklePath::build(&[hash64], 0).unwrap();
    let header64 = header_with_merkle_root(hash64);
    assert!(path64.verify(hash64, header64.hash_merkle_root()));
    assert!(
        !ProofTransaction {
            transaction: tx64,
            path: path64,
        }
        .verify(&header64)
    );

    let tx_over = tx_bytes(100_001);
    let hash_over = sha256d(&tx_over);
    let path_over = ProofMerklePath::build(&[hash_over], 0).unwrap();
    let header_over = header_with_merkle_root(hash_over);
    assert!(
        !ProofTransaction {
            transaction: tx_over,
            path: path_over,
        }
        .verify(&header_over)
    );

    let tx_ok = tx_bytes(80);
    let hash_ok = sha256d(&tx_ok);
    let other = uint256_u8(9);
    let leaves = [hash_ok, other];
    let root = merkle_root(&leaves);
    let path_ok = ProofMerklePath::build(&leaves, 0).unwrap();
    let proof_tx = ProofTransaction {
        transaction: tx_ok,
        path: path_ok,
    };
    let header_ok = header_with_merkle_root(root);
    assert!(proof_tx.verify(&header_ok));

    let mut bad_root = root;
    bad_root[31] ^= 1;
    let header_bad = header_with_merkle_root(bad_root);
    assert!(!proof_tx.verify(&header_bad));
}

// Core: v24.0.7 src/test/quorum_proofs_tests.cpp:574-586 positional_merkle_shape_and_mutation
#[test]
fn positional_merkle_shape_and_mutation() {
    let leaves = [uint256_u8(1), uint256_u8(2), uint256_u8(3)];
    let root = hash_pair(&hash_pair(&leaves[0], &leaves[1]), &hash_pair(&leaves[2], &leaves[2]));
    let mut path = ProofMerklePath::build(&leaves, 2).unwrap();
    assert!(path.verify(leaves[2], root));
    path.count = 4;
    assert!(!path.verify(leaves[2], root));
    let mut path = ProofMerklePath::build(&[leaves[0]], 0).unwrap();
    assert!(path.verify(leaves[0], leaves[0]));
    path.siblings.push(leaves[0]);
    assert!(!path.verify(leaves[0], hash_pair(&leaves[0], &leaves[0])));
    assert_eq!(ProofMerklePath::build(&leaves, 3).unwrap_err().to_string(), "merkle index");
}
