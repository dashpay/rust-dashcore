// SPDX-License-Identifier: CC0-1.0

//! The script tree a P2MR output commits to.
//!
//! The tree is BIP 341's, with its tags and no internal key, as BIP 360 uses it. Its leaves have
//! Dash Core's leaf version `0xd0`, whose scripts check post-quantum signatures.

use hashes::{HashEngine, sha256, sha256t};

use crate::blockdata::opcodes;
use crate::blockdata::script::{Builder, Script, ScriptBuf};
use crate::consensus::Encodable;
use crate::hash_types::ScriptMerkleRoot;

/// The leaf version of Dash Core's post-quantum leaf scripts.
const LEAF_VERSION: u8 = 0xd0;

/// `OP_CHECKMLDSA65SIG`, which acts as `OP_RETURN` outside a leaf script.
const OP_CHECKMLDSA65SIG: u8 = 0xbc;

/// `OP_CHECKSLHDSA128SSIG`, which acts as `OP_RETURN` outside a leaf script.
const OP_CHECKSLHDSA128SSIG: u8 = 0xbe;

struct TapLeafTag;

impl sha256t::Tag for TapLeafTag {
    const MIDSTATE: sha256::Midstate = sha256::Midstate::hash_tag(b"TapLeaf");
}

struct TapBranchTag;

impl sha256t::Tag for TapBranchTag {
    const MIDSTATE: sha256::Midstate = sha256::Midstate::hash_tag(b"TapBranch");
}

impl ScriptBuf {
    /// Generates the leaf script that an ML-DSA-65 signature of `public_key` satisfies.
    pub fn new_ml_dsa_65_leaf(public_key: &[u8; 1952]) -> Self {
        Builder::new()
            .push_slice(public_key)
            .push_opcode(opcodes::All::from(OP_CHECKMLDSA65SIG))
            .into_script()
    }

    /// Generates the leaf script that an SLH-DSA-SHA2-128s signature of `public_key` satisfies.
    pub fn new_slh_dsa_sha2_128s_leaf(public_key: &[u8; 32]) -> Self {
        Builder::new()
            .push_slice(public_key)
            .push_opcode(opcodes::All::from(OP_CHECKSLHDSA128SSIG))
            .into_script()
    }
}

impl ScriptMerkleRoot {
    /// Returns the root of the tree whose only leaf is `script`.
    pub fn from_leaf(script: &Script) -> Self {
        let mut engine = sha256t::Hash::<TapLeafTag>::engine();
        engine.input(&[LEAF_VERSION]);
        script.consensus_encode(&mut engine).expect("engines don't error");
        Self::from_byte_array(sha256t::Hash::from_engine(engine).to_byte_array())
    }

    /// Returns the root of the tree that joins the trees of `a` and `b`, in either order.
    pub fn from_branches(a: Self, b: Self) -> Self {
        let mut engine = sha256t::Hash::<TapBranchTag>::engine();
        engine.input(a.min(b).as_byte_array());
        engine.input(a.max(b).as_byte_array());
        Self::from_byte_array(sha256t::Hash::from_engine(engine).to_byte_array())
    }
}

#[cfg(test)]
mod tests {
    use hashes::sha256;

    use super::*;

    /// The vectors of the DIP for post-quantum outputs.
    #[test]
    fn roots_match_the_dip_vectors() {
        let slh_dsa_key = std::array::from_fn(|i| i as u8 + 1);
        let slh_dsa_leaf = ScriptBuf::new_slh_dsa_sha2_128s_leaf(&slh_dsa_key);
        assert_eq!(
            slh_dsa_leaf.to_hex_string(),
            "200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20be"
        );
        let ml_dsa_key = std::array::from_fn(|i| ((i + 1) % 256) as u8);
        let ml_dsa_leaf = ScriptBuf::new_ml_dsa_65_leaf(&ml_dsa_key);
        assert_eq!(
            sha256::Hash::hash(ml_dsa_leaf.as_bytes()).to_string(),
            "332af85477710a42823f41b5a861f1c15c0e4bf35776fb294c7ae2d44e416dfb"
        );

        let a = ScriptMerkleRoot::from_leaf(&slh_dsa_leaf);
        let b = ScriptMerkleRoot::from_leaf(&ml_dsa_leaf);
        assert_eq!(
            a.to_string(),
            "3f8180dc28dbfc8ff9995b8052ba808c3a85b9f8e3053fb8e011ac3c83290749"
        );
        assert_eq!(
            b.to_string(),
            "50124229cc72192d9772716f64f92cfba628aac96ee713b93a840a1f4d6fe7ec"
        );
        let root = ScriptMerkleRoot::from_branches(a, b);
        assert_eq!(
            root.to_string(),
            "e359b5d92990b29500572cad9b78541064b4ba656c89673d728c7b8b8c909fa0"
        );
        assert_eq!(ScriptMerkleRoot::from_branches(b, a), root);
    }
}
