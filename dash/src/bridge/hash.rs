//! Hashes: the same bytes in the same order on both sides.

use dash_script::PubKeyHash;
use dashcore_crypto::dash_pkc::eddsa::EddsaPkHash;

use crate::PlatformNodeId;
use crate::hash_types::{
    BlockHash, ProTxHash, PubkeyHash, QuorumHash, ScriptHash, TxMerkleNode, Txid,
};

macro_rules! hash_pair {
    ($to:ident, $from:ident, $core:ident, $base:path, $name:literal) => {
        #[doc = concat!("base-sdk's ", $name, ": the same bytes.")]
        pub fn $to(hash: &$core) -> $base {
            <$base>::from(hash.to_byte_array())
        }

        #[doc = concat!("This crate's ", $name, ": the same bytes.")]
        pub fn $from(hash: &$base) -> $core {
            $core::from_byte_array(*hash.as_bytes())
        }
    };
}

hash_pair!(txid_to_base, txid_from_base, Txid, dash_primitives::TxHash, "transaction id");
hash_pair!(
    block_hash_to_base,
    block_hash_from_base,
    BlockHash,
    dash_primitives::BlockHash,
    "block hash"
);
hash_pair!(
    quorum_hash_to_base,
    quorum_hash_from_base,
    QuorumHash,
    dash_primitives::QuorumHash,
    "quorum hash"
);
hash_pair!(
    merkle_root_to_base,
    merkle_root_from_base,
    TxMerkleNode,
    dash_primitives::MerkleRoot,
    "transaction merkle root"
);
hash_pair!(
    pro_tx_hash_to_base,
    pro_tx_hash_from_base,
    ProTxHash,
    dash_primitives::TxHash,
    "proTxHash, which base-sdk types as the ProRegTx's id"
);
hash_pair!(pubkey_hash_to_base, pubkey_hash_from_base, PubkeyHash, PubKeyHash, "public key hash");
hash_pair!(
    script_hash_to_base,
    script_hash_from_base,
    ScriptHash,
    dash_script::ScriptHash,
    "script hash"
);
hash_pair!(
    platform_node_id_to_base,
    platform_node_id_from_base,
    PlatformNodeId,
    EddsaPkHash,
    "platform node id"
);
