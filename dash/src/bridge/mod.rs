//! Conversions between this crate's types and base-sdk's (`dash-primitives`, `dash-script`,
//! `dash-pkc`, `dash-p2p-core`), behind the feature `base-sdk-bridge`.
//!
//! Every pair is two functions, `<value>_to_base` and `<value>_from_base`. They are functions
//! rather than `From` impls because some of the types on this side ([`PublicKey`](crate::PublicKey),
//! [`PubkeyHash`](crate::PubkeyHash), [`Network`](crate::Network)) are defined in other crates.
//!
//! - Hashes, outpoints, inputs, outputs, scripts and block headers map field for field and can't
//!   fail.
//! - Transactions, and so blocks, cross as Dash Core's serialization, because base-sdk keeps a
//!   special transaction's payload as bytes and this crate keeps it decoded. They fail with a
//!   [`BridgeError`] if the other side refuses the bytes. So do the payload of a special
//!   transaction, ChainLocks, InstantSend locks and the masternode list messages.
//! - Keys cross as their encodings, and addresses as their hash.
//!
//! What crosses is what Dash Core serializes. An input's `witness`, which Dash doesn't have, and
//! a payload on a transaction whose version or type doesn't carry one are left behind.
//!
//! # Messages
//!
//! `mnlistdiff` and `qrinfo` cross in the layout of protocol 70230 and later. base-sdk's values in
//! an older layout are refused. What crosses is the value a side decoded, written as that side
//! writes it, not the bytes a peer sent. The two sides normalize different things:
//!
//! - base-sdk keeps the quorum indexes of a ChainLock signature as a set, as Core does. This
//!   crate keeps them as they came, so a list that is unordered or repeats an index comes back
//!   from base-sdk ascending and without repeats. Core writes them that way.
//! - This crate reads any nonzero flag byte as true and drops bits past the end of a bitset.
//!   base-sdk refuses both in a peer's bytes, but not in what this crate writes.
//!
//! This crate refuses some messages that Core and base-sdk read: a snapshot skip mode outside 0
//! to 3, a list entry of version 2 or later with an unknown masternode type, and a bitset of more
//! than 1,000,000 bits.
//!
//! # Display direction
//!
//! A hash keeps its bytes when it crosses, but the two sides don't always print them in the same
//! order. base-sdk prints every hash reversed, as Dash Core's `GetHex` does. Compare and store
//! bytes, and take a string for a hash field of Core's RPC from the base-sdk side.
//!
//! | here | base-sdk | here prints | same string |
//! |---|---|---|---|
//! | `Txid` | `TxHash` | reversed | yes |
//! | `BlockHash` | `BlockHash` | reversed | yes |
//! | `QuorumHash` | `QuorumHash` | reversed | yes |
//! | `TxMerkleNode` | `MerkleRoot` | reversed | yes |
//! | `ProTxHash` | `TxHash` | forward | no |
//! | `PubkeyHash` | `PubKeyHash` (`EcdsaPkHash`) | forward | no |
//! | `ScriptHash` | `ScriptHash` | forward | no |
//! | `PlatformNodeId` | `EddsaPkHash` | forward | no |

mod address;
mod block;
mod hash;
mod key;
mod message;
mod payload;
mod script;
mod transaction;

use std::fmt::Display;

use dash_types::codec::BaseCodec;

use crate::consensus::{Decodable, Encodable, deserialize};

pub use address::{address_from_base, address_to_base, network_from_base, network_to_base};
pub use block::{block_from_base, block_to_base, header_from_base, header_to_base};
pub use hash::{
    block_hash_from_base, block_hash_to_base, merkle_root_from_base, merkle_root_to_base,
    platform_node_id_from_base, platform_node_id_to_base, pro_tx_hash_from_base,
    pro_tx_hash_to_base, pubkey_hash_from_base, pubkey_hash_to_base, quorum_hash_from_base,
    quorum_hash_to_base, script_hash_from_base, script_hash_to_base, txid_from_base, txid_to_base,
};
pub use key::{
    private_key_from_base, private_key_to_base, public_key_from_base, public_key_to_base,
};
pub use message::{
    chain_lock_from_base, chain_lock_to_base, instant_lock_from_base, instant_lock_to_base,
    mn_list_diff_from_base, mn_list_diff_to_base, qr_info_from_base, qr_info_to_base,
};
pub use payload::{payload_from_base, payload_to_base};
pub use script::{
    script_pubkey_from_base, script_pubkey_to_base, script_sig_from_base, script_sig_to_base,
};
pub use transaction::{
    out_point_from_base, out_point_to_base, transaction_from_base, transaction_to_base,
    tx_in_from_base, tx_in_to_base, tx_out_from_base, tx_out_to_base,
};

/// A value that could not cross the bridge.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// This crate's value has no base-sdk form.
    #[error("{kind} to base-sdk: {reason}")]
    ToBase {
        /// The kind of value.
        kind: &'static str,
        /// Why it was refused.
        reason: String,
    },
    /// base-sdk's value has no form in this crate.
    #[error("{kind} from base-sdk: {reason}")]
    FromBase {
        /// The kind of value.
        kind: &'static str,
        /// Why it was refused.
        reason: String,
    },
}

fn to_base_error(kind: &'static str, reason: impl Display) -> BridgeError {
    BridgeError::ToBase {
        kind,
        reason: reason.to_string(),
    }
}

fn from_base_error(kind: &'static str, reason: impl Display) -> BridgeError {
    BridgeError::FromBase {
        kind,
        reason: reason.to_string(),
    }
}

/// The base-sdk value of one of this crate's: this crate writes it, base-sdk reads every byte.
fn to_base<T: Encodable, U: BaseCodec>(kind: &'static str, value: &T) -> Result<U, BridgeError> {
    let mut bytes = Vec::new();
    value.consensus_encode(&mut bytes).map_err(|e| to_base_error(kind, e))?;
    decode_all(kind, &bytes, U::decode)
}

/// `bytes` read by one of base-sdk's decoders, all of them.
fn decode_all<U, E: Display>(
    kind: &'static str,
    mut bytes: &[u8],
    decode: impl FnOnce(&mut &[u8]) -> Result<U, E>,
) -> Result<U, BridgeError> {
    let value = decode(&mut bytes).map_err(|e| to_base_error(kind, e))?;
    if bytes.is_empty() {
        Ok(value)
    } else {
        Err(to_base_error(kind, format_args!("{} bytes left over", bytes.len())))
    }
}

/// [`from_base`], for a value that base-sdk's decoder gives for the bytes it writes. Code can build
/// others, whose bytes mean something else.
fn from_base_exact<U: BaseCodec + PartialEq, T: Decodable>(
    kind: &'static str,
    value: &U,
) -> Result<T, BridgeError> {
    let mut bytes = Vec::new();
    value.encode(&mut bytes);
    let read = U::decode(&mut bytes.as_slice()).map_err(|e| from_base_error(kind, e))?;
    if read != *value {
        return Err(from_base_error(kind, "base-sdk reads its bytes as another value"));
    }
    deserialize(&bytes).map_err(|e| from_base_error(kind, e))
}

/// This crate's value of one of base-sdk's: base-sdk writes it, this crate reads every byte.
fn from_base<U: BaseCodec, T: Decodable>(kind: &'static str, value: &U) -> Result<T, BridgeError> {
    let mut bytes = Vec::new();
    value.encode(&mut bytes);
    deserialize(&bytes).map_err(|e| from_base_error(kind, e))
}

#[cfg(test)]
mod tests {
    use dash_primitives::TxType;

    use super::*;

    #[test]
    fn a_value_that_its_bytes_do_not_give_is_refused() {
        let transaction = |tx_type| {
            let mut payload = vec![1; 145];
            payload[0] = 2;
            dash_primitives::Transaction::new(3, tx_type, vec![], vec![], 0, payload)
        };
        let cross = |tx_type| {
            from_base_exact::<_, crate::Transaction>("transaction", &transaction(tx_type))
        };
        let core = cross(TxType::AssetUnlock).expect("it crosses");
        // The same bytes, and only the check tells the two apart.
        let spelled = transaction(TxType::Unknown(9));
        assert_eq!(from_base("transaction", &spelled), Ok(core));
        let error = cross(TxType::Unknown(9)).expect_err("base-sdk reads an AssetUnlock");
        assert!(error.to_string().contains("another value"), "{error}");
    }
}
