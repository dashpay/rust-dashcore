//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Hashes of Dash Platform's post-quantum addresses.
//!
//! Each hash is a BIP-340 tagged hash: `SHA-256(SHA-256(tag) || SHA-256(tag) || message)`.
//! The functions hash the bytes they are given. Which key types, set sizes and thresholds
//! an address may use is Platform's rule, and Platform checks it.

use hashes::{hash_newtype, sha256, sha256t, HashEngine};
use thiserror::Error as ThisError;

/// Platform's key type number of a compressed ECDSA secp256k1 key.
pub const PLATFORM_KEY_TYPE_ECDSA_SECP256K1: u8 = 0;

/// Platform's key type number of an ML-DSA-65 key.
pub const PLATFORM_KEY_TYPE_ML_DSA_65: u8 = 5;

/// Platform's key type number of an SLH-DSA-SHA2-128s key.
pub const PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S: u8 = 8;

/// Platform's key type number of an ML-DSA-65 and ECDSA P-384 composite key.
pub const PLATFORM_KEY_TYPE_ML_DSA_65_ECDSA_P384: u8 = 11;

/// The tag of a [`P2pqkhHash`].
pub struct P2pqkhTag;

impl sha256t::Tag for P2pqkhTag {
    const MIDSTATE: sha256::Midstate = sha256::Midstate::hash_tag(b"DASH_PLATFORM_P2PQKH");
}

/// The tag of a [`P2pqshKeyHash`].
pub struct P2pqshKeyTag;

impl sha256t::Tag for P2pqshKeyTag {
    const MIDSTATE: sha256::Midstate = sha256::Midstate::hash_tag(b"DASH_PLATFORM_P2PQSH_KEY");
}

/// The tag of a [`P2pqshHash`].
pub struct P2pqshTag;

impl sha256t::Tag for P2pqshTag {
    const MIDSTATE: sha256::Midstate = sha256::Midstate::hash_tag(b"DASH_PLATFORM_P2PQSH");
}

hash_newtype! {
    /// The hash of a `P2pqkh` Platform address.
    #[hash_newtype(forward)]
    pub struct P2pqkhHash(sha256t::Hash<P2pqkhTag>);

    /// The hash a `P2pqsh` Platform address commits to for one key of its set.
    #[hash_newtype(forward)]
    pub struct P2pqshKeyHash(sha256t::Hash<P2pqshKeyTag>);

    /// The hash of a `P2pqsh` Platform address.
    #[hash_newtype(forward)]
    pub struct P2pqshHash(sha256t::Hash<P2pqshTag>);
}

/// A key set has more keys than the one byte a `P2pqsh` address hashes their number as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
#[error("a P2pqsh address takes at most 255 keys, got {0}")]
pub struct P2pqshKeyCountError(pub usize);

impl P2pqkhHash {
    /// Returns the hash of `key_type || public_key`.
    pub fn from_public_key(key_type: u8, public_key: &[u8]) -> Self {
        Self(typed_key_hash(key_type, public_key))
    }
}

impl P2pqshKeyHash {
    /// Returns the hash of `key_type || public_key`.
    pub fn from_public_key(key_type: u8, public_key: &[u8]) -> Self {
        Self(typed_key_hash(key_type, public_key))
    }
}

impl P2pqshHash {
    /// Returns the hash of `threshold || key count || (key_type || key_hash)` for each key.
    /// The order of `keys` is part of the address.
    pub fn from_key_hashes(
        threshold: u8,
        keys: &[(u8, P2pqshKeyHash)],
    ) -> Result<Self, P2pqshKeyCountError> {
        let key_count = u8::try_from(keys.len()).map_err(|_| P2pqshKeyCountError(keys.len()))?;
        let mut engine = sha256t::Hash::<P2pqshTag>::engine();
        engine.input(&[threshold, key_count]);
        for (key_type, key_hash) in keys {
            engine.input(&[*key_type]);
            engine.input(key_hash.as_byte_array());
        }
        Ok(Self(sha256t::Hash::from_engine(engine)))
    }
}

fn typed_key_hash<T: sha256t::Tag>(key_type: u8, public_key: &[u8]) -> sha256t::Hash<T> {
    let mut engine = sha256t::Hash::<T>::engine();
    engine.input(&[key_type]);
    engine.input(public_key);
    sha256t::Hash::from_engine(engine)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A BIP-340 tagged hash written out, to check the midstate construction against.
    fn tagged_hash(tag: &[u8], message: &[u8]) -> [u8; 32] {
        let tag_hash = sha256::Hash::hash(tag).to_byte_array();
        sha256::Hash::hash(&[&tag_hash, &tag_hash, message].concat()).to_byte_array()
    }

    fn typed_key(key_type: u8, public_key: &[u8]) -> Vec<u8> {
        [&[key_type][..], public_key].concat()
    }

    #[test]
    fn p2pqkh_hash_is_the_tagged_hash_of_the_key_type_and_the_key() {
        let public_key = [9; 32];
        let hash = P2pqkhHash::from_public_key(PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, &public_key);
        let message = typed_key(PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, &public_key);

        assert_eq!(
            hash.to_string(),
            "9177e23c0f743bcd37c0890ff506d49e90387931801752ba4d694fdfcfa9c704"
        );
        assert_eq!(hash.to_byte_array(), tagged_hash(b"DASH_PLATFORM_P2PQKH", &message));

        let prefixed = [&b"DASH_PLATFORM_P2PQKH"[..], &message].concat();
        assert_ne!(hash.to_byte_array(), sha256::Hash::hash(&prefixed).to_byte_array());
        assert_ne!(
            hash,
            P2pqkhHash::from_public_key(PLATFORM_KEY_TYPE_ML_DSA_65, &public_key),
            "the key type is part of the address"
        );
    }

    #[test]
    fn p2pqsh_key_hash_is_the_tagged_hash_of_the_key_type_and_the_key() {
        let public_key = [9; 32];
        let hash = P2pqshKeyHash::from_public_key(PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, &public_key);
        let message = typed_key(PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, &public_key);

        assert_eq!(
            hash.to_string(),
            "03a8b9c07280e92334f6400293c9456050df5c0286250a70dc8a6c0437cd057f"
        );
        assert_eq!(hash.to_byte_array(), tagged_hash(b"DASH_PLATFORM_P2PQSH_KEY", &message));
        assert_ne!(
            hash.to_byte_array(),
            P2pqkhHash::from_public_key(PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, &public_key)
                .to_byte_array(),
            "a key of a set must not hash to the address of the key alone"
        );
    }

    #[test]
    fn p2pqsh_hash_is_the_tagged_hash_of_the_threshold_the_count_and_each_key() {
        let keys = [
            (PLATFORM_KEY_TYPE_ML_DSA_65, P2pqshKeyHash::from_byte_array([1; 32])),
            (PLATFORM_KEY_TYPE_SLH_DSA_SHA2_128S, P2pqshKeyHash::from_byte_array([2; 32])),
        ];
        let hash = P2pqshHash::from_key_hashes(1, &keys).expect("two keys fit");
        let message = [&[1, 2, 5][..], &[1; 32], &[8], &[2; 32]].concat();

        assert_eq!(
            hash.to_string(),
            "659c3bde28fefe32627e3732f52083836de8e382f51a7e3def3eeee63d13ce04"
        );
        assert_eq!(hash.to_byte_array(), tagged_hash(b"DASH_PLATFORM_P2PQSH", &message));

        let prefixed = [&b"DASH_PLATFORM_P2PQSH"[..], &message].concat();
        assert_ne!(hash.to_byte_array(), sha256::Hash::hash(&prefixed).to_byte_array());

        let other_threshold = P2pqshHash::from_key_hashes(2, &keys).expect("two keys fit");
        let other_order =
            P2pqshHash::from_key_hashes(1, &[keys[1], keys[0]]).expect("two keys fit");
        assert_ne!(hash, other_threshold);
        assert_ne!(hash, other_order);
    }

    #[test]
    fn p2pqsh_hash_refuses_a_key_count_over_one_byte() {
        let key = (PLATFORM_KEY_TYPE_ML_DSA_65, P2pqshKeyHash::from_byte_array([1; 32]));

        assert!(P2pqshHash::from_key_hashes(1, &[key; 255]).is_ok());
        assert_eq!(P2pqshHash::from_key_hashes(1, &[key; 256]), Err(P2pqshKeyCountError(256)));
    }

    #[test]
    fn hashes_display_and_parse_in_the_order_they_are_computed() {
        let hash = P2pqkhHash::from_byte_array([0xab; 32]);
        let mut bytes = [0; 32];
        bytes[0] = 1;

        assert_eq!(
            P2pqkhHash::from_byte_array(bytes).to_string(),
            format!("01{}", "00".repeat(31))
        );
        assert_eq!(hash.to_string().parse::<P2pqkhHash>(), Ok(hash));
    }
}
