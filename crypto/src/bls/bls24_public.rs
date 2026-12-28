//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! BLS24-509 public keys and their shares.

#[cfg(feature = "bls")]
use core::fmt;

use dash_pkc::bls24::Bls24PkBytes as PkcPkBytes;
#[cfg(feature = "bls")]
use dash_pkc::bls24::{Bls24PkShare as PkcPkShare, Bls24PublicKey as PkcPublicKey};
use dash_types::{make_bytes, Hashable};
#[cfg(feature = "bls")]
use delegate::delegate;
#[cfg(feature = "bls")]
use hex_conservative::DisplayHex;

#[cfg(feature = "bls")]
use super::{Bls24Signature, BlsError, BlsShareId, BLS24_SK_LEN};
use super::{BLS24_PK_HASH_LEN, BLS24_PK_LEN};
use crate::macros::impl_bincode_bytes;

make_bytes! {
    /// BLS24-509 public key bytes (256 bytes, unvalidated).
    Bls24PkBytes, BLS24_PK_LEN
}

impl_bincode_bytes!(Bls24PkBytes, BLS24_PK_LEN);

/// The double SHA-256 of the bytes.
impl Hashable for Bls24PkBytes {
    type Hash = Bls24PkHash;

    fn hash(&self) -> Self::Hash {
        Bls24PkHash::from_bytes(*PkcPkBytes::from_bytes(self.to_bytes()).hash().as_bytes())
    }
}

#[cfg(feature = "bls")]
impl Bls24PkBytes {
    /// Reads the bytes as a public key.
    pub fn to(&self) -> Result<Bls24PublicKey, BlsError> {
        Bls24PublicKey::from_bytes(self.as_bytes())
    }

    /// Whether the bytes are null or read as a key that re-encodes to them.
    pub fn is_canonical(&self) -> bool {
        PkcPkBytes::from_bytes(self.to_bytes()).is_canonical()
    }
}

make_bytes! {
    /// BLS24-509 public key hash (32 bytes).
    Bls24PkHash, BLS24_PK_HASH_LEN, rev
}

impl_bincode_bytes!(Bls24PkHash, BLS24_PK_HASH_LEN);

/// A BLS24-509 public key.
#[cfg(feature = "bls")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "Bls24PkBytes", try_from = "Bls24PkBytes"))]
pub struct Bls24PublicKey(pub(super) PkcPublicKey);

#[cfg(feature = "bls")]
impl Bls24PublicKey {
    delegate! {
        to PkcPublicKey {
            /// Parses a compressed G2 point.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn from_bytes(bytes: &[u8; BLS24_PK_LEN]) -> Result<Self, BlsError>;
        }
        to self.0 {
            /// The compressed G2 point.
            pub fn to_bytes(&self) -> [u8; BLS24_PK_LEN];

            /// Adds `tweak * G` to the point.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn add_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, BlsError>;

            /// Multiplies the point by `tweak`.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn mul_tweak(&self, tweak: &[u8; BLS24_SK_LEN]) -> Result<Self, BlsError>;

            /// Negates the point.
            #[expr($.map(Self).map_err(BlsError::from))]
            pub fn negate(&self) -> Result<Self, BlsError>;
        }
    }

    /// Checks `sig` over a 32-byte digest.
    pub fn verify_digest(&self, digest: &[u8; 32], sig: &Bls24Signature) -> Result<(), BlsError> {
        Ok(self.0.verify_digest(digest, &sig.0)?)
    }

    /// Checks `sig` over a message.
    pub fn verify_message(&self, msg: &[u8], sig: &Bls24Signature) -> Result<(), BlsError> {
        Ok(self.0.verify_message(msg, &sig.0)?)
    }

    /// Checks a proof that the holder of this key has its secret key.
    pub fn verify_possession(&self, pop: &Bls24Signature) -> Result<(), BlsError> {
        Ok(self.0.verify_possession(&pop.0)?)
    }

    /// Sums public keys, skipping their proofs of possession.
    ///
    /// Run [`Self::verify_possession`] on each key first, or a rogue key can claim the sum.
    pub fn aggregate_unchecked(keys: &[&Self]) -> Result<Self, BlsError> {
        Ok(Self(PkcPublicKey::aggregate(&keys.iter().map(|item| &item.0).collect::<Vec<_>>())?))
    }

    /// Evaluates the master public key polynomial at `id`.
    pub fn derive_share(master_pks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError> {
        Ok(Self(PkcPublicKey::derive_share(
            &master_pks.iter().map(|item| &item.0).collect::<Vec<_>>(),
            id,
        )?))
    }

    /// Recovers the master public key from public key shares.
    ///
    /// Shares short of the threshold yield a key that mismatches with the master keypair.
    pub fn recover_shares(shares: &[&Bls24PkShare]) -> Result<Self, BlsError> {
        let shares: Vec<PkcPkShare> =
            shares.iter().map(|share| PkcPkShare::new(share.id, share.pk.0)).collect();
        let shares: Vec<&PkcPkShare> = shares.iter().collect();
        Ok(Self(PkcPublicKey::recover_shares(&shares)?))
    }
}

#[cfg(feature = "bls")]
impl fmt::Debug for Bls24PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bls24PublicKey({})", self.to_bytes().as_hex())
    }
}

#[cfg(feature = "bls")]
impl From<Bls24PublicKey> for Bls24PkBytes {
    fn from(pk: Bls24PublicKey) -> Self {
        Self::from_bytes(pk.to_bytes())
    }
}

#[cfg(feature = "bls")]
impl TryFrom<Bls24PkBytes> for Bls24PublicKey {
    type Error = BlsError;

    fn try_from(bytes: Bls24PkBytes) -> Result<Self, Self::Error> {
        bytes.to()
    }
}

/// A public key share for threshold recovery.
#[cfg(feature = "bls")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Bls24PkShare {
    id: BlsShareId,
    pk: Bls24PublicKey,
}

#[cfg(feature = "bls")]
impl Bls24PkShare {
    /// Pairs a public key with its participant id.
    pub fn new(id: BlsShareId, pk: Bls24PublicKey) -> Self {
        Self {
            id,
            pk,
        }
    }

    /// The participant id.
    pub fn id(&self) -> &BlsShareId {
        &self.id
    }

    /// The public key.
    pub fn public_key(&self) -> &Bls24PublicKey {
        &self.pk
    }
}

#[cfg(all(test, feature = "bls"))]
mod tests {
    use super::*;
    use crate::tests::bls24::*;

    #[test_case::test_case(make_key(1).public_key().into() => (true, Ok(make_key(1).public_key())); "a key")]
    #[test_case::test_case(
        [0xff; BLS24_PK_LEN].into() => matches (false, Err(BlsError::InvalidPublicKey(_)));
        "bytes that are no key"
    )]
    fn bytes_read_as_their_public_key(
        bytes: Bls24PkBytes,
    ) -> (bool, Result<Bls24PublicKey, BlsError>) {
        (bytes.is_canonical(), bytes.to())
    }

    #[test_case::test_case(1 => Ok(()); "its key")]
    #[test_case::test_case(2 => matches Err(BlsError::VerificationFailed(_)); "another key")]
    fn a_proof_of_possession_verifies_under(seed: u8) -> Result<(), BlsError> {
        make_key(seed).public_key().verify_possession(&make_key(1).prove_possession())
    }

    #[test]
    fn an_aggregate_key_verifies_the_aggregate_signature() {
        let [a, b] = [make_key(1), make_key(2)];
        let pk = Bls24PublicKey::aggregate_unchecked(&[&a.public_key(), &b.public_key()]).unwrap();
        let sig =
            Bls24Signature::aggregate(&[&a.sign_digest(&DIGEST), &b.sign_digest(&DIGEST)]).unwrap();

        assert_eq!(pk.verify_digest(&DIGEST, &sig), Ok(()));
    }

    #[cfg(feature = "bincode")]
    #[test]
    fn bytes_encode_as_their_raw_arrays() {
        let config = bincode::config::standard();
        let pk = Bls24PkBytes::from(make_key(1).public_key());
        let hash = Hashable::hash(&pk);

        let encoded = bincode::encode_to_vec(pk, config).unwrap();
        assert_eq!(encoded, bincode::encode_to_vec(pk.to_bytes(), config).unwrap());
        assert_eq!(bincode::decode_from_slice(&encoded, config).unwrap(), (pk, encoded.len()));

        let encoded = bincode::encode_to_vec(hash, config).unwrap();
        assert_eq!(encoded, bincode::encode_to_vec(hash.to_bytes(), config).unwrap());
        assert_eq!(bincode::decode_from_slice(&encoded, config).unwrap(), (hash, encoded.len()));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_public_key_serializes_as_its_bytes() {
        let pk = make_key(1).public_key();
        let json = serde_json::to_string(&pk).unwrap();

        assert_eq!(json, serde_json::to_string(&Bls24PkBytes::from(pk)).unwrap());
        assert_eq!(serde_json::from_str::<Bls24PublicKey>(&json).unwrap(), pk);
    }
}
