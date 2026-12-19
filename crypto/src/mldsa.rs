//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-DSA-65 (FIPS 204) keys and signatures.
//!
//! A signature is over the message itself, under a context string of at most 255 bytes.
//! Signing is the deterministic variant, so a seed, a message and a context always give
//! the same signature.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey,
};
use thiserror::Error as ThisError;

/// Encoded ML-DSA-65 public key length.
pub const MLDSA_65_PK_LEN: usize = 1952;

/// Encoded ML-DSA-65 signature length.
pub const MLDSA_65_SIG_LEN: usize = 3309;

/// Length of the seed an ML-DSA-65 key pair is expanded from.
pub const MLDSA_65_SEED_LEN: usize = 32;

/// The longest context string ML-DSA signs under.
pub const MLDSA_CTX_MAX_LEN: usize = 255;

/// Errors produced by ML-DSA-65 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlDsa65Error {
    /// The public key does not have the length of an encoded key.
    #[error("invalid ML-DSA-65 public key length {0} (expected {MLDSA_65_PK_LEN})")]
    InvalidPublicKeyLength(usize),

    /// The signature does not have the length of an encoded signature.
    #[error("invalid ML-DSA-65 signature length {0} (expected {MLDSA_65_SIG_LEN})")]
    InvalidSignatureLength(usize),

    /// The context string is longer than FIPS 204 allows.
    #[error("invalid ML-DSA-65 context length {0} (at most {MLDSA_CTX_MAX_LEN})")]
    InvalidContextLength(usize),

    /// The signature has the right length, but its hints are not canonically encoded or
    /// its response is out of range.
    #[error("malformed ML-DSA-65 signature")]
    MalformedSignature,

    /// The signature is not one the key made over the message under the context.
    #[error("ML-DSA-65 verification failed")]
    VerifyFailed,

    /// Signing found no signature.
    #[error("ML-DSA-65 signing failed")]
    SigningFailed,
}

impl MlDsa65Error {
    fn check_context(context: &[u8]) -> Result<(), Self> {
        if context.len() > MLDSA_CTX_MAX_LEN {
            return Err(Self::InvalidContextLength(context.len()));
        }
        Ok(())
    }
}

/// An ML-DSA-65 secret key. Its key material is zeroized when it is dropped.
pub struct MlDsa65SecretKey(ExpandedSigningKey<MlDsa65>);

impl MlDsa65SecretKey {
    /// Expands `seed` into its key pair, as `ML-DSA.KeyGen_internal` does.
    pub fn from_bytes(seed: &[u8; MLDSA_65_SEED_LEN]) -> Self {
        Self(ExpandedSigningKey::from_seed(seed.into()))
    }

    /// Returns the public key of this key pair.
    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey(self.0.verifying_key())
    }

    /// Signs `message` under `context`, which may be empty.
    pub fn sign_message(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; MLDSA_65_SIG_LEN], MlDsa65Error> {
        MlDsa65Error::check_context(context)?;
        self.0
            .sign_deterministic(message, context)
            .map(|signature| signature.encode().into())
            .map_err(|_| MlDsa65Error::SigningFailed)
    }
}

/// An ML-DSA-65 public key.
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa65PublicKey(VerifyingKey<MlDsa65>);

impl MlDsa65PublicKey {
    /// Decodes a public key. Every string of [`MLDSA_65_PK_LEN`] bytes is one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsa65Error> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
            .map_err(|_| MlDsa65Error::InvalidPublicKeyLength(bytes.len()))?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    /// Returns the encoded public key.
    pub fn to_bytes(&self) -> [u8; MLDSA_65_PK_LEN] {
        self.0.encode().into()
    }

    /// Verifies that `signature` is over `message` under `context`.
    pub fn verify_message(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), MlDsa65Error> {
        MlDsa65Error::check_context(context)?;
        let encoded = EncodedSignature::<MlDsa65>::try_from(signature)
            .map_err(|_| MlDsa65Error::InvalidSignatureLength(signature.len()))?;
        let signature =
            Signature::<MlDsa65>::decode(&encoded).ok_or(MlDsa65Error::MalformedSignature)?;
        if self.0.verify_with_context(message, context, &signature) {
            Ok(())
        } else {
            Err(MlDsa65Error::VerifyFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use hashes::{sha256, sha256d};
    use hex_conservative::DisplayHex;

    use super::*;
    use crate::platform::address::{P2pqkhHash, PLATFORM_KEY_TYPE_ML_DSA_65};

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The values are the ones OpenSSL 4.1.0 gives for the seed:
    /// `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:0707..07`, then
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn ml_dsa_65_seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key = MlDsa65SecretKey::from_bytes(&[7; MLDSA_65_SEED_LEN]);
        let public_key = secret_key.public_key().to_bytes();
        let signature = secret_key.sign_message(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context =
            secret_key.sign_message(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "c4f3a1fa68133cc89d79effa80703bd8ace7fc9cb25c2dccfb0c623b03f4594e"
        );
        assert_eq!(
            sha256d::Hash::hash(&public_key).as_byte_array().to_lower_hex_string(),
            "8e1d00af5f3afd10b9c2d2c2574b9a997f1b8284fc5645a1962a80ce7b36cdb8"
        );
        assert_eq!(
            sha256d::Hash::hash(&under_no_context).as_byte_array().to_lower_hex_string(),
            "0c5d1550c4d72e91f7d23c7b6b2770a8c5796725b83b157b2fd79e58c54d9870"
        );
        assert_eq!(
            P2pqkhHash::from_public_key(PLATFORM_KEY_TYPE_ML_DSA_65, &public_key).to_string(),
            "242a6c460cd1e07c347582b1882defe9dbaed9ab0497e546dd9fd19799f16eb6"
        );
    }

    fn key_pair() -> (MlDsa65SecretKey, MlDsa65PublicKey) {
        let secret_key = MlDsa65SecretKey::from_bytes(&[7; MLDSA_65_SEED_LEN]);
        let public_key = secret_key.public_key();
        (secret_key, public_key)
    }

    #[test]
    fn decoded_key_verifies_a_signature_only_under_its_context() {
        let (secret_key, encoded_key) = key_pair();
        let encoded_key = encoded_key.to_bytes();
        let public_key = MlDsa65PublicKey::from_bytes(&encoded_key).expect("decode the key");
        let signature = secret_key.sign_message(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context =
            secret_key.sign_message(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(public_key.to_bytes(), encoded_key);
        assert_eq!(
            secret_key.sign_message(MESSAGE, CONTEXT),
            Ok(signature),
            "signing is deterministic"
        );
        assert_eq!(public_key.verify_message(MESSAGE, CONTEXT, &signature), Ok(()));
        assert_eq!(public_key.verify_message(MESSAGE, &[], &under_no_context), Ok(()));
        for (context, signature) in
            [(&b""[..], &signature), (b"another context", &signature), (CONTEXT, &under_no_context)]
        {
            assert_eq!(
                public_key.verify_message(MESSAGE, context, signature),
                Err(MlDsa65Error::VerifyFailed)
            );
        }
    }

    #[test]
    fn tampered_message_signature_or_key_does_not_verify() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign_message(MESSAGE, CONTEXT).expect("sign under the context");

        assert_eq!(
            public_key.verify_message(b"another message", CONTEXT, &signature),
            Err(MlDsa65Error::VerifyFailed)
        );

        let mut tampered_signature = signature;
        tampered_signature[0] ^= 1;
        assert_eq!(
            public_key.verify_message(MESSAGE, CONTEXT, &tampered_signature),
            Err(MlDsa65Error::VerifyFailed)
        );

        let mut tampered_key = public_key.to_bytes();
        tampered_key[0] ^= 1;
        let tampered_key = MlDsa65PublicKey::from_bytes(&tampered_key).expect("decode the key");
        assert_eq!(
            tampered_key.verify_message(MESSAGE, CONTEXT, &signature),
            Err(MlDsa65Error::VerifyFailed)
        );

        let other_key = MlDsa65SecretKey::from_bytes(&[8; MLDSA_65_SEED_LEN]).public_key();
        assert_eq!(
            other_key.verify_message(MESSAGE, CONTEXT, &signature),
            Err(MlDsa65Error::VerifyFailed)
        );
    }

    /// Only one encoding of each set of hints is accepted, so a signature cannot be
    /// rewritten into a second form that verifies.
    #[test]
    fn signature_with_a_non_canonical_hint_is_malformed() {
        let (secret_key, public_key) = key_pair();
        let mut signature =
            secret_key.sign_message(MESSAGE, CONTEXT).expect("sign under the context");
        signature[MLDSA_65_SIG_LEN - 1] = 0xff;

        assert_eq!(
            public_key.verify_message(MESSAGE, CONTEXT, &signature),
            Err(MlDsa65Error::MalformedSignature)
        );
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign_message(MESSAGE, CONTEXT).expect("sign under the context");
        let encoded_key = public_key.to_bytes();

        let bytes = [&encoded_key[..], &[0]].concat();
        for len in [0, 32, MLDSA_65_PK_LEN - 1, MLDSA_65_PK_LEN + 1] {
            assert_eq!(
                MlDsa65PublicKey::from_bytes(&bytes[..len]),
                Err(MlDsa65Error::InvalidPublicKeyLength(len))
            );
        }
        let bytes = [&signature[..], &[0]].concat();
        for len in [0, MLDSA_65_SIG_LEN - 1, MLDSA_65_SIG_LEN + 1] {
            assert_eq!(
                public_key.verify_message(MESSAGE, CONTEXT, &bytes[..len]),
                Err(MlDsa65Error::InvalidSignatureLength(len))
            );
        }
        assert_eq!(
            secret_key.sign_message(MESSAGE, &[0; 256]),
            Err(MlDsa65Error::InvalidContextLength(256))
        );
        assert_eq!(
            public_key.verify_message(MESSAGE, &[0; 256], &signature),
            Err(MlDsa65Error::InvalidContextLength(256))
        );
        assert!(secret_key.sign_message(MESSAGE, &[0; 255]).is_ok());
    }
}
