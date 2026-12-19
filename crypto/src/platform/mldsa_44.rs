//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ML-DSA-44 (FIPS 204) keys and signatures.
//!
//! A signature is over the message itself, under a context string of at most 255 bytes.
//! Signing is the deterministic variant, so a seed, a message and a context always give
//! the same signature.

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey,
};
use thiserror::Error as ThisError;

use crate::mldsa::MLDSA_CTX_MAX_LEN;

/// Encoded ML-DSA-44 public key length.
pub const MLDSA_44_PK_LEN: usize = 1312;

/// Encoded ML-DSA-44 signature length.
pub const MLDSA_44_SIG_LEN: usize = 2420;

/// Length of the seed an ML-DSA-44 key pair is expanded from.
pub const MLDSA_44_SEED_LEN: usize = 32;

/// Errors produced by ML-DSA-44 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlDsa44Error {
    /// The public key does not have the length of an encoded key.
    #[error("invalid ML-DSA-44 public key length {0} (expected {MLDSA_44_PK_LEN})")]
    InvalidPublicKeyLength(usize),

    /// The signature does not have the length of an encoded signature.
    #[error("invalid ML-DSA-44 signature length {0} (expected {MLDSA_44_SIG_LEN})")]
    InvalidSignatureLength(usize),

    /// The context string is longer than FIPS 204 allows.
    #[error("invalid ML-DSA-44 context length {0} (at most {MLDSA_CTX_MAX_LEN})")]
    InvalidContextLength(usize),

    /// The signature has the right length, but its hints are not canonically encoded or
    /// its response is out of range.
    #[error("malformed ML-DSA-44 signature")]
    MalformedSignature,

    /// The signature is not one the key made over the message under the context.
    #[error("ML-DSA-44 verification failed")]
    VerificationFailed,

    /// Signing found no signature.
    #[error("ML-DSA-44 signing failed")]
    SigningFailed,
}

impl MlDsa44Error {
    fn check_context(context: &[u8]) -> Result<(), Self> {
        if context.len() > MLDSA_CTX_MAX_LEN {
            return Err(Self::InvalidContextLength(context.len()));
        }
        Ok(())
    }
}

/// An ML-DSA-44 secret key. Its key material is zeroized when it is dropped.
pub struct MlDsa44SecretKey(ExpandedSigningKey<MlDsa44>);

impl MlDsa44SecretKey {
    /// Expands `seed` into its key pair, as `ML-DSA.KeyGen_internal` does.
    pub fn from_seed(seed: &[u8; MLDSA_44_SEED_LEN]) -> Self {
        Self(ExpandedSigningKey::from_seed(seed.into()))
    }

    /// Returns the public key of this key pair.
    pub fn public_key(&self) -> MlDsa44PublicKey {
        MlDsa44PublicKey(self.0.verifying_key())
    }

    /// Signs `message` under `context`, which may be empty.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; MLDSA_44_SIG_LEN], MlDsa44Error> {
        MlDsa44Error::check_context(context)?;
        self.0
            .sign_deterministic(message, context)
            .map(|signature| signature.encode().into())
            .map_err(|_| MlDsa44Error::SigningFailed)
    }
}

/// An ML-DSA-44 public key.
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa44PublicKey(VerifyingKey<MlDsa44>);

impl MlDsa44PublicKey {
    /// Decodes a public key. Every string of [`MLDSA_44_PK_LEN`] bytes is one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsa44Error> {
        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(bytes)
            .map_err(|_| MlDsa44Error::InvalidPublicKeyLength(bytes.len()))?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    /// Returns the encoded public key.
    pub fn to_bytes(&self) -> [u8; MLDSA_44_PK_LEN] {
        self.0.encode().into()
    }

    /// Verifies that `signature` is over `message` under `context`.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), MlDsa44Error> {
        MlDsa44Error::check_context(context)?;
        let encoded = EncodedSignature::<MlDsa44>::try_from(signature)
            .map_err(|_| MlDsa44Error::InvalidSignatureLength(signature.len()))?;
        let signature =
            Signature::<MlDsa44>::decode(&encoded).ok_or(MlDsa44Error::MalformedSignature)?;
        if self.0.verify_with_context(message, context, &signature) {
            Ok(())
        } else {
            Err(MlDsa44Error::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use hashes::sha256;

    use super::*;

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The values are the ones OpenSSL 4.1.0 gives for the seed:
    /// `openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:0707..07`, then
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn ml_dsa_44_seed_gives_the_pinned_public_key_and_signatures() {
        let secret_key = MlDsa44SecretKey::from_seed(&[7; MLDSA_44_SEED_LEN]);
        let public_key = secret_key.public_key().to_bytes();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context = secret_key.sign(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "d631fb2385a4a560ab188aa0774d12dc966b4a5926dcda75ec1d3384a4d2e656"
        );
        assert_eq!(
            sha256::Hash::hash(&under_no_context).to_string(),
            "a2b4a95b05c95221e8981b66d801e65967bc991efeec06268a81e92d644bbd27"
        );
    }

    fn key_pair() -> (MlDsa44SecretKey, MlDsa44PublicKey) {
        let secret_key = MlDsa44SecretKey::from_seed(&[7; MLDSA_44_SEED_LEN]);
        let public_key = secret_key.public_key();
        (secret_key, public_key)
    }

    #[test]
    fn decoded_key_verifies_a_signature_only_under_its_context() {
        let (secret_key, encoded_key) = key_pair();
        let encoded_key = encoded_key.to_bytes();
        let public_key = MlDsa44PublicKey::from_bytes(&encoded_key).expect("decode the key");
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context = secret_key.sign(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(public_key.to_bytes(), encoded_key);
        assert_eq!(secret_key.sign(MESSAGE, CONTEXT), Ok(signature), "signing is deterministic");
        assert_eq!(public_key.verify(MESSAGE, CONTEXT, &signature), Ok(()));
        assert_eq!(public_key.verify(MESSAGE, &[], &under_no_context), Ok(()));
        for (context, signature) in
            [(&b""[..], &signature), (b"another context", &signature), (CONTEXT, &under_no_context)]
        {
            assert_eq!(
                public_key.verify(MESSAGE, context, signature),
                Err(MlDsa44Error::VerificationFailed)
            );
        }
    }

    #[test]
    fn tampered_message_signature_or_key_does_not_verify() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");

        assert_eq!(
            public_key.verify(b"another message", CONTEXT, &signature),
            Err(MlDsa44Error::VerificationFailed)
        );

        let mut tampered_signature = signature;
        tampered_signature[0] ^= 1;
        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &tampered_signature),
            Err(MlDsa44Error::VerificationFailed)
        );

        let mut tampered_key = public_key.to_bytes();
        tampered_key[0] ^= 1;
        let tampered_key = MlDsa44PublicKey::from_bytes(&tampered_key).expect("decode the key");
        assert_eq!(
            tampered_key.verify(MESSAGE, CONTEXT, &signature),
            Err(MlDsa44Error::VerificationFailed)
        );

        let other_key = MlDsa44SecretKey::from_seed(&[8; MLDSA_44_SEED_LEN]).public_key();
        assert_eq!(
            other_key.verify(MESSAGE, CONTEXT, &signature),
            Err(MlDsa44Error::VerificationFailed)
        );
    }

    /// Only one encoding of each set of hints is accepted, so a signature cannot be
    /// rewritten into a second form that verifies.
    #[test]
    fn signature_with_a_non_canonical_hint_is_malformed() {
        let (secret_key, public_key) = key_pair();
        let mut signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        signature[MLDSA_44_SIG_LEN - 1] = 0xff;

        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &signature),
            Err(MlDsa44Error::MalformedSignature)
        );
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let encoded_key = public_key.to_bytes();

        let bytes = [&encoded_key[..], &[0]].concat();
        for len in [0, 32, MLDSA_44_PK_LEN - 1, MLDSA_44_PK_LEN + 1] {
            assert_eq!(
                MlDsa44PublicKey::from_bytes(&bytes[..len]),
                Err(MlDsa44Error::InvalidPublicKeyLength(len))
            );
        }
        let bytes = [&signature[..], &[0]].concat();
        for len in [0, MLDSA_44_SIG_LEN - 1, MLDSA_44_SIG_LEN + 1] {
            assert_eq!(
                public_key.verify(MESSAGE, CONTEXT, &bytes[..len]),
                Err(MlDsa44Error::InvalidSignatureLength(len))
            );
        }
        assert_eq!(
            secret_key.sign(MESSAGE, &[0; 256]),
            Err(MlDsa44Error::InvalidContextLength(256))
        );
        assert_eq!(
            public_key.verify(MESSAGE, &[0; 256], &signature),
            Err(MlDsa44Error::InvalidContextLength(256))
        );
        assert!(secret_key.sign(MESSAGE, &[0; 255]).is_ok());
    }
}
