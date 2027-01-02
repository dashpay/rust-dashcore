//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! SLH-DSA-SHA2-128s (FIPS 205) keys and signatures.
//!
//! A signature is over the message itself (the pure scheme, not HashSLH-DSA), under a
//! context string of at most 255 bytes. Signing is the deterministic variant, so a seed,
//! a message and a context always give the same signature.
//!
//! The seed of a key pair is the three 16 byte values FIPS 205 generates it from, as
//! `SK.seed || SK.prf || PK.seed`. `PK.seed` is public. The other two must be secrets of
//! their own and not derived from the private key of a classical key.

use slh_dsa::signature::Keypair;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use thiserror::Error as ThisError;

use crate::MAX_CONTEXT_LEN;

/// Encoded SLH-DSA-SHA2-128s public key length (`PK.seed || PK.root`).
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;

/// Encoded SLH-DSA-SHA2-128s signature length.
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;

/// The security parameter `n`: the length of `SK.seed`, of `SK.prf` and of `PK.seed`.
const N: usize = 16;

/// Length of the seed an SLH-DSA-SHA2-128s key pair is generated from, which is
/// `SK.seed || SK.prf || PK.seed`.
pub const SLH_DSA_SHA2_128S_SEED_LEN: usize = 3 * N;

/// Errors produced by SLH-DSA-SHA2-128s operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum SlhDsaSha2128sError {
    /// The public key does not have the length of an encoded key.
    #[error(
        "invalid SLH-DSA-SHA2-128s public key length {0} (expected {SLH_DSA_SHA2_128S_PK_LEN})"
    )]
    InvalidPublicKeyLength(usize),

    /// The signature does not have the length of an encoded signature.
    #[error(
        "invalid SLH-DSA-SHA2-128s signature length {0} (expected {SLH_DSA_SHA2_128S_SIG_LEN})"
    )]
    InvalidSignatureLength(usize),

    /// The context string is longer than FIPS 205 allows.
    #[error("invalid SLH-DSA-SHA2-128s context length {0} (at most {MAX_CONTEXT_LEN})")]
    InvalidContextLength(usize),

    /// The signature is not one the key made over the message under the context.
    #[error("SLH-DSA-SHA2-128s verification failed")]
    VerificationFailed,

    /// Signing made no signature. The pinned `slh-dsa` release fails only on the context
    /// length, which is checked first, so this is not expected.
    #[error("SLH-DSA-SHA2-128s signing failed")]
    SigningFailed,
}

/// An SLH-DSA-SHA2-128s secret key. Its key material is zeroized when it is dropped.
pub struct SlhDsaSha2128sSecretKey(SigningKey<Sha2_128s>);

impl SlhDsaSha2128sSecretKey {
    /// Generates the key pair of `seed`, which is `SK.seed || SK.prf || PK.seed`. Generating it
    /// is slow, so keep the key to both read its public key and sign.
    pub fn from_seed(seed: &[u8; SLH_DSA_SHA2_128S_SEED_LEN]) -> Self {
        let (sk_seed, rest) = seed.split_at(N);
        let (sk_prf, pk_seed) = rest.split_at(N);
        Self(SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed))
    }

    /// Returns the public key of this key pair.
    pub fn public_key(&self) -> SlhDsaSha2128sPublicKey {
        SlhDsaSha2128sPublicKey(self.0.verifying_key())
    }

    /// Signs `message` under `context`, which may be empty.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIG_LEN], SlhDsaSha2128sError> {
        check_context(context)?;
        self.0
            .try_sign_with_context(message, context, None)
            .map(|signature| signature.to_bytes().into())
            .map_err(|_| SlhDsaSha2128sError::SigningFailed)
    }
}

/// An SLH-DSA-SHA2-128s public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaSha2128sPublicKey(VerifyingKey<Sha2_128s>);

impl SlhDsaSha2128sPublicKey {
    /// Decodes a public key. Every string of [`SLH_DSA_SHA2_128S_PK_LEN`] bytes is one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlhDsaSha2128sError> {
        VerifyingKey::try_from(bytes)
            .map(Self)
            .map_err(|_| SlhDsaSha2128sError::InvalidPublicKeyLength(bytes.len()))
    }

    /// Returns the encoded public key.
    pub fn to_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_PK_LEN] {
        self.0.to_bytes().into()
    }

    /// Verifies that `signature` is over `message` under `context`.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), SlhDsaSha2128sError> {
        check_context(context)?;
        let signature = Signature::<Sha2_128s>::try_from(signature)
            .map_err(|_| SlhDsaSha2128sError::InvalidSignatureLength(signature.len()))?;
        self.0
            .try_verify_with_context(message, context, &signature)
            .map_err(|_| SlhDsaSha2128sError::VerificationFailed)
    }
}

fn check_context(context: &[u8]) -> Result<(), SlhDsaSha2128sError> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(SlhDsaSha2128sError::InvalidContextLength(context.len()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::array;
    use std::sync::LazyLock;

    use hashes::{sha256, sha256d};
    use hex_conservative::DisplayHex;

    use super::*;

    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    struct Signed {
        secret_key: SlhDsaSha2128sSecretKey,
        public_key: SlhDsaSha2128sPublicKey,
        signature: [u8; SLH_DSA_SHA2_128S_SIG_LEN],
        under_no_context: [u8; SLH_DSA_SHA2_128S_SIG_LEN],
    }

    /// A signature takes seconds in a debug build, so the tests share these.
    static SIGNED: LazyLock<Signed> = LazyLock::new(|| {
        let secret_key = SlhDsaSha2128sSecretKey::from_seed(&array::from_fn(|i| i as u8));
        Signed {
            public_key: secret_key.public_key(),
            signature: secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context"),
            under_no_context: secret_key.sign(MESSAGE, &[]).expect("sign under no context"),
            secret_key,
        }
    });

    /// The values are the ones OpenSSL 3.5.5 gives for the seed `000102..2f`: `openssl genpkey
    /// -algorithm SLH-DSA-SHA2-128s -pkeyopt hexseed:000102..2f` and `openssl pkeyutl -sign
    /// -rawin -pkeyopt deterministic:1` over `message`, with `-pkeyopt
    /// context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn seed_gives_the_pinned_public_key_and_signatures() {
        let public_key = SIGNED.public_key.to_bytes();

        assert_eq!(
            public_key.to_lower_hex_string(),
            "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c"
        );
        assert_eq!(
            SIGNED.under_no_context[..16].to_lower_hex_string(),
            "b3899bd1656e38ebefa8c08f86414f03"
        );
        assert_eq!(
            sha256d::Hash::hash(&SIGNED.under_no_context).as_byte_array().to_lower_hex_string(),
            "65d4303cb0fd69445b80f68a47f433e696fdf22000392c25f99d262956562825"
        );
        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "9d5b69aa74c4939468bae5108568a4d0926f2532c96b0742eda0a7eff4c99c3e"
        );
        assert_eq!(
            sha256::Hash::hash(&SIGNED.signature).to_string(),
            "fc872c309ae9c8c8f04c7d5c10a3eefc96d17c05763b07c1a015ac5dab0e4855"
        );
    }

    #[test]
    fn signature_verifies_only_under_its_context() {
        let Signed {
            public_key,
            signature,
            under_no_context,
            ..
        } = &*SIGNED;

        assert_eq!(public_key.verify(MESSAGE, CONTEXT, signature), Ok(()));
        assert_eq!(public_key.verify(MESSAGE, &[], under_no_context), Ok(()));
        for (context, signature) in
            [(&b""[..], signature), (b"another context", signature), (CONTEXT, under_no_context)]
        {
            assert_eq!(
                public_key.verify(MESSAGE, context, signature),
                Err(SlhDsaSha2128sError::VerificationFailed)
            );
        }
    }

    #[test]
    fn tampered_message_signature_or_key_does_not_verify() {
        let Signed {
            public_key,
            signature,
            ..
        } = &*SIGNED;

        assert_eq!(
            public_key.verify(b"another message", CONTEXT, signature),
            Err(SlhDsaSha2128sError::VerificationFailed)
        );

        for index in [0, SLH_DSA_SHA2_128S_SIG_LEN / 2, SLH_DSA_SHA2_128S_SIG_LEN - 1] {
            let mut tampered_signature = *signature;
            tampered_signature[index] ^= 1;
            assert_eq!(
                public_key.verify(MESSAGE, CONTEXT, &tampered_signature),
                Err(SlhDsaSha2128sError::VerificationFailed)
            );
        }

        for index in [0, SLH_DSA_SHA2_128S_PK_LEN - 1] {
            let mut tampered_key = public_key.to_bytes();
            tampered_key[index] ^= 1;
            let tampered_key =
                SlhDsaSha2128sPublicKey::from_bytes(&tampered_key).expect("decode the key");
            assert_eq!(
                tampered_key.verify(MESSAGE, CONTEXT, signature),
                Err(SlhDsaSha2128sError::VerificationFailed)
            );
        }
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let Signed {
            secret_key,
            public_key,
            signature,
            ..
        } = &*SIGNED;

        for len in [0, 16, SLH_DSA_SHA2_128S_PK_LEN - 1, SLH_DSA_SHA2_128S_PK_LEN + 1] {
            assert_eq!(
                SlhDsaSha2128sPublicKey::from_bytes(&[9; SLH_DSA_SHA2_128S_PK_LEN + 1][..len]),
                Err(SlhDsaSha2128sError::InvalidPublicKeyLength(len))
            );
        }
        let bytes = [&signature[..], &[0]].concat();
        for len in [0, SLH_DSA_SHA2_128S_SIG_LEN - 1, SLH_DSA_SHA2_128S_SIG_LEN + 1] {
            assert_eq!(
                public_key.verify(MESSAGE, CONTEXT, &bytes[..len]),
                Err(SlhDsaSha2128sError::InvalidSignatureLength(len))
            );
        }
        assert_eq!(
            public_key.verify(MESSAGE, &[0; 256], signature),
            Err(SlhDsaSha2128sError::InvalidContextLength(256))
        );
        assert_eq!(
            secret_key.sign(MESSAGE, &[0; 256]).map(|_| ()),
            Err(SlhDsaSha2128sError::InvalidContextLength(256))
        );
    }
}
