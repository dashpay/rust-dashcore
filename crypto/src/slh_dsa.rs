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
//! FIPS 205 generates a key pair from three 16 byte values and names no shorter form.
//! A 32 byte seed is expanded into them with HKDF-SHA256 (RFC 5869): no salt, the seed as
//! input keying material, `SLH-DSA-SHA2-128s` as info, and 48 bytes of output read as
//! `SK.seed || SK.prf || PK.seed`. The key is no stronger than its seed, so the seed must
//! not also be the private key of a classical key.

use hashes::bitcoin_hashes::hkdf::Hkdf;
use hashes::sha256;
use slh_dsa::signature::Keypair;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use thiserror::Error as ThisError;
use zeroize::Zeroizing;

use crate::MAX_CONTEXT_LEN;

/// Encoded SLH-DSA-SHA2-128s public key length (`PK.seed || PK.root`).
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;

/// Encoded SLH-DSA-SHA2-128s signature length.
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;

/// Length of the seed an SLH-DSA-SHA2-128s key pair is generated from.
pub const SLH_DSA_SHA2_128S_SEED_LEN: usize = 32;

const KEY_GENERATION_INFO: &[u8] = b"SLH-DSA-SHA2-128s";

/// The security parameter `n`: the length of `SK.seed`, of `SK.prf` and of `PK.seed`.
const N: usize = 16;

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

    /// The seed could not be expanded into a key pair.
    #[error("SLH-DSA-SHA2-128s key generation failed")]
    KeyGenerationFailed,

    /// Signing made no signature.
    #[error("SLH-DSA-SHA2-128s signing failed")]
    SigningFailed,
}

/// An SLH-DSA-SHA2-128s secret key. Its key material is zeroized when it is dropped.
pub struct SlhDsaSha2128sSecretKey(SigningKey<Sha2_128s>);

impl SlhDsaSha2128sSecretKey {
    /// Generates the key pair of `seed`. Generating it is slow, so keep the key to both
    /// read its public key and sign.
    pub fn from_seed(seed: &[u8; SLH_DSA_SHA2_128S_SEED_LEN]) -> Result<Self, SlhDsaSha2128sError> {
        let input = key_generation_input(seed)?;
        let (sk_seed, rest) = input.split_at(N);
        let (sk_prf, pk_seed) = rest.split_at(N);
        Ok(Self(SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)))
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

/// Returns `SK.seed || SK.prf || PK.seed`, the three inputs of `slh_keygen_internal`.
fn key_generation_input(
    seed: &[u8; SLH_DSA_SHA2_128S_SEED_LEN],
) -> Result<Zeroizing<[u8; 3 * N]>, SlhDsaSha2128sError> {
    let mut input = Zeroizing::new([0; 3 * N]);
    Hkdf::<sha256::HashEngine>::new(&[], seed)
        .expand(KEY_GENERATION_INFO, input.as_mut_slice())
        .map_err(|_| SlhDsaSha2128sError::KeyGenerationFailed)?;
    Ok(input)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use hashes::sha256d;
    use hex_conservative::DisplayHex;

    use super::*;

    const SEED: [u8; SLH_DSA_SHA2_128S_SEED_LEN] = [7; SLH_DSA_SHA2_128S_SEED_LEN];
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
        let secret_key = SlhDsaSha2128sSecretKey::from_seed(&SEED).expect("generate the key");
        Signed {
            public_key: secret_key.public_key(),
            signature: secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context"),
            under_no_context: secret_key.sign(MESSAGE, &[]).expect("sign under no context"),
            secret_key,
        }
    });

    /// The values are the ones OpenSSL 4.1.0 gives for the seed: `openssl kdf -keylen 48
    /// -kdfopt digest:SHA2-256 -kdfopt hexkey:0707..07 -kdfopt info:SLH-DSA-SHA2-128s HKDF`,
    /// `openssl genpkey -algorithm SLH-DSA-SHA2-128s -pkeyopt hexseed:<those 48 bytes>` and
    /// `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over `message`, with
    /// `-pkeyopt context-string:DASH_PLATFORM_ADDRESS` for the signature under the context.
    #[test]
    fn seed_gives_the_pinned_public_key_and_signatures() {
        let public_key = SIGNED.public_key.to_bytes();

        assert_eq!(
            key_generation_input(&SEED).expect("expand the seed").to_lower_hex_string(),
            "bf214c4fdffa96a2dbfb9e2070435350010320803d98f4e556cbc2adf1d7ca37\
             af1fbe5703daa9cbb33c3a269f19df64"
        );
        assert_eq!(
            public_key.to_lower_hex_string(),
            "af1fbe5703daa9cbb33c3a269f19df645c88ea3df50acd75ee36b3b950d7f0e0"
        );
        assert_eq!(
            SIGNED.under_no_context[..16].to_lower_hex_string(),
            "9ce64a3e64cd4f31f5c97e1c6ec907bc"
        );
        assert_eq!(
            sha256d::Hash::hash(&SIGNED.under_no_context).as_byte_array().to_lower_hex_string(),
            "0725b46a18ffd7772a372d8cb1c3ba457213fc47a7db54c08d0df5734520bcf9"
        );
        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "06848b272512fc883c392dd36533be6a7ee0485a7f1e695eeee0e86cf252e667"
        );
        assert_eq!(
            sha256::Hash::hash(&SIGNED.signature).to_string(),
            "067e591c73756d3a086eee992f2f763c3cd43d88d9fcfaa20156c71965b3a7b4"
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
