//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The ML-DSA-65 and ECDSA P-384 composite signature, `id-MLDSA65-ECDSA-P384-SHA512` of
//! RFC 10073.
//!
//! Both halves sign the message representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`, as RFC 10073 section 3.2 says.
//! ML-DSA-65 signs `M'` under the label as its FIPS 204 context, and ECDSA P-384 signs `M'`
//! with SHA-384. A signature verifies only if both halves verify, and the caller's context
//! binds both halves.
//!
//! The ECDSA half is encoded as [`crate::ecdsa_p384`] encodes it, which differs from RFC 10073:
//!
//! - The public key is the 1952 byte ML-DSA-65 key followed by the 49 byte compressed point,
//!   where the RFC uses the 97 byte uncompressed point.
//! - The signature is the 3309 byte ML-DSA-65 signature followed by the 96 bytes `r || s`
//!   with the lower `s`, where the RFC uses a DER `Ecdsa-Sig-Value` with either `s`.
//! - The private key is the 32 byte ML-DSA-65 seed followed by the 48 byte scalar, where the
//!   RFC uses a DER `ECPrivateKey` for the scalar.
//!
//! An RFC public key or signature converts to this encoding with public operations only: the
//! point is compressed, `r` and `s` are read out of the DER, and `s` is replaced by `n - s`
//! if it is in the upper half.

use hashes::sha512;
use thiserror::Error as ThisError;

use crate::ecdsa_p384::{self, EcdsaP384Error, KeyPair};
use crate::ml_dsa::{
    MlDsa65Error, MlDsa65PublicKey, MlDsa65SecretKey, ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN,
    ML_DSA_65_SIG_LEN,
};
use crate::MAX_CONTEXT_LEN;

/// Encoded public key length: the ML-DSA-65 key and the compressed P-384 point.
pub const ML_DSA_65_ECDSA_P384_PK_LEN: usize = ML_DSA_65_PK_LEN + ecdsa_p384::PUBLIC_KEY_SIZE;

/// Encoded signature length: the ML-DSA-65 signature and the P-384 `r || s`.
pub const ML_DSA_65_ECDSA_P384_SIG_LEN: usize = ML_DSA_65_SIG_LEN + ecdsa_p384::SIGNATURE_SIZE;

/// Encoded private key length: the ML-DSA-65 seed and the P-384 scalar.
pub const ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN: usize =
    ML_DSA_65_SEED_LEN + ecdsa_p384::PRIVATE_KEY_SIZE;

/// `CompositeAlgorithmSignatures2025`, the prefix of every message representative.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The signature label of `id-MLDSA65-ECDSA-P384-SHA512`.
const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";

/// Errors produced by ML-DSA-65 and ECDSA P-384 composite operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlDsa65EcdsaP384Error {
    /// The public key does not have the length of an encoded key.
    #[error(
        "invalid ML-DSA-65 + ECDSA P-384 public key length {0} (expected {ML_DSA_65_ECDSA_P384_PK_LEN})"
    )]
    InvalidPublicKeyLength(usize),

    /// The signature does not have the length of an encoded signature.
    #[error(
        "invalid ML-DSA-65 + ECDSA P-384 signature length {0} (expected {ML_DSA_65_ECDSA_P384_SIG_LEN})"
    )]
    InvalidSignatureLength(usize),

    /// The private key does not have the length of an encoded key.
    #[error(
        "invalid ML-DSA-65 + ECDSA P-384 private key length {0} (expected {ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN})"
    )]
    InvalidSecretKeyLength(usize),

    /// The context string is longer than RFC 10073 allows.
    #[error("invalid ML-DSA-65 + ECDSA P-384 context length {0} (at most {MAX_CONTEXT_LEN})")]
    InvalidContextLength(usize),

    /// The ML-DSA-65 half failed.
    #[error("ML-DSA-65 half: {0}")]
    MlDsa65(#[from] MlDsa65Error),

    /// The ECDSA P-384 half failed.
    #[error("ECDSA P-384 half: {0}")]
    EcdsaP384(#[from] EcdsaP384Error),
}

/// An ML-DSA-65 and ECDSA P-384 composite secret key. Its key material is zeroized when it is
/// dropped.
pub struct MlDsa65EcdsaP384SecretKey {
    ml_dsa: MlDsa65SecretKey,
    ecdsa: KeyPair,
}

impl MlDsa65EcdsaP384SecretKey {
    /// Reads the 32 byte ML-DSA-65 seed followed by the 48 byte P-384 scalar. The scalar must
    /// be between 1 and the order of the curve less 1.
    ///
    /// RFC 10073 section 3.1 forbids using either half as a key on its own or in another
    /// composite, so both must be generated for this key alone.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsa65EcdsaP384Error> {
        let (seed, scalar) = bytes
            .split_first_chunk::<ML_DSA_65_SEED_LEN>()
            .filter(|(_, scalar)| scalar.len() == ecdsa_p384::PRIVATE_KEY_SIZE)
            .ok_or(MlDsa65EcdsaP384Error::InvalidSecretKeyLength(bytes.len()))?;
        let scalar = ecdsa_p384::private_key_from_slice(scalar)?;
        Ok(Self {
            ml_dsa: MlDsa65SecretKey::from_seed(seed),
            ecdsa: KeyPair::from_private_key(scalar)?,
        })
    }

    /// Returns the public key of this key pair.
    pub fn public_key(&self) -> MlDsa65EcdsaP384PublicKey {
        let mut ecdsa = [0; ecdsa_p384::PUBLIC_KEY_SIZE];
        ecdsa.copy_from_slice(&self.ecdsa.public_key());
        MlDsa65EcdsaP384PublicKey {
            ml_dsa: self.ml_dsa.public_key(),
            ecdsa,
        }
    }

    /// Signs `message` under `context`, which may be empty.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_ECDSA_P384_SIG_LEN], MlDsa65EcdsaP384Error> {
        let representative = message_representative(message, context)?;
        let ml_dsa = self.ml_dsa.sign(&representative, LABEL)?;
        let ecdsa = self.ecdsa.sign(&representative)?;

        let mut signature = [0; ML_DSA_65_ECDSA_P384_SIG_LEN];
        let (ml_dsa_half, ecdsa_half) = signature.split_at_mut(ML_DSA_65_SIG_LEN);
        ml_dsa_half.copy_from_slice(&ml_dsa);
        ecdsa_half.copy_from_slice(&ecdsa);
        Ok(signature)
    }
}

/// An ML-DSA-65 and ECDSA P-384 composite public key.
#[derive(Clone, Debug, PartialEq)]
pub struct MlDsa65EcdsaP384PublicKey {
    ml_dsa: MlDsa65PublicKey,
    ecdsa: [u8; ecdsa_p384::PUBLIC_KEY_SIZE],
}

impl MlDsa65EcdsaP384PublicKey {
    /// Decodes the ML-DSA-65 key followed by the compressed P-384 point. The point must be on
    /// the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlDsa65EcdsaP384Error> {
        let (ml_dsa, ecdsa) = bytes
            .split_last_chunk::<{ ecdsa_p384::PUBLIC_KEY_SIZE }>()
            .filter(|(ml_dsa, _)| ml_dsa.len() == ML_DSA_65_PK_LEN)
            .ok_or(MlDsa65EcdsaP384Error::InvalidPublicKeyLength(bytes.len()))?;
        ecdsa_p384::validate_public_key(ecdsa)?;
        Ok(Self {
            ml_dsa: MlDsa65PublicKey::from_bytes(ml_dsa)?,
            ecdsa: *ecdsa,
        })
    }

    /// Returns the encoded public key.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_ECDSA_P384_PK_LEN] {
        let mut bytes = [0; ML_DSA_65_ECDSA_P384_PK_LEN];
        let (ml_dsa, ecdsa) = bytes.split_at_mut(ML_DSA_65_PK_LEN);
        ml_dsa.copy_from_slice(&self.ml_dsa.to_bytes());
        ecdsa.copy_from_slice(&self.ecdsa);
        bytes
    }

    /// Verifies that `signature` is over `message` under `context`. Both halves must verify.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), MlDsa65EcdsaP384Error> {
        let representative = message_representative(message, context)?;
        if signature.len() != ML_DSA_65_ECDSA_P384_SIG_LEN {
            return Err(MlDsa65EcdsaP384Error::InvalidSignatureLength(signature.len()));
        }
        let (ml_dsa, ecdsa) = signature.split_at(ML_DSA_65_SIG_LEN);
        self.ml_dsa.verify(&representative, LABEL, ml_dsa)?;
        ecdsa_p384::verify_data_signature(&representative, ecdsa, &self.ecdsa)?;
        Ok(())
    }
}

/// Returns `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
fn message_representative(
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, MlDsa65EcdsaP384Error> {
    let context_len = u8::try_from(context.len())
        .map_err(|_| MlDsa65EcdsaP384Error::InvalidContextLength(context.len()))?;
    let digest = sha512::Hash::hash(message);
    Ok([PREFIX, LABEL, &[context_len], context, digest.as_byte_array()].concat())
}

#[cfg(test)]
mod tests {
    use hashes::sha256;
    use hex_conservative::DisplayHex;
    use p384::ecdsa::{Signature, VerifyingKey};
    use serde_json::Value;

    use super::*;

    const SECRET_KEY: [u8; ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN] =
        [7; ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN];
    const MESSAGE: &[u8] = b"message";
    const CONTEXT: &[u8] = b"DASH_PLATFORM_ADDRESS";

    /// The three contexts Platform address witnesses sign under, which must not verify under
    /// each other.
    const ADDRESS_CONTEXTS: [&[u8]; 3] = [
        b"DASH_PLATFORM_ADDRESS",
        b"DASH_PLATFORM_ADDRESS_STORE_KEY",
        b"DASH_PLATFORM_ADDRESS_STORED_KEY",
    ];

    /// The `id-MLDSA65-ECDSA-P384-SHA512` test vector of RFC 10073 Appendix E, in hex.
    struct RfcVector {
        message: Vec<u8>,
        context: Vec<u8>,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
        signature: Vec<u8>,
        signature_with_context: Vec<u8>,
    }

    fn rfc_vector() -> RfcVector {
        let json: Value =
            serde_json::from_str(include_str!("../tests/data/rfc10073_mldsa65_ecdsa_p384.json"))
                .expect("parse the vector");
        let field = |name: &str| {
            hex_conservative::decode_to_vec(json[name].as_str().expect("a string field"))
                .expect("decode hex")
        };
        RfcVector {
            message: field("m"),
            context: field("ctx"),
            public_key: field("pk"),
            secret_key: field("sk"),
            signature: field("s"),
            signature_with_context: field("sWithContext"),
        }
    }

    /// Converts an RFC 10073 public key to the encoding here by compressing its point.
    fn transcode_public_key(rfc_public_key: &[u8]) -> Vec<u8> {
        let (ml_dsa, uncompressed) = rfc_public_key.split_at(ML_DSA_65_PK_LEN);
        assert_eq!(uncompressed.len(), 97, "the RFC point is uncompressed");
        let point = VerifyingKey::from_sec1_bytes(uncompressed).expect("decode the point");
        [ml_dsa, point.to_sec1_point(true).as_bytes()].concat()
    }

    /// Converts an RFC 10073 signature to the encoding here: `r || s` out of the DER, with
    /// `n - s` for an `s` in the upper half.
    fn transcode_signature(rfc_signature: &[u8]) -> Vec<u8> {
        let (ml_dsa, der) = rfc_signature.split_at(ML_DSA_65_SIG_LEN);
        let ecdsa = Signature::from_der(der).expect("decode the DER signature");
        [ml_dsa, &ecdsa.normalize_s().to_bytes()].concat()
    }

    /// Converts an RFC 10073 private key to the encoding here: the scalar out of the DER
    /// `ECPrivateKey`, which has no optional public key here.
    fn transcode_secret_key(rfc_secret_key: &[u8]) -> [u8; ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN] {
        let (seed, der) = rfc_secret_key.split_at(ML_DSA_65_SEED_LEN);
        // SEQUENCE { INTEGER 1, OCTET STRING (48 bytes), [0] OID secp384r1 }
        let (header, rest) = der.split_at(7);
        assert_eq!(header, [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        let (scalar, curve) = rest.split_at(ecdsa_p384::PRIVATE_KEY_SIZE);
        assert_eq!(curve, [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
        [seed, scalar].concat().try_into().expect("80 bytes")
    }

    fn key_pair() -> (MlDsa65EcdsaP384SecretKey, MlDsa65EcdsaP384PublicKey) {
        let secret_key = MlDsa65EcdsaP384SecretKey::from_bytes(&SECRET_KEY).expect("read the key");
        let public_key = secret_key.public_key();
        (secret_key, public_key)
    }

    #[test]
    fn sizes_are_the_sum_of_the_halves() {
        assert_eq!(ML_DSA_65_ECDSA_P384_PK_LEN, 2001);
        assert_eq!(ML_DSA_65_ECDSA_P384_SIG_LEN, 3405);
        assert_eq!(ML_DSA_65_ECDSA_P384_SECRET_KEY_LEN, 80);
    }

    /// RFC 10073 Appendix D builds `M'` for `id-MLDSA65-ECDSA-P256-SHA512`. The same
    /// construction under this algorithm's label gives these bytes.
    #[test]
    fn message_representative_is_built_as_rfc_10073_says() {
        let message = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let digest = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
                      202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
        let prefix = "436f6d706f73697465416c676f726974686d5369676e61747572657332303235";
        let label = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512".to_lower_hex_string();

        assert_eq!(
            message_representative(&message, &[]).expect("build M'").to_lower_hex_string(),
            format!("{prefix}{label}00{digest}")
        );
        assert_eq!(
            message_representative(&message, &[0x08, 0x13, 0x06, 0x12, 0x05, 0x16, 0x26, 0x23])
                .expect("build M'")
                .to_lower_hex_string(),
            format!("{prefix}{label}080813061205162623{digest}")
        );
    }

    /// The RFC key pair and both RFC signatures, converted with public operations only,
    /// verify here, and the converted RFC private key gives the converted RFC public key.
    #[test]
    fn rfc_10073_vector_verifies_after_conversion() {
        let vector = rfc_vector();
        let public_key = transcode_public_key(&vector.public_key);
        let public_key =
            MlDsa65EcdsaP384PublicKey::from_bytes(&public_key).expect("decode the RFC key");

        let signature = transcode_signature(&vector.signature);
        let with_context = transcode_signature(&vector.signature_with_context);
        assert_eq!(public_key.verify(&vector.message, &[], &signature), Ok(()));
        assert_eq!(public_key.verify(&vector.message, &vector.context, &with_context), Ok(()));
        assert!(public_key.verify(&vector.message, &vector.context, &signature).is_err());
        assert!(public_key.verify(&vector.message, &[], &with_context).is_err());

        let secret_key =
            MlDsa65EcdsaP384SecretKey::from_bytes(&transcode_secret_key(&vector.secret_key))
                .expect("read the RFC key");
        assert_eq!(secret_key.public_key(), public_key);
        let ours = secret_key.sign(&vector.message, &vector.context).expect("sign");
        assert_eq!(public_key.verify(&vector.message, &vector.context, &ours), Ok(()));
    }

    /// The signature with context of the RFC has its `s` in the upper half. It is refused as it
    /// is, and verifies once `s` is replaced by `n - s`.
    #[test]
    fn rfc_10073_signature_with_the_upper_s_is_refused_until_converted() {
        let vector = rfc_vector();
        let public_key =
            MlDsa65EcdsaP384PublicKey::from_bytes(&transcode_public_key(&vector.public_key))
                .expect("decode the RFC key");
        let (ml_dsa, der) = vector.signature_with_context.split_at(ML_DSA_65_SIG_LEN);
        let ecdsa = Signature::from_der(der).expect("decode the DER signature");
        let upper = [ml_dsa, &ecdsa.to_bytes()].concat();

        assert_eq!(
            public_key.verify(&vector.message, &vector.context, &upper),
            Err(MlDsa65EcdsaP384Error::EcdsaP384(EcdsaP384Error::HighS))
        );
        assert_eq!(
            public_key.verify(
                &vector.message,
                &vector.context,
                &transcode_signature(&vector.signature_with_context)
            ),
            Ok(())
        );
    }

    /// The values are the ones OpenSSL 4.1.0 gives for the two halves over `M'`: `openssl
    /// pkeyutl -sign -rawin -pkeyopt deterministic:1 -pkeyopt
    /// context-string:COMPSIG-MLDSA65-ECDSA-P384-SHA512` with the ML-DSA-65 key of the seed
    /// `07..07`, and `openssl pkeyutl -sign -rawin -digest sha384 -pkeyopt nonce-type:1` with
    /// the P-384 scalar `07..07`. OpenSSL gives the upper `s` under no context, so that
    /// signature has `n - s` in its place.
    #[test]
    fn secret_key_gives_the_pinned_public_key_and_signatures() {
        let (secret_key, public_key) = key_pair();
        let public_key = public_key.to_bytes();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let under_no_context = secret_key.sign(MESSAGE, &[]).expect("sign under no context");

        assert_eq!(
            sha256::Hash::hash(&public_key).to_string(),
            "8d49452e1c900b4deb9b5d8b762130f42d1a052075eafebd682c6321c443298d"
        );
        assert_eq!(
            sha256::Hash::hash(&signature).to_string(),
            "08a95d2a1cdfbfc400b3e4697fecda8afea05dc6fd03673eb07261786c986870"
        );
        assert_eq!(
            sha256::Hash::hash(&under_no_context).to_string(),
            "fffbd59e3da0e01551c424b79e618fa4e534f636627e4df20c7d2ed4277e6ed5"
        );
        assert_eq!(secret_key.sign(MESSAGE, CONTEXT), Ok(signature), "signing is deterministic");
    }

    /// Platform's address witnesses sign under three contexts. A signature under one does not
    /// verify under another, and neither half can be taken from a signature under another
    /// context.
    #[test]
    fn context_binds_both_halves() {
        let (secret_key, public_key) = key_pair();
        let signatures = ADDRESS_CONTEXTS
            .map(|context| secret_key.sign(MESSAGE, context).expect("sign under the context"));

        for (i, signature) in signatures.iter().enumerate() {
            for (j, context) in ADDRESS_CONTEXTS.iter().enumerate() {
                let verified = public_key.verify(MESSAGE, context, signature);
                assert_eq!(verified.is_ok(), i == j, "signed under {i}, verified under {j}");
            }
            assert!(public_key.verify(MESSAGE, &[], signature).is_err());
        }

        let (first, second) = (&signatures[0], &signatures[1]);
        let ml_dsa_of_first = [&first[..ML_DSA_65_SIG_LEN], &second[ML_DSA_65_SIG_LEN..]].concat();
        let ecdsa_of_first = [&second[..ML_DSA_65_SIG_LEN], &first[ML_DSA_65_SIG_LEN..]].concat();
        for context in [ADDRESS_CONTEXTS[0], ADDRESS_CONTEXTS[1]] {
            assert!(public_key.verify(MESSAGE, context, &ml_dsa_of_first).is_err());
            assert!(public_key.verify(MESSAGE, context, &ecdsa_of_first).is_err());
        }
    }

    /// Each half signs `M'` and not the message. A half made outside the composite, by the
    /// same component key over the same message, does not verify in it, and a half of the
    /// composite does not verify as a signature of its component alone.
    #[test]
    fn both_halves_must_verify() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        assert_eq!(public_key.verify(MESSAGE, CONTEXT, &signature), Ok(()));

        let mut ml_dsa_altered = signature;
        ml_dsa_altered[0] ^= 1;
        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &ml_dsa_altered),
            Err(MlDsa65EcdsaP384Error::MlDsa65(MlDsa65Error::VerificationFailed))
        );

        let mut ecdsa_altered = signature;
        ecdsa_altered[ML_DSA_65_SIG_LEN] ^= 1;
        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &ecdsa_altered),
            Err(MlDsa65EcdsaP384Error::EcdsaP384(EcdsaP384Error::VerifyFailed))
        );

        let (seed, scalar) = SECRET_KEY.split_at(ML_DSA_65_SEED_LEN);
        let standalone_ml_dsa = MlDsa65SecretKey::from_seed(seed.try_into().expect("32 bytes"))
            .sign(MESSAGE, CONTEXT)
            .expect("sign with ML-DSA-65 alone");
        let standalone_ecdsa = ecdsa_p384::sign(MESSAGE, scalar.try_into().expect("48 bytes"))
            .expect("sign with ECDSA P-384 alone");
        let with_standalone_ml_dsa =
            [&standalone_ml_dsa[..], &signature[ML_DSA_65_SIG_LEN..]].concat();
        let with_standalone_ecdsa = [&signature[..ML_DSA_65_SIG_LEN], &standalone_ecdsa].concat();
        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &with_standalone_ml_dsa),
            Err(MlDsa65EcdsaP384Error::MlDsa65(MlDsa65Error::VerificationFailed))
        );
        assert_eq!(
            public_key.verify(MESSAGE, CONTEXT, &with_standalone_ecdsa),
            Err(MlDsa65EcdsaP384Error::EcdsaP384(EcdsaP384Error::VerifyFailed))
        );

        let encoded_key = public_key.to_bytes();
        let (ml_dsa_key, ecdsa_key) = encoded_key.split_at(ML_DSA_65_PK_LEN);
        let (ml_dsa_half, ecdsa_half) = signature.split_at(ML_DSA_65_SIG_LEN);
        let ml_dsa_key = MlDsa65PublicKey::from_bytes(ml_dsa_key).expect("decode the key");
        for context in [CONTEXT, LABEL, &[]] {
            assert_eq!(
                ml_dsa_key.verify(MESSAGE, context, ml_dsa_half),
                Err(MlDsa65Error::VerificationFailed)
            );
        }
        assert_eq!(
            ecdsa_p384::verify_data_signature(MESSAGE, ecdsa_half, ecdsa_key),
            Err(EcdsaP384Error::VerifyFailed)
        );

        assert!(public_key.verify(b"another message", CONTEXT, &signature).is_err());
        let other_key = MlDsa65EcdsaP384SecretKey::from_bytes(&[8; 80]).expect("read the key");
        assert!(other_key.public_key().verify(MESSAGE, CONTEXT, &signature).is_err());
    }

    #[test]
    fn invalid_keys_and_wrong_lengths_are_errors() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE, CONTEXT).expect("sign under the context");
        let encoded_key = public_key.to_bytes();
        assert_eq!(MlDsa65EcdsaP384PublicKey::from_bytes(&encoded_key), Ok(public_key.clone()));

        let bytes = [&encoded_key[..], &[0; 48]].concat();
        for len in [0, ML_DSA_65_PK_LEN, ML_DSA_65_ECDSA_P384_PK_LEN - 1, 2002, 2049] {
            assert_eq!(
                MlDsa65EcdsaP384PublicKey::from_bytes(&bytes[..len]),
                Err(MlDsa65EcdsaP384Error::InvalidPublicKeyLength(len))
            );
        }
        let bytes = [&signature[..], &[0; 8]].concat();
        for len in [0, ML_DSA_65_SIG_LEN, ML_DSA_65_ECDSA_P384_SIG_LEN - 1, 3406, 3411] {
            assert_eq!(
                public_key.verify(MESSAGE, CONTEXT, &bytes[..len]),
                Err(MlDsa65EcdsaP384Error::InvalidSignatureLength(len))
            );
        }

        let mut compact_form = encoded_key;
        compact_form[ML_DSA_65_PK_LEN] = 0x05;
        assert_eq!(
            MlDsa65EcdsaP384PublicKey::from_bytes(&compact_form),
            Err(MlDsa65EcdsaP384Error::EcdsaP384(EcdsaP384Error::InvalidPublicKey))
        );

        let mut zero_scalar = SECRET_KEY;
        zero_scalar[ML_DSA_65_SEED_LEN..].fill(0);
        assert!(matches!(
            MlDsa65EcdsaP384SecretKey::from_bytes(&zero_scalar),
            Err(MlDsa65EcdsaP384Error::EcdsaP384(EcdsaP384Error::InvalidPrivateKey))
        ));
        let bytes = [&SECRET_KEY[..], &[7]].concat();
        for len in [0, ML_DSA_65_SEED_LEN, 79, 81, 96] {
            assert!(matches!(
                MlDsa65EcdsaP384SecretKey::from_bytes(&[7; 96][..len]),
                Err(MlDsa65EcdsaP384Error::InvalidSecretKeyLength(got)) if got == len
            ));
        }
        assert!(MlDsa65EcdsaP384SecretKey::from_bytes(&bytes[..80]).is_ok());

        assert_eq!(
            secret_key.sign(MESSAGE, &[0; 256]).map(|_| ()),
            Err(MlDsa65EcdsaP384Error::InvalidContextLength(256))
        );
        assert_eq!(
            public_key.verify(MESSAGE, &[0; 256], &signature),
            Err(MlDsa65EcdsaP384Error::InvalidContextLength(256))
        );
        let under_the_longest = secret_key.sign(MESSAGE, &[0; 255]).expect("sign");
        assert_eq!(public_key.verify(MESSAGE, &[0; 255], &under_the_longest), Ok(()));
    }
}
