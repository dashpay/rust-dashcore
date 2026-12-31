//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The ML-KEM-768 and ECDH P-384 composite key encapsulation `id-MLKEM768-ECDH-P384-SHA3-256`
//! (draft-ietf-lamps-pq-composite-kem-24).
//!
//! The sender encapsulates to the ML-KEM-768 key and makes an ephemeral P-384 key pair for an
//! ECDH exchange with the P-384 key. The shared secret is
//! `SHA3-256(mlkemSS || tradSS || tradCT || tradPK || "MLKEM768-P384")`, so it stays secret
//! while either half is unbroken.
//!
//! The P-384 points are stored compressed (SEC 1, tag `0x02` or `0x03`), not uncompressed as
//! the specification stores them, and the secret key holds the raw scalar. The points enter
//! SHA3-256 uncompressed, so the shared secret is the one the specification gives. Its
//! encapsulation keys and ciphertexts convert to this encoding with public operations only,
//! and its private keys by taking the scalar out of its DER wrapper.
//!
//! The specification forbids using either half of a composite key by itself or in another
//! key. Generate both halves for this key alone. The ECDH exchange is private to this module
//! for that reason.
//!
//! The shared secret is bound to the recipient's encapsulation key, the ciphertext and the
//! algorithm, and to nothing else. A protocol must bind the parties and the purpose itself.

#[cfg(feature = "rand")]
use bitcoin_crypto::key::rand;
use dash_pkc::rng::{RngError, RngPattern};
use p384::ecdh::{diffie_hellman, SharedSecret};
use p384::elliptic_curve::ops::ReduceNonZero;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{FieldBytes, NonZeroScalar, PublicKey};
use sha3::{Digest, Sha3_256};
use thiserror::Error as ThisError;
use zeroize::Zeroizing;

use crate::mlkem::{
    MlKem768Capsule, MlKem768DecapKey, MlKem768EncapKey, MlKem768Error, MlKem768Shared,
    MLKEM_768_CAPSULE_LEN, MLKEM_768_DK_LEN, MLKEM_768_EK_LEN,
};
use crate::platform::p384_encoding::{decode_compressed_point, COMPRESSED_POINT_LEN, SCALAR_LEN};

/// Encoded encapsulation key length: the ML-KEM-768 key and the compressed P-384 point.
pub const MLKEM_768_ECDH_P384_ENCAPSULATION_KEY_LEN: usize =
    MLKEM_768_EK_LEN + COMPRESSED_POINT_LEN;

/// Ciphertext length: the ML-KEM-768 ciphertext and the compressed ephemeral P-384 point.
pub const MLKEM_768_ECDH_P384_CIPHERTEXT_LEN: usize = MLKEM_768_CAPSULE_LEN + COMPRESSED_POINT_LEN;

/// Encoded secret key length: the ML-KEM-768 seed `d || z` and the P-384 scalar.
pub const MLKEM_768_ECDH_P384_SECRET_KEY_LEN: usize = MLKEM_768_DK_LEN + SCALAR_LEN;

/// Length of the shared secret.
pub const MLKEM_768_ECDH_P384_SHARED_SECRET_LEN: usize = 32;

/// Length of the randomness one encapsulation consumes: 32 bytes for ML-KEM-768 and 48 bytes
/// for the ephemeral P-384 scalar.
pub const MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN: usize =
    MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN + SCALAR_LEN;

/// Length of the randomness one ML-KEM-768 encapsulation draws.
const MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN: usize = 32;

/// The KEM combiner label of `id-MLKEM768-ECDH-P384-SHA3-256`.
const LABEL: &[u8] = b"MLKEM768-P384";

/// Errors produced by ML-KEM-768 and ECDH P-384 composite operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum MlKem768EcdhP384Error {
    /// The encapsulation key does not have the length of an encoded key.
    #[error(
        "invalid ML-KEM-768 + ECDH P-384 encapsulation key length {0} (expected {MLKEM_768_ECDH_P384_ENCAPSULATION_KEY_LEN})"
    )]
    InvalidEncapsulationKeyLength(usize),

    /// The ciphertext does not have the length of a ciphertext.
    #[error(
        "invalid ML-KEM-768 + ECDH P-384 ciphertext length {0} (expected {MLKEM_768_ECDH_P384_CIPHERTEXT_LEN})"
    )]
    InvalidCiphertextLength(usize),

    /// The ML-KEM-768 half failed.
    #[error("ML-KEM-768 half: {0}")]
    MlKem768(#[from] MlKem768Error),

    /// The ML-KEM-768 half drew more than its 32 bytes of randomness.
    #[error("ML-KEM-768 randomness: {0}")]
    Randomness(#[from] RngError),

    /// The P-384 half of the encapsulation key does not start with the byte of a compressed
    /// point, or its x coordinate is not that of a point of the curve.
    #[error("P-384 half of the encapsulation key is not a compressed point of the curve")]
    InvalidEncapsulationKeyPoint,

    /// The P-384 half of the ciphertext does not start with the byte of a compressed point, or
    /// its x coordinate is not that of a point of the curve.
    #[error("P-384 half of the ciphertext is not a compressed point of the curve")]
    InvalidCiphertextPoint,

    /// The P-384 half of the secret key is zero or not below the order of the curve.
    #[error("P-384 half of the secret key is not a scalar of the curve")]
    InvalidSecretKey,
}

/// An ML-KEM-768 and ECDH P-384 composite decapsulation key. Its key material is zeroized
/// when it is dropped.
pub struct MlKem768EcdhP384DecapsulationKey {
    ml_kem: MlKem768DecapKey,
    ecdh: Zeroizing<NonZeroScalar>,
    ecdh_public: PublicKey,
}

impl MlKem768EcdhP384DecapsulationKey {
    /// Reads the 64 byte ML-KEM-768 seed `d || z` followed by the 48 byte big endian P-384
    /// scalar, which must be between 1 and the order of the curve less 1. Section 3.1 of the
    /// specification forbids using either half in another key.
    pub fn from_bytes(
        bytes: &[u8; MLKEM_768_ECDH_P384_SECRET_KEY_LEN],
    ) -> Result<Self, MlKem768EcdhP384Error> {
        let (seed_bytes, scalar) = bytes.split_at(MLKEM_768_DK_LEN);
        let ecdh = NonZeroScalar::try_from(scalar)
            .map(Zeroizing::new)
            .map_err(|_| MlKem768EcdhP384Error::InvalidSecretKey)?;
        let mut seed = Zeroizing::new([0; MLKEM_768_DK_LEN]);
        seed.copy_from_slice(seed_bytes);
        Ok(Self {
            ml_kem: MlKem768DecapKey::from_bytes(&seed),
            ecdh_public: PublicKey::from_secret_scalar(&ecdh),
            ecdh,
        })
    }

    /// Returns the encapsulation key of this key pair.
    pub fn encapsulation_key(&self) -> MlKem768EcdhP384EncapsulationKey {
        MlKem768EcdhP384EncapsulationKey {
            ml_kem: self.ml_kem.encap_key(),
            ecdh: self.ecdh_public,
        }
    }

    /// Returns the shared secret `ciphertext` carries.
    ///
    /// The P-384 half must be a compressed point of the curve. Nothing else is checked: a
    /// ciphertext made for another key, or altered to another point or in its ML-KEM-768
    /// half, gives a secret that is not the sender's, with no error to tell it apart.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; MLKEM_768_ECDH_P384_SHARED_SECRET_LEN]>, MlKem768EcdhP384Error> {
        let (ml_kem_ciphertext, ephemeral) = ciphertext
            .split_first_chunk()
            .filter(|(_, ephemeral)| ephemeral.len() == COMPRESSED_POINT_LEN)
            .ok_or(MlKem768EcdhP384Error::InvalidCiphertextLength(ciphertext.len()))?;
        let ephemeral = decode_compressed_point(ephemeral)
            .ok_or(MlKem768EcdhP384Error::InvalidCiphertextPoint)?;
        let ml_kem_secret =
            self.ml_kem.decapsulate(&MlKem768Capsule::from_bytes(*ml_kem_ciphertext));
        let ecdh_secret = diffie_hellman(&*self.ecdh, ephemeral.as_affine());
        Ok(combine(&ml_kem_secret, &ecdh_secret, &ephemeral, &self.ecdh_public))
    }
}

/// An ML-KEM-768 and ECDH P-384 composite encapsulation key that passed its checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlKem768EcdhP384EncapsulationKey {
    ml_kem: MlKem768EncapKey,
    ecdh: PublicKey,
}

impl MlKem768EcdhP384EncapsulationKey {
    /// Decodes the ML-KEM-768 key followed by the compressed P-384 point. The ML-KEM-768 key
    /// must pass the checks of FIPS 203 section 7.2, and the point must be on the curve. A
    /// key that passes is not thereby one whose secret key anyone holds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MlKem768EcdhP384Error> {
        let (ml_kem, ecdh) = bytes
            .split_first_chunk()
            .filter(|(_, ecdh)| ecdh.len() == COMPRESSED_POINT_LEN)
            .ok_or(MlKem768EcdhP384Error::InvalidEncapsulationKeyLength(bytes.len()))?;
        Ok(Self {
            ml_kem: MlKem768EncapKey::from_bytes(ml_kem)?,
            ecdh: decode_compressed_point(ecdh)
                .ok_or(MlKem768EcdhP384Error::InvalidEncapsulationKeyPoint)?,
        })
    }

    /// Returns the encoded key.
    pub fn to_bytes(&self) -> [u8; MLKEM_768_ECDH_P384_ENCAPSULATION_KEY_LEN] {
        let mut bytes = [0; MLKEM_768_ECDH_P384_ENCAPSULATION_KEY_LEN];
        let (ml_kem, ecdh) = bytes.split_at_mut(MLKEM_768_EK_LEN);
        ml_kem.copy_from_slice(&self.ml_kem.to_bytes());
        ecdh.copy_from_slice(self.ecdh.as_affine().to_sec1_point(true).as_bytes());
        bytes
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, with
    /// randomness drawn from `rng`.
    #[cfg(feature = "rand")]
    pub fn encapsulate<R: rand::Rng + rand::CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<
        (
            [u8; MLKEM_768_ECDH_P384_CIPHERTEXT_LEN],
            Zeroizing<[u8; MLKEM_768_ECDH_P384_SHARED_SECRET_LEN]>,
        ),
        MlKem768EcdhP384Error,
    > {
        let mut randomness = Zeroizing::new([0; MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN]);
        rng.fill_bytes(randomness.as_mut_slice());
        self.encapsulate_deterministic(&randomness)
    }

    /// Returns a ciphertext for the holder of the key and the shared secret it carries, made
    /// from `randomness`: 32 bytes for `ML-KEM.Encaps_internal`, then 48 bytes `c` that give
    /// the ephemeral P-384 scalar `(c mod (n - 1)) + 1`, `n` being the order of the curve.
    ///
    /// `randomness` decides the secret, so it must be 80 fresh bytes from a cryptographic
    /// random source, used once and never revealed. This is for callers whose random source is
    /// not a Rust one, and for test vectors.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<
        (
            [u8; MLKEM_768_ECDH_P384_CIPHERTEXT_LEN],
            Zeroizing<[u8; MLKEM_768_ECDH_P384_SHARED_SECRET_LEN]>,
        ),
        MlKem768EcdhP384Error,
    > {
        let (ml_kem_randomness, scalar_bytes) =
            randomness.split_at(MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN);
        let mut scalar_randomness = Zeroizing::new(FieldBytes::default());
        scalar_randomness.copy_from_slice(scalar_bytes);

        let (ml_kem_secret, ml_kem_ciphertext) =
            self.ml_kem.encapsulate(&mut RngPattern::new(ml_kem_randomness))?;
        let ephemeral_scalar = Zeroizing::new(NonZeroScalar::reduce_nonzero(&*scalar_randomness));
        let ephemeral = PublicKey::from_secret_scalar(&ephemeral_scalar);
        let ecdh_secret = diffie_hellman(&*ephemeral_scalar, self.ecdh.as_affine());

        let mut ciphertext = [0; MLKEM_768_ECDH_P384_CIPHERTEXT_LEN];
        let (ml_kem_half, ecdh_half) = ciphertext.split_at_mut(MLKEM_768_CAPSULE_LEN);
        ml_kem_half.copy_from_slice(ml_kem_ciphertext.as_bytes());
        ecdh_half.copy_from_slice(ephemeral.as_affine().to_sec1_point(true).as_bytes());
        Ok((ciphertext, combine(&ml_kem_secret, &ecdh_secret, &ephemeral, &self.ecdh)))
    }
}

/// Returns `SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)`, the KEM combiner. The
/// two points enter it uncompressed, as the specification encodes them.
fn combine(
    ml_kem_secret: &MlKem768Shared,
    ecdh_secret: &SharedSecret,
    ephemeral: &PublicKey,
    public: &PublicKey,
) -> Zeroizing<[u8; MLKEM_768_ECDH_P384_SHARED_SECRET_LEN]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ml_kem_secret.as_bytes());
    hasher.update(ecdh_secret.raw_secret_bytes());
    hasher.update(ephemeral.as_affine().to_sec1_point(false).as_bytes());
    hasher.update(public.as_affine().to_sec1_point(false).as_bytes());
    hasher.update(LABEL);
    let mut shared_secret = Zeroizing::new([0; MLKEM_768_ECDH_P384_SHARED_SECRET_LEN]);
    // The hasher stays where it is, so its drop wipes the only copy of its state.
    hasher.finalize_into_reset((&mut *shared_secret).into());
    shared_secret
}

/// Checks `encapsulation_key`, as [`MlKem768EcdhP384EncapsulationKey::from_bytes`] does.
pub fn validate_encapsulation_key(encapsulation_key: &[u8]) -> Result<(), MlKem768EcdhP384Error> {
    MlKem768EcdhP384EncapsulationKey::from_bytes(encapsulation_key).map(|_| ())
}

#[cfg(test)]
mod tests {
    use hashes::sha256;
    use hex_conservative::{hex, DisplayHex};
    use serde_json::Value;

    use super::*;
    use crate::platform::p384_encoding::test_utils::{
        bytes, compress_trailing_point, unwrap_trailing_scalar, ORDER, SMALL_X_ON_THE_CURVE,
    };
    use crate::platform::p384_encoding::{COMPRESSED_EVEN_Y, COMPRESSED_ODD_Y};

    const SECRET_KEY: [u8; MLKEM_768_ECDH_P384_SECRET_KEY_LEN] =
        [7; MLKEM_768_ECDH_P384_SECRET_KEY_LEN];
    const RANDOMNESS: [u8; MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN] = hex!(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         090909090909090909090909090909090909090909090909\
         090909090909090909090909090909090909090909090909"
    );

    /// The x coordinate of the generator of the curve, whose y coordinate is odd.
    const GENERATOR_X: &str = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
                               5502f25dbf55296c3a545e3872760ab7";

    /// The `id-MLKEM768-ECDH-P384-SHA3-256` test vector of the specification's Appendix G, in
    /// hex.
    struct SpecificationVector {
        encapsulation_key: Vec<u8>,
        secret_key: Vec<u8>,
        ciphertext: Vec<u8>,
        shared_secret: Vec<u8>,
    }

    fn specification_vector() -> SpecificationVector {
        let json: Value = serde_json::from_str(include_str!(
            "../../tests/data/draft_composite_kem_24_mlkem768_ecdh_p384.json"
        ))
        .expect("parse the vector");
        let field = |name: &str| bytes(json[name].as_str().expect("a string field"));
        SpecificationVector {
            encapsulation_key: field("ek"),
            secret_key: field("dk"),
            ciphertext: field("c"),
            shared_secret: field("k"),
        }
    }

    fn key_pair() -> (MlKem768EcdhP384DecapsulationKey, MlKem768EcdhP384EncapsulationKey) {
        let decapsulation_key =
            MlKem768EcdhP384DecapsulationKey::from_bytes(&SECRET_KEY).expect("read the key");
        let encapsulation_key = decapsulation_key.encapsulation_key();
        (decapsulation_key, encapsulation_key)
    }

    /// Returns `randomness` whose 48 bytes for the ephemeral scalar are `scalar_randomness`.
    fn randomness_with(
        scalar_randomness: &[u8],
    ) -> [u8; MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN] {
        let mut randomness = RANDOMNESS;
        randomness[MLKEM_768_ENCAPSULATION_RANDOMNESS_LEN..].copy_from_slice(scalar_randomness);
        randomness
    }

    #[test]
    fn sizes_are_the_sum_of_the_halves() {
        assert_eq!(MLKEM_768_ECDH_P384_ENCAPSULATION_KEY_LEN, 1233);
        assert_eq!(MLKEM_768_ECDH_P384_CIPHERTEXT_LEN, 1137);
        assert_eq!(MLKEM_768_ECDH_P384_SECRET_KEY_LEN, 112);
        assert_eq!(MLKEM_768_ECDH_P384_SHARED_SECRET_LEN, 32);
        assert_eq!(MLKEM_768_ECDH_P384_ENCAPSULATION_RANDOMNESS_LEN, 80);
    }

    /// The specification's private key, converted, gives its converted encapsulation key and
    /// decapsulates its converted ciphertext to its shared secret. The conversion compresses
    /// the two points and takes the scalar out of its DER wrapper. No key material changes.
    #[test]
    fn specification_vector_decapsulates_after_conversion() {
        let vector = specification_vector();
        let secret_key = unwrap_trailing_scalar(&vector.secret_key, MLKEM_768_DK_LEN)
            .try_into()
            .expect("112 bytes");
        let decapsulation_key = MlKem768EcdhP384DecapsulationKey::from_bytes(&secret_key)
            .expect("read the specification's key");
        let encapsulation_key =
            compress_trailing_point(&vector.encapsulation_key, MLKEM_768_EK_LEN);
        let ciphertext = compress_trailing_point(&vector.ciphertext, MLKEM_768_CAPSULE_LEN);

        assert_eq!(decapsulation_key.encapsulation_key().to_bytes()[..], encapsulation_key[..]);
        assert_eq!(
            decapsulation_key.decapsulate(&ciphertext).expect("decapsulate")[..],
            vector.shared_secret[..]
        );

        let encapsulation_key = MlKem768EcdhP384EncapsulationKey::from_bytes(&encapsulation_key)
            .expect("decode the specification's key");
        let (ours, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");
        assert_eq!(decapsulation_key.decapsulate(&ours), Ok(sent));
    }

    /// The values are the ones OpenSSL 4.1.0 gives for each half, combined by Python's
    /// SHA3-256. ML-KEM-768: `openssl genpkey -pkeyopt hexseed:0707..07` and `openssl pkeyutl
    /// -encap -pkeyopt hexikme:0001..1f`. P-384: `openssl ec -pubout -conv_form compressed`
    /// for the scalars `07..07` and `0909..090a`, and `openssl pkeyutl -derive` between them.
    #[test]
    fn secret_key_and_randomness_give_the_pinned_key_ciphertext_and_secret() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");

        assert_eq!(
            sha256::Hash::hash(&encapsulation_key.to_bytes()).to_string(),
            "f9cd25f0bb1d06cff39795d7e02a85fd6c62632b5fbf887568d6aab373a1141f"
        );
        assert_eq!(
            encapsulation_key.to_bytes()[MLKEM_768_EK_LEN..].to_lower_hex_string(),
            "03b01bfc4a2d7fe2095e6627cc5caf9abd153d5b551fe7f6da615da9d1bfd101e8\
             d191e85902c0a34eaa3a16e666880b73"
        );
        assert_eq!(
            sha256::Hash::hash(&ciphertext).to_string(),
            "262f80febabd8cdd54ff411f4d9b0e1582d7ceb9c4513f4551329484d0a38823"
        );
        assert_eq!(
            ciphertext[MLKEM_768_CAPSULE_LEN..].to_lower_hex_string(),
            "02a08b5276aebc96351715f424f016cdec6f8fa183b6f072cb6fbee6fc7f2287d3\
             19e02fb8d281f3b757dcf8c0ebbac676"
        );
        assert_eq!(
            sent.to_lower_hex_string(),
            "008f4cbe60af543ddd6b3ba723186c575798926993e036cea2cc5d563c2d609f"
        );
        assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent));
    }

    /// The ephemeral scalar is `(c mod (n - 1)) + 1`: 1 for a `c` of zero and of `n - 1`, whose
    /// ephemeral point is the generator, and `n - 1` for a `c` of `n - 2`, whose ephemeral
    /// point is the generator with the other y coordinate.
    #[test]
    fn scalar_randomness_reduces_to_a_scalar_between_one_and_the_order_less_one() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let order = bytes(ORDER);
        let order_less = |less: u8| {
            let mut c = order.clone();
            c[SCALAR_LEN - 1] -= less;
            c
        };
        for (scalar_randomness, tag) in [
            (vec![0; SCALAR_LEN], COMPRESSED_ODD_Y),
            (order_less(1), COMPRESSED_ODD_Y),
            (order_less(2), COMPRESSED_EVEN_Y),
        ] {
            let randomness = randomness_with(&scalar_randomness);
            let (ciphertext, sent) =
                encapsulation_key.encapsulate_deterministic(&randomness).expect("encapsulate");
            let ephemeral = &ciphertext[MLKEM_768_CAPSULE_LEN..];
            assert_eq!(ephemeral[0], tag);
            assert_eq!(ephemeral[1..].to_lower_hex_string(), GENERATOR_X);
            assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent));
        }
    }

    #[cfg(feature = "rand")]
    #[test]
    fn encapsulation_draws_new_randomness_that_the_key_holder_decapsulates() {
        let mut rng = rand::rng();
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) = encapsulation_key.encapsulate(&mut rng).expect("encapsulate");
        let (other_ciphertext, other_sent) =
            encapsulation_key.encapsulate(&mut rng).expect("encapsulate");

        assert_eq!(decapsulation_key.decapsulate(&ciphertext), Ok(sent.clone()));
        assert_ne!(ciphertext[..MLKEM_768_CAPSULE_LEN], other_ciphertext[..MLKEM_768_CAPSULE_LEN]);
        assert_ne!(ciphertext[MLKEM_768_CAPSULE_LEN..], other_ciphertext[MLKEM_768_CAPSULE_LEN..]);
        assert_ne!(sent, other_sent);
    }

    /// Either half alone decides the secret: the same ML-KEM-768 randomness with another
    /// ephemeral scalar, and the same ephemeral scalar with other ML-KEM-768 randomness, each
    /// give another secret.
    #[test]
    fn each_half_of_the_randomness_changes_the_secret() {
        let (_, encapsulation_key) = key_pair();
        let (ciphertext, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");

        let (other_scalar, secret) = encapsulation_key
            .encapsulate_deterministic(&randomness_with(&[8; SCALAR_LEN]))
            .expect("encapsulate");
        assert_eq!(other_scalar[..MLKEM_768_CAPSULE_LEN], ciphertext[..MLKEM_768_CAPSULE_LEN]);
        assert_ne!(secret, sent);

        let mut other_ml_kem = RANDOMNESS;
        other_ml_kem[0] ^= 1;
        let (other_ml_kem, secret) =
            encapsulation_key.encapsulate_deterministic(&other_ml_kem).expect("encapsulate");
        assert_eq!(other_ml_kem[MLKEM_768_CAPSULE_LEN..], ciphertext[MLKEM_768_CAPSULE_LEN..]);
        assert_ne!(secret, sent);
    }

    /// A ciphertext for another key, or altered in its ML-KEM-768 half, gives a secret that is
    /// not the sender's, and no error to tell the two cases apart by.
    #[test]
    fn ciphertext_not_made_for_the_key_gives_another_secret() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");

        let mut other_seed = SECRET_KEY;
        other_seed[..MLKEM_768_DK_LEN].fill(8);
        let mut other_scalar = SECRET_KEY;
        other_scalar[MLKEM_768_DK_LEN..].fill(8);
        for other_key in [other_seed, other_scalar, [8; MLKEM_768_ECDH_P384_SECRET_KEY_LEN]] {
            let other_key =
                MlKem768EcdhP384DecapsulationKey::from_bytes(&other_key).expect("read the key");
            assert_ne!(other_key.decapsulate(&ciphertext).expect("decapsulate"), sent);
        }

        for position in [0, 100, MLKEM_768_CAPSULE_LEN - 1] {
            let mut altered = ciphertext;
            altered[position] ^= 1;
            assert_ne!(decapsulation_key.decapsulate(&altered).expect("decapsulate"), sent);
        }
    }

    /// An altered x coordinate is that of another point, which gives another secret, or of no
    /// point of the curve, which is an error. The point with the other y coordinate gives the
    /// same ECDH value, and another secret because the ciphertext enters the combiner.
    #[test]
    fn ciphertext_altered_in_its_p384_half_gives_another_secret_or_an_error() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let (ciphertext, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");

        let mut other_y = ciphertext;
        other_y[MLKEM_768_CAPSULE_LEN] ^= 1;
        assert_ne!(decapsulation_key.decapsulate(&other_y).expect("decapsulate"), sent);

        let mut other_secrets = 0;
        let mut errors = 0;
        for position in MLKEM_768_CAPSULE_LEN + 1..MLKEM_768_ECDH_P384_CIPHERTEXT_LEN {
            let mut altered = ciphertext;
            altered[position] ^= 1;
            match decapsulation_key.decapsulate(&altered) {
                Ok(secret) => {
                    assert_ne!(secret, sent, "byte {position}");
                    other_secrets += 1;
                }
                Err(error) => {
                    assert_eq!(error, MlKem768EcdhP384Error::InvalidCiphertextPoint);
                    errors += 1;
                }
            }
        }
        assert!(other_secrets > 0 && errors > 0, "{other_secrets} secrets, {errors} errors");
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let encoded_key = encapsulation_key.to_bytes();
        assert_eq!(
            MlKem768EcdhP384EncapsulationKey::from_bytes(&encoded_key),
            Ok(encapsulation_key.clone())
        );
        assert_eq!(validate_encapsulation_key(&encoded_key), Ok(()));

        // No key, the ML-KEM-768 half alone, a byte short or long, and the length of the
        // specification's key with its uncompressed point.
        let bytes = [&encoded_key[..], &[0; 48]].concat();
        for len in [0, MLKEM_768_EK_LEN, 1232, 1234, 1281] {
            let error = MlKem768EcdhP384Error::InvalidEncapsulationKeyLength(len);
            assert_eq!(MlKem768EcdhP384EncapsulationKey::from_bytes(&bytes[..len]), Err(error));
            assert_eq!(validate_encapsulation_key(&bytes[..len]), Err(error));
        }

        let (ciphertext, _) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");
        let bytes = [&ciphertext[..], &[0; 48]].concat();
        for len in [0, MLKEM_768_CAPSULE_LEN, 1136, 1138, 1185] {
            assert_eq!(
                decapsulation_key.decapsulate(&bytes[..len]),
                Err(MlKem768EcdhP384Error::InvalidCiphertextLength(len))
            );
        }
    }

    /// The first coefficient of the ML-KEM-768 half is 12 bits and must be below the modulus
    /// 3329. The key check of FIPS 203 section 7.2 refuses 3329.
    #[test]
    fn encapsulation_key_whose_ml_kem_half_fails_the_key_check_is_refused() {
        let (_, encapsulation_key) = key_pair();
        let mut encoded_key = encapsulation_key.to_bytes();
        encoded_key[0] = 0x01;
        encoded_key[1] = (encoded_key[1] & 0xf0) | 0x0d;
        let error = MlKem768EcdhP384Error::MlKem768(MlKem768Error::InvalidEncapKey);
        assert_eq!(MlKem768EcdhP384EncapsulationKey::from_bytes(&encoded_key), Err(error));
        assert_eq!(validate_encapsulation_key(&encoded_key), Err(error));

        encoded_key[0] = 0x00;
        assert_eq!(validate_encapsulation_key(&encoded_key), Ok(()));
    }

    /// A point has one encoding, the compressed one. Every other first byte is refused: `0x00`
    /// of the point at infinity, `0x04` of the uncompressed form, and `0x05` of the compact
    /// form of SEC 1, which is 49 bytes too.
    #[test]
    fn point_that_is_not_in_the_compressed_form_is_refused() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let encoded_key = encapsulation_key.to_bytes();
        let (ciphertext, _) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");

        for first_byte in
            (0..=u8::MAX).filter(|byte| !matches!(*byte, COMPRESSED_EVEN_Y | COMPRESSED_ODD_Y))
        {
            let mut other_form = encoded_key;
            other_form[MLKEM_768_EK_LEN] = first_byte;
            assert_eq!(
                validate_encapsulation_key(&other_form),
                Err(MlKem768EcdhP384Error::InvalidEncapsulationKeyPoint),
                "first byte {first_byte:#04x}"
            );
            let mut other_form = ciphertext;
            other_form[MLKEM_768_CAPSULE_LEN] = first_byte;
            assert_eq!(
                decapsulation_key.decapsulate(&other_form),
                Err(MlKem768EcdhP384Error::InvalidCiphertextPoint),
                "first byte {first_byte:#04x}"
            );
        }

        let mut infinity = encoded_key;
        infinity[MLKEM_768_EK_LEN..].fill(0);
        assert_eq!(
            validate_encapsulation_key(&infinity),
            Err(MlKem768EcdhP384Error::InvalidEncapsulationKeyPoint)
        );
        let mut infinity = ciphertext;
        infinity[MLKEM_768_CAPSULE_LEN..].fill(0);
        assert_eq!(
            decapsulation_key.decapsulate(&infinity),
            Err(MlKem768EcdhP384Error::InvalidCiphertextPoint)
        );
    }

    /// About half of all x coordinates belong to no point of the curve, and a coordinate must
    /// be below the modulus of the field.
    #[test]
    fn point_that_is_not_on_the_curve_is_refused() {
        let (decapsulation_key, encapsulation_key) = key_pair();
        let encoded_key = encapsulation_key.to_bytes();
        let (ciphertext, sent) =
            encapsulation_key.encapsulate_deterministic(&RANDOMNESS).expect("encapsulate");
        let with_points = |point: &[u8; COMPRESSED_POINT_LEN]| {
            let mut key = encoded_key;
            key[MLKEM_768_EK_LEN..].copy_from_slice(point);
            let mut altered = ciphertext;
            altered[MLKEM_768_CAPSULE_LEN..].copy_from_slice(point);
            (key, altered)
        };

        let mut not_a_field_element = [0xff; COMPRESSED_POINT_LEN];
        not_a_field_element[0] = COMPRESSED_EVEN_Y;
        let (key, altered) = with_points(&not_a_field_element);
        assert_eq!(
            validate_encapsulation_key(&key),
            Err(MlKem768EcdhP384Error::InvalidEncapsulationKeyPoint)
        );
        assert_eq!(
            decapsulation_key.decapsulate(&altered),
            Err(MlKem768EcdhP384Error::InvalidCiphertextPoint)
        );

        for x in 1..=16 {
            let mut point = [0; COMPRESSED_POINT_LEN];
            point[0] = COMPRESSED_EVEN_Y;
            point[COMPRESSED_POINT_LEN - 1] = x;
            let (key, altered) = with_points(&point);
            let decapsulated = decapsulation_key.decapsulate(&altered);
            if SMALL_X_ON_THE_CURVE.contains(&x) {
                assert_eq!(validate_encapsulation_key(&key), Ok(()), "x = {x}");
                assert_ne!(decapsulated.expect("decapsulate"), sent, "x = {x}");
            } else {
                assert_eq!(
                    validate_encapsulation_key(&key),
                    Err(MlKem768EcdhP384Error::InvalidEncapsulationKeyPoint),
                    "x = {x}"
                );
                assert_eq!(
                    decapsulated,
                    Err(MlKem768EcdhP384Error::InvalidCiphertextPoint),
                    "x = {x}"
                );
            }
        }
    }

    /// The P-384 half of a secret key is a scalar between 1 and the order of the curve less 1.
    #[test]
    fn secret_key_whose_scalar_is_zero_or_not_below_the_order_is_refused() {
        let with_scalar = |scalar: &[u8]| {
            let mut secret_key = SECRET_KEY;
            secret_key[MLKEM_768_DK_LEN..].copy_from_slice(scalar);
            MlKem768EcdhP384DecapsulationKey::from_bytes(&secret_key).map(|_| ())
        };
        let order = bytes(ORDER);
        let mut below_the_order = order.clone();
        below_the_order[SCALAR_LEN - 1] -= 1;
        let mut one = [0; SCALAR_LEN];
        one[SCALAR_LEN - 1] = 1;

        for scalar in [&[0; SCALAR_LEN][..], &order, &[0xff; SCALAR_LEN]] {
            assert_eq!(with_scalar(scalar), Err(MlKem768EcdhP384Error::InvalidSecretKey));
        }
        for scalar in [&one[..], &below_the_order] {
            assert_eq!(with_scalar(scalar), Ok(()));
        }
    }
}
