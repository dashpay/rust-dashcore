//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ECDSA on the NIST P-384 curve (secp384r1) with SHA-384 (FIPS 186-5).
//!
//! A signature is ECDSA over the SHA-384 of the message (`ecdsa-with-SHA384`), with nothing
//! added to the message. A signature from another signer that hashes the message with SHA-384
//! verifies here once its `s` is the lower one. Signing is deterministic (RFC 6979).
//!
//! Each key and signature has one encoding. A public key is the 49 byte compressed point
//! (SEC 1, tag `0x02` or `0x03`). A signature is the 96 bytes `r || s` with `s` in the lower
//! half of its range, because `(r, n - s)` verifies as well and would be a second signature
//! over the same message. The secret key is the 48 byte big endian scalar.

use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::bigint::{NonZero, U384, U576};
use p384::elliptic_curve::ff::PrimeField;
use p384::elliptic_curve::scalar::IsHigh;
use p384::elliptic_curve::sec1::CompressedPoint;
use p384::elliptic_curve::Curve;
use p384::{FieldBytes, NistP384, NonZeroScalar, ProjectivePoint, Scalar};
use thiserror::Error as ThisError;
use zeroize::{Zeroize, Zeroizing};

/// Encoded P-384 public key length: a compressed point.
pub const ECDSA_P384_PK_LEN: usize = 49;

/// Encoded ECDSA P-384 signature length: `r || s`.
pub const ECDSA_P384_SIG_LEN: usize = 96;

/// P-384 secret key length: the scalar.
pub const ECDSA_P384_SECRET_KEY_LEN: usize = 48;

/// Length of the random bits [`private_key_from_extra_random_bits`] reduces to a secret key.
pub const ECDSA_P384_EXTRA_RANDOM_BITS_LEN: usize = 72;

/// The order of the curve less 1, the modulus of the reduction to a secret key.
const ORDER_LESS_ONE: NonZero<U384> =
    NonZero::<U384>::new_unwrap(<NistP384 as Curve>::ORDER.as_ref().wrapping_sub(&U384::ONE));

/// The first byte of a compressed point whose y coordinate is even.
const COMPRESSED_EVEN_Y: u8 = 0x02;

/// The first byte of a compressed point whose y coordinate is odd.
const COMPRESSED_ODD_Y: u8 = 0x03;

/// Errors produced by ECDSA P-384 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum EcdsaP384Error {
    /// The public key does not have the length of a compressed point.
    #[error("invalid P-384 public key length {0} (expected {ECDSA_P384_PK_LEN})")]
    InvalidPublicKeyLength(usize),

    /// The public key does not start with the byte of a compressed point, or its x coordinate
    /// is not that of a point of the curve.
    #[error("P-384 public key is not a compressed point of the curve")]
    InvalidPublicKey,

    /// The signature does not have the length of an encoded signature.
    #[error("invalid ECDSA P-384 signature length {0} (expected {ECDSA_P384_SIG_LEN})")]
    InvalidSignatureLength(usize),

    /// `r` or `s` is zero or not below the order of the curve.
    #[error("malformed ECDSA P-384 signature")]
    MalformedSignature,

    /// `s` is in the upper half of its range, the second form of a signature.
    #[error("ECDSA P-384 signature has an s in the upper half of its range")]
    HighS,

    /// The signature is not one the key made over the message.
    #[error("ECDSA P-384 verification failed")]
    VerificationFailed,

    /// The secret key is zero or not below the order of the curve.
    #[error("P-384 secret key is not a scalar of the curve")]
    InvalidSecretKey,

    /// The secret key does not have the length of a scalar.
    #[error("invalid P-384 secret key length {0} (expected {ECDSA_P384_SECRET_KEY_LEN})")]
    InvalidSecretKeyLength(usize),

    /// Signing made no signature. This is not expected for any message.
    #[error("ECDSA P-384 signing failed")]
    SigningFailed,

    /// The tweak is not below the order of the curve.
    #[error("P-384 tweak is not below the order of the curve")]
    InvalidTweak,

    /// The tweak cancels the key: the tweaked secret key is zero, or the tweaked public key is
    /// the point at infinity.
    #[error("P-384 tweak cancels the key")]
    InvalidTweakedKey,
}

/// An ECDSA P-384 secret key. Its scalar is zeroized when it is dropped.
pub struct EcdsaP384SecretKey(SigningKey);

impl EcdsaP384SecretKey {
    /// Reads the 48 byte big endian scalar, which must be between 1 and the order of the
    /// curve less 1.
    pub fn from_bytes(bytes: &[u8; ECDSA_P384_SECRET_KEY_LEN]) -> Result<Self, EcdsaP384Error> {
        SigningKey::from_slice(bytes).map(Self).map_err(|_| EcdsaP384Error::InvalidSecretKey)
    }

    /// Returns the public key of this key pair.
    pub fn public_key(&self) -> EcdsaP384PublicKey {
        EcdsaP384PublicKey(*self.0.verifying_key())
    }

    /// Returns the 48 byte big endian scalar.
    pub fn to_bytes(&self) -> Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]> {
        let mut repr = self.0.to_bytes();
        let mut bytes = Zeroizing::new([0; ECDSA_P384_SECRET_KEY_LEN]);
        bytes.copy_from_slice(&repr);
        repr.as_mut_slice().zeroize();
        bytes
    }

    /// Returns the secret key `(k + t) mod n`, in constant time. Its public key is what
    /// [`EcdsaP384PublicKey::add_tweak`] gives for the public key of `k` and the same `tweak`.
    pub fn add_tweak(
        &self,
        tweak: &[u8; ECDSA_P384_SECRET_KEY_LEN],
    ) -> Result<Self, EcdsaP384Error> {
        let tweak = tweak_scalar(tweak)?;
        let sum = Zeroizing::new(**self.0.as_nonzero_scalar() + *tweak);
        Option::<NonZeroScalar>::from(NonZeroScalar::new(*sum))
            .map(|sum| Self(SigningKey::from(sum)))
            .ok_or(EcdsaP384Error::InvalidTweakedKey)
    }

    /// Signs `message`, giving the signature with the lower `s`.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; ECDSA_P384_SIG_LEN], EcdsaP384Error> {
        let signature: Signature =
            self.0.try_sign(message).map_err(|_| EcdsaP384Error::SigningFailed)?;
        Ok(signature.normalize_s().to_bytes().into())
    }
}

/// An ECDSA P-384 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcdsaP384PublicKey(VerifyingKey);

impl EcdsaP384PublicKey {
    /// Decodes a compressed point. The point must be on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EcdsaP384Error> {
        let tag = match bytes {
            [tag, ..] if bytes.len() == ECDSA_P384_PK_LEN => *tag,
            _ => return Err(EcdsaP384Error::InvalidPublicKeyLength(bytes.len())),
        };
        // SEC 1 has a compact form of this length, which the decoder would read.
        if !matches!(tag, COMPRESSED_EVEN_Y | COMPRESSED_ODD_Y) {
            return Err(EcdsaP384Error::InvalidPublicKey);
        }
        VerifyingKey::from_sec1_bytes(bytes).map(Self).map_err(|_| EcdsaP384Error::InvalidPublicKey)
    }

    /// Returns the compressed point.
    pub fn to_bytes(&self) -> [u8; ECDSA_P384_PK_LEN] {
        CompressedPoint::<NistP384>::from(&self.0).into()
    }

    /// Returns the public key `K + t·G`.
    pub fn add_tweak(
        &self,
        tweak: &[u8; ECDSA_P384_SECRET_KEY_LEN],
    ) -> Result<Self, EcdsaP384Error> {
        let tweak = tweak_scalar(tweak)?;
        let point =
            ProjectivePoint::from(*self.0.as_affine()) + ProjectivePoint::GENERATOR * *tweak;
        VerifyingKey::from_affine(point.to_affine())
            .map(Self)
            .map_err(|_| EcdsaP384Error::InvalidTweakedKey)
    }

    /// Verifies that `signature` is over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), EcdsaP384Error> {
        let signature = decode_signature(signature)?;
        self.0.verify(message, &signature).map_err(|_| EcdsaP384Error::VerificationFailed)
    }
}

/// Decodes a signature: its length, that `r` and `s` are in range, and that `s` is in the
/// lower half of its range.
fn decode_signature(signature: &[u8]) -> Result<Signature, EcdsaP384Error> {
    if signature.len() != ECDSA_P384_SIG_LEN {
        return Err(EcdsaP384Error::InvalidSignatureLength(signature.len()));
    }
    let signature =
        Signature::from_slice(signature).map_err(|_| EcdsaP384Error::MalformedSignature)?;
    if signature.s().is_high().into() {
        return Err(EcdsaP384Error::HighS);
    }
    Ok(signature)
}

/// Returns `private_key` as the 48 bytes of a P-384 scalar, or an error if it has another
/// length. Whether the bytes are a valid scalar is checked by
/// [`EcdsaP384SecretKey::from_bytes`].
pub fn private_key_from_slice(
    private_key: &[u8],
) -> Result<&[u8; ECDSA_P384_SECRET_KEY_LEN], EcdsaP384Error> {
    private_key.try_into().map_err(|_| EcdsaP384Error::InvalidSecretKeyLength(private_key.len()))
}

/// Returns the secret key `(c mod (n - 1)) + 1`, where `c` is `random_bits` read as a big
/// endian integer and `n` the order of the curve. This is the method of FIPS 186-5 appendix
/// A.2.1. Every input gives a valid secret key, and the reduction runs in constant time.
///
/// FIPS 186-5 reads 448 bits. The 576 bits read here leave a bias below 2^-192.
pub fn private_key_from_extra_random_bits(
    random_bits: &[u8; ECDSA_P384_EXTRA_RANDOM_BITS_LEN],
) -> Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]> {
    let c = Zeroizing::new(U576::from_be_slice(random_bits));
    let remainder = Zeroizing::new(c.rem(&ORDER_LESS_ONE));
    let d = Zeroizing::new(remainder.wrapping_add(&U384::ONE));
    let encoded = Zeroizing::new(d.to_be_bytes());
    let mut private_key = Zeroizing::new([0; ECDSA_P384_SECRET_KEY_LEN]);
    private_key.copy_from_slice(&encoded);
    private_key
}

/// Returns the secret key `(k + t) mod n`, as [`EcdsaP384SecretKey::add_tweak`] does.
pub fn secret_key_add_tweak(
    secret_key: &[u8; ECDSA_P384_SECRET_KEY_LEN],
    tweak: &[u8; ECDSA_P384_SECRET_KEY_LEN],
) -> Result<Zeroizing<[u8; ECDSA_P384_SECRET_KEY_LEN]>, EcdsaP384Error> {
    Ok(EcdsaP384SecretKey::from_bytes(secret_key)?.add_tweak(tweak)?.to_bytes())
}

/// Returns the compressed point `K + t·G`, as [`EcdsaP384PublicKey::add_tweak`] does.
pub fn public_key_add_tweak(
    public_key: &[u8; ECDSA_P384_PK_LEN],
    tweak: &[u8; ECDSA_P384_SECRET_KEY_LEN],
) -> Result<[u8; ECDSA_P384_PK_LEN], EcdsaP384Error> {
    Ok(EcdsaP384PublicKey::from_bytes(public_key)?.add_tweak(tweak)?.to_bytes())
}

/// Reads `tweak` as a big endian scalar below the order of the curve. Zero is a valid tweak.
fn tweak_scalar(
    tweak: &[u8; ECDSA_P384_SECRET_KEY_LEN],
) -> Result<Zeroizing<Scalar>, EcdsaP384Error> {
    let mut repr = FieldBytes::from(*tweak);
    let scalar = Option::<Scalar>::from(Scalar::from_repr(repr)).map(Zeroizing::new);
    repr.as_mut_slice().zeroize();
    scalar.ok_or(EcdsaP384Error::InvalidTweak)
}

/// Returns the encoded public key of `private_key`.
pub fn public_key_from_private_key(
    private_key: &[u8; ECDSA_P384_SECRET_KEY_LEN],
) -> Result<[u8; ECDSA_P384_PK_LEN], EcdsaP384Error> {
    Ok(EcdsaP384SecretKey::from_bytes(private_key)?.public_key().to_bytes())
}

/// Signs `message` with `private_key`.
pub fn sign(
    message: &[u8],
    private_key: &[u8; ECDSA_P384_SECRET_KEY_LEN],
) -> Result<[u8; ECDSA_P384_SIG_LEN], EcdsaP384Error> {
    EcdsaP384SecretKey::from_bytes(private_key)?.sign(message)
}

/// Checks that `public_key` is an encoded public key, as [`EcdsaP384PublicKey::from_bytes`]
/// does.
pub fn validate_public_key(public_key: &[u8]) -> Result<(), EcdsaP384Error> {
    EcdsaP384PublicKey::from_bytes(public_key).map(|_| ())
}

/// Verifies that `signature` is over `message` and was made by the owner of `public_key`.
pub fn verify_data_signature(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), EcdsaP384Error> {
    EcdsaP384PublicKey::from_bytes(public_key)?.verify(message, signature)
}

#[cfg(test)]
mod tests {
    use hashes::sha512;
    use hex_conservative::DisplayHex;

    use super::*;

    const SECRET_KEY: [u8; ECDSA_P384_SECRET_KEY_LEN] = [7; ECDSA_P384_SECRET_KEY_LEN];
    const MESSAGE: &[u8] = b"message";

    /// The order of the curve, `n`.
    const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                         581a0db248b0a77aecec196accc52973";

    /// The public key OpenSSL 4.1.0 gives for the secret key `07..07`:
    /// `openssl ec -pubout -conv_form compressed`.
    const PUBLIC_KEY: &str = "03b01bfc4a2d7fe2095e6627cc5caf9abd153d5b551fe7f6da615da9d1bfd101e8\
                              d191e85902c0a34eaa3a16e666880b73";

    /// `r` and `s` of the signature OpenSSL 4.1.0 gives for that key over `message`:
    /// `openssl pkeyutl -sign -rawin -digest sha384 -pkeyopt nonce-type:1`, the deterministic
    /// signature of RFC 6979. Its `s` is in the upper half of the range.
    const OPENSSL_R: &str = "0b1ac807e4940246a4e098c40c742490deafd2538fac0daeb5b74ee3d4710c83\
                             9663b3c7850bb8939905bf52896a0bb6";
    const OPENSSL_S: &str = "c21c383c6b4024ad8dbe1a2cb38ddd67a46bb3922f034644d7973d84875bdd57\
                             9e40c0f89c06549d71d1fff961d71b64";

    /// The order of the curve less `OPENSSL_S`: the lower `s` of the same signature.
    const LOW_S: &str = "3de3c7c394bfdb527241e5d34c7222985b944c6dd0fcb9baefcc0ffd6cdb5087\
                         b9d94cb9acaa52dd7b1a19716aee0e0f";

    fn bytes(hex: &str) -> Vec<u8> {
        hex_conservative::decode_to_vec(hex).expect("decode hex")
    }

    /// Returns `N` arbitrary bytes: the SHA-512 blocks of `seed` followed by a block counter.
    fn arbitrary_bytes<const N: usize>(seed: &[u8]) -> [u8; N] {
        let mut bytes = [0; N];
        for (block, chunk) in (0u64..).zip(bytes.chunks_mut(64)) {
            let digest = sha512::Hash::hash(&[seed, &block.to_be_bytes()].concat());
            chunk.copy_from_slice(&digest.as_byte_array()[..chunk.len()]);
        }
        bytes
    }

    fn key_pair() -> (EcdsaP384SecretKey, EcdsaP384PublicKey) {
        let secret_key = EcdsaP384SecretKey::from_bytes(&SECRET_KEY).expect("read the key");
        let public_key = secret_key.public_key();
        (secret_key, public_key)
    }

    /// Pins the public key and the signature to the values OpenSSL 4.1.0 gives. OpenSSL gives
    /// the signature with the upper `s` here, and signing gives the same `r` with the lower
    /// `s`.
    #[test]
    fn secret_key_gives_the_public_key_and_signature_openssl_gives() {
        let (secret_key, public_key) = key_pair();
        assert_eq!(public_key.to_bytes().to_lower_hex_string(), PUBLIC_KEY);

        let signature = secret_key.sign(MESSAGE).expect("sign");
        assert_eq!(signature.to_lower_hex_string(), format!("{OPENSSL_R}{LOW_S}"));
        assert_eq!(public_key.verify(MESSAGE, &signature), Ok(()));
        assert_eq!(EcdsaP384PublicKey::from_bytes(&public_key.to_bytes()), Ok(public_key));
    }

    /// The free functions give what the key types give.
    #[test]
    fn free_functions_match_the_key_types() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");

        assert_eq!(public_key_from_private_key(&SECRET_KEY), Ok(public_key.to_bytes()));
        assert_eq!(sign(MESSAGE, &SECRET_KEY), Ok(signature));
        assert_eq!(validate_public_key(&public_key.to_bytes()), Ok(()));
        assert_eq!(verify_data_signature(MESSAGE, &signature, &public_key.to_bytes()), Ok(()));
        assert_eq!(
            verify_data_signature(b"another message", &signature, &public_key.to_bytes()),
            Err(EcdsaP384Error::VerificationFailed)
        );
        assert_eq!(sign(MESSAGE, &[0; 48]), Err(EcdsaP384Error::InvalidSecretKey));
    }

    /// The values are `(c mod (n - 1)) + 1` as Python computes it with its own integers.
    #[test]
    fn extra_random_bits_reduce_to_the_pinned_secret_keys() {
        let order = bytes(ORDER);
        let order_less = |less: u8| {
            let mut c = [0; ECDSA_P384_EXTRA_RANDOM_BITS_LEN];
            c[ECDSA_P384_EXTRA_RANDOM_BITS_LEN - ECDSA_P384_SECRET_KEY_LEN..]
                .copy_from_slice(&order);
            c[ECDSA_P384_EXTRA_RANDOM_BITS_LEN - 1] -= less;
            c
        };
        let largest = format!("{}72", &ORDER[..ORDER.len() - 2]);
        let one = format!("{:0>96}", "1");
        for (random_bits, secret_key) in [
            ([0; ECDSA_P384_EXTRA_RANDOM_BITS_LEN], one.as_str()),
            (
                [0xff; ECDSA_P384_EXTRA_RANDOM_BITS_LEN],
                "389cb27e0bc8d220a7e5f24db74f58851313e695333ad68e\
                 000000000000000000000000000000000000000000000000",
            ),
            (
                [7; ECDSA_P384_EXTRA_RANDOM_BITS_LEN],
                "0894ddbf318401c0a53c8626464974e0840994e2f75df9d7\
                 b82be3018f3cbf001b843a9a7a774be03cb72bddc962c6ea",
            ),
            (order_less(2), largest.as_str()),
            (order_less(1), one.as_str()),
            (order_less(0), &format!("{:0>96}", "2")),
        ] {
            let derived = private_key_from_extra_random_bits(&random_bits);
            assert_eq!(derived.to_lower_hex_string(), secret_key);
            assert!(EcdsaP384SecretKey::from_bytes(&derived).is_ok());
        }
    }

    /// The values match Python's own P-384 arithmetic and the public keys OpenSSL 4.1.0 gives
    /// for the tweaked secret keys. The second tweak makes `k + t` wrap past the order.
    #[test]
    fn tweaked_keys_match_the_pinned_values_and_each_other() {
        let public_key = public_key_from_private_key(&SECRET_KEY).expect("derive the public key");
        let wrapping_tweak: [u8; ECDSA_P384_SECRET_KEY_LEN] = bytes(
            "f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8\
             c05c467aed3026d8511306ab41a9a073e5e51263c5be2271",
        )
        .try_into()
        .expect("48 bytes");
        for (tweak, tweaked_secret_key, tweaked_public_key) in [
            (
                [9; ECDSA_P384_SECRET_KEY_LEN],
                "101010101010101010101010101010101010101010101010\
                 101010101010101010101010101010101010101010101010",
                "02c17daf5865078b910369d21763938a109a14e23bec940a67fd3e2bffdad8f873\
                 ef54284cf4a6705bd601e534d32b76f5",
            ),
            (
                wrapping_tweak,
                "000000000000000000000000000000000000000000000000\
                 000000000000000000000000000000000000000000000005",
                "0211de24a2c251c777573cac5ea025e467f208e51dbff98fc54f6661cbe56583b0\
                 37882f4a1ca297e60abcdbc3836d84bc",
            ),
        ] {
            let secret = secret_key_add_tweak(&SECRET_KEY, &tweak).expect("tweak the secret key");
            assert_eq!(secret.to_lower_hex_string(), tweaked_secret_key);
            let public = public_key_add_tweak(&public_key, &tweak).expect("tweak the public key");
            assert_eq!(public.to_lower_hex_string(), tweaked_public_key);
            assert_eq!(public_key_from_private_key(&secret), Ok(public));
        }

        let (secret_key, typed_public_key) = key_pair();
        assert_eq!(*secret_key.to_bytes(), SECRET_KEY);
        let tweak = [9; ECDSA_P384_SECRET_KEY_LEN];
        let tweaked = secret_key.add_tweak(&tweak).expect("tweak the secret key");
        assert_eq!(tweaked.to_bytes(), secret_key_add_tweak(&SECRET_KEY, &tweak).expect("tweak"));
        assert_eq!(Ok(tweaked.public_key()), typed_public_key.add_tweak(&tweak));

        assert_eq!(
            secret_key_add_tweak(&SECRET_KEY, &[0; ECDSA_P384_SECRET_KEY_LEN]).as_deref(),
            Ok(&SECRET_KEY)
        );
        assert_eq!(
            public_key_add_tweak(&public_key, &[0; ECDSA_P384_SECRET_KEY_LEN]),
            Ok(public_key)
        );

        for round in 0..8 {
            let secret_key = private_key_from_extra_random_bits(&arbitrary_bytes(&[b'k', round]));
            let tweak = private_key_from_extra_random_bits(&arbitrary_bytes(&[b't', round]));
            let public_key = public_key_from_private_key(&secret_key).expect("derive");
            let secret = secret_key_add_tweak(&secret_key, &tweak).expect("tweak the secret key");
            assert_eq!(
                public_key_add_tweak(&public_key, &tweak),
                public_key_from_private_key(&secret),
                "round {round}"
            );
        }
    }

    #[test]
    fn invalid_tweaks_and_keys_are_errors() {
        let order: [u8; ECDSA_P384_SECRET_KEY_LEN] = bytes(ORDER).try_into().expect("48 bytes");
        let mut order_less_one = order;
        order_less_one[ECDSA_P384_SECRET_KEY_LEN - 1] -= 1;
        let mut one = [0; ECDSA_P384_SECRET_KEY_LEN];
        one[ECDSA_P384_SECRET_KEY_LEN - 1] = 1;
        let public_key = public_key_from_private_key(&SECRET_KEY).expect("derive the public key");

        for tweak in [order, [0xff; ECDSA_P384_SECRET_KEY_LEN]] {
            assert_eq!(
                secret_key_add_tweak(&SECRET_KEY, &tweak).map(|_| ()),
                Err(EcdsaP384Error::InvalidTweak)
            );
            assert_eq!(
                public_key_add_tweak(&public_key, &tweak),
                Err(EcdsaP384Error::InvalidTweak)
            );
        }
        for secret_key in [[0; ECDSA_P384_SECRET_KEY_LEN], order] {
            assert_eq!(
                secret_key_add_tweak(&secret_key, &one).map(|_| ()),
                Err(EcdsaP384Error::InvalidSecretKey)
            );
        }
        let mut compact_form = public_key;
        compact_form[0] = 0x05;
        assert_eq!(
            public_key_add_tweak(&compact_form, &one),
            Err(EcdsaP384Error::InvalidPublicKey)
        );

        // `(n - 1) + 1` is zero, and its public key `-G + G` is the point at infinity.
        assert_eq!(
            secret_key_add_tweak(&order_less_one, &one).map(|_| ()),
            Err(EcdsaP384Error::InvalidTweakedKey)
        );
        let minus_generator = public_key_from_private_key(&order_less_one).expect("derive");
        assert_eq!(
            public_key_add_tweak(&minus_generator, &one),
            Err(EcdsaP384Error::InvalidTweakedKey)
        );
    }

    #[test]
    fn only_a_48_byte_secret_key_is_read() {
        assert_eq!(private_key_from_slice(&SECRET_KEY), Ok(&SECRET_KEY));
        for len in [0, 32, 47, 49, 64, 96] {
            assert_eq!(
                private_key_from_slice(&vec![7; len]),
                Err(EcdsaP384Error::InvalidSecretKeyLength(len)),
                "{len} bytes"
            );
        }
    }

    /// A secret key is a scalar between 1 and the order of the curve less 1.
    #[test]
    fn secret_key_that_is_zero_or_not_below_the_order_is_refused() {
        let order: [u8; ECDSA_P384_SECRET_KEY_LEN] = bytes(ORDER).try_into().expect("48 bytes");
        let mut below_the_order = order;
        below_the_order[ECDSA_P384_SECRET_KEY_LEN - 1] -= 1;
        let mut one = [0; ECDSA_P384_SECRET_KEY_LEN];
        one[ECDSA_P384_SECRET_KEY_LEN - 1] = 1;

        for secret_key in [[0; ECDSA_P384_SECRET_KEY_LEN], order, [0xff; ECDSA_P384_SECRET_KEY_LEN]]
        {
            assert!(matches!(
                EcdsaP384SecretKey::from_bytes(&secret_key),
                Err(EcdsaP384Error::InvalidSecretKey)
            ));
        }
        for secret_key in [one, below_the_order] {
            assert!(EcdsaP384SecretKey::from_bytes(&secret_key).is_ok());
        }
    }

    #[test]
    fn signature_with_the_upper_s_is_refused() {
        let (_, public_key) = key_pair();
        let upper = bytes(&format!("{OPENSSL_R}{OPENSSL_S}"));
        assert_eq!(public_key.verify(MESSAGE, &upper), Err(EcdsaP384Error::HighS));
        // It is the same signature in its other form: `p384` verifies it without the rule.
        let key = VerifyingKey::from_sec1_bytes(&public_key.to_bytes()).expect("decode the key");
        let signature = Signature::from_slice(&upper).expect("decode the signature");
        assert!(key.verify(MESSAGE, &signature).is_ok());
    }

    /// Signing is deterministic and always gives the lower `s`, whatever the message.
    #[test]
    fn signing_is_deterministic_and_gives_the_lower_s() {
        let (secret_key, public_key) = key_pair();
        assert_eq!(secret_key.sign(MESSAGE), secret_key.sign(MESSAGE));
        for message in 0u32..64 {
            let message = message.to_be_bytes();
            let signature = secret_key.sign(&message).expect("sign");
            assert_eq!(public_key.verify(&message, &signature), Ok(()), "message {message:?}");
        }
    }

    #[test]
    fn signature_over_another_message_or_by_another_key_does_not_verify() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        assert_eq!(
            public_key.verify(b"another message", &signature),
            Err(EcdsaP384Error::VerificationFailed)
        );

        let other_key = EcdsaP384SecretKey::from_bytes(&[8; ECDSA_P384_SECRET_KEY_LEN])
            .expect("read the key")
            .public_key();
        assert_eq!(other_key.verify(MESSAGE, &signature), Err(EcdsaP384Error::VerificationFailed));
    }

    #[test]
    fn wrong_lengths_are_errors() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        for len in [0, 1, 33, 48, 50, 97, 1952] {
            assert_eq!(
                EcdsaP384PublicKey::from_bytes(&vec![COMPRESSED_EVEN_Y; len]),
                Err(EcdsaP384Error::InvalidPublicKeyLength(len)),
                "{len} bytes"
            );
            assert_eq!(
                verify_data_signature(MESSAGE, &signature, &vec![COMPRESSED_EVEN_Y; len]),
                Err(EcdsaP384Error::InvalidPublicKeyLength(len)),
                "{len} bytes"
            );
        }
        // No signature, a signature a byte short or long, a recoverable signature of
        // secp256k1, and a DER encoded signature of this curve.
        for len in [0, 64, 65, 95, 97, 104, 3309] {
            assert_eq!(
                public_key.verify(MESSAGE, &vec![1; len]),
                Err(EcdsaP384Error::InvalidSignatureLength(len)),
                "{len} bytes"
            );
        }
    }

    /// A public key has one encoding, the compressed point. The uncompressed form is refused
    /// by its length, and the compact form of SEC 1, which is 49 bytes too, by its first byte.
    #[test]
    fn public_key_that_is_not_a_compressed_point_is_refused() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        let encoded = public_key.to_bytes();

        let uncompressed = VerifyingKey::from_sec1_bytes(&encoded)
            .expect("decode the key")
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        assert_eq!(
            EcdsaP384PublicKey::from_bytes(&uncompressed),
            Err(EcdsaP384Error::InvalidPublicKeyLength(97))
        );

        for first_byte in
            (0..=u8::MAX).filter(|byte| !matches!(*byte, COMPRESSED_EVEN_Y | COMPRESSED_ODD_Y))
        {
            let mut other_form = encoded;
            other_form[0] = first_byte;
            assert_eq!(
                EcdsaP384PublicKey::from_bytes(&other_form),
                Err(EcdsaP384Error::InvalidPublicKey),
                "first byte {first_byte:#04x}"
            );
        }

        // The point with the other y coordinate is a key, and not this one.
        let mut other_y = encoded;
        other_y[0] ^= 1;
        let other_y = EcdsaP384PublicKey::from_bytes(&other_y).expect("decode the other point");
        assert_eq!(other_y.verify(MESSAGE, &signature), Err(EcdsaP384Error::VerificationFailed));
    }

    /// About half of all x coordinates belong to no point of the curve, and a coordinate must
    /// be below the modulus of the field. Neither is a public key.
    #[test]
    fn public_key_that_is_not_a_point_of_the_curve_is_refused() {
        let mut not_a_field_element = [0xff; ECDSA_P384_PK_LEN];
        not_a_field_element[0] = COMPRESSED_EVEN_Y;
        assert_eq!(
            EcdsaP384PublicKey::from_bytes(&not_a_field_element),
            Err(EcdsaP384Error::InvalidPublicKey)
        );

        // Python's Euler criterion on `x^3 - 3x + b` puts these x coordinates on the curve.
        const ON_THE_CURVE: [u8; 7] = [2, 3, 10, 11, 12, 13, 15];
        for x in 1..=16 {
            let mut key = [0; ECDSA_P384_PK_LEN];
            key[0] = COMPRESSED_EVEN_Y;
            key[ECDSA_P384_PK_LEN - 1] = x;
            let decoded = EcdsaP384PublicKey::from_bytes(&key).map(|_| ());
            if ON_THE_CURVE.contains(&x) {
                assert_eq!(decoded, Ok(()), "x = {x}");
            } else {
                assert_eq!(decoded, Err(EcdsaP384Error::InvalidPublicKey), "x = {x}");
            }
        }
    }

    /// `r` and `s` are each between 1 and the order of the curve less 1.
    #[test]
    fn signature_whose_r_or_s_is_zero_or_not_below_the_order_is_malformed() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        let (r, s) = signature.split_at(ECDSA_P384_SIG_LEN / 2);
        let zero = [0; ECDSA_P384_SIG_LEN / 2];
        let order = bytes(ORDER);
        let above_the_order = [0xff; ECDSA_P384_SIG_LEN / 2];

        for (r, s, label) in [
            (&zero[..], s, "r is zero"),
            (r, &zero[..], "s is zero"),
            (&order[..], s, "r is the order"),
            (r, &order[..], "s is the order"),
            (&above_the_order[..], s, "r is above the order"),
            (r, &above_the_order[..], "s is above the order"),
        ] {
            assert_eq!(
                public_key.verify(MESSAGE, &[r, s].concat()),
                Err(EcdsaP384Error::MalformedSignature),
                "{label}"
            );
        }
    }

    #[test]
    fn signature_with_a_bit_changed_does_not_verify() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        for position in [0, 1, 47, 48, 49, 95] {
            for bit in [0x01, 0x80] {
                let mut altered = signature;
                altered[position] ^= bit;
                assert!(
                    public_key.verify(MESSAGE, &altered).is_err(),
                    "byte {position}, bit {bit:#04x}"
                );
            }
        }
    }

    /// Verification meets arbitrary bytes from the network. It answers each with an error and
    /// never panics.
    #[test]
    fn arbitrary_keys_and_signatures_are_refused_without_panicking() {
        let (secret_key, public_key) = key_pair();
        let signature = secret_key.sign(MESSAGE).expect("sign");
        for round in 0..64 {
            let mut arbitrary_key: [u8; ECDSA_P384_PK_LEN] = arbitrary_bytes(&[b'k', round]);
            arbitrary_key[0] = COMPRESSED_EVEN_Y | (arbitrary_key[0] & 1);
            let mut arbitrary_signature: [u8; ECDSA_P384_SIG_LEN] = arbitrary_bytes(&[b's', round]);
            // Below the order and in the lower half, so the signature is well formed.
            arbitrary_signature[0] &= 0x7f;
            arbitrary_signature[ECDSA_P384_SIG_LEN / 2] &= 0x7f;

            assert_eq!(
                public_key.verify(MESSAGE, &arbitrary_signature),
                Err(EcdsaP384Error::VerificationFailed)
            );
            assert!(verify_data_signature(MESSAGE, &signature, &arbitrary_key).is_err());
            assert!(verify_data_signature(MESSAGE, &arbitrary_signature, &arbitrary_key).is_err());
        }
        for filler in [0x00, 0xff] {
            assert!(verify_data_signature(
                MESSAGE,
                &[filler; ECDSA_P384_SIG_LEN],
                &[filler; ECDSA_P384_PK_LEN]
            )
            .is_err());
        }
    }
}
