//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! ECDSA on the NIST P-384 curve (secp384r1) with SHA-384 (FIPS 186-5).
//!
//! A signature is over the SHA-384 of the message, the pairing FIPS 186-5 and every signer of
//! the curve use (`ecdsa-with-SHA384`). Nothing is added to the message and nothing is hashed
//! beforehand, so a hardware signer handed the message gives the same signature. Signing is
//! the deterministic variant of RFC 6979, so a private key and a message always give the same
//! signature and signing needs no random source.
//!
//! Each key and each signature has one encoding:
//!
//! - A public key is the 49 bytes of a compressed point (SEC 1): `0x02` or `0x03` and the 48
//!   byte x coordinate. An uncompressed point, a point in any other form and bytes that are
//!   not a point of the curve are refused. The point at infinity has no encoding of this size.
//!   The curve's cofactor is 1, so every point of the curve is a public key.
//! - A signature is the 96 bytes `r || s`, each 48 bytes big endian, with `r` and `s` between
//!   1 and the order of the curve less 1. `s` must be in the lower half of that range. For
//!   every signature `(r, s)` the pair `(r, n - s)` verifies as well, so without the rule
//!   anyone could turn a signature into a second one over the same message. Signing gives the
//!   lower `s`.
//!
//! The private key is the 48 byte big endian scalar, the form SEC 1 gives it.

use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::bigint::{NonZero, U384, U576};
use p384::elliptic_curve::scalar::IsHigh;
use p384::elliptic_curve::Curve;
use p384::NistP384;
use thiserror::Error as ThisError;
use zeroize::Zeroizing;

/// The size of an encoded P-384 public key: a compressed point.
pub const PUBLIC_KEY_SIZE: usize = 49;

/// The size of an encoded ECDSA P-384 signature: `r || s`.
pub const SIGNATURE_SIZE: usize = 96;

/// The size of a P-384 private key: the scalar.
pub const PRIVATE_KEY_SIZE: usize = 48;

/// The size of the random bits [`private_key_from_extra_random_bits`] reduces to a private key.
pub const EXTRA_RANDOM_BITS_SIZE: usize = 72;

/// The order of the curve less 1, the modulus of the reduction to a private key.
const ORDER_LESS_ONE: NonZero<U384> =
    NonZero::<U384>::new_unwrap(<NistP384 as Curve>::ORDER.as_ref().wrapping_sub(&U384::ONE));

/// The first byte of a compressed point whose y coordinate is even.
const COMPRESSED_EVEN_Y: u8 = 0x02;

/// The first byte of a compressed point whose y coordinate is odd.
const COMPRESSED_ODD_Y: u8 = 0x03;

/// Errors produced by ECDSA P-384 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum EcdsaP384Error {
    /// The public key does not have the size of a compressed point.
    #[error(
        "the public key is {0} bytes, a compressed P-384 public key is {PUBLIC_KEY_SIZE} bytes"
    )]
    InvalidPublicKeySize(usize),

    /// The public key has the right size and does not start with the byte of a compressed
    /// point, or its x coordinate is not that of a point of the curve.
    #[error("the public key is not a compressed point of the P-384 curve")]
    InvalidPublicKey,

    /// The signature does not have the size of an encoded signature.
    #[error("the signature is {0} bytes, an ECDSA P-384 signature is {SIGNATURE_SIZE} bytes")]
    InvalidSignatureSize(usize),

    /// The signature has the right size and `r` or `s` is zero or not below the order of the
    /// curve.
    #[error("the signature is not a well formed ECDSA P-384 signature")]
    MalformedSignature,

    /// `s` is in the upper half of its range. This is the second form of a signature, which
    /// is refused so that a signature has one encoding.
    #[error("the s value of the ECDSA P-384 signature is not in the lower half of its range")]
    HighS,

    /// The signature is well formed and is not one the key made over the message.
    #[error("the ECDSA P-384 signature does not verify")]
    VerifyFailed,

    /// The private key is zero or not below the order of the curve.
    #[error("the private key is not a P-384 scalar")]
    InvalidPrivateKey,

    /// Signing made no signature. This is not expected for any message.
    #[error("ECDSA P-384 signing failed")]
    SigningFailed,

    /// The private key does not have the size of a scalar.
    #[error("the private key is {0} bytes, a P-384 private key is {PRIVATE_KEY_SIZE} bytes")]
    InvalidPrivateKeySize(usize),
}

/// Returns `private_key` as the 48 bytes of a P-384 scalar, or an error if it has another
/// size. Whether the bytes are a valid scalar is checked by [`KeyPair::from_private_key`].
pub fn private_key_from_slice(
    private_key: &[u8],
) -> Result<&[u8; PRIVATE_KEY_SIZE], EcdsaP384Error> {
    private_key.try_into().map_err(|_| EcdsaP384Error::InvalidPrivateKeySize(private_key.len()))
}

/// Returns the private key `(c mod (n - 1)) + 1`, where `c` is `random_bits` read as a big
/// endian integer and `n` the order of the curve. This is the method of FIPS 186-5 appendix
/// A.2.1. Every input gives a valid private key, and the reduction runs in constant time.
///
/// FIPS 186-5 reads 448 bits. The 576 bits read here leave a bias below 2^-192.
pub fn private_key_from_extra_random_bits(
    random_bits: &[u8; EXTRA_RANDOM_BITS_SIZE],
) -> Zeroizing<[u8; PRIVATE_KEY_SIZE]> {
    let c = Zeroizing::new(U576::from_be_slice(random_bits));
    let d = Zeroizing::new(c.rem(&ORDER_LESS_ONE).wrapping_add(&U384::ONE));
    let encoded = Zeroizing::new(d.to_be_bytes());
    let mut private_key = Zeroizing::new([0; PRIVATE_KEY_SIZE]);
    private_key.copy_from_slice(&encoded);
    private_key
}

/// A P-384 key pair. Its private key is zeroized when it is dropped.
///
/// Making it is one multiplication on the curve, about what signing costs, so a caller that
/// needs both the public key and a signature makes the pair once and asks it for both.
pub struct KeyPair(SigningKey);

impl KeyPair {
    /// Returns the key pair of `private_key`, which must be between 1 and the order of the
    /// curve less 1.
    pub fn from_private_key(private_key: &[u8; PRIVATE_KEY_SIZE]) -> Result<Self, EcdsaP384Error> {
        SigningKey::from_slice(private_key)
            .map(KeyPair)
            .map_err(|_| EcdsaP384Error::InvalidPrivateKey)
    }

    /// Returns the encoded public key: the compressed point.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_sec1_point(true).as_bytes().to_vec()
    }

    /// Signs `data`, giving the signature with the lower `s`.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, EcdsaP384Error> {
        let signature: Signature =
            self.0.try_sign(data).map_err(|_| EcdsaP384Error::SigningFailed)?;
        Ok(signature.normalize_s().to_bytes().to_vec())
    }
}

/// Returns the encoded public key of `private_key`.
pub fn public_key_from_private_key(
    private_key: &[u8; PRIVATE_KEY_SIZE],
) -> Result<Vec<u8>, EcdsaP384Error> {
    Ok(KeyPair::from_private_key(private_key)?.public_key())
}

/// Signs `data` with `private_key`.
pub fn sign(data: &[u8], private_key: &[u8; PRIVATE_KEY_SIZE]) -> Result<Vec<u8>, EcdsaP384Error> {
    KeyPair::from_private_key(private_key)?.sign(data)
}

/// Decodes a public key: its size, that it is a compressed point, and that the point is on
/// the curve.
fn decode_public_key(public_key: &[u8]) -> Result<VerifyingKey, EcdsaP384Error> {
    if public_key.len() != PUBLIC_KEY_SIZE {
        return Err(EcdsaP384Error::InvalidPublicKeySize(public_key.len()));
    }
    // SEC 1 has a third form of this size, the compact one, which the decoder below would
    // read. Only the two compressed forms are a key here.
    if !matches!(public_key[0], COMPRESSED_EVEN_Y | COMPRESSED_ODD_Y) {
        return Err(EcdsaP384Error::InvalidPublicKey);
    }
    VerifyingKey::from_sec1_bytes(public_key).map_err(|_| EcdsaP384Error::InvalidPublicKey)
}

/// Checks that `public_key` is an encoded public key: 49 bytes that are a compressed point of
/// the curve.
pub fn validate_public_key(public_key: &[u8]) -> Result<(), EcdsaP384Error> {
    decode_public_key(public_key).map(|_| ())
}

/// Decodes a signature: its size, that `r` and `s` are in range, and that `s` is in the lower
/// half of its range.
fn decode_signature(signature: &[u8]) -> Result<Signature, EcdsaP384Error> {
    if signature.len() != SIGNATURE_SIZE {
        return Err(EcdsaP384Error::InvalidSignatureSize(signature.len()));
    }
    let signature =
        Signature::from_slice(signature).map_err(|_| EcdsaP384Error::MalformedSignature)?;
    if signature.s().is_high().into() {
        return Err(EcdsaP384Error::HighS);
    }
    Ok(signature)
}

/// Verifies that `signature` is over `data` and was made by the owner of `public_key`.
pub fn verify_data_signature(
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), EcdsaP384Error> {
    let public_key = decode_public_key(public_key)?;
    let signature = decode_signature(signature)?;
    public_key.verify(data, &signature).map_err(|_| EcdsaP384Error::VerifyFailed)
}

#[cfg(test)]
mod tests {
    use hex_conservative::DisplayHex;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    use super::*;

    const PRIVATE_KEY: [u8; PRIVATE_KEY_SIZE] = [7; PRIVATE_KEY_SIZE];

    /// The order of the curve, `n`.
    const ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                         581a0db248b0a77aecec196accc52973";

    /// The public key OpenSSL 4.1.0 gives for the private key `07..07`:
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

    fn public_key() -> Vec<u8> {
        public_key_from_private_key(&PRIVATE_KEY).expect("derive the public key")
    }

    /// The values are `(c mod (n - 1)) + 1` as Python computes it with its own integers.
    #[test]
    fn extra_random_bits_reduce_to_the_pinned_private_keys() {
        let order = bytes(ORDER);
        let order_less = |less: u8| {
            let mut c = [0; EXTRA_RANDOM_BITS_SIZE];
            c[EXTRA_RANDOM_BITS_SIZE - PRIVATE_KEY_SIZE..].copy_from_slice(&order);
            c[EXTRA_RANDOM_BITS_SIZE - 1] -= less;
            c
        };
        let largest = format!("{}72", &ORDER[..ORDER.len() - 2]);
        let one = format!("{:0>96}", "1");
        for (random_bits, private_key) in [
            ([0; EXTRA_RANDOM_BITS_SIZE], one.as_str()),
            (
                [0xff; EXTRA_RANDOM_BITS_SIZE],
                "389cb27e0bc8d220a7e5f24db74f58851313e695333ad68e\
                 000000000000000000000000000000000000000000000000",
            ),
            (
                [7; EXTRA_RANDOM_BITS_SIZE],
                "0894ddbf318401c0a53c8626464974e0840994e2f75df9d7\
                 b82be3018f3cbf001b843a9a7a774be03cb72bddc962c6ea",
            ),
            (order_less(2), largest.as_str()),
            (order_less(1), one.as_str()),
            (order_less(0), &format!("{:0>96}", "2")),
        ] {
            let derived = private_key_from_extra_random_bits(&random_bits);
            assert_eq!(derived.to_lower_hex_string(), private_key);
            assert!(KeyPair::from_private_key(&derived).is_ok());
        }
    }

    #[test]
    fn only_a_48_byte_private_key_is_read() {
        assert_eq!(private_key_from_slice(&PRIVATE_KEY), Ok(&PRIVATE_KEY));
        for size in [0, 32, 47, 49, 64, 96] {
            assert_eq!(
                private_key_from_slice(&vec![7; size]),
                Err(EcdsaP384Error::InvalidPrivateKeySize(size)),
                "{size} bytes"
            );
        }
    }

    /// A private key is a scalar between 1 and the order of the curve less 1.
    #[test]
    fn private_key_that_is_zero_or_not_below_the_order_is_refused() {
        let order: [u8; PRIVATE_KEY_SIZE] = bytes(ORDER).try_into().expect("48 bytes");
        let mut below_the_order = order;
        below_the_order[PRIVATE_KEY_SIZE - 1] -= 1;
        let mut one = [0; PRIVATE_KEY_SIZE];
        one[PRIVATE_KEY_SIZE - 1] = 1;

        for private_key in [[0; PRIVATE_KEY_SIZE], order, [0xff; PRIVATE_KEY_SIZE]] {
            assert!(matches!(
                KeyPair::from_private_key(&private_key),
                Err(EcdsaP384Error::InvalidPrivateKey)
            ));
            assert_eq!(sign(b"message", &private_key), Err(EcdsaP384Error::InvalidPrivateKey));
        }
        for private_key in [one, below_the_order] {
            assert_eq!(
                public_key_from_private_key(&private_key).expect("derive the public key").len(),
                PUBLIC_KEY_SIZE
            );
        }
    }

    /// Pins the public key and the signature to the values OpenSSL 4.1.0 gives. OpenSSL gives
    /// the signature with the upper `s` here, and signing gives the same `r` with the lower
    /// `s`.
    #[test]
    fn private_key_gives_the_public_key_and_signature_openssl_gives() {
        assert_eq!(public_key().to_lower_hex_string(), PUBLIC_KEY);

        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        assert_eq!(signature.len(), SIGNATURE_SIZE);
        assert_eq!(signature.to_lower_hex_string(), format!("{OPENSSL_R}{LOW_S}"));
        assert_eq!(verify_data_signature(b"message", &signature, &public_key()), Ok(()));
    }

    /// For every signature `(r, s)` the pair `(r, n - s)` satisfies the ECDSA equation too.
    /// Only the one with the lower `s` is a signature here.
    #[test]
    fn signature_with_the_upper_s_is_refused() {
        let upper = bytes(&format!("{OPENSSL_R}{OPENSSL_S}"));
        assert_eq!(
            verify_data_signature(b"message", &upper, &public_key()),
            Err(EcdsaP384Error::HighS)
        );
        // It is the same signature in its other form: `p384` verifies it without the rule.
        let key = VerifyingKey::from_sec1_bytes(&public_key()).expect("decode the key");
        let signature = Signature::from_slice(&upper).expect("decode the signature");
        assert!(key.verify(b"message", &signature).is_ok());
    }

    /// Signing is deterministic and always gives the lower `s`, whatever the message. A key
    /// pair made once gives what the functions that take a private key give.
    #[test]
    fn signing_is_deterministic_and_gives_the_lower_s() {
        let key_pair = KeyPair::from_private_key(&PRIVATE_KEY).expect("make the key pair");
        assert_eq!(key_pair.public_key(), public_key());
        assert_eq!(key_pair.sign(b"message"), sign(b"message", &PRIVATE_KEY));
        assert_eq!(sign(b"message", &PRIVATE_KEY), sign(b"message", &PRIVATE_KEY));

        for message in 0u32..64 {
            let message = message.to_be_bytes();
            let signature = key_pair.sign(&message).expect("sign");
            assert_eq!(
                verify_data_signature(&message, &signature, &key_pair.public_key()),
                Ok(()),
                "message {message:?}"
            );
        }
    }

    #[test]
    fn signature_over_another_message_or_by_another_key_does_not_verify() {
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        assert_eq!(
            verify_data_signature(b"another message", &signature, &public_key()),
            Err(EcdsaP384Error::VerifyFailed)
        );

        let other_public_key =
            public_key_from_private_key(&[8; PRIVATE_KEY_SIZE]).expect("derive the public key");
        assert_eq!(
            verify_data_signature(b"message", &signature, &other_public_key),
            Err(EcdsaP384Error::VerifyFailed)
        );
    }

    #[test]
    fn wrong_sizes_are_errors() {
        let public_key = public_key();
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        for size in [0, 1, 33, 48, 50, 97, 1952] {
            assert_eq!(
                verify_data_signature(b"message", &signature, &vec![0x02; size]),
                Err(EcdsaP384Error::InvalidPublicKeySize(size)),
                "{size} bytes"
            );
            assert_eq!(
                validate_public_key(&vec![0x02; size]),
                Err(EcdsaP384Error::InvalidPublicKeySize(size)),
                "{size} bytes"
            );
        }
        // No signature, a signature a byte short or long, a recoverable signature of
        // secp256k1, and a DER encoded signature of this curve.
        for size in [0, 64, 65, 95, 97, 104, 3309] {
            assert_eq!(
                verify_data_signature(b"message", &vec![0x01; size], &public_key),
                Err(EcdsaP384Error::InvalidSignatureSize(size)),
                "{size} bytes"
            );
        }
    }

    /// A public key has one encoding, the compressed point. The uncompressed form is refused
    /// by its size, and the compact form of SEC 1, which is 49 bytes too, by its first byte.
    #[test]
    fn public_key_that_is_not_a_compressed_point_is_refused() {
        let public_key = public_key();
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");

        let uncompressed = VerifyingKey::from_sec1_bytes(&public_key)
            .expect("decode the key")
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        assert_eq!(uncompressed.len(), 97);
        assert_eq!(
            verify_data_signature(b"message", &signature, &uncompressed),
            Err(EcdsaP384Error::InvalidPublicKeySize(97))
        );

        for first_byte in [0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff] {
            let mut other_form = public_key.clone();
            other_form[0] = first_byte;
            assert_eq!(
                verify_data_signature(b"message", &signature, &other_form),
                Err(EcdsaP384Error::InvalidPublicKey),
                "first byte {first_byte:#04x}"
            );
            assert_eq!(
                validate_public_key(&other_form),
                Err(EcdsaP384Error::InvalidPublicKey),
                "first byte {first_byte:#04x}"
            );
        }

        // The point with the other y coordinate is a key, and not this one.
        let mut other_y = public_key.clone();
        other_y[0] ^= 1;
        assert_eq!(validate_public_key(&other_y), Ok(()));
        assert_eq!(
            verify_data_signature(b"message", &signature, &other_y),
            Err(EcdsaP384Error::VerifyFailed)
        );
    }

    /// About half of all x coordinates belong to no point of the curve, and a coordinate must
    /// be below the modulus of the field. Neither is a public key.
    #[test]
    fn public_key_that_is_not_a_point_of_the_curve_is_refused() {
        assert_eq!(validate_public_key(&public_key()), Ok(()));

        let mut not_a_field_element = [0xff; PUBLIC_KEY_SIZE];
        not_a_field_element[0] = COMPRESSED_EVEN_Y;
        assert_eq!(
            validate_public_key(&not_a_field_element),
            Err(EcdsaP384Error::InvalidPublicKey)
        );

        // Of the x coordinates 1 to 16, some are on the curve and some are not.
        let mut on_the_curve = 0;
        let mut off_the_curve = 0;
        for x in 1..=16 {
            let mut key = [0; PUBLIC_KEY_SIZE];
            key[0] = COMPRESSED_EVEN_Y;
            key[PUBLIC_KEY_SIZE - 1] = x;
            match validate_public_key(&key) {
                Ok(()) => on_the_curve += 1,
                Err(EcdsaP384Error::InvalidPublicKey) => off_the_curve += 1,
                Err(other) => panic!("unexpected error {other:?}"),
            }
        }
        assert!(on_the_curve > 0 && off_the_curve > 0);
    }

    /// `r` and `s` are each between 1 and the order of the curve less 1.
    #[test]
    fn signature_whose_r_or_s_is_zero_or_not_below_the_order_is_malformed() {
        let public_key = public_key();
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        let (r, s) = signature.split_at(SIGNATURE_SIZE / 2);
        let zero = [0; SIGNATURE_SIZE / 2];
        let order = bytes(ORDER);
        let above_the_order = [0xff; SIGNATURE_SIZE / 2];

        for (r, s, label) in [
            (&zero[..], s, "r is zero"),
            (r, &zero[..], "s is zero"),
            (&order[..], s, "r is the order"),
            (r, &order[..], "s is the order"),
            (&above_the_order[..], s, "r is above the order"),
            (r, &above_the_order[..], "s is above the order"),
        ] {
            assert_eq!(
                verify_data_signature(b"message", &[r, s].concat(), &public_key),
                Err(EcdsaP384Error::MalformedSignature),
                "{label}"
            );
        }
    }

    #[test]
    fn signature_with_any_bit_changed_does_not_verify() {
        let public_key = public_key();
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        for position in [0, 1, 47, 48, 49, 95] {
            for bit in [0x01, 0x80] {
                let mut altered = signature.clone();
                altered[position] ^= bit;
                assert!(
                    verify_data_signature(b"message", &altered, &public_key).is_err(),
                    "byte {position}, bit {bit:#04x}"
                );
            }
        }
    }

    /// Verification meets arbitrary bytes from the network. It answers each with an error and
    /// never panics.
    #[test]
    fn arbitrary_keys_and_signatures_are_refused_without_panicking() {
        let mut rng = StdRng::seed_from_u64(384);
        let public_key = public_key();
        let signature = sign(b"message", &PRIVATE_KEY).expect("sign");
        for _ in 0..64 {
            let mut arbitrary_key = [0; PUBLIC_KEY_SIZE];
            rng.fill(&mut arbitrary_key[..]);
            arbitrary_key[0] = COMPRESSED_EVEN_Y | (arbitrary_key[0] & 1);
            let mut arbitrary_signature = [0; SIGNATURE_SIZE];
            rng.fill(&mut arbitrary_signature[..]);
            // Below the order and in the lower half, so the signature is well formed.
            arbitrary_signature[0] &= 0x7f;
            arbitrary_signature[SIGNATURE_SIZE / 2] &= 0x7f;

            assert_eq!(
                verify_data_signature(b"message", &arbitrary_signature, &public_key),
                Err(EcdsaP384Error::VerifyFailed)
            );
            assert!(verify_data_signature(b"message", &signature, &arbitrary_key).is_err());
            assert!(
                verify_data_signature(b"message", &arbitrary_signature, &arbitrary_key).is_err()
            );
        }
        for filler in [0x00, 0xff] {
            assert!(verify_data_signature(
                b"message",
                &[filler; SIGNATURE_SIZE],
                &[filler; PUBLIC_KEY_SIZE]
            )
            .is_err());
        }
    }
}
