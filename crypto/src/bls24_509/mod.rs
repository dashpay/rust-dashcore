//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Verification of BLS signatures on the pairing curve BLS24-509.
//!
//! **Experimental, verification only, not audited.** Nothing here runs in constant time:
//! every input is public data. There is no secret key type and no signing function, and
//! the arithmetic must not be used to build one.
//!
//! The curve is the one with the seed `x = -2^51 - 2^28 + 2^11 - 1`, a different curve
//! than the one sometimes called BLS24-509-SNARK. Its group order `r = x^8 - x^4 + 1` has
//! 409 bits and its base field prime `p = (x - 1)^2 * r / 3 + x` has 509 bits. A
//! signature is a point of G1, the group of order `r` of `y^2 = x^3 + 1` over the base
//! field, in [`G1_LEN`] bytes. A public key is a point of G2, the group of order `r` of a
//! twist of that curve over the quartic extension of the base field, in [`G2_LEN`] bytes.
//! No standard fixes generators for this curve: [`G1Point::generator`] and
//! [`G2Point::generator`] are those of the `B24_P509` parameters of RELIC 0.8.0.
//!
//! A message is mapped to G1 by `hash_to_curve` of RFC 9380, with `expand_message_xmd`
//! over SHA-384 and the Shallue-van de Woestijne map, under [`SIG_DST`] for a signature and
//! [`POP_DST`] for a proof of possession.

use thiserror::Error as ThisError;

pub use self::g1::{G1Point, G1_LEN};
pub use self::g2::{G2Point, G2_LEN};
pub use self::threshold::{public_key_share, recover, MemberId};

mod curve;
mod encoding;
mod field;
mod fp;
mod g1;
mod g2;
mod hash_to_curve;
mod limbs;
#[cfg(test)]
mod natural;
mod pairing;
mod scalar;
#[cfg(test)]
mod suite;
#[cfg(test)]
mod tests;
mod threshold;
mod tower;

/// The curve's seed is the negative of this number.
const SEED_ABS: u64 = 0x0008_0000_0fff_f801;

/// The highest bit of [`SEED_ABS`].
const SEED_TOP_BIT: u32 = 51;

/// A digit of the signed binary form of [`SEED_ABS`] that is not zero.
#[derive(Clone, Copy)]
enum SeedDigit {
    One,
    MinusOne,
}

/// The digits of `SEED_ABS = 2^51 + 2^28 - 2^11 + 1` below the highest, each with its bit.
const SEED_LOWER_DIGITS: [(u32, SeedDigit); 3] =
    [(28, SeedDigit::One), (11, SeedDigit::MinusOne), (0, SeedDigit::One)];

const _: () = assert!(SEED_ABS == (1 << 51) + (1 << 28) - (1 << 11) + 1);

/// Returns the signed binary digit of [`SEED_ABS`] at a bit below the highest, or `None`
/// where the digit is zero.
fn seed_digit(bit: u32) -> Option<SeedDigit> {
    SEED_LOWER_DIGITS.iter().find(|(position, _)| *position == bit).map(|(_, digit)| *digit)
}

/// Domain separation tag of the message mapping of a signature.
pub const SIG_DST: &[u8] = b"BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_NUL_";

/// Domain separation tag of the message mapping of a proof of possession.
pub const POP_DST: &[u8] = b"BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";

/// Errors produced by BLS24-509 operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ThisError)]
pub enum Bls24Error {
    /// The bytes do not have the length of an encoded point.
    #[error("invalid BLS24-509 point length {0}")]
    InvalidLength(usize),

    /// The bit that marks a compressed point is clear. Bytes that are all zero fail here.
    #[error("the compression bit of the BLS24-509 point is clear")]
    NotCompressed,

    /// The point at infinity is encoded with the bit of the larger y-coordinate.
    #[error("the BLS24-509 point at infinity has the sign bit set")]
    InfinityWithSign,

    /// The point at infinity is encoded with a bit of an x-coordinate.
    #[error("the BLS24-509 point at infinity has a coordinate bit set")]
    InfinityNotZero,

    /// A coordinate is not below the base field prime.
    #[error("a coordinate of the BLS24-509 point is not below the field prime")]
    CoordinateNotBelowModulus,

    /// No point of the curve has the x-coordinate.
    #[error("no BLS24-509 point has this x-coordinate")]
    NotOnCurve,

    /// The point is on the curve and outside the group of order `r`.
    #[error("the BLS24-509 point is outside the group of prime order")]
    NotInSubgroup,

    /// A public key, a sum of public keys, a signature, a signature share or a proof is the
    /// point at infinity.
    #[error("the BLS24-509 key or signature is the point at infinity")]
    PointAtInfinity,

    /// There is nothing to verify, recover from or evaluate.
    #[error("no BLS24-509 input")]
    EmptyInput,

    /// Two lists that pair up have different lengths.
    #[error("BLS24-509 inputs of different lengths")]
    LengthMismatch,

    /// A message occurs twice in an aggregate over distinct messages.
    #[error("a message is repeated in the BLS24-509 aggregate")]
    MessageRepeated,

    /// A member id is zero.
    #[error("a BLS24-509 member id is zero")]
    IdZero,

    /// Two shares have the same member id.
    #[error("a BLS24-509 member id is repeated")]
    IdRepeated,

    /// The signature or proof is not one the key made.
    #[error("BLS24-509 verification failed")]
    VerificationFailed,
}

/// Whether `e(signature, g2) == product of e(hashed_i, key_i)` for the generator `g2`.
fn check(
    signature: &G1Point,
    hashed: impl IntoIterator<Item = (curve::Affine<fp::Fp>, G2Point)>,
) -> Result<(), Bls24Error> {
    let mut pairs = Vec::from([(signature.0, G2Point::generator().0.neg())]);
    pairs.extend(hashed.into_iter().map(|(hashed, key)| (hashed, key.0)));
    if pairing::pairing_product_is_one(&pairs) {
        Ok(())
    } else {
        Err(Bls24Error::VerificationFailed)
    }
}

/// Verifies `signature` over a 32-byte message hash under `public_key`.
///
/// The hash is given as it is serialized, which is the reverse of the hex string that
/// Dash Core's RPC shows for it. A signature recovered from the shares of a quorum's
/// members verifies under the quorum public key like any other.
///
/// # Errors
///
/// Returns `PointAtInfinity` when the key or the signature is the point at infinity, and
/// `VerificationFailed` when the signature is not one the key made over the hash.
pub fn verify(
    public_key: &G2Point,
    hash: &[u8; 32],
    signature: &G1Point,
) -> Result<(), Bls24Error> {
    verify_aggregated(&[*public_key], &[*hash], signature)
}

/// Verifies that `signature` is the sum of signatures of the `hashes`, the one at each
/// position made by the public key at that position.
///
/// The hashes are distinct: the sum says nothing about who signed what when two signers
/// sign one message. Keys that sign one message go through [`verify_same_message`].
///
/// # Errors
///
/// Returns `EmptyInput` for no keys, `LengthMismatch` unless there is one hash per key,
/// `MessageRepeated` when a hash occurs twice, `PointAtInfinity` when a key or the
/// signature is the point at infinity, and `VerificationFailed` otherwise.
pub fn verify_aggregated(
    public_keys: &[G2Point],
    hashes: &[[u8; 32]],
    signature: &G1Point,
) -> Result<(), Bls24Error> {
    if public_keys.is_empty() {
        return Err(Bls24Error::EmptyInput);
    }
    if public_keys.len() != hashes.len() {
        return Err(Bls24Error::LengthMismatch);
    }
    let mut sorted: Vec<&[u8; 32]> = hashes.iter().collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Bls24Error::MessageRepeated);
    }
    if signature.is_infinity() || public_keys.iter().any(G2Point::is_infinity) {
        return Err(Bls24Error::PointAtInfinity);
    }
    check(
        signature,
        hashes
            .iter()
            .zip(public_keys)
            .map(|(hash, key)| (hash_to_curve::hash_to_g1(hash, SIG_DST), *key)),
    )
}

/// Verifies that `signature` is the sum of signatures of one message hash, one by each of
/// the `public_keys`: the signature verifies under the sum of the keys.
///
/// This says that every key signed only where every key is known to have a proof of
/// possession ([`verify_possession`]). Without one, a key can be chosen to cancel others.
/// A key given twice counts twice.
///
/// # Errors
///
/// Returns `EmptyInput` for no keys, `PointAtInfinity` when the signature, a key or the
/// sum of the keys is the point at infinity, and `VerificationFailed` otherwise.
pub fn verify_same_message(
    public_keys: &[G2Point],
    hash: &[u8; 32],
    signature: &G1Point,
) -> Result<(), Bls24Error> {
    if public_keys.is_empty() {
        return Err(Bls24Error::EmptyInput);
    }
    if public_keys.iter().any(G2Point::is_infinity) {
        return Err(Bls24Error::PointAtInfinity);
    }
    verify(&G2Point::sum(public_keys), hash, signature)
}

/// Verifies a proof of possession of the secret key of `public_key`: a signature, under
/// [`POP_DST`], of the 32-byte message `m_pop`.
///
/// `m_pop` names the key and what it is registered for, so that a proof serves no other key
/// and no other registration. Building it is the caller's: this checks only the signature.
///
/// # Errors
///
/// Returns `PointAtInfinity` when the key or the proof is the point at infinity, and
/// `VerificationFailed` when the proof is not the key's signature of `m_pop`.
pub fn verify_possession(
    public_key: &G2Point,
    proof: &G1Point,
    m_pop: &[u8; 32],
) -> Result<(), Bls24Error> {
    if public_key.is_infinity() || proof.is_infinity() {
        return Err(Bls24Error::PointAtInfinity);
    }
    check(proof, [(hash_to_curve::hash_to_g1(m_pop, POP_DST), *public_key)])
}
