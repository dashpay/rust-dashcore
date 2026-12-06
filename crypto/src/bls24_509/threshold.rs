//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! What anyone can compute from the public values of a threshold scheme: a signature from
//! signature shares, and a member's public key share from a verification vector.

use super::curve::Jacobian;
use super::field::Field;
use super::scalar::Scalar;
use super::{Bls24Error, G1Point, G2Point};

/// A member id: the 32 bytes of a hash as it is serialized. The number it stands for is
/// those bytes read big-endian.
pub type MemberId = [u8; 32];

/// Recovers the signature of a quorum from signature shares of its members, each given
/// with the member's id.
///
/// This is the value at zero of the polynomial of lowest degree through the shares at the
/// ids. Fewer shares than the threshold give a point that is no signature of the quorum:
/// verify the result against the quorum public key.
///
/// # Errors
///
/// Returns `EmptyInput` for no shares, `LengthMismatch` unless there is one id per share,
/// `PointAtInfinity` for a share that is the point at infinity, `IdZero` for the id zero
/// and `IdRepeated` for two shares of one id.
pub fn recover(shares: &[G1Point], ids: &[MemberId]) -> Result<G1Point, Bls24Error> {
    if shares.is_empty() {
        return Err(Bls24Error::EmptyInput);
    }
    if shares.len() != ids.len() {
        return Err(Bls24Error::LengthMismatch);
    }
    if shares.iter().any(G1Point::is_infinity) {
        return Err(Bls24Error::PointAtInfinity);
    }
    let xs: Vec<Scalar> = ids.iter().map(Scalar::from_id).collect();
    if xs.iter().any(Scalar::is_zero) {
        return Err(Bls24Error::IdZero);
    }

    // The share at `x_i` weighs `product of x_j / (x_j - x_i)` over the other ids `x_j`.
    let mut recovered = Jacobian::INFINITY;
    for (i, (share, x_i)) in shares.iter().zip(&xs).enumerate() {
        let mut numerator = Scalar::ONE;
        let mut denominator = Scalar::ONE;
        for (j, x_j) in xs.iter().enumerate() {
            if j == i {
                continue;
            }
            if x_j == x_i {
                return Err(Bls24Error::IdRepeated);
            }
            numerator = numerator * *x_j;
            denominator = denominator * (*x_j - *x_i);
        }
        let weight = numerator * denominator.invert();
        recovered = recovered.add(&Jacobian::from(share.0).mul_be_bytes(&weight.to_be_bytes()));
    }
    Ok(G1Point(recovered.to_affine()))
}

/// Returns the public key share of the member with this id: the polynomial whose
/// coefficients are the points of a verification vector, lowest first, at the id.
///
/// # Errors
///
/// Returns `EmptyInput` for no coefficients and `IdZero` for the id zero, at which the
/// polynomial is the quorum public key.
pub fn public_key_share(coefficients: &[G2Point], id: &MemberId) -> Result<G2Point, Bls24Error> {
    if *id == [0; 32] {
        return Err(Bls24Error::IdZero);
    }
    let (highest, lower) = coefficients.split_last().ok_or(Bls24Error::EmptyInput)?;
    let share = lower.iter().rev().fold(Jacobian::from(highest.0), |share, coefficient| {
        share.mul_be_bytes(id).add(&Jacobian::from(coefficient.0))
    });
    Ok(G2Point(share.to_affine()))
}
