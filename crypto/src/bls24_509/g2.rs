//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The group G2: the points of order `r` of the twist `y^2 = x^3 + 1 / v` over `Fp4`.
//!
//! A point `(x, y)` of the twist stands for the point `(x * w^2, y * w^3)` of the curve
//! over `Fp24`.

use super::curve::{Affine, Jacobian};
use super::encoding::{self, Flags, FLAG_MASK};
use super::field::{Field, SquareRoot};
use super::fp::{Fp, FP_LEN, MINUS_ONE_HALF};
use super::tower::{frobenius_w_powers, Fp4};
use super::Bls24Error;

/// Length of an encoded point of G2, which is what a public key is.
pub const G2_LEN: usize = 4 * FP_LEN;

/// `1 / v = (1 - u) * v / 2`
pub(super) const B: Fp4 =
    Fp4::from_coefficients([Fp::ZERO, Fp::ZERO, Fp::ONE_HALF, MINUS_ONE_HALF]);

const GENERATOR: Affine<Fp4> = Affine::new(
    Fp4::from_coefficients([
        Fp::from_be_words([
            0x0927879267500f31,
            0xe123685dfe565219,
            0x92d6d0eede96f7ef,
            0xa385466503c9ac6b,
            0xb88ba1fa43b53e8b,
            0x98e9e7834feb83e1,
            0x854ef3dc869fc9d4,
            0x1939ff7a1a3b90bb,
        ]),
        Fp::from_be_words([
            0x11382fdd19d128c8,
            0xc8c5cee368ef3897,
            0xd40035d21bc430b5,
            0x7262479dc3ea0627,
            0x7c7680ace462dc37,
            0x80e9140845d431e5,
            0x50106f15748785d7,
            0x796a1063cff2ca7f,
        ]),
        Fp::from_be_words([
            0x122dbc587bbf831b,
            0x166c137a1d87a5b3,
            0x236f3a14022bbf90,
            0xca7ed890d3fd516e,
            0x5b5196c7cbb4d77f,
            0x10ceb26e17a6c9b6,
            0xbb259bdb5dccf3a5,
            0xc4bd8cda65154e75,
        ]),
        Fp::from_be_words([
            0x0eff036115647bc9,
            0x3867f07af4b11802,
            0x1e1a6f14b1313357,
            0x1643b1066e152881,
            0x1644e97e22cc6b9d,
            0xa44b6bba7d573230,
            0xe4744d30aa22dd5c,
            0x826606f4770590b2,
        ]),
    ]),
    Fp4::from_coefficients([
        Fp::from_be_words([
            0x083eec575faaca96,
            0x314a20b6f0304968,
            0xddb92c3e2547797b,
            0x366a74c633c9d35b,
            0xc52ca825cb1f026e,
            0x5ea2f022db7d391c,
            0xf0eeebde10be091b,
            0xb957691d86fcf59c,
        ]),
        Fp::from_be_words([
            0x0e2d3654331c73f1,
            0x99d85b944aba1548,
            0x3c7af9777aa75eb7,
            0x1883281ccb50b06c,
            0x87cdb93717be7285,
            0x09dbc32319174799,
            0x6d4373e80c9a86e8,
            0x4bd094d3f07a6222,
        ]),
        Fp::from_be_words([
            0x02524e0f4325868a,
            0x6ddca6ad2bbab86d,
            0xe591215578610d03,
            0x4c30474ed2ef75c8,
            0xa24b6c1fa06796bf,
            0xf421ffbb99039ac0,
            0x07977b29c657836f,
            0xe0560a5377ffbf9f,
        ]),
        Fp::from_be_words([
            0x0ea98163611e0335,
            0x50f5221eecc454cb,
            0x6ad046bd547c25d4,
            0xb75ada44137c794b,
            0x8a9b2f2d908c573e,
            0xa3568fc3467c2896,
            0x0fab660e49df2973,
            0x63f3dca0c7e1d77b,
        ]),
    ]),
);

/// Returns where the coefficient `c_k` of an x-coordinate `(c0 + c1 * u) + (c2 + c3 * u) * v`
/// starts in an encoding: the highest coefficient comes first. The order of the coefficients
/// on the wire is decided here alone.
const fn coefficient_offset(k: usize) -> usize {
    (3 - k) * FP_LEN
}

/// Returns the image of a point of the twist under the map that is the power to `p` on the
/// curve over `Fp24`.
pub(super) fn frobenius(point: &Affine<Fp4>) -> Affine<Fp4> {
    if point.infinity {
        return Affine::INFINITY;
    }
    let w_powers = frobenius_w_powers();
    Affine::new(point.x.frobenius() * w_powers[2], point.y.frobenius() * w_powers[3])
}

/// Whether a point of the twist is in G2.
///
/// The map `m` of [`frobenius`] satisfies `m^2 - (x + 1) * m + p = 0` for the seed `x`. A
/// point it takes to `x` times itself is therefore taken to infinity by `p - x`, which is
/// `r` times the cofactor of G1. That cofactor is coprime to the order of the twist divided
/// by `r`, so the point has order `r`. On G2 the map is `p`, which is `x` modulo `r`.
pub(super) fn is_in_subgroup(point: &Affine<Fp4>) -> bool {
    if point.infinity {
        return true;
    }
    let seed_abs_multiple = Jacobian::from(*point).mul_seed_abs().to_affine();
    frobenius(point) == seed_abs_multiple.neg()
}

/// Reads a point of the twist, which need not be in G2.
pub(super) fn decode_on_curve(bytes: &[u8]) -> Result<Affine<Fp4>, Bls24Error> {
    let mut body: [u8; G2_LEN] =
        bytes.try_into().map_err(|_| Bls24Error::InvalidLength(bytes.len()))?;
    let larger_y = match encoding::read_flags(bytes)? {
        Flags::Infinity => return Ok(Affine::INFINITY),
        Flags::Point {
            larger_y,
        } => larger_y,
    };
    body[0] &= !FLAG_MASK;
    let mut coefficients = [Fp::ZERO; 4];
    for (k, coefficient) in coefficients.iter_mut().enumerate() {
        let offset = coefficient_offset(k);
        *coefficient = body
            .get(offset..offset + FP_LEN)
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(Fp::from_be_bytes)
            .ok_or(Bls24Error::CoordinateNotBelowModulus)?;
    }
    encoding::point_from_x(Fp4::from_coefficients(coefficients), B, larger_y)
}

pub(super) fn encode(point: &Affine<Fp4>) -> [u8; G2_LEN] {
    let mut bytes = [0; G2_LEN];
    for (k, coefficient) in point.x.coefficients().iter().enumerate() {
        let offset = coefficient_offset(k);
        bytes[offset..offset + FP_LEN].copy_from_slice(&coefficient.to_be_bytes());
    }
    bytes[0] |= encoding::flags_of(point);
    bytes
}

/// A point of G2 or the point at infinity. A public key is a point of G2.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct G2Point(pub(super) Affine<Fp4>);

impl G2Point {
    /// The point at infinity, which is the sum of no points.
    pub const INFINITY: Self = Self(Affine::INFINITY);

    /// Returns the generator of G2.
    pub fn generator() -> Self {
        Self(GENERATOR)
    }

    /// Decodes a point from its [`G2_LEN`] bytes.
    ///
    /// The x-coordinate is `(c0 + c1 * u) + (c2 + c3 * u) * v`, and the bytes are `c3` down
    /// to `c0`, each as 64 big-endian bytes. The three high bits of the first byte are the
    /// flags of [`G1Point::from_bytes`](super::G1Point::from_bytes). The larger
    /// y-coordinate is the one whose highest coefficient that is not zero is the larger.
    ///
    /// # Errors
    ///
    /// Returns the reason when the bytes are not the one encoding of the point at infinity
    /// or of a point of G2. The point at infinity decodes, and is no public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Bls24Error> {
        let point = decode_on_curve(bytes)?;
        if is_in_subgroup(&point) {
            Ok(Self(point))
        } else {
            Err(Bls24Error::NotInSubgroup)
        }
    }

    /// Returns the encoding that [`G2Point::from_bytes`] reads.
    pub fn to_bytes(&self) -> [u8; G2_LEN] {
        encode(&self.0)
    }

    /// Whether this is the point at infinity.
    pub fn is_infinity(&self) -> bool {
        self.0.infinity
    }

    /// Returns the negative of the point.
    pub fn neg(&self) -> Self {
        Self(self.0.neg())
    }

    /// Returns the point times a number, given as big-endian bytes of any length.
    ///
    /// The number is public: the time this takes depends on its bits. Never pass a secret
    /// key.
    pub fn mul_public(&self, scalar: &[u8]) -> Self {
        Self(Jacobian::from(self.0).mul_be_bytes(scalar).to_affine())
    }

    /// Returns the sum of the points, which is how public keys aggregate.
    pub fn sum<'a>(points: impl IntoIterator<Item = &'a Self>) -> Self {
        let sum = points
            .into_iter()
            .fold(Jacobian::INFINITY, |sum, point| sum.add(&Jacobian::from(point.0)));
        Self(sum.to_affine())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::LazyLock;

    use super::*;
    use crate::bls24_509::fp::MODULUS;
    use crate::bls24_509::natural::Natural;
    use crate::bls24_509::scalar::tests::order;
    use crate::bls24_509::tower::tests::sample_fp4;
    use crate::bls24_509::SEED_ABS;

    /// The number of points of the twist divided by `r`, from the seed alone.
    ///
    /// Each of the six twists of the curve over `Fp4` has `p^4 + 1 - c` points, with `c` one
    /// of `t`, `(t + 3f) / 2`, `(t - 3f) / 2` and their negatives, where `t` is the trace of
    /// the curve over `Fp4` and `t^2 - 4p^4 = -3f^2`. Only one of the six numbers is a
    /// multiple of `r`, as G2 needs, and takes a point of the twist to infinity.
    pub(in crate::bls24_509) static COFACTOR: LazyLock<Natural> = LazyLock::new(|| {
        let (p, one, two) = (Natural::from_words(&MODULUS), Natural::from(1), Natural::from(2));
        // The trace over `Fp` is `x + 1`. Over `Fp2` it is `(x + 1)^2 - 2p`, which is
        // negative, and over `Fp4` it is the square of that less `2p^2`.
        let trace_fp2_abs = &(&two * &p) - &Natural::from(SEED_ABS - 1).pow(2);
        let t = &trace_fp2_abs.pow(2) - &(&two * &p.pow(2));
        let three_f_squared = &(&Natural::from(4) * &p.pow(4)) - &t.pow(2);
        let f = three_f_squared.divided_exactly_by(&Natural::from(3)).sqrt_floor();
        assert_eq!(&Natural::from(3) * &f.pow(2), three_f_squared);

        let three_f = &Natural::from(3) * &f;
        let difference = if t >= three_f {
            &t - &three_f
        } else {
            &three_f - &t
        };
        let q = &p.pow(4) + &one;
        let sample = sample_twist_points(1)[0];
        let counts: Vec<Natural> = [
            t.clone(),
            (&t + &three_f).divided_exactly_by(&two),
            difference.divided_exactly_by(&two),
        ]
        .iter()
        .flat_map(|c| [&q - c, &q + c])
        .filter(|count| count % &order() == Natural::from(0))
        .filter(|count| mul(&sample, count) == Affine::INFINITY)
        .collect();
        assert_eq!(counts.len(), 1);
        counts[0].divided_exactly_by(&order())
    });

    fn mul(point: &Affine<Fp4>, scalar: &Natural) -> Affine<Fp4> {
        Jacobian::from(*point).mul_be_bytes(&scalar.to_be_bytes(256)).to_affine()
    }

    /// Returns points of the twist, which are outside G2 but by a chance of one in the
    /// cofactor.
    pub(in crate::bls24_509) fn sample_twist_points(count: usize) -> Vec<Affine<Fp4>> {
        // About half of all abscissas have a point.
        sample_fp4(64 * count)
            .into_iter()
            .filter_map(|x| encoding::point_from_x(x, B, false).ok())
            .take(count)
            .collect()
    }

    #[test]
    fn twist_constant_is_the_inverse_of_v() {
        assert_eq!(B.mul_by_v(), Fp4::ONE);
    }

    #[test]
    fn generator_is_a_point_of_the_group() {
        assert!(GENERATOR.is_on_curve(B));
        assert_eq!(mul(&GENERATOR, &order()), Affine::INFINITY);
        assert!(is_in_subgroup(&GENERATOR));
    }

    #[test]
    fn cofactor_is_coprime_to_what_the_subgroup_check_leaves() {
        // The check leaves points whose order divides (p - x) = r * (x - 1)^2 / 3. The twist
        // has `COFACTOR * r` points, and `COFACTOR` shares no factor with (x - 1)^2 / 3,
        // whose prime factors are those of x - 1.
        let seed_abs_plus_one = &Natural::from(SEED_ABS) + &Natural::from(1);
        let mut gcd = (COFACTOR.clone(), seed_abs_plus_one);
        while gcd.1 != Natural::from(0) {
            gcd = (gcd.1.clone(), &gcd.0 % &gcd.1);
        }
        assert_eq!(gcd.0, Natural::from(1));
        assert_ne!(&*COFACTOR % &order(), Natural::from(0));
    }

    #[test]
    fn frobenius_satisfies_its_equation_on_the_whole_twist() {
        // m^2 - (x + 1) * m + p = 0 for the negative seed x: m^2 + (|x| - 1) * m + p = 0
        let modulus = Natural::from_words(&MODULUS);
        for point in sample_twist_points(2) {
            assert!(frobenius(&point).is_on_curve(B));
            let sum = Jacobian::from(frobenius(&frobenius(&point)))
                .add(&Jacobian::from(frobenius(&point)).mul_u64(SEED_ABS - 1))
                .add(&Jacobian::from(mul(&point, &modulus)));
            assert!(sum.is_infinity());
        }
        assert_eq!(frobenius(&Affine::INFINITY), Affine::INFINITY);
    }

    #[test]
    fn subgroup_check_is_the_definition() {
        let (order, cofactor) = (order(), &*COFACTOR);
        for point in sample_twist_points(3) {
            assert!(point.is_on_curve(B));
            assert_eq!(mul(&mul(&point, cofactor), &order), Affine::INFINITY);

            assert_ne!(mul(&point, &order), Affine::INFINITY);
            assert!(!is_in_subgroup(&point));

            let in_cofactor = mul(&point, &order);
            assert!(!is_in_subgroup(&in_cofactor));

            let in_group = mul(&point, cofactor);
            assert!(!in_group.infinity);
            assert!(is_in_subgroup(&in_group));
            assert!(is_in_subgroup(&in_group.neg()));

            // A point of the group plus one outside it is outside it.
            let mixed = Jacobian::from(in_group).add(&Jacobian::from(in_cofactor)).to_affine();
            assert!(!is_in_subgroup(&mixed));
        }
        assert!(is_in_subgroup(&Affine::INFINITY));
    }
}
