//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The group G1: the points of order `r` of `y^2 = x^3 + 1` over the base field.

use super::curve::{Affine, Jacobian};
use super::encoding::{self, Flags, FLAG_MASK};
use super::field::Field;
use super::fp::{Fp, FP_LEN};
use super::Bls24Error;

/// Length of an encoded point of G1, which is what a signature is.
pub const G1_LEN: usize = FP_LEN;

pub(super) const B: Fp = Fp::ONE;

const GENERATOR: Affine<Fp> = Affine::new(
    Fp::from_be_words([
        0x118f08cec4c82dca,
        0xa9c240b50ec60aaf,
        0xf53da181abb24f4f,
        0x1bb96c09c696da1f,
        0xfb1794746cf9a058,
        0x2e5ed2ecb5689c3d,
        0x57a6140ee29d0996,
        0x19c455279c82e2d3,
    ]),
    Fp::from_be_words([
        0x086b48a4539e514d,
        0xbd0754cfe03ddd7a,
        0x76f9b894af4f84f5,
        0x23d34d14880e62b6,
        0x9e0bf48700be85cf,
        0x53e15ba009df292e,
        0x06f4512eb44eb6d3,
        0xc8be9388e23bed96,
    ]),
);

/// The cube root of unity for which `(BETA * x, y)` is `-x^4` times the point `(x, y)` of
/// G1, where `x` is the seed of the curve.
const BETA: Fp = Fp::from_be_words([
    0x0000000000000800,
    0x008fffbc8bfb95c1,
    0x0064573d512e7608,
    0xeb809f8837210349,
    0x069202fc5b46ce35,
    0xe046a9e458e94683,
    0xbc19e53f7c63f39d,
    0xedd94e1dd77d3808,
]);

/// Whether a point of the curve is in G1.
///
/// The map `(x, y) -> (BETA * x, y)` satisfies `m^2 + m + 1 = 0`, and `r` is
/// `(-x^4)^2 + (-x^4) + 1`. A point the map takes to `-x^4` times itself is therefore
/// taken to infinity by `r`, and every point of G1 is such a point.
pub(super) fn is_in_subgroup(point: &Affine<Fp>) -> bool {
    if point.infinity {
        return true;
    }
    let mut product = Jacobian::from(*point);
    for _ in 0..4 {
        product = product.mul_seed_abs();
    }
    product.to_affine() == Affine::new(BETA * point.x, -point.y)
}

/// Reads a point of the curve, which need not be in G1.
pub(super) fn decode_on_curve(bytes: &[u8]) -> Result<Affine<Fp>, Bls24Error> {
    let mut body: [u8; G1_LEN] =
        bytes.try_into().map_err(|_| Bls24Error::InvalidLength(bytes.len()))?;
    let larger_y = match encoding::read_flags(bytes)? {
        Flags::Infinity => return Ok(Affine::INFINITY),
        Flags::Point {
            larger_y,
        } => larger_y,
    };
    body[0] &= !FLAG_MASK;
    let x = Fp::from_be_bytes(&body).ok_or(Bls24Error::CoordinateNotBelowModulus)?;
    encoding::point_from_x(x, B, larger_y)
}

pub(super) fn encode(point: &Affine<Fp>) -> [u8; G1_LEN] {
    let mut bytes = point.x.to_be_bytes();
    bytes[0] |= encoding::flags_of(point);
    bytes
}

/// A point of G1 or the point at infinity. A signature is a point of G1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct G1Point(pub(super) Affine<Fp>);

impl G1Point {
    /// The point at infinity, which is the sum of no points.
    pub const INFINITY: Self = Self(Affine::INFINITY);

    /// Returns the generator of G1.
    pub fn generator() -> Self {
        Self(GENERATOR)
    }

    /// Decodes a point from its [`G1_LEN`] bytes.
    ///
    /// The x-coordinate is big-endian in the low 509 bits. Of the three high bits of the
    /// first byte, `0x80` is always set, `0x40` marks the point at infinity, whose other
    /// bits are all zero, and `0x20` is set when the y-coordinate is the larger of the two
    /// candidates.
    ///
    /// # Errors
    ///
    /// Returns the reason when the bytes are not the one encoding of the point at infinity
    /// or of a point of G1. The point at infinity decodes, and is no signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Bls24Error> {
        let point = decode_on_curve(bytes)?;
        if is_in_subgroup(&point) {
            Ok(Self(point))
        } else {
            Err(Bls24Error::NotInSubgroup)
        }
    }

    /// Returns the encoding that [`G1Point::from_bytes`] reads.
    pub fn to_bytes(&self) -> [u8; G1_LEN] {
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

    /// Returns the sum of the points, which is how signatures of one message aggregate.
    pub fn sum<'a>(points: impl IntoIterator<Item = &'a Self>) -> Self {
        let sum = points
            .into_iter()
            .fold(Jacobian::INFINITY, |sum, point| sum.add(&Jacobian::from(point.0)));
        Self(sum.to_affine())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls24_509::fp::tests::sample_elements;
    use crate::bls24_509::hash_to_curve::map_to_curve;
    use crate::bls24_509::natural::Natural;
    use crate::bls24_509::scalar::tests::order;
    use crate::bls24_509::SEED_ABS;

    /// The definition that [`is_in_subgroup`] is a shorter way to: the order takes the
    /// point to infinity.
    fn has_order_dividing_r(point: &Affine<Fp>) -> bool {
        Jacobian::from(*point).mul_be_bytes(&order().to_be_bytes(52)).is_infinity()
    }

    #[test]
    fn generator_is_a_point_of_the_group() {
        assert!(GENERATOR.is_on_curve(B));
        assert!(has_order_dividing_r(&GENERATOR));
        assert!(is_in_subgroup(&GENERATOR));
    }

    #[test]
    fn beta_is_a_cube_root_of_unity() {
        assert_ne!(BETA, Fp::ONE);
        assert_eq!(BETA * BETA * BETA, Fp::ONE);
    }

    #[test]
    fn cofactor_is_the_one_of_the_seed() {
        // The curve has h * r points with h = (x - 1)^2 / 3, which 1 - x clears.
        let one_more = &Natural::from(SEED_ABS) + &Natural::from(1);
        let cofactor = (&one_more * &one_more).divided_exactly_by(&Natural::from(3));
        let cofactor = cofactor.to_be_bytes(16);
        for u in sample_elements(4) {
            let point = Jacobian::from(map_to_curve(u));
            assert!(has_order_dividing_r(&point.mul_be_bytes(&cofactor).to_affine()));
            assert!(has_order_dividing_r(&point.mul_u64(SEED_ABS + 1).to_affine()));
        }
    }

    #[test]
    fn subgroup_check_is_the_definition() {
        let order_two = Affine::new(-Fp::ONE, Fp::ZERO);
        assert!(order_two.is_on_curve(B));
        assert!(Jacobian::from(order_two).double().is_infinity());
        assert!(!is_in_subgroup(&order_two));

        let mut outside = 0;
        for u in sample_elements(12) {
            let point = map_to_curve(u);
            let cleared = Jacobian::from(point).mul_u64(SEED_ABS + 1).to_affine();
            let order_in_cofactor =
                Jacobian::from(point).mul_be_bytes(&order().to_be_bytes(52)).to_affine();
            for point in [point, cleared, order_in_cofactor, point.neg()] {
                assert!(point.is_on_curve(B));
                assert_eq!(is_in_subgroup(&point), has_order_dividing_r(&point));
                outside += usize::from(!is_in_subgroup(&point));
            }
            assert!(is_in_subgroup(&cleared));
        }
        assert!(outside >= 30);
        assert!(is_in_subgroup(&Affine::INFINITY));
    }

    #[test]
    fn group_law_holds_outside_the_group_too() {
        let points: Vec<_> = sample_elements(3).into_iter().map(map_to_curve).collect();
        let [p, q, r] = [points[0], points[1], points[2]].map(Jacobian::from);
        assert_eq!(p.add(&q).add(&r).to_affine(), p.add(&q.add(&r)).to_affine());
        assert_eq!(p.add(&q).to_affine(), q.add(&p).to_affine());
        assert_eq!(p.add(&p).to_affine(), p.double().to_affine());
        assert_eq!(p.add(&Jacobian::from(points[0].neg())).to_affine(), Affine::INFINITY);
        assert_eq!(p.add(&Jacobian::INFINITY).to_affine(), points[0]);
        assert_eq!(Jacobian::INFINITY.add(&p).to_affine(), points[0]);
        assert!(Jacobian::<Fp>::INFINITY.double().is_infinity());
        assert_eq!(p.mul_u64(5).to_affine(), p.double().double().add(&p).to_affine());
        assert_eq!(p.mul_seed_abs().to_affine(), p.mul_u64(SEED_ABS).to_affine());
        assert!(Jacobian::<Fp>::INFINITY.mul_seed_abs().is_infinity());
        assert!(p.add(&q).to_affine().is_on_curve(B));
        // The same point in other coordinates
        let negative = Jacobian::from(points[0].neg());
        let scaled = p.double().add(&negative);
        assert_eq!(scaled.add(&p).to_affine(), p.double().to_affine());
        assert_eq!(scaled.add(&negative).to_affine(), Affine::INFINITY);
    }
}
