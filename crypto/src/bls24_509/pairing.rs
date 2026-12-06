//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The ate pairing of BLS24-509, as far as verification needs it: whether a product of
//! pairings is one.

use super::curve::Affine;
use super::field::{Field, SquareRoot};
use super::fp::Fp;
use super::tower::{Fp24, Fp4};
use super::{g2, seed_digit, SeedDigit, SEED_TOP_BIT};

/// A line through points of the twist, as its coefficients of `w^0`, `w^1` and `w^3` once
/// the point of G1 is put in. Lines are scaled by factors in `Fp4`, which the final
/// exponentiation takes to one.
struct Line {
    for_y: Fp4,
    for_x: Fp4,
    constant: Fp4,
}

/// A point `(x / z, y / z)` of the twist.
struct Homogeneous {
    x: Fp4,
    y: Fp4,
    z: Fp4,
}

impl Homogeneous {
    /// Doubles the point and returns the tangent at it.
    fn double(&mut self) -> Line {
        let a = (self.x * self.y).mul_by_fp(Fp::ONE_HALF);
        let b = self.y.square();
        let c = self.z.square();
        let e = g2::B * (c.double() + c);
        let f = e.double() + e;
        let g = (b + f).mul_by_fp(Fp::ONE_HALF);
        let h = (self.y + self.z).square() - (b + c);
        let i = e - b;
        let j = self.x.square();
        let e_squared = e.square();
        self.x = a * (b - f);
        self.y = g.square() - (e_squared.double() + e_squared);
        self.z = b * h;
        Line {
            for_y: -h,
            for_x: j.double() + j,
            constant: i,
        }
    }

    /// Adds `q`, which is neither this point nor its negative, and returns the line through
    /// the two.
    fn add(&mut self, q: &Affine<Fp4>) -> Line {
        let theta = self.y - q.y * self.z;
        let lambda = self.x - q.x * self.z;
        let c = theta.square();
        let d = lambda.square();
        let e = lambda * d;
        let f = self.z * c;
        let g = self.x * d;
        let h = e + f - g.double();
        self.x = lambda * h;
        self.y = theta * (g - h) - e * self.y;
        self.z = self.z * e;
        Line {
            for_y: lambda,
            for_x: -theta,
            constant: theta * q.x - lambda * q.y,
        }
    }
}

struct Pair {
    g1: Affine<Fp>,
    g2: Affine<Fp4>,
    g2_negative: Affine<Fp4>,
    running: Homogeneous,
}

fn mul_by_line_at(f: Fp24, line: &Line, point: &Affine<Fp>) -> Fp24 {
    f.mul_by_line(line.for_y.mul_by_fp(point.y), line.for_x.mul_by_fp(point.x), line.constant)
}

/// Returns the product of the Miller functions of length `SEED_ABS` of the pairs, each a
/// point of G1 and a point of G2. A pair with a point at infinity counts as one.
///
/// The seed is negative, so this is the inverse of what the pairing raises to its final
/// power, and one exactly when that is. The points of G2 have order `r`, so no step doubles
/// a point of order 2 or adds a point to itself or to its negative.
pub(super) fn miller_loop(pairs: &[(Affine<Fp>, Affine<Fp4>)]) -> Fp24 {
    let mut pairs: Vec<Pair> = pairs
        .iter()
        .filter(|(g1, g2)| !g1.infinity && !g2.infinity)
        .map(|(g1, g2)| Pair {
            g1: *g1,
            g2: *g2,
            g2_negative: g2.neg(),
            running: Homogeneous {
                x: g2.x,
                y: g2.y,
                z: Fp4::ONE,
            },
        })
        .collect();

    let mut f = Fp24::ONE;
    for bit in (0..SEED_TOP_BIT).rev() {
        f = f.square();
        for pair in &mut pairs {
            let line = pair.running.double();
            f = mul_by_line_at(f, &line, &pair.g1);
        }
        if let Some(digit) = seed_digit(bit) {
            for pair in &mut pairs {
                let addend = match digit {
                    SeedDigit::One => pair.g2,
                    SeedDigit::MinusOne => pair.g2_negative,
                };
                let line = pair.running.add(&addend);
                f = mul_by_line_at(f, &line, &pair.g1);
            }
        }
    }
    f
}

/// Returns the power to `p^k`.
fn frobenius(f: Fp24, k: u32) -> Fp24 {
    (0..k).fold(f, |f, _| f.frobenius())
}

/// Returns the power to the seed, for `f` in the cyclotomic subgroup.
fn pow_seed(f: Fp24) -> Fp24 {
    let inverse = f.conjugate();
    let mut power = f;
    for bit in (0..SEED_TOP_BIT).rev() {
        power = power.cyclotomic_square();
        match seed_digit(bit) {
            Some(SeedDigit::One) => power = power * f,
            Some(SeedDigit::MinusOne) => power = power * inverse,
            None => {}
        }
    }
    // The seed is negative.
    power.conjugate()
}

/// Returns `f` to the power `3 * (p^24 - 1) / r`, which is one exactly when the pairing is.
///
/// The exponent is `(p^12 - 1) * (p^4 + 1)` times `3 * (p^8 - p^4 + 1) / r`, and the latter
/// is `(x - 1)^2 * (x + p) * (x^2 + p^2) * (x^4 + p^4 - 1) + 3` for the seed `x`.
pub(super) fn final_exponentiation(f: Fp24) -> Fp24 {
    // After these two lines `f` is in the cyclotomic subgroup, where the inverse is the
    // conjugate.
    let f = f.conjugate() * f.invert();
    let f = frobenius(f, 4) * f;

    let a = pow_seed(f) * f.conjugate();
    let b = pow_seed(a) * a.conjugate();
    let c = pow_seed(b) * b.frobenius();
    let d = pow_seed(pow_seed(c)) * frobenius(c, 2);
    let e = pow_seed(pow_seed(pow_seed(pow_seed(d)))) * frobenius(d, 4) * d.conjugate();
    e * f.square() * f
}

/// Whether the product of the pairings of the pairs is one.
pub(super) fn pairing_product_is_one(pairs: &[(Affine<Fp>, Affine<Fp4>)]) -> bool {
    final_exponentiation(miller_loop(pairs)) == Fp24::ONE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls24_509::curve::Jacobian;
    use crate::bls24_509::fp::MODULUS;
    use crate::bls24_509::g2::tests::sample_twist_points;
    use crate::bls24_509::natural::Natural;
    use crate::bls24_509::scalar::tests::order;
    use crate::bls24_509::tower::tests::sample_fp24;
    use crate::bls24_509::{G1Point, G2Point, SEED_ABS};

    fn pairing(g1: &Affine<Fp>, g2: &Affine<Fp4>) -> Fp24 {
        final_exponentiation(miller_loop(&[(*g1, *g2)]))
    }

    fn mul<F: Field>(point: &Affine<F>, scalar: u64) -> Affine<F> {
        Jacobian::from(*point).mul_u64(scalar).to_affine()
    }

    /// `3 * (p^8 - p^4 + 1) / r`, which the last lines of [`final_exponentiation`] raise to.
    fn three_times_hard_exponent() -> Natural {
        let (p, z, one) =
            (Natural::from_words(&MODULUS), Natural::from(SEED_ABS), Natural::from(1));
        // For the negative seed x = -z:
        // (x - 1)^2 = (z + 1)^2, x + p = p - z, x^2 + p^2 = z^2 + p^2, x^4 + p^4 - 1
        let factors =
            [(&z + &one).pow(2), &p - &z, &z.pow(2) + &p.pow(2), &(&z.pow(4) + &p.pow(4)) - &one];
        let product = factors.iter().fold(one, |product, factor| &product * factor);
        &product + &Natural::from(3)
    }

    #[test]
    fn hard_part_is_three_times_the_cyclotomic_exponent() {
        let (p, one) = (Natural::from_words(&MODULUS), Natural::from(1));
        let cyclotomic = &(&p.pow(8) - &p.pow(4)) + &one;
        assert_eq!(&three_times_hard_exponent() * &order(), &cyclotomic * &Natural::from(3));
    }

    #[test]
    fn final_exponentiation_is_the_power_it_names() {
        let (p, one) = (Natural::from_words(&MODULUS), Natural::from(1));
        // p^24 - 1 = (p^12 - 1) * (p^4 + 1) * (p^8 - p^4 + 1)
        let exponent = &(&(&p.pow(12) - &one) * &(&p.pow(4) + &one)) * &three_times_hard_exponent();
        assert_eq!(&exponent * &order(), &(&p.pow(24) - &one) * &Natural::from(3));
        let f = sample_fp24(1)[0];
        assert_eq!(final_exponentiation(f), f.pow(&exponent.words(192)));
        assert_eq!(final_exponentiation(Fp24::ZERO), Fp24::ZERO);
    }

    #[test]
    fn power_to_the_seed_is_that_power_in_the_cyclotomic_subgroup() {
        for f in sample_fp24(2) {
            let f = f.conjugate() * f.invert();
            let f = frobenius(f, 4) * f;
            assert_eq!(f * f.conjugate(), Fp24::ONE);
            assert_eq!(f.cyclotomic_square(), f.square());
            // The seed is negative.
            assert_eq!(pow_seed(f), f.pow(&[SEED_ABS]).conjugate());
        }
    }

    #[test]
    fn pairing_is_bilinear_and_not_degenerate() {
        let (g1, g2) = (G1Point::generator().0, G2Point::generator().0);
        let e = pairing(&g1, &g2);
        assert_ne!(e, Fp24::ONE);
        assert_eq!(e.pow(&order().words(7)), Fp24::ONE);

        let (a, b) = (0x1234_5678_9abc_def1, 0x0fed_cba9_8765_4321);
        assert_eq!(pairing(&mul(&g1, a), &g2), e.pow(&[a]));
        assert_eq!(pairing(&g1, &mul(&g2, b)), e.pow(&[b]));
        assert_eq!(pairing(&mul(&g1, a), &mul(&g2, b)), e.pow(&[a]).pow(&[b]));
        assert_eq!(pairing(&g1.neg(), &g2), e.conjugate());
        assert_eq!(pairing(&g1.neg(), &g2) * e, Fp24::ONE);
    }

    #[test]
    fn product_of_pairings_is_one_exactly_when_the_exponents_cancel() {
        let (g1, g2) = (G1Point::generator().0, G2Point::generator().0);
        let (a, b) = (77, 1_000_003);
        // e(a * g1, b * g2) * e(-b * g1, a * g2) = 1
        let cancelling = [(mul(&g1, a), mul(&g2, b)), (mul(&g1, b).neg(), mul(&g2, a))];
        assert!(pairing_product_is_one(&cancelling));
        assert!(!pairing_product_is_one(&[(mul(&g1, a), mul(&g2, b)), (mul(&g1, b), mul(&g2, a))]));
        assert!(!pairing_product_is_one(&[(g1, g2)]));

        // A pair with a point at infinity is one, and so is the product of no pairs.
        assert!(pairing_product_is_one(&[]));
        assert!(pairing_product_is_one(&[(Affine::INFINITY, g2), (g1, Affine::INFINITY)]));
        let mut with_infinity = cancelling.to_vec();
        with_infinity.insert(1, (g1, Affine::INFINITY));
        assert!(pairing_product_is_one(&with_infinity));
    }

    #[test]
    fn steps_of_the_loop_follow_the_group_law() {
        for q in sample_twist_points(2) {
            let mut running = Homogeneous {
                x: q.x,
                y: q.y,
                z: Fp4::ONE,
            };
            let to_affine = |point: &Homogeneous| {
                let z_inverse = point.z.invert();
                Affine::new(point.x * z_inverse, point.y * z_inverse)
            };
            running.double();
            assert_eq!(to_affine(&running), mul(&q, 2));
            running.add(&q);
            assert_eq!(to_affine(&running), mul(&q, 3));
            running.double();
            running.add(&q.neg());
            assert_eq!(to_affine(&running), mul(&q, 5));
        }
    }
}
