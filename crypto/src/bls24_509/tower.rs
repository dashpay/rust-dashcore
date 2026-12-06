//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The extension fields of BLS24-509.
//!
//! - `Fp2 = Fp[u] / (u^2 + 1)`
//! - `Fp4 = Fp2[v] / (v^2 - (1 + u))`
//! - `Fp12 = Fp4[s] / (s^3 - v)`
//! - `Fp24 = Fp12[w] / (w^2 - s)`, so that `w^6 = v`
//!
//! An element of `Fp24` is `sum of a_k * w^k` for `k` from 0 to 5 with the `a_k` in `Fp4`.
//! The `a_k` of even `k` are the coefficients of `c0` and those of odd `k` are the
//! coefficients of `c1`.

use core::ops::{Add, Mul, Neg, Sub};

use super::field::{Field, Quadratic, QuadraticConfig};
use super::fp::Fp;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Fp2Config;

impl QuadraticConfig for Fp2Config {
    type Base = Fp;

    fn mul_by_non_residue(a: Fp) -> Fp {
        -a
    }
}

pub(super) type Fp2 = Quadratic<Fp2Config>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Fp4Config;

impl QuadraticConfig for Fp4Config {
    type Base = Fp2;

    /// Returns `a * (1 + u)`.
    fn mul_by_non_residue(a: Fp2) -> Fp2 {
        Fp2::new(a.c0 - a.c1, a.c0 + a.c1)
    }
}

pub(super) type Fp4 = Quadratic<Fp4Config>;

/// `v^(p - 1) = (1 + u)^((p - 1) / 2)`. Both of its coefficients are this number.
const FROBENIUS_V: Fp = Fp::from_be_words([
    0x11e5521bcb21ac3e,
    0xa8765fdb8a940d91,
    0x09b4ab1b09723aea,
    0xe29c73a11e3c5868,
    0x52ec3121d438c2f8,
    0x05c28ebd0522ee2e,
    0x10f8712f13f86a40,
    0xf288d055f9920189,
]);

/// `w^(p - 1) = v * (1 + u)^((p - 7) / 12)`, an element of `Fp4`.
const FROBENIUS_W: Fp4 = Fp4::new(
    Fp2::new(Fp::ZERO, Fp::ZERO),
    Fp2::new(
        Fp::from_be_words([
            0x035ba538b2da9299,
            0x24763dc2e1e85137,
            0x426f3c2d9950aca2,
            0x2ba572215aa506e8,
            0xd7fae80e810c85bc,
            0x994aa862afe639b6,
            0x46cd7a325595f5b9,
            0x7324f5cf05c240c5,
        ]),
        Fp::from_be_words([
            0x11f9b1c74c5f3802,
            0xd877b4f217d89bbf,
            0x891b8c1bc3c7d1ea,
            0x07448ee2856b89d2,
            0x8a739db0fb0c1b34,
            0x3680b3fdc1d49a1c,
            0xa79642d518f79d47,
            0x2e181bbeb2fd91e6,
        ]),
    ),
);

impl Fp4 {
    /// Returns the element of the four numbers `(c0 + c1 * u) + (c2 + c3 * u) * v`.
    pub(super) const fn from_coefficients(c: [Fp; 4]) -> Self {
        Self::new(Fp2::new(c[0], c[1]), Fp2::new(c[2], c[3]))
    }

    /// Returns the four numbers `c0` to `c3` of `(c0 + c1 * u) + (c2 + c3 * u) * v`.
    pub(super) fn coefficients(&self) -> [Fp; 4] {
        [self.c0.c0, self.c0.c1, self.c1.c0, self.c1.c1]
    }

    pub(super) fn mul_by_fp(&self, factor: Fp) -> Self {
        Self::new(self.c0.mul_by_base(factor), self.c1.mul_by_base(factor))
    }

    pub(super) fn mul_by_v(&self) -> Self {
        Self::new(Fp4Config::mul_by_non_residue(self.c1), self.c0)
    }

    /// Returns the power to `p`.
    pub(super) fn frobenius(&self) -> Self {
        let v_power = Fp2::new(FROBENIUS_V, FROBENIUS_V);
        Self::new(self.c0.conjugate(), self.c1.conjugate() * v_power)
    }
}

/// Returns `w^(k * (p - 1))` for `k` from 0 to 5.
pub(super) fn frobenius_w_powers() -> [Fp4; 6] {
    let mut powers = [Fp4::ONE; 6];
    for k in 1..6 {
        powers[k] = powers[k - 1] * FROBENIUS_W;
    }
    powers
}

/// The element `c0 + c1 * s + c2 * s^2` of `Fp12`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Fp12 {
    pub(super) c0: Fp4,
    pub(super) c1: Fp4,
    pub(super) c2: Fp4,
}

impl Fp12 {
    pub(super) const fn new(c0: Fp4, c1: Fp4, c2: Fp4) -> Self {
        Self {
            c0,
            c1,
            c2,
        }
    }

    fn mul_by_s(&self) -> Self {
        Self::new(self.c2.mul_by_v(), self.c0, self.c1)
    }

    fn mul_by_fp4(&self, factor: Fp4) -> Self {
        Self::new(self.c0 * factor, self.c1 * factor, self.c2 * factor)
    }

    /// Returns the product with `b0 + b1 * s`.
    fn mul_by_01(&self, b0: Fp4, b1: Fp4) -> Self {
        let v0 = self.c0 * b0;
        let v1 = self.c1 * b1;
        let c0 = v0 + ((self.c1 + self.c2) * b1 - v1).mul_by_v();
        let c1 = (self.c0 + self.c1) * (b0 + b1) - v0 - v1;
        let c2 = (self.c0 + self.c2) * b0 - v0 + v1;
        Self::new(c0, c1, c2)
    }
}

impl Add for Fp12 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::new(self.c0 + rhs.c0, self.c1 + rhs.c1, self.c2 + rhs.c2)
    }
}

impl Sub for Fp12 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self::new(self.c0 - rhs.c0, self.c1 - rhs.c1, self.c2 - rhs.c2)
    }
}

impl Neg for Fp12 {
    type Output = Self;

    fn neg(self) -> Self {
        Self::new(-self.c0, -self.c1, -self.c2)
    }
}

impl Mul for Fp12 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let v0 = self.c0 * rhs.c0;
        let v1 = self.c1 * rhs.c1;
        let v2 = self.c2 * rhs.c2;
        let c0 = v0 + ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - v1 - v2).mul_by_v();
        let c1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - v0 - v1 + v2.mul_by_v();
        let c2 = (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - v0 - v2 + v1;
        Self::new(c0, c1, c2)
    }
}

impl Field for Fp12 {
    const ZERO: Self = Self::new(Fp4::ZERO, Fp4::ZERO, Fp4::ZERO);
    const ONE: Self = Self::new(Fp4::ONE, Fp4::ZERO, Fp4::ZERO);

    fn invert(&self) -> Self {
        let t0 = self.c0.square() - (self.c1 * self.c2).mul_by_v();
        let t1 = self.c2.square().mul_by_v() - self.c0 * self.c1;
        let t2 = self.c1.square() - self.c0 * self.c2;
        let norm = self.c0 * t0 + (self.c2 * t1 + self.c1 * t2).mul_by_v();
        Self::new(t0, t1, t2).mul_by_fp4(norm.invert())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Fp24Config;

impl QuadraticConfig for Fp24Config {
    type Base = Fp12;

    fn mul_by_non_residue(a: Fp12) -> Fp12 {
        a.mul_by_s()
    }
}

pub(super) type Fp24 = Quadratic<Fp24Config>;

impl Fp24 {
    /// Returns the element whose coefficients of `w^0` to `w^5` are given.
    pub(super) const fn from_coefficients(a: [Fp4; 6]) -> Self {
        Self::new(Fp12::new(a[0], a[2], a[4]), Fp12::new(a[1], a[3], a[5]))
    }

    /// Returns the coefficients of `w^0` to `w^5`.
    pub(super) fn coefficients(&self) -> [Fp4; 6] {
        [self.c0.c0, self.c1.c0, self.c0.c1, self.c1.c1, self.c0.c2, self.c1.c2]
    }

    /// Returns the power to `p`.
    pub(super) fn frobenius(&self) -> Self {
        let mut coefficients = self.coefficients();
        for (coefficient, w_power) in coefficients.iter_mut().zip(frobenius_w_powers()) {
            *coefficient = coefficient.frobenius() * w_power;
        }
        Self::from_coefficients(coefficients)
    }

    /// Returns the square of an element whose power to `p^8 - p^4 + 1` is one, by the
    /// method of Granger and Scott. With `a_k` the coefficient of `w^k`, the three pairs
    /// `a_k + a_(k+3) * w^3` are squared in `Fp4[w^3]`, where `(w^3)^2 = v`.
    pub(super) fn cyclotomic_square(&self) -> Self {
        let square = |low: Fp4, high: Fp4| {
            let product = low * high;
            let c0 = (low + high) * (low + high.mul_by_v()) - product - product.mul_by_v();
            (c0, product.double())
        };
        let triple = |a: Fp4| a.double() + a;
        let a = self.coefficients();
        let (t0, t1) = square(a[0], a[3]);
        let (t2, t3) = square(a[1], a[4]);
        let (t4, t5) = square(a[2], a[5]);
        Self::from_coefficients([
            triple(t0) - a[0].double(),
            triple(t5.mul_by_v()) + a[1].double(),
            triple(t2) - a[2].double(),
            triple(t1) + a[3].double(),
            triple(t4) - a[4].double(),
            triple(t3) + a[5].double(),
        ])
    }

    /// Returns the product with `a + b * w + c * w^3`, the shape of a line of the pairing.
    pub(super) fn mul_by_line(&self, a: Fp4, b: Fp4, c: Fp4) -> Self {
        let low = self.c0.mul_by_fp4(a);
        let high = self.c1.mul_by_01(b, c);
        let cross = (self.c0 + self.c1).mul_by_01(a + b, c) - low - high;
        Self::new(low + high.mul_by_s(), cross)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::bls24_509::field::SquareRoot;
    use crate::bls24_509::fp::tests::sample_elements;
    use crate::bls24_509::fp::MODULUS;
    use crate::bls24_509::natural::Natural;

    pub(in crate::bls24_509) fn sample_fp4(count: usize) -> Vec<Fp4> {
        let elements = sample_elements(4 * count);
        elements.as_chunks().0.iter().map(|c| Fp4::from_coefficients(*c)).collect()
    }

    pub(in crate::bls24_509) fn sample_fp24(count: usize) -> Vec<Fp24> {
        let elements = sample_fp4(6 * count);
        elements.as_chunks().0.iter().map(|a| Fp24::from_coefficients(*a)).collect()
    }

    fn check_field<F: Field>(elements: &[F]) {
        let [a, b, c] = [elements[0], elements[1], elements[2]];
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * b, b * a);
        assert_eq!(a * (b + c), a * b + a * c);
        assert_eq!(a * (b - c), a * b - a * c);
        assert_eq!(a.square(), a * a);
        assert_eq!(a.double(), a + a);
        assert_eq!(a * F::ONE, a);
        assert_eq!(a + -a, F::ZERO);
        assert_eq!(a * a.invert(), F::ONE);
        assert_eq!(F::ZERO.invert(), F::ZERO);
    }

    #[test]
    fn every_extension_is_a_field() {
        let fp4 = sample_fp4(18);
        let fp2: Vec<Fp2> = fp4.iter().map(|a| a.c0).collect();
        let fp12: Vec<Fp12> =
            fp4.as_chunks().0.iter().map(|[a, b, c]| Fp12::new(*a, *b, *c)).collect();
        let fp24: Vec<Fp24> = fp12.as_chunks().0.iter().map(|[a, b]| Fp24::new(*a, *b)).collect();
        check_field(&fp2);
        check_field(&fp4);
        check_field(&fp12);
        check_field(&fp24);
    }

    #[test]
    fn extensions_adjoin_the_roots_the_module_names() {
        let u = Fp2::new(Fp::ZERO, Fp::ONE);
        assert_eq!(u.square(), -Fp2::ONE);

        let v = Fp4::new(Fp2::ZERO, Fp2::ONE);
        let one_plus_u = Fp4::new(Fp2::new(Fp::ONE, Fp::ONE), Fp2::ZERO);
        assert_eq!(v.square(), one_plus_u);
        assert_eq!(Fp4::ONE.mul_by_v(), v);

        let s = Fp12::new(Fp4::ZERO, Fp4::ONE, Fp4::ZERO);
        assert_eq!(s * s * s, Fp12::new(v, Fp4::ZERO, Fp4::ZERO));

        let mut coefficients = [Fp4::ZERO; 6];
        coefficients[1] = Fp4::ONE;
        let w = Fp24::from_coefficients(coefficients);
        assert_eq!(w.square(), Fp24::new(s, Fp12::ZERO));
        let mut power = Fp24::ONE;
        for k in 0..6 {
            let mut expected = [Fp4::ZERO; 6];
            expected[k] = Fp4::ONE;
            assert_eq!(power, Fp24::from_coefficients(expected));
            assert_eq!(power.coefficients(), expected);
            power = power * w;
        }
        assert_eq!(power, Fp24::new(Fp12::new(v, Fp4::ZERO, Fp4::ZERO), Fp12::ZERO));
    }

    #[test]
    fn frobenius_is_the_power_to_the_prime() {
        for a in sample_fp4(3) {
            assert_eq!(a.frobenius(), a.pow(&MODULUS));
        }
        for a in sample_fp24(2) {
            assert_eq!(a.frobenius(), a.pow(&MODULUS));
        }
    }

    #[test]
    fn square_root_exists_exactly_for_squares() {
        let modulus = Natural::from_words(&MODULUS);
        let one = Natural::from(1);
        let euler_fp2 = (&(&modulus * &modulus) - &one).divided_exactly_by(&Natural::from(2));
        let euler_fp4 = (&modulus.pow(4) - &one).divided_exactly_by(&Natural::from(2));

        let mut fp4 = sample_fp4(10);
        fp4.extend(fp4.clone().iter().map(|a| Fp4::new(a.c0, Fp2::ZERO)));
        fp4.extend(fp4.clone().iter().map(|a| Fp4::new(Fp2::new(a.c0.c0, Fp::ZERO), Fp2::ZERO)));
        fp4.push(Fp4::ZERO);
        let mut squares = 0;
        for a in &fp4 {
            let is_square = a.is_zero() || a.pow(&euler_fp4.words(32)) == Fp4::ONE;
            assert_eq!(a.sqrt().map(|root| root.square()), is_square.then_some(*a));
            squares += usize::from(is_square);

            let a = a.c0;
            let is_square = a.is_zero() || a.pow(&euler_fp2.words(16)) == Fp2::ONE;
            assert_eq!(a.sqrt().map(|root| root.square()), is_square.then_some(a));
        }
        assert!(squares > 10 && squares < fp4.len());
    }

    #[test]
    fn larger_than_negative_goes_by_the_highest_coefficient() {
        let larger = -Fp::ONE;
        for k in 0..4 {
            let mut coefficients = [larger; 4];
            coefficients[k] = Fp::ONE;
            for higher in coefficients.iter_mut().skip(k + 1) {
                *higher = Fp::ZERO;
            }
            let a = Fp4::from_coefficients(coefficients);
            assert!(!a.is_larger_than_negative(), "coefficient {k} decides");
            assert!((-a).is_larger_than_negative());
        }
        assert!(!Fp4::ZERO.is_larger_than_negative());
    }

    #[test]
    fn product_with_a_line_is_the_product_with_its_element() {
        let fp4 = sample_fp4(3);
        let line =
            Fp24::from_coefficients([fp4[0], fp4[1], Fp4::ZERO, fp4[2], Fp4::ZERO, Fp4::ZERO]);
        for f in sample_fp24(2) {
            assert_eq!(f.mul_by_line(fp4[0], fp4[1], fp4[2]), f * line);
        }
    }
}
