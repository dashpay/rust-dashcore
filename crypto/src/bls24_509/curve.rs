//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Points of a curve `y^2 = x^3 + b` over any of the fields, and their group law.
//!
//! The formulas hold for every point of the curve, inside the group of order `r` or not.

use super::field::Field;
use super::{seed_digit, SeedDigit, SEED_TOP_BIT};

/// A point as its two coordinates, or the point at infinity, whose coordinates are zero.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Affine<F> {
    pub(super) x: F,
    pub(super) y: F,
    pub(super) infinity: bool,
}

impl<F: Field> Affine<F> {
    pub(super) const INFINITY: Self = Self {
        x: F::ZERO,
        y: F::ZERO,
        infinity: true,
    };

    pub(super) const fn new(x: F, y: F) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }

    pub(super) fn neg(&self) -> Self {
        Self {
            y: -self.y,
            ..*self
        }
    }

    /// Whether the point satisfies `y^2 = x^3 + b`. The point at infinity does.
    #[cfg(test)]
    pub(super) fn is_on_curve(&self, b: F) -> bool {
        self.infinity || self.y.square() == self.x.square() * self.x + b
    }
}

/// The point `(x / z^2, y / z^3)`, or the point at infinity when `z` is zero.
#[derive(Clone, Copy, Debug)]
pub(super) struct Jacobian<F> {
    x: F,
    y: F,
    z: F,
}

impl<F: Field> From<Affine<F>> for Jacobian<F> {
    fn from(point: Affine<F>) -> Self {
        if point.infinity {
            Self::INFINITY
        } else {
            Self {
                x: point.x,
                y: point.y,
                z: F::ONE,
            }
        }
    }
}

impl<F: Field> Jacobian<F> {
    pub(super) const INFINITY: Self = Self {
        x: F::ONE,
        y: F::ONE,
        z: F::ZERO,
    };

    pub(super) fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    pub(super) fn to_affine(self) -> Affine<F> {
        if self.is_infinity() {
            return Affine::INFINITY;
        }
        let z_inverse = self.z.invert();
        let z_inverse_squared = z_inverse.square();
        Affine::new(self.x * z_inverse_squared, self.y * z_inverse_squared * z_inverse)
    }

    pub(super) fn neg(&self) -> Self {
        Self {
            y: -self.y,
            ..*self
        }
    }

    /// Returns twice the point. A point with `y = 0` has order 2, and `z` comes out zero.
    pub(super) fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = ((self.x + b).square() - a - c).double();
        let e = a.double() + a;
        let x = e.square() - d.double();
        Self {
            x,
            y: e * (d - x) - c.double().double().double(),
            z: (self.y * self.z).double(),
        }
    }

    pub(super) fn add(&self, rhs: &Self) -> Self {
        if self.is_infinity() {
            return *rhs;
        }
        if rhs.is_infinity() {
            return *self;
        }
        let z1_squared = self.z.square();
        let z2_squared = rhs.z.square();
        let u1 = self.x * z2_squared;
        let u2 = rhs.x * z1_squared;
        let s1 = self.y * rhs.z * z2_squared;
        let s2 = rhs.y * self.z * z1_squared;
        if u1 == u2 {
            return if s1 == s2 {
                self.double()
            } else {
                Self::INFINITY
            };
        }
        let h = u2 - u1;
        let i = h.double().square();
        let j = h * i;
        let r = (s2 - s1).double();
        let v = u1 * i;
        let x = r.square() - j - v.double();
        Self {
            x,
            y: r * (v - x) - (s1 * j).double(),
            z: ((self.z + rhs.z).square() - z1_squared - z2_squared) * h,
        }
    }

    /// Returns the point times a number given as big-endian bytes. The number is public:
    /// the steps taken depend on its bits.
    pub(super) fn mul_be_bytes(&self, scalar: &[u8]) -> Self {
        let mut product = Self::INFINITY;
        for byte in scalar {
            for shift in (0..8).rev() {
                if !product.is_infinity() {
                    product = product.double();
                }
                if (byte >> shift) & 1 == 1 {
                    product = product.add(self);
                }
            }
        }
        product
    }

    #[cfg(test)]
    pub(super) fn mul_u64(&self, scalar: u64) -> Self {
        self.mul_be_bytes(&scalar.to_be_bytes())
    }

    /// Returns the point times the absolute value of the curve's seed.
    pub(super) fn mul_seed_abs(&self) -> Self {
        let negative = self.neg();
        let mut product = *self;
        for bit in (0..SEED_TOP_BIT).rev() {
            product = product.double();
            match seed_digit(bit) {
                Some(SeedDigit::One) => product = product.add(self),
                Some(SeedDigit::MinusOne) => product = product.add(&negative),
                None => {}
            }
        }
        product
    }
}
