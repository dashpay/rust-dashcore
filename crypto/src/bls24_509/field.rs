//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! What the curve and pairing code needs from a field, and the quadratic extension that
//! three of the four extension fields are instances of.

use core::fmt::Debug;
use core::ops::{Add, Mul, Neg, Sub};

/// A field. No operation runs in constant time.
pub(super) trait Field:
    Copy
    + Debug
    + PartialEq
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
{
    const ZERO: Self;
    const ONE: Self;

    /// Returns the inverse, and zero for zero.
    fn invert(&self) -> Self;

    fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }

    fn double(&self) -> Self {
        *self + *self
    }

    fn square(&self) -> Self {
        *self * *self
    }

    /// Returns the power to `exponent`, given as words of 64 bits, least significant first.
    fn pow(&self, exponent: &[u64]) -> Self {
        let mut power = Self::ONE;
        for word in exponent.iter().rev() {
            for shift in (0..64).rev() {
                power = power.square();
                if (word >> shift) & 1 == 1 {
                    power = power * *self;
                }
            }
        }
        power
    }
}

/// A field in which the decoders take square roots and compare an element with its negative.
pub(super) trait SquareRoot: Field {
    /// `1 / 2`
    const ONE_HALF: Self;

    /// Returns a square root, or `None` when there is none.
    fn sqrt(&self) -> Option<Self>;

    /// Whether the element is the larger of itself and its negative.
    ///
    /// In the base field that is a number above `(p - 1) / 2`. In an extension the highest
    /// coefficient that is not zero decides. Zero is not larger.
    fn is_larger_than_negative(&self) -> bool;
}

/// Names the base field and the non-residue of a quadratic extension.
pub(super) trait QuadraticConfig: Copy + Debug + PartialEq {
    type Base: Field;

    /// Returns `a` times the element whose square root the extension adjoins.
    fn mul_by_non_residue(a: Self::Base) -> Self::Base;
}

/// The element `c0 + c1 * j` of a quadratic extension, where `j^2` is the non-residue.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Quadratic<C: QuadraticConfig> {
    pub(super) c0: C::Base,
    pub(super) c1: C::Base,
}

impl<C: QuadraticConfig> Quadratic<C> {
    pub(super) const fn new(c0: C::Base, c1: C::Base) -> Self {
        Self {
            c0,
            c1,
        }
    }

    /// Returns `c0 - c1 * j`.
    pub(super) fn conjugate(&self) -> Self {
        Self::new(self.c0, -self.c1)
    }

    /// Returns the element times one of the base field.
    pub(super) fn mul_by_base(&self, factor: C::Base) -> Self {
        Self::new(self.c0 * factor, self.c1 * factor)
    }
}

impl<C: QuadraticConfig> Add for Quadratic<C> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::new(self.c0 + rhs.c0, self.c1 + rhs.c1)
    }
}

impl<C: QuadraticConfig> Sub for Quadratic<C> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self::new(self.c0 - rhs.c0, self.c1 - rhs.c1)
    }
}

impl<C: QuadraticConfig> Neg for Quadratic<C> {
    type Output = Self;

    fn neg(self) -> Self {
        Self::new(-self.c0, -self.c1)
    }
}

impl<C: QuadraticConfig> Mul for Quadratic<C> {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let low = self.c0 * rhs.c0;
        let high = self.c1 * rhs.c1;
        let cross = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - low - high;
        Self::new(low + C::mul_by_non_residue(high), cross)
    }
}

impl<C: QuadraticConfig> Field for Quadratic<C> {
    const ZERO: Self = Self::new(C::Base::ZERO, C::Base::ZERO);
    const ONE: Self = Self::new(C::Base::ONE, C::Base::ZERO);

    fn invert(&self) -> Self {
        let norm = self.c0.square() - C::mul_by_non_residue(self.c1.square());
        let norm_inverse = norm.invert();
        Self::new(self.c0 * norm_inverse, -(self.c1 * norm_inverse))
    }

    fn double(&self) -> Self {
        Self::new(self.c0.double(), self.c1.double())
    }

    fn square(&self) -> Self {
        let product = self.c0 * self.c1;
        let c0 = (self.c0 + self.c1) * (self.c0 + C::mul_by_non_residue(self.c1))
            - product
            - C::mul_by_non_residue(product);
        Self::new(c0, product.double())
    }
}

impl<C: QuadraticConfig> SquareRoot for Quadratic<C>
where
    C::Base: SquareRoot,
{
    const ONE_HALF: Self = Self::new(C::Base::ONE_HALF, C::Base::ZERO);

    fn sqrt(&self) -> Option<Self> {
        let (a0, a1) = (self.c0, self.c1);
        if a1.is_zero() {
            // An element of the base field is a square here: of one of the base field, or
            // of one times `j`.
            return match a0.sqrt() {
                Some(root) => Some(Self::new(root, C::Base::ZERO)),
                None => (a0 * C::mul_by_non_residue(C::Base::ONE).invert())
                    .sqrt()
                    .map(|root| Self::new(C::Base::ZERO, root)),
            };
        }
        // With `s` a root of the norm, the square of `x + (a1 / 2x) * j` is the element
        // when `x^2` is `(a0 + s) / 2` or `(a0 - s) / 2`, whichever is a square.
        let s = (a0.square() - C::mul_by_non_residue(a1.square())).sqrt()?;
        [(a0 + s) * C::Base::ONE_HALF, (a0 - s) * C::Base::ONE_HALF].into_iter().find_map(
            |candidate| {
                let x = candidate.sqrt().filter(|x| !x.is_zero())?;
                let root = Self::new(x, a1 * x.double().invert());
                (root.square() == *self).then_some(root)
            },
        )
    }

    fn is_larger_than_negative(&self) -> bool {
        if self.c1.is_zero() {
            self.c0.is_larger_than_negative()
        } else {
            self.c1.is_larger_than_negative()
        }
    }
}
