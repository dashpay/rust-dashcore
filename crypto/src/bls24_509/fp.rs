//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The base field of BLS24-509: numbers modulo the 509 bit prime `p`.

use core::ops::{Add, Mul, Neg, Sub};

use super::field::{Field, SquareRoot};
use super::limbs;

const WORDS: usize = 8;

/// Length of a base field element in bytes, big-endian.
pub(super) const FP_LEN: usize = 8 * WORDS;

/// The prime `p = (x - 1)^2 * r / 3 + x`, most significant word first.
pub(super) const MODULUS_BE: [u64; WORDS] = [
    0x155556ffff39ca9b,
    0xfcedf2b4f9c0ecf6,
    0xcb8ac8495d187e8c,
    0x32ea0103e01090bb,
    0x626e85bf7c18a0f0,
    0xcfcb5c6071bad3d2,
    0xee63bd076e8d9300,
    0xa13d118db8bfd2ab,
];

pub(super) const MODULUS: [u64; WORDS] = limbs::reversed(MODULUS_BE);

/// `-1 / p` modulo `2^64`.
const NEGATIVE_INVERSE: u64 = 0x6efa1180a5fe67fd;

/// `2^1024` modulo `p`, most significant word first.
const R_SQUARED: [u64; WORDS] = limbs::reversed([
    0x0191ea9eeee522c0,
    0x3f6bfe4d83c829fa,
    0xeec230d7a5fef09b,
    0x07929fac43894afd,
    0xa387f22d4afcd1eb,
    0xb214c43c15577642,
    0xec354dfaa56a865a,
    0x3b4aa86cd4c8c197,
]);

const RAW_ONE: [u64; WORDS] = limbs::from_u64(1);

/// `(p - 1) / 2`: an element above it is the larger of itself and its negative.
const HALF: [u64; WORDS] = limbs::shr(&MODULUS, 1);

/// `-1 / 2`, which is `(p - 1) / 2`.
pub(super) const MINUS_ONE_HALF: Fp = Fp::from_raw(&HALF);

/// `p - 2`, the exponent of the inverse.
const INVERSE_EXPONENT: [u64; WORDS] = limbs::sub(&MODULUS, &limbs::from_u64(2)).0;

/// `(p + 1) / 4`, the exponent of the square root, as `p` is 3 modulo 4.
const SQRT_EXPONENT: [u64; WORDS] = limbs::shr(&limbs::add(&MODULUS, &RAW_ONE).0, 2);

/// An element of the base field, kept as its product with `2^512` modulo `p`, below `p`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fp([u64; WORDS]);

impl Fp {
    const fn from_raw(value: &[u64; WORDS]) -> Self {
        Self(limbs::montgomery_mul(value, &R_SQUARED, &MODULUS, NEGATIVE_INVERSE))
    }

    fn to_raw(self) -> [u64; WORDS] {
        limbs::montgomery_mul(&self.0, &RAW_ONE, &MODULUS, NEGATIVE_INVERSE)
    }

    /// Returns the element of a number given as words, most significant first.
    ///
    /// For constants, which read like the 128 hex digits that specifications give.
    pub(super) const fn from_be_words(words: [u64; WORDS]) -> Self {
        Self::from_raw(&limbs::reversed(words))
    }

    pub(super) const fn from_u64(value: u64) -> Self {
        Self::from_raw(&limbs::from_u64(value))
    }

    /// Reads 64 big-endian bytes. Returns `None` for a number that is not below `p`.
    pub(super) fn from_be_bytes(bytes: &[u8; FP_LEN]) -> Option<Self> {
        let value = limbs::from_be_bytes(bytes);
        limbs::less_than(&value, &MODULUS).then(|| Self::from_raw(&value))
    }

    pub(super) fn to_be_bytes(self) -> [u8; FP_LEN] {
        let mut bytes = [0; FP_LEN];
        limbs::write_be_bytes(&self.to_raw(), &mut bytes);
        bytes
    }

    /// Returns the number that `high * 2^512 + low` is modulo `p`, for big-endian bytes.
    pub(super) fn from_be_bytes_wide(high: &[u8; FP_LEN], low: &[u8; FP_LEN]) -> Self {
        let high = Self::from_raw(&limbs::from_be_bytes(high));
        let low = Self::from_raw(&limbs::from_be_bytes(low));
        // `R_SQUARED` taken as an element is `2^512`.
        high * Self(R_SQUARED) + low
    }

    /// Whether the number is odd: `sgn0` of RFC 9380.
    pub(super) fn is_odd(self) -> bool {
        self.to_raw()[0] & 1 == 1
    }
}

impl Add for Fp {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(limbs::add_mod(&self.0, &rhs.0, &MODULUS))
    }
}

impl Sub for Fp {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(limbs::sub_mod(&self.0, &rhs.0, &MODULUS))
    }
}

impl Neg for Fp {
    type Output = Self;

    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for Fp {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        Self(limbs::montgomery_mul(&self.0, &rhs.0, &MODULUS, NEGATIVE_INVERSE))
    }
}

impl Field for Fp {
    const ZERO: Self = Self([0; WORDS]);
    const ONE: Self = Self::from_raw(&RAW_ONE);

    fn invert(&self) -> Self {
        self.pow(&INVERSE_EXPONENT)
    }

    fn is_zero(&self) -> bool {
        limbs::is_zero(&self.0)
    }
}

impl SquareRoot for Fp {
    /// `(p + 1) / 2`
    const ONE_HALF: Self = Self::from_raw(&limbs::add(&HALF, &RAW_ONE).0);

    fn sqrt(&self) -> Option<Self> {
        let root = self.pow(&SQRT_EXPONENT);
        (root.square() == *self).then_some(root)
    }

    fn is_larger_than_negative(&self) -> bool {
        limbs::less_than(&HALF, &self.to_raw())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::bls24_509::hash_to_curve::hash_to_field;
    use crate::bls24_509::natural::Natural;
    use crate::bls24_509::SEED_ABS;

    /// Returns field elements that depend on nothing but `count`, on every target.
    pub(in crate::bls24_509) fn sample_elements(count: usize) -> Vec<Fp> {
        (0..count as u64)
            .flat_map(|index| hash_to_field(&index.to_be_bytes(), b"dashcore-crypto tests"))
            .take(count)
            .collect()
    }

    fn natural(a: Fp) -> Natural {
        Natural::from_be_bytes(&a.to_be_bytes())
    }

    fn element(a: &Natural) -> Fp {
        Fp::from_be_bytes(&a.to_be_bytes(FP_LEN).try_into().unwrap()).unwrap()
    }

    #[test]
    fn modulus_is_the_one_of_the_seed() {
        let seed_abs = Natural::from(SEED_ABS);
        let order = &(&seed_abs.pow(8) - &seed_abs.pow(4)) + &Natural::from(1);
        let modulus = Natural::from_words(&MODULUS);

        // p = (x - 1)^2 * r / 3 + x for the negative seed x
        let one_more = &seed_abs + &Natural::from(1);
        assert_eq!(&(&modulus + &seed_abs) * &Natural::from(3), &(&one_more * &one_more) * &order);
        assert_eq!(modulus.bits(), 509);
        assert_eq!(MODULUS[0] % 4, 3);
    }

    #[test]
    fn montgomery_constants_belong_to_the_modulus() {
        assert_eq!(MODULUS[0].wrapping_mul(NEGATIVE_INVERSE), u64::MAX);
        assert_eq!(Fp(R_SQUARED), Fp::from_u64(2).pow(&[512]));
        assert_eq!(Fp::ONE, Fp::from_u64(1));
        assert_eq!(natural(Fp::ONE), Natural::from(1));
        assert_eq!(Fp::ONE_HALF.double(), Fp::ONE);
        assert_eq!(MINUS_ONE_HALF.double(), -Fp::ONE);
        assert_eq!(Fp::from_be_words(MODULUS_BE), Fp::ZERO);
    }

    #[test]
    fn arithmetic_is_that_of_integers_modulo_the_prime() {
        let modulus = Natural::from_words(&MODULUS);
        let mut elements = sample_elements(12);
        elements.extend([Fp::ZERO, Fp::ONE, -Fp::ONE, Fp::ONE_HALF, MINUS_ONE_HALF]);
        for a in &elements {
            for b in &elements {
                let (x, y) = (natural(*a), natural(*b));
                assert_eq!(*a + *b, element(&(&(&x + &y) % &modulus)));
                assert_eq!(*a - *b, element(&(&(&(&x + &modulus) - &y) % &modulus)));
                assert_eq!(*a * *b, element(&(&(&x * &y) % &modulus)));
            }
            assert_eq!(-*a + *a, Fp::ZERO);
            assert_eq!(a.square(), *a * *a);
            assert_eq!(a.double(), *a + *a);
        }
    }

    #[test]
    fn inverse_and_square_root() {
        assert_eq!(Fp::ZERO.invert(), Fp::ZERO);
        assert_eq!(Fp::ZERO.sqrt(), Some(Fp::ZERO));
        // p is 3 modulo 4, so -1 is no square, and neither is the negative of any square.
        assert_eq!((-Fp::ONE).sqrt(), None);
        for a in sample_elements(8) {
            assert_eq!(a * a.invert(), Fp::ONE);
            let root = a.square().sqrt().unwrap();
            assert!(root == a || root == -a);
            assert_eq!((-a.square()).sqrt(), None);
        }
    }

    #[test]
    fn bytes_are_the_number_big_endian_and_below_the_prime() {
        let modulus = Natural::from_words(&MODULUS);
        let below: [u8; FP_LEN] =
            (&modulus - &Natural::from(1)).to_be_bytes(FP_LEN).try_into().unwrap();
        assert_eq!(Fp::from_be_bytes(&below), Some(-Fp::ONE));
        assert_eq!((-Fp::ONE).to_be_bytes(), below);
        let mut one = [0; FP_LEN];
        one[FP_LEN - 1] = 1;
        assert_eq!(Fp::from_be_bytes(&one), Some(Fp::ONE));

        for not_below in
            [modulus.clone(), &modulus + &Natural::from(1), Natural::from_words(&[u64::MAX; WORDS])]
        {
            let bytes: [u8; FP_LEN] = not_below.to_be_bytes(FP_LEN).try_into().unwrap();
            assert_eq!(Fp::from_be_bytes(&bytes), None);
        }

        let (high, low) = ([0xa5; FP_LEN], [0xff; FP_LEN]);
        let wide = Natural::from_be_bytes(&[high, low].concat());
        assert_eq!(Fp::from_be_bytes_wide(&high, &low), element(&(&wide % &modulus)));
    }

    #[test]
    fn larger_than_negative_is_above_half_the_prime() {
        assert!(!Fp::ZERO.is_larger_than_negative());
        assert!(!Fp::ONE.is_larger_than_negative());
        assert!((-Fp::ONE).is_larger_than_negative());
        // (p - 1) / 2 and (p + 1) / 2 are each other's negatives.
        assert!(!MINUS_ONE_HALF.is_larger_than_negative());
        assert!(Fp::ONE_HALF.is_larger_than_negative());
        assert_ne!(MINUS_ONE_HALF.is_odd(), Fp::ONE_HALF.is_odd());
        for a in sample_elements(8) {
            assert_ne!(a.is_larger_than_negative(), (-a).is_larger_than_negative());
            assert_ne!(a.is_odd(), (-a).is_odd());
        }
    }
}
