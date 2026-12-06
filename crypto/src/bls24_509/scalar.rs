//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Numbers modulo the group order `r`, for factors that are public: the weights of a
//! recovery and the powers of a member id. Never for a secret key or a secret share.

use core::ops::{Add, Mul, Neg, Sub};

use super::field::Field;
use super::limbs;

const WORDS: usize = 7;

/// Length of the big-endian bytes that [`Scalar::to_be_bytes`] writes.
pub(super) const SCALAR_BYTES: usize = 8 * WORDS;

/// The group order `r = x^8 - x^4 + 1`, most significant word first.
pub(super) const MODULUS_BE: [u64; WORDS] = [
    0x000000000100000f,
    0xfff870ff91ce195d,
    0xb5b6f3ebd1e08c94,
    0xc9e193b724ed58b9,
    0x07ff7c311a80d7ca,
    0xbc647746ae3ecb62,
    0x7c943998457fe001,
];

const MODULUS: [u64; WORDS] = limbs::reversed(MODULUS_BE);

/// `-1 / r` modulo `2^64`.
const NEGATIVE_INVERSE: u64 = 0xbb4e0a78417fdfff;

/// `2^896` modulo `r`, most significant word first.
const R_SQUARED: [u64; WORDS] = limbs::reversed([
    0x00000000006c226e,
    0x539b779ac0ecae42,
    0x4a98eb9c5c148436,
    0x89888fa46a70f530,
    0x4bde25cb8fe30cdb,
    0x507b8d4a5770d26a,
    0x6e76e5452cb7044f,
]);

const RAW_ONE: [u64; WORDS] = limbs::from_u64(1);

/// `r - 2`, the exponent of the inverse.
const INVERSE_EXPONENT: [u64; WORDS] = limbs::sub(&MODULUS, &limbs::from_u64(2)).0;

/// A number modulo `r`, kept as its product with `2^448` modulo `r`, below `r`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Scalar([u64; WORDS]);

impl Scalar {
    const fn from_raw(value: &[u64; WORDS]) -> Self {
        Self(limbs::montgomery_mul(value, &R_SQUARED, &MODULUS, NEGATIVE_INVERSE))
    }

    /// Returns the number that the 32 bytes of a member id are, read big-endian. It is
    /// below `2^256` and so below `r`: nothing is reduced.
    pub(super) fn from_id(id: &[u8; 32]) -> Self {
        let mut bytes = [0; SCALAR_BYTES];
        bytes[SCALAR_BYTES - id.len()..].copy_from_slice(id);
        Self::from_raw(&limbs::from_be_bytes(&bytes))
    }

    pub(super) fn to_be_bytes(self) -> [u8; SCALAR_BYTES] {
        let raw = limbs::montgomery_mul(&self.0, &RAW_ONE, &MODULUS, NEGATIVE_INVERSE);
        let mut bytes = [0; SCALAR_BYTES];
        limbs::write_be_bytes(&raw, &mut bytes);
        bytes
    }
}

impl Add for Scalar {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(limbs::add_mod(&self.0, &rhs.0, &MODULUS))
    }
}

impl Sub for Scalar {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(limbs::sub_mod(&self.0, &rhs.0, &MODULUS))
    }
}

impl Neg for Scalar {
    type Output = Self;

    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for Scalar {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        Self(limbs::montgomery_mul(&self.0, &rhs.0, &MODULUS, NEGATIVE_INVERSE))
    }
}

impl Field for Scalar {
    const ZERO: Self = Self([0; WORDS]);
    const ONE: Self = Self::from_raw(&RAW_ONE);

    fn invert(&self) -> Self {
        self.pow(&INVERSE_EXPONENT)
    }

    fn is_zero(&self) -> bool {
        limbs::is_zero(&self.0)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use core::array;

    use super::*;
    use crate::bls24_509::natural::Natural;
    use crate::bls24_509::SEED_ABS;

    /// Returns the group order `r`.
    pub(in crate::bls24_509) fn order() -> Natural {
        Natural::from_words(&MODULUS)
    }

    fn natural(a: Scalar) -> Natural {
        Natural::from_be_bytes(&a.to_be_bytes())
    }

    #[test]
    fn modulus_is_the_group_order_of_the_seed() {
        let seed_abs = Natural::from(SEED_ABS);
        assert_eq!(order(), &(&seed_abs.pow(8) - &seed_abs.pow(4)) + &Natural::from(1));
        assert_eq!(order().bits(), 409);
    }

    #[test]
    fn montgomery_constants_belong_to_the_modulus() {
        assert_eq!(MODULUS[0].wrapping_mul(NEGATIVE_INVERSE), u64::MAX);
        assert_eq!(Scalar(R_SQUARED), (Scalar::ONE + Scalar::ONE).pow(&[448]));
        assert_eq!(natural(Scalar::ONE), Natural::from(1));
    }

    #[test]
    fn arithmetic_is_that_of_integers_modulo_the_order() {
        let modulus = order();
        let ids = [[0xff; 32], [0x5a; 32], array::from_fn(|i| i as u8)];
        for id in ids {
            let a = Scalar::from_id(&id);
            // Nothing is reduced: an id is below the order.
            assert_eq!(natural(a), Natural::from_be_bytes(&id));
            assert_eq!(a.to_be_bytes()[SCALAR_BYTES - 32..], id);
            for other in ids {
                let b = Scalar::from_id(&other);
                let (x, y) = (natural(a), natural(b));
                assert_eq!(natural(a + b), &(&x + &y) % &modulus);
                assert_eq!(natural(a - b), &(&(&x + &modulus) - &y) % &modulus);
                assert_eq!(natural(a * b), &(&x * &y) % &modulus);
            }
            assert_eq!(a * a.invert(), Scalar::ONE);
            assert_eq!(a + -a, Scalar::ZERO);
        }
        assert_eq!(Scalar::ZERO.invert(), Scalar::ZERO);
    }
}
