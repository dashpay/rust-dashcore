//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Natural numbers of any size by the schoolbook methods, for tests that recompute the
//! constants of the curve from its seed and compare field arithmetic with integers.

use core::cmp::Ordering;
use core::ops::{Add, Mul, Rem, Sub};

use super::limbs::{adc, mac, sbb};

/// A natural number as words of 64 bits, least significant first, the last one not zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Natural(Vec<u64>);

impl Natural {
    pub(super) fn from_words(words: &[u64]) -> Self {
        let mut words = words.to_vec();
        while words.last() == Some(&0) {
            words.pop();
        }
        Self(words)
    }

    pub(super) fn from_be_bytes(bytes: &[u8]) -> Self {
        let words: Vec<u64> = bytes
            .rchunks(8)
            .map(|chunk| chunk.iter().fold(0, |acc, byte| (acc << 8) | u64::from(*byte)))
            .collect();
        Self::from_words(&words)
    }

    /// Returns the words, least significant first, padded with zeros to `len` words.
    pub(super) fn words(&self, len: usize) -> Vec<u64> {
        assert!(self.0.len() <= len);
        let mut words = self.0.clone();
        words.resize(len, 0);
        words
    }

    pub(super) fn to_be_bytes(&self, len: usize) -> Vec<u8> {
        let bytes: Vec<u8> = self.0.iter().rev().flat_map(|word| word.to_be_bytes()).collect();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
        let mut out = vec![0; len - (bytes.len() - first)];
        out.extend_from_slice(&bytes[first..]);
        out
    }

    pub(super) fn bits(&self) -> u32 {
        match self.0.last() {
            Some(last) => 64 * self.0.len() as u32 - last.leading_zeros(),
            None => 0,
        }
    }

    fn bit(&self, index: u32) -> bool {
        (self.0[(index / 64) as usize] >> (index % 64)) & 1 == 1
    }

    pub(super) fn pow(&self, exponent: u32) -> Self {
        (0..exponent).fold(Self::from(1), |power, _| &power * self)
    }

    /// Returns the largest number whose square is not above this one.
    pub(super) fn sqrt_floor(&self) -> Self {
        let mut root = Self::from(0);
        for bit in (0..=self.bits() / 2).rev() {
            let mut words = vec![0; (bit / 64 + 1) as usize];
            words[(bit / 64) as usize] = 1 << (bit % 64);
            let candidate = &root + &Self::from_words(&words);
            if &candidate * &candidate <= *self {
                root = candidate;
            }
        }
        root
    }

    /// Returns the quotient by `divisor`, which divides the number.
    pub(super) fn divided_exactly_by(&self, divisor: &Self) -> Self {
        let mut quotient = vec![0; self.0.len()];
        let mut remainder = Self::from(0);
        for index in (0..self.bits()).rev() {
            remainder = &(&remainder + &remainder) + &Self::from(u64::from(self.bit(index)));
            if remainder >= *divisor {
                remainder = &remainder - divisor;
                quotient[(index / 64) as usize] |= 1 << (index % 64);
            }
        }
        assert_eq!(remainder, Self::from(0));
        Self::from_words(&quotient)
    }
}

impl From<u64> for Natural {
    fn from(value: u64) -> Self {
        Self::from_words(&[value])
    }
}

impl PartialOrd for Natural {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Natural {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl Add for &Natural {
    type Output = Natural;

    fn add(self, rhs: Self) -> Natural {
        let len = self.0.len().max(rhs.0.len());
        let mut sum = Vec::with_capacity(len + 1);
        let mut carry = 0;
        for i in 0..len {
            let (word, carry_out) =
                adc(*self.0.get(i).unwrap_or(&0), *rhs.0.get(i).unwrap_or(&0), carry);
            sum.push(word);
            carry = carry_out;
        }
        sum.push(carry);
        Natural::from_words(&sum)
    }
}

impl Sub for &Natural {
    type Output = Natural;

    fn sub(self, rhs: Self) -> Natural {
        assert!(self >= rhs);
        let mut difference = Vec::with_capacity(self.0.len());
        let mut borrow = 0;
        for (i, word) in self.0.iter().enumerate() {
            let (word, borrow_out) = sbb(*word, *rhs.0.get(i).unwrap_or(&0), borrow);
            difference.push(word);
            borrow = borrow_out;
        }
        Natural::from_words(&difference)
    }
}

impl Mul for &Natural {
    type Output = Natural;

    fn mul(self, rhs: Self) -> Natural {
        let mut product = vec![0; self.0.len() + rhs.0.len()];
        for (i, a) in self.0.iter().enumerate() {
            let mut carry = 0;
            for (j, b) in rhs.0.iter().enumerate() {
                (product[i + j], carry) = mac(product[i + j], *a, *b, carry);
            }
            product[i + rhs.0.len()] = carry;
        }
        Natural::from_words(&product)
    }
}

impl Rem for &Natural {
    type Output = Natural;

    fn rem(self, modulus: Self) -> Natural {
        let mut remainder = Natural::from(0);
        for index in (0..self.bits()).rev() {
            remainder = &(&remainder + &remainder) + &Natural::from(u64::from(self.bit(index)));
            if remainder >= *modulus {
                remainder = &remainder - modulus;
            }
        }
        remainder
    }
}
