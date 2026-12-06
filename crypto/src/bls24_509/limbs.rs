//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Arithmetic on numbers of `N` words of 64 bits, least significant word first.
//!
//! Nothing here runs in constant time.

/// Returns `a + b + carry` as a word and the carry out of it.
pub(super) const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = a as u128 + b as u128 + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

/// Returns `a - b - borrow` as a word and the borrow out of it, which is 0 or 1.
pub(super) const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let difference = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (difference as u64, (difference >> 127) as u64)
}

/// Returns `acc + a * b + carry` as a word and the carry out of it.
pub(super) const fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = acc as u128 + (a as u128) * (b as u128) + carry as u128;
    (sum as u64, (sum >> 64) as u64)
}

/// Whether `a < b`.
pub(super) const fn less_than<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Whether every word is zero.
pub(super) const fn is_zero<const N: usize>(a: &[u64; N]) -> bool {
    let mut i = 0;
    while i < N {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `a + b` modulo `2^(64 * N)` and the carry out of it.
pub(super) const fn add<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut sum = [0; N];
    let mut carry = 0;
    let mut i = 0;
    while i < N {
        (sum[i], carry) = adc(a[i], b[i], carry);
        i += 1;
    }
    (sum, carry)
}

/// Returns `a - b` modulo `2^(64 * N)` and the borrow out of it.
pub(super) const fn sub<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut difference = [0; N];
    let mut borrow = 0;
    let mut i = 0;
    while i < N {
        (difference[i], borrow) = sbb(a[i], b[i], borrow);
        i += 1;
    }
    (difference, borrow)
}

/// Returns `a + b` modulo `modulus`, for `a` and `b` below it.
pub(super) const fn add_mod<const N: usize>(
    a: &[u64; N],
    b: &[u64; N],
    modulus: &[u64; N],
) -> [u64; N] {
    let (sum, carry) = add(a, b);
    if carry != 0 || !less_than(&sum, modulus) {
        sub(&sum, modulus).0
    } else {
        sum
    }
}

/// Returns `a - b` modulo `modulus`, for `a` and `b` below it.
pub(super) const fn sub_mod<const N: usize>(
    a: &[u64; N],
    b: &[u64; N],
    modulus: &[u64; N],
) -> [u64; N] {
    let (difference, borrow) = sub(a, b);
    if borrow != 0 {
        add(&difference, modulus).0
    } else {
        difference
    }
}

/// Returns `a * b / 2^(64 * N)` modulo `modulus`, below `modulus`.
///
/// This is Montgomery's product, computed word by word. `modulus` is odd, `negative_inverse`
/// is `-1 / modulus` modulo `2^64`, and `a * b` is below `modulus * 2^(64 * N)`, which any
/// `a` satisfies when `b` is below `modulus`.
pub(super) const fn montgomery_mul<const N: usize>(
    a: &[u64; N],
    b: &[u64; N],
    modulus: &[u64; N],
    negative_inverse: u64,
) -> [u64; N] {
    let mut t = [0; N];
    let mut t_high = 0;
    let mut i = 0;
    while i < N {
        let mut carry = 0;
        let mut j = 0;
        while j < N {
            (t[j], carry) = mac(t[j], a[j], b[i], carry);
            j += 1;
        }
        let (high, top) = adc(t_high, carry, 0);

        // Adding this multiple of the modulus clears the lowest word, which is then dropped.
        let m = t[0].wrapping_mul(negative_inverse);
        (_, carry) = mac(t[0], m, modulus[0], 0);
        j = 1;
        while j < N {
            (t[j - 1], carry) = mac(t[j], m, modulus[j], carry);
            j += 1;
        }
        (t[N - 1], carry) = adc(high, carry, 0);
        t_high = top + carry;
        i += 1;
    }
    if t_high != 0 || !less_than(&t, modulus) {
        sub(&t, modulus).0
    } else {
        t
    }
}

/// Reads a number from `8 * N` big-endian bytes.
pub(super) fn from_be_bytes<const N: usize>(bytes: &[u8]) -> [u64; N] {
    let mut words = [0; N];
    for (word, chunk) in words.iter_mut().rev().zip(bytes.as_chunks().0) {
        *word = u64::from_be_bytes(*chunk);
    }
    words
}

/// Writes a number as big-endian bytes into `out`, which holds `8 * N` bytes.
pub(super) fn write_be_bytes<const N: usize>(words: &[u64; N], out: &mut [u8]) {
    for (word, chunk) in words.iter().rev().zip(out.as_chunks_mut().0) {
        *chunk = word.to_be_bytes();
    }
}

/// Reverses the order of the words.
pub(super) const fn reversed<const N: usize>(words: [u64; N]) -> [u64; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = words[N - 1 - i];
        i += 1;
    }
    out
}

/// Returns `a` shifted right by `bits`, which is below 64.
pub(super) const fn shr<const N: usize>(a: &[u64; N], bits: u32) -> [u64; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = a[i] >> bits;
        if bits != 0 && i + 1 < N {
            out[i] |= a[i + 1] << (64 - bits);
        }
        i += 1;
    }
    out
}

/// Returns the number of one word.
pub(super) const fn from_u64<const N: usize>(value: u64) -> [u64; N] {
    let mut out = [0; N];
    out[0] = value;
    out
}
