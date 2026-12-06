//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Messages as points of G1: `hash_to_curve` of RFC 9380 with `expand_message_xmd` over
//! SHA-384 and the Shallue-van de Woestijne map, which no RFC suite names for this curve.

use hashes::bitcoin_hashes::{sha384, HashEngine as _};

use super::curve::{Affine, Jacobian};
use super::field::{Field, SquareRoot};
use super::fp::{Fp, FP_LEN};
use super::{g1, POP_DST, SIG_DST};

/// Bytes hashed into one field element: those of `p` and of the 192 bit security level.
const L: usize = 88;

const DIGEST_LEN: usize = 48;

/// The input block of SHA-384.
const BLOCK_LEN: usize = 128;

const UNIFORM_LEN: usize = 2 * L;

/// `Z` of the map: the first of 1, -1, 2, -2, ... that RFC 9380, appendix H.1 accepts.
const Z: Fp = Fp::from_u64(2);

/// `g(Z) = Z^3 + 1`
const C1: Fp = Fp::from_u64(9);

/// The square root of `-3 * Z^2 * g(Z)` that is even.
const C3: Fp = Fp::from_be_words([
    0x0000000000006000,
    0x06bffcd68fcb050c,
    0x04b416dfce2d886b,
    0x0a077a62958c276c,
    0x4ed823d44751aa86,
    0x834ff6b42aef4e2c,
    0xd136bef9d4af6b67,
    0x262fa96619dea066,
]);

const _: () = assert!(SIG_DST.len() <= 255 && POP_DST.len() <= 255);

/// Returns [`UNIFORM_LEN`] bytes of `expand_message_xmd`. `dst` holds at most 255 bytes.
pub(super) fn expand_message_xmd(message: &[u8], dst: &[u8]) -> [u8; UNIFORM_LEN] {
    let dst_len = [dst.len() as u8];
    let mut engine = sha384::HashEngine::new();
    engine.input(&[0; BLOCK_LEN]);
    engine.input(message);
    engine.input(&(UNIFORM_LEN as u16).to_be_bytes());
    engine.input(&[0]);
    engine.input(dst);
    engine.input(&dst_len);
    let b0 = sha384::Hash::from_engine(engine).to_byte_array();

    let mut uniform = [0; UNIFORM_LEN];
    let mut previous = [0; DIGEST_LEN];
    for (index, chunk) in (1..).zip(uniform.chunks_mut(DIGEST_LEN)) {
        let mut engine = sha384::HashEngine::new();
        let mut mixed = b0;
        for (byte, previous) in mixed.iter_mut().zip(previous) {
            *byte ^= previous;
        }
        engine.input(&mixed);
        engine.input(&[index]);
        engine.input(dst);
        engine.input(&dst_len);
        previous = sha384::Hash::from_engine(engine).to_byte_array();
        chunk.copy_from_slice(&previous[..chunk.len()]);
    }
    uniform
}

/// Returns the two field elements of `hash_to_field`: each is [`L`] bytes of
/// `expand_message_xmd` as a big-endian number, modulo `p`.
pub(super) fn hash_to_field(message: &[u8], dst: &[u8]) -> [Fp; 2] {
    let uniform = expand_message_xmd(message, dst);
    let mut elements = [Fp::ZERO; 2];
    for (element, bytes) in elements.iter_mut().zip(uniform.as_chunks::<L>().0) {
        let (high, low) = bytes.split_at(L - FP_LEN);
        let mut high_bytes = [0; FP_LEN];
        high_bytes[FP_LEN - high.len()..].copy_from_slice(high);
        let mut low_bytes = [0; FP_LEN];
        low_bytes.copy_from_slice(low);
        *element = Fp::from_be_bytes_wide(&high_bytes, &low_bytes);
    }
    elements
}

fn g(x: Fp) -> Fp {
    x.square() * x + g1::B
}

/// Returns the point of the curve that the Shallue-van de Woestijne map of RFC 9380,
/// section 6.6.1 takes `u` to. The point need not be in G1.
pub(super) fn map_to_curve(u: Fp) -> Affine<Fp> {
    let c2 = -Fp::ONE;
    let c4 = -Fp::from_u64(3);

    let tv1 = u.square() * C1;
    let tv2 = Fp::ONE + tv1;
    let tv1 = Fp::ONE - tv1;
    let tv3 = (tv1 * tv2).invert();
    let tv4 = u * tv1 * tv3 * C3;
    let x1 = c2 - tv4;
    let x2 = c2 + tv4;
    let x3 = (tv2.square() * tv3).square() * c4 + Z;

    // One of the three is the x-coordinate of a point, for every `u`.
    let Some((x, y)) = [x1, x2, x3].into_iter().find_map(|x| g(x).sqrt().map(|y| (x, y))) else {
        return Affine::INFINITY;
    };
    if u.is_odd() == y.is_odd() {
        Affine::new(x, y)
    } else {
        Affine::new(x, -y)
    }
}

/// Returns the point of G1 that `message` is hashed to under `dst`.
pub(super) fn hash_to_g1(message: &[u8], dst: &[u8]) -> Affine<Fp> {
    let [u0, u1] = hash_to_field(message, dst);
    let sum = Jacobian::from(map_to_curve(u0)).add(&Jacobian::from(map_to_curve(u1)));
    // `1 - x` for the seed `x` takes every point of the curve into G1.
    sum.mul_seed_abs().add(&sum).to_affine()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls24_509::fp::tests::sample_elements;

    /// Whether RFC 9380, appendix H.1 accepts `z` for a curve with `A = 0`.
    fn is_valid_z(z: Fp) -> bool {
        let is_square = |a: Fp| a.sqrt().is_some();
        let h = -(z.square() * Fp::from_u64(3)) * (g(z) * Fp::from_u64(4)).invert();
        !g(z).is_zero()
            && !h.is_zero()
            && is_square(h)
            && (is_square(g(z)) || is_square(g(-z * Fp::from_u64(2).invert())))
    }

    #[test]
    fn constants_of_the_map_follow_from_the_curve() {
        // The search order is 1, -1, 2, -2, ...
        assert!(!is_valid_z(Fp::ONE));
        assert!(!is_valid_z(-Fp::ONE));
        assert!(is_valid_z(Z));

        assert_eq!(C1, g(Z));
        assert_eq!(C3.square(), -(Fp::from_u64(3) * Z.square() * C1));
        assert!(!C3.is_odd());
    }

    #[test]
    fn map_gives_a_point_of_the_curve_with_the_parity_of_its_input() {
        for u in sample_elements(20).into_iter().chain([Fp::ONE, -Fp::ONE]) {
            let point = map_to_curve(u);
            assert!(!point.infinity);
            assert_eq!(point.y.square(), g(point.x));
            assert_eq!(point.y.is_odd(), u.is_odd());
        }
    }

    #[test]
    fn map_inverts_zero_as_zero() {
        // At 0, 1/3 and -1/3 the map has nothing to invert, and gives the point of order 2.
        let third = Fp::from_u64(3).invert();
        for u in [Fp::ZERO, third, -third] {
            assert_eq!(map_to_curve(u), Affine::new(-Fp::ONE, Fp::ZERO));
        }
    }
}
