//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! What the encodings of the two groups share: the flags in the three highest bits of the
//! first byte, and the choice between the two points of one x-coordinate.

use super::curve::Affine;
use super::field::SquareRoot;
use super::Bls24Error;

const FLAG_COMPRESSED: u8 = 0x80;
const FLAG_INFINITY: u8 = 0x40;
const FLAG_SIGN: u8 = 0x20;

/// The bits of the first byte that belong to the flags.
pub(super) const FLAG_MASK: u8 = FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN;

/// What the flags of a well-formed encoding say.
pub(super) enum Flags {
    Infinity,
    /// A point, with whether its y-coordinate is the larger of the two candidates.
    Point {
        larger_y: bool,
    },
}

/// Reads the flags of an encoding. An encoding of the point at infinity has no other bit set.
pub(super) fn read_flags(bytes: &[u8]) -> Result<Flags, Bls24Error> {
    let (first, rest) = bytes.split_first().ok_or(Bls24Error::InvalidLength(0))?;
    if first & FLAG_COMPRESSED == 0 {
        return Err(Bls24Error::NotCompressed);
    }
    let larger_y = first & FLAG_SIGN != 0;
    if first & FLAG_INFINITY == 0 {
        return Ok(Flags::Point {
            larger_y,
        });
    }
    if larger_y {
        return Err(Bls24Error::InfinityWithSign);
    }
    if first & !FLAG_MASK != 0 || rest.iter().any(|byte| *byte != 0) {
        return Err(Bls24Error::InfinityNotZero);
    }
    Ok(Flags::Infinity)
}

/// Returns the point of the curve `y^2 = x^3 + b` with this x-coordinate and this choice of
/// y-coordinate. The point need not be in the group of order `r`.
///
/// A y-coordinate of zero is taken with either choice. Its point has order 2, which no
/// group of order `r` has.
pub(super) fn point_from_x<F: SquareRoot>(
    x: F,
    b: F,
    larger_y: bool,
) -> Result<Affine<F>, Bls24Error> {
    let y = (x.square() * x + b).sqrt().ok_or(Bls24Error::NotOnCurve)?;
    if y.is_larger_than_negative() == larger_y {
        Ok(Affine::new(x, y))
    } else {
        Ok(Affine::new(x, -y))
    }
}

/// Returns the flags of the encoding of a point.
pub(super) fn flags_of<F: SquareRoot>(point: &Affine<F>) -> u8 {
    if point.infinity {
        FLAG_COMPRESSED | FLAG_INFINITY
    } else if point.y.is_larger_than_negative() {
        FLAG_COMPRESSED | FLAG_SIGN
    } else {
        FLAG_COMPRESSED
    }
}
