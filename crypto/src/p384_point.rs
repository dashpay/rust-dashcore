//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The one encoding of a P-384 point this crate reads: the compressed point of SEC 1.

use p384::PublicKey;

/// Length of a compressed P-384 point.
pub(crate) const COMPRESSED_POINT_LEN: usize = 49;

/// The first byte of a compressed point whose y coordinate is even.
pub(crate) const COMPRESSED_EVEN_Y: u8 = 0x02;

/// The first byte of a compressed point whose y coordinate is odd.
pub(crate) const COMPRESSED_ODD_Y: u8 = 0x03;

/// Decodes a compressed point of the curve. The point at infinity has no such encoding.
pub(crate) fn decode_compressed_point(bytes: &[u8]) -> Option<PublicKey> {
    // SEC 1 has a compact form of this length, which the decoder would read.
    if !matches!(bytes.first(), Some(&(COMPRESSED_EVEN_Y | COMPRESSED_ODD_Y))) {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}
