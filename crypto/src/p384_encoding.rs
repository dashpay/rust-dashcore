//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! The encodings of P-384 points and scalars this crate reads: the compressed point of SEC 1
//! and the big endian scalar.

use p384::PublicKey;

/// Length of a compressed P-384 point.
pub(crate) const COMPRESSED_POINT_LEN: usize = 49;

/// Length of a P-384 scalar.
pub(crate) const SCALAR_LEN: usize = 48;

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

#[cfg(test)]
pub(crate) mod test_utils {
    #[cfg(any(feature = "ml-dsa-ecdsa-p384", feature = "ml-kem-ecdh-p384"))]
    use p384::elliptic_curve::sec1::ToSec1Point;
    #[cfg(any(feature = "ml-dsa-ecdsa-p384", feature = "ml-kem-ecdh-p384"))]
    use p384::PublicKey;

    #[cfg(any(feature = "ml-dsa-ecdsa-p384", feature = "ml-kem-ecdh-p384"))]
    use super::SCALAR_LEN;

    /// The order of the curve, `n`, in hex.
    pub(crate) const ORDER: &str =
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
         581a0db248b0a77aecec196accc52973";

    /// The x coordinates from 1 to 16 of points of the curve. Python's Euler criterion on
    /// `x^3 - 3x + b` gives them.
    pub(crate) const SMALL_X_ON_THE_CURVE: [u8; 7] = [2, 3, 10, 11, 12, 13, 15];

    pub(crate) fn bytes(hex: &str) -> Vec<u8> {
        hex_conservative::decode_to_vec(hex).expect("decode hex")
    }

    /// Returns `encoded` with the uncompressed point after its first `prefix_len` bytes
    /// compressed. RFC 10073 and the Composite ML-KEM specification store that point
    /// uncompressed after the post-quantum half.
    #[cfg(any(feature = "ml-dsa-ecdsa-p384", feature = "ml-kem-ecdh-p384"))]
    pub(crate) fn compress_trailing_point(encoded: &[u8], prefix_len: usize) -> Vec<u8> {
        let (prefix, uncompressed) = encoded.split_at(prefix_len);
        assert_eq!(uncompressed.len(), 97, "the point is uncompressed");
        let point = PublicKey::from_sec1_bytes(uncompressed).expect("decode the point");
        [prefix, point.as_affine().to_sec1_point(true).as_bytes()].concat()
    }

    /// Returns `encoded` with the DER `ECPrivateKey` after its first `prefix_len` bytes replaced
    /// by its scalar. RFC 10073 and the Composite ML-KEM specification store the scalar in
    /// that wrapper, without a public key, after the seed of the post-quantum half.
    #[cfg(any(feature = "ml-dsa-ecdsa-p384", feature = "ml-kem-ecdh-p384"))]
    pub(crate) fn unwrap_trailing_scalar(encoded: &[u8], prefix_len: usize) -> Vec<u8> {
        let (prefix, der) = encoded.split_at(prefix_len);
        // SEQUENCE { INTEGER 1, OCTET STRING (48 bytes), [0] OID secp384r1 }
        let (header, rest) = der.split_at(7);
        assert_eq!(header, [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        let (scalar, curve) = rest.split_at(SCALAR_LEN);
        assert_eq!(curve, [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
        [prefix, scalar].concat()
    }
}
