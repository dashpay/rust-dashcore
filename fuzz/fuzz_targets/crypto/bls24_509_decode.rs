use dashcore_crypto::bls24_509::{Bls24Error, G1_LEN, G1Point, G2_LEN, G2Point};
use honggfuzz::fuzz;

/// The order of both groups, big-endian.
const ORDER: [u8; 52] = [
    0x01, 0x00, 0x00, 0x0f, 0xff, 0xf8, 0x70, 0xff, 0x91, 0xce, 0x19, 0x5d, 0xb5, 0xb6, 0xf3, 0xeb,
    0xd1, 0xe0, 0x8c, 0x94, 0xc9, 0xe1, 0x93, 0xb7, 0x24, 0xed, 0x58, 0xb9, 0x07, 0xff, 0x7c, 0x31,
    0x1a, 0x80, 0xd7, 0xca, 0xbc, 0x64, 0x77, 0x46, 0xae, 0x3e, 0xcb, 0x62, 0x7c, 0x94, 0x39, 0x98,
    0x45, 0x7f, 0xe0, 0x01,
];

const FLAG_COMPRESSED: u8 = 0x80;
const FLAG_INFINITY: u8 = 0x40;
const FLAG_SIGN: u8 = 0x20;

/// Checks what holds for every string of bytes: it decodes only as the one encoding of a
/// point that the group order takes to infinity.
macro_rules! check_decoding {
    ($point:ty, $len:expr, $data:expr) => {
        match <$point>::from_bytes($data) {
            Ok(point) => {
                assert_eq!($data.len(), $len);
                assert_eq!(point.to_bytes().as_slice(), $data);
                assert_eq!(point.is_infinity(), $data[0] & FLAG_INFINITY != 0);
                assert!(point.mul_public(&ORDER).is_infinity());
            }
            Err(Bls24Error::InvalidLength(len)) => {
                assert_eq!(len, $data.len());
                assert_ne!(len, $len);
            }
            Err(Bls24Error::NotCompressed) => assert_eq!($data[0] & FLAG_COMPRESSED, 0),
            Err(_) => assert_eq!($data.len(), $len),
        }
    };
}

/// Checks the encodings around a point of the group: its own, the one with the other
/// y-coordinate and the ones with a flag that no encoding of the point has.
macro_rules! check_point {
    ($point:ty, $scalar:expr, $flags:expr) => {
        let point = <$point>::generator().mul_public($scalar);
        let encoding = point.to_bytes();
        assert_eq!(<$point>::from_bytes(&encoding), Ok(point));

        let mut flagged = encoding;
        flagged[0] ^= $flags & (FLAG_COMPRESSED | FLAG_INFINITY | FLAG_SIGN);
        let decoded = <$point>::from_bytes(&flagged);
        if flagged == encoding {
            assert_eq!(decoded, Ok(point));
        } else if point.is_infinity()
            || flagged[0] & (FLAG_COMPRESSED | FLAG_INFINITY) != FLAG_COMPRESSED
        {
            assert!(decoded.is_err());
        } else {
            assert_eq!(decoded, Ok(point.neg()));
        }
    };
}

fn do_test(data: &[u8]) {
    check_decoding!(G1Point, G1_LEN, data);
    check_decoding!(G2Point, G2_LEN, data);
    if let Some(prefix) = data.get(..G1_LEN) {
        check_decoding!(G1Point, G1_LEN, prefix);
    }
    if let Some(prefix) = data.get(..G2_LEN) {
        check_decoding!(G2Point, G2_LEN, prefix);
    }
    if let Some((flags, scalar)) = data.split_first() {
        let scalar = &scalar[..scalar.len().min(8)];
        check_point!(G1Point, scalar, *flags);
        check_point!(G2Point, scalar, *flags);
    }
}

fn main() {
    loop {
        fuzz!(|data| {
            do_test(data);
        });
    }
}

#[cfg(all(test, fuzzing))]
mod tests {
    use super::*;

    #[test]
    fn duplicate_crash() {
        do_test(&[0xc0; G1_LEN]);
    }
}
