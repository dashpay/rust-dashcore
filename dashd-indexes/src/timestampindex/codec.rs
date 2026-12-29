// SPDX-License-Identifier: MIT

//! The timestamp index's row key and its iterator prefix.

use crate::{BlockHash, IndexError};

/// `BE32 time ‖ hash`, the hash in Core's `uint256` serialisation.
pub const KEY_LEN: usize = 36;

/// The row value: Core's serialised `true`.
// Core: v24.0.2 src/index/timestampindex.cpp:20-23
pub const VALUE: &[u8] = &[1];

/// Core's `CTimestampIndexKey`.
// Core: v24.0.2 src/index/timestampindex_types.h:40-72
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampKey {
    pub time: u32,
    pub hash: BlockHash,
}

/// Core's `CTimestampIndexIteratorKey`: the big-endian time a key starts with.
// Core: v24.0.2 src/index/timestampindex_types.h:14-38
pub fn iterator_key(time: u32) -> [u8; 4] {
    time.to_be_bytes()
}

impl TimestampKey {
    pub fn encode(&self) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[..4].copy_from_slice(&iterator_key(self.time));
        key[4..].copy_from_slice(self.hash.as_bytes());
        key
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes: &[u8; KEY_LEN] = bytes.try_into().map_err(|_| {
            IndexError::Corrupt(format!(
                "timestampindex key length {}, expected {KEY_LEN}",
                bytes.len()
            ))
        })?;
        let (time, hash) = bytes.split_first_chunk::<4>().expect("the key's length");
        let hash: [u8; 32] = hash.try_into().expect("32");
        Ok(Self {
            time: u32::from_be_bytes(*time),
            hash: BlockHash::from(hash),
        })
    }
}

#[cfg(test)]
mod tests {
    use dash_core_vectors::hex::parse_hex;

    use super::*;

    /// Dash mainnet's genesis block.
    const GENESIS: &str = "00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6";

    fn hash(b: u8) -> BlockHash {
        BlockHash::from([b; 32])
    }

    #[test]
    fn the_hash_is_cores_uint256_serialisation() {
        let key = TimestampKey {
            time: 0x0102_0304,
            hash: GENESIS.parse().unwrap(),
        };
        let mut want = parse_hex("01020304");
        let mut le = parse_hex(GENESIS);
        le.reverse();
        want.extend(le);
        assert_eq!(key.encode().to_vec(), want);
        assert_eq!(
            key.encode()[4..].to_vec(),
            parse_hex("b67a40f3cd5804437a108f105533739c37e6229bc1adcab385140b59fd0f0000")
        );
        assert_eq!(TimestampKey::decode(&key.encode()).unwrap(), key);
    }

    #[test]
    fn the_layout_is_big_endian_time_then_hash() {
        let mut hash_bytes = [0; 32];
        hash_bytes.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
        let key = TimestampKey {
            time: 0x5f5e_1000,
            hash: BlockHash::from(hash_bytes),
        };
        let want =
            parse_hex("5f5e1000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        assert_eq!(key.encode().to_vec(), want);
        assert_eq!(TimestampKey::decode(&want).unwrap(), key);
    }

    #[test]
    fn keys_sort_by_time_then_hash() {
        let key = |time, b| TimestampKey {
            time,
            hash: hash(b),
        };
        let mut keys = [key(0x100, 0), key(1, 2), key(2, 0), key(1, 1), key(u32::MAX, 0)];
        keys.sort_by_key(TimestampKey::encode);
        assert_eq!(keys, [key(1, 1), key(1, 2), key(2, 0), key(0x100, 0), key(u32::MAX, 0)]);
    }

    #[test]
    fn the_iterator_key_prefixes_the_key() {
        for time in [0, 1, 0x0102_0304, u32::MAX] {
            let key = TimestampKey {
                time,
                hash: hash(0xab),
            };
            assert!(key.encode().starts_with(&iterator_key(time)));
        }
        assert_eq!(iterator_key(0x0102_0304), [1, 2, 3, 4]);
    }

    #[test]
    fn a_wrong_length_is_corrupt() {
        let bytes = TimestampKey {
            time: 7,
            hash: hash(1),
        }
        .encode();
        for end in 0..KEY_LEN {
            let err = TimestampKey::decode(&bytes[..end]);
            assert!(matches!(err, Err(IndexError::Corrupt(_))), "length {end}");
        }
        let mut long = bytes.to_vec();
        long.push(0);
        assert!(matches!(TimestampKey::decode(&long), Err(IndexError::Corrupt(_))));
    }
}
