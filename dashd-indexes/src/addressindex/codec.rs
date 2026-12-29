// SPDX-License-Identifier: MIT

//! On-disk bytes of the address-index keys and the unspent value.

use dash_consensus::primitives::{read_compact_size, write_bytes};
use dash_consensus::script::AddressType;
use dash_types::Numeric as _;

use super::types::{
    AddressHash, AddressIndexIteratorHeightKey, AddressIndexIteratorKey, AddressIndexKey,
    AddressUnspentKey, AddressUnspentValue,
};
use crate::{IndexError, Txid};

fn length_err(name: &str, got: usize, expected: usize) -> IndexError {
    IndexError::Corrupt(format!("{name}: length {got}, expected {expected}"))
}

fn type_err(name: &str) -> IndexError {
    IndexError::Corrupt(format!("{name}: bad type byte"))
}

fn corrupt(name: &str, detail: &str) -> IndexError {
    IndexError::Corrupt(format!("{name}: {detail}"))
}

fn require_len<'a>(bytes: &'a [u8], len: usize, name: &str) -> Result<&'a [u8], IndexError> {
    if bytes.len() != len {
        return Err(length_err(name, bytes.len(), len));
    }
    Ok(bytes)
}

fn read_array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

fn type_and_address(bytes: &[u8], name: &str) -> Result<(AddressType, AddressHash), IndexError> {
    let address_type = AddressType::try_from(bytes[0]).map_err(|_| type_err(name))?;
    Ok((address_type, AddressHash::new(read_array(bytes, 1))))
}

fn write_type_and_address(out: &mut [u8], address_type: AddressType, address_bytes: &AddressHash) {
    out[0] = address_type as u8;
    out[1..21].copy_from_slice(address_bytes.as_bytes());
}

fn read_i64(input: &mut &[u8], name: &str) -> Result<i64, IndexError> {
    let (chunk, rest) =
        input.split_first_chunk::<8>().ok_or_else(|| corrupt(name, "truncated amount"))?;
    *input = rest;
    Ok(i64::from_le_bytes(*chunk))
}

fn read_i32(input: &mut &[u8], name: &str) -> Result<i32, IndexError> {
    let (chunk, rest) =
        input.split_first_chunk::<4>().ok_or_else(|| corrupt(name, "truncated height"))?;
    *input = rest;
    Ok(i32::from_le_bytes(*chunk))
}

fn read_script(input: &mut &[u8], name: &str) -> Result<Vec<u8>, IndexError> {
    let len = read_compact_size(input, true)
        .map_err(|err| IndexError::Corrupt(format!("{name}: {err}")))?;
    let len = usize::try_from(len).map_err(|_| corrupt(name, "script length"))?;
    if input.len() < len {
        return Err(corrupt(name, "truncated script"));
    }
    let (script, rest) = input.split_at(len);
    *input = rest;
    Ok(script.to_vec())
}

impl AddressIndexKey {
    /// Serialized size of `CAddressIndexKey`.
    // Core: v24.0.2 src/index/addressindex_types.h:130
    pub const LEN: usize = 66;

    /// Type, address, big-endian height, big-endian position, txid, little-endian index, spent.
    // Core: v24.0.2 src/index/addressindex_types.h:132-143
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        write_type_and_address(&mut out, self.address_type, &self.address_bytes);
        out[21..25].copy_from_slice(&self.block_height.to_be_bytes());
        out[25..29].copy_from_slice(&self.block_tx_pos.to_be_bytes());
        out[29..61].copy_from_slice(self.tx_hash.as_bytes());
        out[61..65].copy_from_slice(&self.tx_index.to_le_bytes());
        out[65] = u8::from(self.tx_spent);
        out
    }

    /// Decodes one key. A wrong length or a type byte other than 0, 1 or 2 is corrupt.
    /// Any non-zero spent byte is `true`.
    // Core: v24.0.2 src/index/addressindex_types.h:145-155
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = require_len(bytes, Self::LEN, "AddressIndexKey")?;
        let (address_type, address_bytes) = type_and_address(bytes, "AddressIndexKey")?;
        Ok(Self {
            address_type,
            address_bytes,
            block_height: i32::from_be_bytes(read_array(bytes, 21)),
            block_tx_pos: u32::from_be_bytes(read_array(bytes, 25)),
            tx_hash: Txid::from_lendian(read_array(bytes, 29)),
            tx_index: u32::from_le_bytes(read_array(bytes, 61)),
            tx_spent: bytes[65] != 0,
        })
    }
}

impl AddressIndexIteratorKey {
    /// Serialized size of `CAddressIndexIteratorKey`.
    // Core: v24.0.2 src/index/addressindex_types.h:177
    pub const LEN: usize = 21;

    /// Type and address, the prefix of `AddressIndexKey`.
    // Core: v24.0.2 src/index/addressindex_types.h:179-184
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        write_type_and_address(&mut out, self.address_type, &self.address_bytes);
        out
    }

    /// Decodes one prefix. A wrong length or a bad type byte is corrupt.
    // Core: v24.0.2 src/index/addressindex_types.h:186-191
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = require_len(bytes, Self::LEN, "AddressIndexIteratorKey")?;
        let (address_type, address_bytes) = type_and_address(bytes, "AddressIndexIteratorKey")?;
        Ok(Self {
            address_type,
            address_bytes,
        })
    }
}

impl AddressIndexIteratorHeightKey {
    /// Serialized size of `CAddressIndexIteratorHeightKey`.
    // Core: v24.0.2 src/index/addressindex_types.h:216
    pub const LEN: usize = 25;

    /// Type, address and big-endian height.
    // Core: v24.0.2 src/index/addressindex_types.h:218-224
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        write_type_and_address(&mut out, self.address_type, &self.address_bytes);
        out[21..].copy_from_slice(&self.block_height.to_be_bytes());
        out
    }

    /// Decodes one height prefix. A wrong length or a bad type byte is corrupt.
    // Core: v24.0.2 src/index/addressindex_types.h:226-232
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = require_len(bytes, Self::LEN, "AddressIndexIteratorHeightKey")?;
        let (address_type, address_bytes) =
            type_and_address(bytes, "AddressIndexIteratorHeightKey")?;
        Ok(Self {
            address_type,
            address_bytes,
            block_height: i32::from_be_bytes(read_array(bytes, 21)),
        })
    }
}

impl AddressUnspentKey {
    /// Serialized size of `CAddressUnspentKey`.
    // Core: v24.0.2 src/index/addressindex_types.h:260
    pub const LEN: usize = 57;

    /// Type, address, txid and little-endian index.
    // Core: v24.0.2 src/index/addressindex_types.h:262-269
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        write_type_and_address(&mut out, self.address_type, &self.address_bytes);
        out[21..53].copy_from_slice(self.tx_hash.as_bytes());
        out[53..].copy_from_slice(&self.tx_index.to_le_bytes());
        out
    }

    /// Decodes one unspent key. A wrong length or a bad type byte is corrupt.
    // Core: v24.0.2 src/index/addressindex_types.h:271-278
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = require_len(bytes, Self::LEN, "AddressUnspentKey")?;
        let (address_type, address_bytes) = type_and_address(bytes, "AddressUnspentKey")?;
        Ok(Self {
            address_type,
            address_bytes,
            tx_hash: Txid::from_lendian(read_array(bytes, 21)),
            tx_index: u32::from_le_bytes(read_array(bytes, 53)),
        })
    }
}

impl AddressUnspentValue {
    /// Amount, script with its compact-size length, and little-endian height.
    // Core: v24.0.2 src/index/addressindex_types.h:305
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.tx_script.len());
        out.extend_from_slice(&self.amount.to_le_bytes());
        write_bytes(&self.tx_script, &mut out);
        out.extend_from_slice(&self.block_height.to_le_bytes());
        out
    }

    /// Decodes one value. A short buffer or a bad compact size is corrupt. Extra bytes are ignored.
    // Core: v24.0.2 src/index/addressindex_types.h:305; src/dbwrapper.h:205-215
    pub fn decode(mut bytes: &[u8]) -> Result<Self, IndexError> {
        let amount = read_i64(&mut bytes, "AddressUnspentValue")?;
        let tx_script = read_script(&mut bytes, "AddressUnspentValue")?;
        let block_height = read_i32(&mut bytes, "AddressUnspentValue")?;
        Ok(Self {
            amount,
            tx_script,
            block_height,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txid(bytes: [u8; 32]) -> Txid {
        Txid::from_lendian(bytes)
    }

    fn layout_key() -> AddressIndexKey {
        AddressIndexKey {
            address_type: AddressType::P2pkOrP2pkh,
            address_bytes: AddressHash::new(std::array::from_fn(|i| 0xa0 + i as u8)),
            block_height: 0x0102_0304,
            block_tx_pos: 0x0506_0708,
            tx_hash: txid(std::array::from_fn(|i| 0x20 + i as u8)),
            tx_index: 0x090a_0b0c,
            tx_spent: true,
        }
    }

    fn hand_built_index_key() -> [u8; 66] {
        let mut out = [0; 66];
        out[0] = 1;
        for (i, byte) in out[1..21].iter_mut().enumerate() {
            *byte = 0xa0 + i as u8;
        }
        out[21..25].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        out[25..29].copy_from_slice(&[0x05, 0x06, 0x07, 0x08]);
        for (i, byte) in out[29..61].iter_mut().enumerate() {
            *byte = 0x20 + i as u8;
        }
        out[61..65].copy_from_slice(&[0x0c, 0x0b, 0x0a, 0x09]);
        out[65] = 1;
        out
    }

    #[test]
    fn index_key_layout_round_trips_and_prefixes_match() {
        let key = layout_key();
        let bytes = key.encode();
        assert_eq!(bytes, hand_built_index_key());
        assert_eq!(AddressIndexKey::decode(&bytes).unwrap(), key);

        let iter = AddressIndexIteratorKey {
            address_type: key.address_type,
            address_bytes: key.address_bytes,
        };
        assert_eq!(iter.encode().as_slice(), &bytes[..AddressIndexIteratorKey::LEN]);
        assert_eq!(AddressIndexIteratorKey::decode(&bytes[..21]).unwrap(), iter);

        let height = AddressIndexIteratorHeightKey {
            address_type: key.address_type,
            address_bytes: key.address_bytes,
            block_height: key.block_height,
        };
        assert_eq!(height.encode().as_slice(), &bytes[..AddressIndexIteratorHeightKey::LEN]);
        assert_eq!(AddressIndexIteratorHeightKey::decode(&bytes[..25]).unwrap(), height);
    }

    #[test]
    fn fixed_keys_round_trip_edge_values() {
        for (height, spent) in
            [(0, false), (1, true), (-1, false), (i32::MIN, true), (i32::MAX, false)]
        {
            let key = AddressIndexKey {
                address_type: AddressType::P2sh,
                address_bytes: AddressHash::new([0xff; 20]),
                block_height: height,
                block_tx_pos: u32::MAX,
                tx_hash: txid([0x7f; 32]),
                tx_index: u32::MAX,
                tx_spent: spent,
            };
            assert_eq!(AddressIndexKey::decode(&key.encode()).unwrap(), key);
            let iter = AddressIndexIteratorKey {
                address_type: key.address_type,
                address_bytes: key.address_bytes,
            };
            assert_eq!(AddressIndexIteratorKey::decode(&iter.encode()).unwrap(), iter);
            let height_key = AddressIndexIteratorHeightKey {
                address_type: key.address_type,
                address_bytes: key.address_bytes,
                block_height: height,
            };
            assert_eq!(
                AddressIndexIteratorHeightKey::decode(&height_key.encode()).unwrap(),
                height_key
            );
        }
        let unspent = AddressUnspentKey {
            address_type: AddressType::Unknown,
            address_bytes: AddressHash::new(std::array::from_fn(|i| i as u8)),
            tx_hash: txid(std::array::from_fn(|i| 255 - i as u8)),
            tx_index: 0x0102_0304,
        };
        let unspent_bytes = unspent.encode();
        assert_eq!(unspent_bytes[0], 0);
        assert_eq!(&unspent_bytes[53..], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(AddressUnspentKey::decode(&unspent_bytes).unwrap(), unspent);
    }

    #[test]
    fn nonzero_spent_byte_is_true() {
        let mut bytes = layout_key().encode();
        bytes[65] = 2;
        let decoded = AddressIndexKey::decode(&bytes).unwrap();
        assert!(decoded.tx_spent);
        assert_eq!(decoded.encode()[65], 1);
    }

    fn reject_len_and_type(
        name: &str,
        len: usize,
        decode: impl Fn(&[u8]) -> Result<(), IndexError>,
    ) {
        let mut bytes = vec![1u8; len];
        for n in 0..len {
            let err = decode(&bytes[..n]).unwrap_err();
            assert!(err.to_string().contains(name), "{name} length {n}: {err}");
        }
        bytes.push(0);
        let err = decode(&bytes).unwrap_err();
        assert!(err.to_string().contains(name), "{name} long: {err}");
        bytes.pop();
        for bad in [3u8, 255] {
            bytes[0] = bad;
            let err = decode(&bytes).unwrap_err();
            assert!(err.to_string().contains(name), "{name} type {bad}: {err}");
            assert!(err.to_string().contains("bad type byte"), "{err}");
        }
    }

    #[test]
    fn codecs_reject_wrong_lengths_and_bad_type_bytes() {
        reject_len_and_type("AddressIndexKey", AddressIndexKey::LEN, |b| {
            AddressIndexKey::decode(b).map(|_| ())
        });
        reject_len_and_type("AddressIndexIteratorKey", AddressIndexIteratorKey::LEN, |b| {
            AddressIndexIteratorKey::decode(b).map(|_| ())
        });
        reject_len_and_type(
            "AddressIndexIteratorHeightKey",
            AddressIndexIteratorHeightKey::LEN,
            |b| AddressIndexIteratorHeightKey::decode(b).map(|_| ()),
        );
        reject_len_and_type("AddressUnspentKey", AddressUnspentKey::LEN, |b| {
            AddressUnspentKey::decode(b).map(|_| ())
        });
    }

    fn index_key(
        address_type: AddressType,
        address_first: [u8; 2],
        block_height: i32,
        block_tx_pos: u32,
        tx_first: [u8; 2],
        tx_index: u32,
        tx_spent: bool,
    ) -> AddressIndexKey {
        let mut address = [0; 20];
        address[..2].copy_from_slice(&address_first);
        let mut tx = [0; 32];
        tx[..2].copy_from_slice(&tx_first);
        AddressIndexKey {
            address_type,
            address_bytes: AddressHash::new(address),
            block_height,
            block_tx_pos,
            tx_hash: txid(tx),
            tx_index,
            tx_spent,
        }
    }

    #[test]
    fn encoded_index_keys_sort_as_leveldb_does() {
        let zero = [0, 0];
        let p2pk = AddressType::P2pkOrP2pkh;
        // Core: v24.0.2 src/index/addressindex_types.h:132-143
        let ordered = [
            index_key(AddressType::Unknown, zero, 0, 0, zero, 0, false),
            index_key(AddressType::Unknown, zero, 0, 0, zero, 0, true),
            index_key(AddressType::Unknown, zero, 0, 0, zero, 256, false),
            index_key(AddressType::Unknown, zero, 0, 0, zero, 1, false),
            index_key(AddressType::Unknown, zero, 0, 0, [0, 1], 0, false),
            index_key(AddressType::Unknown, zero, 0, 0, [1, 0], 0, false),
            index_key(AddressType::Unknown, zero, 0, 1, zero, 0, false),
            index_key(AddressType::Unknown, zero, 0, 256, zero, 0, false),
            index_key(AddressType::Unknown, zero, 1, 0, zero, 0, false),
            index_key(AddressType::Unknown, zero, 256, 0, zero, 0, false),
            index_key(AddressType::Unknown, zero, -1, 0, zero, 0, false),
            index_key(AddressType::Unknown, [0, 1], 0, 0, zero, 0, false),
            index_key(AddressType::Unknown, [1, 0], 0, 0, zero, 0, false),
            index_key(p2pk, zero, 0, 0, zero, 0, false),
            index_key(AddressType::P2sh, zero, 0, 0, zero, 0, false),
        ];
        let mut shuffled = ordered;
        shuffled.swap(0, 14);
        shuffled.swap(3, 9);
        shuffled.swap(5, 11);
        shuffled.sort_by_key(|key| key.encode());
        assert_eq!(shuffled, ordered);
        for pair in ordered.windows(2) {
            assert!(pair[0].encode().as_slice() < pair[1].encode().as_slice());
        }
    }

    #[test]
    fn unspent_value_reads_core_row_and_ignores_trailing_bytes() {
        let value = AddressUnspentValue {
            amount: 0x0102_0304_0506_0708,
            tx_script: vec![0x51, 0x52],
            block_height: 0x0a0b_0c0d,
        };
        let expect: &[u8] = &[
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x02, 0x51, 0x52, 0x0d, 0x0c, 0x0b,
            0x0a,
        ];
        assert_eq!(value.encode(), expect);
        assert_eq!(AddressUnspentValue::decode(expect).unwrap(), value);
        assert_eq!(AddressUnspentValue::decode(&[expect, &[0xfa, 0x01]].concat()).unwrap(), value);
        assert!(matches!(
            AddressUnspentValue::decode(&expect[..expect.len() - 1]),
            Err(IndexError::Corrupt(_))
        ));

        let empty = AddressUnspentValue {
            amount: -1,
            tx_script: Vec::new(),
            block_height: -1,
        };
        let empty_bytes = empty.encode();
        assert_eq!(
            empty_bytes,
            [0xff; 8].into_iter().chain([0]).chain([0xff; 4]).collect::<Vec<_>>()
        );
        assert_eq!(AddressUnspentValue::decode(&empty_bytes).unwrap(), empty);

        let script = vec![0xab; 253];
        let wide = AddressUnspentValue {
            amount: 1,
            tx_script: script.clone(),
            block_height: 2,
        };
        let wide_bytes = wide.encode();
        assert_eq!(&wide_bytes[8..11], &[0xfd, 0xfd, 0x00]);
        assert_eq!(&wide_bytes[11..11 + 253], script.as_slice());
        assert_eq!(AddressUnspentValue::decode(&wide_bytes).unwrap(), wide);

        for amount in [0, 1, -2, i64::MIN, i64::MAX] {
            let value = AddressUnspentValue {
                amount,
                tx_script: vec![0, 1, 2, 255],
                block_height: i32::MIN,
            };
            assert_eq!(AddressUnspentValue::decode(&value.encode()).unwrap(), value);
        }
    }

    #[test]
    fn unspent_value_rejects_bad_lengths() {
        let good = AddressUnspentValue {
            amount: 9,
            tx_script: vec![1, 2, 3],
            block_height: 4,
        }
        .encode();
        for n in 0..good.len() {
            let err = AddressUnspentValue::decode(&good[..n]).unwrap_err();
            assert!(err.to_string().contains("AddressUnspentValue"), "{n}: {err}");
        }
        let mut short_script = vec![0; 8];
        short_script.push(5);
        short_script.extend_from_slice(&[1, 2]);
        assert!(AddressUnspentValue::decode(&short_script).is_err());

        let mut non_canonical = vec![0; 8];
        non_canonical.extend_from_slice(&[0xfd, 0x01, 0x00, 0x11, 0, 0, 0, 0]);
        let err = AddressUnspentValue::decode(&non_canonical).unwrap_err();
        assert!(err.to_string().contains("AddressUnspentValue"), "{err}");

        let mut too_large = vec![0; 8];
        too_large.push(0xfe);
        too_large.extend_from_slice(&(0x0200_0001u32).to_le_bytes());
        assert!(AddressUnspentValue::decode(&too_large).is_err());
    }
}
