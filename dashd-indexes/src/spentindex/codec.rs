// SPDX-License-Identifier: MIT

//! The spent index's row key and value, byte for byte Core's serialisation.

use crate::addressindex::{AddressHash, AddressType};
use crate::{IndexError, SpentIndexKey, SpentIndexValue, Txid};

/// `txid ‖ LE32 index`, the txid in Core's `uint256` serialisation.
pub const KEY_LEN: usize = 36;

/// `txid ‖ LE32 input ‖ LE32 height ‖ LE64 amount ‖ type ‖ 20 address bytes`.
pub const VALUE_LEN: usize = 69;

fn exact<'a, const N: usize>(bytes: &'a [u8], what: &str) -> Result<&'a [u8; N], IndexError> {
    bytes.try_into().map_err(|_| {
        IndexError::Corrupt(format!("spentindex {what} length {}, expected {N}", bytes.len()))
    })
}

fn txid(bytes: &[u8]) -> Txid {
    Txid::from(<[u8; 32]>::try_from(bytes).expect("32"))
}

impl SpentIndexKey {
    /// Core's `CSpentIndexKey` serialisation.
    // Core: v24.0.2 src/index/spentindex_types.h:38
    pub fn encode(&self) -> [u8; KEY_LEN] {
        let mut key = [0; KEY_LEN];
        key[..32].copy_from_slice(self.txid.as_bytes());
        key[32..].copy_from_slice(&self.index.to_le_bytes());
        key
    }

    /// Decodes [`Self::encode`]'s bytes; any other length is [`IndexError::Corrupt`].
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = exact::<KEY_LEN>(bytes, "key")?;
        Ok(Self {
            txid: txid(&bytes[..32]),
            index: u32::from_le_bytes(bytes[32..].try_into().expect("4")),
        })
    }
}

impl SpentIndexValue {
    /// Core's `CSpentIndexValue` serialisation.
    // Core: v24.0.2 src/index/spentindex_types.h:75-78
    pub fn encode(&self) -> [u8; VALUE_LEN] {
        let mut value = [0; VALUE_LEN];
        value[..32].copy_from_slice(self.txid.as_bytes());
        value[32..36].copy_from_slice(&self.input_index.to_le_bytes());
        value[36..40].copy_from_slice(&self.height.to_le_bytes());
        value[40..48].copy_from_slice(&self.amount.to_le_bytes());
        value[48] = self.address_type as u8;
        value[49..].copy_from_slice(self.address_hash.as_bytes());
        value
    }

    /// Decodes [`Self::encode`]'s bytes from the first [`VALUE_LEN`], as Core's `Read` ignores
    /// what follows the value; fewer is [`IndexError::Corrupt`]. Core reads the address type
    /// unchecked, so a type byte other than 1 or 2 is [`AddressType::Unknown`], which prints as
    /// Core prints it: without an address.
    // Core: v24.0.2 src/dbwrapper.h:287-327; src/index/addressindex_types.h:25-31
    pub fn decode(bytes: &[u8]) -> Result<Self, IndexError> {
        let bytes = bytes.get(..VALUE_LEN).unwrap_or(bytes);
        let bytes = exact::<VALUE_LEN>(bytes, "value")?;
        let address_type = AddressType::try_from(bytes[48]).unwrap_or_default();
        Ok(Self {
            txid: txid(&bytes[..32]),
            input_index: u32::from_le_bytes(bytes[32..36].try_into().expect("4")),
            height: i32::from_le_bytes(bytes[36..40].try_into().expect("4")),
            amount: i64::from_le_bytes(bytes[40..48].try_into().expect("8")),
            address_type,
            address_hash: AddressHash::new(bytes[49..].try_into().expect("20")),
        })
    }
}

#[cfg(test)]
mod tests {
    use dash_core_vectors::hex::parse_hex;

    use super::*;

    /// Dash mainnet's genesis coinbase.
    const GENESIS_TX: &str = "e0028eb9648db56b1ac77cf090b99048a8007e2bb64b68f092c03c7f56a662c7";

    fn counting(from: u8) -> [u8; 32] {
        std::array::from_fn(|i| from + i as u8)
    }

    fn value(address_type: AddressType) -> SpentIndexValue {
        SpentIndexValue {
            txid: Txid::from(counting(0x20)),
            input_index: 0x0102_0304,
            height: 0x0506_0708,
            amount: -2,
            address_type,
            address_hash: AddressHash::new(std::array::from_fn(|i| 0xa0 + i as u8)),
        }
    }

    #[test]
    fn the_txid_is_cores_uint256_serialisation() {
        let key = SpentIndexKey {
            txid: GENESIS_TX.parse().unwrap(),
            index: 0,
        };
        let mut le = parse_hex(GENESIS_TX);
        le.reverse();
        assert_eq!(key.encode()[..32].to_vec(), le);
        assert_eq!(SpentIndexKey::decode(&key.encode()).unwrap(), key);
        let v = SpentIndexValue {
            txid: key.txid,
            ..value(AddressType::Unknown)
        };
        assert_eq!(v.encode()[..32].to_vec(), le);
    }

    #[test]
    fn the_key_layout_is_txid_then_le32_index() {
        let key = SpentIndexKey {
            txid: Txid::from(counting(0)),
            index: 0x0102_0304,
        };
        let want =
            parse_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04030201");
        assert_eq!(key.encode().to_vec(), want);
        assert_eq!(SpentIndexKey::decode(&want).unwrap(), key);
    }

    #[test]
    fn the_value_layout_matches_cores_fields_for_each_address_type() {
        for (address_type, byte) in [
            (AddressType::Unknown, "00"),
            (AddressType::P2pkOrP2pkh, "01"),
            (AddressType::P2sh, "02"),
        ] {
            let v = value(address_type);
            let want = parse_hex(&format!(
                "{}{}{}{}{byte}{}",
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "04030201",
                "08070605",
                "feffffffffffffff",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3",
            ));
            assert_eq!(v.encode().to_vec(), want);
            assert_eq!(SpentIndexValue::decode(&want).unwrap(), v);
        }
        let negative = SpentIndexValue {
            height: -1,
            amount: i64::MIN,
            ..value(AddressType::P2sh)
        };
        assert_eq!(negative.encode()[36..48], parse_hex("ffffffff0000000000000080")[..]);
        assert_eq!(SpentIndexValue::decode(&negative.encode()).unwrap(), negative);
    }

    #[test]
    fn a_wrong_key_length_or_a_short_value_is_corrupt() {
        let key = SpentIndexKey {
            txid: Txid::from(counting(1)),
            index: 7,
        }
        .encode()
        .to_vec();
        let v = value(AddressType::P2sh).encode().to_vec();
        for end in 0..KEY_LEN {
            assert!(matches!(SpentIndexKey::decode(&key[..end]), Err(IndexError::Corrupt(_))));
        }
        for end in 0..VALUE_LEN {
            assert!(matches!(SpentIndexValue::decode(&v[..end]), Err(IndexError::Corrupt(_))));
        }
        assert!(matches!(
            SpentIndexKey::decode(&[key.clone(), vec![0]].concat()),
            Err(IndexError::Corrupt(_))
        ));
    }

    #[test]
    fn a_value_reads_from_its_first_69_bytes_and_any_other_type_as_unknown() {
        let v = value(AddressType::P2sh);
        let long = [v.encode().to_vec(), vec![0xee; 5]].concat();
        assert_eq!(SpentIndexValue::decode(&long[..VALUE_LEN + 1]).unwrap(), v);
        assert_eq!(SpentIndexValue::decode(&long).unwrap(), v);
        for byte in [0, 3, 0x80, 0xff] {
            let mut odd = v.encode();
            odd[48] = byte;
            let want = SpentIndexValue {
                address_type: AddressType::Unknown,
                ..v
            };
            assert_eq!(SpentIndexValue::decode(&odd).unwrap(), want);
        }
    }
}
