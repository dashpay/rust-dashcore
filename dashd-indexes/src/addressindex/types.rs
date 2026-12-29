// SPDX-License-Identifier: MIT

//! Address-index keys and values, and the mempool delta key.

use std::cmp::Ordering;

use dash_consensus::script::AddressType;

use crate::Txid;

/// Twenty address bytes in Core's `uint160` order.
// Core: v24.0.2 src/index/addressindex_types.h:66
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressHash([u8; 20]);

impl AddressHash {
    /// The width of Core's `uint160`.
    pub const LEN: usize = 20;

    /// Wraps address bytes already in Core's internal order.
    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Borrows the Core internal bytes.
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl From<[u8; 20]> for AddressHash {
    fn from(bytes: [u8; 20]) -> Self {
        Self::new(bytes)
    }
}

/// Core's `CAddressIndexKey`. The default is Core's null key.
// Core: v24.0.2 src/index/addressindex_types.h:95-127
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressIndexKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: AddressHash,
    /// `m_block_height`.
    pub block_height: i32,
    /// `m_block_tx_pos`.
    pub block_tx_pos: u32,
    /// `m_tx_hash`.
    pub tx_hash: Txid,
    /// `m_tx_index`.
    pub tx_index: u32,
    /// `m_tx_spent`.
    pub tx_spent: bool,
}

/// Core's `CAddressIndexIteratorKey`: the type and address prefix of `AddressIndexKey`.
// Core: v24.0.2 src/index/addressindex_types.h:158-174
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressIndexIteratorKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: AddressHash,
}

/// Core's `CAddressIndexIteratorHeightKey`: `AddressIndexIteratorKey` plus a height.
// Core: v24.0.2 src/index/addressindex_types.h:194-213
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressIndexIteratorHeightKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: AddressHash,
    /// `m_block_height`.
    pub block_height: i32,
}

/// Core's `CAddressUnspentKey`. The default is Core's null key.
// Core: v24.0.2 src/index/addressindex_types.h:235-257
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressUnspentKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: AddressHash,
    /// `m_tx_hash`.
    pub tx_hash: Txid,
    /// `m_tx_index`.
    pub tx_index: u32,
}

/// Core's `CAddressUnspentValue`.
// Core: v24.0.2 src/index/addressindex_types.h:281-306
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressUnspentValue {
    /// `m_amount`, Core's `CAmount`.
    pub amount: i64,
    /// `m_tx_script`.
    pub tx_script: Vec<u8>,
    /// `m_block_height`.
    pub block_height: i32,
}

impl Default for AddressUnspentValue {
    /// Core's `SetNull`: amount `-1`, an empty script and height 0.
    // Core: v24.0.2 src/index/addressindex_types.h:295-300
    fn default() -> Self {
        Self {
            amount: -1,
            tx_script: Vec::new(),
            block_height: 0,
        }
    }
}

impl AddressUnspentValue {
    /// Core's `IsNull`: the amount is `-1`.
    // Core: v24.0.2 src/index/addressindex_types.h:302
    pub fn is_null(&self) -> bool {
        self.amount == -1
    }
}

/// Core's `CMempoolAddressDelta`.
// Core: v24.0.2 src/index/addressindex_types.h:40-61
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolAddressDelta {
    /// `m_time`, a `std::chrono::seconds` count.
    pub time: i64,
    /// `m_amount`, Core's `CAmount`.
    pub amount: i64,
    /// `m_prev_hash`. Null when the delta names no previous output.
    pub prev_hash: Txid,
    /// `m_prev_out`.
    pub prev_out: u32,
}

/// Core's `CMempoolAddressDeltaKey`.
///
/// The default leaves the txid null, the index 0 and `tx_spent` false, as Core's
/// address-only constructor does.
// Core: v24.0.2 src/index/addressindex_types.h:63-83
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MempoolAddressDeltaKey {
    /// `m_address_type`.
    pub address_type: AddressType,
    /// `m_address_bytes`.
    pub address_bytes: AddressHash,
    /// `m_tx_hash`.
    pub tx_hash: Txid,
    /// `m_tx_index`.
    pub tx_index: u32,
    /// `m_tx_spent`.
    pub tx_spent: bool,
}

impl PartialOrd for MempoolAddressDeltaKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// Core: v24.0.2 src/index/addressindex_types.h:85-93 CMempoolAddressDeltaKeyCompare
impl Ord for MempoolAddressDeltaKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.address_type, self.address_bytes, self.tx_hash, self.tx_index, self.tx_spent).cmp(&(
            other.address_type,
            other.address_bytes,
            other.tx_hash,
            other.tx_index,
            other.tx_spent,
        ))
    }
}

#[cfg(test)]
mod tests {
    use dash_types::Numeric as _;

    use super::*;

    fn key(
        address_type: AddressType,
        address_bytes: [u8; 20],
        tx_hash: [u8; 32],
        tx_index: u32,
        tx_spent: bool,
    ) -> MempoolAddressDeltaKey {
        MempoolAddressDeltaKey {
            address_type,
            address_bytes: AddressHash::new(address_bytes),
            tx_hash: Txid::from_lendian(tx_hash),
            tx_index,
            tx_spent,
        }
    }

    #[test]
    fn mempool_delta_key_ord_matches_core_comparator() {
        let zero_addr = [0; 20];
        let zero_tx = [0; 32];
        let mut addr_01 = [0; 20];
        addr_01[1] = 1;
        let mut addr_10 = [0; 20];
        addr_10[0] = 1;
        let mut tx_01 = [0; 32];
        tx_01[1] = 1;
        let mut tx_10 = [0; 32];
        tx_10[0] = 1;
        let p2pk = AddressType::P2pkOrP2pkh;
        let cases = [
            (
                key(AddressType::Unknown, zero_addr, zero_tx, 0, false),
                key(p2pk, zero_addr, zero_tx, 0, false),
                Ordering::Less,
            ),
            (
                key(p2pk, zero_addr, zero_tx, 0, false),
                key(AddressType::P2sh, zero_addr, zero_tx, 0, false),
                Ordering::Less,
            ),
            (
                key(AddressType::P2sh, zero_addr, zero_tx, 0, false),
                key(AddressType::Unknown, [0xff; 20], [0xff; 32], u32::MAX, true),
                Ordering::Greater,
            ),
            (
                key(p2pk, addr_01, zero_tx, 0, false),
                key(p2pk, addr_10, zero_tx, 0, false),
                Ordering::Less,
            ),
            (
                key(p2pk, zero_addr, tx_01, 0, false),
                key(p2pk, zero_addr, tx_10, 0, false),
                Ordering::Less,
            ),
            (
                key(p2pk, zero_addr, zero_tx, 1, false),
                key(p2pk, zero_addr, zero_tx, 256, false),
                Ordering::Less,
            ),
            (
                key(p2pk, zero_addr, zero_tx, 256, true),
                key(p2pk, zero_addr, zero_tx, 1, false),
                Ordering::Greater,
            ),
            (
                key(p2pk, zero_addr, zero_tx, 4, false),
                key(p2pk, zero_addr, zero_tx, 4, true),
                Ordering::Less,
            ),
            (
                key(AddressType::P2sh, addr_01, tx_10, 7, true),
                key(AddressType::P2sh, addr_01, tx_10, 7, true),
                Ordering::Equal,
            ),
        ];
        for (left, right, ordering) in cases {
            assert_eq!(left.cmp(&right), ordering);
            assert_eq!(right.cmp(&left), ordering.reverse());
        }
    }

    #[test]
    fn unspent_null_is_amount_minus_one() {
        assert!(AddressUnspentValue::default().is_null());
        assert!(
            AddressUnspentValue {
                amount: -1,
                tx_script: vec![1],
                block_height: 3,
            }
            .is_null()
        );
        assert!(
            !AddressUnspentValue {
                amount: 0,
                tx_script: Vec::new(),
                block_height: 0,
            }
            .is_null()
        );
    }
}
