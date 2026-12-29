// SPDX-License-Identifier: MIT

//! The address index (Core's `AddressIndex`): each address's history and unspent outputs, their
//! store, the history value codec, data object and reader.
//!
//! The keys, the unspent value and the script classifier are [`crate::addressindex`]'s, which
//! stays free of store and chainstate types.

pub mod data;
#[cfg(test)]
pub(crate) mod fixture;
pub mod reader;

use dashd_chainstate::subscriber::RowSchema;
use dashd_store::{Cf, CfProfile, CfSpec, DbSchema};

pub use data::AddressIndexData;
pub use reader::StoredAddressIndex;

use crate::IndexError;

/// The index's own store.
// Core: v24.0.2 src/index/addressindex.cpp:21-24
pub static ADDRESSINDEX_DB: DbSchema = DbSchema {
    name: "addressindex",
    version: 1,
    cfs: &[
        CfSpec::new("meta", CfProfile::Ordered),
        CfSpec::new("a", CfProfile::OrderedLarge),
        CfSpec::new("u", CfProfile::OrderedLarge),
    ],
};

/// The locator.
pub const META: Cf = DbSchema::META;
/// One row per receive and per spend, keyed by `AddressIndexKey`, valued by the amount.
// Core: v24.0.2 src/index/addressindex.cpp:18
pub const HISTORY: Cf = Cf::new(1);
/// One row per unspent output paying an address, keyed by `AddressUnspentKey`.
// Core: v24.0.2 src/index/addressindex.cpp:19
pub const UNSPENT: Cf = Cf::new(2);

// Core: v24.0.2 src/index/base.cpp:27
pub const BEST_BLOCK: &[u8] = b"B";

/// Keyed rows only: written in locator batches, journaled above the locator, deleted and restored
/// on rewind.
pub static ADDRESSINDEX_ROWS: RowSchema = RowSchema {
    height_cfs: &[],
    archive_cfs: &[],
    state_keys: &[],
    keyed_cfs: &[HISTORY, UNSPENT],
    inexact_cfs: &[],
    has_files: false,
    locator: (META, BEST_BLOCK),
};

/// The size of a history value.
pub const HISTORY_VALUE_LEN: usize = 8;

/// A history value: Core's bare `CAmount`, little-endian.
// Core: v24.0.2 src/index/addressindex.cpp:32-34
pub fn encode_history_value(amount: i64) -> [u8; HISTORY_VALUE_LEN] {
    amount.to_le_bytes()
}

/// Reads the first eight bytes as a little-endian amount. A shorter value is corrupt.
// Core: v24.0.2 src/index/addressindex.cpp:68-74; src/dbwrapper.h:205-215
pub fn decode_history_value(bytes: &[u8]) -> Result<i64, IndexError> {
    let amount = bytes.first_chunk::<HISTORY_VALUE_LEN>().ok_or_else(|| {
        IndexError::Corrupt(format!(
            "address history value: length {}, expected {HISTORY_VALUE_LEN}",
            bytes.len()
        ))
    })?;
    Ok(i64::from_le_bytes(*amount))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_value_reads_core_row_and_ignores_trailing_bytes() {
        let row = [8, 7, 6, 5, 4, 3, 2, 1];
        assert_eq!(encode_history_value(0x0102_0304_0506_0708), row);
        for amount in [0, 1, -1, -5_000, i64::MIN, i64::MAX] {
            assert_eq!(decode_history_value(&encode_history_value(amount)), Ok(amount));
        }
        assert_eq!(encode_history_value(-2), [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(decode_history_value(&row), Ok(0x0102_0304_0506_0708));
        assert_eq!(
            decode_history_value(&[&row[..], &[0xfa, 0x01]].concat()),
            Ok(0x0102_0304_0506_0708)
        );
        for len in 0..row.len() {
            let err = decode_history_value(&row[..len]);
            assert!(matches!(err, Err(IndexError::Corrupt(_))), "{len}: {err:?}");
        }
    }
}
