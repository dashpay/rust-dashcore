// SPDX-License-Identifier: MIT

//! Address-index types, their Core serialization and script classification.
//!
//! No store and no chainstate types, so the mempool can depend on this module later.

mod codec;
mod types;

pub use dash_consensus::script::{AddressType, address_bytes_from_script};
pub use types::{
    AddressHash, AddressIndexIteratorHeightKey, AddressIndexIteratorKey, AddressIndexKey,
    AddressUnspentKey, AddressUnspentValue, MempoolAddressDelta, MempoolAddressDeltaKey,
};
