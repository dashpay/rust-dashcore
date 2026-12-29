// SPDX-License-Identifier: MIT

//! The spent index (Core's `SpentIndex`): spent output to its spender, its store, row codecs,
//! data object and reader.

pub mod codec;
pub mod data;
#[cfg(test)]
pub(crate) mod fixture;
pub mod reader;

use dashd_chainstate::subscriber::RowSchema;
use dashd_store::{Cf, CfProfile, CfSpec, DbSchema};

pub use data::SpentIndexData;
pub use reader::StoredSpentIndex;

/// The index's own store.
// Core: v24.0.2 src/index/spentindex.cpp:22-25
pub static SPENTINDEX_DB: DbSchema = DbSchema {
    name: "spentindex",
    version: 1,
    cfs: &[CfSpec::new("meta", CfProfile::Ordered), CfSpec::new("p", CfProfile::OrderedLarge)],
};

/// The locator.
pub const META: Cf = DbSchema::META;
/// One row per spent output, keyed by the output's transaction ID and index.
// Core: v24.0.2 src/index/spentindex.cpp:20
pub const SPENT: Cf = Cf::new(1);

// Core: v24.0.2 src/index/base.cpp:27
pub const BEST_BLOCK: &[u8] = b"B";

/// Keyed rows only: written in locator batches, journaled above the locator, deleted on rewind.
pub static SPENTINDEX_ROWS: RowSchema = RowSchema {
    height_cfs: &[],
    archive_cfs: &[],
    state_keys: &[],
    keyed_cfs: &[SPENT],
    inexact_cfs: &[],
    has_files: false,
    locator: (META, BEST_BLOCK),
};
