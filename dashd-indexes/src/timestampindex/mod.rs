// SPDX-License-Identifier: MIT

//! The timestamp index (Core's `TimestampIndex`): block time to block hash, its store, row codec,
//! data object and reader.

pub mod codec;
pub mod data;
pub mod reader;

use dashd_chainstate::subscriber::RowSchema;
use dashd_store::{Cf, CfProfile, CfSpec, DbSchema};

pub use data::TimestampIndexData;
pub use reader::StoredTimestampIndex;

/// The index's own store.
// Core: v24.0.2 src/index/timestampindex.cpp:15-18
pub static TIMESTAMPINDEX_DB: DbSchema = DbSchema {
    name: "timestampindex",
    version: 1,
    cfs: &[CfSpec::new("meta", CfProfile::Ordered), CfSpec::new("s", CfProfile::OrderedLarge)],
};

/// The locator.
pub const META: Cf = DbSchema::META;
/// One row per indexed block above genesis, keyed by its time and hash.
// Core: v24.0.2 src/index/timestampindex.cpp:13
pub const TIMESTAMP: Cf = Cf::new(1);

// Core: v24.0.2 src/index/base.cpp:27
pub const BEST_BLOCK: &[u8] = b"B";

/// Keyed rows only: written in locator batches, journaled above the locator, deleted on rewind.
pub static TIMESTAMPINDEX_ROWS: RowSchema = RowSchema {
    height_cfs: &[],
    archive_cfs: &[],
    state_keys: &[],
    keyed_cfs: &[TIMESTAMP],
    inexact_cfs: &[],
    has_files: false,
    locator: (META, BEST_BLOCK),
};
