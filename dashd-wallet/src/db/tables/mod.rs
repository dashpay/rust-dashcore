//! The tables of each owner. An owner adds a file here and its line in [`ALL`], and never changes
//! a migration that was released.

mod core;
mod ext;

/// One owner's tables. The statements at `migrations[n]` take them from version `n` to `n + 1`.
#[derive(Clone, Copy)]
pub(crate) struct TableSet {
    pub owner: &'static str,
    pub migrations: &'static [&'static str],
}

impl TableSet {
    pub const fn version(&self) -> u32 {
        self.migrations.len() as u32
    }
}

/// `core` is first: its `schema_versions` takes the others' versions.
pub(crate) const ALL: &[TableSet] = &[core::TABLES, ext::TABLES];
