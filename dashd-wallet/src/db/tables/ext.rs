use super::TableSet;

/// The rows behind [`ExtStore`](dashd_wallet_api::ExtStore); `owner` is the table's name there.
pub(crate) const TABLES: TableSet = TableSet {
    owner: "ext",
    migrations: &["CREATE TABLE ext_kv (
        owner TEXT NOT NULL,
        key BLOB NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (owner, key)
    ) STRICT, WITHOUT ROWID;"],
};
