use std::collections::BTreeMap;

use rusqlite::{Connection, TransactionBehavior};

use super::tables::TableSet;

#[derive(Debug, thiserror::Error)]
pub(crate) enum MigrateError {
    #[error("Wallet file was written by a newer version (owner {owner}, version {version})")]
    Newer {
        owner: String,
        version: u32,
    },
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
}

/// The version of each owner's tables. A file with a newer owner, or one this program does not
/// have, is an error.
pub(super) fn known_versions(
    conn: &Connection,
    sets: &[TableSet],
) -> Result<BTreeMap<String, u32>, MigrateError> {
    let stored = versions(conn)?;
    for (owner, &version) in &stored {
        let known = sets.iter().find(|set| set.owner == owner);
        if known.is_none_or(|set| set.version() < version) {
            return Err(MigrateError::Newer {
                owner: owner.clone(),
                version,
            });
        }
    }
    Ok(stored)
}

/// Brings the tables of every owner up to date in one transaction, or leaves the file as it is.
pub(crate) fn migrate(conn: &mut Connection, sets: &[TableSet]) -> Result<(), MigrateError> {
    let stored = known_versions(conn, sets)?;
    if sets.iter().all(|set| stored.get(set.owner) == Some(&set.version())) {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    apply(&tx, sets, &stored)?;
    Ok(tx.commit()?)
}

/// Runs the statements `sets` have beyond the versions in `stored`.
pub(super) fn apply(
    conn: &Connection,
    sets: &[TableSet],
    stored: &BTreeMap<String, u32>,
) -> rusqlite::Result<()> {
    for set in sets {
        let from = stored.get(set.owner).copied().unwrap_or(0);
        for statements in set.migrations.iter().skip(from as usize) {
            conn.execute_batch(statements)?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO schema_versions (owner, version) VALUES (?1, ?2)",
            (set.owner, set.version()),
        )?;
        if set.owner == "core" {
            conn.pragma_update(None, "user_version", set.version())?;
        }
    }
    Ok(())
}

fn versions(conn: &Connection) -> rusqlite::Result<BTreeMap<String, u32>> {
    let mut statement = conn.prepare("SELECT owner, version FROM schema_versions")?;
    statement.query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?.collect()
}
