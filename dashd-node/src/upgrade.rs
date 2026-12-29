//! The node's databases across releases (FR-STO-02, US-NODE-20): a data directory a newer release
//! used is refused before the node writes anything in it but its pid file, settings and log, and
//! one an older release used is upgraded in place before any database opens.
//!
//! Every format change is a schema version of the database it touches. One outside the databases
//! (the block files, the directory layout) is a version of the chainstate's, so an older release
//! refuses the directory here.

use std::path::{Path, PathBuf};
use std::time::Instant;

use dashd_store::{
    MIN_TABLE_FILES, Migration, RocksConfig, RocksEngine, SchemaState, StoreError, Upgraded,
};

use crate::init::fds::NodeDb;
use crate::shutdown::ShutdownState;
use crate::ui::Ui;
use crate::{InitFailure, PACKAGE_NAME};

/// The schema steps this release still takes `db` through, oldest first: those of the previous two
/// releases. Version 1 is the first, so there are none yet.
fn migrations(db: NodeDb) -> Vec<Migration> {
    #[cfg(feature = "test-hooks")]
    if hooks::ahead() > 0 {
        return hooks::migrations(db);
    }
    let _ = db;
    Vec::new()
}

/// How a user does without `db`, whose upgrade is impossible or fails.
fn remedy(db: NodeDb) -> &'static str {
    match db {
        NodeDb::TxIndex
        | NodeDb::AddressIndex
        | NodeDb::TimestampIndex
        | NodeDb::SpentIndex
        | NodeDb::BlockFilter
        | NodeDb::CoinStats => {
            "delete that directory; if its index is still enabled, it is built again"
        }
        NodeDb::Chainstate => {
            "delete that directory and start with -reindex, which rebuilds it from the block files; \
             a pruned node downloads the chain again, and a masternode loses its key shares and \
             votes in its current quorums"
        }
        NodeDb::IsDb => {
            "delete that directory; the node starts without the InstantSend locks it had"
        }
        _ => {
            "delete that directory; the node starts without it, but a masternode loses its key \
             shares and votes in its current quorums"
        }
    }
}

/// The databases to upgrade, with the version each has.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pending(Vec<(NodeDb, PathBuf, u32)>);

/// Reads the version of every database in `net_dir`, writing nothing, whether or not this start
/// opens it. A database that cannot be read, or that is not rdashd's, is left to its own open,
/// which reports it; one this start does not open, such as a disabled index's, does not stop it.
///
/// # Errors
///
/// A database with a newer version than this release reads, or an older one than it upgrades.
pub fn check(net_dir: &Path) -> Result<Pending, InitFailure> {
    #[cfg(feature = "test-hooks")]
    hooks::arm();
    let mut pending = Vec::new();
    for db in NodeDb::ALL {
        let path = db.dir(net_dir);
        let found = match RocksEngine::stored_state(&path, db.schema()) {
            Ok(Some(SchemaState::Older(found))) => found,
            Err(StoreError::SchemaTooNew {
                found,
                supported,
                ..
            }) => {
                return Err(InitFailure::Error(format!(
                    "The database {} has format version {found}, and this release of \
                     {PACKAGE_NAME} reads up to version {supported}: a newer release used this data \
                     directory. No database was changed. Start that release again, or use a copy \
                     of the data directory made before the upgrade.",
                    path.display()
                )));
            }
            _ => continue,
        };
        let oldest = dashd_store::oldest_supported(db.schema(), &migrations(db));
        if found < oldest {
            return Err(InitFailure::Error(format!(
                "The database {} has format version {found}, and this release of {PACKAGE_NAME} \
                 upgrades from version {oldest} on: the data directory is from a release too old \
                 for it. No database was changed. Start a release in between first, or {}.",
                path.display(),
                remedy(db)
            )));
        }
        pending.push((db, path, found));
    }
    Ok(Pending(pending))
}

impl Pending {
    /// Upgrades each database in turn. A requested shutdown ends it early; like a crash, it
    /// leaves a data directory that only this release or a later one continues.
    ///
    /// # Errors
    ///
    /// A database that cannot be opened, read or written.
    pub fn run(self, ui: &Ui, shutdown: &ShutdownState) -> Result<(), InitFailure> {
        let config = RocksConfig {
            table_files: Some(MIN_TABLE_FILES),
            ..RocksConfig::default()
        };
        for (db, path, found) in self.0 {
            let name = db.schema().name;
            ui.init_message(&format!("Upgrading the {name} database…"));
            let started = Instant::now();
            let upgraded = RocksEngine::open_for_upgrade(&path, db.schema(), &config)
                .and_then(|(engine, _)| {
                    dashd_store::upgrade(&engine, &migrations(db), &mut || {
                        #[cfg(feature = "test-hooks")]
                        hooks::before_commit();
                        !shutdown.shutdown_requested()
                    })
                })
                .map_err(|e| {
                    InitFailure::Error(format!(
                        "Upgrading the database {} failed: {e}. Fix the cause and start this \
                         release again to continue the upgrade, or {}.",
                        path.display(),
                        remedy(db)
                    ))
                })?;
            if upgraded == Upgraded::Interrupted {
                ui.logger().log_printf(&format!(
                    "Upgrade of the {name} database interrupted; the next start continues it\n"
                ));
                return Ok(());
            }
            ui.logger().log_printf(&format!(
                "Upgraded the {name} database from format version {found} to {} in {}ms\n",
                db.schema().supported(),
                started.elapsed().as_millis()
            ));
        }
        Ok(())
    }
}

/// One rdashd binary run as two releases (`rdashd/tests/upgrade.rs`):
/// - `RDASHD_TEST_SCHEMA_AHEAD=<n>`: a release whose every schema is `n` versions newer. Its
///   steps leave the rows as they were, but pass every value through a form the node cannot
///   read, so a pass over the rows that starts again, or continues at the wrong place, breaks
///   the node;
/// - `RDASHD_TEST_UPGRADE_KILL=<n>`: SIGKILL just before the upgrade's `n`th row commit.
#[cfg(feature = "test-hooks")]
mod hooks {
    use std::sync::atomic::{AtomicU32, Ordering};

    use dashd_store::{CodecError, Migration};

    use crate::init::fds::NodeDb;

    static COMMITS: AtomicU32 = AtomicU32::new(0);

    fn number(name: &str) -> Option<u32> {
        std::env::var(name).ok().map(|v| v.parse().expect("a number"))
    }

    pub fn ahead() -> u32 {
        number("RDASHD_TEST_SCHEMA_AHEAD").unwrap_or(0)
    }

    pub fn arm() {
        dash_kv::set_schema_ahead(ahead());
    }

    pub fn migrations(db: NodeDb) -> Vec<Migration> {
        let schema = db.schema();
        let supported = schema.supported();
        (schema.version.max(supported.saturating_sub(2))..supported)
            .map(|from| Migration {
                from,
                rewrites: schema
                    .all_cfs()
                    .flat_map(|cf| [(cf, up as _), (cf, down as _)])
                    .collect(),
            })
            .collect()
    }

    fn up(_: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
        Ok(Some(value.iter().map(|b| b.wrapping_add(1)).collect()))
    }

    fn down(_: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
        Ok(Some(value.iter().map(|b| b.wrapping_sub(1)).collect()))
    }

    pub fn before_commit() {
        let n = COMMITS.fetch_add(1, Ordering::SeqCst) + 1;
        if number("RDASHD_TEST_UPGRADE_KILL") == Some(n) {
            #[cfg(unix)]
            // SAFETY: a signal to this process.
            unsafe {
                libc::raise(libc::SIGKILL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use dash_kv::{Commit, DbSchema, KvBatch as _, KvEngine as _, SCHEMA_KEY, schema_record};

    use super::*;

    fn open(net_dir: &Path, db: NodeDb) -> RocksEngine {
        let path = db.dir(net_dir);
        std::fs::create_dir_all(&path).unwrap();
        RocksEngine::open(&path, db.schema(), &RocksConfig::default()).unwrap().0
    }

    /// Restamps `db` as `schema`'s record would.
    fn stamp(net_dir: &Path, db: NodeDb, schema: &DbSchema) {
        let engine = open(net_dir, db);
        let mut batch = engine.batch();
        batch.put(DbSchema::META, SCHEMA_KEY, &schema_record(schema));
        engine.write(batch, Commit::Durable).unwrap();
    }

    fn files(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else {
                out.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }

    fn all_files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        files(dir, &mut out);
        out
    }

    /// A bumped version without its step fails here, not at a user's start. The floor moves once
    /// no database of the previous two releases is at version 1.
    #[test]
    fn every_schema_has_its_steps() {
        for db in NodeDb::ALL {
            assert_eq!(dashd_store::oldest_supported(db.schema(), &migrations(db)), 1, "{db:?}");
        }
    }

    /// Only the chainstate needs the block files read again. That wipes the quorum databases too, and
    /// only they cost a masternode anything.
    #[test]
    fn each_database_has_its_own_remedy() {
        for db in NodeDb::ALL {
            let text = remedy(db);
            let path = db.dir(Path::new(""));
            assert!(text.starts_with("delete that directory"), "{db:?}: {text}");
            assert_eq!(text.contains("-reindex"), db == NodeDb::Chainstate, "{db:?}: {text}");
            let locks = db == NodeDb::IsDb;
            assert_eq!(text.contains("InstantSend locks"), locks, "{db:?}: {text}");
            let quorums = path.starts_with("llmq") && !locks || db == NodeDb::Chainstate;
            assert_eq!(text.contains("key shares"), quorums, "{db:?}: {text}");
            let index = path.starts_with("indexes");
            assert_eq!(text.contains("its index"), index, "{db:?}: {text}");
        }
    }

    #[test]
    fn a_fresh_or_current_directory_has_nothing_to_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(check(dir.path()), Ok(Pending::default()));
        for db in NodeDb::ALL {
            drop(open(dir.path(), db));
        }
        let before = all_files(dir.path());
        assert_eq!(check(dir.path()), Ok(Pending::default()));
        assert_eq!(all_files(dir.path()), before);
    }

    /// One database from a newer release refuses the directory, whichever it is, and one from a
    /// release before the oldest this one upgrades does too; no byte changes.
    #[test]
    fn any_database_of_another_format_refuses_the_directory() {
        for db in NodeDb::ALL {
            for (version, text) in [
                (db.schema().version + 1, "a newer release used this data directory"),
                (0, "from a release too old for it"),
            ] {
                let dir = tempfile::tempdir().unwrap();
                for db in NodeDb::ALL {
                    drop(open(dir.path(), db));
                }
                let other = DbSchema {
                    version,
                    ..*db.schema()
                };
                stamp(dir.path(), db, &other);
                let before = all_files(dir.path());
                let Err(InitFailure::Error(refusal)) = check(dir.path()) else {
                    panic!("{db:?} at version {version} was accepted");
                };
                assert!(refusal.contains(text), "{refusal}");
                assert!(refusal.contains(&*db.dir(dir.path()).to_string_lossy()), "{refusal}");
                assert_eq!(all_files(dir.path()), before, "{db:?} at version {version}");
            }
        }
    }

    /// A directory that is not one of rdashd's databases is left to its own open.
    #[test]
    fn a_foreign_database_is_not_judged_here() {
        let dir = tempfile::tempdir().unwrap();
        let chainstate = NodeDb::Chainstate.dir(dir.path());
        std::fs::create_dir_all(&chainstate).unwrap();
        std::fs::write(chainstate.join("CURRENT"), "MANIFEST-000001\n").unwrap();
        let before = all_files(dir.path());
        assert_eq!(check(dir.path()), Ok(Pending::default()));
        assert_eq!(all_files(dir.path()), before);
    }
}
