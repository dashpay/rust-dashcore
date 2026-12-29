//! The engine contract suite (`dash_kv::contract`) on [`RocksEngine`].

#![cfg(feature = "rocksdb")]

use std::cell::Cell;
use std::path::{Path, PathBuf};

use dash_kv::contract::EngineFactory;
use dashd_store::{DbSchema, Result, RocksConfig, RocksEngine, SchemaState};

/// Each database is a directory of its own under one temporary root.
struct Rocks {
    root: tempfile::TempDir,
    db: Cell<u32>,
}

impl Rocks {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            db: Cell::new(0),
        }
    }

    fn dir(&self) -> PathBuf {
        self.root.path().join(self.db.get().to_string())
    }
}

/// Lets no table file be made in `dir`, which is made read-only (not as root), until the returned
/// function runs.
#[cfg(unix)]
fn no_new_tables(dir: &Path) -> impl FnOnce() + use<> {
    use std::os::unix::fs::PermissionsExt;
    let dir = dir.to_path_buf();
    let chmod = move |mode| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    chmod(0o555);
    move || chmod(0o755)
}

/// Lets no table file be made in `dir`, as directories have the next names, until the returned
/// function runs. Windows has no read-only directories.
#[cfg(windows)]
fn no_new_tables(dir: &Path) -> impl FnOnce() + use<> {
    let number = |entry: std::io::Result<std::fs::DirEntry>| -> Option<u64> {
        entry.unwrap().file_name().to_str()?.split(['.', '-']).find_map(|part| part.parse().ok())
    };
    let last = std::fs::read_dir(dir).unwrap().filter_map(number).max().unwrap();
    let taken: Vec<_> = (last + 1..last + 100).map(|n| dir.join(format!("{n:06}.sst"))).collect();
    for name in &taken {
        std::fs::create_dir(name).unwrap();
    }
    move || {
        for name in taken {
            std::fs::remove_dir(name).unwrap();
        }
    }
}

impl EngineFactory for Rocks {
    type Engine = RocksEngine;

    /// Every reopen is a RocksDB open (tens of milliseconds); `rocks.rs`'s own `model_check`
    /// runs the same number.
    const MODEL_SEEDS: u64 = 6;

    fn fresh(&self) {
        self.db.set(self.db.get() + 1);
    }

    fn open(&self, schema: &'static DbSchema) -> Result<(RocksEngine, SchemaState)> {
        RocksEngine::open_for_upgrade(&self.dir(), schema, &RocksConfig::default())
    }

    /// The flush cannot create its table file (as `fail_stop.rs`).
    fn fail_next_barrier(&self, _engine: &RocksEngine) -> Box<dyn FnOnce() + '_> {
        Box::new(no_new_tables(&self.dir()))
    }
}

dash_kv::engine_contract_tests!(Rocks::new());
