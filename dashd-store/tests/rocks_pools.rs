//! Each open database has its own threads in RocksDB's pools, which are the process's (BL-1458).
//! In a file of its own: the other tests' databases would count too.

#![cfg(feature = "rocksdb")]

use dashd_store::{CfProfile, CfSpec, DbSchema, RocksConfig, RocksEngine};

static SCHEMA: DbSchema = DbSchema {
    name: "rocks-pools",
    version: 1,
    cfs: &[CfSpec::new("meta", CfProfile::Ordered)],
};

/// The threads for flushes and for compactions.
fn pools() -> (i32, i32) {
    // SAFETY: the default environment lives as long as the process; its handle is freed once.
    unsafe {
        let env = librocksdb_sys::rocksdb_create_default_env();
        let sizes = (
            librocksdb_sys::rocksdb_env_get_high_priority_background_threads(env),
            librocksdb_sys::rocksdb_env_get_low_priority_background_threads(env),
        );
        librocksdb_sys::rocksdb_env_destroy(env);
        sizes
    }
}

#[test]
fn each_open_database_adds_its_threads_to_the_pools() {
    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str, max_background_jobs| {
        let config = RocksConfig {
            max_background_jobs,
            ..RocksConfig::default()
        };
        RocksEngine::open(&dir.path().join(name), &SCHEMA, &config).unwrap().0
    };
    let coins = open("coins", 2);
    assert_eq!(pools(), (1, 1));
    let index = open("index", 2);
    assert_eq!(pools(), (2, 2));
    let small = open("small", 1);
    assert_eq!(pools(), (3, 3));
    let middle = open("middle", 3);
    assert_eq!(pools(), (4, 5));
    drop((small, middle));
    assert_eq!(pools(), (2, 2));
    let large = open("large", 12);
    assert_eq!(pools(), (5, 11));
    let reader = RocksEngine::open_read_only(&dir.path().join("coins"), &SCHEMA).unwrap().unwrap();
    assert_eq!(pools(), (5, 11), "a read-only database runs no jobs");
    drop(reader);
    assert_eq!(pools(), (5, 11));
    drop(large);
    assert_eq!(pools(), (2, 2));

    // An open that fails gives its threads back.
    let locked = RocksEngine::open(&dir.path().join("coins"), &SCHEMA, &RocksConfig::default());
    let error = locked.err().unwrap().to_string();
    assert!(error.contains("LOCK"), "{error}");
    assert_eq!(pools(), (2, 2));

    drop((coins, index));
    assert_eq!(pools(), (1, 1), "a pool always keeps a thread");
}
