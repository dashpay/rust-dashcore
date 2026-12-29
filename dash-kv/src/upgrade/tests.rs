use std::collections::BTreeMap;

use super::*;
use crate::engine::KvRead;
use crate::memory::MemoryEngine;
use crate::schema::{CfProfile, CfSpec, stored_state};

const CFS: &[CfSpec] = &[
    CfSpec::new("meta", CfProfile::Ordered),
    CfSpec::new("a", CfProfile::Ordered),
    CfSpec::new("b", CfProfile::PointLookup),
];

static V1: DbSchema = DbSchema {
    name: "upgrade-test",
    version: 1,
    cfs: CFS,
};
static V2: DbSchema = DbSchema {
    version: 2,
    ..V1
};
static V3: DbSchema = DbSchema {
    version: 3,
    ..V1
};

const A: Cf = Cf::new(1);
const B: Cf = Cf::new(2);

/// Two rows, or any batch at all, end a commit.
const SMALL: Chunk = Chunk {
    rows: 2,
    bytes: 1 << 20,
};

/// Appends the step's number: a row rewritten twice, or not at all, shows.
fn append_2(_: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
    Ok(Some([value, b"2"].concat()))
}

/// As [`append_2`], leaving the rows with an odd first key byte alone.
fn append_3_to_even(key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, CodecError> {
    Ok(key[0].is_multiple_of(2).then(|| [value, b"3"].concat()))
}

fn to_v2() -> Migration {
    Migration {
        from: 1,
        rewrites: vec![(DbSchema::META, append_2), (A, append_2)],
    }
}

fn to_v3() -> Migration {
    Migration {
        from: 2,
        rewrites: vec![(A, append_3_to_even), (B, append_2)],
    }
}

type Rows = BTreeMap<(usize, Vec<u8>), Vec<u8>>;

/// Every row but the schema's own.
fn rows(engine: &impl KvEngine) -> Rows {
    let all = engine.schema().all_cfs().flat_map(|cf| {
        engine.iter_prefix(cf, &[]).map(move |row| {
            let (key, value) = row.unwrap();
            ((cf.index(), key), value)
        })
    });
    all.filter(|((_, key), _)| key != SCHEMA_KEY && key != SCHEMA_UPGRADE_KEY).collect()
}

/// Makes the empty database a version-1 one with five rows in `a` and `b` and one in `meta`.
fn fill_v1(engine: &impl KvEngine) {
    let mut batch = engine.batch();
    batch.put(DbSchema::META, SCHEMA_KEY, &schema_record_of(1));
    batch.put(DbSchema::META, b"tip", b"m");
    for i in 0..5u8 {
        batch.put(A, &[i], b"a");
        batch.put(B, &[i, 0], b"b");
    }
    engine.write(batch, Commit::Durable).unwrap();
}

fn schema_record_of(version: u32) -> Vec<u8> {
    versioned_record(&V1, version)
}

/// What [`fill_v1`]'s rows are at version 3.
fn upgraded() -> Rows {
    let mut out = Rows::from([((0, b"tip".to_vec()), b"m2".to_vec())]);
    for i in 0..5u8 {
        let a: &[u8] = if i.is_multiple_of(2) {
            b"a23"
        } else {
            b"a2"
        };
        out.insert((1, vec![i]), a.to_vec());
        out.insert((2, vec![i, 0]), b"b2".to_vec());
    }
    out
}

fn state(schema: &DbSchema, engine: &impl KvRead) -> Result<SchemaState> {
    stored_state(schema, |key| engine.get(DbSchema::META, key)).map(|s| s.expect("a record"))
}

fn finished(engine: &impl KvEngine) {
    assert_eq!(rows(engine), upgraded());
    assert_eq!(state(&V3, engine).unwrap(), SchemaState::Current);
    assert_eq!(engine.get(DbSchema::META, SCHEMA_UPGRADE_KEY).unwrap(), None);
    for older in [&V1, &V2] {
        let refused = state(older, engine).unwrap_err();
        assert!(
            matches!(
                refused,
                StoreError::SchemaTooNew {
                    found: 3,
                    ..
                }
            ),
            "{refused}"
        );
    }
}

/// A position that no upgrade leaves is damage: refused, with nothing written.
#[test]
fn a_position_that_does_not_fit_is_refused() {
    let at = |from, rewrite| Position {
        rewrite,
        ..Position::start_of(from)
    };
    let past_the_end = Position {
        start: vec![1],
        ..at(1, 2)
    };
    for (version, position) in
        [(1, at(2, 0)), (2, at(2, 0)), (2, at(1, 3)), (2, past_the_end), (2, at(u32::MAX, 0))]
    {
        let engine = MemoryEngine::new(&V3);
        fill_v1(&engine);
        let mut batch = engine.batch();
        batch.put(DbSchema::META, SCHEMA_KEY, &schema_record_of(version));
        batch.put(DbSchema::META, SCHEMA_UPGRADE_KEY, &position.encode());
        engine.write(batch, Commit::Durable).unwrap();
        let before = rows(&engine);
        let refused = upgrade(&engine, &[to_v2(), to_v3()], &mut || panic!()).unwrap_err();
        assert_eq!(refused.kind(), Some(crate::ErrorKind::Corruption), "{version} {position:?}");
        assert_eq!(rows(&engine), before);
    }
}

#[test]
fn two_versions_up_in_one_run() {
    let engine = MemoryEngine::new(&V3);
    fill_v1(&engine);
    assert_eq!(state(&V3, &engine).unwrap(), SchemaState::Older(1));
    let migrations = [to_v2(), to_v3()];
    assert_eq!(upgrade(&engine, &migrations, &mut || true).unwrap(), Upgraded::Done);
    finished(&engine);
    assert_eq!(upgrade(&engine, &migrations, &mut || panic!()).unwrap(), Upgraded::Done);
    finished(&engine);
}

/// An upgrade stopped before its `n`th chunk, for every `n`, is one that an older build refuses
/// and the next upgrade continues.
#[test]
fn a_stopped_upgrade_continues() {
    let migrations = [to_v2(), to_v3()];
    for n in 0.. {
        let engine = MemoryEngine::new(&V3);
        fill_v1(&engine);
        let mut left = n;
        let mut stop = || {
            left -= 1;
            left >= 0
        };
        if upgrade_in(SMALL, &engine, &migrations, &mut stop).unwrap() == Upgraded::Done {
            assert_eq!(n, 11, "meta 2 (with the schema's two rows), a 3, a 3, b 3");
            finished(&engine);
            return;
        }
        assert!(matches!(state(&V1, &engine), Err(StoreError::SchemaTooNew { .. })));
        assert!(matches!(state(&V3, &engine), Ok(SchemaState::Older(1 | 2))));
        upgrade_in(SMALL, &engine, &migrations, &mut || true).unwrap();
        finished(&engine);
    }
}

/// The release in between finishes the step a later one left unfinished.
#[test]
fn the_middle_release_continues_the_first_step() {
    let v3 = MemoryEngine::new(&V3);
    fill_v1(&v3);
    let mut chunks = 0;
    let mut stop = || {
        chunks += 1;
        chunks < 3
    };
    upgrade_in(SMALL, &v3, &[to_v2(), to_v3()], &mut stop).unwrap();
    assert_eq!(state(&V2, &v3).unwrap(), SchemaState::Older(1));

    let (v2, found) = MemoryEngine::reopened(&V2, v3.maps()).unwrap();
    assert_eq!(found, SchemaState::Older(1));
    upgrade_in(SMALL, &v2, &[to_v2()], &mut || true).unwrap();
    assert_eq!(state(&V2, &v2).unwrap(), SchemaState::Current);

    let (v3, found) = MemoryEngine::reopened(&V3, v2.maps()).unwrap();
    assert_eq!(found, SchemaState::Older(2));
    upgrade_in(SMALL, &v3, &[to_v2(), to_v3()], &mut || true).unwrap();
    finished(&v3);
}

/// A version before the first migration is refused, and nothing is written.
#[test]
fn a_version_without_a_migration_is_refused() {
    let engine = MemoryEngine::new(&V3);
    fill_v1(&engine);
    let before = rows(&engine);
    let refused = upgrade(&engine, &[to_v3()], &mut || panic!()).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::SchemaTooOld {
                found: 1,
                supported: 3,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!(rows(&engine), before);
    assert_eq!(state(&V1, &engine).unwrap(), SchemaState::Current);
}

/// A batch at its size limit ends the chunk, whatever its rows.
#[test]
fn a_chunk_ends_at_its_size() {
    let engine = MemoryEngine::new(&V3);
    fill_v1(&engine);
    let mut commits = 0;
    let one_row = Chunk {
        rows: usize::MAX,
        bytes: 1,
    };
    let mut count = || {
        commits += 1;
        true
    };
    upgrade_in(one_row, &engine, &[to_v2(), to_v3()], &mut count).unwrap();
    assert_eq!(commits, 14, "one for each row that changes: meta 1, a 5, a 3, b 5");
    finished(&engine);
}

/// Whatever moment of the upgrade a crash hits, the reopened database is either still version 1,
/// unchanged, or refused by the older build; and upgrading it again rewrites each row once.
#[cfg(feature = "faulty")]
#[test]
fn a_crash_at_any_moment_continues() {
    use std::sync::{Arc, Mutex};

    use crate::faulty::{CrashImage, CrashKind, Dfs, World, WorldConfig};

    let migrations = [to_v2(), to_v3()];
    let world = World::new(WorldConfig::default());
    fill_v1(&*world.engine("db", &V3));
    let images: Arc<Mutex<Vec<CrashImage>>> = Arc::default();
    let seen = Arc::clone(&images);
    let running = world.capture().boot(
        CrashKind::ProcessKill,
        Dfs::new().decider(),
        WorldConfig {
            on_event: Some(Box::new(move |w, _| seen.lock().unwrap().push(w.capture()))),
            ..WorldConfig::default()
        },
    );
    let engine = running.engine("db", &V3);
    let v1 = rows(&*engine);
    images.lock().unwrap().push(running.capture());
    upgrade_in(SMALL, &*engine, &migrations, &mut || true).unwrap();
    finished(&*engine);

    let images = images.lock().unwrap();
    assert!(images.len() > 12, "{} moments", images.len());
    let (mut untouched, mut partial) = (0, 0);
    for image in images.iter() {
        for kind in [CrashKind::ProcessKill, CrashKind::PowerLoss] {
            let dfs = Dfs::new();
            loop {
                let booted = image.boot(kind, dfs.decider(), WorldConfig::default());
                let engine = booted.engine("db", &V3);
                match state(&V1, &*engine) {
                    Ok(SchemaState::Current) => {
                        assert_eq!(rows(&*engine), v1);
                        untouched += 1;
                    }
                    Err(StoreError::SchemaTooNew {
                        ..
                    }) => partial += 1,
                    other => panic!("{other:?}"),
                }
                upgrade_in(SMALL, &*engine, &migrations, &mut || true).unwrap();
                finished(&*engine);
                assert_eq!(dfs.mismatch(), None);
                if !dfs.advance() {
                    break;
                }
            }
        }
    }
    assert!(untouched > 0 && partial > 0, "untouched {untouched}, partial {partial}");
}

/// A failed commit ends the upgrade with the engine's error; the reopened database continues.
#[test]
fn a_failed_commit_ends_the_upgrade() {
    let engine = MemoryEngine::new(&V3);
    fill_v1(&engine);
    let migrations = [to_v2(), to_v3()];
    let mut chunks = 0;
    let failed = upgrade_in(SMALL, &engine, &migrations, &mut || {
        chunks += 1;
        if chunks == 4 {
            engine.inject_failure(crate::ErrorKind::NoSpace);
        }
        true
    });
    assert_eq!(failed.unwrap_err().kind(), Some(crate::ErrorKind::NoSpace));
    engine.simulate_power_loss(0);
    let (engine, _) = MemoryEngine::reopened(&V3, engine.maps()).unwrap();
    upgrade_in(SMALL, &engine, &migrations, &mut || true).unwrap();
    finished(&engine);
}

#[test]
#[should_panic(expected = "migrations end at the schema's version")]
fn a_missing_last_migration_is_a_bug() {
    oldest_supported(&V3, &[to_v2()]);
}
