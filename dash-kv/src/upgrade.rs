//! In-place upgrades of a database to this build's schema version (FR-STO-02).
//!
//! Each [`Migration`] takes the database one version up by rewriting rows of its column families.
//! The first commit of a step stamps the new version and records the unfinished step under
//! [`SCHEMA_UPGRADE_KEY`], so from then on an older build refuses the database and this one
//! continues the step. Every commit carries the rewritten rows together with the position the
//! next one starts at, and is durable: a row is rewritten exactly once, however often the
//! upgrade is interrupted.

use crate::codec::{BeU32, CodecError, ValueCodec};
use crate::engine::{Cf, Commit, KvBatch, KvEngine};
use crate::error::{Result, StoreError};
use crate::schema::{
    DbSchema, SCHEMA_KEY, SCHEMA_UPGRADE_KEY, SchemaState, bad_position, check_schema,
    split_version, versioned_record,
};

/// A row's value in the next version, or `None` if it stays as it is.
pub type RowRewrite = fn(key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>, CodecError>;

/// One schema version step, `from` to `from + 1`. It rewrites rows and cannot add or drop a column
/// family: an engine creates one as it opens, before the step's first commit, and an older release
/// that finds it calls the database foreign.
#[derive(Debug, Clone)]
pub struct Migration {
    pub from: u32,
    /// The column families whose rows change, in order. The order and the entries of a released
    /// step are frozen: an interrupted upgrade is continued by its position in them.
    pub rewrites: Vec<(Cf, RowRewrite)>,
}

/// How [`upgrade`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upgraded {
    /// The database has this build's version.
    Done,
    /// The caller stopped it; the next upgrade continues.
    Interrupted,
}

/// What one commit covers at most.
#[derive(Clone, Copy)]
struct Chunk {
    /// Rows read.
    rows: usize,
    /// The batch's size in bytes, passed by at most one row.
    bytes: usize,
}

const CHUNK: Chunk = Chunk {
    rows: 1 << 16,
    bytes: 4 << 20,
};

/// The oldest version `migrations` take to this build's version of `schema`.
///
/// # Panics
///
/// If the migrations are not one step each, in order, up to that version.
pub fn oldest_supported(schema: &DbSchema, migrations: &[Migration]) -> u32 {
    let supported = schema.supported();
    let mut from = migrations.first().map_or(supported, |m| m.from);
    let oldest = from;
    for m in migrations {
        assert_eq!(m.from, from, "`{}`: migrations are single steps in order", schema.name);
        from += 1;
    }
    assert_eq!(from, supported, "`{}`: migrations end at the schema's version", schema.name);
    oldest
}

/// Takes `engine`'s database to this build's schema version. `proceed` is asked before each
/// commit after a step's first; when it says no, the upgrade stops where the next call continues.
///
/// # Errors
///
/// [`StoreError::SchemaTooOld`] for a version before the first migration, with nothing written;
/// a row that does not decode; or the engine's error, after which the database is reopened to
/// continue.
pub fn upgrade<E: KvEngine>(
    engine: &E,
    migrations: &[Migration],
    proceed: &mut dyn FnMut() -> bool,
) -> Result<Upgraded> {
    upgrade_in(CHUNK, engine, migrations, proceed)
}

fn upgrade_in<E: KvEngine>(
    chunk: Chunk,
    engine: &E,
    migrations: &[Migration],
    proceed: &mut dyn FnMut() -> bool,
) -> Result<Upgraded> {
    let schema = engine.schema();
    let SchemaState::Older(found) = check_schema(engine)? else {
        return Ok(Upgraded::Done);
    };
    if found < oldest_supported(schema, migrations) {
        return Err(StoreError::SchemaTooOld {
            db: schema.name,
            found,
            supported: schema.supported(),
        });
    }
    let mut at = match engine.get(DbSchema::META, SCHEMA_UPGRADE_KEY)? {
        Some(position) => Position::decode(&position)?,
        None => {
            let at = Position::start_of(found);
            let mut batch = engine.batch();
            at.stamp(schema, &mut batch);
            engine.write(batch, Commit::Durable)?;
            at
        }
    };
    while let Some(step) = migrations.iter().find(|m| m.from == at.from) {
        let left = step.rewrites.len().checked_sub(usize::from(at.rewrite));
        if left.is_none() || (left == Some(0) && !at.start.is_empty()) {
            return Err(bad_position(schema));
        }
        let mut batch = engine.batch();
        let next = match step.rewrites.get(usize::from(at.rewrite)) {
            Some(&(cf, rewrite)) => {
                if !proceed() {
                    return Ok(Upgraded::Interrupted);
                }
                let mut next = at.clone();
                next.start = rewrite_chunk(chunk, engine, (cf, rewrite), &at.start, &mut batch)?;
                if next.start.is_empty() {
                    next.rewrite += 1;
                }
                batch.put(DbSchema::META, SCHEMA_UPGRADE_KEY, &next.encode());
                next
            }
            None => {
                let next = Position::start_of(at.from + 1);
                if next.from == schema.supported() {
                    batch.delete(DbSchema::META, SCHEMA_UPGRADE_KEY);
                } else {
                    next.stamp(schema, &mut batch);
                }
                next
            }
        };
        engine.write(batch, Commit::Durable)?;
        at = next;
    }
    Ok(Upgraded::Done)
}

/// Adds the rewrites of `cf`'s next rows from `start` to `batch`, and returns where the ones
/// after them start: empty at the end of the column family.
fn rewrite_chunk<E: KvEngine>(
    chunk: Chunk,
    engine: &E,
    (cf, rewrite): (Cf, RowRewrite),
    start: &[u8],
    batch: &mut E::Batch,
) -> Result<Vec<u8>> {
    for (rows, row) in engine.iter_prefix_from(cf, &[], start).enumerate() {
        let (key, value) = row?;
        if rows == chunk.rows || batch.size_bytes() >= chunk.bytes {
            return Ok(key);
        }
        if cf == DbSchema::META && (key == SCHEMA_KEY || key == SCHEMA_UPGRADE_KEY) {
            continue;
        }
        let rewritten = rewrite(&key, &value).map_err(|source| StoreError::Codec {
            cf: engine.schema().spec(cf).name,
            source,
        })?;
        if let Some(value) = rewritten {
            batch.put(cf, &key, &value);
        }
    }
    Ok(Vec::new())
}

/// The next commit of an unfinished step: `from` and the index into [`Migration::rewrites`],
/// big-endian, then the key it starts at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Position {
    from: u32,
    rewrite: u16,
    start: Vec<u8>,
}

impl Position {
    fn start_of(from: u32) -> Self {
        Self {
            from,
            rewrite: 0,
            start: Vec::new(),
        }
    }

    /// The step's first commit: the version it leads to, and this position.
    fn stamp(&self, schema: &DbSchema, batch: &mut impl KvBatch) {
        batch.put(DbSchema::META, SCHEMA_KEY, &versioned_record(schema, self.from + 1));
        batch.put(DbSchema::META, SCHEMA_UPGRADE_KEY, &self.encode());
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = BeU32(self.from).to_value_bytes();
        out.extend_from_slice(&self.rewrite.to_be_bytes());
        out.extend_from_slice(&self.start);
        out
    }

    fn decode(record: &[u8]) -> Result<Self> {
        let (from, rest) = split_version(record)?;
        let (rewrite, start) = rest.split_first_chunk::<2>().ok_or(StoreError::Codec {
            cf: "meta",
            source: CodecError::Length {
                expected: 6,
                got: record.len(),
            },
        })?;
        Ok(Self {
            from,
            rewrite: u16::from_be_bytes(*rewrite),
            start: start.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests;
