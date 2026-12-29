//! Database schemas: the column families of one database and its versioned layout (FR-STO-02).

use crate::codec::{BeU32, ValueCodec};
use crate::engine::{Cf, Commit, KvBatch, KvEngine};
use crate::error::{ErrorKind, Result, StoreError};

/// The key of the schema record in column family 0 (`meta`): see [`schema_record`].
pub const SCHEMA_KEY: &[u8] = b"schema";

/// The key of an unfinished upgrade in `meta`: see [`upgrade`](crate::upgrade).
pub const SCHEMA_UPGRADE_KEY: &[u8] = b"schema_upgrade";

/// How a column family is used; the engine tunes it accordingly (A1 §2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfProfile {
    /// Random hash keys read by point lookups (`coins`, `block_index`): bloom filters, a hashed
    /// data-block index, no compression (hash keys do not compress).
    PointLookup,
    /// Small or ordered data scanned by key (`meta`, height-ordered indexes).
    Ordered,
    /// `Ordered`, with rows enough that the one index block of a table file is larger than the
    /// block cache (the index databases): the index is in parts, each cached on its own.
    OrderedLarge,
    /// `OrderedLarge`, read by the first so many bytes of a key, most often for a prefix that no row
    /// has (the transaction index): a bloom filter of the prefixes. Every key is at least that long.
    PrefixLookup(usize),
    /// Bulky, compressible data (index DBs), read by point lookups too: bloom filters, LZ4 on upper
    /// levels, ZSTD on the bottommost level.
    Compressed,
}

/// One column family of a [`DbSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfSpec {
    pub name: &'static str,
    pub profile: CfProfile,
}

impl CfSpec {
    pub const fn new(name: &'static str, profile: CfProfile) -> Self {
        Self {
            name,
            profile,
        }
    }
}

/// The layout of one database: its name, schema version and column families.
///
/// Column family 0 must be `meta`: it holds the schema record (name and version), which is
/// written when the database is created and checked on every open. A [`Cf`] is an index into
/// `cfs`.
#[derive(Debug, PartialEq, Eq)]
pub struct DbSchema {
    pub name: &'static str,
    pub version: u32,
    pub cfs: &'static [CfSpec],
}

/// See [`set_schema_ahead`].
#[cfg(feature = "test-hooks")]
static AHEAD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Makes this process act as a build whose every schema is `versions` newer, so the upgrade and
/// downgrade tests can run one binary as two releases.
#[cfg(feature = "test-hooks")]
pub fn set_schema_ahead(versions: u32) {
    AHEAD.store(versions, std::sync::atomic::Ordering::SeqCst);
}

impl DbSchema {
    /// The version this build reads and writes.
    pub fn supported(&self) -> u32 {
        #[cfg(feature = "test-hooks")]
        return self.version + AHEAD.load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(feature = "test-hooks"))]
        self.version
    }

    /// The `meta` column family every schema starts with.
    pub const META: Cf = Cf::new(0);

    /// The column family with this name.
    pub fn cf(&self, name: &str) -> Option<Cf> {
        self.cfs.iter().position(|c| c.name == name).map(|i| Cf::new(i as u16))
    }

    /// Every column family of the schema, in order.
    pub fn all_cfs(&self) -> impl Iterator<Item = Cf> + use<> {
        (0..self.cfs.len() as u16).map(Cf::new)
    }

    /// The specification of `cf`. Panics if `cf` does not belong to this schema.
    pub fn spec(&self, cf: Cf) -> &CfSpec {
        &self.cfs[cf.index()]
    }

    /// Panics unless column family 0 is `meta` and the names are unique. Engines call it on open.
    pub fn validate(&self) {
        assert!(
            self.cfs.first().is_some_and(|c| c.name == "meta"),
            "schema `{}`: column family 0 must be `meta`",
            self.name
        );
        for (i, c) in self.cfs.iter().enumerate() {
            assert!(
                !self.cfs[..i].iter().any(|d| d.name == c.name),
                "schema `{}`: duplicate column family `{}`",
                self.name,
                c.name
            );
        }
    }
}

/// The outcome of checking a database's schema record on open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaState {
    /// The database was empty; the current version has been stamped.
    Created,
    /// The database has the current version.
    Current,
    /// The database has an older version, or an upgrade from it was interrupted: only
    /// [`upgrade`](crate::upgrade) may use it (FR-STO-02).
    Older(u32),
}

/// The value of the schema record: the version as a big-endian `u32`, then the database name.
/// The name keeps a different database whose column families happen to fit this schema from
/// being taken for this one. The layout is frozen: a later version must not append to it (older
/// builds would read a different name and report another database instead of
/// [`StoreError::SchemaTooNew`]); new metadata goes under other keys.
pub fn schema_record(schema: &DbSchema) -> Vec<u8> {
    versioned_record(schema, schema.supported())
}

pub(crate) fn versioned_record(schema: &DbSchema, version: u32) -> Vec<u8> {
    let mut value = BeU32(version).to_value_bytes();
    value.extend_from_slice(schema.name.as_bytes());
    value
}

/// The state of a database whose `meta` column family `get` reads, or `None` if it has no schema
/// record. A record of another database is [`StoreError::UnknownDatabase`], a newer version
/// [`StoreError::SchemaTooNew`], an unfinished upgrade to another version than the record's
/// [`ErrorKind::Corruption`].
pub fn stored_state(
    schema: &DbSchema,
    get: impl Fn(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<Option<SchemaState>> {
    let Some(record) = get(SCHEMA_KEY)? else {
        return Ok(None);
    };
    let (version, name) = split_version(&record)?;
    if name != schema.name.as_bytes() {
        return Err(StoreError::UnknownDatabase {
            db: schema.name,
            what: format!("its schema record names database `{}`", String::from_utf8_lossy(name)),
        });
    }
    let supported = schema.supported();
    if version > supported {
        return Err(StoreError::SchemaTooNew {
            db: schema.name,
            found: version,
            supported,
        });
    }
    if let Some(unfinished) = get(SCHEMA_UPGRADE_KEY)? {
        let (from, _) = split_version(&unfinished)?;
        if from.checked_add(1) != Some(version) {
            return Err(bad_position(schema));
        }
        return Ok(Some(SchemaState::Older(from)));
    }
    Ok(Some(if version == supported {
        SchemaState::Current
    } else {
        SchemaState::Older(version)
    }))
}

pub(crate) fn bad_position(schema: &DbSchema) -> StoreError {
    StoreError::engine(
        "dash-kv",
        ErrorKind::Corruption,
        format!("database `{}`: its unfinished upgrade does not fit its version", schema.name),
    )
}

/// The big-endian version a `meta` record starts with, and the rest.
pub(crate) fn split_version(record: &[u8]) -> Result<(u32, &[u8])> {
    let (version, rest) = record.split_first_chunk::<4>().ok_or(StoreError::Codec {
        cf: "meta",
        source: crate::codec::CodecError::Length {
            expected: 4,
            got: record.len(),
        },
    })?;
    Ok((u32::from_be_bytes(*version), rest))
}

/// Checks (or, for an empty database, stamps) the schema record. Refuses newer versions, other
/// databases and foreign data without writing anything.
pub fn check_schema<E: KvEngine>(engine: &E) -> Result<SchemaState> {
    let schema = engine.schema();
    if let Some(state) = stored_state(schema, |key| engine.get(DbSchema::META, key))? {
        return Ok(state);
    }
    for cf in schema.all_cfs() {
        if engine.iter_prefix(cf, &[]).next().transpose()?.is_some() {
            return Err(StoreError::UnknownDatabase {
                db: schema.name,
                what: "it holds data but no schema record".into(),
            });
        }
    }
    let mut batch = engine.batch();
    batch.put(DbSchema::META, SCHEMA_KEY, &schema_record(schema));
    engine.write(batch, Commit::Durable)?;
    Ok(SchemaState::Created)
}
