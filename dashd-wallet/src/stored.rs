//! The rows of a wallet that are read when it loads.

use std::collections::BTreeMap;
use std::path::Path;

use dash_args::settings::PACKAGE_NAME;
use dash_consensus::primitives::BlockHash;
use dashd_wallet_api::{AddressBookEntry, AddressPurpose, Script, WalletKind, flags};
use rusqlite::{Connection, Error, ErrorCode, OptionalExtension as _, Row};

use crate::db::MigrateError;

/// The latest version of Core's wallet format, which a wallet that is created here has from the
/// start. One that was imported can have an earlier one.
// Core: wallet/walletutil.h:15-26
pub(crate) const FEATURE_LATEST: i32 = 120_200;

/// The first version that can be encrypted.
pub(crate) const FEATURE_WALLETCRYPT: i32 = 40_000;

const KNOWN_FLAGS: u64 = flags::AVOID_REUSE
    | flags::KEY_ORIGIN_METADATA
    | flags::LAST_HARDENED_XPUB_CACHED
    | flags::DISABLE_PRIVATE_KEYS
    | flags::BLANK_WALLET
    | flags::DESCRIPTORS
    | flags::EXTERNAL_SIGNER;

/// Why a wallet does not load from a file that opened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LoadError {
    #[error(transparent)]
    Newer(MigrateError),
    #[error("Wallet corrupted")]
    Corrupt,
    #[error("Wallet requires newer version of {PACKAGE_NAME}")]
    UnknownFlag,
    #[error("Wallet file verification failed. Script registry does not match the wallet's keys.")]
    Registry,
    #[error("{0}")]
    Io(Error),
}

impl LoadError {
    // Core: wallet/wallet.cpp:3253-3297
    pub fn text(&self, file: &Path) -> String {
        match self {
            LoadError::Newer(e) => e.to_string(),
            e => format!("Error loading {}: {e}", file.display()),
        }
    }
}

impl From<Error> for LoadError {
    fn from(error: Error) -> Self {
        match error.sqlite_error_code() {
            None
            | Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::Unknown) => {
                LoadError::Corrupt
            }
            Some(_) => LoadError::Io(error),
        }
    }
}

impl From<MigrateError> for LoadError {
    fn from(error: MigrateError) -> Self {
        match error {
            MigrateError::Sql(e) => e.into(),
            newer => LoadError::Newer(newer),
        }
    }
}

pub(crate) struct Stored {
    pub flags: u64,
    pub version: i32,
    pub locator: Vec<BlockHash>,
    pub scan_owed: Option<i64>,
    pub address_book: BTreeMap<Script, AddressBookEntry>,
    pub dest_data: BTreeMap<Script, DestData>,
}

/// The `destdata` records of one address, by key.
pub(crate) type DestData = BTreeMap<String, Vec<u8>>;

pub(crate) fn kind_of(wallet_flags: u64) -> WalletKind {
    match wallet_flags & flags::DESCRIPTORS {
        0 => WalletKind::Legacy,
        _ => WalletKind::Descriptor,
    }
}

fn kind_value(wallet_flags: u64) -> u64 {
    match kind_of(wallet_flags) {
        WalletKind::Descriptor => 0,
        WalletKind::Legacy => 1,
    }
}

/// The kind of a wallet that is not read yet.
pub(crate) fn kind(conn: &Connection) -> Result<WalletKind, LoadError> {
    Ok(kind_of(u64::from_le_bytes(meta(conn, "flags")?)))
}

impl Stored {
    /// Writes the rows of a new wallet.
    pub fn create(
        conn: &Connection,
        wallet_flags: u64,
        version: i32,
        locator: &[BlockHash],
    ) -> rusqlite::Result<()> {
        put_meta(conn, "kind", &kind_value(wallet_flags).to_le_bytes())?;
        put_flags(conn, wallet_flags)?;
        put_version(conn, version)?;
        put_locator(conn, locator)
    }

    // Core: wallet/walletdb.cpp:871 LoadWallet
    pub fn read(conn: &Connection) -> Result<Stored, LoadError> {
        let wallet_flags = u64::from_le_bytes(meta(conn, "flags")?);
        // Core: wallet/wallet.cpp:1829 LoadWalletFlags
        if (wallet_flags & !KNOWN_FLAGS) >> 32 != 0 {
            return Err(LoadError::UnknownFlag);
        }
        if u64::from_le_bytes(meta(conn, "kind")?) != kind_value(wallet_flags) {
            return Err(LoadError::Corrupt);
        }
        let version = i64::from_le_bytes(meta(conn, "version")?);
        Ok(Stored {
            flags: wallet_flags,
            version: version.try_into().map_err(|_| LoadError::Corrupt)?,
            locator: locator(conn)?,
            scan_owed: scan_owed(conn)?,
            address_book: address_book(conn)?,
            dest_data: dest_data(conn)?,
        })
    }
}

pub(crate) fn put_meta(conn: &Connection, key: &str, value: &[u8]) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?
        .execute((key, value))
        .map(drop)
}

pub(crate) fn put_flags(conn: &Connection, wallet_flags: u64) -> rusqlite::Result<()> {
    put_meta(conn, "flags", &wallet_flags.to_le_bytes())
}

pub(crate) fn put_version(conn: &Connection, version: i32) -> rusqlite::Result<()> {
    put_meta(conn, "version", &i64::from(version).to_le_bytes())
}

pub(crate) fn put_locator(conn: &Connection, locator: &[BlockHash]) -> rusqlite::Result<()> {
    let hashes: Vec<[u8; 32]> = locator.iter().map(|hash| *hash.as_bytes()).collect();
    put_meta(conn, "locator", hashes.as_flattened())
}

pub(crate) fn put_scan_owed(conn: &Connection, time: Option<i64>) -> rusqlite::Result<()> {
    match time {
        Some(time) => put_meta(conn, "scan_owed_time", &time.to_le_bytes()),
        None => conn.execute("DELETE FROM meta WHERE key = 'scan_owed_time'", ()).map(drop),
    }
}

fn meta_bytes(conn: &Connection, key: &str) -> rusqlite::Result<Vec<u8>> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", (key,), |row| row.get(0))
}

/// A value that a new wallet does not have.
pub(crate) fn opt_meta(conn: &Connection, key: &str) -> Result<Option<[u8; 8]>, LoadError> {
    let bytes = meta_bytes(conn, key).optional()?;
    bytes.map(|bytes| bytes.try_into().map_err(|_| LoadError::Corrupt)).transpose()
}

pub(crate) fn meta<const N: usize>(conn: &Connection, key: &str) -> Result<[u8; N], LoadError> {
    meta_bytes(conn, key)?.try_into().map_err(|_| LoadError::Corrupt)
}

/// The rows that can be read. `notes` gets a line about the others.
pub(crate) fn read_rows<T>(
    conn: &Connection,
    sql: &str,
    notes: &mut Vec<String>,
    f: impl Fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Vec<T> {
    let mut all = Vec::new();
    let mut unread = 0;
    let done = (|| {
        let mut statement = conn.prepare(sql)?;
        let mut rows = statement.query(())?;
        while let Some(row) = rows.next()? {
            match f(row) {
                Ok(row) => all.push(row),
                Err(_) => unread += 1,
            }
        }
        Ok::<_, rusqlite::Error>(())
    })();
    let table = sql.split(" FROM ").nth(1).and_then(|rest| rest.split_whitespace().next());
    let table = table.unwrap_or_default();
    if unread > 0 {
        notes.push(format!("{unread} rows of the table {table} cannot be read"));
    }
    if let Err(e) = done {
        notes.push(format!("The table {table} cannot be read to its end: {e}"));
    }
    all
}

fn locator(conn: &Connection) -> Result<Vec<BlockHash>, LoadError> {
    let bytes = meta_bytes(conn, "locator")?;
    match bytes.as_chunks::<32>() {
        (hashes, []) => Ok(hashes.iter().map(|hash| BlockHash::from(*hash)).collect()),
        _ => Err(LoadError::Corrupt),
    }
}

fn scan_owed(conn: &Connection) -> Result<Option<i64>, LoadError> {
    match meta_bytes(conn, "scan_owed_time").optional()? {
        Some(time) => {
            Ok(Some(i64::from_le_bytes(time.try_into().map_err(|_| LoadError::Corrupt)?)))
        }
        None => Ok(None),
    }
}

fn address_book(conn: &Connection) -> Result<BTreeMap<Script, AddressBookEntry>, LoadError> {
    let mut statement = conn.prepare("SELECT script, label, purpose FROM address_book")?;
    let rows = statement.query_map((), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    let mut entries = BTreeMap::new();
    for row in rows {
        let (script, label, purpose): (Script, Option<String>, Option<i64>) = row?;
        let entry = AddressBookEntry {
            script: script.clone(),
            label,
            purpose: purpose.map(purpose_of).transpose()?,
        };
        entries.insert(script, entry);
    }
    Ok(entries)
}

fn dest_data(conn: &Connection) -> Result<BTreeMap<Script, DestData>, LoadError> {
    let mut statement = conn.prepare("SELECT script, key, value FROM dest_data")?;
    let mut rows = statement.query(())?;
    let mut all: BTreeMap<Script, DestData> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        all.entry(row.get(0)?).or_default().insert(row.get(1)?, row.get(2)?);
    }
    Ok(all)
}

pub(crate) fn purpose_of(value: i64) -> Result<AddressPurpose, LoadError> {
    match value {
        0 => Ok(AddressPurpose::Receive),
        1 => Ok(AddressPurpose::Send),
        2 => Ok(AddressPurpose::Refund),
        _ => Err(LoadError::Corrupt),
    }
}

pub(crate) fn put_address(conn: &Connection, entry: &AddressBookEntry) -> rusqlite::Result<()> {
    let purpose = entry.purpose.map(|purpose| match purpose {
        AddressPurpose::Receive => 0,
        AddressPurpose::Send => 1,
        AddressPurpose::Refund => 2,
    });
    conn.prepare_cached(
        "INSERT OR REPLACE INTO address_book (script, label, purpose) VALUES (?1, ?2, ?3)",
    )?
    .execute((&entry.script, &entry.label, purpose))
    .map(drop)
}

pub(crate) fn put_dest_data(
    conn: &Connection,
    script: &[u8],
    key: &str,
    value: Option<&[u8]>,
) -> rusqlite::Result<()> {
    match value {
        Some(value) => conn
            .prepare_cached(
                "INSERT OR REPLACE INTO dest_data (script, key, value) VALUES (?1, ?2, ?3)",
            )?
            .execute((script, key, value)),
        None => conn
            .prepare_cached("DELETE FROM dest_data WHERE script = ?1 AND key = ?2")?
            .execute((script, key)),
    }
    .map(drop)
}

// Core: wallet/wallet.cpp:2682: the address's `destdata` goes with it.
pub(crate) fn delete_address(conn: &Connection, script: &[u8]) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM dest_data WHERE script = ?1", (script,))?;
    conn.execute("DELETE FROM address_book WHERE script = ?1", (script,)).map(drop)
}

/// Writes a row behind [`ExtStore`](dashd_wallet_api::ExtStore).
pub(crate) fn put_ext(
    conn: &Connection,
    table: &str,
    key: &[u8],
    value: &[u8],
) -> rusqlite::Result<()> {
    conn.prepare_cached("INSERT OR REPLACE INTO ext_kv (owner, key, value) VALUES (?1, ?2, ?3)")?
        .execute((table, key, value))
        .map(drop)
}
