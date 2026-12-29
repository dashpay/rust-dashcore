//! The SQLite container of Core's descriptor wallets: one table of keys and values.

use std::fs::File;
use std::io::{ErrorKind, Read as _};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, MAIN_DB};

use super::lock::lock_shared;
use super::{HEADER, MAX_RECORDS, RawWallet, TOO_MANY_RECORDS, WalletError, io_error, read_whole};
use crate::netstate::open_regular_file;

/// The first bytes of every SQLite file.
pub(super) const MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// No record comes near this; SQLite's own limit is 1 GB.
const MAX_BLOB: i32 = 64 << 20;

/// Core's `PRAGMA user_version`.
// Core: wallet/sqlite.cpp WALLET_SCHEMA_VERSION
const SCHEMA_VERSION: i32 = 0;

/// All that Core creates: type, name, table, SQL.
// Core: wallet/sqlite.cpp SQLiteDatabase::Open; the index is the primary key's.
const SCHEMA: [[&str; 4]; 2] = [
    [
        "table",
        "main",
        "main",
        "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)",
    ],
    ["index", "sqlite_autoindex_main_1", "main", ""],
];

const OTHER_TABLES: &str =
    "a wallet has the one table Dash Core makes, and no other tables, indexes or views";

/// Reads every record, in the table's order. A wallet that Core has open, or that needs its journal rolled
/// back, is refused, not repaired.
///
/// SQLite gets the bytes of the file, and no path: it opens nothing itself, and makes no file.
// Core: wallet/sqlite.cpp SQLiteDatabase::Verify, and SQLiteBatch's cursor
pub(super) fn read(path: &Path, mut wallet: File) -> Result<RawWallet, WalletError> {
    let io = |source| io_error(path, source);
    if !lock_shared(&wallet).map_err(io)? {
        return Err(WalletError::InUse);
    }
    // The journal is beside the file that a link leads to. On Windows SQLite follows no link.
    #[cfg(unix)]
    let full = std::fs::canonicalize(path);
    #[cfg(not(unix))]
    let full = std::path::absolute(path);
    let path = &full.map_err(io)?;
    // While the wallet is locked, no program that keeps to SQLite's locks begins a journal.
    beside(path)?;
    let file = read_whole(&mut wallet, path)?;
    let Some(header) = file.first_chunk::<HEADER>().filter(|header| header.starts_with(MAGIC))
    else {
        return Err(WalletError::Changed);
    };
    // Core writes a rollback journal; a write-ahead log may have a part of the wallet.
    if header[18..20] != [1, 1] {
        return Err(WalletError::Container("the database is in write-ahead mode".to_owned()));
    }
    // SQLite reads the whole schema before it answers anything, so a schema of other than two rows
    // is refused here: the first page is a leaf (13) with that many cells.
    if header[100] != 13 || header[103..] != [0, 2] {
        return Err(WalletError::Container(OTHER_TABLES.to_owned()));
    }
    let magic: [u8; 4] = *header[68..].first_chunk().expect("it is longer");
    let records = read_records(&file).map_err(|error| match error {
        ReadError::Sqlite(error) => sqlite_error(&error),
        ReadError::Other(why) => WalletError::Container(why),
    })?;
    Ok(RawWallet {
        network_magic: Some(magic),
        records,
    })
}

/// Refuses a wallet that is not all in its file: with a log beside it, or a journal that was not
/// played back.
fn beside(path: &Path) -> Result<(), WalletError> {
    let find = |end| {
        let mut name = path.as_os_str().to_owned();
        name.push(end);
        match std::fs::symlink_metadata(&name) {
            Ok(found) => Ok(Some((PathBuf::from(name), found))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(source) => Err(io_error(name.as_ref(), source)),
        }
    };
    if find("-wal")?.is_some() {
        return Err(WalletError::Container("a write-ahead log is beside it".to_owned()));
    }
    let Some((name, found)) = find("-journal")? else {
        return Ok(());
    };
    // One that is a file of this process under another name must not be opened: closing it would end
    // the locks of this process on that file.
    #[cfg(unix)]
    let alone = found.nlink() == 1;
    #[cfg(not(unix))]
    let alone = true;
    if !found.is_file() || !alone {
        return Err(WalletError::Container("its -journal file is a link or no file".to_owned()));
    }
    // SQLite passes over an empty one.
    if found.len() == 0 {
        return Ok(());
    }
    let mut journal = open_regular_file(&name)?;
    #[cfg(unix)]
    {
        let opened = journal.metadata().map_err(|source| io_error(&name, source))?;
        if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
            // It took the place of the one looked at, so it can be such a file. It stays open.
            std::mem::forget(journal);
            return Err(WalletError::Changed);
        }
    }
    // Core has its wallets open in SQLite's exclusive mode, which clears the start of the journal
    // after each change and removes the journal only when the wallet is closed.
    let mut first = [0];
    match journal.read(&mut first).map_err(|source| io_error(&name, source))? {
        1 if first != [0] => Err(WalletError::UncleanShutdown),
        _ => Ok(()),
    }
}

enum ReadError {
    Sqlite(rusqlite::Error),
    Other(String),
}

impl From<rusqlite::Error> for ReadError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

fn read_records(file: &[u8]) -> Result<Vec<super::RawRecord>, ReadError> {
    let other = |why: &str| ReadError::Other(why.to_owned());
    let mut conn = Connection::open_in_memory()?;
    // SAFETY: SQLite only reads the bytes, and has them until `conn` is closed. That is when this
    // function ends, as nothing it returns borrows from `conn`; `file` outlives it. The bytes of
    // `PADDING` after it are there too.
    let bytes: &'static [u8] = unsafe { std::slice::from_raw_parts(file.as_ptr(), file.len()) };
    conn.deserialize_bytes(MAIN_DB, bytes)?;
    // What it sorts may otherwise go to a file.
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // The schema is the file's, and nothing in it may run before it is checked.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_BLOB)?;
    let version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(ReadError::Other(format!("unknown wallet schema version {version}")));
    }
    // Exactly Core's: the integrity check would evaluate any constraint or indexed expression.
    let schema: Vec<[String; 4]> = conn
        .prepare(
            "SELECT type, name, tbl_name, ifnull(sql, '') FROM sqlite_schema ORDER BY name LIMIT 3",
        )?
        .query_map([], |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]))?
        .collect::<Result<_, _>>()?;
    if schema != SCHEMA {
        return Err(other(OTHER_TABLES));
    }
    // Besides damage, this rules out pages that are used twice, so what follows is no larger than
    // the file.
    let check: String = conn.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(other("the database is damaged"));
    }
    let mut statement = conn.prepare("SELECT key, value FROM main NOT INDEXED")?;
    let mut rows = statement.query([])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        let column = |index| match row.get_ref(index)? {
            ValueRef::Blob(bytes) | ValueRef::Text(bytes) => Ok(bytes.into()),
            _ => Err(other("a record is not made of bytes")),
        };
        if records.len() == MAX_RECORDS {
            return Err(other(TOO_MANY_RECORDS));
        }
        records.push((column(0)?, column(1)?));
    }
    Ok(records)
}

fn sqlite_error(error: &rusqlite::Error) -> WalletError {
    WalletError::Container(match error.sqlite_error() {
        // The code alone: a message may quote the file.
        Some(error) => format!("SQLite error {}", error.extended_code),
        None => "the wallet table does not read".to_owned(),
    })
}
