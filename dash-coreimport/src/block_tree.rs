//! Core's block index database, `blocks/index/`, row by row (CH6b).

use std::path::Path;

use dashd_store::codec::{read_varint_u32, write_varint};

use crate::leveldb::{LevelDbReader, Scan};
use crate::regtest_import::OBFUSCATE_KEY_KEY;
use crate::{Error, Hash256, Result};

// Core: txdb.cpp:30-49 at v24.0.7
const DB_BLOCK_FILES: u8 = b'f';
const DB_BLOCK_INDEX: u8 = b'b';
const DB_FLAG: u8 = b'F';
const DB_REINDEX_FLAG: &[u8] = b"R";
const DB_LAST_BLOCK: &[u8] = b"l";
/// Rows of releases that kept the transaction, address, spent and timestamp indexes here: Core
/// moves or drops them at a start with the index on, and never reads them otherwise.
const DB_OLD_INDEXES: [u8; 6] = *b"Ttaups";

/// `CDiskBlockIndex`'s fixed tail: the block's hash, then the 80-byte header.
const TAIL: usize = 32 + 80;

/// A row of the block index database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockTreeRow<'a> {
    /// A block: its hash, and Core's `CDiskBlockIndex` without the client version in front and the
    /// hash before the header, which is the node's own `BlockIndexRecord` encoding.
    Block {
        hash: Hash256,
        record: &'a [u8],
    },
    /// A block file's `CBlockFileInfo`.
    File {
        number: u32,
        info: &'a [u8],
    },
    /// The last block file.
    LastFile(u32),
}

/// A stopped Core node's block index database.
pub struct CoreBlockTree {
    db: LevelDbReader,
}

impl CoreBlockTree {
    /// Opens `dir`, whose files must not change while it is read.
    pub fn open(dir: &Path) -> Result<Self> {
        Ok(Self {
            db: LevelDbReader::open(dir)?,
        })
    }

    /// Every row the node's block index needs, in the database's key order. A pruned node's
    /// database, and one in the middle of a reindex, are refused.
    pub fn rows(&self) -> Result<BlockTreeRows<'_>> {
        Ok(BlockTreeRows {
            scan: self.db.scan()?,
            value: Vec::new(),
        })
    }
}

/// The rows of [`CoreBlockTree::rows`].
pub struct BlockTreeRows<'a> {
    scan: Scan<'a>,
    value: Vec<u8>,
}

impl BlockTreeRows<'_> {
    pub fn next_row(&mut self) -> Result<Option<BlockTreeRow<'_>>> {
        loop {
            let Some((key, value)) = self.scan.next_record()? else {
                return Ok(None);
            };
            match key {
                [DB_BLOCK_INDEX, hash @ ..] => {
                    let hash = hash.try_into().map_err(|_| unknown(key))?;
                    self.value.clear();
                    block_record(&hash, value, &mut self.value)?;
                    return Ok(Some(BlockTreeRow::Block {
                        hash,
                        record: &self.value,
                    }));
                }
                [DB_BLOCK_FILES, number @ ..] => {
                    let number = file_number("block file key", number)?;
                    self.value.clear();
                    self.value.extend_from_slice(value);
                    return Ok(Some(BlockTreeRow::File {
                        number,
                        info: &self.value,
                    }));
                }
                DB_LAST_BLOCK => {
                    return Ok(Some(BlockTreeRow::LastFile(file_number("last file", value)?)));
                }
                DB_REINDEX_FLAG => {
                    return Err(Error::Inconsistent("Dash Core has a reindex to finish".into()));
                }
                [DB_FLAG, ..] => {
                    if key == b"F\x10prunedblockfiles" && value != b"0" {
                        return Err(Error::Inconsistent("the block files are pruned".into()));
                    }
                }
                OBFUSCATE_KEY_KEY if value == [8, 0, 0, 0, 0, 0, 0, 0, 0] => {}
                [prefix, ..] if DB_OLD_INDEXES.contains(prefix) => {}
                _ => return Err(unknown(key)),
            }
        }
    }
}

fn unknown(key: &[u8]) -> Error {
    Error::malformed("block index key", format!("unknown record {}", key.escape_ascii()))
}

fn file_number(what: &'static str, bytes: &[u8]) -> Result<u32> {
    let bytes = bytes.try_into().map_err(|_| Error::malformed(what, "expected four bytes"))?;
    u32::try_from(i32::from_le_bytes(bytes))
        .map_err(|_| Error::malformed(what, "negative file number"))
}

/// Appends `value`, a `CDiskBlockIndex`, to `out` without its client version and its hash, which
/// must be the key's.
// Core: chain.h:391-413 CDiskBlockIndex::SERIALIZE_METHODS at v24.0.7
fn block_record(hash: &Hash256, value: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let malformed = |detail: &str| {
        Error::malformed("block index record", format!("{}: {detail}", crate::hash_to_hex(hash)))
    };
    let (mut fields, tail) = value
        .len()
        .checked_sub(TAIL)
        .map(|at| value.split_at(at))
        .ok_or_else(|| malformed("shorter than a hash and a header"))?;
    let (stored, header) = tail.split_at(32);
    if stored != hash {
        return Err(malformed("it names another block"));
    }
    let version = read_varint_u32(&mut fields).map_err(|e| malformed(&e.to_string()))?;
    let mut canonical = Vec::new();
    write_varint(&mut canonical, u64::from(version));
    if !value.starts_with(&canonical) || i32::try_from(version).is_err() {
        return Err(malformed("a client version Core does not write"));
    }
    out.extend_from_slice(fields);
    out.extend_from_slice(header);
    Ok(())
}
