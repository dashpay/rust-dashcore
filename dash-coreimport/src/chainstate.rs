//! Core's coins database, `chainstate/`, row by row (CH6b).
//!
//! The database must be one Core closed cleanly: it names the block its coins are at, and carries
//! no marker of a flush in progress. Every record is accounted for. One this reader does not know,
//! and the per-transaction coins of a release before v0.15, is refused, never skipped.

use std::path::Path;

use crate::leveldb::{LevelDbReader, Scan};
use crate::regtest_import::OBFUSCATE_KEY_KEY;
use crate::source::{best_block, deobfuscate, obfuscation_key};
use crate::{Error, Hash256, Result};

// Core: txdb.cpp:29-37 at v24.0.7
const DB_COIN: u8 = b'C';
const DB_COINS: u8 = b'c';
const DB_BEST_BLOCK: &[u8] = b"B";
const DB_HEAD_BLOCKS: &[u8] = b"H";

/// A stopped Core node's coins database.
pub struct CoreChainstate {
    db: LevelDbReader,
    xor: [u8; 8],
    best_block: Hash256,
}

impl CoreChainstate {
    /// Opens `dir`, whose files must not change while it is read.
    pub fn open(dir: &Path) -> Result<Self> {
        let db = LevelDbReader::open(dir)?;
        if db.get(DB_HEAD_BLOCKS)?.is_some() {
            return Err(Error::Inconsistent(
                "the chainstate is in the middle of a flush: start it once with Dash Core".into(),
            ));
        }
        let xor = obfuscation_key(&db)?;
        let best_block = best_block(&db, xor)?
            .ok_or_else(|| Error::Inconsistent("the chainstate has no best block".into()))?;
        Ok(Self {
            db,
            xor,
            best_block,
        })
    }

    /// The block the coins are at.
    pub fn best_block(&self) -> &Hash256 {
        &self.best_block
    }

    /// Every coin, in the database's key order.
    pub fn coins(&self) -> Result<CoinRows<'_>> {
        Ok(CoinRows {
            scan: self.db.scan()?,
            xor: self.xor,
            key: Vec::new(),
            value: Vec::new(),
        })
    }
}

/// The rows of [`CoreChainstate::coins`].
pub struct CoinRows<'a> {
    scan: Scan<'a>,
    xor: [u8; 8],
    key: Vec<u8>,
    value: Vec<u8>,
}

impl CoinRows<'_> {
    /// The next coin: its key without Core's `'C'` prefix (`txid ‖ VARINT(vout)`), and its value
    /// deobfuscated (Core's `Coin` serialization). Neither is decoded here.
    pub fn next_coin(&mut self) -> Result<Option<(&[u8], &[u8])>> {
        loop {
            let Some((key, value)) = self.scan.next_record()? else {
                return Ok(None);
            };
            match key {
                [DB_COIN, rest @ ..] => {
                    self.key.clear();
                    self.key.extend_from_slice(rest);
                    self.value.clear();
                    self.value.extend_from_slice(value);
                    deobfuscate(&mut self.value, self.xor);
                    return Ok(Some((&self.key, &self.value)));
                }
                [DB_COINS, ..] => {
                    return Err(Error::Inconsistent(
                        "the chainstate holds coins of a release before v0.15".into(),
                    ));
                }
                DB_BEST_BLOCK | OBFUSCATE_KEY_KEY => {}
                _ => {
                    return Err(Error::malformed(
                        "chainstate key",
                        format!("unknown record {}", key.escape_ascii()),
                    ));
                }
            }
        }
    }
}
