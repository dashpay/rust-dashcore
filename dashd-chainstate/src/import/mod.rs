//! The write half of the fast import of a Dash Core datadir (CH6b; A1 §2.10): Core's block index,
//! evo state and coins, as `dash_coreimport` reads their rows, into an empty chainstate.
//!
//! The rows come from a database this node did not write, so each is decoded, must have the one
//! encoding this store writes, and must agree with the others:
//! - a block's key is the X11 hash of its header, which has the proof of work it claims;
//! - every block but the genesis follows one a height below it;
//! - the blocks up to the coins' tip have a transaction count, and their data and undo records lie
//!   in known files; none of them is failed or in conflict with a ChainLock;
//! - the evo rows are those of the best chain ([`EvoImport`]);
//! - a coin is spendable, in the money range and not above the tip, and the keys ascend.
//!
//! [`ChainstateImport::begin`] first sets the markers of an interrupted `-reindex` wipe
//! ([`wipe_block_tree`](crate::store::wipe_block_tree)'s) durably, and only
//! [`CheckedImport::commit`] clears them, in the batch that writes the tip. A start on a store an
//! import left unfinished therefore wipes it and reindexes the block files, which is the safe
//! import if the caller has put them in place before `begin`. `begin` itself empties such a store
//! and imports again; [`is_whole`] tells one whose import was committed.

pub mod compare;
mod evo;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use dash_chain::{BlockIndexRecord, Status};
use dash_consensus::coins::CoinRef;
use dash_consensus::coins::stats::{CoinStatsHashType, UtxoSetScan, UtxoSetStats};
use dash_consensus::money_range;
use dash_consensus::pow::{PowParams, check_proof_of_work};
use dash_consensus::primitives::{BlockHash, Header};
use dash_dml::MnList;
use dash_num::CompactTarget;
use dash_params::ChainSetup;
use dashd_store::flatfile::BlockFileInfo;
use dashd_store::{Cf, Commit, KvBatch as _, KvEngine, KvRead as _, StoreError, ValueCodec as _};

pub use evo::{EvoImport, EvoSource};

use crate::coins::OutPointKey;
use crate::evo::EvoCodec;
use crate::store::{CHAINSTATE_SCHEMA, CoinsReadError, GuardedEngine, Meta, empty_block_tree};

/// The bytes a batch gathers before it is written.
const BATCH_BYTES: usize = 16 << 20;

/// Every bit of a block's status.
// Core: chain.h BlockStatus at v24.0.7
const KNOWN_STATUS: u32 = Status::VALID_MASK
    | Status::HAVE_MASK
    | Status::FAILED_MASK
    | Status::CONFLICT_CHAINLOCK
    | Status::ASSUMED_VALID;

/// Why an import stopped. Nothing it wrote is reachable: see the module documentation.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("the destination chainstate is not empty")]
    NotEmpty,
    /// A row that does not decode, or decodes to something its database cannot hold.
    #[error("{what} {row}: {detail}")]
    Row {
        what: &'static str,
        row: String,
        detail: String,
    },
    /// The rows do not agree with one another.
    #[error("{0}")]
    Inconsistent(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

type Result<T, E = ImportError> = std::result::Result<T, E>;

fn cf(name: &str) -> Cf {
    CHAINSTATE_SCHEMA.cf(name).expect("a chainstate column family")
}

/// Whether `db` is what a committed import of the chain to `tip` left, before anything else ran on
/// it.
pub fn is_whole<E: KvEngine>(db: &GuardedEngine<E>, tip: &BlockHash) -> Result<bool> {
    let meta = Meta::read(db).map_err(CoinsReadError::into_store_error)?;
    let whole = Meta {
        tip: Some(*tip),
        evo_tip: Some(*tip),
        last_file: meta.last_file,
        ..Meta::default()
    };
    Ok(meta == whole)
}

/// The writes of an import, gathered into batches.
struct Writer<'a, E: KvEngine> {
    db: &'a GuardedEngine<E>,
    batch: E::Batch,
    batch_bytes: usize,
}

impl<E: KvEngine> Writer<'_, E> {
    fn put(&mut self, cf: Cf, key: &[u8], value: &[u8]) -> Result<()> {
        self.batch.put(cf, key, value);
        if self.batch.size_bytes() >= self.batch_bytes {
            self.write(Commit::Buffered)?;
        }
        Ok(())
    }

    fn write(&mut self, commit: Commit) -> Result<()> {
        let batch = std::mem::replace(&mut self.batch, self.db.batch());
        Ok(self.db.write(batch, commit)?)
    }
}

/// What the import keeps of a block to check the chain to the tip.
struct Block {
    prev: BlockHash,
    height: u32,
    status: Status,
    n_tx: u32,
    file: Option<i32>,
    data_pos: Option<u64>,
    undo_pos: Option<u64>,
    merkle: [u8; 8],
    version: i32,
    time: u32,
    bits: u32,
}

impl Block {
    /// Where the block's data is stored, if it is.
    fn place(&self) -> Option<StoredBlock> {
        Some(StoredBlock {
            file: self.file?.try_into().ok()?,
            data_pos: self.data_pos?,
            undo_pos: self.undo_pos,
            merkle: self.merkle,
        })
    }
}

/// Where a block whose data the index says is stored lies: the caller checks the files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    pub file: u32,
    pub data_pos: u64,
    pub undo_pos: Option<u64>,
    /// The first bytes of the header's merkle root.
    pub merkle: [u8; 8],
}

/// An import taking the block index.
pub struct ChainstateImport<'a, E: KvEngine> {
    out: Writer<'a, E>,
    params: &'a ChainSetup,
    pow: PowParams,
    blocks: HashMap<BlockHash, Block>,
    files: BTreeMap<u32, BlockFileInfo>,
    last_file: Option<u32>,
}

impl<'a, E: KvEngine> ChainstateImport<'a, E> {
    /// Begins an import of the chain `params` describe into `db`, which must hold no chainstate
    /// record but those of an import or a `-reindex` wipe that did not finish: it removes these.
    pub fn begin(db: &'a GuardedEngine<E>, params: &'a ChainSetup) -> Result<Self> {
        Self::begin_with(db, params, BATCH_BYTES)
    }

    fn begin_with(
        db: &'a GuardedEngine<E>,
        params: &'a ChainSetup,
        batch_bytes: usize,
    ) -> Result<Self> {
        let pow = PowParams::from_chain_params(params)
            .map_err(|e| ImportError::Inconsistent(e.to_string()))?;
        let meta = Meta::read(db).map_err(CoinsReadError::into_store_error)?;
        if meta.wiping_tree {
            empty_block_tree(db)?;
        } else if meta != Meta::default() {
            return Err(ImportError::NotEmpty);
        }
        for spec in CHAINSTATE_SCHEMA.cfs.iter().filter(|spec| spec.name != "meta") {
            if let Some(row) = db.iter_prefix(cf(spec.name), &[]).next() {
                row?;
                return Err(ImportError::NotEmpty);
            }
        }
        let mut out = Writer {
            db,
            batch: db.batch(),
            batch_bytes,
        };
        set_unfinished(&mut out.batch, true);
        out.write(Commit::Durable)?;
        Ok(Self {
            out,
            params,
            pow,
            blocks: HashMap::new(),
            files: BTreeMap::new(),
            last_file: None,
        })
    }

    /// A block index entry, in [`BlockIndexRecord`]'s encoding.
    pub fn put_block(&mut self, hash: &BlockHash, record: &[u8]) -> Result<()> {
        let bad = |detail: String| ImportError::Row {
            what: "block index record",
            row: hash.to_string(),
            detail,
        };
        let decoded = BlockIndexRecord::decode(record).map_err(|e| bad(e.to_string()))?;
        if decoded.to_bytes() != record {
            return Err(bad("not the encoding of its value".into()));
        }
        let status = decoded.status.bits();
        if status & !KNOWN_STATUS != 0 || status & Status::VALID_MASK > Status::VALID_SCRIPTS {
            return Err(bad(format!("status {status:#x} is none Core writes")));
        }
        if Header::new(decoded.header).hash() != *hash {
            return Err(bad("the header's hash is another".into()));
        }
        // The node's own load of the index refuses such a block.
        let bits = CompactTarget::new(decoded.header.bits());
        if !check_proof_of_work(hash.as_bytes(), bits, &self.pow) {
            return Err(bad("the header has not the proof of work it claims".into()));
        }
        let block = Block {
            prev: decoded.header.prev_hash(),
            height: decoded.height,
            status: decoded.status,
            n_tx: decoded.n_tx,
            file: decoded.file,
            data_pos: decoded.data_pos,
            undo_pos: decoded.undo_pos,
            merkle: *decoded.header.merkle_root().as_bytes().first_chunk().expect("32 bytes"),
            version: decoded.header.version(),
            time: decoded.header.time(),
            bits: decoded.header.bits(),
        };
        if self.blocks.insert(*hash, block).is_some() {
            return Err(bad("given twice".into()));
        }
        self.out.put(cf("block_index"), hash.as_bytes(), record)
    }

    /// A block file's statistics, in [`BlockFileInfo`]'s encoding.
    pub fn put_file(&mut self, number: u32, info: &[u8]) -> Result<()> {
        let bad = |detail: String| ImportError::Row {
            what: "block file record",
            row: number.to_string(),
            detail,
        };
        let decoded = BlockFileInfo::decode_value(info).map_err(|e| bad(e.to_string()))?;
        let mut canonical = Vec::new();
        decoded.encode_value(&mut canonical);
        if canonical != info {
            return Err(bad("not the encoding of its value".into()));
        }
        if self.files.insert(number, decoded).is_some() {
            return Err(bad("given twice".into()));
        }
        self.out.put(cf("block_files"), &number.to_be_bytes(), info)
    }

    /// The blocks given so far whose data is stored, stale ones included, in no order.
    pub fn stored(&self) -> Vec<StoredBlock> {
        self.blocks.values().filter_map(Block::place).collect()
    }

    pub fn set_last_file(&mut self, number: u32) {
        self.last_file = Some(number);
    }

    /// Ends the block index, whose chain from `genesis` to `tip` must be whole, and begins the evo
    /// rows.
    pub fn evo(
        mut self,
        tip: &BlockHash,
        genesis: &BlockHash,
        codec: EvoCodec,
    ) -> Result<EvoImport<'a, E>> {
        let last_file = self.check_files()?;
        self.check_chain(tip, genesis)?;
        Meta::put_last_file(&mut self.out.batch, last_file);
        Ok(EvoImport::new(self.out, self.blocks, tip, self.params, codec))
    }

    /// Core's number of the last block file. Every file up to it has its record, and so has every
    /// one up to the highest with a record: a block that a reindex finds in an earlier file sets
    /// the number back, and a start reads on past it.
    // Core: node/blockstorage.cpp:371-378,698-703 at v24.0.7
    fn check_files(&self) -> Result<u32> {
        let last = self
            .last_file
            .ok_or_else(|| ImportError::Inconsistent("no last block file record".into()))?;
        let highest = self.files.last_key_value().map_or(last, |(&file, _)| last.max(file));
        let known = self.files.keys().copied();
        if self.files.len() as u64 != u64::from(highest) + 1 || !known.eq(0..=highest) {
            return Err(ImportError::Inconsistent(format!(
                "the block file records are not those of files 0 to {highest}"
            )));
        }
        Ok(last)
    }

    /// Every block but the genesis follows one of the index, each with data has a transaction count,
    /// and none from `tip` back is at fault.
    fn check_chain(&self, tip: &BlockHash, genesis: &BlockHash) -> Result<()> {
        for (hash, block) in &self.blocks {
            let want = match self.blocks.get(&block.prev) {
                _ if hash == genesis => 0,
                // No overflow: a record's height is at most `i32::MAX`.
                Some(prev) => prev.height + 1,
                None => {
                    return Err(ImportError::Inconsistent(format!(
                        "block {hash} follows {}, which is not in the block index",
                        block.prev
                    )));
                }
            };
            if block.height != want {
                return Err(ImportError::Inconsistent(format!(
                    "block {hash} is at height {}, and its parent makes it {want}",
                    block.height
                )));
            }
            // Core: validation.cpp:5760 at v24.0.7 ChainstateManager::CheckBlockIndex
            if block.status.has(Status::HAVE_DATA) && block.n_tx == 0 {
                return Err(ImportError::Inconsistent(format!(
                    "block {hash} is in a block file, but has no transaction count"
                )));
            }
        }
        if !self.blocks.contains_key(tip) {
            return Err(ImportError::Inconsistent(format!(
                "the coins' tip {tip} is not in the block index"
            )));
        }
        let mut hash = tip;
        while let Some(block) = self.blocks.get(hash) {
            if let Some(fault) = self.fault(block) {
                return Err(ImportError::Inconsistent(format!(
                    "block {hash} at height {} is in the best chain, but {fault}",
                    block.height
                )));
            }
            hash = &block.prev;
        }
        Ok(())
    }

    /// Why `block` cannot be in the best chain. The genesis block has no undo record.
    fn fault(&self, block: &Block) -> Option<&'static str> {
        let genesis = block.height == 0;
        // Connecting genesis only sets the best block, so its scripts never count as checked.
        // Core: validation.cpp:2564-2568 at v24.0.7 ConnectBlock
        let valid = if genesis {
            Status::VALID_TRANSACTIONS
        } else {
            Status::VALID_SCRIPTS
        };
        if block.status.has(Status::CONFLICT_CHAINLOCK | Status::ASSUMED_VALID)
            || !block.status.is_valid(valid)
        {
            return Some("it is not fully valid");
        }
        let file = block.file.and_then(|n| u32::try_from(n).ok()).and_then(|n| self.files.get(&n));
        let inside = |pos: Option<u64>, size: fn(&BlockFileInfo) -> u64| {
            pos.zip(file).is_some_and(|(pos, file)| pos < size(file))
        };
        if !inside(block.data_pos, |f| f.size) {
            return Some("its data is in no block file");
        }
        if !genesis && !inside(block.undo_pos, |f| f.undo_size) {
            return Some("its undo data is in no undo file");
        }
        None
    }
}

/// An import taking the coins.
pub struct CoinsImport<'a, E: KvEngine> {
    out: Writer<'a, E>,
    tip: BlockHash,
    height: u32,
    masternodes: Arc<MnList>,
    previous: Vec<u8>,
    scan: UtxoSetScan,
}

impl<'a, E: KvEngine> CoinsImport<'a, E> {
    fn new(out: Writer<'a, E>, tip: BlockHash, masternodes: Arc<MnList>, height: u32) -> Self {
        Self {
            out,
            tip,
            height,
            masternodes,
            previous: Vec::new(),
            scan: UtxoSetScan::new(CoinStatsHashType::MuHash, &tip),
        }
    }

    /// The masternodes after the tip. The caller checks them against the source's own report.
    pub fn masternodes(&self) -> &MnList {
        &self.masternodes
    }

    /// A coin: `txid ‖ VARINT(vout)` and Core's `Coin` serialization, in ascending key order.
    pub fn put_coin(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let bad = |detail: &str| ImportError::Row {
            what: "coin",
            row: OutPointKey::from_db_key(key).map_or_else(
                || format!("with key {}", key.escape_ascii()),
                |k| format!("{}:{}", k.txid(), k.vout()),
            ),
            detail: detail.into(),
        };
        let outpoint = OutPointKey::from_db_key(key).ok_or_else(|| bad("not an outpoint"))?;
        if !self.previous.is_empty() && self.previous.as_slice() >= key {
            return Err(bad("not after the coin before it"));
        }
        let mut rest = value;
        let coin = CoinRef::decode(&mut rest).map_err(|e| bad(&e.to_string()))?;
        if !rest.is_empty() {
            return Err(bad(&format!("{} trailing bytes", rest.len())));
        }
        if coin.is_spent() || !money_range(coin.value()) {
            return Err(bad("an amount outside the money range"));
        }
        if coin.script_pubkey().is_unspendable() {
            return Err(bad("an unspendable output"));
        }
        if coin.height() > self.height {
            return Err(bad("created above the tip"));
        }
        let mut canonical = Vec::with_capacity(value.len());
        coin.write(&mut canonical);
        if canonical != value {
            return Err(bad("not the encoding of its value"));
        }
        self.scan.push(&outpoint.outpoint(), &coin);
        self.previous.clear();
        self.previous.extend_from_slice(key);
        self.out.put(cf("coins"), key, value)
    }

    /// Ends the coins. The caller checks [`CheckedImport::stats`] against the source's own report
    /// before it commits.
    pub fn finish(self) -> CheckedImport<'a, E> {
        CheckedImport {
            out: self.out,
            tip: self.tip,
            height: self.height,
            stats: self.scan.finish(),
        }
    }
}

/// An import whose rows are all given and checked against one another.
pub struct CheckedImport<'a, E: KvEngine> {
    out: Writer<'a, E>,
    tip: BlockHash,
    height: u32,
    stats: UtxoSetStats,
}

impl<E: KvEngine> CheckedImport<'_, E> {
    pub fn tip(&self) -> &BlockHash {
        &self.tip
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// The statistics of the coins given, with their MuHash.
    pub fn stats(&self) -> &UtxoSetStats {
        &self.stats
    }

    /// Writes the tip and clears the unfinished import's markers, in one durable batch.
    pub fn commit(mut self) -> Result<()> {
        self.out.write(Commit::Buffered)?;
        Meta::put_tip(&mut self.out.batch, &self.tip);
        Meta::put_evo_tip(&mut self.out.batch, &self.tip);
        set_unfinished(&mut self.out.batch, false);
        self.out.write(Commit::Durable)
    }
}

fn set_unfinished(batch: &mut impl dashd_store::KvBatch, on: bool) {
    Meta::put_wiping(batch, on);
    Meta::put_wiping_tree(batch, on);
    Meta::put_reindexing(batch, on);
}
