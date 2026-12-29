//! The active chain as one linearized block file: each block, in height order, as
//! `message start ‖ size (u32 LE) ‖ block`. It is what Core's `contrib/linearize` writes to its
//! `output_file` (`bootstrap.dat`), and what `-loadblock` reads.
//!
//! The chain is the one the stopped node's coins are at, read from its chainstate without a
//! write. Every index entry is checked against its hash, and every block against its entry's
//! hash and its own merkle root before it is written, so a damaged store fails the export
//! instead of the import. The caller names the output, so nothing here can write into a data
//! directory (FR-IMP-05).

use std::io::{self, BufWriter, Write as _};
use std::path::PathBuf;
use std::sync::Arc;

use dash_chain::BlockIndexRecord;
use dash_consensus::primitives::{BlockHash, CoreBytes, Header, decode_block};
use dashd_chainstate::store::{
    AbortSink, CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, GuardedRead as _, Meta,
};
use dashd_store::flatfile::{BlockFileReader, FlatFileError, FlatFilePos};
use dashd_store::{Cf, KvEngine, RocksEngine, StoreError};

/// How many blocks pass between two calls of `write_to`'s progress callback.
const PROGRESS_BLOCKS: u32 = 100_000;
const BUFFER: usize = 1 << 20;

/// Why an export did not finish.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("cannot write the blocks: {0}")]
    Write(io::Error),
    #[error("cannot read the chainstate: {0}")]
    Store(#[from] StoreError),
    #[error("the chainstate {0}; start the node, let it finish and stop it")]
    Unsettled(&'static str),
    #[error("the block index is damaged at {hash}: {what}")]
    Index {
        hash: BlockHash,
        what: String,
    },
    #[error("the chainstate belongs to another chain: its block at height {height} is {hash}")]
    WrongChain {
        height: u32,
        hash: BlockHash,
    },
    #[error("no blocks from height {first} to {last}: the chain's tip is at height {tip}")]
    Range {
        first: u32,
        last: u32,
        tip: u32,
    },
    #[error("the node has pruned the block at height {0}; the blocks above it can be exported")]
    Pruned(u32),
    #[error("cannot read the block at height {height}: {source}")]
    Read {
        height: u32,
        source: FlatFileError,
    },
    #[error("the block at height {height} is damaged on disk: {what}")]
    Block {
        height: u32,
        what: String,
    },
}

/// One export of a stopped node's active chain.
pub struct Export {
    /// The chainstate database.
    pub chainstate: PathBuf,
    /// The directory of the `blk?????.dat` files.
    pub blocks: PathBuf,
    pub message_start: [u8; 4],
    /// The chain's first blocks, by height: genesis, and on a devnet the block that tells it from
    /// the other devnets.
    pub first_blocks: Vec<BlockHash>,
    /// The first height to write.
    pub first: u32,
    /// The last height to write, the tip's by default.
    pub last: Option<u32>,
}

/// What an export wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exported {
    pub first: u32,
    pub last: u32,
    pub last_hash: BlockHash,
    pub bytes: u64,
}

/// The tool has no node to stop: a failed read is only its caller's error.
struct NoNode;

impl AbortSink for NoNode {
    fn abort_node(&self, _: &str, _: Option<&str>) {}
    fn read_failed(&self, _: &str) {}
}

/// The blocks to write, by height from the first.
type Located = Vec<(BlockHash, FlatFilePos)>;

impl Export {
    /// Writes the blocks to `out`. `progress` is called with the height reached every
    /// [`PROGRESS_BLOCKS`] blocks.
    pub fn write_to(
        &self,
        out: &mut dyn io::Write,
        progress: &mut dyn FnMut(u32),
    ) -> Result<Exported, ExportError> {
        let blocks = self.locate()?;
        let bytes = self.write_blocks(&blocks, out, progress)?;
        let (last_hash, _) = blocks.last().expect("a range is never empty");
        Ok(Exported {
            first: self.first,
            last: self.first + (blocks.len() - 1) as u32,
            last_hash: *last_hash,
            bytes,
        })
    }

    /// The range's blocks on the active chain, from the stopped node's chainstate.
    fn locate(&self) -> Result<Located, ExportError> {
        let engine = RocksEngine::open_read_only(&self.chainstate, &CHAINSTATE_SCHEMA)?
            .ok_or(ExportError::Unsettled("was never completely created"))?;
        let engine = GuardedEngine::new(engine, GlobalFailStop::default(), Arc::new(NoNode));
        locate(&engine, &self.first_blocks, self.first, self.last)
    }

    fn write_blocks(
        &self,
        blocks: &Located,
        out: &mut dyn io::Write,
        progress: &mut dyn FnMut(u32),
    ) -> Result<u64, ExportError> {
        let reader = BlockFileReader::open_read_only(&self.blocks);
        let mut out = BufWriter::with_capacity(BUFFER, out);
        let mut record = Vec::new();
        let mut total = 0;
        for (height, (hash, pos)) in (self.first..).zip(blocks) {
            reader.read_block(*pos, &mut record).map_err(|source| ExportError::Read {
                height,
                source,
            })?;
            let block = checked(&record, hash).map_err(|what| ExportError::Block {
                height,
                what,
            })?;
            let size = u32::try_from(block.as_slice().len()).expect("a record's size is a u32");
            for bytes in [&self.message_start[..], &size.to_le_bytes(), block.as_slice()] {
                out.write_all(bytes).map_err(ExportError::Write)?;
            }
            total += 8 + u64::from(size);
            if height > self.first && height % PROGRESS_BLOCKS == 0 {
                progress(height);
            }
        }
        out.flush().map_err(ExportError::Write)?;
        Ok(total)
    }
}

/// Walks the index from the coins' block down to genesis, keeping `first..=last`.
fn locate<E: KvEngine>(
    db: &GuardedEngine<E>,
    first_blocks: &[BlockHash],
    first: u32,
    last: Option<u32>,
) -> Result<Located, ExportError> {
    let meta = Meta::read(db).map_err(|e| e.into_store_error())?;
    if meta.wiping || meta.reindexing {
        return Err(ExportError::Unsettled("is being rebuilt"));
    }
    if meta.head_blocks.is_some() {
        return Err(ExportError::Unsettled("was not completely written"));
    }
    let tip = meta.tip.ok_or(ExportError::Unsettled("holds no blocks yet"))?;
    if meta.evo_tip != Some(tip) {
        return Err(ExportError::Unsettled("and its evo state are at different blocks"));
    }
    let cf = CHAINSTATE_SCHEMA.cf("block_index").expect("the chainstate schema has it");
    let mut entry = index_entry(db, cf, &tip)?;
    let tip_height = entry.height;
    // A devnet's own first block, which its node adds as it creates the chain.
    if (tip_height as usize) + 1 < first_blocks.len() {
        return Err(ExportError::WrongChain {
            height: tip_height,
            hash: tip,
        });
    }
    let last = last.unwrap_or(tip_height.max(first));
    if first > last || last > tip_height {
        return Err(ExportError::Range {
            first,
            last,
            tip: tip_height,
        });
    }
    let mut blocks = Vec::new();
    let mut hash = tip;
    loop {
        if (first..=last).contains(&entry.height) {
            let (Some(file), Some(pos)) = (entry.file, entry.data_pos) else {
                return Err(ExportError::Pruned(entry.height));
            };
            let file = u32::try_from(file).expect("a decoded file number is not negative");
            blocks.push((hash, FlatFilePos::new(file, pos)));
        }
        if first_blocks.get(entry.height as usize).is_some_and(|want| *want != hash) {
            return Err(ExportError::WrongChain {
                height: entry.height,
                hash,
            });
        }
        if entry.height == 0 {
            break;
        }
        let parent = index_entry(db, cf, &entry.header.prev_hash())?;
        if parent.height + 1 != entry.height {
            return Err(ExportError::Index {
                hash,
                what: format!("height {} over a parent at {}", entry.height, parent.height),
            });
        }
        hash = entry.header.prev_hash();
        entry = parent;
    }
    blocks.reverse();
    Ok(blocks)
}

fn index_entry<E: KvEngine>(
    db: &GuardedEngine<E>,
    cf: Cf,
    hash: &BlockHash,
) -> Result<BlockIndexRecord, ExportError> {
    let damaged = |what: String| ExportError::Index {
        hash: *hash,
        what,
    };
    let value = db
        .read(cf, hash.as_bytes())
        .map_err(|e| e.into_store_error())?
        .ok_or_else(|| damaged("no entry".to_owned()))?;
    let entry = BlockIndexRecord::decode(&value).map_err(|e| damaged(e.to_string()))?;
    let named = Header::new(entry.header).hash();
    if named != *hash {
        return Err(damaged(format!("it holds {named}")));
    }
    Ok(entry)
}

/// The block `record` starts with, in Core's serialization, if it is the one named `hash` with
/// the transactions its header commits to. A record can be longer than its block
/// ([`BlockFileReader::read_block`]).
fn checked(mut record: &[u8], hash: &BlockHash) -> Result<CoreBytes, String> {
    let decoded = decode_block(&mut record).map_err(|e| e.to_string())?;
    let block = decoded.value();
    if block.hash() != *hash {
        return Err(format!("it is {}, not {hash}", block.hash()));
    }
    if block.merkle() != (block.header().merkle_root(), false) {
        return Err("its transactions do not match its header".to_owned());
    }
    Ok(decoded.core_bytes())
}

#[cfg(test)]
mod tests {
    use dash_chain::Status;
    use dash_primitives::BlockHeader;
    use dashd_store::{Commit, KvBatch as _, MemoryEngine};

    use super::*;

    const HAVE: u32 = Status::HAVE_DATA;

    fn header(prev: BlockHash, nonce: u32) -> BlockHeader {
        let d = BlockHeader::default();
        BlockHeader::new(d.version(), prev, d.merkle_root(), d.time(), d.bits(), nonce)
    }

    /// An index of a chain with `status` at each height, its tip record at the last, and its
    /// hashes. `edit` changes the batch before it is written.
    fn chain(
        status: &[u32],
        edit: impl FnOnce(&mut <MemoryEngine as KvEngine>::Batch, &[BlockHash]),
    ) -> (GuardedEngine<MemoryEngine>, Vec<BlockHash>) {
        let db = GuardedEngine::new(
            MemoryEngine::new(&CHAINSTATE_SCHEMA),
            GlobalFailStop::default(),
            Arc::new(NoNode),
        );
        let cf = CHAINSTATE_SCHEMA.cf("block_index").unwrap();
        let mut batch = db.batch();
        let mut hashes: Vec<BlockHash> = Vec::new();
        for (height, status) in (0u32..).zip(status) {
            let have = status & HAVE != 0;
            let header = header(hashes.last().copied().unwrap_or_default(), height);
            let record = BlockIndexRecord {
                height,
                status: Status(*status),
                n_tx: 1,
                file: have.then_some(7),
                data_pos: have.then_some(8 + u64::from(height)),
                undo_pos: None,
                header,
            };
            let hash = Header::new(header).hash();
            batch.put(cf, hash.as_bytes(), &record.to_bytes());
            hashes.push(hash);
        }
        Meta::put_tip(&mut batch, hashes.last().unwrap());
        Meta::put_evo_tip(&mut batch, hashes.last().unwrap());
        edit(&mut batch, &hashes);
        db.write(batch, Commit::Durable).unwrap();
        (db, hashes)
    }

    #[test]
    fn a_range_is_the_active_chain_s_blocks_in_height_order() {
        let (db, hashes) = chain(&[HAVE; 5], |_, _| {});
        let located = |first, last| {
            locate(&db, &hashes[..2], first, last)
                .unwrap()
                .iter()
                .map(|(hash, pos)| {
                    assert_eq!(pos.file, 7);
                    (*hash, pos.pos)
                })
                .collect::<Vec<_>>()
        };
        let want: Vec<_> = hashes.iter().copied().zip(8..).collect();
        assert_eq!(located(0, None), want);
        assert_eq!(located(2, None), want[2..]);
        assert_eq!(located(1, Some(3)), want[1..=3]);
        assert_eq!(located(4, Some(4)), want[4..]);
    }

    #[test]
    fn a_range_past_the_tip_or_reversed_is_refused() {
        let (db, hashes) = chain(&[HAVE; 3], |_, _| {});
        for (first, last) in [(0, Some(3)), (2, Some(1)), (3, None)] {
            assert!(
                matches!(
                    locate(&db, &hashes[..1], first, last),
                    Err(ExportError::Range {
                        tip: 2,
                        ..
                    })
                ),
                "{first} {last:?}"
            );
        }
    }

    #[test]
    fn a_pruned_range_names_the_highest_missing_block() {
        let (db, hashes) = chain(&[0, 0, 0, HAVE, HAVE], |_, _| {});
        assert!(matches!(locate(&db, &hashes[..1], 0, None), Err(ExportError::Pruned(2))));
        assert_eq!(locate(&db, &hashes[..1], 3, None).unwrap().len(), 2);
    }

    #[test]
    fn a_chainstate_that_is_not_at_rest_is_refused() {
        type Edit = fn(&mut <MemoryEngine as KvEngine>::Batch, &[BlockHash]);
        let edits: [Edit; 6] = [
            |b, h| Meta::put_head_blocks(b, &h[1], Some(&h[0])),
            |b, _| Meta::erase_tip(b),
            |b, _| Meta::erase_evo_tip(b),
            |b, h| Meta::put_evo_tip(b, &h[0]),
            |b, _| Meta::put_reindexing(b, true),
            |b, _| Meta::put_wiping(b, true),
        ];
        for (i, edit) in edits.into_iter().enumerate() {
            let (db, hashes) = chain(&[HAVE; 2], edit);
            let got = locate(&db, &hashes[..1], 0, None);
            assert!(matches!(got, Err(ExportError::Unsettled(_))), "{i}: {got:?}");
        }
    }

    #[test]
    fn a_damaged_index_or_another_chain_s_is_refused() {
        let cf = CHAINSTATE_SCHEMA.cf("block_index").unwrap();
        let (db, hashes) = chain(&[HAVE; 4], |b, h| b.delete(cf, h[1].as_bytes()));
        let got = locate(&db, &hashes[..1], 3, None);
        assert!(
            matches!(&got, Err(ExportError::Index { hash, .. }) if *hash == hashes[1]),
            "{got:?}"
        );
        // The entry of the block at height 2 holds a sibling of it, above the range.
        let (db, hashes) = chain(&[HAVE; 4], |b, h| {
            let record = BlockIndexRecord {
                height: 2,
                status: Status(HAVE),
                n_tx: 1,
                file: Some(7),
                data_pos: Some(10),
                undo_pos: None,
                header: header(h[1], 99),
            };
            b.put(cf, h[2].as_bytes(), &record.to_bytes());
        });
        let got = locate(&db, &hashes[..1], 0, Some(1));
        assert!(
            matches!(&got, Err(ExportError::Index { hash, .. }) if *hash == hashes[2]),
            "{got:?}"
        );
        // Another genesis, another devnet's first block, and regtest's lone genesis on a devnet.
        let (db, hashes) = chain(&[HAVE; 3], |_, _| {});
        let (lone, _) = chain(&[HAVE], |_, _| {});
        for (db, height, expected) in [
            (&db, 0, vec![hashes[1]]),
            (&db, 1, vec![hashes[0], hashes[2]]),
            (&lone, 0, vec![hashes[0], hashes[1]]),
        ] {
            let got = locate(db, &expected, 0, None);
            assert!(
                matches!(&got, Err(ExportError::WrongChain { height: h, .. }) if *h == height),
                "{got:?}"
            );
        }
    }
}
