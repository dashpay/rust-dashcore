//! The fast import of a Dash Core data directory (CH6b; A1 §2.10): Core's block index, evo state
//! and coins transcoded into an empty chainstate, not rebuilt from the block files as a safe import
//! does, and checked against what the source node itself reported. `-importmode=fast` runs it as
//! P4 of the import's journal (`crate::datadir_import`).

use std::fmt;
use std::path::Path;

use dash_consensus::coins::stats::UtxoSetStats;
use dash_consensus::primitives::BlockHash;
use dash_coreimport::block_tree::{BlockTreeRow, CoreBlockTree};
use dash_coreimport::blockfiles::places::{BlockReader, Place, check_places};
use dash_coreimport::chainstate::CoreChainstate;
use dash_coreimport::evo_rows::{CoreEvoDb, EvoRow, ListSnapshots};
use dash_coreimport::source_report::{CoinTotals, SourceReport};
use dash_params::ChainSetup;
use dashd_chainstate::evo::EvoCodec;
use dashd_chainstate::import::{
    ChainstateImport, CheckedImport, EvoSource, ImportError, StoredBlock,
};
use dashd_chainstate::store::GuardedEngine;
use dashd_rpc::evo::masternodes;
use dashd_store::KvEngine;

use crate::rpc::{chain_name, key_io_params};

/// Why a fast import stopped. The destination is unfinished, and the next start empties it.
#[derive(Debug)]
pub enum FastImportError {
    /// The source does not read, or its report does not describe what was read.
    Source(dash_coreimport::Error),
    Import(ImportError),
    /// The caller asked it to stop.
    Stopped,
}

impl fmt::Display for FastImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => e.fmt(f),
            Self::Import(e) => e.fmt(f),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

impl std::error::Error for FastImportError {}

impl From<dash_coreimport::Error> for FastImportError {
    fn from(e: dash_coreimport::Error) -> Self {
        Self::Source(e)
    }
}

impl From<ImportError> for FastImportError {
    fn from(e: ImportError) -> Self {
        Self::Import(e)
    }
}

/// A stopped Core node's databases.
struct Databases {
    chainstate: CoreChainstate,
    evodb: CoreEvoDb,
    tree: CoreBlockTree,
}

impl Databases {
    /// Opens those in the network directory `source`, which `report` must be about.
    fn open(source: &Path, report: &SourceReport) -> Result<Self, dash_coreimport::Error> {
        report.check_release()?;
        refuse_snapshot(source)?;
        let chainstate = CoreChainstate::open(&source.join("chainstate"))?;
        report.check_tip(chainstate.best_block())?;
        let evodb = CoreEvoDb::open(&source.join("evodb"))?;
        if evodb.best_block() != chainstate.best_block() {
            return Err(dash_coreimport::Error::Inconsistent(
                "evodb and the chainstate are at different blocks: start and stop the source node \
                 again"
                    .into(),
            ));
        }
        Ok(Self {
            chainstate,
            evodb,
            tree: CoreBlockTree::open(&source.join("blocks/index"))?,
        })
    }
}

/// What a fast import of the network directory `source` refuses before it reads the databases'
/// rows: a report collected too early is the likely mistake.
pub(crate) fn check_source(
    source: &Path,
    report: &SourceReport,
    params: &ChainSetup,
) -> Result<(), dash_coreimport::Error> {
    report.check_chain(chain_name(params))?;
    Databases::open(source, report).map(drop)
}

/// Who waits for [`transcode`].
pub struct Watch<'a> {
    /// Asked before each row: whether to stop.
    pub stop: &'a dyn Fn() -> bool,
    /// Told each block's height once its evo state is made, and the tip's.
    pub walked: &'a dyn Fn(u32, u32),
}

/// Transcodes the block index, the evo state and the coins of the stopped Core node whose
/// databases are in `source`, as in its network directory, into `db`, an empty chainstate of the
/// chain `params` describe, whose lists `codec` writes. It checks the coins against `report`, and
/// that `blocks` holds the block files the index names. The caller commits the result.
pub fn transcode<'a, E: KvEngine>(
    source: &Path,
    blocks: &Path,
    report: &SourceReport,
    params: &'a ChainSetup,
    codec: EvoCodec,
    db: &'a GuardedEngine<E>,
    watch: &Watch<'_>,
) -> Result<CheckedImport<'a, E>, FastImportError> {
    let go_on = || match (watch.stop)() {
        true => Err(FastImportError::Stopped),
        false => Ok(()),
    };
    let Databases {
        chainstate,
        evodb,
        tree,
    } = Databases::open(source, report)?;
    let mut rows = tree.rows()?;
    let mut evo_rows = evodb.rows()?;
    let mut coins = chainstate.coins()?;
    let mut import = ChainstateImport::begin(db, params)?;
    while let Some(row) = rows.next_row()? {
        go_on()?;
        match row {
            BlockTreeRow::Block {
                hash,
                record,
            } => import.put_block(&BlockHash::from(hash), record)?,
            BlockTreeRow::File {
                number,
                info,
            } => import.put_file(number, info)?,
            BlockTreeRow::LastFile(number) => import.set_last_file(number),
        }
    }
    let stored = import.stored().into_iter().map(|b| Place {
        file: b.file,
        data_pos: b.data_pos,
        undo_pos: b.undo_pos,
        merkle: b.merkle,
    });
    check_places(blocks, params.message_start, &mut stored.collect::<Vec<_>>(), go_on)?;
    let genesis = BlockHash::from(*params.consensus.hash_genesis_block.as_bytes());
    let tip = BlockHash::from(*chainstate.best_block());
    let mut import = import.evo(&tip, &genesis, codec)?;
    while let Some(row) = evo_rows.next_row()? {
        go_on()?;
        match row {
            EvoRow::ListDiff {
                block,
                value,
            } => import.put_list_diff(block.into(), value),
            // Read when the import reaches its block.
            EvoRow::ListSnapshot {
                ..
            } => {}
            EvoRow::Mined {
                llmq_type,
                quorum,
                value,
            } => import.put_mined(llmq_type, quorum, value)?,
            EvoRow::MinedAt {
                llmq_type,
                index,
                mined_height,
                base_height,
            } => import.put_mined_at(llmq_type, index, mined_height, base_height),
            EvoRow::QuorumSnapshot {
                key,
                value,
            } => import.put_quorum_snapshot(key, value),
            EvoRow::CreditPool {
                block,
                value,
            } => import.put_credit_pool(block.into(), value),
            EvoRow::Signals {
                block,
                legacy,
                value,
            } => import.put_signals(block.into(), legacy, value),
        }
    }
    drop(evo_rows);
    let mut import = import.finish(&mut SourceNode {
        lists: evodb.list_snapshots()?,
        blocks: BlockReader::new(blocks, params.message_start),
        go_on: &go_on,
        walked: watch.walked,
    })?;
    let masternodes = masternodes(import.masternodes(), key_io_params(params)).map_err(|e| {
        dash_coreimport::Error::Inconsistent(format!(
            "a masternode of the imported list does not print: {}",
            e.check
        ))
    })?;
    report.check_masternodes(&masternodes.write())?;
    while let Some((key, value)) = coins.next_coin()? {
        go_on()?;
        import.put_coin(key, value)?;
    }
    let checked = import.finish();
    report.check_coins(&totals(&checked))?;
    Ok(checked)
}

/// What the evo state is made from besides the evo database's rows.
struct SourceNode<'a> {
    lists: ListSnapshots<'a>,
    blocks: BlockReader<'a>,
    go_on: &'a dyn Fn() -> Result<(), FastImportError>,
    walked: &'a dyn Fn(u32, u32),
}

impl EvoSource for SourceNode<'_> {
    type Error = FastImportError;

    fn list_snapshot(&mut self, block: &BlockHash) -> Result<Option<Vec<u8>>, FastImportError> {
        (self.go_on)()?;
        Ok(self.lists.get(block.as_bytes())?)
    }

    fn block(&mut self, place: &StoredBlock) -> Result<Vec<u8>, FastImportError> {
        (self.go_on)()?;
        Ok(self.blocks.read(place.file, place.data_pos)?)
    }

    fn walked(&mut self, height: u32, tip: u32) {
        (self.walked)(height, tip);
    }

    fn check_undo(&mut self, place: &StoredBlock, prev: &BlockHash) -> Result<(), FastImportError> {
        (self.go_on)()?;
        let undo_pos = place.undo_pos.ok_or_else(|| {
            dash_coreimport::Error::Inconsistent(format!(
                "the block after {prev} has no undo record"
            ))
        })?;
        Ok(self.blocks.check_undo(place.file, undo_pos, prev.as_bytes())?)
    }
}

/// A node that loaded a UTXO snapshot has two chainstates until it has checked the snapshot's, and
/// `chainstate` is then the one behind.
// Core: node/utxo_snapshot.h SNAPSHOT_CHAINSTATE_SUFFIX at v24.0.7
fn refuse_snapshot(source: &Path) -> Result<(), dash_coreimport::Error> {
    let path = source.join("chainstate_snapshot");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(dash_coreimport::Error::Io {
            path,
            source,
        }),
        Ok(_) => Err(dash_coreimport::Error::Inconsistent(
            "Dash Core is still checking a loaded UTXO snapshot (chainstate_snapshot)".into(),
        )),
    }
}

fn totals<E: KvEngine>(import: &CheckedImport<'_, E>) -> CoinTotals {
    let UtxoSetStats {
        transactions,
        txouts,
        bogosize,
        total_amount,
        hash,
    } = *import.stats();
    CoinTotals {
        height: import.height(),
        best_block: *import.tip().as_bytes(),
        txouts,
        bogosize,
        transactions: Some(transactions),
        // An overflow is no amount a report holds.
        total_amount: total_amount.unwrap_or(-1),
        muhash: hash.expect("the import's scan hashes"),
    }
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network, Release};

    use super::*;

    /// Core gives a devnet's own name as `chain`, not the network's.
    #[test]
    fn a_report_is_of_the_devnet_it_names() {
        let params = ChainParamsBuilder::new(Network::Devnet, Release::V24_0)
            .devnet_name("nd1")
            .build()
            .expect("devnet");
        let empty = tempfile::tempdir().unwrap();
        let block = "11".repeat(32);
        let refusal = |chain: &str| {
            let report = serde_json::json!({
                "format": "dash-core-source-report",
                "version": 2,
                "getnetworkinfo": { "subversion": "/Dash Core:24.0.7/" },
                "getblockchaininfo": { "chain": chain, "bestblockhash": block },
                "gettxoutsetinfo": {
                    "height": 1, "bestblock": block, "txouts": 1, "bogosize": 1,
                    "total_amount": 1.0, "muhash": block,
                },
                "protx list": [],
            });
            let report = SourceReport::parse(report.to_string().as_bytes()).unwrap();
            check_source(empty.path(), &report, &params).unwrap_err().to_string()
        };
        for other in ["devnet", "devnet-nd2", "regtest"] {
            let err = refusal(other);
            let want = format!("the source report is from the chain {other}, not devnet-nd1");
            assert!(err.ends_with(&want), "{err}");
        }
        let err = refusal("devnet-nd1");
        assert!(
            !err.contains("source report"),
            "the report passes, the empty source does not: {err}"
        );
    }
}
