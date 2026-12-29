//! Startup (§7.3): [`open_block_index`], which is `LoadGenesisBlock` for an empty index, and for
//! SB4's loaded index Core's load rules ([`NodeBlockIndex::load`]), its block-file check and its
//! datadir checks, in Core's order; and `LoadChainTip`.

use std::collections::BTreeSet;
use std::sync::Arc;

use dash_chain::{ChainConfig, ChainReader, FlatFilePos, HeaderChain, LoadError, Services, Status};
use dash_clock::{Clock, SystemClock, format_iso8601_date_time};
use dash_consensus::ctx::{Deployment, DeploymentView as _};
use dash_consensus::primitives::{Header, Tx};
use dash_consensus::{Block, BlockId};
use dash_params::{BuriedDeployment, ChainSetup, ChainTxData};
use dash_primitives::BlockHash;

use super::deployments::ChainDeployments;
use super::index::{NodeBlockIndex, entry};
use super::seams::{BlockFiles, Fatal, ShutdownFlag};
use super::verify::CORRUPTED_BLOCK_DB;
use crate::connect::{BlockAt, EvoHooks, g1_capability, g1_rule, refusal_text};

/// Core's `LoadChainstate` failures that init reports with `InitError`, never `AbortNode`
/// (`node/chainstate.h` `ChainstateLoadStatus`, D48).
///
/// With shutdown requested, Core's init exits quietly on any of them, without the reindex
/// question or its error (`init.cpp:2109`, `:2133` at v24.0.0): `Store` and `Failure` too, not only
/// `Interrupted`. The caller reads its flag first.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoadFailure {
    /// `FAILURE_INCOMPATIBLE_DB`, with Core's message: the datadir is another chain's.
    #[error("{0}")]
    Incompatible(&'static str),
    /// `FAILURE` for a false `LoadBlockIndex`: Core's [`LOAD_BLOCK_DB_FAILED`]. Here a block file
    /// that holds a block's data does not open (BL-127), which its implementation has logged.
    #[error("{LOAD_BLOCK_DB_FAILED}")]
    LoadingBlockDb,
    /// `INTERRUPTED`: the load stopped, or failed, with shutdown requested. Init logs only
    /// "Shutdown requested. Exiting.".
    #[error("the block index load was interrupted")]
    Interrupted,
    /// `FAILURE` for a false `LoadGenesisBlock`: Core's [`INIT_BLOCK_DB_FAILED`]. `cause` is the
    /// line Core logs before it, when V has not logged it already.
    #[error("{INIT_BLOCK_DB_FAILED}")]
    Failure {
        cause: Option<String>,
    },
    /// A store or I/O error inside the load, which Core throws and init catches around
    /// `LoadChainstate`: Core's [`OPEN_BLOCK_DB_FAILED`], with `cause` logged (`init.cpp`).
    #[error("{OPEN_BLOCK_DB_FAILED}")]
    Store {
        cause: String,
    },
    /// `FAILURE` for an index whose block files have been pruned, loaded with prune mode off:
    /// Core's [`PRUNED_DATADIR`].
    #[error("{PRUNED_DATADIR}")]
    PrunedDatadir,
    /// The startup check's read of a block before the tip failed (CH7-notes D67): Core's VerifyDB
    /// failure for a top block it cannot read, [`CORRUPTED_BLOCK_DB`], with VerifyDB's line as
    /// `cause`.
    // Core: validation.cpp:5099-5101 at v24.0.0, node/chainstate.cpp:447-448
    #[error("{CORRUPTED_BLOCK_DB}")]
    CorruptedBlockDb {
        cause: String,
    },
    /// The readiness guard's refusal at startup (CH3 §2.17, CH3a D70; CH7 D3): a block this
    /// build's `EvoHooks` cannot judge, G1's for incomplete hooks or a complete one's
    /// `startup_refusal` (`NodeEvo`'s G1q until CH7b-2), is already in the chainstate. The text is
    /// the connector's refusal.
    #[error("{0}")]
    NotReady(String),
}

/// Core's init error for a false `LoadBlockIndex` (`node/chainstate.cpp:183-185`).
pub const LOAD_BLOCK_DB_FAILED: &str = "Error loading block database";

/// Core's init error for an exception out of `LoadChainstate`, its cause logged.
pub const OPEN_BLOCK_DB_FAILED: &str = "Error opening block database";

/// Core's init error for a false `LoadGenesisBlock` (`node/chainstate.cpp:210-211`).
pub const INIT_BLOCK_DB_FAILED: &str = "Error initializing block database";

/// Core's init error for a loaded index without the network's genesis block
/// (`node/chainstate.cpp:188-193`).
pub const WRONG_NETWORK_DATADIR: &str =
    "Incorrect or no genesis block found. Wrong datadir for network?";

/// Core's init error for a loaded devnet index without this devnet's genesis block
/// (`node/chainstate.cpp:195-198`).
pub const WRONG_DEVNET_DATADIR: &str =
    "Incorrect or no devnet genesis block found. Wrong datadir for devnet specified?";

/// Core's init error for an index whose block files have been pruned, loaded without `-prune`
/// (`node/chainstate.cpp:200-204`), its two spaces included.
pub const PRUNED_DATADIR: &str = "You need to rebuild the database using -reindex to go back to \
                                  unpruned mode.  This will redownload the entire blockchain";

/// A block index record as SB4's store reads it: its key's hash and value, or the read's error.
pub type StoredRecord = Result<(BlockHash, Vec<u8>), LoadError>;

/// The block index [`open_block_index`] opens (ND1's step 7).
#[expect(clippy::large_enum_variant, reason = "one value, at init")]
pub enum LoadedIndex<'a> {
    /// An empty store: a new chain's config and services, for `LoadGenesisBlock`.
    Empty {
        cfg: ChainConfig,
        svc: Services,
    },
    /// The store's index records, in its key order, with a new chain's config and services:
    /// [`open_block_index`] loads them with SB4's [`HeaderChain::load_records`] (D54), on
    /// `pool`, polling for shutdown before each record (Core's `LoadBlockIndexGuts`).
    Stored {
        cfg: ChainConfig,
        svc: Services,
        records: Box<dyn Iterator<Item = StoredRecord> + 'a>,
        pool: &'a rayon::ThreadPool,
    },
    /// A chain [`HeaderChain::load_records`] loaded: Core's `!BlockIndex().empty()`. Never one
    /// from [`HeaderChain::load`], whose network check comes before Core's block-file check.
    Loaded(HeaderChain),
}

// Core: node/chainstate.cpp:177-212 (LoadChainstate)
/// V's chain and tables from the block index `found`, the entry ND1 calls (§7.3), in Core's
/// order (D53, D54). Stored records are first loaded structurally, as Core's
/// `LoadBlockIndexGuts`; an empty store is an empty index. A loaded index then gets Core's load
/// rules ([`NodeBlockIndex::load`]) and its block-file check (BL-127), each stopping when
/// `shutdown` is requested, then the startup scan of the files a prune left
/// ([`scan_already_pruned_files`], `have_pruned` being the stored `pruned_files` flag); then it
/// must hold the network's genesis block and, on a devnet, this devnet's genesis block (all
/// devnets share block 0), or the datadir is another chain's. `LoadGenesisBlock` then returns
/// early, so its devnet step never repeats. An empty index gets the scan and
/// [`load_genesis_block`], whose devnet step V runs first ([`start`]), or with `reindex` (Core's
/// `fReindex`) no genesis block: [`empty_block_index`] (`node/chainstate.cpp:210`). Between the
/// datadir checks and `LoadGenesisBlock`, Core's `-prune` state check ([`check_prune_state`])
/// refuses a pruned index with `-prune` off (BL-129, D49).
///
/// This is [`open_block_index_in`] with `-prune` off.
///
/// [`start`]: super::start
///
/// # Errors
///
/// [`LoadFailure::LoadingBlockDb`] for a stored record SB4's load refuses, a block file that
/// does not open, or files that refuse the startup scan, [`LoadFailure::Interrupted`] when shutdown is requested before or during the
/// load, [`LoadFailure::Store`] when a record cannot be read,
/// [`LoadFailure::Incompatible`] for another chain's datadir, [`LoadFailure::PrunedDatadir`]
/// for a pruned one, and [`LoadFailure::Failure`] when the genesis block cannot be written.
pub fn open_block_index(
    params: Arc<ChainSetup>,
    found: LoadedIndex,
    files: &mut dyn BlockFiles,
    shutdown: &dyn ShutdownFlag,
    have_pruned: bool,
    reindex: bool,
) -> Result<(HeaderChain, NodeBlockIndex), LoadFailure> {
    open_block_index_in(params, found, files, shutdown, have_pruned, false, reindex)
}

/// [`open_block_index`] with `prune_mode`, Core's `fPruneMode` (`-prune` above 0): a pruned
/// index loads with it on ([`check_prune_state`]).
///
/// # Errors
///
/// As [`open_block_index`], but [`LoadFailure::PrunedDatadir`] only with `prune_mode` off.
pub fn open_block_index_in(
    params: Arc<ChainSetup>,
    found: LoadedIndex,
    files: &mut dyn BlockFiles,
    shutdown: &dyn ShutdownFlag,
    have_pruned: bool,
    prune_mode: bool,
    reindex: bool,
) -> Result<(HeaderChain, NodeBlockIndex), LoadFailure> {
    // node/chainstate.cpp:177 at v24.0.0
    if shutdown.shutdown_requested() {
        return Err(LoadFailure::Interrupted);
    }
    // node/chainstate.cpp:183-185 at v24.0.0: `LoadBlockIndex`, whose failure with shutdown
    // requested is INTERRUPTED.
    let failed = || {
        if shutdown.shutdown_requested() {
            LoadFailure::Interrupted
        } else {
            LoadFailure::LoadingBlockDb
        }
    };
    let chain = match found {
        LoadedIndex::Loaded(chain) => chain,
        LoadedIndex::Empty {
            cfg,
            svc,
        } => return empty_index(params, cfg, svc, files, have_pruned, prune_mode, reindex),
        LoadedIndex::Stored {
            cfg,
            svc,
            records,
            pool,
        } => {
            let p = params.clone();
            let (c, s) = (cfg.clone(), svc.clone());
            match HeaderChain::load_records(p, c, s, records, pool, || {
                shutdown.shutdown_requested()
            }) {
                Ok(chain) => chain,
                Err(LoadError::Empty) => {
                    return empty_index(params, cfg, svc, files, have_pruned, prune_mode, reindex);
                }
                // txdb.cpp:307-309 at v24.0.0
                Err(LoadError::Interrupted) => return Err(LoadFailure::Interrupted),
                // A store that cannot read throws; init catches it (`init.cpp`).
                Err(LoadError::Read(e)) if !e.is_corrupt() => {
                    return Err(LoadFailure::Store {
                        cause: e.to_string(),
                    });
                }
                // `LoadBlockIndexGuts`' false, its cause logged (`txdb.cpp:300-344` at v24.0.0).
                Err(e) => {
                    tracing::error!("LoadBlockIndexGuts: {e}");
                    return Err(failed());
                }
            }
        }
    };
    let idx = NodeBlockIndex::load_until(&chain, || shutdown.shutdown_requested())
        .filter(|_| block_files_present(&chain, files));
    let Some(idx) = idx else {
        return Err(failed());
    };
    // validation.cpp:5473 (375c64d2317)
    scan_already_pruned_files(files, have_pruned).map_err(|_| failed())?;
    // Core's second pass runs after the scan and polls before its first entry
    // (`validation.cpp:5493` at 375c64d2317); the poll after the scan stands for it.
    if shutdown.shutdown_requested() {
        return Err(LoadFailure::Interrupted);
    }
    // node/chainstate.cpp:188-198 at v24.0.0
    let has = |b: Arc<Block>| chain.reader().lookup(&b.hash()).is_some();
    if !has(genesis_block(&params)) {
        return Err(LoadFailure::Incompatible(WRONG_NETWORK_DATADIR));
    }
    if devnet_genesis_block(&params).is_some_and(|b| !has(b)) {
        return Err(LoadFailure::Incompatible(WRONG_DEVNET_DATADIR));
    }
    check_prune_state(have_pruned, prune_mode)?;
    Ok((chain, idx))
}

/// [`open_block_index`] on an empty index: Core's `LoadBlockIndexDB` runs on it too (no entry,
/// no file to check), and the startup scan, then the `-prune` state check and
/// `LoadGenesisBlock`, which `reindex` (Core's `fReindex`, the argument or the stored flag)
/// skips for [`empty_block_index`].
fn empty_index(
    params: Arc<ChainSetup>,
    cfg: ChainConfig,
    svc: Services,
    files: &mut dyn BlockFiles,
    have_pruned: bool,
    prune_mode: bool,
    reindex: bool,
) -> Result<(HeaderChain, NodeBlockIndex), LoadFailure> {
    tracing::info!("{CHECKING_BLK_FILES}");
    scan_already_pruned_files(files, have_pruned)?;
    check_prune_state(have_pruned, prune_mode)?;
    if reindex {
        return empty_block_index(params, cfg, svc);
    }
    load_genesis_block(params, cfg, svc, files).map_err(|f| LoadFailure::Failure {
        cause: Some(f.0),
    })
}

// Core: node/chainstate.cpp:205-212 at v24.0.0
/// An empty index kept empty under a reindex: no `LoadGenesisBlock`, so V starts on a chain with
/// no entry ([`HeaderChain::new_empty`]), whose first entry is a scanned genesis record or the
/// retry after the scan (`node/blockstorage.cpp:927`).
///
/// # Errors
///
/// [`LoadFailure::Failure`] for a configuration the chain refuses.
pub fn empty_block_index(
    params: Arc<ChainSetup>,
    cfg: ChainConfig,
    svc: Services,
) -> Result<(HeaderChain, NodeBlockIndex), LoadFailure> {
    let chain = HeaderChain::new_empty(params, cfg, svc, dash_chain::NoStore).map_err(|e| {
        LoadFailure::Failure {
            cause: Some(e.to_string()),
        }
    })?;
    Ok((chain, NodeBlockIndex::new()))
}

// Core (375c64d2317): node/blockstorage.cpp:409-413 (LoadBlockIndexDB), validation.cpp:5473
// (LoadBlockIndex)
/// The end of `LoadBlockIndexDB`, once its block-file check passed, and `LoadBlockIndex`'s
/// `ScanAndUnlinkAlreadyPrunedFiles` after it: with `have_pruned`, the stored `pruned_files`
/// flag (Core's `prunedblockfiles`), its line, then the removal of the files a prune emptied
/// that are still on disk ([`BlockFiles::scan_already_pruned_files`]). rdashd refuses `-reindex`
/// (CH5), and SP1's BL-528 refuses a stored reindex flag before this scan, where Core would run
/// the scan (a no-op without `prunedblockfiles`), then resume the reindex, or, with
/// `prunedblockfiles` set and no `-prune`, refuse at `node/chainstate.cpp:202`.
///
/// # Errors
///
/// [`LoadFailure::LoadingBlockDb`] when the files refuse the scan, which only follows a failure
/// they have reported (Core has no such path; a remove that fails is skipped, as Core's).
pub fn scan_already_pruned_files(
    files: &mut dyn BlockFiles,
    have_pruned: bool,
) -> Result<(), LoadFailure> {
    if have_pruned {
        tracing::info!("{PREVIOUSLY_PRUNED}");
    }
    files.scan_already_pruned_files(have_pruned).map_err(|_| LoadFailure::LoadingBlockDb)
}

/// `LoadBlockIndexDB`'s line for a set `prunedblockfiles` flag (`node/blockstorage.cpp:412` at
/// 375c64d2317).
pub const PREVIOUSLY_PRUNED: &str = "LoadBlockIndexDB(): Block files have previously been pruned";

// Core: node/chainstate.cpp:200-204 (LoadChainstate)
/// Core's check for a changed `-prune` state, after the datadir checks: block files pruned
/// before (`have_pruned`) with `-prune` off (`prune_mode` false) is
/// [`LoadFailure::PrunedDatadir`]. A pruned index loads in prune mode, and an unpruned one in
/// either mode.
///
/// # Errors
///
/// [`LoadFailure::PrunedDatadir`] when `have_pruned` and not `prune_mode`.
pub fn check_prune_state(have_pruned: bool, prune_mode: bool) -> Result<(), LoadFailure> {
    if have_pruned && !prune_mode {
        return Err(LoadFailure::PrunedDatadir);
    }
    Ok(())
}

/// `LoadBlockIndexDB`'s line before the check (`node/blockstorage.cpp:381` at v24.0.0).
const CHECKING_BLK_FILES: &str = "Checking all blk files are present...";

// Core: node/blockstorage.cpp:380-393 at v24.0.0 (LoadBlockIndexDB)
/// Every block file that holds a block's data (`BLOCK_HAVE_DATA`) opens, in file order.
fn block_files_present(chain: &HeaderChain, files: &dyn BlockFiles) -> bool {
    tracing::info!("{CHECKING_BLK_FILES}");
    let r = chain.reader();
    let held: BTreeSet<i32> = chain
        .ids()
        .map(|id| entry(&r, id))
        .filter(|e| e.status.has(Status::HAVE_DATA))
        .filter_map(|e| e.file)
        .collect();
    held.into_iter().all(|file| files.open_block_file(file))
}

/// Core's genesis block from the chain parameters.
pub fn genesis_block(params: &ChainSetup) -> Arc<Block> {
    block_of(&dash_consensus::params::genesis_block(params))
}

/// Core's `DevNetGenesisBlock()`, block 1 of a devnet; `None` on the other networks.
pub fn devnet_genesis_block(params: &ChainSetup) -> Option<Arc<Block>> {
    dash_consensus::params::devnet_genesis_block(params).as_ref().map(block_of)
}

fn block_of(b: &dash_primitives::Block) -> Arc<Block> {
    let txs = b.transactions().iter().map(|t| Arc::new(Tx::new(t.clone()))).collect();
    Arc::new(Block::new(Header::new(b.header()), txs))
}

/// Core `LoadGenesisBlock` on an empty index (`needs_init`, `validation.cpp:5383-5444` at v24.0.0):
/// `SaveBlockToDisk(genesis)`, `AddToBlockIndex` (SB4's `new_genesis`), then
/// `ReceivedBlockTransactions`. The active chain stays empty (CH1-A11); the first ABC connects
/// genesis through `ConnectTip`. On a devnet, V accepts the devnet genesis block when it starts
/// (`:5429-5437` at v24.0.0, D18): Core's `AcceptBlock` is V's. ND1 reaches it through
/// [`open_block_index`].
pub fn load_genesis_block(
    params: Arc<ChainSetup>,
    cfg: ChainConfig,
    svc: Services,
    files: &mut dyn BlockFiles,
) -> Result<(HeaderChain, NodeBlockIndex), Fatal> {
    let block = genesis_block(&params);
    let devnet = params.devnet_genesis.is_some();
    // Core: AddGenesisBlock writes the block first (validation.cpp:5400 at v24.0.0).
    let pos = files
        .save_block(&block, 0, None)
        .map_err(|e| Fatal::new(format!("System error: {e}")))?
        .ok_or_else(|| Fatal::new("AddGenesisBlock: writing genesis block to disk failed"))?;
    let mut chain = HeaderChain::new_genesis(params, cfg, svc, dash_chain::NoStore)?;
    let reader = chain.reader();
    let id = chain.best_header();
    let mut idx = NodeBlockIndex::new();
    if devnet {
        idx.set_devnet_pending();
    }
    let n_tx = u32::try_from(block.txs().len()).expect("genesis has one transaction");
    idx.received_block_transactions(&mut chain, &reader, id, n_tx, pos)?;
    Ok((chain, idx))
}

/// V's refusal to start on a chainstate tip the index marks failed while no valid block has at
/// least its work (DEC-196 (1)): a model message (DEC-165 (3)), not Core's, where Core's
/// `LoadChainTip` prune leaves no candidate and asserts (`validation.cpp` v24.0.0:3603). At every
/// `-checklevel`: the load fails before `VerifyLoadedChainstate`, so init's
/// `ResetBlockFailureFlags(nullptr)`, which runs at level 3 or above, never reaches such a tip,
/// in Core or in V (DEC-992); a tip a valid block ties is DEC-196 (2), which the reset can
/// un-fail (CH1-node D39, D64). It advises `-reindex`, which rebuilds the index without
/// `invalidateblock`'s marks, so those calls are repeated, or `-reindex-chainstate`, which keeps
/// them.
pub const INVALID_TIP: &str = "The chainstate tip is invalid and no valid block has at least its \
     work, so the chainstate cannot load at any -checklevel (the startup reset of failure flags \
     runs only after the load); restart with -reindex, then repeat any invalidateblock calls (or \
     use -reindex-chainstate, which keeps them).";

/// Core `LoadChainTip` (`validation.cpp:4992-5018`) for the coins' best block `tip`: the active
/// chain, then `PruneBlockIndexCandidates` and Core's log line. An unknown block is Core's
/// `false`, an init error.
///
/// A tip the index marks failed or ChainLock-conflicting is never a candidate, so the prune
/// can leave none (an index written after `invalidateblock` or a ChainLock reorg, the coins
/// before it). DEC-196 decides that case, reading "valid block" as a candidate (its data is
/// stored, and it is neither failed nor conflicting):
/// - when a candidate has more work than the tip, Core's prune keeps the candidates no worse
///   than the tip and ABC reorgs (3);
/// - when the best candidate has the tip's work, the prune keeps every candidate with that work,
///   whatever the tie-break between them and the tip, and ABC reorgs to one (2). If some rank
///   below the tip, a state Core's prune never leaves, V serves no other command until
///   startup's ABC completes (D38);
/// - otherwise, when a ChainLock conflicts with the tip and the tip has not failed, the prune
///   keeps the tip's last ancestor that is a candidate and the candidates no worse than it. Under
///   the same hold ABC disconnects to that ancestor, scans the index again and goes to the best
///   candidate (BL-1425), as V does when the lock arrives. A mark reaches the disk only with an
///   entry written for another reason, so that ancestor can still be on the conflicting branch;
/// - otherwise V refuses to start with [`INVALID_TIP`] (1).
///
/// SB4's load spreads `FAILED_CHILD` to the descendants of a failed block but not
/// `CONFLICT_CHAINLOCK`, which `FindMostWorkChain` marks lazily. So a stored descendant of a
/// conflicting tip is a candidate with more work, and (3) lets ABC extend the conflicting chain
/// from the tip, as Core's own `LoadChainTip` and ABC would.
pub fn load_chain_tip(
    chain: &mut HeaderChain,
    idx: &mut NodeBlockIndex,
    tip: BlockId,
) -> Result<(), Fatal> {
    if chain.private_tip().is_some_and(|(t, _)| t.id == tip) {
        return Ok(());
    }
    let reader = chain.reader();
    let e = reader.entry(tip).ok_or_else(|| Fatal::new("LoadChainTip: unknown tip"))?;
    let prune = LoadPrune::decide(&reader, idx, tip)?;
    chain.init_active_tip(tip)?;
    prune.run(idx, &reader, tip);
    // :5012-5016, `%f` six places. The coins' tip was connected, so its `nChainTx` is not 0 and
    // the progress is finite. The system time, as Core's `time(nullptr)` (never the mock time).
    debug_assert!(idx.have_txs_downloaded(tip), "the coins' tip has its transactions");
    let progress = guess_verification_progress(
        &chain.params().chain_tx_data,
        idx.n_chain_tx(tip),
        e.header.time(),
        SystemClock.node_now().secs(),
    );
    tracing::info!(
        "Loaded best chain: hashBestChain={} height={} date={} progress={:.6}",
        e.hash,
        e.height,
        format_iso8601_date_time(i64::from(e.header.time())),
        progress
    );
    Ok(())
}

/// [`load_chain_tip`]'s `PruneBlockIndexCandidates` for a known `tip`, decided before the tip is
/// set: Core's prune, DEC-196 (2)'s that keeps the candidates tying the tip, or BL-1425's that
/// keeps those no worse than the tip's last ancestor in the set. The test rig runs it on a restart
/// whose chain kept the tip, which takes Core's early return (BL-240).
pub(crate) enum LoadPrune {
    ToTip,
    Below,
    BackTo(BlockId),
}

impl LoadPrune {
    /// The prune for `tip`, or DEC-196 (1)'s refusal ([`INVALID_TIP`]).
    pub(crate) fn decide(
        reader: &ChainReader,
        idx: &NodeBlockIndex,
        tip: BlockId,
    ) -> Result<LoadPrune, Fatal> {
        let e = entry(reader, tip);
        let best_work = idx.best_candidate().map(|b| entry(reader, b).chain_work);
        if idx.is_candidate(tip) || best_work.is_some_and(|w| w > e.chain_work) {
            return Ok(LoadPrune::ToTip);
        }
        debug_assert!(
            e.status.has(Status::FAILED_MASK | Status::CONFLICT_CHAINLOCK),
            "a loaded chainstate tip is a candidate unless the index marks it invalid"
        );
        if best_work == Some(e.chain_work) {
            return Ok(LoadPrune::Below);
        }
        let conflicting =
            e.status.has(Status::CONFLICT_CHAINLOCK) && !e.status.has(Status::FAILED_MASK);
        let mut back = e.prev.filter(|_| conflicting);
        while let Some(id) = back {
            if idx.is_candidate(id) {
                return Ok(LoadPrune::BackTo(id));
            }
            back = entry(reader, id).prev;
        }
        Err(Fatal::new(INVALID_TIP))
    }

    pub(crate) fn run(self, idx: &mut NodeBlockIndex, reader: &ChainReader, tip: BlockId) {
        match self {
            LoadPrune::ToTip => idx.prune_block_index_candidates(reader, tip),
            LoadPrune::Below => idx.prune_candidates_below(reader, tip),
            LoadPrune::BackTo(ancestor) => idx.prune_candidates_back_to(reader, tip, ancestor),
        }
    }
}

/// Core's `GuessVerificationProgress` (`validation.cpp:5927-5942` at v24.0.0): the share of the
/// chain's transactions up to a block with `chain_tx` (`nChainTx`) and `time`, against the
/// parameters' estimate of all there are at `now` (`time(nullptr)`).
pub fn guess_verification_progress(data: &ChainTxData, chain_tx: u32, time: u32, now: i64) -> f64 {
    let total = if i64::from(chain_tx) <= data.tx_count {
        data.tx_count as f64 + (now - data.timestamp) as f64 * data.tx_rate
    } else {
        f64::from(chain_tx) + (now - i64::from(time)) as f64 * data.tx_rate
    };
    // `std::min<double>(x, 1.0)` is `1.0 < x ? 1.0 : x`: a NaN stays.
    let p = f64::from(chain_tx) / total;
    if 1.0 < p {
        1.0
    } else {
        p
    }
}

/// The readiness guard at startup (CH3 §2.17, CH3a D70): refuses to start when `H` cannot judge
/// one of `blocks`, the active tip and the blocks of recovery's transition. ND1 calls it in
/// Core's order: after recovery's replay (`ReplayBlocks`, `node/chainstate.cpp:251`) and
/// [`load_chain_tip`], which gives the active tip (`LoadChainTip`, `:272-277`), over the replayed
/// blocks and then the tip, and before init's ABC. The deployments are V's (CS4's over `chain`,
/// a8's D80), with fresh caches.
///
/// - An incomplete `H`: G1 holds for the block, which asks only the deployments (CH7 D57).
/// - A complete `H`: [`EvoHooks::startup_refusal`] holds for it (CH7 D3), over the block's data
///   read from `files` when it is held and DIP0003 is active for it (below it no arm holds, so
///   no block is read there). A tip whose data does not read is judged without it, as a block
///   without data is: Core reads nothing here, and its `VerifyDB`, next, reads the tip and fails
///   the load with Core's lines (RP1a D47).
///
/// # Errors
///
/// [`LoadFailure::NotReady`] with the connector's refusal text; [`LoadFailure::CorruptedBlockDb`]
/// when the data of a block before the tip does not read; [`LoadFailure::Store`] when the hooks
/// fault.
pub fn check_startup_readiness<H: EvoHooks>(
    params: &Arc<ChainSetup>,
    chain: &HeaderChain,
    files: &dyn BlockFiles,
    blocks: &[BlockId],
) -> Result<(), LoadFailure> {
    let reader = chain.reader();
    let deployments = ChainDeployments::new(params.clone(), chain);
    let deployments = deployments.view();
    for (i, &id) in blocks.iter().enumerate() {
        let e = entry(&reader, id);
        let at = BlockAt {
            hash: e.hash,
            height: e.height,
            prev: e.prev,
            id: Some(id),
        };
        let capability = if H::COMPLETE {
            let store = |cause| LoadFailure::Store {
                cause,
            };
            let dip3 =
                deployments.active_after(e.prev, Deployment::Buried(BuriedDeployment::Dip0003));
            let block = match e.file.filter(|_| dip3 && e.status.has(Status::HAVE_DATA)) {
                Some(file) => {
                    let pos = FlatFilePos {
                        file,
                        pos: e.data_pos,
                    };
                    match files.read_block(pos, &e.hash) {
                        Ok(read) => Some(read),
                        Err(_) if i + 1 == blocks.len() => None,
                        Err(err) => {
                            tracing::error!("ReadBlockFromDisk: {err}");
                            return Err(LoadFailure::CorruptedBlockDb {
                                cause: format!(
                                    "Verification error: ReadBlockFromDisk failed at {}, hash={}",
                                    at.height, at.hash
                                ),
                            });
                        }
                    }
                }
                None => None,
            };
            let ancestry = chain.complete_ancestry().expect("V's chain is the node's: no window");
            H::startup_refusal(params, &ancestry, &deployments, &at, block.as_deref())
                .map_err(store)?
                .map(str::to_owned)
        } else {
            g1_rule(&deployments, e.prev).expect("load reads no EHF rows").map(g1_capability)
        };
        if let Some(capability) = capability {
            return Err(LoadFailure::NotReady(refusal_text(params, &at, &capability)));
        }
    }
    Ok(())
}
