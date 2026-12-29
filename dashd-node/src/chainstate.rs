//! The chainstate as init and shutdown see it: CH2's RocksDB chainstate opened and recovered
//! (DEC-201 Q7), with no chain on top until CH1-node composes one (C11). `NodeSut` opens the same
//! chainstate on its own engine and block files (ND1-D10).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dash_args::{ArgsManager, RuntimeError};
use dash_chain::{IndexAccess, Work};
use dash_consensus::BlsCtx;
use dash_consensus::ctx::bls_ctx_for_block;
use dash_consensus::pow::PowParams;
use dash_consensus::primitives::BlockHash;
use dash_evo::types::ProTxHash;
use dash_params::{ChainSetup, Network};
use dashd_chainstate::caches::CacheSizes;
use dashd_chainstate::chain::verify::CORRUPTED_BLOCK_DB;
use dashd_chainstate::chain::{
    AbortPath, AttachCoins, Fatal, INIT_BLOCK_DB_FAILED, LOAD_BLOCK_DB_FAILED, LoadFailure,
    LoadingFlags, OPEN_BLOCK_DB_FAILED, PRUNED_DATADIR, ValidationSignals,
};
use dashd_chainstate::checkqueue::CheckQueue;
use dashd_chainstate::checkqueue::bls::BlsCheckQueue;
use dashd_chainstate::coins::{CoinsBudget, CoinsCache, Ratio, Salt};
use dashd_chainstate::connect::{
    ConnectorParts, CoreConnector, DigestSink, NodeHelper, TemplateGovernanceSlot,
};
use dashd_chainstate::evo::RocksEvoStore;
use dashd_chainstate::evo::cl::node_cl_verifier;
use dashd_chainstate::evo::effects::{
    EffectAppliers, FacadeMineable, MnListSignal, PlatformBanApplier, StoreSnapshots,
};
use dashd_chainstate::evo::gates::{NodeEv1Checks, node_ev1_checks};
use dashd_chainstate::evo::node::{
    CommittedMinedViews, FileBlocks, NodeEvo, NodeEvoParts, SharedEvoLayer, node_codec,
    node_net_info,
};
use dashd_chainstate::flush::{
    Abort, CrashRoll, EffectLedger, FilesPruneHost, FlushConfig, FlushInputs, FlushObserver,
    FlushPolicy, Kept, LogCat, NoPrune, NodeFlush, NodeFlushParts, ObsMark, PruneHost,
    SubscriberHub, ThreadDriver, WThread, check_disk_space, empty_coins_commit, index_timed, kept,
    kept_site, log_empty_evodb_commit, log_empty_files_flush,
};
use dashd_chainstate::llmq::facade::MembersFacade;
use dashd_chainstate::llmq::quorum::SharedQuorumHook;
use dashd_chainstate::llmq::rows::RuntimeRows;
use dashd_chainstate::recovery::{
    self, ChainstateOpen, InitError, Opened, RecoveredChainstate, RecoveryConfig,
    RequestReindexError, Wipe,
};
use dashd_chainstate::sigcache::ScriptCaches;
use dashd_chainstate::store::sites::FLUSH_SITE;
use dashd_chainstate::store::{
    AbortSink, GlobalFailStop, GuardedEngine, GuardedFiles, GuardedSnapshot, Markers,
    NodeBlockFiles,
};
use dashd_chainstate::tuning::{self, EngineTuning, RocksTuning};
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_store::flatfile::{BlockFilesConfig, FlatFs, OsFs};
use dashd_store::{ErrorKind, KvEngine};

use crate::init::flags::Prune;
use crate::instantsend::IsVParts;
use crate::logging::{Level, LogFlags, Logger};

pub(crate) mod digest;

// Core: init.cpp:2037
const OPEN_FAILED: &str = "Error opening block database";

/// The chainstate directory under the network's data directory, where Core's functional tests
/// expect the consensus database.
pub const CHAINSTATE_DIR: &str = "chainstate";

/// CH2's flush and recovery marks: the log lines go to the debug log, the rest is CH2b's
/// driver's.
struct LogObserver {
    logger: Arc<Logger>,
}

impl FlushObserver for LogObserver {
    fn mark(&self, m: ObsMark) {
        let ObsMark::Log {
            cat,
            line,
        } = m
        else {
            return;
        };
        let line = format!("{line}\n");
        let (category, level) = match cat {
            LogCat::Always => (LogFlags::ALL, Level::Info),
            LogCat::Error => (LogFlags::ALL, Level::Error),
            LogCat::CoinDb => (LogFlags::COINDB, Level::Debug),
            LogCat::Bench => (LogFlags::BENCHMARK, Level::Debug),
            LogCat::Prune => (LogFlags::PRUNE, Level::Debug),
        };
        if category == LogFlags::ALL || self.logger.will_log_category_level(category, level) {
            self.logger.log_print_str(&line, "", "", 0, category, level);
        }
    }
}

/// The opened chainstate: the node's is RocksDB over the OS's files. Dropping it closes the
/// database.
pub struct Chainstate<E: KvEngine = Engine, F: FlatFs = OsFs> {
    recovered: RecoveredChainstate<F>,
    // Dropped last: the block files hold the engine's latch.
    engine: Arc<GuardedEngine<E>>,
    fs: Arc<F>,
    abort: Arc<dyn AbortSink>,
    blocks_dir: PathBuf,
    data_dir: PathBuf,
    sub_batch: u64,
    coins_share: u64,
    logger: Arc<Logger>,
    /// The node's engine's switch for [`fail_next_wal_sync`](Self::fail_next_wal_sync); `None`
    /// on another engine.
    #[cfg(any(test, feature = "test-hooks"))]
    wal_fault: Option<Arc<wal_fault::Faults>>,
    /// The address of the subscriber hub recovery ran on.
    #[cfg(all(test, feature = "test-support"))]
    recovered_on: Option<usize>,
    /// The planted bug [`attach_parts`](Self::attach_parts) arms in the coins cache too.
    #[cfg(feature = "planted-bugs")]
    plant: Option<dashd_chainstate::Planted>,
    /// The coins cache [`attach_parts`](Self::attach_parts) gave V, set once from `&self` so the
    /// attach keeps its signature: `gettxout`'s read on V (RP1a D35), and the tests'.
    coins_cell: std::sync::OnceLock<Arc<Mutex<CoinsCache<E>>>>,
    template_governance: TemplateGovernanceSlot,
    /// What reached `-dbcrashratio`'s two rolls and the flush policy.
    #[cfg(test)]
    crash_record: CrashRecord,
    /// The coins' best height `node_evo` built the initial scheme from (RP1a D68).
    #[cfg(test)]
    evo_scheme_input: std::sync::OnceLock<Option<u32>>,
}

/// Core's process flag `bls::bls_legacy_scheme` once `VerifyLoadedChainstate` has run, for a
/// start whose coins' best block is at `coins_height` (RP1a D68): the flag's initial legacy on an
/// empty coins view, which Core never stores, even where V19 is active at height 0; otherwise
/// `!DeploymentActiveAfter(tip, V19)`, the height rule after the tip. A genesis best block is not
/// empty: it takes block 1's rule.
// Core: bls/bls.cpp:18, node/chainstate.cpp:413-433
pub fn startup_bls(params: &ChainSetup, coins_height: Option<u32>) -> BlsCtx {
    match coins_height {
        None => BlsCtx::LEGACY,
        Some(height) => bls_ctx_for_block(params, height + 1),
    }
}

/// `-dbcrashratio`'s exit: Core's `_Exit(0)` after its line, from W's roll or recovery's. Only a
/// test's returns.
pub type CrashExit = Arc<dyn Fn() + Send + Sync>;

/// What reached `-dbcrashratio`'s consumers: recovery's roll, then at the attach W's roll and the
/// policy's synchronous flag, each read from the object handed over.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct CrashRecord {
    pub(crate) recovery: Option<CrashRoll>,
    pub(crate) attached: std::sync::OnceLock<(CrashRoll, bool)>,
}

/// The chainstate between its open and its recovery, with the block index loaded in between
/// from [`Opened::block_index`] (2b-D18): Core opens `blocks/index`, loads it, then opens and
/// replays the coins; here the index is in the chainstate's database, so the database opens
/// first. [`open`](Self::open) runs recovery's steps 0–3, [`recover`](Self::recover) the rest on
/// the loaded index, and [`into_chainstate`](Self::into_chainstate) keeps the result.
pub struct Opening<E: KvEngine = Engine, F: FlatFs = OsFs> {
    engine: Arc<GuardedEngine<E>>,
    fs: Arc<F>,
    abort: Arc<dyn AbortSink>,
    data_dir: PathBuf,
    coins_share: u64,
    blocks: BlockFilesConfig,
    obs: LogObserver,
    cfg: RecoveryConfig,
    #[cfg(any(test, feature = "test-hooks"))]
    wal_fault: Option<Arc<wal_fault::Faults>>,
    #[cfg(all(test, feature = "test-support"))]
    recovered_on: std::cell::Cell<Option<usize>>,
    #[cfg(feature = "planted-bugs")]
    plant: Option<dashd_chainstate::Planted>,
}

/// What the flush reads beside V's host (§3 usage path): the live pool's `DynamicMemoryUsage()`
/// as the snapshot V supplies for the call, read from the held `PoolState` inside an ABC or
/// enforcement hold and otherwise under a short pool read guard V releases before the coins
/// cell; and V's live `fReindex`, so no prune runs while it is set. It never reads the pool's
/// telemetry and never takes the pool lock.
// Core: validation.cpp:2961, :3000 at v24.0.0
struct MempoolFlushInputs {
    loading: Arc<LoadingFlags>,
}

impl FlushInputs for MempoolFlushInputs {
    fn mempool_usage(&self, snapshot: u64) -> u64 {
        snapshot
    }

    fn reindex(&self) -> bool {
        self.loading.reindex()
    }
}

/// The connector's evo hooks: CH7a's `NodeEvo`, complete since CH7a-4, so G1 is lifted; CH7b-2
/// removed G1q (CH7 D3), so they judge every block.
pub type NodeEvoHooks<E = Engine> = NodeEvo<E, NodeEv1Checks>;

/// The node's engine: RocksDB; in test builds behind a switch that fails its next WAL sync.
#[cfg(not(any(test, feature = "test-hooks")))]
pub type Engine = dashd_store::RocksEngine;
#[cfg(any(test, feature = "test-hooks"))]
pub type Engine = wal_fault::WalFault;

/// [`Opening::recover`]'s failure: init's error, and the chainstate kept for the shutdown
/// flushes after a refusal in a state where Core is past `InitCoinsCache`
/// ([`InitError::after_coins_cache`], BL-636).
type RecoverError<F> = (OpenError, Option<Box<RecoveredChainstate<F>>>);

/// Why the chainstate did not open.
#[derive(Debug)]
pub enum OpenError {
    /// Core's message for a chainstate that may load after `-reindex`; `cause` is logged first.
    Recoverable {
        message: String,
        cause: Option<String>,
    },
    /// Core's `FAILURE_INCOMPATIBLE_DB`: a plain `InitError`, no reindex question. The readiness
    /// guard's refusal at startup (CH3a D70) takes the same path.
    Incompatible(String),
    /// Core's `FAILURE_INSUFFICIENT_DBCACHE`: init handles it as
    /// [`Incompatible`](Self::Incompatible) (`init.cpp:2115-2117`); its status is its own.
    InsufficientDbcache(String),
    /// `-dbcrashratio` came up (`_Exit(0)` after its log line).
    Crashed,
    /// Core's `INTERRUPTED`: the load stopped with shutdown requested. Init asks nothing and
    /// exits as for any shutdown requested during the load. Core's message: empty for the load's
    /// own interruption (`node/chainstate.cpp:177`, `:184`, `:402`), VerifyDB's text for one
    /// during verification (`:445-446`).
    Interrupted(String),
}

/// Core's statuses for the block index load (CH1-node's [`LoadFailure`]): another chain's
/// datadir is `FAILURE_INCOMPATIBLE_DB`; a false `LoadGenesisBlock` and a pruned index loaded
/// unpruned are `FAILURE`.
// Core: node/chainstate.cpp:189-211
impl From<LoadFailure> for OpenError {
    fn from(failure: LoadFailure) -> OpenError {
        match failure {
            LoadFailure::Incompatible(message) => OpenError::Incompatible(message.to_owned()),
            LoadFailure::Failure {
                cause,
            } => OpenError::Recoverable {
                message: INIT_BLOCK_DB_FAILED.to_owned(),
                cause,
            },
            LoadFailure::LoadingBlockDb => OpenError::Recoverable {
                message: LOAD_BLOCK_DB_FAILED.to_owned(),
                cause: None,
            },
            LoadFailure::Store {
                cause,
            } => OpenError::Recoverable {
                message: OPEN_BLOCK_DB_FAILED.to_owned(),
                cause: Some(cause),
            },
            LoadFailure::CorruptedBlockDb {
                cause,
            } => OpenError::Recoverable {
                message: CORRUPTED_BLOCK_DB.to_owned(),
                cause: Some(cause),
            },
            LoadFailure::Interrupted => OpenError::Interrupted(String::new()),
            LoadFailure::NotReady(refusal) => OpenError::Incompatible(refusal),
            LoadFailure::PrunedDatadir => OpenError::Recoverable {
                message: PRUNED_DATADIR.to_owned(),
                cause: None,
            },
        }
    }
}

// Core: v24.0.2 src/node/blockstorage.cpp:460-500 CleanupBlockRevFiles
/// Core's `CleanupBlockRevFiles()` in `dir`: every `rev?????.dat` goes, and every `blk?????.dat`
/// after the first gap in the run from `blk00000.dat`, the run a reindex reads. Names match as
/// Core's do: a regular file whose 12-byte name ends in `.dat`, the five bytes between keyed in
/// byte order and read with `atoi`.
///
/// # Errors
///
/// The directory read or a removal failed: Core's `std::filesystem` throw, which its load reports
/// as "Error opening block database" with the exception's text.
pub fn cleanup_block_rev_files<F: FlatFs>(
    fs: &F,
    dir: &Path,
    logger: &Logger,
) -> Result<(), OpenError> {
    logger.log_printf(
        "Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n",
    );
    // libstdc++'s `filesystem_error::what()`, without the " (os error N)" Rust appends.
    let failed = |what: &str, path: Option<&Path>, e: io::Error| {
        let message = e.to_string();
        let message = match message.rfind(" (os error ") {
            Some(i) if e.raw_os_error().is_some() => &message[..i],
            _ => &message,
        };
        let path = path.map(|p| format!(" [{}]", p.display())).unwrap_or_default();
        OpenError::from(LoadFailure::Store {
            cause: format!("filesystem error: {what}: {message}{path}"),
        })
    };
    let mut blk = std::collections::BTreeMap::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| failed("directory iterator cannot open directory", Some(dir), e))?;
    for entry in entries {
        let path = entry.map_err(|e| failed("directory iterator cannot advance", None, e))?.path();
        let regular = match std::fs::metadata(&path) {
            Ok(m) => m.is_file(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(failed("status", Some(&path), e)),
        };
        let name = path.file_name().unwrap_or_default().as_encoded_bytes();
        if !regular || name.len() != 12 || &name[8..] != b".dat" {
            continue;
        }
        match &name[..3] {
            b"blk" => {
                blk.insert(name[3..8].to_vec(), path.clone());
            }
            b"rev" => {
                fs.remove(&path).map_err(|e| failed("cannot remove", Some(&path), e))?;
            }
            _ => {}
        }
    }
    let mut contig = 0;
    for (n, path) in blk {
        if dash_args::strencodings::locale_independent_atoi(&String::from_utf8_lossy(&n)) == contig
        {
            contig += 1;
            continue;
        }
        fs.remove(&path).map_err(|e| failed("cannot remove", Some(&path), e))?;
    }
    Ok(())
}

/// Core's reindex question for a load it may recover from (non-interactive: the answer is no).
// Core: init.cpp:2109-2126
pub fn reindex_question(message: &str) -> String {
    format!("{message}.\nPlease restart with -reindex or -reindex-chainstate to recover.")
}

impl Opening {
    /// Core's `LoadChainstate` from its first database: opens `<datadir>/chainstate`, which holds
    /// the block index too, and the block files. `crash_ratio` is `-dbcrashratio`; `tuning` is
    /// the network's [`chainstate_profile`].
    // Core: node/chainstate.cpp:166-171, :220-247
    #[allow(clippy::too_many_arguments)]
    pub fn open_node(
        datadir: &Path,
        blocks_dir: &Path,
        chain: &ChainSetup,
        sizes: &CacheSizes,
        db_batch_size: u64,
        crash_ratio: u64,
        tuning: &RocksTuning,
        logger: Arc<Logger>,
        abort: Arc<dyn AbortSink>,
    ) -> Result<Opening, OpenError> {
        let path = datadir.join(CHAINSTATE_DIR);
        #[cfg(any(test, feature = "test-hooks"))]
        let mut wal_fault = None;
        let rocks = |sub_batch| {
            let (inner, _) = tuning
                .open_chainstate(&path, sizes, sub_batch)
                .map_err(|e| store_failed(e.to_string()))?;
            let inner = Engine::from(inner);
            #[cfg(any(test, feature = "test-hooks"))]
            {
                wal_fault = Some(inner.switch());
            }
            Ok(inner)
        };
        let opening = Opening::on(
            rocks,
            Arc::new(OsFs::new()),
            datadir,
            blocks_dir,
            chain,
            sizes,
            db_batch_size,
            crash_ratio,
            logger,
            abort,
        );
        #[cfg(any(test, feature = "test-hooks"))]
        let opening = opening.map(|o| Opening {
            wal_fault,
            ..o
        });
        opening
    }
}

impl Chainstate {
    /// The engine, for CH5-5's live-copy seams.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn engine(&self) -> &Arc<GuardedEngine<Engine>> {
        &self.engine
    }

    /// Makes the next WAL sync fail with an I/O error, as a full or failing disk would.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn fail_next_wal_sync(&self) {
        let switch = self.wal_fault.as_ref().expect("the node's engine");
        switch.wal_sync.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The switch that, once set, fails the engine's next durable write
    /// (`RDASHD_TEST_HOOK=abort-after-scan`).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn durable_write_fault(&self) -> Arc<Faults> {
        Arc::clone(self.wal_fault.as_ref().expect("the node's engine"))
    }
}

/// The failed WAL sync `e` as Core's failed synced write: `HandleError`'s two lines, logged here,
/// and the flush's `AbortNode`, which the caller reports.
// Core: dbwrapper.cpp:265-268; validation.cpp:3127-3129
pub(crate) fn failed_sync(logger: &Logger, e: &str) -> Abort {
    logger.log_printf(&format!("{e}\n"));
    logger.log_printf("You can use -debug=leveldb to get more complete diagnostic messages\n");
    Abort {
        log: format!("System error while flushing: {e}"),
        user: None,
    }
}

// Core: v24.0.3 src/init.cpp:1329-1349
/// The flush's prune host for `prune` on `params`' `MinBlocksToKeep()`: none with `-prune` off;
/// `-prune=1` prunes only on request (the host's target 0); a target prunes automatically above
/// the network's prune-after height, which `-fastprune` lowers on regtest.
fn prune_host<F: FlatFs + 'static>(
    prune: Prune,
    params: &ChainSetup,
    files: &Arc<GuardedFiles<F>>,
) -> Box<dyn PruneHost + Send> {
    let target = match prune {
        Prune::Off => return Box::new(NoPrune),
        Prune::Manual => 0,
        Prune::Target(bytes) => bytes,
    };
    let policy = params.policy;
    Box::new(FilesPruneHost {
        files: Arc::clone(files),
        target,
        prune_after_height: policy.prune_after_height,
        min_blocks_to_keep: policy.min_blocks_to_keep,
    })
}

/// Core's message for a store that would not open, with its cause.
fn store_failed(cause: String) -> OpenError {
    OpenError::Recoverable {
        message: OPEN_FAILED.to_owned(),
        cause: Some(cause),
    }
}

/// ST3b's plant build (feature `planted-bugs`; ST3b plan §3.7): `RDASHD_ST3B_PLANT` names the
/// planted bug (`T1`, `T18`, …) armed in the chainstate's guard and coins cache, read once as the
/// chainstate opens, with `RDASHD_ST3B_PLANT_HEIGHT` the tripwire's height plants' height
/// ([`st3b_plant_from`]). Nothing else reads either variable.
#[cfg(feature = "planted-bugs")]
fn st3b_plant() -> Result<Option<dashd_chainstate::Planted>, OpenError> {
    let read = |name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    st3b_plant_from(read("RDASHD_ST3B_PLANT"), read("RDASHD_ST3B_PLANT_HEIGHT"))
}

/// The plant `name` and `height` select: a name that is no planted bug, a height plant
/// (`RejectAcceptAtHeight`, `RejectConnectAtHeight`) without a height, a height that is no `u32`
/// and a height without a height plant each refuse the start.
#[cfg(feature = "planted-bugs")]
fn st3b_plant_from(
    name: Option<String>,
    height: Option<String>,
) -> Result<Option<dashd_chainstate::Planted>, OpenError> {
    use dashd_chainstate::Planted;
    let refuse = |why: String| Err(OpenError::Incompatible(why));
    let bug = match name.as_deref().map(str::parse::<Planted>) {
        None => None,
        Some(Ok(bug)) => Some(bug),
        Some(Err(())) => {
            let name = name.unwrap_or_default();
            return refuse(format!("RDASHD_ST3B_PLANT={name} names no planted bug"));
        }
    };
    let height = match height {
        None => None,
        Some(text) => match text.parse::<u32>() {
            Ok(h) => Some(h),
            Err(_) => return refuse(format!("RDASHD_ST3B_PLANT_HEIGHT={text} is no height")),
        },
    };
    match (bug, height) {
        (Some(Planted::RejectAcceptAtHeight(_)), Some(h)) => {
            Ok(Some(Planted::RejectAcceptAtHeight(h)))
        }
        (Some(Planted::RejectConnectAtHeight(_)), Some(h)) => {
            Ok(Some(Planted::RejectConnectAtHeight(h)))
        }
        (
            Some(bug @ (Planted::RejectAcceptAtHeight(_) | Planted::RejectConnectAtHeight(_))),
            None,
        ) => refuse(format!("RDASHD_ST3B_PLANT={bug} needs RDASHD_ST3B_PLANT_HEIGHT")),
        (bug, None) => Ok(bug),
        (_, Some(h)) => refuse(format!(
            "RDASHD_ST3B_PLANT_HEIGHT={h} is set without a height plant in RDASHD_ST3B_PLANT"
        )),
    }
}

/// A tripwire height plant's site: `RejectConnectAtHeight` the connector's (through
/// [`CoinsSetup::planted`]), `RejectAcceptAtHeight` V's. Every other bug stays in the guard and
/// the coins cache.
#[cfg(feature = "planted-bugs")]
fn height_plant(plant: Option<dashd_chainstate::Planted>) -> Option<dashd_chainstate::Planted> {
    use dashd_chainstate::Planted;
    plant.filter(|p| {
        matches!(p, Planted::RejectAcceptAtHeight(_) | Planted::RejectConnectAtHeight(_))
    })
}

/// The connector's bug of the setup's `planted`: L1, T12, P3a or `RejectConnectAtHeight`. The
/// census controls (step 10's verifier), P3b, `RejectAcceptAtHeight` (V's), P4a and P4b (the evo
/// hooks', in `node_evo`) arm elsewhere, and the connector gets none; any other would arm nothing here.
#[cfg(feature = "planted-bugs")]
fn connector_plant(
    planted: Option<dashd_chainstate::Planted>,
) -> Option<dashd_chainstate::Planted> {
    use dashd_chainstate::Planted;
    let elsewhere = matches!(
        planted,
        Some(
            Planted::ClCensusSuppressOnce
                | Planted::ClCensusDuplicateOnce
                | Planted::P3b
                | Planted::P4a
                | Planted::P4b
                | Planted::RejectAcceptAtHeight(_)
        )
    );
    assert!(
        elsewhere
            || matches!(
                planted,
                None | Some(
                    Planted::L1 | Planted::T12 | Planted::P3a | Planted::RejectConnectAtHeight(_)
                )
            ),
        "{planted:?} is neither a connector bug, a census control nor V's: it would arm nothing here",
    );
    planted.filter(|_| !elsewhere)
}

/// V's plant of the chainstate's `plant`: `RejectAcceptAtHeight` only.
#[cfg(feature = "planted-bugs")]
fn v_plant(plant: Option<dashd_chainstate::Planted>) -> Option<dashd_chainstate::Planted> {
    plant.filter(|p| matches!(p, dashd_chainstate::Planted::RejectAcceptAtHeight(_)))
}

impl<E: KvEngine, F: FlatFs> Opening<E, F> {
    /// [`Opening::open_node`] on the engine `engine` opens for the sub-batch size it is given, and
    /// the block files in `blocks_dir` on `fs`. `db_batch_size` is `-dbbatchsize`, and
    /// `crash_ratio` `-dbcrashratio`, which arms recovery's roll.
    // Prototype (2b-D24): 2b-2 proper bundles the node-side paths.
    #[allow(clippy::too_many_arguments)]
    pub fn on(
        engine: impl FnOnce(u64) -> Result<E, OpenError>,
        fs: Arc<F>,
        data_dir: &Path,
        blocks_dir: &Path,
        chain: &ChainSetup,
        sizes: &CacheSizes,
        db_batch_size: u64,
        crash_ratio: u64,
        logger: Arc<Logger>,
        abort: Arc<dyn AbortSink>,
    ) -> Result<Opening<E, F>, OpenError> {
        let pow = PowParams::from_chain_params(chain).map_err(|e| store_failed(e.to_string()))?;
        let sub_batch = tuning::sub_batch(db_batch_size, sizes);
        let inner = engine(sub_batch)?;
        #[allow(unused_mut)]
        let mut guarded = GuardedEngine::new(inner, GlobalFailStop::default(), Arc::clone(&abort));
        #[cfg(feature = "planted-bugs")]
        let plant = st3b_plant()?;
        #[cfg(feature = "planted-bugs")]
        if let Some(bug) = plant {
            guarded.plant(bug);
            let at = match bug {
                dashd_chainstate::Planted::RejectAcceptAtHeight(h)
                | dashd_chainstate::Planted::RejectConnectAtHeight(h) => format!(" at height {h}"),
                _ => String::new(),
            };
            let line = format!("ST3b: planted bug {bug} armed{at}\n");
            logger.log_print_str(&line, "", "", 0, LogFlags::ALL, Level::Info);
        }
        Ok(Opening {
            engine: Arc::new(guarded),
            fs,
            abort,
            data_dir: data_dir.to_path_buf(),
            coins_share: sizes.coins,
            blocks: BlockFilesConfig::new(blocks_dir, chain.message_start),
            obs: LogObserver {
                logger,
            },
            cfg: RecoveryConfig {
                pow,
                sub_batch,
                crash: CrashRoll::new(crash_ratio),
            },
            #[cfg(any(test, feature = "test-hooks"))]
            wal_fault: None,
            #[cfg(all(test, feature = "test-support"))]
            recovered_on: std::cell::Cell::new(None),
            #[cfg(feature = "planted-bugs")]
            plant,
        })
    }

    /// Recovery's steps 0–3, before the block index loads from the result's
    /// [`block_index`](Opened::block_index); step 2 wipes the block tree and the chainstate for
    /// `-reindex`, or the chainstate alone for `-reindex-chainstate` ([`Wipe`]).
    // Core: node/blockstorage.cpp v24.0.0:401-404
    pub fn open(&self, wipe: Wipe) -> Result<Opened<'_, E, F>, OpenError> {
        let (fs, blocks) = (Arc::clone(&self.fs), self.blocks.clone());
        ChainstateOpen::open_wiping(&self.engine, fs, blocks, &self.obs, wipe).map_err(init_error)
    }

    /// [`cleanup_block_rev_files`] in this opening's `blocks/`, which `-reindex` runs in prune
    /// mode once [`open`](Self::open) has wiped the block tree and written its reindex flag.
    ///
    /// # Errors
    ///
    /// As [`cleanup_block_rev_files`].
    // Core: v24.0.2 src/node/chainstate.cpp:168-175
    pub fn cleanup_block_rev_files(&self, logger: &Logger) -> Result<(), OpenError> {
        cleanup_block_rev_files(&*self.fs, &self.blocks.dir, logger)
    }

    /// Core's `fPruneMode` for the block files: in prune mode a new allocation arms the automatic
    /// check.
    pub fn set_prune_mode(&mut self, on: bool) {
        self.blocks.prune_mode = on;
    }

    /// Core's `-fastprune` for the block files: 64 KiB blk files with 16 KiB chunks.
    // Core: v24.0.2 src/node/blockstorage.cpp:635-639, :674-681
    pub fn set_fastprune(&mut self, on: bool) {
        self.blocks.fastprune = on;
    }

    /// Core's `-tinyblk` for the block files: blk and rev files grow in 64 KiB chunks.
    // Core: v24.0.7 src/node/blockstorage.cpp:634-644
    pub fn set_tinyblk(&mut self, on: bool) {
        self.blocks.tinyblk = on;
    }

    /// The block files' configuration, for a test's file sizes.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn blocks_config(&mut self) -> &mut BlockFilesConfig {
        &mut self.blocks
    }

    /// The node's engine's switches, for a test's failure after the load.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn faults(&self) -> Arc<wal_fault::Faults> {
        Arc::clone(self.wal_fault.as_ref().expect("the node's engine"))
    }

    /// The stored wipe and reindex markers alone, read before [`open`](Self::open).
    pub fn markers(&self) -> Result<Markers, OpenError> {
        ChainstateOpen::markers(&self.engine, &self.obs).map_err(init_error)
    }

    /// CH6a's request for a reindex at the next start, on a store whose block index is empty
    /// ([`recovery::request_reindex`]): only between the engine's open and [`open`](Self::open),
    /// as an [`Opened`] borrows the opening.
    pub fn request_reindex(&mut self) -> Result<(), RequestReindexError> {
        recovery::request_reindex(&self.engine)
    }

    /// The engine and the block files' directory, for CH6b's import before [`open`](Self::open).
    pub(crate) fn store(&mut self) -> (&GuardedEngine<E>, &Path) {
        (&self.engine, &self.blocks.dir)
    }

    /// The engine, for a test that forges a store before [`open`](Self::open).
    #[cfg(test)]
    pub(crate) fn engine_for_test(&self) -> &Arc<GuardedEngine<E>> {
        &self.engine
    }

    /// Whether the store holds a chainstate, read before [`open`](Self::open): a coins best
    /// block, a transition marker, an evo tip, or any coins record. CH6a's reindex request is
    /// refused on one.
    pub(crate) fn holds_chainstate(&self) -> Result<bool, String> {
        use dashd_store::KvRead as _;
        let meta = dashd_chainstate::store::Meta::read(&*self.engine).map_err(|e| e.to_string())?;
        if meta.tip.is_some() || meta.head_blocks.is_some() || meta.evo_tip.is_some() {
            return Ok(true);
        }
        let cf = dashd_chainstate::store::CHAINSTATE_SCHEMA.cf("coins").expect("in the schema");
        match self.engine.iter_prefix(cf, &[]).next() {
            Some(Err(e)) => Err(e.to_string()),
            Some(Ok(_)) => Ok(true),
            None => Ok(false),
        }
    }

    /// The rest of recovery on the loaded block `index`, through the node's `hub`: Core's
    /// `ReplayBlocks`. Without a block index the chainstate must be empty.
    ///
    /// # Errors
    ///
    /// Init's error, with the chainstate as recovery found it after a refusal in a state where
    /// Core is past `InitCoinsCache` ([`InitError::after_coins_cache`]): no tip and nothing
    /// replayed, kept for the shutdown flushes alone (BL-636).
    // Core: node/chainstate.cpp:249-253
    pub fn recover(
        &self,
        opened: Opened<'_, E, F>,
        index: &dyn IndexAccess,
        hub: &SubscriberHub,
    ) -> Result<RecoveredChainstate<F>, RecoverError<F>> {
        #[cfg(all(test, feature = "test-support"))]
        self.recovered_on.set(Some(std::ptr::from_ref(hub).addr()));
        let (meta, files) = (*opened.meta(), Arc::clone(opened.files()));
        opened.recover(index, hub, self.cfg.clone()).map_err(|e| {
            let kept = e.after_coins_cache().then(|| {
                Box::new(RecoveredChainstate {
                    tip: None,
                    replayed: vec![],
                    meta,
                    files,
                })
            });
            (init_error(e), kept)
        })
    }

    /// V's block files (CH2b b4 M2) on the files steps 0–3 opened: the stored index's blk-file
    /// check, `LoadGenesisBlock`'s write, and every block V saves or reads after.
    pub fn block_files(&self, opened: &Opened<'_, E, F>) -> NodeBlockFiles<F> {
        NodeBlockFiles::new(Arc::clone(opened.files()), self.cfg.pow, Arc::new(self.abort_path()))
    }

    fn abort_path(&self) -> AbortPath {
        AbortPath::new(Arc::clone(&self.abort), self.engine.latch().clone())
    }

    /// The chainstate `recovered` left.
    pub fn into_chainstate(self, recovered: RecoveredChainstate<F>) -> Chainstate<E, F> {
        Chainstate {
            recovered,
            engine: self.engine,
            fs: self.fs,
            abort: self.abort,
            blocks_dir: self.blocks.dir.clone(),
            data_dir: self.data_dir,
            sub_batch: self.cfg.sub_batch,
            coins_share: self.coins_share,
            logger: Arc::clone(&self.obs.logger),
            #[cfg(any(test, feature = "test-hooks"))]
            wal_fault: self.wal_fault,
            #[cfg(all(test, feature = "test-support"))]
            recovered_on: self.recovered_on.get(),
            #[cfg(feature = "planted-bugs")]
            plant: self.plant,
            coins_cell: std::sync::OnceLock::new(),
            template_governance: TemplateGovernanceSlot::default(),
            #[cfg(test)]
            crash_record: CrashRecord {
                recovery: Some(self.cfg.crash),
                ..CrashRecord::default()
            },
            #[cfg(test)]
            evo_scheme_input: std::sync::OnceLock::new(),
        }
    }
}

/// Core's init error for a failed recovery step.
fn init_error(e: InitError) -> OpenError {
    match &e {
        InitError::Crashed => OpenError::Crashed,
        // Core's `catch_exceptions` logs the exception's text.
        InitError::Store(inner) => store_failed(inner.to_string()),
        InitError::UnableToReplay {
            detail,
        }
        | InitError::EvoWithoutBlocks {
            detail,
        } => OpenError::Recoverable {
            message: e.to_string(),
            cause: Some(detail.clone()),
        },
        _ => OpenError::Recoverable {
            message: e.to_string(),
            cause: None,
        },
    }
}

/// The connector's helper: governance's ([`NodeGovernance::helper`]), which every node's setup
/// carries. Without it, as in `NodeSut`, G2 refuses on a live network.
///
/// [`NodeGovernance::helper`]: crate::governance::NodeGovernance::helper
fn node_helper<T>(setup: &CoinsSetup<T>) -> NodeHelper {
    setup.governance.as_ref().map_or_else(NodeHelper::default, |g| g.helper())
}

/// What init gives the coins' attach beyond the chainstate.
pub struct CoinsSetup<T> {
    /// The engine's tuning (RocksDB's in the node).
    pub tuning: Arc<T>,
    /// The mempool's maximum, `-maxmempool` in bytes: the coins may use what the mempool does
    /// not (`GetCoinsCacheSizeState`).
    pub max_mempool: u64,
    /// The mempool's options, as init applied them (`ApplyArgsManOptions`, `-checkmempool`
    /// clamped): step 7 builds the node's pool from them.
    // Core: init.cpp:2000-2007 at v24.0.0
    pub mempool: dashd_mempool::options::MemPoolOptions,
    /// The validation caches init built at step 4a.
    pub caches: Arc<ScriptCaches>,
    /// The script-check threads init started at step 4a (`-par`), none at `-par=1`.
    pub queue: Arc<CheckQueue>,
    /// `AssumedValidBlock()`, `None` when null.
    pub assume_valid: Option<BlockHash>,
    /// `-minimumchainwork`; `None` is the network's.
    pub min_chain_work: Option<Work>,
    /// `-checkpoints`.
    pub checkpoints_enabled: bool,
    /// `-checkblockindex` resolved ([`ChainmanOptions::check_block_index`]), for V's seams.
    ///
    /// [`ChainmanOptions::check_block_index`]: crate::init::flags::ChainmanOptions::check_block_index
    pub check_block_index: bool,
    /// `-maxtipage` resolved ([`ChainmanOptions::max_tip_age`]), in seconds, for V's seams.
    ///
    /// [`ChainmanOptions::max_tip_age`]: crate::init::flags::ChainmanOptions::max_tip_age
    pub max_tip_age: i64,
    /// `-consensusxcheck` (CH3a D189, O9b): the connector compares every memo read with a direct
    /// read of the overlay, and the coins cache every prefetch hit with a database read; a
    /// difference stops V. Off by default on every network; on in
    /// `NodeSut` unless its arguments negate it.
    pub xcheck: bool,
    /// The digest file opened at step 4a, before step 7 seeds it and writes its header.
    pub digest_log: Option<std::fs::File>,
    /// The connector bug (L1 or T12, the only ones [`CoreConnector::plant`] arms, for xcheck's
    /// positive controls; O2b-4's P3a), the census control step 10's verifier arms (CH7b-3 C7:
    /// `ClCensusSuppressOnce`, `ClCensusDuplicateOnce`), or V's own (O2b-4's P3b, which
    /// [`NodeSut`](crate::sut::NodeSut) arms through `ChainHandle::plant`). Any other is refused:
    /// cache bugs are armed through `CoinsCache::plant`, which this path never calls, so they
    /// would arm nothing.
    #[cfg(feature = "planted-bugs")]
    pub planted: Option<dashd_chainstate::Planted>,
    /// The flush policy's regime (CH3a a10 M-3): `Production` but in O2b's leg A, whose
    /// [`NodeSut`](crate::sut::NodeSut) keeps Core's flush causes alone.
    #[cfg(feature = "test-support")]
    pub regime: dashd_chainstate::flush::FlushRegime,
    /// Where the flush side books each job W released (CH3a a10-2): `NodeSut`'s tally, which
    /// spans its opens.
    #[cfg(feature = "test-support")]
    pub tally: Option<Arc<dashd_chainstate::flush::FlushTally>>,
    /// When V takes W's releases from the open's start (O2b-4 leg B, OD-L3-118); `None` takes
    /// them as they come.
    #[cfg(feature = "test-support")]
    pub w_schedule: Option<dashd_chainstate::flush::WSchedule>,
    /// A seed for the coins cache's [`Salt::fixed`] (O2b-4 leg B, OD-L3-118): the salt routes
    /// each coin to its shard, so a random one moves the shard trigger's block from run to run.
    /// `None` draws it as the node does.
    #[cfg(feature = "test-support")]
    pub coins_salt: Option<u64>,
    /// O2b's records tap (CH3a a10 C4): `NodeSut`'s, which records every connect attempt's `C` or
    /// `R` with its `A` and every disconnect's `D`, without the golden keys.
    #[cfg(feature = "test-support")]
    pub records: Option<crate::sut::RecordsTap>,
    /// PLAN-LK1b §6 S1f's release fault: the connector's evo hooks fail, in `release_attempt`,
    /// their first finish whose whole log, holding an InstantSend removal, applies
    /// (`NodeEvo::plant_release_fault_on_is_removal`).
    #[cfg(feature = "test-support")]
    pub release_fault_on_is_removal: bool,
    /// Whether step 6 leaves CJDNS reachable: the NetInfo rules' `IsReachable(NET_CJDNS)`.
    pub cjdns_reachable: bool,
    /// GV1b's governance, made before the chainstate loads: the connector's helper holds its
    /// superblock back end, or with `-disablegovernance` Core's unloaded one. `None` gives the bare
    /// helper, where G2 refuses.
    pub governance: Option<Arc<crate::governance::NodeGovernance>>,
    /// Step 6's `mn_metaman`, made before the chainstate loads and read from its cache after
    /// (Core: init.cpp:1735, :2098-2106, :2249-2265): the chainstate's platform-ban resets go
    /// to it.
    pub metaman: Arc<MasternodeMetaMan>,
    /// `-prune` as step 3 parsed it ([`Flags::prune`](crate::init::flags::Flags::prune)).
    pub prune: Prune,
    /// `-dbcrashratio` ([`crash_ratio`](crate::init::caches::crash_ratio)): W's roll after each
    /// partial sub-batch, and above 0 every freeze waited for (CH2 D14).
    pub crash_ratio: u64,
    /// What W runs when its roll comes up.
    pub crash_exit: CrashExit,
    /// The state-hash sink [`Chainstate::attach_parts`] gives the connector, taken once
    /// (CH7a-5b X5, [`NodeSut::new_with_digest`](crate::sut::NodeSut::new_with_digest)).
    #[cfg(test)]
    pub digest: std::sync::Mutex<Option<Box<dyn dashd_chainstate::connect::DigestSink>>>,
    /// CH7a-5b's plant for the connector's evo hooks (`NodeEvo::plant_h11_pool_error_at`).
    #[cfg(test)]
    pub h11_pool_error_at: Option<u32>,
    /// LK1a F's plant for route B's LLMQ reads (`NodeEvo::plant_route_b_list_unavailable`).
    #[cfg(test)]
    pub route_b_list_unavailable: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Regtest's live-copy rule (CH5-5): W's copy points and ALWAYS flushes end with the
    /// engine's live-copy barrier ([`FlushConfig::live_copy`]), from [`chainstate_profile`].
    pub live_copy: bool,
    /// The quorum manager's build hook ([`init_quorums`](crate::init::quorums::init_quorums)),
    /// which the members facade runs for every quorum build from the moment it is built, before
    /// VerifyDB; `None` builds through `NoQuorumHook`.
    pub quorum_hook: Option<SharedQuorumHook>,
    /// The rest of the quorum manager's construction
    /// ([`init_node_quorums`](crate::init::quorums::init_node_quorums)): its database opens,
    /// wiped when the call's flag is set, then its `q-cache` thread starts. The load runs it right
    /// after the BLS check threads start, where Core's `LLMQContext` builds `qman` after its block
    /// processor; a failure is the load's store failure.
    pub qman: Option<QmanStart>,
}

/// [`CoinsSetup::qman`]: called with the wipe flag; `Err` is the failure's cause.
pub type QmanStart = Box<dyn FnOnce(bool) -> Result<(), String> + Send>;

/// Regtest's chainstate storage profile (`-storageprofile`, BL-634).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageProfile {
    /// CH5-5's live-copy profile: regtest's default.
    LiveCopy,
    /// The mainnet and testnet profile, `RocksTuning::default()`, without the live-copy rule.
    Production,
}

/// `-storageprofile` as the user set it: `Ok(None)` when unset. The inner `Err` is the init
/// error, for the value that is not `livecopy` or `production` (a negation included) and for any
/// value off regtest. The outer one is an argument that cannot be read.
///
/// The off-regtest refusal is `-acceptstalefeeestimates`' (Core: init.cpp:1723-1725); rdashd's
/// own refusals are reported after every argument check Core makes (DEC-201 (5)).
pub fn storage_request(
    args: &ArgsManager,
    chain: &ChainSetup,
) -> Result<Result<Option<StorageProfile>, String>, RuntimeError> {
    const ARG: &str = "-storageprofile";
    if !args.is_arg_set(ARG) {
        return Ok(Ok(None));
    }
    if chain.network != Network::Regtest {
        return Ok(Err(format!(
            "storageprofile is not supported on {} chain.",
            chain.network.network_id()
        )));
    }
    let value = args.get_arg(ARG, "")?;
    Ok(match (args.is_arg_negated(ARG), value.as_str()) {
        (false, "livecopy") => Ok(Some(StorageProfile::LiveCopy)),
        (false, "production") => Ok(Some(StorageProfile::Production)),
        _ => Err(format!("Invalid -storageprofile value '{value}' (livecopy or production).")),
    })
}

/// The chainstate's storage profile on `network` (CH5-5 §5): its RocksDB tuning, and whether W
/// keeps the live-copy rule. Regtest takes the live-copy profile unless `requested` is
/// `Production`. Every other network takes the default, **whatever `requested` says**: the
/// refusal in [`storage_request`] is the first guard, this the second (BL-634 §2.7).
pub fn chainstate_profile(
    network: Network,
    requested: Option<StorageProfile>,
) -> (RocksTuning, bool) {
    match (network, requested) {
        (Network::Regtest, None | Some(StorageProfile::LiveCopy)) => {
            (RocksTuning::for_regtest(), true)
        }
        _ => (RocksTuning::default(), false),
    }
}

/// `CDeterministicMNManager::ProcessBlock`'s `m_mn_metaman.ResetPlatformBan` (BL-425): the
/// chainstate's `ResetPlatformBan` effects reach the node's masternode meta store. A reset Core
/// refuses (no entry, or `SetPlatformBan`'s height rule) is only logged there, under `llmq`, so
/// it is no fault here.
// Core: evo/deterministicmns.cpp:733-748; masternode/meta.cpp:187-195
pub struct MetaPlatformBans(pub Arc<MasternodeMetaMan>);

impl MetaPlatformBans {
    pub(crate) fn reset_at(&self, pro_tx_hash: &ProTxHash, height: i32) -> bool {
        let reset = self.0.reset_platform_ban(pro_tx_hash, height);
        if !reset {
            tracing::debug!(
                target: "llmq",
                "ProcessBlock -- MN {pro_tx_hash} is failed to Platform revived at height {height}"
            );
        }
        reset
    }
}

impl PlatformBanApplier for MetaPlatformBans {
    fn reset(&mut self, pro_tx_hash: &ProTxHash, height: i32) -> Result<(), Fatal> {
        self.reset_at(pro_tx_hash, height);
        Ok(())
    }
}

/// The coins cache's budget: the coins share, and what the mempool leaves of its maximum, as
/// Core's `GetCoinsCacheSizeState` adds them (`nTotalSpace`); R from the engine's tuning.
// Core: validation.cpp:2937-2966
fn coins_budget<T: EngineTuning>(
    coins_share: u64,
    sub_batch: u64,
    setup: &CoinsSetup<T>,
) -> CoinsBudget {
    CoinsBudget::new(
        coins_share,
        setup.max_mempool,
        Ratio::HALF,
        setup.tuning.batch_reserve(sub_batch),
    )
}

/// The process tests' coins-salt seam (BL-723): a `u64` seed for [`Salt::fixed`].
#[cfg(feature = "test-hooks")]
pub const COINS_SALT_HOOK: &str = "RDASHD_TEST_COINS_SALT";

/// The coins cache's salt: random, as Core keys `SaltedOutpointHasher` (`util/hasher.cpp:14-17`).
/// It routes each coin to its shard, so it moves the block of the shard trigger's freeze. Under
/// `test-hooks`, `COINS_SALT_HOOK` fixes it, and the start logs that it did.
fn coins_salt(obs: &dyn FlushObserver) -> Salt {
    #[cfg(feature = "test-hooks")]
    if let Some(salt) = fixed_salt(std::env::var(COINS_SALT_HOOK)) {
        obs.mark(ObsMark::Log {
            cat: LogCat::Always,
            line: format!("Coins cache salt fixed by {COINS_SALT_HOOK}"),
        });
        return salt;
    }
    let _ = obs;
    Salt::random()
}

/// The seam's salt for `var`, the hook's value: none when it is unset; a value that is not a
/// decimal `u64` fails the start.
#[cfg(feature = "test-hooks")]
fn fixed_salt(var: Result<String, std::env::VarError>) -> Option<Salt> {
    let raw = match var {
        Err(std::env::VarError::NotPresent) => return None,
        Ok(v) => v,
        Err(std::env::VarError::NotUnicode(v)) => v.to_string_lossy().into_owned(),
    };
    let seed =
        raw.parse().unwrap_or_else(|_| panic!("{COINS_SALT_HOOK}={raw:?}: not a decimal u64"));
    Some(Salt::fixed(seed))
}

impl<E: KvEngine + 'static, F: FlatFs + 'static> Chainstate<E, F>
where
    for<'a> GuardedSnapshot<'a, E>: Sync,
{
    /// V's coins (CH3a's connector) and flush (CH2b b4 M1) over this chainstate, attached as
    /// Core's `InitCoinsCache` ends: one coins cache at the recovered tip, W on its own thread
    /// over the engine and the block files, and the node's one `hub` (2b-1). PROTOTYPE (2b-2
    /// against b4 315bb6f9d): the prune host from `-prune` (`prune_host`); the flush reads the
    /// mempool's usage through
    /// `MempoolFlushInputs` (MP1a-9); the evo hooks are CH7a's
    /// `NodeEvo`, complete since CH7a-4, built by `node_evo` with the load's `bls_queue` (Core's
    /// `m_bls_queue`).
    ///
    /// # Errors
    ///
    /// W's thread that cannot be spawned.
    // Core: validation.cpp:2937-2966 (GetCoinsCacheSizeState), :2542-2570 (assumevalid)
    #[allow(clippy::too_many_arguments)]
    pub fn attach_parts<T: EngineTuning + 'static>(
        &self,
        params: &ChainSetup,
        hub: &Arc<SubscriberHub>,
        setup: &CoinsSetup<T>,
        bls_queue: Arc<BlsCheckQueue>,
        signals: &ValidationSignals,
        product_digest: Option<Box<dyn DigestSink>>,
        loading: Arc<LoadingFlags>,
        is: &IsVParts,
    ) -> std::io::Result<AttachCoins> {
        let obs: Arc<dyn FlushObserver> = Arc::new(self.observer());
        let tip = self.recovered.tip;
        let budget = coins_budget(self.coins_share, self.sub_batch, setup);
        #[cfg(feature = "test-support")]
        let salt = setup.coins_salt.map_or_else(|| coins_salt(&*obs), Salt::fixed);
        #[cfg(not(feature = "test-support"))]
        let salt = coins_salt(&*obs);
        let mut cache = CoinsCache::new(Arc::clone(&self.engine), budget, salt, tip);
        cache.set_best_block(tip);
        cache.set_xcheck(setup.xcheck);
        #[cfg(feature = "planted-bugs")]
        if let Some(bug) = self.plant {
            cache.plant(bug);
        }
        let coins = Arc::new(Mutex::new(cache));
        assert!(self.coins_cell.set(Arc::clone(&coins)).is_ok(), "a chainstate attaches once");
        let path = self.abort_path();
        if let Some(governance) = &setup.governance {
            let registered = self.template_governance.register(governance.template()).is_ok();
            assert!(registered, "the template's governance registers once, at the attach");
        }
        #[cfg(feature = "test-support")]
        let (helper, records_sink) = match &setup.records {
            Some(tap) => {
                let (helper, sink) = tap.parts(params, is, node_helper(setup))?;
                (helper, Some(sink))
            }
            None => (Box::new(is.helper(node_helper(setup))) as _, None),
        };
        #[cfg(not(feature = "test-support"))]
        let (helper, records_sink) = (Box::new(is.helper(node_helper(setup))), None);
        if product_digest.is_some() && records_sink.is_some() {
            return Err(io::Error::other("multiple digest sinks on one connector"));
        }
        let records_sink = product_digest.or(records_sink);
        let parts = ConnectorParts {
            coins: Arc::clone(&coins),
            files: Arc::clone(&self.recovered.files),
            queue: Arc::clone(&setup.queue),
            caches: Arc::clone(&setup.caches),
            helper,
            abort: path,
            assume_valid: setup.assume_valid,
            #[cfg(test)]
            digest: {
                let pending = setup.digest.lock().expect("the pending sink").take();
                debug_assert!(
                    pending.is_none() || records_sink.is_none(),
                    "a pending digest sink and a records tap on one connector"
                );
                pending.or(records_sink)
            },
            #[cfg(not(test))]
            digest: records_sink,
            xcheck: setup.xcheck,
        };
        let ledger = Arc::new(EffectLedger::default());
        let (hooks, layer, facade) =
            self.node_evo(params, setup, bls_queue, &ledger, signals, is)?;
        #[cfg_attr(not(feature = "planted-bugs"), allow(unused_mut))]
        let mut connector = CoreConnector::new(params, parts, hooks, Arc::clone(&facade))
            .map(|connector| connector.with_template_governance(self.template_governance.clone()))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        // The chainstate's height plant (`RDASHD_ST3B_PLANT`) when the setup names none.
        #[cfg(feature = "planted-bugs")]
        connector.plant(connector_plant(setup.planted.or(height_plant(self.plant))));
        debug_assert_eq!(setup.live_copy, setup.tuning.live_copy(), "the profile's two halves");
        let crash = CrashRoll::new(setup.crash_ratio);
        let crash_exit = Arc::clone(&setup.crash_exit);
        #[cfg(test)]
        let w_crash = crash.clone();
        let driver = ThreadDriver::spawn(WThread {
            engine: Arc::clone(&self.engine),
            files: Arc::clone(&self.recovered.files),
            fs: Arc::clone(&self.fs),
            hub: Arc::clone(hub),
            obs: Arc::clone(&obs),
            tuning: Arc::clone(&setup.tuning),
            cfg: FlushConfig {
                sub_batch: self.sub_batch,
                data_dir: self.data_dir.clone(),
                blocks_dir: self.blocks_dir.clone(),
                live_copy: setup.live_copy,
            },
            covered_seq: 0,
            crash,
            on_crash: Box::new(move || crash_exit()),
        })?;
        let parts = NodeFlushParts {
            coins,
            driver,
            // CH2 D14: under `-dbcrashratio` V waits for every flush it starts.
            #[cfg(not(feature = "test-support"))]
            policy: FlushPolicy::new(setup.crash_ratio != 0),
            #[cfg(feature = "test-support")]
            policy: FlushPolicy::with_regime(setup.crash_ratio != 0, setup.regime),
            ledger,
            hub: Arc::clone(hub),
            obs,
            evo: Box::new(layer),
            prune: prune_host(setup.prune, params, &self.recovered.files),
            inputs: Box::new(MempoolFlushInputs {
                loading,
            }),
        };
        #[cfg(test)]
        assert!(
            self.crash_record.attached.set((w_crash, parts.policy.synchronous())).is_ok(),
            "a chainstate attaches once"
        );
        let flush = NodeFlush::new(parts);
        #[cfg(feature = "test-support")]
        let flush = {
            let mut flush = flush;
            if let Some(tally) = &setup.tally {
                flush.set_tally(Arc::clone(tally));
            }
            flush.set_w_schedule(setup.w_schedule);
            flush
        };
        Ok(AttachCoins {
            connector: Box::new(connector),
            flush: Box::new(flush),
            facade: Some(facade),
        })
    }

    /// The evo hooks over the chainstate's database (CH7 §2.1, D51): the evo layer resumed from
    /// the raw `meta.evo_tip` now, after recovery and any wipe (D37), shared with the flush; the
    /// snapshot applier on `ledger`, the flush's (D47); the scheme Core starts from at the coins'
    /// best block ([`startup_bls`], D9, RP1a D68); the MN-list signal on V's `signals` (D15);
    /// `bls_queue` for the mined commitments' signature checks (LQ2 D11). With them the members
    /// facade over the applier's rows and the node latch (EV addendum §2.6), which the connector
    /// and V share, and whose mineable pool the mineable applier erases from and re-adds to (D14);
    /// route A reads the layer's mined rows through it (D94).
    fn node_evo<T: EngineTuning>(
        &self,
        params: &ChainSetup,
        setup: &CoinsSetup<T>,
        bls_queue: Arc<BlsCheckQueue>,
        ledger: &Arc<EffectLedger>,
        signals: &ValidationSignals,
        is: &IsVParts,
    ) -> std::io::Result<(NodeEvoHooks<E>, SharedEvoLayer, Arc<MembersFacade>)> {
        let failed = |e: String| std::io::Error::other(e);
        let net_info = node_net_info(params, setup.cjdns_reachable).map_err(|e| failed(e.0))?;
        let codec = node_codec(net_info);
        let genesis = dashd_chainstate::chain::genesis_block(params).hash();
        let store = Arc::new(RocksEvoStore::new(Arc::clone(&self.engine), codec, genesis));
        let layer = SharedEvoLayer::new(store.resume_layer().map_err(|e| failed(e.to_string()))?);
        let pow = PowParams::from_chain_params(params).map_err(|e| failed(e.to_string()))?;
        let blocks = NodeBlockFiles::new(
            Arc::clone(&self.recovered.files),
            pow,
            Arc::new(self.abort_path()),
        );
        let mn_list = MnListSignal::new(signals.clone());
        let rows = Arc::new(RuntimeRows::new(store.clone(), Arc::clone(ledger)));
        let latch = self.engine.latch().clone();
        let mined = CommittedMinedViews::new(Arc::clone(&store), layer.clone());
        let facade = MembersFacade::new(params, Arc::clone(&rows), latch)
            .map_err(|e| failed(format!("LLMQ parameters: {e:?}")))?
            .with_mined_views(Arc::new(mined));
        let facade = match &setup.quorum_hook {
            Some(hook) => facade.with_quorum_hook(Arc::clone(hook)),
            None => facade,
        };
        let facade = Arc::new(facade);
        let bans = MetaPlatformBans(Arc::clone(&setup.metaman));
        #[cfg(feature = "test-support")]
        let platform_ban = match &setup.records {
            Some(tap) => tap.record_bans(bans, signals),
            None => Box::new(bans) as Box<dyn PlatformBanApplier>,
        };
        #[cfg(not(feature = "test-support"))]
        let platform_ban = Box::new(bans);
        let appliers = EffectAppliers {
            snapshot: Box::new(StoreSnapshots {
                rows,
            }),
            is_lock: is.applier(),
            mineable: Box::new(FacadeMineable(Arc::clone(&facade))),
            platform_ban,
            notify: Box::new(mn_list.applier()),
        };
        #[cfg_attr(not(feature = "planted-bugs"), allow(unused_mut))]
        let mut cl = node_cl_verifier(&self.data_dir);
        #[cfg(feature = "planted-bugs")]
        if let Some(bug) = setup.planted {
            cl.plant(bug);
        }
        let coins_height = self.coins_best_height();
        #[cfg(test)]
        assert!(self.evo_scheme_input.set(coins_height).is_ok(), "one evo hooks per chainstate");
        let hooks = NodeEvo::new(NodeEvoParts {
            store,
            layer: layer.clone(),
            appliers,
            params: Arc::new(params.clone()),
            net_info,
            ev1: node_ev1_checks(&self.data_dir),
            cl: Box::new(cl),
            blocks: Box::new(FileBlocks(blocks)),
            scheme: startup_bls(params, coins_height),
            mn_list,
            bls_checks: bls_queue,
        })
        .map_err(|e| failed(e.0))?;
        #[cfg(feature = "test-support")]
        let hooks = {
            let mut hooks = hooks;
            #[cfg(test)]
            if let Some(height) = setup.h11_pool_error_at {
                hooks.plant_h11_pool_error_at(height);
            }
            #[cfg(test)]
            if let Some(armed) = &setup.route_b_list_unavailable {
                hooks.plant_route_b_list_unavailable(Arc::clone(armed));
            }
            if setup.release_fault_on_is_removal {
                hooks.plant_release_fault_on_is_removal();
            }
            hooks
        };
        #[cfg(feature = "planted-bugs")]
        let hooks = {
            let mut hooks = hooks;
            if let Some(bug @ (dashd_chainstate::Planted::P4a | dashd_chainstate::Planted::P4b)) =
                setup.planted
            {
                hooks.plant(Some(bug));
            }
            hooks
        };
        Ok((hooks, layer, facade))
    }
}

impl<E: KvEngine, F: FlatFs> Chainstate<E, F> {
    /// The node-owned set-once template-governance registration slot.
    pub fn template_governance_slot(&self) -> TemplateGovernanceSlot {
        self.template_governance.clone()
    }

    /// The node latch the chainstate's engine trips, which a failed InstantSend listener write
    /// trips too.
    pub(crate) fn latch(&self) -> GlobalFailStop {
        self.engine.latch().clone()
    }

    /// The plant `RDASHD_ST3B_PLANT` gives V: `RejectAcceptAtHeight` with its height, armed
    /// through `ChainHandle::plant` once V runs.
    #[cfg(feature = "planted-bugs")]
    pub(crate) fn v_plant(&self) -> Option<dashd_chainstate::Planted> {
        v_plant(self.plant)
    }

    /// The address of the subscriber hub recovery ran on.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn recovered_on(&self) -> Option<usize> {
        self.recovered_on
    }

    /// What reached `-dbcrashratio`'s rolls and the flush policy.
    #[cfg(test)]
    pub(crate) fn crash_record(&self) -> &CrashRecord {
        &self.crash_record
    }

    /// The coins' best height `node_evo` received; `None` before the attach builds it.
    #[cfg(test)]
    pub(crate) fn evo_scheme_input(&self) -> Option<Option<u32>> {
        self.evo_scheme_input.get().copied()
    }

    /// The block the coins are at; `None` for an empty chainstate.
    pub fn tip(&self) -> Option<BlockHash> {
        self.coins_best_block().map(|b| b.hash)
    }

    /// Core's `CoinsTip().GetBestBlock()` at this start: recovery's `meta.tip`; `None` for an
    /// empty coins view.
    fn coins_best_block(&self) -> Option<dash_chain::BlockRef> {
        self.recovered.tip
    }

    /// The height of [`coins_best_block`](Self::coins_best_block): the one read that both
    /// [`coins_empty`](Self::coins_empty) and the evo hooks' initial scheme ([`startup_bls`])
    /// take, so the two never disagree (RP1a D68).
    fn coins_best_height(&self) -> Option<u32> {
        self.coins_best_block().map(|b| b.height)
    }

    /// Whether the coins have no best block at this start: one input of Core's
    /// `is_coinsview_empty` (`node/chainstate.cpp:415-417`), which `-reindex` (the argument,
    /// OD-CH5-58) and `-reindex-chainstate` also make true, as the open has wiped the coins.
    pub fn coins_empty(&self) -> bool {
        self.coins_best_height().is_none()
    }

    fn observer(&self) -> LogObserver {
        LogObserver {
            logger: Arc::clone(&self.logger),
        }
    }

    /// Core's ALWAYS flush on coins never attached to V, in Core's order, with W's logs: the blocks
    /// directory's `CheckDiskSpace`; the block and undo files' timer pair, around no file flush
    /// (DEC-1071 residual 1); the synced write, here the WAL sync
    /// ([`force_flush`](Self::force_flush)), in the block index's timer pair; then, only with a
    /// stored best block (Core's `CoinsTip().GetBestBlock()`, which a chainstate kept after a
    /// refusal holds without a loaded tip), the coins timer pair at the empty cache's figures
    /// around the data directory's `CheckDiskSpace` (an empty cache adds nothing to the floor) and
    /// the empty commit's lines, then the evodb timer pair around an empty commit. It sends no
    /// `ChainStateFlushed`: nothing is written (DEC-995). Nothing latches a failed space check, as
    /// Core's next flush checks again. On the invalid stored tip (DEC-196(1)) this is the ruled
    /// extension of rdashd's refusal, not Core's output: Core asserts there.
    ///
    /// Each failure is reported to `abort` where Core's `AbortNode` runs: a failed sync's after
    /// its timer pair, as Core's `catch` is outside every timer's scope; a low data directory's
    /// inside the coins pair.
    ///
    /// # Errors
    ///
    /// The first failure's `AbortNode` message, for the flush's failure line; nothing after it
    /// runs.
    // Core: validation.cpp:3056-3110, :3127-3129; util/fs_helpers.cpp:107-113
    pub(crate) fn bare_flush(&self, abort: &dyn AbortSink) -> Result<(), String> {
        let obs = self.observer();
        let report = |a: Abort| {
            abort.abort_node(&a.log, a.user.as_deref());
            a.log
        };
        check_disk_space(&*self.fs, &self.blocks_dir, 0).map_err(report)?;
        log_empty_files_flush(&obs);
        index_timed(&obs, || self.force_flush().map_err(|e| failed_sync(&self.logger, &e)))
            .map_err(report)?;
        if self.recovered.meta.tip.is_some() {
            empty_coins_commit(&obs, || {
                check_disk_space(&*self.fs, &self.data_dir, 0).map_err(report)
            })?;
            log_empty_evodb_commit(&obs);
        }
        Ok(())
    }

    /// The coins cache [`attach_parts`](Self::attach_parts) gave V, once attached: V's leaf
    /// (CH3a D50), for reads that run on V.
    pub fn coins_cell(&self) -> Option<&Arc<Mutex<CoinsCache<E>>>> {
        self.coins_cell.get()
    }

    /// The blocks recovery replayed, in order: its transition's forward leg (empty without one).
    pub fn replayed(&self) -> &[BlockHash] {
        &self.recovered.replayed
    }

    /// Core's `ForceFlushStateToDisk`: nothing is cached above the store until CH2b's flush
    /// machine runs; the write-ahead log is synced so a later kill loses nothing.
    ///
    /// # Errors
    ///
    /// The failure's text, the engine's where Core's `HandleError` throws LevelDB's (CH2 D10); the
    /// shutdown flush adds Core's report around it. It is this sync's own, or, when an earlier
    /// failure had tripped the guard's latch and the sync was refused, that failure's, as LevelDB
    /// returns a failed log sync's status to every later write (ND1-D16).
    // Core: leveldb/db/db_impl.cc:1239-1244, :1328-1331
    pub fn force_flush(&self) -> Result<(), String> {
        self.engine.sync_wal().map_err(|e| match self.engine.latch().tripped() {
            Some(first) if e.kind() == Some(ErrorKind::ReadOnly) => first.message.clone(),
            _ => e.to_string(),
        })
    }

    /// Whether a store failure has tripped the engine's latch: the chainstate writes nothing more.
    pub fn latched(&self) -> bool {
        self.engine.latch().tripped().is_some()
    }

    /// Whether the latch holds a flush's own failure whose `AbortNode` logged `message` (BL-482):
    /// W's failed space check, or V's `AbortNode`, which latch at [`FLUSH_SITE`] with the
    /// `AbortNode`'s text. A store's failure latches at its database's site with the engine's text.
    pub fn latched_by_flush(&self, message: &str) -> bool {
        self.engine.latch().tripped().is_some_and(|f| f.site == FLUSH_SITE && f.message == message)
    }

    /// What Core's next flush meets after the latched failure, once one has latched (BL-407). A
    /// waiting read, as [`latched`](Self::latched) is: its reporter has reported it (CH3b D222).
    pub fn latched_kept(&self) -> Option<Kept> {
        self.engine.latch().tripped().map(kept)
    }

    /// Whether the latched failure, or any trip that lost to it, is one of Core's asserts
    /// ([`Kept::Assert`]). Core's process ends at any assert, also one after an earlier failure,
    /// so it runs no next flush and writes no later store (BL-586, DEC-1156). A waiting read, as
    /// [`latched_kept`](Self::latched_kept) is. Only shutdown's `mncache.dat` store reads it: the
    /// shutdown flushes read `latched_kept`, the first failure's (B8).
    pub fn asserted(&self) -> bool {
        let latch = self.engine.latch();
        latch.tripped().is_some() && latch.any_site(|site| kept_site(site) == Kept::Assert)
    }

    /// The connector's abort path over the node's sink and latch: V's, and its block files'.
    pub(crate) fn abort_path(&self) -> AbortPath {
        AbortPath::new(Arc::clone(&self.abort), self.engine.latch().clone())
    }

    /// Trips the engine's latch with `message` at `site`, as a failure there would.
    #[cfg(test)]
    pub(crate) fn trip_latch(&self, site: &'static str, message: &str) {
        assert!(self.try_trip_latch(site, message));
    }

    /// [`trip_latch`](Self::trip_latch)'s trip, which may lose; whether it latched.
    #[cfg(test)]
    pub(crate) fn try_trip_latch(&self, site: &'static str, message: &str) -> bool {
        let failure = dash_kv::Failure {
            kind: ErrorKind::Other,
            site,
            message: message.to_owned(),
        };
        self.engine.latch().trip(failure)
    }
}

#[cfg(feature = "test-hooks")]
pub(crate) use wal_fault::Faults;

/// The engine `fail_next_wal_sync` drives: RocksDB, whose next WAL sync, or next durable write,
/// can be made to fail. dashd-chainstate's `ProbeEngine` can do this too, but only behind its
/// `model` feature, which the hooks build would then pull in.
#[cfg(any(test, feature = "test-hooks"))]
mod wal_fault {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use dashd_store::{
        Cf, Commit, DbSchema, ErrorKind, KvEngine, KvRead, LiveVerdict, RocksEngine, StoreError,
        copy_point_steps,
    };

    /// The engine's switches: each, once set, fails the next call of its kind, then clears.
    #[derive(Debug, Default)]
    pub struct Faults {
        /// The next WAL sync.
        pub wal_sync: AtomicBool,
        /// The next durable write.
        pub durable_write: AtomicBool,
    }

    impl Faults {
        /// Arms the next durable write's failure.
        #[cfg(feature = "test-hooks")]
        pub fn fail_next_durable_write(&self) {
            self.durable_write.store(true, Ordering::SeqCst);
        }
    }

    pub struct WalFault {
        inner: RocksEngine,
        fail_next: Arc<Faults>,
    }

    impl From<RocksEngine> for WalFault {
        fn from(inner: RocksEngine) -> Self {
            WalFault {
                inner,
                fail_next: Arc::default(),
            }
        }
    }

    impl WalFault {
        /// The engine's [`Faults`].
        pub fn switch(&self) -> Arc<Faults> {
            Arc::clone(&self.fail_next)
        }

        /// The RocksDB engine inside (CH5-5's `livecopycounters` reads its super versions).
        #[cfg(any(test, feature = "test-hooks"))]
        pub fn rocks(&self) -> &RocksEngine {
            &self.inner
        }

        /// The injected failure, once, if the WAL sync switch is set.
        fn injected(&self) -> Result<(), StoreError> {
            if self.fail_next.wal_sync.swap(false, Ordering::SeqCst) {
                return Err(StoreError::engine(
                    "rocksdb",
                    ErrorKind::Io,
                    "injected WAL sync failure",
                ));
            }
            Ok(())
        }
    }

    impl KvRead for WalFault {
        fn get(&self, cf: Cf, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get(cf, key)
        }

        fn multi_get(&self, cf: Cf, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, StoreError> {
            self.inner.multi_get(cf, keys)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: Cf,
            prefix: &[u8],
        ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), StoreError>> + 'a {
            self.inner.iter_prefix(cf, prefix)
        }

        fn iter_prefix_from<'a>(
            &'a self,
            cf: Cf,
            prefix: &[u8],
            start: &[u8],
        ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), StoreError>> + 'a {
            self.inner.iter_prefix_from(cf, prefix, start)
        }

        fn iter_prefix_uncached<'a>(
            &'a self,
            cf: Cf,
            prefix: &[u8],
        ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>), StoreError>> + 'a {
            self.inner.iter_prefix_uncached(cf, prefix)
        }
    }

    impl KvEngine for WalFault {
        type Batch = <RocksEngine as KvEngine>::Batch;
        type Snapshot<'a> = <RocksEngine as KvEngine>::Snapshot<'a>;

        fn schema(&self) -> &'static DbSchema {
            self.inner.schema()
        }

        fn batch(&self) -> Self::Batch {
            self.inner.batch()
        }

        fn batch_with_capacity(&self, bytes: usize) -> Self::Batch {
            self.inner.batch_with_capacity(bytes)
        }

        fn write(&self, batch: Self::Batch, commit: Commit) -> Result<(), StoreError> {
            if commit == Commit::Durable
                && self.fail_next.durable_write.swap(false, Ordering::SeqCst)
            {
                return Err(StoreError::engine(
                    "rocksdb",
                    ErrorKind::Io,
                    "injected durable write failure",
                ));
            }
            self.inner.write(batch, commit)
        }

        fn sync_wal(&self) -> Result<(), StoreError> {
            self.injected()?;
            self.inner.sync_wal()
        }

        fn wait_idle_purged(&self) -> Result<(), StoreError> {
            KvEngine::wait_idle_purged(&self.inner)
        }

        /// The inner engine's barrier (CH5-5 C3), so the live-copy profile keeps its verdict and
        /// exclusive section. On the live path the switch fails the barrier before it starts
        /// (before its memtable flush), where the default path fails at its WAL sync.
        fn live_barrier(
            &self,
            snapshot: &mut dyn FnMut(),
        ) -> Result<Option<LiveVerdict>, StoreError> {
            if !self.inner.is_live() {
                copy_point_steps(self, snapshot)?;
                return Ok(None);
            }
            self.injected()?;
            self.inner.live_barrier(snapshot).map(Some)
        }

        fn flush_memtables(&self) -> Result<(), StoreError> {
            self.inner.flush_memtables()
        }

        fn snapshot(&self) -> Self::Snapshot<'_> {
            self.inner.snapshot()
        }

        fn approximate_size(&self, cf: Cf) -> Result<u64, StoreError> {
            self.inner.approximate_size(cf)
        }
    }
}

#[cfg(test)]
mod tests {
    use dash_chain::ChainPolicy;
    use dash_params::{ChainOption, ChainParamsBuilder, Release};
    use dashd_chainstate::chain::{WRONG_DEVNET_DATADIR, WRONG_NETWORK_DATADIR};

    use super::*;
    use crate::init::mempool::MemPoolOptions;

    /// A [`CoinsSetup`] with `tuning` and `max_mempool`, for the budget.
    fn coins_setup<T>(tuning: Arc<T>, max_mempool: u64) -> CoinsSetup<T> {
        use dashd_chainstate::sigcache::CacheSizes as SigCacheSizes;

        CoinsSetup {
            tuning,
            max_mempool,
            mempool: MemPoolOptions::default(),
            caches: Arc::new(
                ScriptCaches::new(SigCacheSizes::from_max_sig_cache_size(Some(0))).unwrap(),
            ),
            queue: Arc::new(CheckQueue::serial()),
            assume_valid: None,
            min_chain_work: None,
            checkpoints_enabled: true,
            check_block_index: false,
            max_tip_age: dash_chain::DEFAULT_MAX_TIP_AGE,
            xcheck: false,
            digest_log: None,
            #[cfg(feature = "planted-bugs")]
            planted: None,
            #[cfg(feature = "test-support")]
            regime: Default::default(),
            #[cfg(feature = "test-support")]
            tally: None,
            #[cfg(feature = "test-support")]
            w_schedule: None,
            #[cfg(feature = "test-support")]
            coins_salt: None,
            #[cfg(feature = "test-support")]
            records: None,
            #[cfg(feature = "test-support")]
            release_fault_on_is_removal: false,
            cjdns_reachable: false,
            governance: None,
            metaman: Arc::new(MasternodeMetaMan::new()),
            prune: Prune::Off,
            crash_ratio: 0,
            crash_exit: Arc::new(|| {}),
            digest: Default::default(),
            h11_pool_error_at: None,
            route_b_list_unavailable: None,
            live_copy: false,
            quorum_hook: None,
            qman: None,
        }
    }

    /// CH5-5 §6.7's selection (M7), with BL-634's request: regtest takes the live-copy profile and
    /// its rule, unless `Production` is requested; every other network takes the default profile,
    /// without it, whatever is requested (the second guard).
    #[test]
    fn chainstate_profile_selects_the_live_profile_on_regtest_only() {
        let default = format!("{:?}", RocksTuning::default());
        let requests = [None, Some(StorageProfile::LiveCopy), Some(StorageProfile::Production)];
        for network in [Network::Main, Network::Testnet3, Network::Devnet] {
            for request in requests {
                let (tuning, live) = chainstate_profile(network, request);
                assert_eq!(
                    (format!("{tuning:?}"), live),
                    (default.clone(), false),
                    "{network:?} {request:?}"
                );
                assert!(!tuning.live_copy(), "{network:?} {request:?}");
            }
        }
        let (tuning, live) = chainstate_profile(Network::Regtest, Some(StorageProfile::Production));
        assert_eq!((format!("{tuning:?}"), live), (default, false));
        assert!(!tuning.live_copy());
        for request in [None, Some(StorageProfile::LiveCopy)] {
            let (tuning, live) = chainstate_profile(Network::Regtest, request);
            assert_eq!(
                (format!("{tuning:?}"), live),
                (format!("{:?}", RocksTuning::for_regtest()), true),
                "{request:?}"
            );
            assert!(tuning.live_copy());
        }
    }

    /// BL-129: the `-prune` state check's refusal is Core's reindex error, only for a pruned
    /// index with `-prune` off (`node/chainstate.cpp:200-204` at v24.0.3).
    #[test]
    fn the_prune_state_check_refuses_with_cores_text() {
        use dashd_chainstate::chain::{PRUNED_DATADIR, check_prune_state};
        let refused = |have_pruned, prune_mode| match check_prune_state(have_pruned, prune_mode) {
            Ok(()) => None,
            Err(e) => match OpenError::from(e) {
                OpenError::Recoverable {
                    message,
                    cause: None,
                } => Some(message),
                other => panic!("{other:?}"),
            },
        };
        assert_eq!(refused(true, false).as_deref(), Some(PRUNED_DATADIR));
        assert_eq!(
            PRUNED_DATADIR,
            "You need to rebuild the database using -reindex to go back to unpruned mode.  This \
             will redownload the entire blockchain"
        );
        for (have_pruned, prune_mode) in [(true, true), (false, false), (false, true)] {
            assert_eq!(refused(have_pruned, prune_mode), None, "{have_pruned} {prune_mode}");
        }
    }

    /// Block files whose infos say files 0 to 2 hold heights 0-499, 500-999 and 1000-1499, file 3
    /// being the current one.
    fn held_files(dir: &Path) -> Arc<GuardedFiles<OsFs>> {
        use dashd_store::flatfile::{BlockFileInfo, BlockFiles, BlockFilesState};
        let info = |first: u32| BlockFileInfo {
            blocks: 500,
            size: 1 << 20,
            undo_size: 1 << 18,
            height_first: first,
            height_last: first + 499,
            ..BlockFileInfo::default()
        };
        let state = BlockFilesState {
            infos: vec![info(0), info(500), info(1000), info(1500)],
            last_file: 3,
        };
        let mut cfg = BlockFilesConfig::new(dir, [0xfc, 0xc1, 0xb7, 0xdc]);
        cfg.prune_mode = true;
        let files = BlockFiles::with_fs(Arc::new(OsFs::new()), cfg, state);
        Arc::new(GuardedFiles::new(files, GlobalFailStop::default()))
    }

    /// The flush's prune host per `-prune` value (Core: `init.cpp:1329-1349` at v24.0.3). Off is
    /// no host: it selects nothing and arms nothing. `-prune=1` is prune mode with no automatic
    /// selection: its armed check selects nothing, while a manual height prunes. A target prunes
    /// automatically at the network's prune-after height and `MinBlocksToKeep()`.
    #[test]
    fn the_prune_host_follows_prune() {
        let dir = tempfile::tempdir().unwrap();
        let files = held_files(dir.path());
        let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();

        let mut off = prune_host(Prune::Off, &regtest, &files);
        off.arm();
        assert!(!off.check_armed() && !off.check_due());
        assert!(!off.would_select(2000, 2000, false));
        assert_eq!(off.dry_run(2000, 2000, None, false), Default::default());
        assert_eq!(off.dry_run(2000, 2000, Some(1200), false), Default::default());

        let mut manual = prune_host(Prune::Manual, &regtest, &files);
        manual.arm();
        assert!(manual.check_due(), "prune mode arms the check");
        assert!(!manual.would_select(2000, 2000, false));
        let run = manual.dry_run(2000, 2000, None, false);
        assert!(run.files.is_empty() && run.target == 0, "{run:?}");
        assert_eq!(manual.dry_run(2000, 2000, Some(1200), false).files, [0, 1]);

        let policy = ChainPolicy::for_setup(&regtest, false);
        let keep = policy.min_blocks_to_keep;
        let after = u32::try_from(policy.prune_after_height).expect("a height");
        let below =
            |tip: u32| -> Vec<u32> { (0..3).filter(|f| f * 500 + 499 + keep <= tip).collect() };
        let target = prune_host(Prune::Target(1), &regtest, &files);
        let run = target.dry_run(2000, 2000, None, false);
        assert_eq!(run.files, below(2000));
        assert_eq!(
            (run.target, run.prune_after_height, run.min_blocks_to_keep),
            (1, policy.prune_after_height, keep)
        );
        assert!(target.dry_run(after, after, None, false).files.is_empty(), "at the prune-after");
        let tip = after + 500;
        let kept = below(tip);
        assert!(!kept.is_empty() && kept.len() < 3, "{kept:?}");
        assert_eq!(target.dry_run(tip, tip, None, false).files, kept, "MinBlocksToKeep() kept");

        let main = ChainParamsBuilder::new(Network::Main, Release::V24_0).build().unwrap();
        let policy = ChainPolicy::for_setup(&main, false);
        assert!(2000 < policy.prune_after_height);
        let run = prune_host(Prune::Target(1), &main, &files).dry_run(2000, 2000, None, false);
        assert!(run.files.is_empty());
        assert_eq!(
            (run.prune_after_height, run.min_blocks_to_keep),
            (policy.prune_after_height, policy.min_blocks_to_keep)
        );
    }

    /// `-fastprune` sets regtest's smaller prune-after height in the host, from the parameters it
    /// built, and leaves `MinBlocksToKeep()` (Core: v24.0.2 src/chainparams.cpp:884).
    #[test]
    fn the_prune_host_takes_fastprunes_prune_after_height() {
        let dir = tempfile::tempdir().unwrap();
        let files = held_files(dir.path());
        let build = |fast| {
            ChainParamsBuilder::new(Network::Regtest, Release::V24_0).fast_prune(fast).build()
        };
        let (slow, fast) = (build(false).unwrap(), build(true).unwrap());
        let want = ChainPolicy::new(Network::Regtest, true);
        assert!(want.prune_after_height < slow.policy.prune_after_height);
        let run = |p| prune_host(Prune::Target(1), p, &files).dry_run(2000, 2000, None, false);
        let (slow, fast) = (run(&slow), run(&fast));
        assert_eq!(
            (fast.prune_after_height, fast.min_blocks_to_keep),
            (want.prune_after_height, want.min_blocks_to_keep)
        );
        assert_eq!(slow.min_blocks_to_keep, fast.min_blocks_to_keep);
    }

    fn request(network: Network, argv: &[&str]) -> Result<Option<StorageProfile>, String> {
        let args = crate::init::test_args(argv);
        let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
        if network == Network::Devnet {
            builder = builder.arg(ChainOption::Devnet, "x");
        }
        let chain = builder.build().unwrap();
        storage_request(&args, &chain).unwrap()
    }

    /// `-storageprofile` on regtest: unset is `None`, the two names parse, anything else (a typo,
    /// an empty value, a number, a negation) is the invalid-value error.
    #[test]
    fn storage_request_parses() {
        assert_eq!(request(Network::Regtest, &[]), Ok(None));
        assert_eq!(
            request(Network::Regtest, &["-storageprofile=livecopy"]),
            Ok(Some(StorageProfile::LiveCopy))
        );
        assert_eq!(
            request(Network::Regtest, &["-storageprofile=production"]),
            Ok(Some(StorageProfile::Production))
        );
        for (arg, shown) in [
            ("-storageprofile=prod", "prod"),
            ("-storageprofile=", ""),
            ("-storageprofile=1", "1"),
            ("-nostorageprofile", "0"),
        ] {
            assert_eq!(
                request(Network::Regtest, &[arg]),
                Err(format!("Invalid -storageprofile value '{shown}' (livecopy or production).")),
                "{arg}"
            );
        }
    }

    /// Any value off regtest is refused with Core's "not supported on <id> chain." form.
    #[test]
    fn storage_request_refuses_off_regtest() {
        // Core's chain names, written out so a wrong `network_id` cannot agree with itself.
        for (network, id) in
            [(Network::Main, "main"), (Network::Testnet3, "test"), (Network::Devnet, "devnet")]
        {
            for arg in ["-storageprofile=livecopy", "-storageprofile=production"] {
                assert_eq!(
                    request(network, &[arg]),
                    Err(format!("storageprofile is not supported on {id} chain.")),
                    "{network:?} {arg}"
                );
            }
            assert_eq!(request(network, &[]), Ok(None), "{network:?}");
        }
    }

    /// The node's engine (behind the WAL-sync switch in test builds) keeps RocksDB's live-copy
    /// barrier and its verdict, and its idle wait; on the default profile, the plain barrier. The
    /// switch fails the barrier's WAL sync.
    #[test]
    fn the_node_engine_keeps_the_live_barrier() {
        use dashd_chainstate::caches::IndexArgs;

        let sizes = CacheSizes::calculate(
            dashd_chainstate::caches::DEFAULT_DB_CACHE,
            &IndexArgs::default(),
        );
        let open = |tuning: RocksTuning| {
            let dir = tempfile::tempdir().unwrap();
            let (inner, _) =
                tuning.open_chainstate(&dir.path().join("c"), &sizes, 1 << 20).unwrap();
            (dir, Engine::from(inner))
        };
        use dashd_store::KvBatch as _;

        let (_dir, live) = open(RocksTuning::for_regtest());
        // `quiesce` (§6.2): the idle wait returns at once on the profile, and flushes nothing.
        let mut b = live.batch();
        b.put(dashd_store::Cf::new(0), b"quiesce", b"no flush");
        live.write(b, dashd_store::Commit::Buffered).unwrap();
        let versions = live.rocks().super_versions().unwrap();
        let started = std::time::Instant::now();
        live.wait_idle_purged().unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
        assert_eq!(live.rocks().super_versions().unwrap(), versions, "no memtable flush");
        let mut ran = 0;
        let verdict = live.live_barrier(&mut || ran += 1).unwrap().expect("the live verdict");
        assert_eq!(verdict.cfs.len(), 11);
        assert_eq!(ran, 1);
        live.switch().wal_sync.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(live.live_barrier(&mut || ran += 1).is_err(), "the injected WAL sync failure");
        assert_eq!(ran, 1);

        let (_dir, plain) = open(RocksTuning::default());
        assert_eq!(plain.live_barrier(&mut || ran += 1).unwrap(), None);
        assert_eq!(ran, 2);
    }

    /// The replays' budget ([`CoinsBudget::node`], DEC-1005) is the one rdashd builds with
    /// RocksDB and the default `-dbbatchsize`, at every `-dbcache`, with `-txindex` on and off and
    /// at both default `-maxmempool`s (Core's 500 MB, and 5 MB under `-blocksonly`): the replays'
    /// figures are the node's.
    #[test]
    fn the_replays_coins_budget_is_the_node_s() {
        use dashd_chainstate::caches::IndexArgs;
        use dashd_chainstate::tuning::DEFAULT_DB_BATCH_SIZE;

        use crate::init::consts::DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB;

        let blocks_only = DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB as u64 * 1_000_000;
        for max_mempool in [blocks_only, MemPoolOptions::default().max_size_bytes as u64] {
            let setup = coins_setup(Arc::new(RocksTuning::default()), max_mempool);
            for txindex in [true, false] {
                let args = IndexArgs {
                    txindex,
                    ..IndexArgs::default()
                };
                for dbcache in [4, 5, 6, 7, 18, 80, 245, 246, 280, 281, 300, 610, 16_000] {
                    let sizes = CacheSizes::calculate(dbcache, &args);
                    let sub_batch = tuning::sub_batch(DEFAULT_DB_BATCH_SIZE, &sizes);
                    let node = coins_budget(sizes.coins, sub_batch, &setup);
                    let replay = CoinsBudget::node(&sizes, max_mempool);
                    assert_eq!(replay, node, "{dbcache} {txindex} {max_mempool}");
                }
            }
        }
    }

    /// A default node's coins budget is dashd's `nTotalSpace` with an empty mempool: the coins
    /// share of the default `-dbcache` plus the default `-maxmempool`, so the cache turns LARGE
    /// and CRITICAL at Core's sizes (BL-273). Core's arithmetic is written out here.
    // Core: validation.cpp:2945-2966, init.cpp:1990-2023
    #[test]
    fn a_default_node_s_coins_budget_is_core_s_total_space() {
        use dashd_chainstate::caches::{DEFAULT_DB_CACHE, IndexArgs};
        use dashd_chainstate::coins::CoinsCacheSizeState;

        let coins = CacheSizes::calculate(DEFAULT_DB_CACHE, &IndexArgs::default()).coins;
        let max_mempool = MemPoolOptions::default().max_size_bytes;
        assert_eq!(max_mempool, 500_000_000, "DEFAULT_MAX_MEMPOOL_SIZE_MB");
        let setup = coins_setup(Arc::new(tuning::MemoryTuning), max_mempool as u64);
        let budget = coins_budget(coins, 1 << 20, &setup);
        let core = |cache_size: i64, mempool_usage: i64| {
            let total = coins as i64 + (max_mempool - mempool_usage).max(0);
            let large = ((9 * total) / 10).max(total - 10 * 1024 * 1024);
            if cache_size > total {
                CoinsCacheSizeState::Critical
            } else if cache_size > large {
                CoinsCacheSizeState::Large
            } else {
                CoinsCacheSizeState::Ok
            }
        };
        for mempool_usage in [0, 100_000_000, 300_000_000, 400_000_000] {
            let total = budget.total(mempool_usage);
            assert_eq!(total as i64, coins as i64 + (max_mempool - mempool_usage as i64).max(0));
            let large = ((9 * total) / 10).max(total - 10 * 1024 * 1024);
            for size in [large - 1, large, large + 1, total - 1, total, total + 1] {
                let want = core(size as i64, mempool_usage as i64);
                assert_eq!(budget.size_state(size, mempool_usage), want, "{size} {mempool_usage}");
            }
        }
    }

    /// Another chain's datadir is a plain `InitError`; a false `LoadGenesisBlock` asks for a
    /// reindex, after its cause.
    #[test]
    fn load_failures_take_core_s_statuses() {
        for text in [WRONG_NETWORK_DATADIR, WRONG_DEVNET_DATADIR] {
            let open = OpenError::from(LoadFailure::Incompatible(text));
            assert!(matches!(&open, OpenError::Incompatible(m) if m == text), "{open:?}");
        }
        for cause in [None, Some("System error: disk full".to_owned())] {
            let open = OpenError::from(LoadFailure::Failure {
                cause: cause.clone(),
            });
            assert!(
                matches!(&open, OpenError::Recoverable { message, cause: c }
                    if message == "Error initializing block database" && *c == cause),
                "{open:?}"
            );
        }
        let open = OpenError::from(LoadFailure::LoadingBlockDb);
        assert!(
            matches!(&open, OpenError::Recoverable { message, cause: None }
                if message == "Error loading block database"),
            "{open:?}"
        );
        let open = OpenError::from(LoadFailure::Store {
            cause: "IO error: no space".to_owned(),
        });
        assert!(
            matches!(&open, OpenError::Recoverable { message, cause: Some(c) }
                if message == "Error opening block database" && c == "IO error: no space"),
            "{open:?}"
        );
        assert!(matches!(
            OpenError::from(LoadFailure::Interrupted),
            OpenError::Interrupted(m) if m.is_empty()
        ));
        let open = OpenError::from(LoadFailure::NotReady("refused".to_owned()));
        assert!(matches!(&open, OpenError::Incompatible(m) if m == "refused"), "{open:?}");
    }

    /// The chainstate's resets reach the meta store the node loads and stores (BL-425), with
    /// `ResetPlatformBan`'s rules: a masternode without an entry gets none, and an entry never
    /// banned (its `m_platform_ban_updated` 0) takes the reset's height. Neither is a fault.
    // Core: masternode/meta.cpp:187-195, masternode/meta.h:47, :73-84
    #[test]
    fn platform_ban_resets_reach_the_meta_store() {
        let metaman = Arc::new(MasternodeMetaMan::new());
        let mut bans = MetaPlatformBans(Arc::clone(&metaman));
        let (absent, mixer) = (ProTxHash::from([1; 32]), ProTxHash::from([2; 32]));
        // A refused reset is Core's `llmq` debug line and nothing else; an applied one logs none
        // (SP1c-1 r1 n-2).
        let refused = |protx: &ProTxHash, height: i32| {
            vec![(
                tracing::Level::DEBUG,
                format!(
                    "ProcessBlock -- MN {protx} is failed to Platform revived at height {height}"
                ),
            )]
        };
        let mut reset = |protx: &ProTxHash, height: i32| {
            let (r, lines) = crate::test_log::logged(|| bans.reset(protx, height));
            r.expect("Core only logs a refused reset");
            lines
        };
        assert_eq!(reset(&absent, 7), refused(&absent, 7));
        assert!(metaman.snapshot().infos.is_empty(), "no entry is made");
        metaman.allow_mixing(&mixer);
        assert_eq!(metaman.info(&mixer).platform_ban_updated, 0);
        assert_eq!(reset(&mixer, 7), [], "applied");
        let info = metaman.info(&mixer);
        assert!(!info.platform_ban);
        assert_eq!(info.platform_ban_updated, 7, "an existing entry takes the height");
        assert_eq!(reset(&mixer, 7), refused(&mixer, 7), "an unban at the same height");
        assert_eq!(reset(&mixer, 6), refused(&mixer, 6), "an older height");
        assert_eq!(metaman.info(&mixer).platform_ban_updated, 7);
    }

    /// The coins-salt seam's value (BL-723): a decimal `u64` seeds [`Salt::fixed`], an unset
    /// variable leaves the salt random, and any other value fails the start.
    #[cfg(feature = "test-hooks")]
    mod coins_salt {
        use std::env::VarError;

        use super::*;

        fn with_value(v: &str) -> Option<Salt> {
            fixed_salt(Ok(v.to_owned()))
        }

        #[test]
        fn a_decimal_value_seeds_the_salt() {
            assert_eq!(with_value("7"), Some(Salt::fixed(7)));
            assert_eq!(with_value("18"), Some(Salt::fixed(18)));
        }

        #[test]
        fn an_unset_variable_leaves_the_salt_random() {
            assert_eq!(fixed_salt(Err(VarError::NotPresent)), None);
        }

        #[test]
        #[should_panic(expected = "not a decimal u64")]
        fn a_word_fails() {
            with_value("x");
        }

        #[test]
        #[should_panic(expected = "not a decimal u64")]
        fn a_negative_value_fails() {
            with_value("-1");
        }

        #[test]
        #[should_panic(expected = "not a decimal u64")]
        fn an_empty_value_fails() {
            with_value("");
        }

        #[cfg(unix)]
        #[test]
        #[should_panic(expected = "not a decimal u64")]
        fn a_value_that_is_not_unicode_fails() {
            use std::os::unix::ffi::OsStringExt as _;
            fixed_salt(Err(VarError::NotUnicode(std::ffi::OsString::from_vec(vec![b'7', 0xff]))));
        }
    }

    /// O15-4 §3.6: the environment's height plant reaches its own site with the selected height,
    /// and only that site: `RejectConnectAtHeight(h)` the connector, `RejectAcceptAtHeight(h)` V;
    /// the guard neither. A height plant without its height, a height without one, and a height
    /// that is no `u32` refuse the start.
    #[cfg(feature = "planted-bugs")]
    #[test]
    fn each_height_plant_reaches_its_own_site_with_its_height() {
        use dashd_chainstate::Planted;
        use dashd_chainstate::store::{
            CHAINSTATE_SCHEMA, GlobalFailStop, GuardedEngine, RecordingSink,
        };
        use dashd_store::MemoryEngine;

        let parse = |name: Option<&str>, height: Option<&str>| {
            st3b_plant_from(name.map(str::to_owned), height.map(str::to_owned))
        };
        let refused = |name, height| matches!(parse(name, height), Err(OpenError::Incompatible(_)));
        let connect = parse(Some("RejectConnectAtHeight"), Some("251")).unwrap();
        let accept = parse(Some("RejectAcceptAtHeight"), Some("252")).unwrap();
        assert_eq!(connect, Some(Planted::RejectConnectAtHeight(251)));
        assert_eq!(accept, Some(Planted::RejectAcceptAtHeight(252)));
        assert!(refused(Some("RejectConnectAtHeight"), None));
        assert!(refused(Some("RejectAcceptAtHeight"), None));
        assert!(refused(Some("T1"), Some("5")));
        assert!(refused(None, Some("5")));
        assert!(refused(Some("RejectAcceptAtHeight"), Some("-1")));
        assert!(refused(Some("NoSuchBug"), None));
        assert_eq!(parse(Some("T1"), None).unwrap(), Some(Planted::T1));
        assert_eq!(parse(None, None).unwrap(), None);

        let sites = |plant: Option<Planted>| {
            let mut guard = GuardedEngine::new(
                MemoryEngine::new(&CHAINSTATE_SCHEMA),
                GlobalFailStop::new(),
                Arc::new(RecordingSink::default()),
            );
            if let Some(bug) = plant {
                guard.plant(bug);
            }
            (guard.planted(), connector_plant(height_plant(plant)), v_plant(plant))
        };
        assert_eq!(sites(connect), (None, Some(Planted::RejectConnectAtHeight(251)), None));
        assert_eq!(sites(accept), (None, None, Some(Planted::RejectAcceptAtHeight(252))));
        assert_eq!(sites(Some(Planted::T1)), (Some(Planted::T1), None, None), "a guard bug");
    }

    /// With the seam unset, in every build, each attach draws its own salt.
    #[test]
    fn each_attach_draws_its_own_coins_salt() {
        let obs = dashd_chainstate::flush::NullObserver;
        assert_ne!(
            coins_salt(&obs),
            coins_salt(&obs),
            "RDASHD_TEST_COINS_SALT set in the test env?"
        );
    }

    /// `-reindex` under `-prune` (Core's `CleanupBlockRevFiles`): Core's line, then every
    /// `rev?????.dat` goes and every `blk?????.dat` that is not in the run from `blk00000.dat`,
    /// its five bytes read with `atoi` in byte order. A directory, a longer name and another
    /// prefix stay.
    // Core: v24.0.2 src/node/blockstorage.cpp:460-500
    #[test]
    fn cleanup_block_rev_files_keeps_the_blk_run_from_0_and_no_rev_file() {
        let dir = tempfile::tempdir().unwrap();
        let blocks = dir.path();
        let kept =
            ["blk00000.dat", "blk00001.dat", "blk00002.dat.bak", "xyz00003.dat", "BLK00004.dat"];
        let gone = [
            "blk 0002.dat",
            "blk00003.dat",
            "blk00004.dat",
            "blk0000a.dat",
            "rev00000.dat",
            "rev00001.dat",
            "revabcde.dat",
        ];
        for name in kept.iter().chain(&gone) {
            std::fs::write(blocks.join(name), [0]).unwrap();
        }
        std::fs::create_dir(blocks.join("blk00002.dat")).unwrap();
        let (logger, lines) = crate::init::test_logger();
        cleanup_block_rev_files(&OsFs::default(), blocks, &logger).unwrap();
        assert_eq!(
            *lines.lock().unwrap(),
            ["Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n"]
        );
        let left: std::collections::BTreeSet<String> = std::fs::read_dir(blocks)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        let want: std::collections::BTreeSet<String> =
            kept.iter().chain(&["blk00002.dat"]).map(|n| (*n).to_owned()).collect();
        assert_eq!(left, want);
    }

    /// The cleanup's failure carries libstdc++'s `filesystem_error::what()`, its strerror text
    /// without Rust's " (os error N)".
    #[test]
    fn cleanup_block_rev_files_fails_with_libstdcxx_text() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("blocks");
        let (logger, _) = crate::init::test_logger();
        let err = cleanup_block_rev_files(&OsFs::default(), &missing, &logger).unwrap_err();
        let OpenError::Recoverable {
            message,
            cause: Some(cause),
        } = err
        else {
            panic!("{err:?}");
        };
        assert_eq!(message, OPEN_BLOCK_DB_FAILED);
        let why = if cfg!(windows) {
            "The system cannot find the path specified."
        } else {
            "No such file or directory"
        };
        let want = format!(
            "filesystem error: directory iterator cannot open directory: {why} [{}]",
            missing.display()
        );
        assert_eq!(cause, want);
    }
}
