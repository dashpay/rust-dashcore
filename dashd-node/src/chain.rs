//! CH1-node's V in the node: step 7 loads its chain and starts it with its signals thread,
//! step 11 sends startup's `ActivateBestChain` and waits for genesis, and `Shutdown` stops V
//! after the `loadblk` thread and the signals thread after the chainstate flush.
//!
//! **Startup contract (CH1-node N4, D38, D64).** After DEC-196 (2) V holds every command but
//! startup's own (the coins' attach, `VerifyLoaded`, `SetLoading`, the block import's and
//! control) until the first `ActivateBestChain` completes: startup's, the one a reindex sends
//! once its scan has genesis (OD-CH5-60), or one a `-loadblock` file's genesis record sends. The
//! driver sends startup's ABC, or the import before it, without waiting on any other command.
//! `VerifyLoaded`, Core's `VerifyLoadedChainstate` (the VerifyDB point and its reset), goes
//! before the ABC, as in Core's init. Until the first ABC completes the bounded lane applies no
//! backpressure. On a fresh index V holds nothing, so step 7 waits on V there
//! ([`Chain::start`], a devnet's genesis block).
//!
//! The chain persists through the node's stores (2b-2): `AcceptBlock` writes blocks into blk
//! files ([`NodeBlockFiles`](dashd_chainstate::store::NodeBlockFiles)), and V's flush syncs
//! them and writes the block index into the chainstate's `block_index`. The next start reads
//! the index back ([`index_records`]), recovers the coins and loads the chain tip at theirs.
//! The shutdown flushes run on the state V hands back as it stops ([`VExit`], BL-271), and a
//! devnet restarts on its stored chain as any network does (2b-D8). Blocks arrive through RPC's
//! `submitblock` (DEC-279) until P2P's (S6a).

use std::io::Read;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use dash_chain::{
    ChainConfig, FailStop, HeaderChain, LoadError, Services, SporkView, StoreError, Work,
};
use dash_clock::Clock;
use dash_consensus::{Block, BlockId, BlsCtx};
use dash_kv::ErrorKind;
use dash_params::ChainSetup;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{
    self, AbortSink, AttachCoins, BlockAtPos, BlockConnector, BlockFiles, BlockStatusWriter,
    Blocking, ChainCommand, ChainHandle, ConnectCx, ConnectOutcome, CoreChecks, DisconnectResult,
    EhfRows, EvoReads, Fatal, FlushStateMode, GuardScope, LoadFailure, NoFlush, NoInstantSend,
    NodeBlockIndex, NodeJoinHandle, NullConnector, NullMempool, ProposalChecks, ReadAheadSetup,
    ScratchParent, ScratchView, ShutdownFlag, SignalsThread, StartError, StoredRecord,
    UiNotifications, VContext, VExit, VParts, ValidationInterface, ValidationSignals,
    VerifyLoadError, VerifyLoadOptions, ViewTarget, WaitError,
};
use dashd_chainstate::llmq::facade::MembersFacade;

use crate::host;
use crate::locks::CoinbaseWorker;
use import::{ReindexFile, UnknownParents, continue_after, load_external_file};

/// Core's step-11 wait for genesis checks `ShutdownRequested()` this often.
// Core: init.cpp:2563-2571
const GENESIS_WAIT: Duration = Duration::from_millis(500);

/// The header chain's fail-stop latch (D5): a read failure is Core's coins-error callback
/// (`read_failed`, which aborts the process). Nothing reads headers back until N7.
struct ReadFailStop {
    abort: Arc<dyn AbortSink>,
    tripped: AtomicBool,
}

impl FailStop for ReadFailStop {
    fn read_failed(&self, what: &str) {
        self.tripped.store(true, Ordering::SeqCst);
        self.abort.read_failed(what);
    }

    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }
}

/// The node's side of V's parts.
pub struct NodeSeams {
    pub clock: Arc<dyn Clock>,
    /// The node's spork manager (SP0).
    pub sporks: Arc<dyn SporkView>,
    /// The node's [`NodeAbort`](crate::abort::NodeAbort): V's `AbortNode` and the chain's
    /// read-failure sink.
    pub abort: Arc<dyn AbortSink>,
    /// Hears V's `uiInterface` notifications (`-blocknotify`).
    pub ui: Arc<dyn UiNotifications>,
    /// The node's `ShutdownState` (CH1-node D52): V polls it in the index load, ABC and
    /// InvalidateBlock, and sets it for `-stopatheight` and a listener's panic.
    pub shutdown: Arc<dyn ShutdownFlag>,
    /// `-stopatheight` (0: never).
    // Core: validation.cpp:3758
    pub stop_at_height: i64,
    /// `ConnectTip`'s read-ahead (CH4-4).
    pub read_ahead: ReadAheadSetup,
    /// `-checkblockindex` resolved against the network's default (BL-525): V's `CheckBlockIndex`
    /// and the chain's header subset of it both follow it.
    // Core: node/chainstatemanager_args.cpp:22, validation.cpp:6774
    pub check_block_index: bool,
    /// `-minimumchainwork`; `None` is the network's.
    // Core: node/chainstatemanager_args.cpp, validation.cpp:6821 at v24.0.7
    pub min_chain_work: Option<Work>,
    /// `-checkpoints`: whether a header below the last checkpoint in the index may fork.
    // Core: node/chainstatemanager_args.cpp, validation.cpp:4524 at v24.0.7
    pub checkpoints_enabled: bool,
    /// `IsInitialBlockDownload`'s tip age in seconds: Core's `-maxtipage`, any int64.
    // Core: validation.cpp:1998
    pub max_tip_age: i64,
}

/// V's parts from the block index `records` ([`index_records`]): Core's `LoadChainstate` up to
/// the coins. A store with records gets [`chain::open_block_index`]: SB4's record load on a pool
/// of [`LOAD_THREADS`], Core's load rules, the blk-file check (BL-127), the startup scan of the
/// files a prune left, the datadir checks and the `-prune` state check, then `LoadGenesisBlock`.
/// `have_pruned` is the stored `pruned_files` flag, which V starts with, and `prune_mode` Core's
/// `fPruneMode` (`-prune` above 0). An empty one gets that call's empty-index
/// steps, step for step: the node's shutdown flag polled, `LoadBlockIndexDB`'s line, the scan
/// and the `-prune` state check, then `LoadGenesisBlock`, with no pool
/// built and SB4's loaded-index path never entered, so a genesis start faults in none of its
/// pages (PF0 node-startup-genesis, ND1-D5, 2b-D7). The devnet step is V's first act
/// ([`Chain::start`]). Under the `-reindex` argument `LoadBlockIndexDB` is skipped: no
/// blk-file line and no scan. "Initializing databases..." is logged at Core's `needs_init`, the
/// argument or an index still empty after `LoadBlockIndexDB`. Under either flag (Core's
/// `fReindex`, [`Reindex::any`]) an empty index skips `LoadGenesisBlock` and V starts with no
/// entry ([`chain::empty_block_index`], `node/chainstate.cpp:210`) and `fReindex` set
/// ([`VParts::reindex`]). `-checkblockindex` is `node`'s.
///
/// # Errors
///
/// Core's init errors, never `AbortNode`: a [`LoadFailure`] from the load, and
/// [`LoadFailure::Failure`] for checks that cannot be built, and [`LoadFailure::Store`] for a
/// pool that cannot.
// Core: node/chainstate.cpp:177-212, node/blockstorage.cpp:378, validation.cpp:5337-5394
pub fn open_parts(
    params: Arc<ChainSetup>,
    node: NodeSeams,
    records: impl Iterator<Item = StoredRecord>,
    mut files: Box<dyn BlockFiles>,
    have_pruned: bool,
    prune_mode: bool,
    reindex: Reindex,
) -> Result<VParts, LoadFailure> {
    let svc = Services {
        clock: Arc::clone(&node.clock),
        sporks: Arc::clone(&node.sporks),
        fail: Arc::new(ReadFailStop {
            abort: Arc::clone(&node.abort),
            tripped: AtomicBool::new(false),
        }),
    };
    let failure = |e: String| LoadFailure::Failure {
        cause: Some(e),
    };
    // :177, before the first record is read.
    if node.shutdown.shutdown_requested() {
        return Err(LoadFailure::Interrupted);
    }
    let cfg = ChainConfig {
        consistency_checks: node.check_block_index,
        min_chain_work: node.min_chain_work,
        checkpoints_enabled: node.checkpoints_enabled,
        max_tip_age: node.max_tip_age,
        ..ChainConfig::node(&params)
    };
    let mut records = records.peekable();
    let (chain, idx) = if records.peek().is_none() {
        // No entry, no block file to check.
        if !reindex.argument {
            tracing::info!("Checking all blk files are present...");
            chain::scan_already_pruned_files(files.as_mut(), have_pruned)?;
        }
        tracing::info!("Initializing databases...");
        chain::check_prune_state(have_pruned, prune_mode)?;
        if reindex.any() {
            chain::empty_block_index(Arc::clone(&params), cfg, svc)?
        } else {
            chain::load_genesis_block(Arc::clone(&params), cfg, svc, files.as_mut())
                .map_err(|fatal| failure(fatal.0))?
        }
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(LOAD_THREADS)
            .thread_name(|i| format!("dashd-index.{i}"))
            .build()
            .map_err(|e| LoadFailure::Store {
                cause: e.to_string(),
            })?;
        let found = chain::LoadedIndex::Stored {
            cfg,
            svc,
            records: Box::new(records),
            pool: &pool,
        };
        let shutdown = &*node.shutdown;
        chain::open_block_index_in(
            Arc::clone(&params),
            found,
            files.as_mut(),
            shutdown,
            have_pruned,
            prune_mode,
            reindex.any(),
        )?
    };
    let mut parts = parts(params, chain, idx, files, node).map_err(|fatal| failure(fatal.0))?;
    parts.reindex = reindex.any();
    parts.have_pruned = have_pruned;
    Ok(parts)
}

/// Core's `fReindex` as the block index loads: the `-reindex` argument, which `LoadBlockIndex`
/// tests on entry, and the stored flag `LoadBlockIndexDB` ORs in.
// Core: validation.cpp:5337-5338, node/blockstorage.cpp:401-404 at v24.0.0
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reindex {
    pub argument: bool,
    pub stored: bool,
}

impl Reindex {
    /// `fReindex` after `LoadBlockIndexDB`.
    pub fn any(self) -> bool {
        self.argument || self.stored
    }
}

/// The threads SB4's record load decodes a stored index on (2b-D22). Core's
/// `LoadBlockIndexGuts` reads on init's thread; the pool is built for a stored index only and
/// dropped when its load returns, its workers exiting after. One that cannot be built is an
/// exception in Core's terms: "Error opening block database" with its cause.
pub const LOAD_THREADS: usize = 4;

/// A stored block index's records ([`Opened::block_index`]'s rows) in key order, as SB4's load
/// reads them ([`chain::LoadedIndex::Stored`]). A value is SB4's to decode. A key that is not a
/// block hash, or a read the engine reports as corrupt, is a corrupt index: `LoadBlockIndexGuts`'
/// false, "Error loading block database". Any other read error is the store's: "Error opening
/// block database", as [`chain::open_block_index`] maps them. A raw engine's scan fails only with
/// an engine error: `Codec` is a typed table's decode and `UnknownDatabase` the schema check at
/// open, so neither reaches here, and either would read as the store's. Core ends its scan at a
/// key outside its prefix or too short for a hash (`txdb.cpp:338-339`; the entry's hash comes
/// from its value, :313), because its keys share `blocks/index` with other records. This column
/// family holds index records only, so such a key can only be damage, and it fails the load
/// rather than hiding the records after it. Core never checks its iterator's status, so a failed
/// read ends its index early; here it fails the load (2b-D14). The rows come uncached, as Core's
/// (2b-D19).
///
/// [`Opened::block_index`]: dashd_chainstate::recovery::Opened::block_index
// Core: txdb.cpp:300-344 (LoadBlockIndexGuts)
pub fn index_records(
    rows: impl Iterator<Item = dash_kv::Result<(Vec<u8>, Vec<u8>)>>,
) -> impl Iterator<Item = StoredRecord> {
    rows.map(|read| {
        let (key, value) = read.map_err(|e| {
            LoadError::Read(match e.kind() {
                Some(ErrorKind::Corruption) => StoreError::Corrupt(e.to_string()),
                _ => StoreError::Io(e.to_string()),
            })
        })?;
        let hash = <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
            LoadError::Read(StoreError::Corrupt(format!(
                "a block_index key of {} bytes, not a block hash",
                key.len()
            )))
        })?;
        Ok((BlockHash::from(hash), value))
    })
}

/// [`NullConnector`] publishing `.0` as its committed scheme. The node's connector until the
/// coins attach is `SchemeConnector(BlsCtx::LEGACY)`, Core's initial flag, where the generic
/// fallback is SB4's `bls_ctx_for_block(tip + 1)` (RP1a D68): every view V publishes before the
/// attach carries it, and the attach publishes the evo hooks' committed scheme.
// Core: bls/bls.cpp:18
#[derive(Clone, Copy, Debug)]
pub struct SchemeConnector(pub BlsCtx);

impl BlockConnector for SchemeConnector {
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.connect_block(cx, v, target, block, checked, id, st)
    }

    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        NullConnector.disconnect_block(cx, v, target, block, id)
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        NullConnector.test_block_validity(cx, v, checks, block, prev, check_pow, check_merkle)
    }

    fn published_bls(&self) -> Option<BlsCtx> {
        Some(self.0)
    }

    fn evo_reads(&self) -> &dyn EvoReads {
        // `NullConnector` is a unit struct: a `'static` promotion borrows nothing of `self`.
        const NULL: &NullConnector = &NullConnector;
        NULL.evo_reads()
    }

    fn ehf_rows(&self) -> Option<Arc<dyn EhfRows>> {
        NullConnector.ehf_rows()
    }

    fn verify_scratch(
        &mut self,
        parent: ScratchParent,
    ) -> Result<Option<Box<dyn ScratchView>>, Fatal> {
        NullConnector.verify_scratch(parent)
    }

    fn take_scratch_refusal(&mut self) -> Option<String> {
        NullConnector.take_scratch_refusal()
    }

    fn take_undo_fault(&mut self) -> Option<Fatal> {
        NullConnector.take_undo_fault()
    }
}

/// V's parts on a loaded `chain` and its tables, with the initial seams: Core's checks, the
/// startup [`SchemeConnector`], no mempool, no flush and no InstantSend. The coins' attach replaces the
/// connector and the flush ([`Chain::attach_coins`]).
pub fn parts(
    params: Arc<ChainSetup>,
    chain: HeaderChain,
    idx: NodeBlockIndex,
    files: Box<dyn BlockFiles>,
    node: NodeSeams,
) -> Result<VParts, Fatal> {
    // One `-checkblockindex` for V and the chain's header subset of it (BL-525).
    debug_assert_eq!(chain.config().consistency_checks, node.check_block_index);
    Ok(VParts {
        checks: Box::new(CoreChecks::new(Arc::clone(&params))?),
        check_block_index: node.check_block_index,
        // A new chain's; [`open_parts`] gives V the stored flag.
        have_pruned: false,
        // The readiness guard's scope from the network (CH3 §2.17).
        guard: GuardScope::of(&params),
        params,
        chain,
        idx,
        files,
        read_ahead: node.read_ahead,
        connector: Box::new(SchemeConnector(BlsCtx::LEGACY)),
        facade: None,
        mempool: Box::new(NullMempool),
        flush: Box::new(NoFlush),
        is: Box::new(NoInstantSend),
        ui: node.ui,
        abort: node.abort,
        shutdown: node.shutdown,
        signals: ValidationSignals::default(),
        clock: node.clock,
        stop_at_height: node.stop_at_height,
        reindex: false,
    })
}

/// `SetLoading` for `fImporting` alone.
fn importing(on: bool) -> ChainCommand {
    ChainCommand::SetLoading {
        importing: Some(on),
        reindex: None,
    }
}

/// What `loadblk` sends V once `ThreadImport`'s ABC has replied.
trait LoadblkV {
    fn send(&self, cmd: ChainCommand);
    fn initialize_current_block_tip(&self);
    fn force_flush(&self);
}

impl LoadblkV for ChainHandle {
    fn send(&self, cmd: ChainCommand) {
        let _ = ChainHandle::send(self, cmd);
    }

    fn initialize_current_block_tip(&self) {
        let _ = ChainHandle::initialize_current_block_tip(self).recv();
    }

    fn force_flush(&self) {
        let _ = self.flush(FlushStateMode::Always).recv();
    }
}

/// The active masternode's startup `Init`, which `loadblk` runs before the deferred
/// `InitializeCurrentBlockTip` broadcast.
// Core: init.cpp:2538-2547 at v24.0.0
pub trait MnStartup: Send {
    /// `nodeman->Init(ActiveTip())`. After it, the masternode's own listener hears the
    /// broadcast.
    fn init(&self);
}

/// `loadblk`'s tail in Core's order (CH7-notes D62): `fImporting` cleared as `CImportingNow`
/// ends, `LoadMempool` (`load_mempool`, only when `ThreadImport` did not return early), then
/// `InitializeCurrentBlockTip`, whose `ibd` V reads as it
/// serves it, so a tip the import made recent is out of IBD. On a masternode (`mn`), that first
/// call is Core's `CDSNotificationInterface`-only kick: the masternode's listener ignores it until
/// `Init` has run. `Init` follows (the evodb repair Core runs before it is EV2b's), then the full
/// broadcast.
///
/// After a reindex (`rebuilt`) V flushes the rebuilt chainstate before the thread ends, so a kill
/// from then on loses no block of the import (dash#8103).
// Core: node/blockstorage.cpp:960-961, init.cpp:2452-2473, :2538-2547 at v24.0.0;
// init.cpp:2455, :2480-2495 at v24.0.7
fn after_import(
    v: &dyn LoadblkV,
    mn: Option<&dyn MnStartup>,
    load_mempool: Option<Box<dyn FnOnce() + Send>>,
    rebuilt: bool,
    after_mn_init: AfterMnInit,
) {
    v.send(importing(false));
    if let Some(load_mempool) = load_mempool {
        load_mempool();
    }
    if let Some(mn) = mn {
        v.initialize_current_block_tip();
        if rebuilt {
            v.force_flush();
        }
        mn.init();
    }
    run_after_mn_init(after_mn_init);
    v.initialize_current_block_tip();
    if rebuilt && mn.is_none() {
        v.force_flush();
    }
}

/// [`ImportHooks::after_mn_init`] as `loadblk` carries it; nothing in a build without hooks.
#[cfg(any(test, feature = "test-hooks"))]
type AfterMnInit = Option<Box<dyn FnOnce() + Send>>;
#[cfg(not(any(test, feature = "test-hooks")))]
type AfterMnInit = ();

#[cfg(any(test, feature = "test-hooks"))]
fn run_after_mn_init(hook: AfterMnInit) {
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(any(test, feature = "test-hooks")))]
fn run_after_mn_init((): AfterMnInit) {}

/// What [`Chain::import`]'s post-ABC slot answers: `Stop` skips `LoadMempool` and
/// [`ImportHooks::on_import_done`], as `-stopafterblockimport` does; `Continue` goes on to them.
// Core: node/blockstorage.cpp:952-964 at v24.0.3
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterAbc {
    Continue,
    Stop,
}

/// What step 11's `loadblk` thread calls besides V (CH6a's entry point among them).
#[derive(Default)]
pub struct ImportHooks {
    /// The open wiped the chainstate alone (`-reindex-chainstate`, or its interrupted wipe
    /// resumed): the import rebuilds it as a reindex's does, so the thread flushes it at its end.
    // Core: init.cpp:2455 at v24.0.7 (`skip_evodb_repair_on_reindex`)
    pub rebuilds_chainstate: bool,
    /// Called once a reindex is finished: its scan completed, its clear written and "Reindexing
    /// finished" logged, whether `-reindex` or the stored flag started it. Never after an early
    /// return, nor when V did not write the clear (it failed, or V had stopped).
    pub on_reindex_finished: Option<Box<dyn FnOnce() + Send>>,
    /// Called at the import's end once startup's ABC has succeeded, unless the post-ABC slot
    /// answers [`AfterAbc::Stop`] (`-stopafterblockimport`): where Core's `ThreadImport` sets
    /// `g_indexes_ready_to_sync`, after `LoadMempool`.
    pub on_import_done: Option<Box<dyn FnOnce() + Send>>,
    /// Called after the reindex's scan, before its clear: `node::arm_after_scan`'s
    /// `RDASHD_TEST_HOOK=abort-after-scan` and `shutdown-after-scan`, and the kill test's hold.
    #[cfg(any(test, feature = "test-hooks"))]
    pub after_scan: Option<Box<dyn FnOnce() + Send>>,
    /// Called as [`Chain::stop`] starts, before its join; kept by the chain, not the thread
    /// (`RDASHD_TEST_HOOK=shutdown-after-scan`'s barrier).
    #[cfg(feature = "test-hooks")]
    pub on_stop: Option<Box<dyn FnOnce() + Send>>,
    /// `Chainstate::LoadMempool`: called after `fImporting` clears when `ThreadImport` ran to
    /// its end, never after one of its early returns (a scan or `-loadblock` file ended by a
    /// shutdown, a failed startup ABC, the post-ABC slot's [`AfterAbc::Stop`] for
    /// `-stopafterblockimport`).
    // Core: node/blockstorage.cpp:917-920, :936-939, :952-955, :958-962, :964 at v24.0.0
    pub load_mempool: Option<Box<dyn FnOnce() + Send>>,
    /// Runs on `loadblk` right after the masternode's startup `Init`, or at the same point when
    /// the node is not a masternode, and before the full tip broadcast.
    #[cfg(any(test, feature = "test-hooks"))]
    pub after_mn_init: Option<Box<dyn FnOnce() + Send>>,
}

/// What a reindex's `loadblk` thread scans: the blk files, the chain's message start and
/// genesis, the out-of-order children's reads and the node's shutdown flag. Every start passes
/// one to [`Chain::import`]; a reindex reads its blk files, `-loadblock` its paths.
pub struct ReindexScan {
    pub params: Arc<ChainSetup>,
    pub files: Box<dyn BlkFiles>,
    /// `ReadBlockFromDisk(pos)`: [`NodeBlockFiles::block_at_pos`](dashd_chainstate::store::NodeBlockFiles::block_at_pos).
    pub read: Arc<dyn BlockAtPos>,
    pub shutdown: Arc<dyn ShutdownFlag>,
    /// `-loadblock`'s values in argument order, each a path as given (`vImportFiles`).
    // Core: init.cpp:2443-2446 at v24.0.0
    pub loadblock: Vec<PathBuf>,
    /// `IsPruneMode()`: the `-loadblock` files activate each block they process.
    pub prune_mode: bool,
}

/// The reindex's `blk?????.dat` files by number, and the `-loadblock` paths' opener.
pub trait BlkFiles: Send {
    fn open(&self, file: u32) -> BlkOpen;

    /// `fsbridge::fopen(path, "rb")` for a `-loadblock` path: no exists check and no line of its
    /// own.
    // Core: node/blockstorage.cpp:932 at v24.0.0
    fn open_external(&self, path: &Path) -> Option<Box<dyn Read + Send>> {
        std::fs::File::open(path).ok().map(|f| Box::new(f) as _)
    }
}

/// [`BlkFiles::open`]'s answer.
pub enum BlkOpen {
    /// The file does not exist.
    Missing,
    /// The file exists but did not open; its line is logged.
    Failed,
    Open(Box<dyn Read + Send>),
}

/// The node's blocks directory. A file is opened as Core's `fs::exists` and `fopen("rb")` open
/// it, whatever its type. An existence check that fails other than with not-found is an open
/// failure, where Core's `fs::exists` throws.
// Core: node/blockstorage.cpp:908-914, flatfile.cpp:41-46 at v24.0.0
pub struct BlocksDir(pub PathBuf);

impl BlkFiles for BlocksDir {
    fn open(&self, file: u32) -> BlkOpen {
        let path = self.0.join(format!("blk{file:05}.dat"));
        let opened = match path.try_exists() {
            Ok(false) => return BlkOpen::Missing,
            Ok(true) => std::fs::File::open(&path),
            Err(e) => Err(e),
        };
        match opened {
            Ok(f) => BlkOpen::Open(Box::new(f)),
            Err(_) => {
                tracing::info!("Unable to open file {}", path.display());
                BlkOpen::Failed
            }
        }
    }
}

/// `ThreadImport`'s loop over the blk files from `blk00000.dat`, to the first that is missing
/// or does not open, with one map of out-of-order children across them. A file that ends on a
/// shutdown, or with V gone, returns early.
// Core: node/blockstorage.cpp:901-922 at v24.0.0
fn scan_blk_files(v: &ChainHandle, scan: &ReindexScan) -> ControlFlow<()> {
    let mut unknown = UnknownParents::default();
    for file in 0u32.. {
        let src = match scan.files.open(file) {
            BlkOpen::Missing | BlkOpen::Failed => break,
            BlkOpen::Open(src) => src,
        };
        tracing::info!("Reindexing block file blk{file:05}.dat...");
        let end = load_external_file(
            v,
            &scan.params,
            src,
            Some(ReindexFile {
                file: file as i32,
                unknown: &mut unknown,
                read: &*scan.read,
            }),
            false,
            &*scan.shutdown,
        );
        if !continue_after(end, &*scan.shutdown) {
            return ControlFlow::Break(());
        }
    }
    ControlFlow::Continue(())
}

/// `ThreadImport`'s reindex: the scan of the blk files, then the clear (`FinishReindex`) and the
/// genesis retry. The scan's check points return early, and so does a clear answered `Err`, the
/// clear's own job failing: Core's `WriteReindexing(false)` throws there and `ThreadImport`,
/// which has no catch, ends the process (AD-CH5-3). A clear V drops (V stopped on an earlier
/// `AbortNode`, where Core's write would succeed) and the retry, whatever V answers, go on to
/// startup's ABC (CH3b D241).
// Core: node/blockstorage.cpp:900-928; txdb.cpp:188-193; dbwrapper.cpp:200-208, :261-268 at
// v24.0.0
fn reindex_import(v: &ChainHandle, scan: &ReindexScan, hooks: ImportHooks) -> ControlFlow<()> {
    scan_blk_files(v, scan)?;
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(after_scan) = hooks.after_scan {
        after_scan();
    }
    match v.finish_reindex().recv() {
        Ok(Ok(())) => {
            tracing::info!("Reindexing finished");
            if let Some(finished) = hooks.on_reindex_finished {
                finished();
            }
        }
        Ok(Err(_)) => return ControlFlow::Break(()),
        Err(_) => {}
    }
    let _ = v.load_genesis_block().recv();
    ControlFlow::Continue(())
}

/// `ThreadImport`'s `-loadblock` loop: each path in argument order, opened as `fopen("rb")`; an
/// opened file is logged, imported with no positions and no map, then checked; a path that does
/// not open is logged and skipped with no check.
// Core: node/blockstorage.cpp:930-943 at v24.0.0
fn load_block_files(v: &ChainHandle, scan: &ReindexScan) -> ControlFlow<()> {
    for path in &scan.loadblock {
        match scan.files.open_external(path) {
            Some(src) => {
                tracing::info!("Importing blocks file {}...", path.display());
                let end = load_external_file(
                    v,
                    &scan.params,
                    src,
                    None,
                    scan.prune_mode,
                    &*scan.shutdown,
                );
                if !continue_after(end, &*scan.shutdown) {
                    return ControlFlow::Break(());
                }
            }
            None => tracing::info!("Warning: Could not open blocks file {}", path.display()),
        }
    }
    ControlFlow::Continue(())
}

/// V, its signals thread and step 11's `loadblk` thread.
pub struct Chain {
    v: ChainHandle,
    join: Option<NodeJoinHandle<VExit>>,
    signals: Option<SignalsThread>,
    /// The node's signals: the queue the signals thread runs (drained before the flush), and
    /// the listeners V calls, `submitblock`'s catcher among them.
    queue: ValidationSignals,
    import: Option<JoinHandle<()>>,
    /// What the `loadblk` thread calls ([`set_import_hooks`](Self::set_import_hooks)).
    hooks: ImportHooks,
    /// V took [`attach_coins`](Self::attach_coins).
    attached: bool,
    /// The members facade V took with the coins, if any: its mineable pool's leaf lock is read
    /// without V (Core's `minableCommitmentsCs`), by the `qfcommit` handler (QF1).
    facade: Option<Arc<MembersFacade>>,
    /// The active masternode's startup `Init`, on a masternode
    /// ([`set_masternode_startup`](Self::set_masternode_startup)).
    mn_startup: Option<Box<dyn MnStartup>>,
    /// The node's `AbortNode`, which the `loadblk` thread raises too.
    abort: Arc<dyn AbortSink>,
    /// The coinbase route's `cl-cb` worker and the P2P listener that posts to it, from step 7c
    /// with the masternode services ([`drain_coinbase_jobs`](Self::drain_coinbase_jobs)).
    coinbase: Mutex<Option<(CoinbaseWorker, Weak<dyn ValidationInterface>)>>,
    /// The ChainLock handler's test gate (LK1a F's gated shutdown tests).
    #[cfg(test)]
    cl_gate: crate::locks::ClGate,
    /// Runs as [`drain_coinbase_jobs`](Self::drain_coinbase_jobs) starts (LK1a F's tests).
    #[cfg(test)]
    drain_hook: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// The commands [`attach_coins`](Self::attach_coins) and
    /// [`verify_loaded`](Self::verify_loaded) sent V and awaited (debug builds).
    #[cfg(debug_assertions)]
    awaited: std::sync::atomic::AtomicUsize,
}

impl Chain {
    /// Starts the signals thread, then V on `parts`, and awaits V's first act: on a fresh
    /// devnet index, `LoadGenesisBlock`'s devnet step (D48). No command is sent to V.
    ///
    /// # Errors
    ///
    /// [`StartError::Load`] when the devnet step fails, Core's init error; V has stopped, after
    /// its `AbortNode` if `AcceptBlock` raised one. The signals thread is stopped too.
    // Core: validation.cpp:5415-5423
    pub fn start(parts: VParts) -> Result<Chain, StartError> {
        let queue = parts.signals.clone();
        let abort = Arc::clone(&parts.abort);
        let signals = queue.start(Arc::clone(&abort))?;
        match chain::start(parts) {
            Ok((v, join)) => Ok(Chain {
                v,
                join: Some(join),
                signals: Some(signals),
                queue,
                import: None,
                hooks: ImportHooks::default(),
                mn_startup: None,
                attached: false,
                facade: None,
                abort,
                coinbase: Mutex::new(None),
                #[cfg(test)]
                cl_gate: crate::locks::ClGate::default(),
                #[cfg(test)]
                drain_hook: Mutex::new(None),
                #[cfg(debug_assertions)]
                awaited: std::sync::atomic::AtomicUsize::new(0),
            }),
            Err(e) => {
                let _ = signals.stop();
                Err(e)
            }
        }
    }

    pub fn handle(&self) -> &ChainHandle {
        &self.v
    }

    /// The node's `AbortNode`, V's own sink.
    pub fn abort(&self) -> &Arc<dyn AbortSink> {
        &self.abort
    }

    /// The gate the node's ChainLock handler passes before its `ClIntake` and its
    /// `RecordChainLock`.
    #[cfg(test)]
    pub(crate) fn cl_gate(&self) -> &crate::locks::ClGate {
        &self.cl_gate
    }

    /// Sets the hook [`drain_coinbase_jobs`](Self::drain_coinbase_jobs) runs as it starts.
    #[cfg(test)]
    pub(crate) fn set_drain_hook(&self, hook: Box<dyn Fn() + Send>) {
        *self.drain_hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    /// Takes step 7c's coinbase worker and `listener`, the P2P listener that posts its jobs,
    /// weakly so the network's unregister still drops it;
    /// [`drain_coinbase_jobs`](Self::drain_coinbase_jobs) stops the worker.
    pub fn set_coinbase_worker(
        &self,
        worker: CoinbaseWorker,
        listener: Weak<dyn ValidationInterface>,
    ) {
        *self.coinbase.lock().unwrap_or_else(PoisonError::into_inner) = Some((worker, listener));
    }

    /// Shutdown's coinbase drain, after the P2P listener is unregistered and before V stops: a
    /// fence waits, on this unmarked thread, while a `BlockConnected` dispatch that took the
    /// listener runs or holds on its coinbase job, which V still serves; queued signals are not
    /// waited for. Then the idle worker stops and is joined. Core's shutdown unregisters
    /// `peerman` and joins the scheduler after its running callback, with no sync.
    // Core: init.cpp:347-361 at v24.0.0
    pub fn drain_coinbase_jobs(&self) {
        let taken = self.coinbase.lock().unwrap_or_else(PoisonError::into_inner).take();
        let Some((worker, listener)) = taken else {
            return;
        };
        #[cfg(test)]
        if let Some(hook) = &*self.drain_hook.lock().unwrap_or_else(PoisonError::into_inner) {
            hook();
        }
        // Gone, the listener is in no dispatch's snapshot.
        if let (Some(_), Some(listener)) = (&self.signals, listener.upgrade()) {
            let fenced = self.queue.fence_connected(&listener, &mut Blocking);
            debug_assert!(!matches!(fenced, Err(WaitError::WaitOnVFromNoWaitTask)));
        }
        worker.stop();
    }

    /// Step 7's attach, between the coins and startup's ABC (CH1-node D51): V started with no
    /// connector and no flush, so the devnet step flushed nothing (Core's NONE flush while
    /// `CanFlushToDisk()` is false). V takes the attach once, before any ABC, even under D38's
    /// hold. The node sends CH3a's `CoreConnector` and CH2b b4's `NodeFlush`, built over the
    /// coins by `Chainstate::attach_parts`; tests send stand-ins.
    ///
    /// # Errors
    ///
    /// The reply disconnects when V stops on an `AbortNode`, perhaps before its sink has
    /// requested the shutdown; [`stop`](Self::stop) joins V after it has.
    // Core: validation.cpp:4859-4861
    pub fn attach_coins(&mut self, coins: AttachCoins) -> Result<(), WaitError> {
        let facade = coins.facade.clone();
        let attached = self.v.attach_coins(coins).recv();
        self.note_awaited();
        self.attached = attached.is_ok();
        if self.attached {
            self.facade = facade;
        }
        attached
    }

    /// The members facade V took at [`attach_coins`](Self::attach_coins), if any.
    pub fn facade(&self) -> Option<Arc<MembersFacade>> {
        self.facade.clone()
    }

    /// Core's `VerifyLoadedChainstate`, after the attach and before step 11's ABC: V's
    /// `VerifyLoaded` (CH1-node-LR), exempt from D38's hold like that ABC.
    ///
    /// # Errors
    ///
    /// The reply disconnects when V stops on an `AbortNode`, as for the attach.
    // Core: init.cpp:2101-2108, node/chainstate.cpp:412-479
    pub fn verify_loaded(
        &self,
        options: VerifyLoadOptions,
    ) -> Result<Result<(), VerifyLoadError>, WaitError> {
        let verified = self.v.verify_loaded(options).recv();
        self.note_awaited();
        verified
    }

    /// Init step 10's `PruneAndFlush()` in prune mode unless reindexing, after the load and before
    /// step 11's ABC: V's `PruneAndFlush`, exempt from D38's hold like that ABC.
    ///
    /// # Errors
    ///
    /// The reply disconnects when V stops on an `AbortNode`, as for the attach.
    // Core: v24.0.2 src/init.cpp:2338-2347
    pub fn prune_and_flush(&self) -> Result<(), WaitError> {
        let flushed = self.v.prune_and_flush().recv();
        self.note_awaited();
        flushed
    }

    /// A command sent V before startup's ABC whose reply init has received (DEC-1381).
    fn note_awaited(&self) {
        #[cfg(debug_assertions)]
        self.awaited.fetch_add(1, Ordering::Relaxed);
    }

    /// A test's command sent V before startup's ABC without awaiting it, which
    /// [`import`](Self::import)'s check (DEC-1381) then allows.
    #[cfg(test)]
    pub(crate) fn allow_unawaited_send(&self) {
        self.note_awaited();
    }

    /// The hooks the next [`import`](Self::import)'s `loadblk` thread calls.
    pub fn set_import_hooks(&mut self, hooks: ImportHooks) {
        self.hooks = hooks;
    }

    /// Sets [`ImportHooks::after_mn_init`] without replacing any other import hook.
    #[cfg(feature = "test-hooks")]
    pub fn set_after_mn_init(&mut self, f: Box<dyn FnOnce() + Send>) {
        self.hooks.after_mn_init = Some(f);
    }

    /// The active masternode's `Init`, which the next [`import`](Self::import)'s `loadblk`
    /// thread runs before the deferred `InitializeCurrentBlockTip` broadcast.
    pub fn set_masternode_startup(&mut self, startup: Box<dyn MnStartup>) {
        self.mn_startup = Some(startup);
    }

    /// Step 11's `ThreadImport`, run on the `loadblk` thread. It first sets `fImporting`
    /// (`SetLoading`, exempt from the hold; `CImportingNow`) and reads `fReindex` (bs:900).
    /// With neither `fReindex` nor `-loadblock` paths, startup's `ActivateBestChain` is sent here,
    /// V's first command after `SetLoading` (the module's contract), and awaited on the thread;
    /// `scan` is dropped unread. Otherwise, with `fReindex` set (V's loading flag from
    /// [`VParts::reindex`], which only the clear resets) or `-loadblock` paths, the thread runs,
    /// in order: `ThreadImport`'s reindex when `fReindex` is set (the scan of `scan`'s blk files,
    /// the clear and the genesis retry, with [`ImportHooks`]), its `-loadblock` loop, then
    /// startup's ABC, which it sends and awaits. An early return in either the reindex or the loop
    /// sends no ABC and makes no stop call.
    ///
    /// Core's ABC returns `false` only after an `AbortNode`, which V has reported where it arose;
    /// on that reply the thread aborts again with "Failed to connect best block (state)", before
    /// `fImporting` is cleared (BL-472). A reply that disconnects (one of Core's asserts, or V
    /// gone) raises nothing.
    ///
    /// `after_abc` is the post-ABC slot, called after an ABC that succeeded, with `fImporting`
    /// still set: [`AfterAbc::Stop`] is `-stopafterblockimport`'s, after its line and shutdown
    /// request; [`AfterAbc::Continue`] goes on as a start without the slot does.
    ///
    /// On every path the thread ends by clearing `fImporting` and sending
    /// `InitializeCurrentBlockTip` (CH7 §6.3 step 6), as `CImportingNow`'s destructor and Core's
    /// `loadblk` do once `ThreadImport` returns; V reads the tip and `ibd` as it serves it, or
    /// V's reaper does once V has stopped on an `AbortNode` or a shutdown (CH7-notes D72). Between
    /// the two it calls [`ImportHooks::load_mempool`] when `ThreadImport` ran to its end. On a
    /// masternode
    /// ([`set_masternode_startup`](Self::set_masternode_startup)) the thread then runs its `Init`
    /// and sends the deferred, full `InitializeCurrentBlockTip` broadcast. After a reindex of
    /// either kind it also flushes the chainstate, as `after_import` says.
    // Core: init.cpp:2448-2468, node/blockstorage.cpp:877-893, :893-966
    pub fn import(
        &mut self,
        after_abc: Option<Box<dyn FnOnce() -> AfterAbc + Send>>,
        scan: ReindexScan,
    ) -> std::io::Result<()> {
        debug_assert!(self.attached, "step 7 attaches the coins before startup's ABC");
        // DEC-1381: V was sent nothing before startup's ABC that init did not await, so a
        // failure of V's own before it has ended init already, and V's reaper, which answers
        // this ABC `Ok` with no step after an `AbortNode` (D241), never does so after one. The
        // reaper answers only once V has stopped on an `AbortNode` of its own: `stop` joins this
        // thread before it stops V. The ChainLock handler's 5 s task, armed at step 10a, is not
        // counted.
        #[cfg(debug_assertions)]
        assert_eq!(
            self.v.commands_sent(),
            self.awaited.load(Ordering::Relaxed),
            "a command sent V before startup's ABC was not awaited"
        );
        // Core reads `fReindex` as `ThreadImport` starts (bs:900); only the clear resets it.
        let reindex = self.v.loading().reindex();
        let rebuilt = reindex || self.hooks.rebuilds_chainstate;
        let _ = self.v.send(importing(true));
        // Under a reindex or with `-loadblock` paths startup's ABC follows the import (bs:945).
        let deferred = reindex || !scan.loadblock.is_empty();
        let abc = (!deferred).then(|| self.v.activate_best_chain());
        let mut hooks = std::mem::take(&mut self.hooks);
        #[cfg(feature = "test-hooks")]
        {
            self.hooks.on_stop = hooks.on_stop.take();
        }
        let import_done = hooks.on_import_done.take();
        let v = self.v.clone();
        let abort = Arc::clone(&self.abort);
        let mn = self.mn_startup.take();
        let mut load_mempool = hooks.load_mempool.take();
        #[cfg(any(test, feature = "test-hooks"))]
        let after_mn_init = hooks.after_mn_init.take();
        #[cfg(not(any(test, feature = "test-hooks")))]
        let after_mn_init = ();
        let import = host::trace_thread("loadblk", move || {
            let abc = match abc {
                Some(abc) => abc,
                None => {
                    if reindex && reindex_import(&v, &scan, hooks).is_break() {
                        after_import(&v, mn.as_deref(), None, rebuilt, after_mn_init);
                        return;
                    }
                    if load_block_files(&v, &scan).is_break() {
                        after_import(&v, mn.as_deref(), None, rebuilt, after_mn_init);
                        return;
                    }
                    v.activate_best_chain()
                }
            };
            let mut ready = None;
            match abc.recv() {
                Ok(Err(state)) => {
                    load_mempool = None;
                    abort.abort_node(&format!("Failed to connect best block ({state})"), None);
                }
                Ok(Ok(_)) => match after_abc.map_or(AfterAbc::Continue, |slot| slot()) {
                    AfterAbc::Stop => load_mempool = None,
                    AfterAbc::Continue => ready = import_done,
                },
                // V gone: one of Core's asserts, or V stopped on a shutdown or an `AbortNode`.
                Err(_) => load_mempool = None,
            }
            // The process tests' barrier "startup's ABC has run" (CH3b D223).
            #[cfg(feature = "test-hooks")]
            tracing::info!("test-hooks: block import done");
            after_import(&v, mn.as_deref(), load_mempool, rebuilt, after_mn_init);
            // Core: v24.0.0 src/node/blockstorage.cpp:958-965
            if let Some(ready) = ready {
                ready();
            }
        });
        // A thread that never ran leaves nothing importing.
        self.import = Some(import.inspect_err(|_| {
            let _ = self.v.send(importing(false));
        })?);
        Ok(())
    }

    /// Core's wait for genesis: until V has a tip (one loaded or one connected) or
    /// `shutdown_requested`. V publishes its view before it sets the tip watch, so a connect
    /// wakes the wait.
    // Core: init.cpp:2419-2425, :2563-2574
    pub fn wait_for_genesis(&self, shutdown_requested: impl Fn() -> bool) {
        let watch = self.v.tip_watch();
        while !self.v.view().snap.has_tip() && !shutdown_requested() {
            // A marked thread may not wait on V (LO-9); init's is not, but it would poll.
            if watch.wait_changed(None, GENESIS_WAIT).is_err() {
                std::thread::sleep(GENESIS_WAIT);
            }
        }
    }

    /// Waits until the `loadblk` thread is done: startup's ABC replied, its `AbortNode` raised
    /// if it failed, `fImporting` cleared and `InitializeCurrentBlockTip` served. `NodeSut`'s
    /// load ends there, as the shim's `Open()` runs that ABC inline; [`stop`](Self::stop) then
    /// has none to join. Whether the thread ended without a panic (true with no import), which
    /// `NodeSut` leaves to [`stop`](Self::stop), as a panicked V's state is reported there.
    // Core: src/test/oracle/oracle_chain.cpp:873-883 at the shim's ABI 33
    #[cfg(any(test, feature = "test-support"))]
    pub fn join_import(&mut self) -> bool {
        self.import.take().is_none_or(|import| import.join().is_ok())
    }

    /// Stops V once the `loadblk` thread is done with it: Core's `Shutdown()` joins
    /// `m_load_block` before anything stops the chainstate, so the import's commands are served
    /// as they come, and the thread ends at its own checks of `ShutdownRequested()` (the scan's,
    /// the ABC's) or once its ABC returns. V's `AbortNode`, if any, already went to the sink.
    /// Returns V's state the first time, unless V panicked.
    // Core: init.cpp:355-356 at v24.0.0
    pub fn stop(&mut self) -> Option<VExit> {
        #[cfg(feature = "test-hooks")]
        if let Some(on_stop) = self.hooks.on_stop.take() {
            on_stop();
        }
        if let Some(import) = self.import.take() {
            let _ = import.join();
        }
        self.v.shutdown();
        self.join.take()?.join().ok()?.ok()
    }

    /// A killed process's V: V is sent its stop before the `loadblk` thread is joined, so the
    /// import runs no further command, as a dead process runs nothing more ([`stop`](Self::stop)'s
    /// join belongs to the orderly stop). The thread's later commands find V stopped. Returns V's
    /// state the first time, unless V panicked.
    #[cfg(any(test, feature = "test-support"))]
    pub fn kill(&mut self) -> Option<VExit> {
        self.v.shutdown();
        if let Some(import) = self.import.take() {
            let _ = import.join();
        }
        self.join.take()?.join().ok()?.ok()
    }

    /// Core's `FlushBackgroundCallbacks` before the chainstate flush: after [`stop`](Self::stop),
    /// the queued signals run and the thread keeps going, so the flush starts after them, with a
    /// listener's `AbortNode` already recorded. A queue that closed on a panic has nothing to
    /// drain.
    // Core: init.cpp:360
    pub fn drain_background_callbacks(&self) {
        if self.signals.is_some() {
            let drained = self.queue.sync(&mut Blocking);
            // A marked thread would skip the drain, and an abort in it could land after a flush.
            debug_assert!(!matches!(drained, Err(WaitError::WaitOnVFromNoWaitTask)));
        }
    }

    /// Core's `FlushBackgroundCallbacks` after the chainstate flush: the signals the flush queued
    /// run, then the thread ends.
    // Core: init.cpp:390
    pub fn flush_background_callbacks(&mut self) {
        if let Some(signals) = self.signals.take() {
            let _ = signals.stop();
        }
    }

    /// V's signal queue: P3's listener (step 7c) and submitblock's catcher register on it;
    /// O2b's NodeSut reads it in tests.
    pub fn signals(&self) -> &ValidationSignals {
        &self.queue
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        self.drain_coinbase_jobs();
        self.stop();
        self.flush_background_callbacks();
    }
}

/// The ZMQ publisher's ChainLock bytes (`rawchainlocksig`): `clsig_bytes` with both hash schemes
/// the one at the locked block's height, legacy below V19 (DEC-2312 Q2). A signature
/// `clsig_bytes` cannot read is written as decoded, at that height's scheme.
// Core: v24.0.3 src/zmq/zmqpublishnotifier.cpp:366-386; src/chainlock/chainlock.h:41-44
#[cfg(feature = "zmq")]
pub(crate) fn zmq_clsig_bytes(params: ChainSetup) -> dashd_rpc::zmq::ClsigBytes {
    use dash_evo::locks::{ChainLockSig, ClsigHashSchemes, clsig_bytes};
    Arc::new(move |sig: &ChainLockSig| {
        let bls = dash_consensus::ctx::bls_ctx_for_block(&params, sig.height.max(0).unsigned_abs());
        clsig_bytes(&sig.to_wire(bls), ClsigHashSchemes::both(bls))
            .unwrap_or_else(|| sig.serialize(bls))
    })
}

pub mod import;
#[cfg(test)]
pub(crate) mod tests;
