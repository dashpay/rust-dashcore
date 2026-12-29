//! The validation actor V (CH1-node): `ChainCommand` over `dash-chain`'s `HeaderChain`, with
//! Core's control flow line by line and CH1-node's own index tables.
//!
//! - [`actor`]: V's loop, command classes, release points and the deferred queue (§2).
//! - `abc`: `ActivateBestChain` and its tip steps over SB4's holds (§4.1–§4.5).
//! - `failure`: `InvalidateBlock`, `ResetBlockFailureFlags`' node half and `PreciousBlock`
//!   (§4.6, §4.7).
//! - [`command`]: [`ChainCommand`] and its replies (§2.2).
//! - `deployments`: CS4's deployments over V's header chain, with Core's versionbits and warning
//!   caches (CH3 §2.16).
//! - [`locks`]: ChainLocks on V: intake, record, enforcement, the [`ClSigs`] mirror and V's
//!   `TipHost` (§5).
//! - [`reply`](mod@reply): [`ActorReply`] and LO-9's no-wait marker (§8.3).
//! - [`flush`]: [`FlushSite`], CH2b's flush at Core's sites, and the [`FlushHost`] V lends it
//!   (§7.1, §7.2).
//! - [`index`]: [`NodeBlockIndex`], CH1-node's tables (§3).
//! - `proposal`: `TestBlockValidity`'s command on the tip (CH3 §2.14).
//! - [`load`]: `LoadGenesisBlock` and `LoadChainTip` (§7.3).
//! - [`seams`]: the checks, block files, connector, mempool, abort, UI and InstantSend seams
//!   (§8.1, §5.6).
//! - [`signals`]: [`ValidationSignals`], Core's `CMainSignals` (§8.2).
//! - `stage` (test support): what the before-block-tail hook is lent (CH3b D223).
//! - [`verify`]: `VerifyLoadedChainstate`, with the VerifyDB point and the load-time
//!   `ResetBlockFailureFlags(nullptr)` (CH1-node-LR, O2b D32).
//! - [`view`]: [`ChainView`], [`ChainViewHandle`] and [`TipSeqFence`] (§6).
//!
//! Semantics are Dash Core v24.0.0-rc.3's; `validation.cpp` cites are at that tag.

mod abc;
mod accept;
pub mod actor;
pub mod backlog;
mod check;
pub mod command;
pub(crate) mod deployments;
#[cfg(feature = "statedigest")]
pub mod digest_tap;
mod dmn;
mod failure;
pub mod flush;
mod import;
pub mod index;
pub mod load;
pub mod locks;
pub mod mempool_turn;
mod proposal;
mod read_ahead;
pub mod reply;
pub mod seams;
pub mod signals;
#[cfg(feature = "test-support")]
mod stage;
pub mod tripwire;
pub mod verify;
pub mod view;

pub use accept::BLOCKS_NEAR_TIP;
#[cfg(feature = "test-support")]
pub use actor::{BeforeBlockTail, BetweenStores};
pub use actor::{
    BuiltReply, COMMAND_CAPACITY, ChainHandle, OnV, ShutdownFlush, StartError, Stopped, VContext,
    VExit, VParts, spawn, start,
};
pub use command::{
    AttachCoins, BlockNotFound, BlockReply, BlockResult, BlockRpcError, BlockRpcReply, BlockState,
    ChainCommand, ChainQuery, Class, EvoView, ImportKind, Imported, IsResolution, MinedQuorumRead,
    NetAbcError, NotTested, OlderQuorums, OnVBinding, OnVCommand, OnVMembersError, ParentChainlock,
    Proposal, QueryDeployments,
};
/// `GetForBlock`'s exceptions, which [`ChainQuery::ehf_signals_stage`] returns.
pub use dash_dml::mnhf::GetForBlockError;
pub use flush::{
    AbortCause, CacheUsage, FlushBell, FlushChain, FlushHost, FlushReleases, FlushSite,
    FlushStateMode, NoFlush, SiteDecision,
};
#[cfg(feature = "test-support")]
pub use flush::{FlushArm, FlushPanic, Quiet};
pub use index::{CandKey, NodeBlockIndex};
pub use load::{
    INIT_BLOCK_DB_FAILED, INVALID_TIP, LOAD_BLOCK_DB_FAILED, LoadFailure, LoadedIndex,
    OPEN_BLOCK_DB_FAILED, PREVIOUSLY_PRUNED, PRUNED_DATADIR, StoredRecord, WRONG_DEVNET_DATADIR,
    WRONG_NETWORK_DATADIR, check_prune_state, check_startup_readiness, devnet_genesis_block,
    empty_block_index, genesis_block, guess_verification_progress, load_chain_tip,
    load_genesis_block, open_block_index, open_block_index_in, scan_already_pruned_files,
};
#[cfg(feature = "test-support")]
pub use locks::ClSchedule;
pub use locks::{ChainLockSig, ClIntakeReply, ClReply, ClSigs, ClTrigger};
pub use mempool_turn::{
    AdmissionFault, HeldMempool, MempoolCommand, MempoolCompletion, MempoolOutcome, MempoolTurn,
    ReorgCx, TipFacts,
};
pub use read_ahead::ReadAheadSetup;
pub use reply::{
    ActorReply, Marked, NoWaitGuard, NodeJoinHandle, ReplySender, WaitError, inherit,
    no_wait_marked, no_wait_task, reply, set_wait_check, spawn_thread, spawn_unmarked_thread,
};
pub use seams::{
    AbortPath, AbortSink, AttemptOrigin, BlockAtPos, BlockChecks, BlockConnector, BlockFiles,
    BlockSource, BlockStatusWriter, ChainLockView, ConnectCx, ConnectOutcome, CoreChecks,
    DisconnectPool, DisconnectResult, EhfRows, EvoReadCx, EvoReads, EvoTarget, EvoTxn, Fatal,
    GuardScope, IsConflicts, LlmqCall, LocalShutdown, MemBlockFiles, MempoolSink, NoEvoReads,
    NoInstantSend, NoUi, NullConnector, NullMempool, ObserverSource, ProposalChecks,
    RecordingAbort, RemovalReason, SchemeGuardHolder, ScratchCoins, ScratchParent, ScratchView,
    ShutdownFlag, SyncState, TipCoinsCall, TipLlmq, UiNotifications, ViewTarget,
    credit_window_start,
};
pub use signals::{
    Barrier, Blocking, Cont, Hold, NewBlock, Outcome, Queued, ServiceWait, SignalsThread, Staged,
    Ticket, Tickets, TreeRead, ValidationInterface, ValidationSignals, WeakSignals,
};
#[cfg(feature = "test-support")]
pub use stage::{BlockTailStage, StagedRecord};
pub use tripwire::{
    DivergenceEvent, DivergenceInfo, DivergenceKind, MonoSecs, RejectedBlocks, Rejection,
    RejectionStage, Tripwire,
};
pub use verify::{
    DEFAULT_CHECKBLOCKS, DEFAULT_CHECKLEVEL, L3Skip, VerifyDbArgs, VerifyDbResult, VerifyLoadError,
    VerifyLoadOptions,
};
pub use view::{ChainView, ChainViewHandle, LoadingFlags, TipSeqFence, TipWatch, WaitEnd};

// Not under loom: its build runs only the queue model, and loom's locks panic outside a model.
#[cfg(all(test, not(loom)))]
pub(crate) mod tests;
