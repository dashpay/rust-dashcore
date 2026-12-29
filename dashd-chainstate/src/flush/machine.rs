//! W's flush (CH2 §4.2): a step machine, one store-call group per [`FlushMachine::step`], so the
//! seam can stop between any two (ST3a §5.6 item 2) and a driver runs it on W's thread.
//!
//! b1's steps: begin and space (1), the files barrier (2), the presumed-effect barrier (3), B1 (4),
//! durable (5), the split flush's sub-batches (8), its pre-Bk barrier (9) and Bk (10), and the
//! release (11) with the engine's post-Bk hook. b2's: step 7's prune selection, its request that V
//! clear the selection's blocks and its apply, the second files barrier and the clears in Bk or
//! Bp (10), and step 12's unlink. b3 adds step 3b's rewind gate, step 6's wait for the
//! subscribers, and the prune locks' bound at step 7.

use std::convert::Infallible;
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dash_chain::{BlockRef, IndexWrite};
use dash_consensus::primitives::BlockHash;
use dashd_store::flatfile::{DirtyFiles, FlatFileError, FlatFs, MIN_DISK_SPACE};
use dashd_store::{Cf, Commit, ErrorKind, KvBatch, KvEngine, StoreError, ValueCodec};

use super::clears::{ClearsAnswer, ClearsWait, Polled, PruneClears};
use super::hub::{HubWait, SubscriberHub};
use super::observer::{BenchTimer, EVODB_TIMER, FlushObserver, LogCat, ObsMark, SecondsTimer, log};
use super::packet::{FreezePacket, FrozenIndex, StateDelta};
use super::prune::{PruneDecision, final_selection, prune_lock_bound};
use crate::coins::layer::{DirtyRef, LayerPos, ShardedLayer};
use crate::coins::{CoinLayerOps, CoinsTable, FrozenLayer, splitmix64};
use crate::planted::planted;
use crate::store::sites::{
    BARRIER_SITE, BLOCK_FILES_READ_SITE, BLOCK_FILES_WRITE_SITE, CRASH_SITE, FLUSH_SITE,
    RAW_WRITE_SITE, READ_SITE, UNCAUGHT_SITE, UNWIND_SITE, V_PANIC_SITE, VALIDATION_SITE,
    W_PANIC_SITE, WRITE_SITE,
};
use crate::store::{
    CHAINSTATE_SCHEMA, Failure, Fatal, GlobalFailStop, GuardedEngine, GuardedFiles, Meta,
};
use crate::tuning::EngineTuning;

// Core: validation.cpp:3094-3099 at v24.0.0
/// The datadir check's bytes per coins cache entry: about 48 bytes a coin, written twice (log and
/// table), with a safety factor of 2.
pub const DISK_BYTES_PER_ENTRY: u64 = 48 * 2 * 2;

/// W's fixed inputs.
#[derive(Clone, Debug)]
pub struct FlushConfig {
    /// S: a coin sub-batch closes once it holds more than this (`tuning::sub_batch`, §2.5).
    pub sub_batch: u64,
    /// `blocks/`: the block index's space check. It must exist, as Core's `GetBlocksDirPath`
    /// creates it at startup.
    pub blocks_dir: PathBuf,
    /// The network's datadir: the coins' space check.
    pub data_dir: PathBuf,
    /// Regtest: an ALWAYS flush ends with `flush_memtables` and `sync_wal` before it is reported,
    /// so a copy of the running datadir is stable (A1 §2.9's live-copy rule).
    pub live_copy: bool,
}

/// Core's `fPeriodicWrite` without a coins flush, and a full flush with no best block: the files
/// barrier, then one Durable batch of the block index (§4.2's last row).
#[derive(Debug)]
pub struct IndexOnlyWrite {
    pub flush_id: u64,
    /// Every dirty block-index record at the decision, in B1's batch.
    pub index: FrozenIndex,
    /// The ALWAYS shortcut (§4.2): the live-copy rule applies.
    pub always: bool,
    /// An RPC copy point's ALWAYS (§2.6): as [`FreezePacket::copy_point`].
    pub copy_point: bool,
}

// Core: txdb.cpp:159 at v24.0.0
/// What `-dbcrashratio`'s exit logs.
pub(crate) const CRASH_MESSAGE: &str = "Simulating a crash. Goodbye.";

/// `-dbcrashratio`'s roll (§4.6): after each partial coin sub-batch, Core's `_Exit(0)` with
/// probability 1/N.
#[derive(Clone, Debug)]
pub struct CrashRoll {
    /// Core's `randrange` range: `-dbcrashratio` as an `int`, converted to `uint64_t`.
    ratio: u64,
    state: u64,
}

impl CrashRoll {
    /// Seeded per process, as Core's `FastRandomContext` is.
    pub fn new(ratio: u64) -> Self {
        Self::seeded(ratio, RandomState::new().hash_one(ratio))
    }

    /// A fixed seed: the seam's (§4.2 concurrency rule 6).
    pub fn seeded(ratio: u64, seed: u64) -> Self {
        Self {
            ratio,
            state: seed,
        }
    }

    /// The range each roll draws from; 0 never rolls.
    pub fn ratio(&self) -> u64 {
        self.ratio
    }

    // Core: txdb.cpp:154-160 at v24.0.0; random.h:205-213 (randrange)
    /// Core's `rng.randrange(crash_simulate) == 0`: the low bits of `ratio − 1`'s width, drawn
    /// again while above it, so each value is exactly 1/N. A ratio of 1 draws nothing.
    pub fn roll(&mut self) -> bool {
        if self.ratio == 0 {
            return false;
        }
        let max = self.ratio - 1;
        if max == 0 {
            // Core's `randbits(0)`: nothing is drawn.
            return true;
        }
        let mask = u64::MAX >> max.leading_zeros();
        loop {
            let drawn = splitmix64(&mut self.state) & mask;
            if drawn <= max {
                return drawn == 0;
            }
        }
    }
}

/// What a step reaches: W's stores and V's hub, and W's own state across flushes.
pub struct FlushEnv<'a, E: KvEngine, F: FlatFs, T: EngineTuning> {
    pub engine: &'a GuardedEngine<E>,
    pub files: &'a GuardedFiles<F>,
    /// The filesystem under `files`: the space checks.
    pub fs: &'a F,
    pub hub: &'a SubscriberHub,
    pub obs: &'a dyn FlushObserver,
    pub tuning: &'a T,
    pub cfg: &'a FlushConfig,
    /// The presumed-effect seq that W's last pre-B1 barrier covered (§4.1). Recorded only once the
    /// barrier has returned.
    pub covered_seq: u64,
    pub crash: CrashRoll,
}

/// A step of §4.2's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushStep {
    /// Begin, and step 1.
    Space,
    Files,
    PresumedBarrier,
    B1,
    Durable,
    /// Step 7: the selection `D ∩ eligible`, and its request that V clear the files' blocks.
    PruneSelect,
    /// Step 7 once V has answered: the files are pruned, and the automatic check re-armed if the
    /// selection leaves a target D had met unmet (T40).
    PruneApply,
    SubBatch(u32),
    PreBkBarrier,
    /// Step 10's second files barrier (d2): the pruned files' reset infos.
    PruneBarrier,
    Bk,
    /// Step 10 of a one-batch flush that pruned: the clears, d2 and `meta.pruned_files`.
    Bp,
    /// The engine's post-Bk hook, and the live-copy barrier of an ALWAYS flush.
    AfterBk,
    Release,
    /// Step 12: the pruned files' unlink.
    Unlink,
    /// The reindex's completion barrier (OD-CH5-57): the files barrier, then one Durable batch of
    /// the dirty index records, the files' infos, `last_file` and the cleared `reindexing`.
    ReindexClear,
}

/// What a step did.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// The step ran.
    Progress(FlushStep),
    /// Step 7 ran and asks V to clear the selection's blocks: the driver hands V the request.
    PruneClears(PruneClears),
    /// Step 7's apply found V's answer not yet come: nothing ran, and the step runs again once it
    /// has ([`FlushMachine::park`]).
    Waiting,
    /// Step 11: W no longer holds F. The driver sends V `FlushDone` with the report.
    Released(FlushReport),
    /// Nothing is left.
    Done,
    /// `-dbcrashratio`'s roll came up after a partial sub-batch: the driver's `_Exit(0)`, the
    /// seam's crash point. Nothing more may be written.
    Crash,
    /// A store call was refused: another failure had tripped the latch, and its caller reports
    /// it. The machine is done, as when the driver finds the latch tripped before a step.
    Refused,
}

/// What a flush reports to V at its release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushReport {
    pub flush_id: u64,
    /// A full flush's coins; `None` for an index-only write.
    pub coins: Option<CoinsWritten>,
    /// The engine's write epoch at the release: a copy point's snapshot must be at it (E-b1.8).
    pub epoch: u64,
    /// A live-copy ALWAYS flush's barrier record (CH5-5 §2.2): its counter snapshot.
    #[cfg(feature = "test-hooks")]
    pub live_copy: Option<dashd_store::livecopy::CopyPointSnapshot>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinsWritten {
    /// F's generation: V's `CoinsCache::release`.
    pub generation: u64,
    pub new: BlockRef,
    /// Written as B1 plus sub-batches and Bk under the marker, rather than in B1 alone.
    pub split: bool,
    /// The partial sub-batches written between B1 and Bk.
    pub sub_batches: u32,
    /// F's DIRTY entries: Core's "changed transaction outputs".
    pub changed: u64,
    /// F's entries.
    pub count: u64,
}

/// A flush that stopped (§4.6): what the driver hands Core's `AbortNode`. The latch has tripped,
/// so every later write in every store is refused and every waiter wakes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{log}")]
pub struct Abort {
    pub log: String,
    /// The message shown to the user; `None` is `AbortNode`'s default.
    pub user: Option<String>,
}

/// A step's failure, before the machine reports it.
struct Halt {
    abort: Abort,
    kind: ErrorKind,
    /// The store call that failed, if one did.
    op: Option<&'static str>,
    /// The guard refused the call, or it failed after another failure latched: not this flush's
    /// failure to report.
    refused: bool,
}

/// `HandleError`'s second line.
// Core: dbwrapper.cpp:267
const DEBUG_LEVELDB: &str = "You can use -debug=leveldb to get more complete diagnostic messages";

/// The flush's `AbortNode` text for a store call that fails inside it: the engine's text follows.
// Core: validation.cpp:3127-3128 at v24.0.0
pub(crate) const SYSTEM_ERROR: &str = "System error while flushing: ";

/// The `AbortNode` text of the latched failure `f`, as its reporter logged it (CH3b D221): a
/// chainstate write's (raw or not) or barrier's engine text inside [`SYSTEM_ERROR`], as
/// [`Halt::system`] and [`write_failed`] report it; any other site latched its report's own
/// text: the flush's space checks and `AbortNode`s, a read's, and the block files', whose
/// reporters name theirs to the guard (`GuardedFiles::mutate_as`). The latch keeps the engine's
/// text (CH2 D10).
// Core: validation.cpp:3127-3128, :2250-2254 at v24.0.0
pub(crate) fn abort_text(f: Failure) -> String {
    match f.site {
        WRITE_SITE | BARRIER_SITE => format!("{SYSTEM_ERROR}{}", f.message),
        RAW_WRITE_SITE => format!("{SYSTEM_ERROR}{}", f.message),
        _ => f.message,
    }
}

/// What Core's next flush meets after a latched failure (BL-407): what its database keeps, the
/// flush's own check, or nothing it keeps. The raw row write's class is CH7 D102's instead
/// ([`Kept::Nothing`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// LevelDB keeps a failed log sync's or a background error's status, and a later write to
    /// that database gets it back, so Core's flush fails again (DEC-253). Also any site this does
    /// not know, so nothing unclassified or unreported is silenced.
    Store,
    /// The flush's own failure: Core's next flush checks again (BL-482).
    Flush,
    /// A connector's `AbortNode`, a block file's failure, a read's, or the simulated crash: Core's
    /// database keeps none of them, so its next flush writes and reports nothing.
    ///
    /// The raw row write's failure is `Nothing` by CH7 D102: a failed evo snapshot write stops the
    /// node with one report (EV3 D21: store faults are not consensus rejects).
    Nothing,
    /// Core's process ended at the failure (an `assert`): no shutdown flush runs there, so none
    /// reports anything, and no caller of the failed flush reports again. V's and W's panics, an
    /// EV attempt's unwind, and a store failure thrown where no caller catches it, each reported
    /// once where it arose (CH1-node D62, D62a; CH2b M2; CH3a D71; BL-1022).
    Assert,
}

/// [`Kept`] for the latched failure `f`, by its site alone: a block file's I/O failure is
/// `Nothing` whatever its kind. `abort_text` wraps exactly the `Store` sites whose failure W
/// reported as a store call's, with one exception: the raw row write's is wrapped, as its store
/// reports it, but `Nothing` (CH7 D102). Its default is the failure's own text where this one's
/// is `Store`.
pub fn kept(f: &Failure) -> Kept {
    kept_site(f.site)
}

/// The dkgdb's latch sites (dashd-quorums `DkgDb`). Its failures are Core's uncaught
/// `dbwrapper_error` on a DKG phase thread, which ends the process: [`Kept::Assert`] (BL-1060).
// Core: v24.0.2 src/dbwrapper.cpp:261-268, src/util/thread.cpp:16-27
pub const DKGDB_WRITE_SITE: &str = "dkgdb write";
pub const DKGDB_BARRIER_SITE: &str = "dkgdb barrier";
pub const DKGDB_READ_SITE: &str = "dkgdb read";

/// [`kept`]'s table: [`Kept`] for a failure at `site`, also one whose trip lost to an earlier
/// failure.
// Core: v24.0.0 validation.cpp:3057-3139; leveldb/db/db_impl.cc:650-656, :1112-1157, :1227-1244;
// node/blockstorage.cpp:580-608; flatfile.cpp:82-100; txdb.cpp:156-161
pub fn kept_site(site: &str) -> Kept {
    match site {
        WRITE_SITE | BARRIER_SITE => Kept::Store,
        FLUSH_SITE => Kept::Flush,
        V_PANIC_SITE | W_PANIC_SITE | UNWIND_SITE | UNCAUGHT_SITE => Kept::Assert,
        DKGDB_WRITE_SITE | DKGDB_BARRIER_SITE | DKGDB_READ_SITE => Kept::Assert,
        // CH7 D102.
        RAW_WRITE_SITE => Kept::Nothing,
        VALIDATION_SITE
        | BLOCK_FILES_WRITE_SITE
        | BLOCK_FILES_READ_SITE
        | READ_SITE
        | CRASH_SITE => Kept::Nothing,
        _ => Kept::Store,
    }
}

/// The chain `Fatal` of the latched failure `f`, which whoever tripped the latch reported
/// (L-3): one of Core's asserts ([`Kept::Assert`]) stays an assert, so no caller logs or
/// reports Core's `false` after it (startup's ABC, D216; `ProcessNewBlock`'s line); any other
/// is the `AbortNode` its reporter raised.
// Core: validation.cpp:2250-2254 at v24.0.0; node/blockstorage.cpp:952-955 at v24.0.0
pub(crate) fn latched_fatal(f: Failure) -> crate::chain::Fatal {
    match kept(&f) {
        Kept::Assert => crate::chain::Fatal::assert(f.message).into_reported(),
        Kept::Store | Kept::Flush | Kept::Nothing => crate::chain::Fatal::reported(abort_text(f)),
    }
}

/// A chainstate write V makes itself outside the flush, failed: unless the latch refused it
/// (another failure's, which that one's caller reports, its `Fatal` [`latched_fatal`]'s), the
/// engine's two lines as W logs them, then one `AbortNode` with [`abort_text`]'s text, which V's
/// stop does not report again (CH3b D221). A failed evo snapshot write stops the node with one
/// report (EV3 D21: store faults are not consensus rejects).
// Core: dbwrapper.cpp:261-268
pub(crate) fn write_failed<E: KvEngine>(
    db: &GuardedEngine<E>,
    e: &StoreError,
) -> crate::chain::Fatal {
    if e.kind() == Some(ErrorKind::ReadOnly) {
        return refused(db);
    }
    let text = write_logged(db, e);
    db.abort_sink().abort_node(&text, None);
    crate::chain::Fatal::reported(text)
}

/// [`write_failed`] for an undo's evo write. Its own failure is the engine's two lines and an
/// unreported `Fatal` with the same text, the store fault the disconnect keeps for its caller:
/// Core's raw write throws into `UndoSpecialTxsInBlock`'s catch, which fails the disconnect, and
/// the caller makes the one report, ABC's "Failed to disconnect block" or V's stop on the fault
/// (OD-CP-18, OD-CP-30, CH7 D103). A write the latch refused met another failure, which whoever
/// tripped the latch reported: it logs nothing, and its `Fatal` is [`latched_fatal`]'s, reported
/// already, so no caller adds a report (OD-CP-29, CH7 D102).
// Core: dbwrapper.cpp:261-268, evo/specialtxman.cpp:1086-1090 at v24.0.0
pub(crate) fn write_on_undo_failed<E: KvEngine>(
    db: &GuardedEngine<E>,
    e: &StoreError,
) -> crate::chain::Fatal {
    if e.kind() == Some(ErrorKind::ReadOnly) {
        return refused(db);
    }
    crate::chain::Fatal::new(write_logged(db, e))
}

/// A write the latch refused: the latched failure's [`latched_fatal`].
fn refused<E: KvEngine>(db: &GuardedEngine<E>) -> crate::chain::Fatal {
    latched_fatal(db.latch().tripped().expect("a refused write has latched").clone())
}

/// A failed chainstate write's `AbortNode` text, with `HandleError`'s two lines logged unless the
/// latch refused the write.
fn write_logged<E: KvEngine>(db: &GuardedEngine<E>, e: &StoreError) -> String {
    let latched = db.latch().tripped().expect("a failed write has latched").clone();
    if e.kind() != Some(ErrorKind::ReadOnly) {
        tracing::info!("{e}");
        tracing::info!("{DEBUG_LEVELDB}");
    }
    abort_text(latched)
}

impl Halt {
    /// A failed store call. Unless the guard refused it (another failure's, already reported),
    /// it logs `HandleError`'s two lines at once, as Core's `CDBWrapper` does where the call
    /// fails, before any timer's line the failure unwinds through and the flush's `AbortNode`
    /// (BL-485). The first is the engine's text (CH2 D10), as the shutdown flush's failed WAL sync
    /// logs it.
    // Core: dbwrapper.cpp:261-268; validation.cpp:3127-3128 at v24.0.0
    fn system(obs: &dyn FlushObserver, op: &'static str, e: &StoreError) -> Self {
        let refused = e.kind() == Some(ErrorKind::ReadOnly);
        if !refused {
            log(obs, LogCat::Always, e.to_string());
            log(obs, LogCat::Always, DEBUG_LEVELDB.into());
        }
        Self {
            abort: Abort {
                log: format!("{SYSTEM_ERROR}{e}"),
                user: None,
            },
            kind: e.kind().unwrap_or(ErrorKind::Other),
            op: Some(op),
            refused,
        }
    }

    /// A block-file failure at `op`: its message starts with Core's `AbortNode` text (ST2).
    fn files_at(e: &FlatFileError, op: &'static str) -> Self {
        Self {
            abort: Abort {
                log: e.to_string(),
                user: None,
            },
            kind: e.kind(),
            op: Some(op),
            refused: matches!(e, FlatFileError::Failed),
        }
    }

    /// V dropped step 7's request unanswered: this flush's failure, or a refusal if one has
    /// latched already (V stopped for it).
    fn clears_dropped() -> Self {
        Self {
            abort: Abort {
                log: "The block index dropped the prune clears unanswered".into(),
                user: None,
            },
            kind: ErrorKind::Other,
            op: None,
            refused: false,
        }
    }
}

/// A full flush's state.
struct Full<D> {
    /// W's reference to F, dropped at the release.
    coins: Option<Arc<FrozenLayer>>,
    new: BlockRef,
    old: Option<BlockRef>,
    generation: u64,
    /// Dropped once B1 is written.
    delta: Option<D>,
    presumed_effects_seq: u64,
    tip_seq: u64,
    split: bool,
    /// Where the next sub-batch starts.
    cursor: LayerPos,
    sub_batches: u32,
    changed: u64,
    count: u64,
    /// Core's "write coins cache to disk" timer, from the first coin write to the last.
    timer: Option<BenchTimer>,
    /// The sub-batches' reference buffer between steps ([`refs_buffer`], CH2c D46).
    refs: Vec<usize>,
}

impl<D> Full<D> {
    fn layer(&self) -> &ShardedLayer {
        self.coins.as_deref().expect("F is held until the release").coins()
    }
}

/// Step 7's state (§4.2): the decision, then the selection and V's cleared records.
struct Prune {
    decision: PruneDecision,
    /// Core's `nLastBlockWeCanPrune` at the selection.
    bound: u32,
    /// The prune locks' `last_prune`, when it is below the chain's height.
    lock: Option<u32>,
    /// `D ∩ eligible(bound)`, in file order; empty until step 7, and after V's decline.
    selection: Vec<u32>,
    /// V's answer, awaited between step 7's request and its apply.
    wait: Option<ClearsWait>,
    /// V's cleared records, for Bk or Bp.
    cleared: Vec<IndexWrite>,
    /// The second files barrier's infos (d2), for Bk or Bp.
    d2: Option<DirtyFiles>,
}

/// W's flush of one freeze, or one index-only write.
pub struct FlushMachine<D: StateDelta> {
    flush_id: u64,
    full: Option<Full<D>>,
    /// A freeze that prunes (`fFlushForPrune`: D ≠ ∅).
    prune: Option<Prune>,
    /// The dirty block-index records in B1's batch; taken by B1.
    index: Option<FrozenIndex>,
    always: bool,
    copy_point: bool,
    /// The files barrier's infos, for B1.
    d1: Option<DirtyFiles>,
    /// Step 3b ran: the gate was opened, or had no target.
    gated: bool,
    /// A subscriber wait the next step runs behind (H7): step 3b's gate, or step 6's acks.
    awaiting: Option<Awaiting>,
    /// `None` once done, stopped or crashed.
    next: Option<FlushStep>,
    /// Step 11's live-copy barrier record, for the release's report (CH5-5 §2.2).
    #[cfg(feature = "test-hooks")]
    live_copy: Option<dashd_store::livecopy::CopyPointSnapshot>,
    /// A test's scripted flush (CH5-5 §6.2's `JobDone`): the tickets it carries.
    #[cfg(feature = "test-hooks")]
    scripted: Option<Vec<u64>>,
}

/// W's waits on the subscribers (§4.2 steps 3b and 6).
enum Awaiting {
    Gate(HubWait),
    Acks(HubWait),
}

impl<D: StateDelta> FlushMachine<D> {
    pub fn new(packet: FreezePacket<D>) -> Self {
        let FreezePacket {
            flush_id,
            coins,
            old,
            delta,
            index,
            presumed_effects_seq,
            tip_seq,
            mode,
            prune,
            copy_point,
            #[cfg(feature = "test-hooks")]
            causes,
            ..
        } = packet;
        let (changed, count) = (coins.coins().dirty_len() as u64, coins.coins().len() as u64);
        #[cfg(feature = "test-hooks")]
        let scripted = causes
            .contains(super::FlushCauses::SCRIPTED)
            .then(|| dashd_store::livecopy::COUNTERS.scripted_freeze());
        Self {
            flush_id,
            full: Some(Full {
                new: coins.tip(),
                generation: coins.generation(),
                coins: Some(coins),
                old,
                delta: Some(delta),
                presumed_effects_seq,
                tip_seq,
                split: false,
                cursor: LayerPos::default(),
                sub_batches: 0,
                changed,
                count,
                timer: None,
                refs: Vec::new(),
            }),
            prune: prune.filter(|d| !d.files.is_empty()).map(|decision| Prune {
                decision,
                bound: 0,
                lock: None,
                selection: Vec::new(),
                wait: None,
                cleared: Vec::new(),
                d2: None,
            }),
            index: Some(index),
            always: mode == super::FlushStateMode::Always,
            copy_point,
            d1: None,
            gated: false,
            awaiting: None,
            #[cfg(feature = "test-hooks")]
            live_copy: None,
            #[cfg(feature = "test-hooks")]
            scripted,
            next: Some(FlushStep::Space),
        }
    }

    // Core: node/blockstorage.cpp:923 at v24.0.0 (`WriteReindexing(false)`)
    /// The reindex's clear (OD-CH5-57): `w`'s records, the files' infos and `last_file` in one
    /// Durable batch with `reindexing` erased, after the files barrier. It writes no coins, evo
    /// state, tip or marker, checks no space, logs no bench line and rolls no crash.
    pub fn reindex_clear(w: IndexOnlyWrite) -> Self {
        Self {
            next: Some(FlushStep::ReindexClear),
            ..Self::index_only(w)
        }
    }

    pub fn index_only(w: IndexOnlyWrite) -> Self {
        Self {
            flush_id: w.flush_id,
            full: None,
            prune: None,
            index: Some(w.index),
            always: w.always,
            copy_point: w.copy_point,
            d1: None,
            gated: false,
            awaiting: None,
            #[cfg(feature = "test-hooks")]
            live_copy: None,
            #[cfg(feature = "test-hooks")]
            scripted: None,
            next: Some(FlushStep::Space),
        }
    }

    /// The tickets of a test's scripted cause, if the job carries one.
    #[cfg(feature = "test-hooks")]
    pub fn scripted(&self) -> Option<Vec<u64>> {
        self.scripted.clone()
    }

    #[cfg(feature = "crash")]
    pub(crate) fn signal_requirement(&self) -> (bool, Option<BlockRef>) {
        (self.full.is_some() || self.always, self.full.as_ref().map(|f| f.new))
    }

    pub fn flush_id(&self) -> u64 {
        self.flush_id
    }

    /// The step the next [`step`](Self::step) runs; `None` once done, stopped or crashed.
    pub fn next_step(&self) -> Option<FlushStep> {
        self.next
    }

    /// Closes the coins timer a split flush holds between its sub-batches, on a step that failed
    /// or was refused, or a job the driver drops. Core's `Timer` logs its completed line on every
    /// exit from its scope: on this flush's failure, after the `HandleError` lines and before its
    /// report; on a refused or dropped step, after the report of the store that tripped the latch
    /// (BL-554).
    // Core: validation.cpp:3090-3106, :3127-3129 at v24.0.0; logging/timer.h:42-49
    pub(super) fn close_held_timer(&mut self, obs: &dyn FlushObserver) {
        if let Some(timer) = self.full.as_mut().and_then(|f| f.timer.take()) {
            timer.done(obs);
        }
    }

    /// Parks W until V answers step 7's request or drops it, or until a subscriber W waits on
    /// acks, rewinds or closes, registered with the latch: the driver's wait after
    /// [`Step::Waiting`].
    ///
    /// # Errors
    ///
    /// [`Fatal`] once the latch has tripped with no answer.
    pub fn park(&self, latch: &GlobalFailStop) -> Result<(), Fatal> {
        if let Some(Awaiting::Gate(w) | Awaiting::Acks(w)) = &self.awaiting {
            return w.park(latch);
        }
        match self.prune.as_ref().and_then(|p| p.wait.as_ref()) {
            Some(wait) => wait.park(latch),
            None => Ok(()),
        }
    }

    /// W waits on subscribers: step 3b's gate or step 6's acks (the seam's pump runs them).
    pub fn awaits_subscribers(&self) -> bool {
        self.awaiting.is_some()
    }

    /// Runs the next step.
    ///
    /// # Errors
    ///
    /// [`Abort`] when a store call fails or the disk is too full, and that failure tripped the
    /// latch (a refused call is [`Step::Refused`]); the machine is done. Its registration window
    /// is still open: the driver closes it after the report (BL-554).
    pub fn step<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &mut FlushEnv<'_, E, F, T>,
    ) -> Result<Step, Abort> {
        let Some(at) = self.next.take() else {
            return Ok(Step::Done);
        };
        let ran = match self.run(at, env) {
            Ok(step) => Ok(step),
            Err(halt) => {
                // After the failure's `HandleError` lines (none for a refused call), before any
                // report.
                self.close_held_timer(env.obs);
                if halt.refused {
                    Ok(Step::Refused)
                } else {
                    Self::failed(halt, env)
                }
            }
        };
        // D35: registrations wait from step 3b through the prune's apply.
        if matches!(ran, Ok(Step::Released(_) | Step::Refused | Step::Done)) {
            env.hub.end_flush(self.flush_id);
        }
        ran
    }

    /// A step's failure: a store failure latched in the guard; a space check's latches here,
    /// unless another failure came first, and then that one's caller reports. Until the driver's
    /// report, this takes only report locks (CH3b D222).
    fn failed<E: KvEngine, F: FlatFs, T: EngineTuning>(
        halt: Halt,
        env: &FlushEnv<'_, E, F, T>,
    ) -> Result<Step, Abort> {
        let latched = env.engine.latch().trip(Failure {
            kind: halt.kind,
            site: FLUSH_SITE,
            message: halt.abort.log.clone(),
        });
        if !latched && halt.op.is_none() {
            return Ok(Step::Refused);
        }
        if let Some(op) = halt.op {
            env.obs.mark(ObsMark::StoreFailed {
                op,
            });
        }
        env.obs.mark(ObsMark::Abort {
            message: halt.abort.log.clone(),
        });
        Err(halt.abort)
    }

    fn run<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        at: FlushStep,
        env: &mut FlushEnv<'_, E, F, T>,
    ) -> Result<Step, Halt> {
        let engine = env.engine;
        let obs = env.obs;
        let s = env.cfg.sub_batch;
        let capacity = batch_capacity(env.tuning, s);
        // H7: the step runs once every subscriber W waits on has answered, or is closing.
        let answered = match &self.awaiting {
            None => true,
            Some(Awaiting::Gate(_)) => env.hub.gate_done(self.flush_id),
            Some(Awaiting::Acks(_)) => env.hub.acks_done(self.flush_id),
        };
        if !answered {
            self.next = Some(at);
            return Ok(Step::Waiting);
        }
        self.awaiting = None;
        match at {
            FlushStep::Space => {
                if let Some(f) = &self.full {
                    obs.mark(ObsMark::FlushBegin {
                        flush: self.flush_id,
                        old: f.old.map(|b| b.hash),
                        new: f.new.hash,
                    });
                }
                check_space(env.fs, &env.cfg.blocks_dir, 0)?;
                if let Some(f) = &self.full {
                    check_space(env.fs, &env.cfg.data_dir, DISK_BYTES_PER_ENTRY * f.count)?;
                }
                // T13 and T19: step 7 before the files barrier and B1.
                let early = self.prune.is_some() && planted!(engine.planted(), T13 | T19);
                self.next = Some(if early {
                    FlushStep::PruneSelect
                } else {
                    FlushStep::Files
                });
            }
            FlushStep::Files => {
                let timer = BenchTimer::start(obs, FILES_TIMER.into());
                let d1 = match planted_barrier(engine, env.files, self.full.is_some()) {
                    Some(d1) => d1?,
                    None => files_barrier(env.files, "block files barrier")?,
                };
                timer.done(obs);
                self.d1 = Some(d1);
                let presumed = self.full.as_ref().map_or(0, |f| f.presumed_effects_seq);
                self.next =
                    Some(if presumed > env.covered_seq && !planted!(engine.planted(), T29) {
                        FlushStep::PresumedBarrier
                    } else {
                        FlushStep::B1
                    });
            }
            FlushStep::PresumedBarrier => {
                let seq = self.full.as_ref().expect("a full flush").presumed_effects_seq;
                engine.sync_wal().map_err(|e| Halt::system(obs, "sync_wal", &e))?;
                env.covered_seq = seq;
                self.next = Some(FlushStep::B1);
            }
            FlushStep::B1 => {
                if !self.gated
                    && let Some(f) = &self.full
                {
                    // Step 3b (§4.4.1 rule 4): a backward B1 waits until no mandatory locator
                    // strictly descends from `new`. X19: B1 without the gate.
                    self.gated = true;
                    if !planted!(engine.planted(), X19)
                        && !env.hub.open_rewind_gate(self.flush_id, f.new).is_empty()
                    {
                        self.awaiting = Some(Awaiting::Gate(env.hub.waiter()));
                        self.next = Some(at);
                        return Ok(Step::Waiting);
                    }
                    if planted!(engine.planted(), T10) {
                        // T10: step 5 before B1 has returned; W waits for the acks first.
                        if !env.hub.publish_durable(self.flush_id, f.new, f.tip_seq).is_empty() {
                            self.awaiting = Some(Awaiting::Acks(env.hub.waiter()));
                            self.next = Some(at);
                            return Ok(Step::Waiting);
                        }
                    }
                }
                self.b1(env)?;
            }
            FlushStep::Durable => {
                if let Some(f) = &self.full {
                    // Step 5 captures; step 6 waits for the captured set's acks (§4.4.1 rule 1).
                    // T10 published before B1.
                    if !planted!(engine.planted(), T10)
                        && !env.hub.publish_durable(self.flush_id, f.new, f.tip_seq).is_empty()
                    {
                        self.awaiting = Some(Awaiting::Acks(env.hub.waiter()));
                    }
                    if planted!(engine.planted(), X14) {
                        // X14: the next effect, written after the freeze, counted as covered.
                        env.covered_seq = env.covered_seq.max(f.presumed_effects_seq + 1);
                    }
                }
                obs.mark(ObsMark::Durable {
                    flush: self.flush_id,
                });
                let early = planted!(engine.planted(), T13 | T19);
                self.next = Some(if self.prune.is_some() && !early {
                    FlushStep::PruneSelect
                } else {
                    self.coins_next(env.cfg)
                });
            }
            FlushStep::PruneSelect => {
                let new = self.full.as_ref().expect("a full flush").new;
                let p = self.prune.as_mut().expect("a prune");
                let d = &p.decision;
                // The actual locks, once the captured set has committed (DEC-64).
                let (last_prune, _) = prune_lock_bound(d.tip_height, env.hub.actual_locks(&new));
                p.bound = d.rule().bound_at(d.tip_height, last_prune);
                p.lock = (last_prune < d.tip_height).then_some(last_prune);
                let bound = p.bound;
                // Never the selector again: a subset of D (T39).
                p.selection = rerun_selector(engine, env.files, d, d.tip_height)
                    .unwrap_or_else(|| env.files.read(|f| final_selection(f, &d.files, bound)));
                if p.selection.is_empty() {
                    self.apply_selection(env)?;
                    return Ok(Step::Progress(at));
                }
                // V clears at the tip the job froze at (CH3b D244); `highest` and `rule` go with
                // the request for the trace and the model W.
                let highest = env.files.read(|f| {
                    p.selection.iter().filter_map(|&n| f.file_info(n)).map(|i| i.height_last).max()
                });
                let (req, wait) = PruneClears::new(
                    self.flush_id,
                    p.selection.clone(),
                    highest.unwrap_or(0),
                    d.rule(),
                );
                p.wait = Some(wait);
                self.next = Some(FlushStep::PruneApply);
                env.hub.awaits_v(self.flush_id, true);
                return Ok(Step::PruneClears(req));
            }
            FlushStep::PruneApply => {
                let p = self.prune.as_mut().expect("a prune");
                let polled = p.wait.as_ref().expect("step 7 asked V").poll();
                if !matches!(polled, Polled::Pending) {
                    env.hub.awaits_v(self.flush_id, false);
                }
                match polled {
                    Polled::Pending => {
                        self.next = Some(FlushStep::PruneApply);
                        return Ok(Step::Waiting);
                    }
                    Polled::Dropped => return Err(Halt::clears_dropped()),
                    Polled::Ready(ClearsAnswer::Cleared(cleared)) => p.cleared = cleared,
                    Polled::Ready(ClearsAnswer::Declined) if !planted!(engine.planted(), X33) => {
                        self.declined(env)?;
                        return Ok(Step::Progress(at));
                    }
                    // X33: the selection pruned with nothing cleared.
                    Polled::Ready(ClearsAnswer::Declined) => {}
                }
                self.apply_selection(env)?;
            }
            FlushStep::SubBatch(i) => {
                let f = self.full.as_mut().expect("a full flush");
                let mut b = engine.batch_with_capacity(capacity);
                let mut refs = std::mem::take(&mut f.refs);
                let (end, full) = put_dirty(
                    &mut b,
                    f.layer(),
                    f.cursor,
                    Some((s, &mut engine.batch())),
                    &mut refs,
                );
                f.refs = refs;
                if !full {
                    // The last chunk goes into Bk. T18 and T26 skip the barrier.
                    let barrier = f.sub_batches > 0 && !planted!(engine.planted(), T18 | T26);
                    self.next = Some(if barrier {
                        FlushStep::PreBkBarrier
                    } else {
                        self.before_bk()
                    });
                    return Ok(Step::Progress(at));
                }
                if f.timer.is_none() {
                    f.timer = Some(coins_timer(obs, f.count, f.layer().allocated_bytes()));
                }
                log_batch(obs, "partial", &b);
                engine.write(b, Commit::Buffered).map_err(|e| Halt::system(obs, "write", &e))?;
                f.cursor = end;
                f.sub_batches += 1;
                if env.crash.roll() {
                    log(obs, LogCat::Always, CRASH_MESSAGE.into());
                    return Ok(Step::Crash);
                }
                self.next = Some(FlushStep::SubBatch(i + 1));
            }
            FlushStep::PreBkBarrier => {
                engine.sync_wal().map_err(|e| Halt::system(obs, "sync_wal", &e))?;
                self.next = Some(self.before_bk());
            }
            FlushStep::PruneBarrier => {
                let d2 = files_barrier(env.files, "prune files barrier")?;
                self.prune.as_mut().expect("a prune").d2 = Some(d2);
                self.next = Some(match &self.full {
                    Some(f) if f.split => FlushStep::Bk,
                    _ => FlushStep::Bp,
                });
            }
            FlushStep::Bk => {
                let mut b = engine.batch_with_capacity(capacity);
                if self.pruned() {
                    self.put_clears(&mut b);
                }
                let f = self.full.as_mut().expect("a full flush");
                let mut refs = std::mem::take(&mut f.refs);
                put_dirty(&mut b, f.layer(), f.cursor, None, &mut refs);
                f.refs = refs;
                Meta::put_tip(&mut b, &f.new.hash);
                Meta::erase_head_blocks(&mut b);
                if planted!(engine.planted(), T3 | T4) {
                    // T3 and T4: the evo state in Bk.
                    f.delta.take().expect("kept for Bk").write_b1(&mut b);
                    Meta::put_evo_tip(&mut b, &f.new.hash);
                }
                if planted!(engine.planted(), T11 | T18 | T34) {
                    // T11, T18 and T34: Bk Buffered.
                    engine
                        .write(b, Commit::Buffered)
                        .map_err(|e| Halt::system(obs, "write", &e))?;
                } else {
                    let written = write_final(engine, obs, b, f);
                    if let Some(p) = &self.prune
                        && written.is_err()
                    {
                        unlink_after_failure(engine, env.files, obs, &p.selection);
                    }
                    written?;
                }
                if planted!(engine.planted(), T24) {
                    // T24: the evo state after Bk, as Core commits EvoDB after the coins.
                    let mut b = engine.batch_with_capacity(capacity);
                    f.delta.take().expect("kept past Bk").write_b1(&mut b);
                    Meta::put_evo_tip(&mut b, &f.new.hash);
                    engine
                        .write(b, Commit::Buffered)
                        .map_err(|e| Halt::system(obs, "write", &e))?;
                }
                self.next = Some(self.after_writes(env.cfg));
            }
            FlushStep::Bp => {
                let mut b = engine.batch();
                self.put_clears(&mut b);
                engine.write(b, Commit::Durable).map_err(|e| Halt::system(obs, "write", &e))?;
                self.next = Some(self.after_writes(env.cfg));
            }
            FlushStep::AfterBk => {
                if self.full.is_some() {
                    env.tuning.after_bk(engine).map_err(|e| Halt::system(obs, "after_bk", &e))?;
                }
                if self.always && env.cfg.live_copy {
                    self.live_copy_barrier(env)?;
                }
                self.next = self.tail_after(env.cfg, at);
            }
            FlushStep::Release => {
                // Before `FlushDone`: V asserts it holds the last reference (§2.5).
                let coins = self.full.as_mut().map(|f| {
                    f.coins = None;
                    CoinsWritten {
                        generation: f.generation,
                        new: f.new,
                        split: f.split,
                        sub_batches: f.sub_batches,
                        changed: f.changed,
                        count: f.count,
                    }
                });
                let report = FlushReport {
                    flush_id: self.flush_id,
                    coins,
                    epoch: engine.write_epoch(),
                    #[cfg(feature = "test-hooks")]
                    live_copy: self.live_copy.take(),
                };
                self.next = self.tail_after(env.cfg, at);
                return Ok(Step::Released(report));
            }
            FlushStep::ReindexClear => {
                // Core's `WriteReindexing(false)` makes no block-file sync: with no block or undo
                // byte written, neither does the clear. Read in the clear's own job, before its
                // batch.
                let unwritten =
                    env.files.mutate(|f| Ok(f.nothing_to_sync().then(|| f.last_file())));
                let d1 = match unwritten.map_err(|e| Halt::files_at(&e, "block files barrier"))? {
                    Some(last_file) => DirtyFiles {
                        infos: Vec::new(),
                        last_file,
                    },
                    None => files_barrier(env.files, "block files barrier")?,
                };
                let (mut b, _, _) = self.index.take().expect("one write").into_parts::<E::Batch>();
                put_files(&mut b, &d1);
                Meta::put_reindexing(&mut b, false);
                engine.write(b, Commit::Durable).map_err(|e| Halt::system(obs, "write", &e))?;
                self.next = Some(self.after_writes(env.cfg));
            }
            FlushStep::Unlink => {
                // Core: validation.cpp:3074-3079 at v24.0.0, after the index write that cleared the
                // files' blocks: here Bk or Bp.
                unlink(env.files, obs, &self.prune.as_ref().expect("a prune").selection)?;
                self.next = self.tail_after(env.cfg, at);
            }
        }
        Ok(Step::Progress(at))
    }

    /// Step 7's apply (§4.2): prunes the selection's files and re-arms an automatic check that the
    /// selection leaves short of a target D had met (T40); then the selection's mark, and the
    /// coins' next step.
    fn apply_selection<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &FlushEnv<'_, E, F, T>,
    ) -> Result<(), Halt> {
        let p = self.prune.as_ref().expect("a prune");
        let automatic = p.decision.manual.is_none();
        let (target_unmet, rearmed) = env
            .files
            .mutate(|f| {
                for &file in &p.selection {
                    f.prune_one_block_file(file);
                }
                let unmet = automatic && !f.prune_target_met(p.decision.target);
                // T40: no re-arm.
                let rearm = unmet && p.decision.met_target && !planted!(env.engine.planted(), T40);
                if rearm {
                    f.rearm_check_for_pruning();
                }
                Ok((unmet, rearm))
            })
            .map_err(|e| Halt::files_at(&e, "prune"))?;
        env.obs.mark(ObsMark::PruneSelected {
            flush: self.flush_id,
            files: p.selection.clone(),
            bound: p.bound,
            rearmed,
            target_unmet,
            lock: p.lock,
        });
        if !p.selection.is_empty() && planted!(env.engine.planted(), T5) {
            // T5: Core's unlink, before the coins; the tail's unlink then finds nothing.
            unlink(env.files, env.obs, &p.selection)?;
        }
        self.next = Some(self.after_selection(env));
        Ok(())
    }

    /// V declined step 7's selection (DEC-211 as DEC-1604 amends it): its working tip is not the
    /// tip the job froze at. V waits for every prune inside its call (CH3b D244), so this is a
    /// guard no node path reaches. This flush prunes nothing (no clears, no second files barrier,
    /// no Bp, no unlink), and the automatic check is armed again, so the next flush selects at
    /// V's tip.
    fn declined<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &FlushEnv<'_, E, F, T>,
    ) -> Result<(), Halt> {
        let p = self.prune.as_mut().expect("a prune");
        env.files
            .mutate(|f| {
                f.rearm_check_for_pruning();
                Ok(())
            })
            .map_err(|e| Halt::files_at(&e, "prune"))?;
        env.obs.mark(ObsMark::PruneDeclined {
            flush: self.flush_id,
            files: std::mem::take(&mut p.selection),
        });
        self.next = Some(self.after_selection(env));
        Ok(())
    }

    /// The step after step 7: the coins' next, or the files barrier for T13 and T19, which
    /// select before it.
    fn after_selection<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &self,
        env: &FlushEnv<'_, E, F, T>,
    ) -> FlushStep {
        if planted!(env.engine.planted(), T13 | T19) {
            FlushStep::Files
        } else {
            self.coins_next(env.cfg)
        }
    }

    /// Step 7 selected files.
    fn pruned(&self) -> bool {
        self.prune.as_ref().is_some_and(|p| !p.selection.is_empty())
    }

    /// Step 10's prune half, in Bk or Bp: V's cleared records, d2's infos and `last_file`, and
    /// `meta.pruned_files`.
    fn put_clears(&self, b: &mut impl KvBatch) {
        let p = self.prune.as_ref().expect("a prune");
        put_records(b, &p.cleared);
        put_files(b, p.d2.as_ref().expect("the second files barrier ran"));
        Meta::put_pruned_files(b, true);
    }

    /// After step 5, or step 7: the split flush's sub-batches; else the second files barrier if
    /// step 7 selected files, then Bp; else the tail.
    fn coins_next(&self, cfg: &FlushConfig) -> FlushStep {
        match &self.full {
            Some(f) if f.split => FlushStep::SubBatch(0),
            _ if self.pruned() => FlushStep::PruneBarrier,
            _ => self.after_writes(cfg),
        }
    }

    /// The step before a split flush's Bk.
    fn before_bk(&self) -> FlushStep {
        if self.pruned() {
            FlushStep::PruneBarrier
        } else {
            FlushStep::Bk
        }
    }

    /// Step 4 inside the index pair (`index_timed`), so a failed write closes it too.
    fn b1<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &mut FlushEnv<'_, E, F, T>,
    ) -> Result<(), Halt> {
        let obs = env.obs;
        index_timed(obs, || self.b1_writes(env))?;
        self.next = Some(FlushStep::Durable);
        Ok(())
    }

    /// Step 4's writes: the index, the files' infos and the evo state, and either all of F's coins
    /// at `meta.tip = new` (one-batch) or the marker (split).
    fn b1_writes<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &mut FlushEnv<'_, E, F, T>,
    ) -> Result<(), Halt> {
        let (engine, obs, s) = (env.engine, env.obs, env.cfg.sub_batch);
        let capacity = batch_capacity(env.tuning, s);
        let mut d1 = self.d1.take().expect("the files barrier ran");
        if planted!(engine.planted(), T14) {
            // T14: B1 drops the dirty `block_files` records.
            d1.infos.clear();
        }
        // `copy` is V's records alone: T13 and T19 never combine with T3, T4, T24, T20 or T21,
        // since an engine plants one bug at most.
        let (mut b, mut bound, copy) =
            self.index.take().expect("B1 runs once").into_parts::<E::Batch>();
        let pruned = self.prune.as_ref().filter(|p| !p.selection.is_empty());
        let mut pruned_in_b1 = false;
        if let Some(p) = pruned {
            if planted!(engine.planted(), T13) {
                // T13: the clears and `meta.pruned_files` in B1.
                put_records(&mut b, &p.cleared);
                pruned_in_b1 = true;
                bound = None;
            } else if planted!(engine.planted(), T19) {
                // T19: B1 omits what the prune modified, for Bk or Bp to write.
                b = engine.batch_with_capacity(capacity);
                bound = None;
                let kept = copy.iter().filter(|w| !p.cleared.iter().any(|c| c.hash == w.hash));
                put_records(&mut b, kept);
                d1.infos.retain(|(file, _)| !p.selection.contains(file));
            }
        }
        // After the records V put at the freeze: the rest of Core's `WriteBatchSync`, and its bytes.
        let files = |b: &mut E::Batch| {
            let before = b.size_bytes();
            put_files(b, &d1);
            if pruned_in_b1 {
                Meta::put_pruned_files(b, true);
            }
            b.size_bytes() - before
        };
        let Some(f) = &mut self.full else {
            let infos = files(&mut b);
            assert_fits(&b, bound, infos);
            return engine.write(b, Commit::Durable).map_err(|e| Halt::system(obs, "write", &e));
        };
        let infos = files(&mut b);
        f.delta.as_ref().expect("B1 runs once").write_b1(&mut b);
        Meta::put_evo_tip(&mut b, &f.new.hash);
        // Core: txdb.cpp:152 at v24.0.0, one batch iff it never passes S, so no partial batch is
        // written. Here S is passed by B1's records plus the coins, not Core's marker plus the
        // coins, so a flush of many index records can split where Core's does not (ST3b-D1).
        // Whether it does is known before any coin is put: B1 holds the records once.
        let mut refs = std::mem::take(&mut f.refs);
        let taken = take_entries(
            f.layer(),
            LayerPos::default(),
            b.size_bytes(),
            Some((s, &mut engine.batch())),
            refs_buffer(&mut refs, f.layer()),
        );
        let split = taken.passed;
        // T3, T4 and T24 write a split flush's evo state later.
        let evo_later = split && planted!(engine.planted(), T3 | T4 | T24);
        if split {
            // Under the marker B1 holds no coins.
            f.refs = keep_refs(taken.refs);
            f.split = true;
            if evo_later {
                b = engine.batch_with_capacity(capacity);
                bound = None;
                put_records(&mut b, &copy);
                files(&mut b);
            }
            if !planted!(engine.planted(), T3) {
                // T20 and T21 name a block V has not connected.
                let new = unapplied(engine, &copy, f.new.height).unwrap_or(f.new.hash);
                if planted!(engine.planted(), T20) {
                    Meta::put_evo_tip(&mut b, &new);
                }
                Meta::put_head_blocks(&mut b, &new, f.old.as_ref().map(|o| &o.hash));
                Meta::erase_tip(&mut b);
            }
            let commit = if planted!(engine.planted(), T17) {
                Commit::Buffered
            } else {
                Commit::Durable
            };
            assert_fits(&b, bound, infos);
            evo_timed::<D, _>(obs, || {
                engine.write(b, commit).map_err(|e| Halt::system(obs, "write", &e))
            })?;
        } else {
            f.refs = keep_refs(put_taken(&mut b, f.layer(), taken));
            Meta::put_tip(&mut b, &f.new.hash);
            Meta::erase_head_blocks(&mut b);
            assert_fits(&b, bound, infos);
            evo_timed::<D, _>(obs, || write_final(engine, obs, b, f))?;
        }
        if !evo_later {
            f.delta = None;
        }
        if planted!(engine.planted(), T1) {
            // T1: the files barrier after B1.
            let d1 = files_barrier(env.files, "block files barrier")?;
            let mut b = engine.batch_with_capacity(capacity);
            put_files(&mut b, &d1);
            engine.write(b, Commit::Durable).map_err(|e| Halt::system(obs, "write", &e))?;
        }
        Ok(())
    }

    /// Step 11's live-copy barrier (A1 §2.9; CH5-5 C3): the tuning's, which in test-hooks builds
    /// snapshots the live-copy counters inside it, while V is parked in the copy point and W runs
    /// this step (§2.2); the snapshot and the super versions the barrier ended at go to the
    /// release's report, and the verdict to the record of every barrier's.
    fn live_copy_barrier<E: KvEngine, F: FlatFs, T: EngineTuning>(
        &mut self,
        env: &FlushEnv<'_, E, F, T>,
    ) -> Result<(), Halt> {
        #[cfg(feature = "test-hooks")]
        let mut tripwire = None;
        let verdict = {
            #[cfg(feature = "test-hooks")]
            let mut snapshot = || tripwire = Some(dashd_store::livecopy::COUNTERS.tripwire());
            #[cfg(not(feature = "test-hooks"))]
            let mut snapshot = || {};
            env.tuning.live_copy_barrier(env.engine, &mut snapshot)
        }
        .map_err(|e| Halt::system(env.obs, "live_copy_barrier", &e))?;
        #[cfg(feature = "test-hooks")]
        {
            let super_versions = verdict.iter().flat_map(|v| &v.cfs);
            self.live_copy = Some(dashd_store::livecopy::CopyPointSnapshot {
                tripwire: tripwire.expect("the barrier ran its snapshot"),
                super_versions: super_versions.map(|v| (v.cf, v.super_version)).collect(),
            });
            if let Some(verdict) = verdict {
                dashd_store::livecopy::COUNTERS.record_verdict(verdict);
            }
        }
        #[cfg(not(feature = "test-hooks"))]
        let _ = verdict;
        Ok(())
    }

    /// Whether step 11 includes the engine's hook or the live-copy barrier.
    fn needs_after_bk(&self, cfg: &FlushConfig) -> bool {
        self.full.is_some() || (self.always && cfg.live_copy)
    }

    /// Whether they run before the release: V takes a copy point's snapshot once it sees the
    /// release, so the hook has run by then (E-b1.8), and an ALWAYS flush under the live-copy rule
    /// is reported only after its barrier.
    fn after_bk_first(&self, cfg: &FlushConfig) -> bool {
        self.needs_after_bk(cfg) && (self.copy_point || (self.always && cfg.live_copy))
    }

    /// The steps after the last durable write, in order: step 12's unlink if step 7 selected
    /// files, before the release, as Core's `FlushStateToDisk` unlinks before it returns
    /// (`validation.cpp:3080-3085` at v24.0.0) and V waits for every prune (CH3b D244); then
    /// step 11's release, with the engine's hook after it, or before it for a copy point and a
    /// live-copy ALWAYS (E-b1.8).
    fn tail(&self, cfg: &FlushConfig) -> impl Iterator<Item = FlushStep> {
        let unlink = self.pruned().then_some(FlushStep::Unlink);
        let (first, second) = if self.after_bk_first(cfg) {
            (FlushStep::AfterBk, Some(FlushStep::Release))
        } else {
            (FlushStep::Release, self.needs_after_bk(cfg).then_some(FlushStep::AfterBk))
        };
        [unlink, Some(first), second].into_iter().flatten()
    }

    /// The step after the last durable write.
    fn after_writes(&self, cfg: &FlushConfig) -> FlushStep {
        self.tail(cfg).next().expect("the release")
    }

    /// The step after `done` in the [`tail`](Self::tail).
    fn tail_after(&self, cfg: &FlushConfig, done: FlushStep) -> Option<FlushStep> {
        let mut tail = self.tail(cfg);
        tail.find(|&s| s == done).expect("a step of the tail");
        tail.next()
    }
}

/// BL-511: B1 never outgrows what V sized it to (`bound`), its files' `infos` bytes aside. A
/// debug assertion: a release build checks nothing, and a short bound only regrows the batch.
fn assert_fits(b: &impl KvBatch, bound: Option<usize>, infos: usize) {
    debug_assert!(
        bound.is_none_or(|u| b.size_bytes() <= u.saturating_add(infos)),
        "B1 outgrew its bound"
    );
}

/// A files barrier, d1 or step 10's d2: syncs the block and undo files and takes their dirty
/// infos.
fn files_barrier<F: FlatFs>(files: &GuardedFiles<F>, op: &'static str) -> Result<DirtyFiles, Halt> {
    files.mutate(|files| files.sync_and_take_dirty_infos()).map_err(|e| Halt::files_at(&e, op))
}

/// Step 12: the pruned files' unlink, in a best-effort region. A failed removal or directory sync
/// is logged and left; only a refusal after an earlier failure stops here.
fn unlink<F: FlatFs>(
    files: &GuardedFiles<F>,
    obs: &dyn FlushObserver,
    selection: &[u32],
) -> Result<(), Halt> {
    let timer = BenchTimer::start(obs, "unlink pruned files".into());
    obs.mark(ObsMark::BestEffortBegin);
    let unlinked = files.mutate(|f| f.unlink_pruned_files(selection));
    obs.mark(ObsMark::BestEffortEnd);
    unlinked.map_err(|e| Halt::files_at(&e, "unlink"))?;
    timer.done(obs);
    Ok(())
}

/// T25: the unlink after a failed Bk. The failure tripped the latch, which refuses every later
/// unlink through the guard, so the bug's unlink goes past it.
#[cfg(feature = "planted-bugs")]
fn unlink_after_failure<E: KvEngine, F: FlatFs>(
    engine: &GuardedEngine<E>,
    files: &GuardedFiles<F>,
    obs: &dyn FlushObserver,
    selection: &[u32],
) {
    if engine.planted() == Some(crate::Planted::T25) {
        obs.mark(ObsMark::BestEffortBegin);
        let _ = files.unguarded(|f| f.unlink_pruned_files(selection));
        obs.mark(ObsMark::BestEffortEnd);
    }
}

#[cfg(not(feature = "planted-bugs"))]
fn unlink_after_failure<E: KvEngine, F: FlatFs>(
    _: &GuardedEngine<E>,
    _: &GuardedFiles<F>,
    _: &dyn FlushObserver,
    _: &[u32],
) {
}

/// T39: an automatic check's selector run again at step 7 against `last_prune`, with W's
/// inputs (no `nPruneAfterHeight`, not in IBD); `None` for the real selection.
#[cfg(feature = "planted-bugs")]
fn rerun_selector<E: KvEngine, F: FlatFs>(
    engine: &GuardedEngine<E>,
    files: &GuardedFiles<F>,
    d: &PruneDecision,
    last_prune: u32,
) -> Option<Vec<u32>> {
    if engine.planted() != Some(crate::Planted::T39) || d.manual.is_some() {
        return None;
    }
    let last_prune = i32::try_from(last_prune).unwrap_or(i32::MAX);
    let plan = files.read(|f| {
        f.plan_files_to_prune(
            d.target,
            0,
            d.min_blocks_to_keep,
            Some(d.tip_height),
            last_prune,
            false,
        )
    });
    Some(plan.files)
}

#[cfg(not(feature = "planted-bugs"))]
fn rerun_selector<E: KvEngine, F: FlatFs>(
    _: &GuardedEngine<E>,
    _: &GuardedFiles<F>,
    _: &PruneDecision,
    _: u32,
) -> Option<Vec<u32>> {
    None
}

/// The files barrier as T1, T2, T6 and T9 plant it, or `None` for the real one.
#[cfg(feature = "planted-bugs")]
fn planted_barrier<E: KvEngine, F: FlatFs>(
    engine: &GuardedEngine<E>,
    files: &GuardedFiles<F>,
    full: bool,
) -> Option<Result<DirtyFiles, Halt>> {
    use crate::Planted::{T1, T2, T6, T9};
    use dashd_store::flatfile::BlockFiles;
    let every = |f: &BlockFiles<F>| DirtyFiles {
        infos: f.infos().iter().enumerate().map(|(n, i)| (n as u32, *i)).collect(),
        last_file: f.last_file(),
    };
    let r = match (engine.planted()?, full) {
        // T1 runs it after B1; T2 writes the index-only batch without it.
        (T1, true) | (T2, false) => Ok(DirtyFiles {
            infos: Vec::new(),
            last_file: files.read(BlockFiles::last_file),
        }),
        // T6: Core's `FlushBlockFile`, the current pair only; every file's infos.
        (T6, _) => files.mutate(|f| {
            f.flush_block_file(false, false)?;
            Ok(every(f))
        }),
        // T9: a failed barrier ignored, unlatched; every file's infos.
        (T9, _) => files.mutate(|f| Ok(f.sync_and_take_dirty_infos().unwrap_or_else(|_| every(f)))),
        _ => return None,
    };
    Some(r.map_err(|e| Halt::files_at(&e, "block files barrier")))
}

#[cfg(not(feature = "planted-bugs"))]
fn planted_barrier<E: KvEngine, F: FlatFs>(
    _: &GuardedEngine<E>,
    _: &GuardedFiles<F>,
    _: bool,
) -> Option<Result<DirtyFiles, Halt>> {
    None
}

/// T20 and T21: the highest block above `height` the dirty index holds with data, accepted but
/// not in F, for the marker (and with T20 the evo state) to name.
#[cfg(feature = "planted-bugs")]
fn unapplied<E: KvEngine>(
    engine: &GuardedEngine<E>,
    index: &[IndexWrite],
    height: u32,
) -> Option<BlockHash> {
    use crate::Planted::{T20, T21};
    use dash_chain::{BlockIndexRecord, Status};
    if !matches!(engine.planted(), Some(T20 | T21)) {
        return None;
    }
    index
        .iter()
        .filter_map(|w| Some((BlockIndexRecord::decode(&w.bytes).ok()?, w.hash)))
        .filter(|(r, _)| r.height > height && r.status.has(Status::HAVE_DATA))
        .max_by_key(|(r, _)| r.height)
        .map(|(_, hash)| hash)
}

#[cfg(not(feature = "planted-bugs"))]
fn unapplied<E: KvEngine>(_: &GuardedEngine<E>, _: &[IndexWrite], _: u32) -> Option<BlockHash> {
    None
}

// Core: validation.cpp:3061-3063, 3099-3101 at v24.0.0 CheckDiskSpace
fn check_space<F: FlatFs>(fs: &F, dir: &Path, additional: u64) -> Result<(), Halt> {
    let free = fs.available_space(dir).map_err(|e| Halt {
        abort: Abort {
            log: format!("{SYSTEM_ERROR}{}: {e}", dir.display()),
            user: None,
        },
        kind: ErrorKind::Io,
        op: None,
        refused: false,
    })?;
    if free >= MIN_DISK_SPACE.saturating_add(additional) {
        return Ok(());
    }
    Err(Halt {
        abort: Abort {
            log: "Disk space is too low!".into(),
            user: Some("Disk space is too low!".into()),
        },
        kind: ErrorKind::NoSpace,
        op: None,
        refused: false,
    })
}

/// `CheckDiskSpace(dir)` with `additional` added to the floor, as the flush reports it: Core's
/// `AbortNode` with its user message, or a failed free-space read's system error.
pub fn check_disk_space<F: FlatFs>(fs: &F, dir: &Path, additional: u64) -> Result<(), Abort> {
    check_space(fs, dir, additional).map_err(|halt| halt.abort)
}

/// The block index's column family: a record's key is its hash (Core's `WriteBatchSync`).
pub(super) fn block_index_cf() -> Cf {
    CHAINSTATE_SCHEMA.cf("block_index").expect("the chainstate schema has it")
}

/// Block-index records, in order.
fn put_records<'a>(b: &mut impl KvBatch, index: impl IntoIterator<Item = &'a IndexWrite>) {
    let cf = block_index_cf();
    for w in index {
        b.put(cf, w.hash.as_bytes(), &w.bytes);
    }
}

/// The files' infos and last file, after the records (Core's `WriteBatchSync`).
fn put_files(b: &mut impl KvBatch, d1: &DirtyFiles) {
    let block_files = CHAINSTATE_SCHEMA.cf("block_files").expect("the chainstate schema has it");
    let mut value = Vec::new();
    for (file, info) in &d1.infos {
        value.clear();
        info.encode_value(&mut value);
        b.put(block_files, &file.to_be_bytes(), &value);
    }
    Meta::put_last_file(b, d1.last_file);
}

// Core: txdb.cpp:141-152 at v24.0.0 (the loop of CCoinsViewDB::BatchWrite)
/// Puts the DIRTY entries from `at` into `b`, a tombstone as an erase, until `b` holds more than
/// the bound's bytes; the position after the last entry put, and whether the bound was passed.
///
/// The entries are put in key order (CH2c D37): RocksDB inserts a batch into the memtable's skip
/// list in batch order, and keys in order reuse the insert's splice, where the layer's hash order
/// made the shutdown flush spend most of W's time in the skip list. Which entries a batch holds,
/// and so where it ends, is as in layer order: with a bound, each entry is first put alone into
/// `probe` for its encoded size (batch sizes add up).
fn put_dirty<B: KvBatch>(
    b: &mut B,
    layer: &ShardedLayer,
    at: LayerPos,
    bound: Option<(u64, &mut B)>,
    kept: &mut Vec<usize>,
) -> (LayerPos, bool) {
    let taken = take_entries(layer, at, b.size_bytes(), bound, refs_buffer(kept, layer));
    let (end, passed) = (taken.end, taken.passed);
    *kept = keep_refs(put_taken(b, layer, taken));
    (end, passed)
}

/// The sub-batches' buffer of references into `layer`, from the one kept between steps (CH2c D46):
/// allocated once per flush at exactly the layer's DIRTY count, the most any batch takes, so no
/// sub-batch grows it. Only the pages the largest sub-batch writes become resident.
fn refs_buffer<'a>(kept: &mut Vec<usize>, layer: &'a ShardedLayer) -> Vec<DirtyRef<'a>> {
    let mut v = std::mem::take(kept);
    if v.capacity() < layer.dirty_len() {
        v = Vec::with_capacity(layer.dirty_len());
    }
    recycle(v)
}

/// Empties `refs` for [`refs_buffer`] to reuse.
fn keep_refs(refs: Vec<DirtyRef<'_>>) -> Vec<usize> {
    recycle(refs)
}

/// `v`'s allocation, emptied, as a `Vec<U>`: the standard library collects a mapped `IntoIter` in
/// place when the two types have one layout (pinned by `recycling_a_buffer_keeps_its_allocation`).
fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    const { assert!(size_of::<T>() == size_of::<U>() && align_of::<T>() == align_of::<U>()) };
    v.clear();
    v.into_iter().map(|_| -> U { unreachable!("emptied") }).collect()
}

/// The DIRTY entries a batch of `size` bytes takes from `at`, as [`put_dirty`] puts them.
struct Taken<'a> {
    refs: Vec<DirtyRef<'a>>,
    /// The position after the last entry taken.
    end: LayerPos,
    /// With a bound, the batch's size once they are put.
    size: Option<usize>,
    /// Whether the bound was passed.
    passed: bool,
}

/// [`put_dirty`]'s entries for a batch of `size` bytes, without putting them.
fn take_entries<'a, B: KvBatch>(
    layer: &'a ShardedLayer,
    at: LayerPos,
    mut size: usize,
    bound: Option<(u64, &mut B)>,
    mut refs: Vec<DirtyRef<'a>>,
) -> Taken<'a> {
    let table = CoinsTable::default();
    let (mut end, mut passed) = (at, false);
    debug_assert!(refs.is_empty());
    let mut bound = bound.map(|(s, probe)| {
        probe.clear();
        let empty = probe.size_bytes();
        (s, probe, empty)
    });
    for (next, r) in layer.iter_dirty_refs_from(at) {
        refs.push(r);
        end = next;
        if let Some((s, probe, empty)) = &mut bound {
            put_entry(&table, layer, &mut **probe, r);
            size += probe.size_bytes() - *empty;
            probe.clear();
            if size as u64 > *s {
                passed = true;
                break;
            }
        }
    }
    Taken {
        size: bound.is_some().then_some(size),
        refs,
        end,
        passed,
    }
}

/// Puts `taken`'s entries into `b` in key order (CH2c D37); returns their emptied buffer.
fn put_taken<'a, B: KvBatch>(
    b: &mut B,
    layer: &ShardedLayer,
    taken: Taken<'a>,
) -> Vec<DirtyRef<'a>> {
    let mut refs = taken.refs;
    let table = CoinsTable::default();
    refs.sort_unstable_by(|x, y| x.key().cmp(y.key()));
    for r in refs.drain(..) {
        put_entry(&table, layer, b, r);
    }
    debug_assert!(taken.size.is_none_or(|s| b.size_bytes() == s), "batch sizes add up");
    refs
}

/// One entry: a tombstone as an erase.
fn put_entry<B: KvBatch>(table: &CoinsTable, layer: &ShardedLayer, b: &mut B, r: DirtyRef<'_>) {
    match layer.dirty_entry(r) {
        (flags, _) if flags.is_spent() => table.erase(b, r.key()),
        (_, coin) => table.put(b, r.key(), coin),
    }
}

// Core: txdb.cpp:165-172; validation.cpp:3090-3106 at v24.0.0; logging/timer.h:42-49
/// Writes the coins' final batch Durable, with Core's logs: `Committed …` only after a write that
/// succeeded.
fn write_final<E: KvEngine, D>(
    engine: &GuardedEngine<E>,
    obs: &dyn FlushObserver,
    b: E::Batch,
    f: &mut Full<D>,
) -> Result<(), Halt> {
    let mem = f.layer().allocated_bytes();
    let timer = f.timer.take().unwrap_or_else(|| coins_timer(obs, f.count, mem));
    log_batch(obs, "final", &b);
    let written = engine.write(b, Commit::Durable).map_err(|e| Halt::system(obs, "write", &e));
    if written.is_ok() {
        log_committed(obs, f.changed, f.count);
    }
    timer.done(obs);
    written
}

// Core: txdb.cpp:172 at v24.0.0
fn log_committed(obs: &dyn FlushObserver, changed: u64, count: u64) {
    let line = format!(
        "Committed {changed} changed transaction outputs (out of {count}) to coin database..."
    );
    log(obs, LogCat::CoinDb, line);
}

// Core: validation.cpp:3107-3112 at v24.0.0 (LOG_TIME_SECONDS, unconditional);
// logging/timer.h:38-47
/// `write`, B1's durable write, which carries the evo rows, inside Core's "write evodb cache to
/// disk" pair when the window has evo state: before the coin batches, where Core prints it after
/// the coins flush (CH7 D20). The completed line is logged whether or not the write succeeds, as
/// Core's `Timer` logs it while a failed write's exception unwinds, before the flush's abort
/// (CH7 D42).
fn evo_timed<D: StateDelta, T>(obs: &dyn FlushObserver, write: impl FnOnce() -> T) -> T {
    let timer = D::EVO.then(|| SecondsTimer::start(obs, EVODB_TIMER));
    let written = write();
    if let Some(t) = timer {
        t.done(obs);
    }
    written
}

// Core: validation.cpp:3091-3092
fn coins_timer(obs: &dyn FlushObserver, count: u64, mem: u64) -> BenchTimer {
    // Core divides `size_t`s, then formats the integer with `%.2f`, which tinyformat prints as an
    // integer.
    let kb = mem / 1000;
    BenchTimer::start(obs, format!("write coins cache to disk ({count} coins, {kb}kB)"))
}

// Core: txdb.cpp:153, 170 at v24.0.0
/// "Writing partial batch of %.2f MiB" (`kind` "partial") or "Writing final batch …".
pub(crate) fn log_batch(obs: &dyn FlushObserver, kind: &str, b: &impl KvBatch) {
    log_batch_bytes(obs, kind, b.size_bytes());
}

fn log_batch_bytes(obs: &dyn FlushObserver, kind: &str, bytes: usize) {
    let mib = bytes as f64 / 1_048_576.0;
    log(obs, LogCat::CoinDb, format!("Writing {kind} batch of {mib:.2} MiB"));
}

/// Core's titles of the full flush's block files and block index timers.
// Core: validation.cpp:3066, :3074
const FILES_TIMER: &str = "write block and undo data to disk";
const INDEX_TIMER: &str = "write block index to disk";

/// Core's `DynamicMemoryUsage()` of the coins cache `InitCoinsCache` creates, with nothing cached
/// yet: the chunk its `PoolResource` allocates as it is constructed, that chunk's `std::list` node
/// of three pointers, and the map's single bucket.
// Core: coins.h:136-148, :239; coins.cpp:35-42; memusage.h:51-63, :186-203;
// support/allocators/pool.h:177-187; all at v24.0.0
const EMPTY_CACHE_USAGE: u64 = {
    use crate::coins::core_usage::POOL_CHUNK_BYTES;
    use crate::reorg::memusage::malloc_usage;
    (malloc_usage(POOL_CHUNK_BYTES) + malloc_usage(3 * 8) + malloc_usage(8)) as u64
};

/// The block and undo files' timer pair of an ALWAYS flush, around no file flush (DEC-1071
/// residual 1).
// Core: validation.cpp:3065-3070 at v24.0.0
pub fn log_empty_files_flush(obs: &dyn FlushObserver) {
    BenchTimer::start(obs, FILES_TIMER.into()).done(obs);
}

/// `write`, the block index's synced write, inside its timer pair. The completed line is logged
/// whether or not the write succeeds: Core's `Timer` logs it while the failed write's exception
/// unwinds, before the flush's `AbortNode`.
// Core: validation.cpp:3073-3078, :3127-3129; logging/timer.h:42-47
pub fn index_timed<T>(obs: &dyn FlushObserver, write: impl FnOnce() -> T) -> T {
    let timer = BenchTimer::start(obs, INDEX_TIMER.into());
    let written = write();
    timer.done(obs);
    written
}

/// The coins part of an ALWAYS flush over the cache `InitCoinsCache` created, which never cached a
/// coin: the coins timer pair at Core's figures for that cache, with `check` (the data directory's
/// `CheckDiskSpace`, which reports its own `AbortNode`) inside it, and, if `check` passes, the
/// commit's two COINDB lines. Core's commit holds only the head-blocks marker and the best block,
/// far below the line's 0.01 MiB. The completed line is logged either way, as Core's `Timer` logs
/// it when the `AbortNode`'s return leaves its scope.
// Core: v24.0.0 validation.cpp:3090-3106; coins.cpp:254-265; txdb.cpp:138-139, :167-172
pub fn empty_coins_commit<E>(
    obs: &dyn FlushObserver,
    check: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    clean_coins_commit(obs, (0, EMPTY_CACHE_USAGE), check)
}

/// The coins part of an ALWAYS flush of `layer`, which holds nothing to write: its log lines
/// alone, as Core commits the unchanged best block there.
// Core: v24.0.7 validation.cpp:3108-3124
pub(crate) fn log_clean_coins_commit(obs: &dyn FlushObserver, layer: &ShardedLayer) {
    debug_assert_eq!(layer.dirty_len(), 0, "nothing to write");
    let figures = match layer.len() {
        0 => (0, EMPTY_CACHE_USAGE),
        n => (n as u64, layer.allocated_bytes()),
    };
    let _: Result<(), Infallible> = clean_coins_commit(obs, figures, || Ok(()));
}

/// The coins timer pair for a cache of `count` coins in `mem` bytes, none to write, with `check`
/// and the commit's two lines inside it.
fn clean_coins_commit<E>(
    obs: &dyn FlushObserver,
    (count, mem): (u64, u64),
    check: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let timer = coins_timer(obs, count, mem);
    let checked = check();
    if checked.is_ok() {
        log_batch_bytes(obs, "final", 0);
        log_committed(obs, 0, count);
    }
    timer.done(obs);
    checked
}

/// A coin batch's capacity: R, the tuning's reserve for a batch of S (E-b1.8).
fn batch_capacity<T: EngineTuning>(tuning: &T, s: u64) -> usize {
    usize::try_from(tuning.batch_reserve(s)).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests;
