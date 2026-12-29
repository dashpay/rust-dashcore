//! The members facade (CH7 §4.2.1; EV addendum §2.6): the process-wide LLMQ state V validates
//! with, behind one serialization gate. V's attempt holds the gate exclusively from
//! [`MembersFacade::begin_attempt`] until its log is applied and it is released (routes C and D);
//! every other route takes it shared, and a caller's raw-row read takes it on the caller's own
//! thread (route A, [`MembersFacade::external`]), as does its read of the mined rows, through a
//! view of the committed evo layer it builds there ([`RawRows::with_mined`], D94).
//!
//! The gate is the node's serialization of Core's `cs_main` schedules (DEC-113/117), and has no
//! Core site. It is writer-preferring, so readers cannot starve validation: once an attempt waits,
//! a new reader waits behind it. The lock order is V's dispatch, then the gate, then one of the
//! facade's three cache mutexes (the members caches, the quorum caches or the mined caches, never
//! two), then a rows section. The mined caches' mutex is a leaf, held for one map access and never
//! across a row read. Route B's deferred builds run off V with no gate: a build's own lock, then
//! the quorum caches (BL-1072). The mineable pool's mutex is a leaf, taken with or without the
//! gate: nothing else is taken while it is held (Core's `minableCommitmentsCs`). So is step 10's
//! cell, Core's `cached_mutex` (`evo/specialtxman.cpp:147` at v24.0.0), held for one read or one
//! write in an attempt.
//!
//! [`MembersFacade::peek_quorum`] and [`MembersFacade::use_quorum`] take the quorum caches' mutex
//! alone, from any thread, with no gate.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use dash_chain::ChainReader;
use dash_consensus::BlockId;
use dash_consensus::primitives::P2pCommitment;
use dash_dml::blockprocessor::pool::MineablePool;
use dash_dml::{Dmn, StoreError};
use dash_evo::llmq::{
    LlmqCtx, LlmqError, MembersRoute, MinedCommitmentReader, ParamsOutOfDomain, QuorumMembers,
    QuorumSnapshot, members_route,
};
use dash_kv::ErrorKind;
use dash_params::ChainSetup;
use dash_params::LlmqType;
use dash_primitives::BlockHash;
use parking_lot::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::cache::PerTypeLru;
use super::members::{UncachedRows, hash};
use super::quorum::{
    MinedCaches, NoQuorumHook, QuorumBuildHook, QuorumCaches, QuorumPtr, SharedQuorumHook,
};
use super::rows::{RuntimeRows, SnapshotKey};
use crate::chain::{Fatal, VContext};
use crate::connect::AttemptId;
use crate::evo::cl::CbTxClCell;
use crate::evo::effects::EffectsApplied;
use crate::store::sites::VALIDATION_SITE;
use crate::store::{Failure, GlobalFailStop};

/// The facade: the members caches, the quorum caches and the runtime rows, with the gate every
/// route takes and the node latch it trips.
pub struct MembersFacade {
    gate: RwLock<()>,
    /// Core's `cs_members` and `cs_indexed_members` as one mutex (D78): every members-cache access
    /// is under the gate, and none is held across a computation.
    caches: Mutex<MembersCaches>,
    /// Core's `m_cs_maps` (D90): the quorum objects and the scans, never held across a members
    /// call or a build. Route B's deferred builds take it off V, without the gate (BL-1072), as
    /// [`Self::peek_quorum`] and [`Self::use_quorum`] do.
    quorums: Arc<Mutex<QuorumCaches>>,
    /// The mined-commitment map Core keeps under `minableCommitmentsCs`, with the decoded
    /// commitments (BL-1073): `GetQuorum`'s lookups under the gate read and fill it, and the
    /// block processor's connect and undo erase from it in V's attempt.
    mined_caches: Mutex<MinedCaches>,
    /// Core's `minableCommitmentsCs` and the two maps it guards, `minableCommitmentsByQuorum` and
    /// `minableCommitments` (D14): the effect log's erases and re-adds, the miner's (MN1) and the
    /// DKG's (DK1 Q4) reads and adds, and the `qfcommit` intake's (QF1). A leaf lock.
    mineable: Mutex<MineablePool>,
    /// Step 10's statics, Core's `cached_pindex` and `cached_chainlock` (CH7 X5): a leaf lock.
    cbtx_cl: Mutex<CbTxClCell>,
    rows: Arc<RuntimeRows>,
    /// The committed evo layer's mined rows, which route A reads ([`Self::with_mined_views`]).
    mined: Option<Arc<dyn MinedViews>>,
    /// The build half of Core's one `CQuorumManager` (`quorumsman.cpp:92-107` at v24.0.0), which
    /// every route's quorum build runs ([`Self::with_quorum_hook`]).
    quorum_hook: OnceLock<SharedQuorumHook>,
    latch: GlobalFailStop,
    #[cfg(test)]
    pub(crate) hooks: FacadeHooks,
}

/// The committed evo layer's mined rows, as route A reads them on a caller's thread (D94).
pub trait MinedViews: Send + Sync {
    /// `f`, once, over one view of the committed layer with `reader`'s ancestry. The layer's
    /// mutex is held while the view clones the layer's indexes and takes the database snapshot,
    /// the order V's own views use (D22), so a frozen index leaves only once the flush that wrote
    /// it is durable (D26).
    fn with_view(
        &self,
        reader: &ChainReader,
        f: &mut dyn FnMut(&dyn MinedCommitmentReader<Error = StoreError>),
    );
}

/// `GetAllQuorumMembers`' two static caches (`llmq/utils.cpp:636-639`), each a
/// `PerLlmqTypeCache` sized `keepOldConnections`, built with the facade where Core builds them on
/// first use (D79).
pub(crate) struct MembersCaches {
    /// `mapQuorumMembers`: a base's members.
    pub(crate) by_base: PerTypeLru<BlockHash, QuorumMembers<Arc<Dmn>>>,
    /// `mapIndexedQuorumMembers`: a rotated cycle's quorums, by cycle base and index.
    pub(crate) by_cycle_index: PerTypeLru<(BlockHash, u16), QuorumMembers<Arc<Dmn>>>,
}

/// An attempt's rows: its snapshot-row stores, last write wins (EV addendum §2.6).
pub(crate) type Overlay = RefCell<BTreeMap<SnapshotKey, QuorumSnapshot>>;

impl MembersFacade {
    /// The facade over `rows`, the rows [`StoreSnapshots`](crate::evo::effects::StoreSnapshots)
    /// applies the log's writes to, tripping `latch`, the node's, with cold members and quorum
    /// caches for `params`' configured types.
    ///
    /// # Errors
    ///
    /// A configured type whose cache size is below one.
    pub fn new(
        params: &ChainSetup,
        rows: Arc<RuntimeRows>,
        latch: GlobalFailStop,
    ) -> Result<Self, ParamsOutOfDomain> {
        let caches = MembersCaches {
            by_base: PerTypeLru::new(params, true)?,
            by_cycle_index: PerTypeLru::new(params, true)?,
        };
        Ok(Self {
            gate: RwLock::new(()),
            caches: Mutex::new(caches),
            quorums: Arc::new(Mutex::new(QuorumCaches::new(params)?)),
            mined_caches: Mutex::new(MinedCaches::new(params)?),
            mineable: Mutex::new(MineablePool::new()),
            cbtx_cl: Mutex::new(CbTxClCell::default()),
            rows,
            mined: None,
            quorum_hook: OnceLock::new(),
            latch,
            #[cfg(test)]
            hooks: FacadeHooks::default(),
        })
    }

    /// The facade with `mined`, the committed evo layer's mined rows, for route A's reads.
    #[must_use]
    pub fn with_mined_views(self, mined: Arc<dyn MinedViews>) -> Self {
        Self {
            mined: Some(mined),
            ..self
        }
    }

    /// The facade with `hook`, the quorum manager's build half, run by every quorum build of
    /// routes B and C after its members (`quorumsman.cpp:92-107` at v24.0.0): Core's one
    /// `CQuorumManager` builds every `GetQuorum` overload's object the same way (`:544`, `:563`)
    /// into the one cache the routes share. Without one, builds run [`NoQuorumHook`].
    #[must_use]
    pub fn with_quorum_hook(self, hook: SharedQuorumHook) -> Self {
        Self {
            quorum_hook: OnceLock::from(hook),
            ..self
        }
    }

    /// The installed quorum hook, else [`NoQuorumHook`].
    pub(crate) fn quorum_hook(&self) -> &dyn QuorumBuildHook {
        match self.quorum_hook.get() {
            Some(hook) => hook.as_ref(),
            None => &NoQuorumHook,
        }
    }

    /// The installed quorum hook, shared, for a build off V.
    pub(crate) fn shared_quorum_hook(&self) -> Option<SharedQuorumHook> {
        self.quorum_hook.get().cloned()
    }

    /// Whether a quorum hook is installed.
    #[cfg(any(test, feature = "test-support"))]
    pub fn has_quorum_hook(&self) -> bool {
        self.quorum_hook.get().is_some()
    }

    /// Installs `hook` on a shared facade with none installed, for a dependent crate's test over
    /// a facade it does not build; whether it was installed. Install before V builds any quorum:
    /// an object already in the cache when the hook is installed stays without keys.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_quorum_hook(&self, hook: SharedQuorumHook) -> bool {
        self.quorum_hook.set(hook).is_ok()
    }

    /// Route A: the gate, shared, on the caller's thread, for as long as the token lives. A
    /// caller that waited on an attempt that failed wakes to the latch's failure and reads no row
    /// (D74).
    ///
    /// # Errors
    ///
    /// The latched failure, reported already by whoever tripped the latch.
    pub fn external(&self) -> Result<ExternalToken<'_>, Fatal> {
        let gate = self.shared_gate();
        if let Some(failure) = self.latch.tripped() {
            return Err(Fatal::reported(failure.message.clone()));
        }
        Ok(ExternalToken {
            facade: self,
            _gate: gate,
        })
    }

    /// Opens V's attempt `id`: the gate, exclusively, until [`Self::release_attempt`]. It takes
    /// V's context, so only V opens one, one at a time; the connector supplies the id.
    pub fn begin_attempt<'v>(&'v self, _v: &'v mut VContext, id: AttemptId) -> AttemptHandle<'v> {
        AttemptHandle {
            facade: self,
            id,
            _gate: self.exclusive_gate(),
            overlay: Overlay::default(),
            released: false,
            _v_only: PhantomData,
        }
    }

    /// Releases the attempt whose whole log `applied` proves applied, and so the gate. A handle
    /// from another facade, or the proof of another attempt, trips the latch, and the gate is
    /// released after the trip (D75).
    ///
    /// # Errors
    ///
    /// The mismatch, an `AbortNode` V reports.
    pub fn release_attempt(
        &self,
        mut handle: AttemptHandle<'_>,
        applied: EffectsApplied,
    ) -> Result<(), Fatal> {
        let message = if !std::ptr::eq(handle.facade, self) {
            "an EV attempt released through another facade".to_owned()
        } else if applied.attempt() != handle.id {
            format!(
                "EV attempt {} released with attempt {}'s effects",
                handle.id.get(),
                applied.attempt().get()
            )
        } else {
            handle.released = true;
            return Ok(());
        };
        self.trip(message.clone());
        Err(Fatal::abort_node(message))
    }

    /// Trips the node latch with `message`, unless a failure is latched already (D4); whether
    /// this call latched it.
    pub(super) fn trip(&self, message: String) -> bool {
        self.latch.trip(Failure {
            kind: ErrorKind::Other,
            site: VALIDATION_SITE,
            message,
        })
    }

    /// The members caches. Only a capability's calls take them, under the gate.
    pub(super) fn caches(&self) -> MutexGuard<'_, MembersCaches> {
        self.caches.lock()
    }

    /// The roster a members call for `base` would hit, found in Core's lookup order: the base
    /// cache, then for a rotated base the indexed cache at `(cycle base, index)`. No entry is
    /// stamped or inserted, nor an indexed hit copied into the base cache, so both caches stay as
    /// they were (EV addendum §4.3). `None` is a miss. The caller holds a capability's gate and
    /// has passed [`members_gate`](dash_evo::llmq::members_gate).
    ///
    /// # Errors
    ///
    /// The view's fault.
    // Core: v24.0.7 llmq/utils.cpp:634 GetAllQuorumMembers (the lookups)
    pub(super) fn peek(
        &self,
        ctx: &LlmqCtx<'_, StoreError>,
        llmq_type: LlmqType,
        base: BlockId,
    ) -> Result<Option<QuorumMembers<Arc<Dmn>>>, LlmqError<StoreError>> {
        let base_hash = hash(ctx, base)?;
        if let Some(members) = self.caches().by_base.peek(llmq_type, &base_hash) {
            return Ok(Some(members.clone()));
        }
        let MembersRoute::Rotated {
            cycle_base,
            index,
        } = members_route(ctx, llmq_type, base)?
        else {
            return Ok(None);
        };
        let key = (hash(ctx, cycle_base)?, index);
        Ok(self.caches().by_cycle_index.peek(llmq_type, &key).cloned())
    }

    /// The quorum caches: a capability's calls under the gate, route B's deferred builds, and
    /// [`Self::peek_quorum`] and [`Self::use_quorum`] from any thread.
    pub(crate) fn quorums(&self) -> MutexGuard<'_, QuorumCaches> {
        self.quorums.lock()
    }

    /// The mined caches, a leaf lock: its holder takes nothing else.
    pub(crate) fn mined_caches(&self) -> MutexGuard<'_, MinedCaches> {
        self.mined_caches.lock()
    }

    /// The quorum caches, shared, for route B's builds off V.
    pub(crate) fn quorum_caches(&self) -> Arc<Mutex<QuorumCaches>> {
        self.quorums.clone()
    }

    /// The built quorum the object cache has, from any thread, with no recency stamp. The cache
    /// keeps quorums of blocks a reorg disconnected: the caller checks that `mined_block` is on its
    /// chain, and calls [`Self::use_quorum`] if it answers with the quorum.
    pub fn peek_quorum(&self, llmq_type: LlmqType, base_hash: &BlockHash) -> Option<QuorumPtr> {
        self.quorums().objects.peek(llmq_type, base_hash).cloned()
    }

    /// The recency stamp `GetQuorum`'s cache hit takes, for a quorum [`Self::peek_quorum`] gave, if
    /// the cache still has that object.
    pub fn use_quorum(&self, llmq_type: LlmqType, base_hash: &BlockHash, quorum: &QuorumPtr) {
        let mut quorums = self.quorums();
        let cached = quorums.objects.peek(llmq_type, base_hash);
        if cached.is_some_and(|q| Arc::ptr_eq(&q.0, &quorum.0)) {
            quorums.objects.get(llmq_type, base_hash);
        }
    }

    /// The object cache's recency stamp of `base_hash`, for a dependent crate's test.
    #[cfg(any(test, feature = "test-support"))]
    pub fn quorum_stamp(&self, llmq_type: LlmqType, base_hash: &BlockHash) -> Option<i64> {
        self.quorums().objects.cache(llmq_type)?.stamp(base_hash)
    }

    /// Core `CQuorumBlockProcessor::HasMineableCommitment(hash)`, under the pool's leaf lock
    /// alone, from any thread: `AlreadyHave` (QF1).
    // Core: v24.0.0 llmq/blockprocessor.cpp:834-838, net_processing.cpp:2438-2439
    pub fn has_mineable_commitment(&self, hash: &[u8; 32]) -> bool {
        self.mineable().has(hash)
    }

    /// Core `CQuorumBlockProcessor::GetMineableCommitmentByHash(hash)`, under the pool's leaf
    /// lock alone, from any thread: `getdata` (QF1).
    // Core: v24.0.0 llmq/blockprocessor.cpp:869-878, net_processing.cpp:3029-3035
    pub fn mineable_commitment(&self, hash: &[u8; 32]) -> Option<Arc<P2pCommitment>> {
        self.mineable().get(hash).cloned()
    }

    /// The mineable pool, a leaf lock: its holder takes nothing else.
    pub(crate) fn mineable(&self) -> MineableGuard<'_> {
        #[cfg(any(test, feature = "test-support"))]
        MINEABLE_HELD.with(|held| held.set(held.get() + 1));
        MineableGuard(self.mineable.lock())
    }

    /// Step 10's cell, a leaf lock: its holder reads or writes it and takes nothing else.
    pub(crate) fn cbtx_cl(&self) -> &Mutex<CbTxClCell> {
        &self.cbtx_cl
    }

    /// The runtime rows, under a capability's gate.
    pub(super) fn runtime_rows(&self) -> &RuntimeRows {
        &self.rows
    }

    /// A reader's rows over the runtime rows (MN0-3 C0): no gate, no members cache, no attempt.
    pub(crate) fn uncached_rows(&self) -> UncachedRows<'_> {
        UncachedRows::new(&self.rows)
    }

    /// The runtime rows, for tests that read or compare them.
    #[cfg(test)]
    pub(crate) fn rows_for_test(&self) -> &RuntimeRows {
        &self.rows
    }

    /// The members cached for `base`, unstamped, for tests that compare them.
    #[cfg(test)]
    pub(crate) fn cached_members(
        &self,
        llmq_type: LlmqType,
        base: &BlockHash,
    ) -> Option<QuorumMembers<Arc<Dmn>>> {
        self.caches().by_base.peek(llmq_type, base).cloned()
    }

    /// The members caches as they stand, stamps and all, for tests that compare them.
    #[cfg(test)]
    pub(crate) fn members_caches_state(&self) -> String {
        let caches = self.caches();
        format!("{:?} {:?}", caches.by_base, caches.by_cycle_index)
    }

    #[cfg(not(test))]
    fn shared_gate(&self) -> RwLockReadGuard<'_, ()> {
        self.gate.read()
    }

    #[cfg(not(test))]
    fn exclusive_gate(&self) -> RwLockWriteGuard<'_, ()> {
        self.gate.write()
    }

    #[cfg(test)]
    fn shared_gate(&self) -> RwLockReadGuard<'_, ()> {
        self.hooks.counted(|| self.gate.try_read(), || self.gate.read())
    }

    #[cfg(test)]
    fn exclusive_gate(&self) -> RwLockWriteGuard<'_, ()> {
        self.hooks.counted(|| self.gate.try_write(), || self.gate.write())
    }

    /// The gate, for tests that observe who holds it.
    #[cfg(test)]
    pub(crate) fn gate(&self) -> &RwLock<()> {
        &self.gate
    }

    /// The members caches, for tests that seed and inspect them.
    #[cfg(test)]
    pub(crate) fn test_caches(&self) -> MutexGuard<'_, MembersCaches> {
        self.caches()
    }

    /// The quorum caches, for tests that inspect them; `None` while another holder has them.
    #[cfg(test)]
    pub(crate) fn test_quorums(&self) -> Option<MutexGuard<'_, QuorumCaches>> {
        self.quorums.try_lock()
    }

    /// The mined caches, for tests that inspect them; `None` while another holder has them.
    #[cfg(test)]
    pub(crate) fn test_mined_caches(&self) -> Option<MutexGuard<'_, MinedCaches>> {
        self.mined_caches.try_lock()
    }
}

/// Route A's capability: the shared gate, held on the caller's thread.
pub struct ExternalToken<'f> {
    facade: &'f MembersFacade,
    _gate: RwLockReadGuard<'f, ()>,
}

impl<'f> ExternalToken<'f> {
    /// The runtime rows and the mined rows, for as long as the token holds the gate.
    pub fn rows(&self) -> RawRows<'_> {
        RawRows {
            rows: &self.facade.rows,
            mined: self.facade.mined.as_deref(),
        }
    }

    /// The facade whose gate the token holds.
    pub(super) fn facade(&self) -> &'f MembersFacade {
        self.facade
    }
}

/// The rows route A reads, under the token's gate: no members object and no writer.
pub struct RawRows<'t> {
    rows: &'t RuntimeRows,
    mined: Option<&'t dyn MinedViews>,
}

impl RawRows<'_> {
    /// `RuntimeRows::snapshot_for_block`.
    ///
    /// # Errors
    ///
    /// The read's fault; nothing is inserted.
    pub fn snapshot_for_block(
        &self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
    ) -> Result<Option<QuorumSnapshot>, StoreError> {
        self.rows.snapshot_for_block(llmq_type, cycle_base)
    }

    /// `f` over the committed evo layer's mined rows (`GetMinedCommitment`, and the scans'
    /// `GetMinedCommitments*UntilBlock`), one view built on this thread with `reader`'s ancestry.
    /// Every getter in `f` reads one state: a reader between an attempt's release and its commit
    /// reads the parent's, as a reader holding Core's `cs_main` does (D94).
    ///
    /// The view is the layer as committed when it is built. The tip the caller reads at, pinned
    /// from `ChainView.snap`, is taken apart from it, and V commits outside the gate (D33). So at
    /// a pinned tip the layer no longer holds, as when V disconnected it and committed before it
    /// republished, the getters answer at the tip's last common ancestor with the committed layer.
    /// Core's `ScanQuorums` reads so without `cs_main`: it pins `ActiveTip` (`quorumsman.cpp:160`
    /// at v24.0.0) and reads the current EvoDB through `GetAncestor`
    /// (`blockprocessor.cpp:687-725`). A caller that needs the answers at its own tip checks the
    /// view's evo tip against it (RP2a, QM1a).
    ///
    /// # Errors
    ///
    /// A facade built without the evo layer's mined rows has none to read.
    pub fn with_mined<T>(
        &self,
        reader: &ChainReader,
        f: impl FnOnce(&dyn MinedCommitmentReader<Error = StoreError>) -> T,
    ) -> Result<T, StoreError> {
        let Some(mined) = self.mined else {
            return Err(StoreError::NotBuilt("the mined rows of a facade without the evo layer"));
        };
        let (mut f, mut out) = (Some(f), None);
        mined.with_view(reader, &mut |view| out = f.take().map(|f| f(view)));
        let Some(out) = out else {
            unreachable!("with_view calls its f once");
        };
        Ok(out)
    }
}

/// V's open attempt: the gate, held exclusively, on V's thread (it is neither `Send` nor `Sync`).
/// Dropped without [`MembersFacade::release_attempt`], as an unwind drops it, it trips the latch
/// before it releases the gate, so a reader waiting on the gate wakes to the failure (EV addendum
/// §2.6).
pub struct AttemptHandle<'v> {
    facade: &'v MembersFacade,
    id: AttemptId,
    _gate: RwLockWriteGuard<'v, ()>,
    /// One overlay for every call of the attempt (EV addendum §2.6 case 1).
    overlay: Overlay,
    released: bool,
    _v_only: PhantomData<*const ()>,
}

impl<'v> AttemptHandle<'v> {
    /// The attempt the handle was opened for.
    pub fn id(&self) -> AttemptId {
        self.id
    }

    /// The facade the handle holds the gate of.
    pub(super) fn facade(&self) -> &'v MembersFacade {
        self.facade
    }

    /// The attempt's overlay.
    pub(super) fn overlay(&self) -> &Overlay {
        &self.overlay
    }

    /// Ends the attempt whose log failed to apply (D4): the latch is tripped with `failure`,
    /// unless a failure is latched already, then (in tests) [`FacadeHooks::after_trip`] runs and
    /// the gate is released, so a reader waiting on the gate wakes to the failure. The trip
    /// reports nothing, so a failure it latched is V's to report whatever the latch then shows.
    pub(crate) fn fail(mut self, failure: Fatal) -> Fatal {
        self.released = true;
        let latched = self.facade.trip(failure.0.clone());
        #[cfg(test)]
        self.facade.hooks.after_trip();
        if latched {
            failure.latched_unreported()
        } else {
            failure
        }
    }
}

impl Drop for AttemptHandle<'_> {
    /// The trip, then (in tests) `FacadeHooks::after_trip`, then the gate's release, as the
    /// guard drops after this body.
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.facade.trip("an EV attempt dropped without its release".to_owned());
        #[cfg(test)]
        self.facade.hooks.after_trip();
    }
}

/// The facade's test points (EV addendum §2.6 cases; F3's sync point).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FacadeHooks {
    /// Threads blocked on the gate now, shared or exclusive.
    pub(crate) gate_waiters: std::sync::atomic::AtomicUsize,
    /// Runs once in an unreleased handle's drop, after the latch trip, with the gate still held.
    pub(crate) after_trip: parking_lot::Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Runs once in a route-B row store, before its raw write: C9's 6-D (b), C10's step 1.
    pub(crate) before_inline_write: parking_lot::Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// The `OnV` commands V has taken from its lanes: with the lane's depth, C9's queue probe.
    pub(crate) on_v_started: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl FacadeHooks {
    fn after_trip(&self) {
        let hook = self.after_trip.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(super) fn before_inline_write(&self) {
        let hook = self.before_inline_write.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn counted<G>(&self, try_lock: impl FnOnce() -> Option<G>, lock: impl FnOnce() -> G) -> G {
        use std::sync::atomic::Ordering::SeqCst;
        if let Some(guard) = try_lock() {
            return guard;
        }
        self.gate_waiters.fetch_add(1, SeqCst);
        let guard = lock();
        self.gate_waiters.fetch_sub(1, SeqCst);
        guard
    }
}

/// [`MembersFacade::mineable`]'s guard. Under tests it counts this thread's holds, so a read that
/// must not run under the leaf lock can check ([`mineable_held_here`]).
pub(crate) struct MineableGuard<'a>(MutexGuard<'a, MineablePool>);

impl std::ops::Deref for MineableGuard<'_> {
    type Target = MineablePool;
    fn deref(&self) -> &MineablePool {
        &self.0
    }
}

impl std::ops::DerefMut for MineableGuard<'_> {
    fn deref_mut(&mut self) -> &mut MineablePool {
        &mut self.0
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for MineableGuard<'_> {
    fn drop(&mut self) {
        MINEABLE_HELD.with(|held| held.set(held.get() - 1));
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static MINEABLE_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether this thread holds a mineable-pool guard: a read that takes another lock checks it is
/// not under the leaf lock.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn mineable_held_here() -> bool {
    MINEABLE_HELD.with(|held| held.get() > 0)
}
