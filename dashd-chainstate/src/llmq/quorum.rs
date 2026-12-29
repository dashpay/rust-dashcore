//! The quorum object and its caches (CH7 §4.4, D13; DEC-60): Core's `CQuorum` as validation reads
//! it, `CQuorumManager`'s two caches under one mutex, and `GetQuorum`'s chain overload over a
//! capability, which builds a missing object through the facade's members call. QM1a's
//! contributions and warming go through [`QuorumBuildHook`], which reads no validation answer.
//! Route C's lookup for types 7 and 9 is `AttemptQuorums` (D4, D92).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, Weak};

use dash_consensus::BlockId;
use dash_consensus::primitives::P2pCommitment;
use dash_dml::blockprocessor::BlockLookup;
use dash_dml::specialtx::quorum::{
    MAX_QUORUM_SCAN, QuorumKey, QuorumLookup, QuorumScan, SeamError,
};
use dash_dml::{Dmn, NodeMemberError, StoreError};
use dash_evo::EffectSink;
use dash_evo::llmq::{
    LlmqCtx, LlmqError, LlmqSource, MemberError, MinedCommitment, MinedCommitmentReader,
    MnListView, ParamsOutOfDomain, QuorumMaterializer, QuorumMembers, ScanCacheStore, ScanEntry,
    ScanOverload, scan_cache_size, scan_quorums,
};
use dash_llmq::quorum::QuorumKeys;
use dash_params::ChainSetup;
use dash_params::LlmqType;
use dash_pkc::bls::{BlsLazyPk, BlsSchemeKind};
use dash_primitives::{BlockHash, QuorumHash};

use super::cache::PerTypeLru;
use super::capability::Capability;
use super::facade::MembersFacade;
use super::members::{hash, members};

/// Core's `CQuorum` as validation reads it (`llmq/quorums.h:175-178`): the commitment, its base
/// block, the block that mined it, and the members the facade gave at the build.
#[derive(Debug)]
pub struct NodeQuorum {
    pub llmq_type: LlmqType,
    /// `qc`, with the side-car its stored read built.
    pub commitment: Arc<P2pCommitment>,
    /// `m_quorum_base_block_index`.
    pub base: BlockId,
    pub base_hash: BlockHash,
    /// `minedBlockHash`.
    pub mined_block: BlockHash,
    /// `members`.
    pub members: QuorumMembers<Arc<Dmn>>,
    /// Core's `cs_vvec_shShare`, shared with the quorum manager and QDATA.
    pub keys: Mutex<QuorumKeys>,
}

/// Core's `CQuorumCPtr`: one quorum object, shared by the caches and every caller holding it.
#[derive(Clone, Debug)]
pub struct QuorumPtr(pub Arc<NodeQuorum>);

impl Deref for QuorumPtr {
    type Target = NodeQuorum;

    fn deref(&self) -> &NodeQuorum {
        &self.0
    }
}

impl ScanEntry for QuorumPtr {
    fn base(&self) -> BlockId {
        self.base
    }

    fn quorum_hash(&self) -> QuorumHash {
        self.commitment.quorum_hash()
    }

    fn quorum_index(&self) -> i16 {
        self.commitment.quorum_index().unwrap_or(0)
    }
}

/// `CQuorumManager`'s caches (`llmq/quorumsman.h:90-91`) under one mutex, Core's `m_cs_maps`
/// (`:87`), at v24.0.0. Built with the facade, where Core initializes them on first use (D79, D90).
/// A deferring route-B turn's inserts into `objects` and `scans` run on the caller after V's turn,
/// in V's order within the turn (BL-1072), where Core inserts each object during the lookup or
/// scan, so the set kept can differ from Core's: which calls rebuild can differ, never an answer
/// (BL-1084).
pub(crate) struct QuorumCaches {
    /// `mapQuorumsCache`, each type's sized `keepOldKeys` (`quorumsman.cpp:43` at v24.0.0).
    pub(crate) objects: PerTypeLru<BlockHash, QuorumPtr>,
    /// `scanQuorumsCache`, keyed by the scan's store block (`quorumsman.cpp:224`, `:289-290` at
    /// v24.0.0). It holds built objects only: a deferred scan writes once its builds finish.
    pub(crate) scans: PerTypeLru<BlockHash, Vec<QuorumPtr>>,
    /// Route B's builds in flight off V (BL-1072), by type and base: a route-B lookup that meets
    /// one takes its object, so one build serves every caller and the cache gets one object.
    building: BTreeMap<(u8, BlockHash), Weak<PendingBuild>>,
}

/// A build's key in [`QuorumCaches`]' in-flight map.
fn building_key(llmq_type: LlmqType, base_hash: BlockHash) -> (u8, BlockHash) {
    (dash_types::Numeric::to_base(&llmq_type), base_hash)
}

impl QuorumCaches {
    /// Cold caches for `params`' configured types.
    ///
    /// # Errors
    ///
    /// A configured type whose cache size is below one.
    pub(crate) fn new(params: &ChainSetup) -> Result<Self, ParamsOutOfDomain> {
        Ok(QuorumCaches {
            objects: PerTypeLru::new(params, false)?,
            scans: PerTypeLru::sized(params, |llmq| i64::from(scan_cache_size(llmq)))?,
            building: BTreeMap::new(),
        })
    }

    /// The live route-B build of `base_hash`, if any; a build every holder dropped is forgotten.
    fn building(&mut self, llmq_type: LlmqType, base_hash: BlockHash) -> Option<Arc<PendingBuild>> {
        let key = building_key(llmq_type, base_hash);
        let live = self.building.get(&key)?.upgrade();
        if live.is_none() {
            self.building.remove(&key);
        }
        live
    }

    /// `mapQuorumsCache.insert` after a build, re-checked: an object already cached is kept and
    /// answered, and while a route-B build of the same quorum is in flight the cache is left to
    /// it, so the cache never holds two objects for one quorum over a caller's. For a deferred
    /// route-B build this runs after V's turn, not at Core's point in the lookup or scan (BL-1084).
    // Core: v24.0.2 llmq/quorumsman.cpp:86, :110
    pub(crate) fn insert_built(
        &mut self,
        llmq_type: LlmqType,
        base_hash: BlockHash,
        quorum: QuorumPtr,
    ) -> QuorumPtr {
        if let Some(cached) = self.objects.get(llmq_type, &base_hash) {
            return cached.clone();
        }
        let in_flight = self.building(llmq_type, base_hash);
        if in_flight.is_none_or(|p| Arc::ptr_eq(&p.quorum.0, &quorum.0)) {
            self.objects.insert(llmq_type, base_hash, quorum.clone());
        }
        quorum
    }
}

/// `CQuorumBlockProcessor::mapMinedCommitmentBlockCache` (`llmq/blockprocessor.h:66-68` at
/// v24.0.2), and the commitments mined rows decoded to (BL-1073 F3), under one leaf mutex: its
/// holder takes nothing else.
pub(crate) struct MinedCaches {
    /// A quorum's mining block, each type's sized `keepOldConnections` (`blockprocessor.cpp:89`,
    /// `llmq/cache.h:45-50` at v24.0.2). It never holds a miss (`:676-680`).
    pub(crate) blocks: PerTypeLru<QuorumHash, BlockHash>,
    /// A mined row's commitment by its quorum and mining block, each type's sized
    /// `keepOldKeys`, as `mapQuorumsCache` is. The block fixes the row's bytes, so an entry is
    /// never stale; an undo drops its block's.
    pub(crate) decoded: PerTypeLru<(QuorumHash, BlockHash), Arc<P2pCommitment>>,
}

impl MinedCaches {
    /// Cold caches for `params`' configured types.
    ///
    /// # Errors
    ///
    /// A configured type whose cache size is below one.
    pub(crate) fn new(params: &ChainSetup) -> Result<Self, ParamsOutOfDomain> {
        Ok(MinedCaches {
            blocks: PerTypeLru::new(params, true)?,
            decoded: PerTypeLru::new(params, false)?,
        })
    }

    /// A view's mined row: its commitment by its block, and, when the map missed, its block
    /// (`blockprocessor.cpp:676-680` at v24.0.2).
    fn read(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: QuorumHash,
        (commitment, block): &MinedCommitment,
        map_missed: bool,
    ) {
        if map_missed {
            self.blocks.insert(llmq_type, quorum_hash, *block);
        }
        self.decoded.insert(llmq_type, (quorum_hash, *block), commitment.clone());
    }

    /// `ProcessCommitment`'s erase, once the commitment's row is written.
    // Core: v24.0.2 llmq/blockprocessor.cpp:448
    pub(crate) fn mined(&mut self, llmq_type: LlmqType, quorum_hash: &QuorumHash) {
        self.blocks.erase(llmq_type, quorum_hash);
    }

    /// `UndoBlock`'s erase, and the commitment `block`, the undone block, mined.
    // Core: v24.0.2 llmq/blockprocessor.cpp:548
    pub(crate) fn undone(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        block: &BlockHash,
    ) {
        self.blocks.erase(llmq_type, quorum_hash);
        self.decoded.erase(llmq_type, &(*quorum_hash, *block));
    }
}

/// D13's hook (D89): what QM1a adds to a build after the members (`quorumsman.cpp:92-107` at
/// v24.0.0, the contributions and the cache-populator thread). It reads no validation answer.
pub trait QuorumBuildHook {
    /// Build contributions and optionally queue warming, under `scheme`, the BLS scheme of the
    /// build's view: Core's `bls_legacy_scheme` as it stands at the call.
    ///
    /// A store or contribution read error is returned to the caller before the object
    /// enters the shared cache, matching Core's `GetQuorum` path.
    fn built(
        &self,
        quorum: &QuorumPtr,
        populate_cache: bool,
        scheme: BlsSchemeKind,
    ) -> Result<(), StoreError>;
}

/// The hook a node installs on its members facade, shared by every route's builds
/// ([`MembersFacade::with_quorum_hook`](super::facade::MembersFacade::with_quorum_hook)).
pub type SharedQuorumHook = Arc<dyn QuorumBuildHook + Send + Sync>;

/// The hook of a facade with none installed: nothing.
pub struct NoQuorumHook;

impl QuorumBuildHook for NoQuorumHook {
    fn built(&self, _: &QuorumPtr, _: bool, _: BlsSchemeKind) -> Result<(), StoreError> {
        Ok(())
    }
}

/// A route-B build deferred off V (BL-1072): the object V made from the mined commitment and the
/// members, with the `populate_cache` and the scheme of the V view that made it. The caller's own
/// thread runs the hook, then the object-cache insert ([`QuorumBuilds::finish`]).
pub(crate) struct PendingBuild {
    quorum: QuorumPtr,
    populate_cache: bool,
    scheme: BlsSchemeKind,
    /// Whether the object may enter the shared cache: its members stood on no made-up list.
    cacheable: bool,
    state: parking_lot::Mutex<BuildState>,
}

enum BuildState {
    Unbuilt,
    Built,
    Failed(StoreError),
}

impl PendingBuild {
    /// The hook under the V view's scheme, then the re-checked insert; once only, whoever of
    /// its holders comes first, the others waiting on it and taking its outcome.
    // Core: v24.0.2 llmq/quorumsman.cpp:91-110
    fn finish(
        &self,
        caches: &parking_lot::Mutex<QuorumCaches>,
        hook: &dyn QuorumBuildHook,
    ) -> Result<(), StoreError> {
        let mut state = self.state.lock();
        match &*state {
            BuildState::Built => return Ok(()),
            BuildState::Failed(e) => return Err(e.clone()),
            BuildState::Unbuilt => {}
        }
        let built = hook.built(&self.quorum, self.populate_cache, self.scheme);
        let (llmq_type, base_hash) = (self.quorum.llmq_type, self.quorum.base_hash);
        let mut caches = caches.lock();
        if self.cacheable {
            let key = building_key(llmq_type, base_hash);
            if caches.building.get(&key).is_some_and(|p| std::ptr::eq(p.as_ptr(), self)) {
                caches.building.remove(&key);
            }
            if built.is_ok() {
                caches.insert_built(llmq_type, base_hash, self.quorum.clone());
            }
        }
        drop(caches);
        *state = match &built {
            Ok(()) => BuildState::Built,
            Err(e) => BuildState::Failed(e.clone()),
        };
        built
    }
}

/// One route-B V turn's deferred work, as [`OnV`](crate::chain::OnV) collects it: the builds its
/// lookups left, in the order V met them, and the scan-cache writes waiting on them.
#[derive(Default)]
pub(crate) struct TurnBuilds {
    builds: Vec<Arc<PendingBuild>>,
    scans: Vec<ScanWrite>,
}

/// A scan-cache write, made once the turn's first `after` builds, its quorums', are built.
struct ScanWrite {
    after: usize,
    llmq_type: LlmqType,
    store: BlockHash,
    quorums: Vec<QuorumPtr>,
}

impl TurnBuilds {
    fn attach(&mut self, pending: Arc<PendingBuild>) -> QuorumPtr {
        let quorum = pending.quorum.clone();
        if !self.builds.iter().any(|p| Arc::ptr_eq(p, &pending)) {
            self.builds.push(pending);
        }
        quorum
    }

    /// The turn's deferred work, to finish on the caller's thread over `facade`'s caches and
    /// hook.
    pub(crate) fn into_builds(self, facade: &MembersFacade) -> QuorumBuilds {
        QuorumBuilds {
            builds: self.builds,
            scans: self.scans,
            caches: facade.quorum_caches(),
            hook: facade.shared_quorum_hook(),
        }
    }
}

/// A route-B turn's quorum builds, deferred off V (BL-1072): what `BuildQuorumFromCommitment`
/// does after the members, the contributions read, build and write and the object-cache insert,
/// and then the turn's scan-cache writes. Core runs them under no validation lock, `cs_db` for
/// the contributions and `m_cs_maps` for the caches only (`quorumsman.cpp:67-112` at v24.0.2).
#[must_use = "a route-B turn's quorums are built only once its builds finish"]
pub struct QuorumBuilds {
    builds: Vec<Arc<PendingBuild>>,
    scans: Vec<ScanWrite>,
    caches: Arc<parking_lot::Mutex<QuorumCaches>>,
    hook: Option<SharedQuorumHook>,
}

impl QuorumBuilds {
    /// Runs each build in V's order on this thread, which must not be V's, each scan-cache
    /// write once its quorums are built. The first build error ends it: that object, and every
    /// scan or build after it, stays out of the caches, as when the builds ran on V.
    ///
    /// # Errors
    ///
    /// The hook's store or contribution read error.
    pub fn finish(self) -> Result<(), StoreError> {
        let hook: &dyn QuorumBuildHook = match &self.hook {
            Some(hook) => hook.as_ref(),
            None => &NoQuorumHook,
        };
        let mut scans = self.scans.into_iter().peekable();
        for (done, pending) in self.builds.iter().enumerate() {
            while let Some(write) = scans.next_if(|w| w.after <= done) {
                self.caches.lock().scans.insert(write.llmq_type, write.store, write.quorums);
            }
            pending.finish(&self.caches, hook)?;
        }
        for write in scans {
            self.caches.lock().scans.insert(write.llmq_type, write.store, write.quorums);
        }
        Ok(())
    }
}

/// Core's `GetQuorum(type, pindex, chain, populate_cache)` over one capability (route B's `OnV`
/// or route C's attempt), bound to the chain ending at `tip`: `mined` reads the mined rows
/// through that chain, `index` is `LookupBlockIndex` over `mined`'s block index, and a build's
/// members call goes through `cap`, its effects to `effects`.
pub(crate) struct Materializer<'m, 'c, C: Capability + ?Sized, L> {
    pub(crate) cap: &'m C,
    pub(crate) ctx: &'m LlmqCtx<'c, StoreError>,
    pub(crate) src: &'m dyn LlmqSource<L, Error = StoreError>,
    pub(crate) mined: &'m dyn MinedCommitmentReader<Error = StoreError>,
    pub(crate) index: &'m dyn BlockLookup,
    pub(crate) tip: BlockId,
    pub(crate) effects: &'m mut dyn EffectSink,
    pub(crate) hook: &'m dyn QuorumBuildHook,
}

/// What `HasQuorum` answered for a mined quorum: the map's block, on the bound chain, or the
/// view's row, read because the map had none there.
enum Mined {
    Block(BlockHash),
    Read(MinedCommitment),
}

/// What [`Materializer::find`] met for a mined quorum: the cached object, a route-B build in
/// flight, or a new object made from the mined commitment and the members, not yet built.
enum Found {
    Cached(QuorumPtr),
    Building(Arc<PendingBuild>),
    New(NewQuorum),
}

/// A new object as `BuildQuorumFromCommitment` holds it after the members (`:80-83` at
/// v24.0.2).
struct NewQuorum {
    quorum: QuorumPtr,
    /// `!(populate_cache && size == 1)`: whether the contributions are built (`:85-89`).
    builds: bool,
    /// The scheme of the view that made it.
    scheme: BlsSchemeKind,
    /// Its members stood on no made-up list, so it may enter the shared cache (OD-CP-51).
    cacheable: bool,
}

impl NewQuorum {
    /// The object as the caller gets it after its build: inserted, re-checked, when cacheable.
    fn insert(self, facade: &MembersFacade) -> QuorumPtr {
        if !self.cacheable {
            return self.quorum;
        }
        let (llmq_type, base_hash) = (self.quorum.llmq_type, self.quorum.base_hash);
        facade.quorums().insert_built(llmq_type, base_hash, self.quorum)
    }
}

impl<C: Capability + ?Sized, L: MnListView<Entry = Arc<Dmn>>> Materializer<'_, '_, C, L> {
    /// `HasQuorum` through the bound chain, the cache (and, for `in_flight`, route B's builds in
    /// flight, under the same lock), else a new object from the mined commitment and the
    /// members. `HasQuorum` answers from the map when the bound chain holds its block, and the
    /// build takes that block's decoded commitment; else both take the view's row, read once.
    /// The view's rows are the chain's at its end, which holds `tip`'s chain, and a quorum is
    /// mined once per chain, so a block of the map on `tip`'s chain is the one the view's row
    /// names. No cache mutex is held across the view's read or the members call (`:560` at
    /// v24.0.0).
    // Core: v24.0.2 llmq/quorumsman.cpp:527-545 GetQuorum, :67-83 BuildQuorumFromCommitment
    fn find(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        populate_cache: bool,
        in_flight: bool,
    ) -> Result<Option<Found>, LlmqError<StoreError>> {
        let base_hash = hash(self.ctx, base)?;
        let quorum_hash = QuorumHash::from(*base_hash.as_bytes());
        let facade = self.cap.facade();
        // :533
        let Some(mined) = self.has_mined_commitment(facade, llmq_type, quorum_hash)? else {
            return Ok(None);
        };
        {
            // :560 at v24.0.0
            let mut caches = facade.quorums();
            if let Some(quorum) = caches.objects.get(llmq_type, &base_hash) {
                return Ok(Some(Found::Cached(quorum.clone())));
            }
            if in_flight && let Some(pending) = caches.building(llmq_type, base_hash) {
                return Ok(Some(Found::Building(pending)));
            }
        }
        // :71 at v24.0.2
        let (commitment, mined_block) = match mined {
            Mined::Read(read) => read,
            Mined::Block(block) => {
                let key = (quorum_hash, block);
                let decoded = facade.mined_caches().decoded.get(llmq_type, &key).cloned();
                match decoded {
                    Some(commitment) => (commitment, block),
                    None => match self.read_mined(facade, llmq_type, quorum_hash, false)? {
                        Some(read) => read,
                        None => return Ok(None),
                    },
                }
            }
        };
        let params = self.ctx.llmq(llmq_type)?;
        let made_up = self.src.made_up_lists();
        // :80 at v24.0.0
        let members = members(self.cap, self.ctx, self.src, self.effects, llmq_type, base, false)?;
        let quorum = QuorumPtr(Arc::new(NodeQuorum {
            llmq_type,
            commitment,
            base,
            base_hash,
            mined_block,
            members,
            keys: Mutex::new(QuorumKeys::default()),
        }));
        Ok(Some(Found::New(NewQuorum {
            quorum,
            builds: !(populate_cache && params.size == 1),
            scheme: self.ctx.bls().scheme(),
            cacheable: self.src.made_up_lists() == made_up,
        })))
    }

    /// `HasMinedCommitment(type, hash, chain)` over the bound chain: the map's block if the chain
    /// holds it, else the view's row, whose block the map takes when it held none.
    // Core: v24.0.2 llmq/blockprocessor.cpp:662-685
    fn has_mined_commitment(
        &self,
        facade: &MembersFacade,
        llmq_type: LlmqType,
        quorum_hash: QuorumHash,
    ) -> Result<Option<Mined>, LlmqError<StoreError>> {
        let cached = facade.mined_caches().blocks.get(llmq_type, &quorum_hash).copied();
        if let Some(block) = cached
            && self.on_chain(&block)
        {
            return Ok(Some(Mined::Block(block)));
        }
        let read = self.read_mined(facade, llmq_type, quorum_hash, cached.is_none())?;
        Ok(read.map(Mined::Read))
    }

    /// `GetMinedCommitment` through the view, its row kept in the caches.
    fn read_mined(
        &self,
        facade: &MembersFacade,
        llmq_type: LlmqType,
        quorum_hash: QuorumHash,
        map_missed: bool,
    ) -> Result<Option<MinedCommitment>, LlmqError<StoreError>> {
        let read = self.mined.mined_commitment(llmq_type, &quorum_hash, self.tip);
        let read = read.map_err(MemberError::View)?;
        if let Some(read) = &read {
            facade.mined_caches().read(llmq_type, quorum_hash, read, map_missed);
        }
        Ok(read)
    }

    /// `chain.Contains(LookupBlockIndex(block))` for the chain ending at `tip`.
    // Core: v24.0.2 llmq/blockprocessor.cpp:683-684
    fn on_chain(&self, block: &BlockHash) -> bool {
        self.index
            .lookup(block)
            .is_some_and(|(id, height)| self.mined.chain().ancestor(self.tip, height) == Some(id))
    }
}

impl<C: Capability + ?Sized, L: MnListView<Entry = Arc<Dmn>>> QuorumMaterializer
    for Materializer<'_, '_, C, L>
{
    type Quorum = QuorumPtr;
    type Error = StoreError;

    /// [`Materializer::find`], then on a new object `BuildQuorumFromCommitment`'s build through
    /// the hook, here, and the re-checked insert.
    // Core: v24.0.0 llmq/quorumsman.cpp:548 GetQuorum (chain overload), :67
    // BuildQuorumFromCommitment
    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        populate_cache: bool,
    ) -> Result<Option<QuorumPtr>, LlmqError<StoreError>> {
        let Some(found) = self.find(llmq_type, base, populate_cache, false)? else {
            return Ok(None);
        };
        let new = match found {
            Found::Cached(quorum) => return Ok(Some(quorum)),
            Found::Building(_) => unreachable!("an inline lookup never joins a build in flight"),
            Found::New(new) => new,
        };
        // :85-89 at v24.0.0: a size-1 quorum the caller caches has no contributions.
        if new.builds {
            // :92-107 at v24.0.0. The hook also runs, and may write a row, for a quorum built on
            // a made-up list, which stays uncached below (OD-CP-51). Such a row is keyed by the
            // made-up members, so it never matches a real quorum's key, and cleanup erases it.
            // With `populate_cache` its warm job runs too, on the uncached quorum: wasted work,
            // with no effect on any cached or stored state.
            self.hook.built(&new.quorum, populate_cache, new.scheme).map_err(MemberError::View)?;
        }
        // :110 (and :86) at v24.0.0; a quorum whose members stood on a made-up list stays out of
        // the shared cache, as its members do (OD-CP-51).
        Ok(Some(new.insert(self.cap.facade())))
    }
}

/// Route B's `GetQuorum` (BL-1072): [`Materializer::find`] on V, and with `turn` the build of a
/// new object left to the caller's thread, which finishes it after V's turn
/// ([`QuorumBuilds::finish`]); a lookup that meets a build in flight takes its object. Without
/// `turn` it is the [`Materializer`]'s, built here.
pub(crate) struct RouteBMaterializer<'m, 'c, C: Capability + ?Sized, L> {
    pub(crate) inner: Materializer<'m, 'c, C, L>,
    pub(crate) turn: Option<&'m RefCell<TurnBuilds>>,
}

impl<C: Capability + ?Sized, L: MnListView<Entry = Arc<Dmn>>> QuorumMaterializer
    for RouteBMaterializer<'_, '_, C, L>
{
    type Quorum = QuorumPtr;
    type Error = StoreError;

    // Core: v24.0.2 llmq/quorumsman.cpp:527-545 GetQuorum, :67-112 BuildQuorumFromCommitment
    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        base: BlockId,
        populate_cache: bool,
    ) -> Result<Option<QuorumPtr>, LlmqError<StoreError>> {
        let Some(turn) = self.turn else {
            return self.inner.get_quorum(llmq_type, base, populate_cache);
        };
        let Some(found) = self.inner.find(llmq_type, base, populate_cache, true)? else {
            return Ok(None);
        };
        let new = match found {
            Found::Cached(quorum) => return Ok(Some(quorum)),
            Found::Building(pending) => return Ok(Some(turn.borrow_mut().attach(pending))),
            Found::New(new) => new,
        };
        let facade = self.inner.cap.facade();
        if !new.builds {
            return Ok(Some(new.insert(facade)));
        }
        let pending = Arc::new(PendingBuild {
            quorum: new.quorum,
            populate_cache,
            scheme: new.scheme,
            cacheable: new.cacheable,
            state: parking_lot::Mutex::new(BuildState::Unbuilt),
        });
        if new.cacheable {
            let key = building_key(llmq_type, pending.quorum.base_hash);
            let mut caches = facade.quorums();
            caches.building.retain(|_, build| build.strong_count() > 0);
            caches.building.insert(key, Arc::downgrade(&pending));
        }
        Ok(Some(turn.borrow_mut().attach(pending)))
    }
}

/// `scanQuorumsCache` as [`dash_evo::llmq::scan_quorums`]' cached overload reads and writes it:
/// the mutex per access (`quorumsman.cpp:213`, `:284` at v24.0.0), so no materializer call runs
/// under it. A scan during which the source made up a list writes nothing (OD-CP-51). Route B's
/// deferring turn writes once its builds finish, and reads its own pending writes first, so the
/// cache only ever holds built objects (BL-1072).
pub(crate) struct FacadeScans<'f> {
    facade: &'f MembersFacade,
    made_up: &'f dyn Fn() -> u64,
    at_start: u64,
    turn: Option<&'f RefCell<TurnBuilds>>,
}

impl<'f> FacadeScans<'f> {
    /// The scan cache of the facade whose gate `cap` holds, for one scan over a source whose
    /// [`made_up_lists`](dash_evo::llmq::LlmqSource::made_up_lists) `made_up` reads.
    pub(crate) fn new<C: Capability + ?Sized>(cap: &'f C, made_up: &'f dyn Fn() -> u64) -> Self {
        Self::route_b(cap, made_up, None)
    }

    /// [`Self::new`], its writes deferred to `turn` when given.
    pub(crate) fn route_b<C: Capability + ?Sized>(
        cap: &'f C,
        made_up: &'f dyn Fn() -> u64,
        turn: Option<&'f RefCell<TurnBuilds>>,
    ) -> Self {
        FacadeScans {
            facade: cap.facade(),
            made_up,
            at_start: made_up(),
            turn,
        }
    }
}

impl ScanCacheStore<QuorumPtr> for FacadeScans<'_> {
    // Core: v24.0.0 llmq/quorumsman.cpp:224
    fn get(&mut self, llmq_type: LlmqType, store: &BlockHash) -> Option<Vec<QuorumPtr>> {
        if let Some(turn) = self.turn {
            let turn = turn.borrow();
            let pending =
                turn.scans.iter().rev().find(|w| w.llmq_type == llmq_type && w.store == *store);
            if let Some(write) = pending {
                return Some(write.quorums.clone());
            }
        }
        self.facade.quorums().scans.get(llmq_type, store).cloned()
    }

    // Core: v24.0.0 llmq/quorumsman.cpp:289-290
    fn insert(&mut self, llmq_type: LlmqType, store: BlockHash, quorums: Vec<QuorumPtr>) {
        if (self.made_up)() != self.at_start {
            return;
        }
        match self.turn {
            Some(turn) => {
                let mut turn = turn.borrow_mut();
                let after = turn.builds.len();
                turn.scans.push(ScanWrite {
                    after,
                    llmq_type,
                    store,
                    quorums,
                });
            }
            None => self.facade.quorums().scans.insert(llmq_type, store, quorums),
        }
    }
}

/// The chain overload's scan cache: Core never reads or writes `scanQuorumsCache` there
/// (`quorumsman.cpp:246-248`, `:283` at v24.0.0), so a call is a bug.
struct NoScanCache;

impl ScanCacheStore<QuorumPtr> for NoScanCache {
    fn get(&mut self, _: LlmqType, _: &BlockHash) -> Option<Vec<QuorumPtr>> {
        unreachable!("a chain-bound scan reads no scan cache")
    }

    fn insert(&mut self, _: LlmqType, _: BlockHash, _: Vec<QuorumPtr>) {
        unreachable!("a chain-bound scan writes no scan cache")
    }
}

/// Route C's quorum manager for types 7 and 9 (D4, D92): the overloads `CheckSpecialTxInner`
/// calls with the active chain while a block connects (`evo/specialtxman.cpp:260`, `:265` at
/// v24.0.0), `GetQuorum(type, hash, chain)` and `ScanQuorums(type, start, n, chain)`, over a
/// [`Materializer`] bound to the attempt's capability and to the chain ending at `tip`. A build's
/// effects go to the sink of the call.
pub(crate) struct AttemptQuorums<'m, 'c, C: Capability + ?Sized, L> {
    pub(crate) cap: &'m C,
    pub(crate) ctx: &'m LlmqCtx<'c, StoreError>,
    pub(crate) src: &'m dyn LlmqSource<L, Error = StoreError>,
    pub(crate) mined: &'m dyn MinedCommitmentReader<Error = StoreError>,
    /// `LookupBlockIndex`: any known header, whatever its chain.
    pub(crate) index: &'m dyn BlockLookup,
    /// The bound chain's end: `pindexPrev`, the active chain's tip while the block connects.
    pub(crate) tip: BlockId,
    pub(crate) hook: &'m dyn QuorumBuildHook,
}

impl<'c, C: Capability + ?Sized, L: MnListView<Entry = Arc<Dmn>>> AttemptQuorums<'_, 'c, C, L> {
    /// The materializer over the bound chain, its effects to `effects`.
    fn materializer<'s>(&'s self, effects: &'s mut dyn EffectSink) -> Materializer<'s, 'c, C, L> {
        Materializer {
            cap: self.cap,
            ctx: self.ctx,
            src: self.src,
            mined: self.mined,
            index: self.index,
            tip: self.tip,
            effects,
            hook: self.hook,
        }
    }
}

impl<C: Capability + ?Sized, L: MnListView<Entry = Arc<Dmn>>> QuorumLookup
    for AttemptQuorums<'_, '_, C, L>
{
    /// `LookupBlockIndex` (`:519`), then the chain overload of `GetQuorum` with `populate_cache`
    /// (`:524`), at v24.0.0; the key is the commitment's `quorumPublicKey`.
    // Core: v24.0.0 llmq/quorumsman.cpp:514 GetQuorum (hash, chain)
    fn get_quorum(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        fx: &mut dyn EffectSink,
    ) -> Result<Option<QuorumKey>, SeamError> {
        let Some((base, _)) = self.index.lookup(&BlockHash::from(*quorum_hash.as_bytes())) else {
            return Ok(None);
        };
        let quorum = self.materializer(fx).get_quorum(llmq_type, base, true);
        Ok(quorum.map_err(seam_error)?.map(|q| {
            let key = q.commitment.bls().quorum_public_key;
            QuorumKey {
                quorum_hash: q.commitment.quorum_hash(),
                public_key: BlsLazyPk::from_value(key.value().clone(), key.scheme()),
            }
        }))
    }

    /// The chain overload: no scan-cache read or write, and each quorum through the chain-bound
    /// materializer (`:246-248`, `:268`, `:283` at v24.0.0; OD-CP-3).
    // Core: v24.0.0 llmq/quorumsman.cpp:171 ScanQuorums (chain)
    fn scan_quorums(
        &mut self,
        llmq_type: LlmqType,
        at: BlockId,
        n: usize,
        out: &mut QuorumScan,
        fx: &mut dyn EffectSink,
    ) -> Result<(), SeamError> {
        if n > MAX_QUORUM_SCAN {
            return Err(SeamError::ScanCapacity);
        }
        out.clear();
        let overload = ScanOverload::ChainBound;
        let mut mat = self.materializer(fx);
        let scanned = scan_quorums(
            self.ctx,
            self.mined,
            &mut NoScanCache,
            &mut mat,
            llmq_type,
            self.tip,
            at,
            n,
            overload,
        )
        .map_err(seam_error)?;
        for quorum in &scanned.quorums {
            out.push(quorum.commitment.quorum_hash())?;
        }
        Ok(())
    }
}

/// A seam's fault, which H4 reports once (D5). `IsQuorumTypeEnabled`'s throw cannot reach here:
/// types 7 and 9 look up the chain's own `llmqTypeMnhf` and `llmqTypePlatform`.
fn seam_error(e: LlmqError<StoreError>) -> SeamError {
    match NodeMemberError::from(e) {
        NodeMemberError::Store(e) => SeamError::Store(e),
        NodeMemberError::UnknownLlmqType(t) => {
            SeamError::Store(StoreError::inconsistent(format!("a quorum lookup of LLMQ type {t}")))
        }
    }
}
