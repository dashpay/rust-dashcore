//! The header chain over the SPV store: opened, created, reset from a legacy store, and
//! replaced, with its source published by generation.

#[cfg(any(test, feature = "test-utils"))]
pub(crate) mod crash_at;
mod driver;
mod event_bridge;
mod ingress;
mod locks;
mod mn;
mod mn_owner;
mod mn_run;
mod no_wait;
mod open_check;
mod pinned;
mod pump;
mod score;
mod status;
mod step;
mod store;
mod sub;
mod task;
#[cfg(test)]
pub(crate) mod tests;

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dash_chain::{
    anchor_candidate, Anchor, AnchorPack, AnchorState, ChainConfig, ChainError, ChainFeeds,
    ChainMeta, ChainReader, ClPersisted, Durability, Evicting, FeedConfig, HeaderChain, OpenError,
    Services, StaticSporks, StoreError,
};
use dash_mnlist::LlmqConfig;
use dash_primitives::BlockHash;
use key_wallet_manager::WalletInterface;
use tokio::sync::{broadcast, mpsc, watch};

use super::anchor::{candidate_meta, InitialSync, Input, Output, StoredChain};
use super::{ClientConfig, FailStopCause, FailStopSource, SpvFailStop};
use crate::chain::checkpoints::{Checkpoint, CheckpointManager};
use crate::error::{AnchorFailure, SpvError, StorageError, SyncError};
use crate::storage::store as spv_store;
use crate::storage::SpvStore;
use crate::sync::SyncEvent;

#[cfg(test)]
pub(crate) use driver::MnProbe;
pub use event_bridge::ChainEventBridge;
pub use ingress::{HeaderIngress, IngressReply, Offered, INGRESS_CAP};
pub(crate) use locks::{
    no_quorum, verdict, LockSeam, OwnerLink, OwnerLinkRx, OwnerSeam, PendingRx, Retry, Verdict,
    Wake,
};
pub use locks::{LockInput, LockWake};
pub use mn::{open_mn_engine, MnOpenError, MnOpened, MnResetReason, PinnedMnChain};
#[cfg(test)]
pub(crate) use mn_owner::commit_mn_writes;
pub(crate) use mn_owner::{MnPayload, MnReply, PendingVerified};
pub(crate) use mn_run::{MnRoute, MnRun};
pub use no_wait::{SpvJoin, SpvReply, SubError};
pub(crate) use open_check::WalletOpenCheck;
use pinned::GenGuard;
pub use pinned::{Departure, PinnedChain};
#[cfg(any(test, feature = "test-utils"))]
pub use pump::log::{MnRequestKind, MnRequestLog, MnRequestPhase, MnRequestSent};
pub(crate) use pump::{report_mn_misbehaviour, MnMisbehaviour, MnNet, Reported};
pub use score::{HeaderMisbehaviour, Refused};
pub use status::{Asked, EstablishGuard, GuardedEstablish, HeaderSyncState, Round};
pub use step::LagBudget;
pub use store::{SpvChainStore, StoreHandle};
pub use sub::{ChainNotice, ChainSub, ResyncWhy, SubItem, SubKind};
pub(crate) use task::{is_stop, BirthReanchor, ReanchorOutcome};
pub use task::{ClReply, HeaderHandle, HeadersReply, IngressReplies, ReplaceOutcome};

/// The resident window of the SPV header chain.
pub const HEADER_WINDOW: u32 = 10_000;

/// The header chain's generation, from its client's source: every chain a host opens or replaces
/// takes the next one, so a generation never repeats in a client. In memory only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainGen(pub u64);

/// A client's generations, from 1. Each client has its own; no generation is compared across
/// clients (DEC-2216 Q7).
#[derive(Clone, Debug)]
pub(crate) struct GenSource(Arc<AtomicU64>);

impl Default for GenSource {
    fn default() -> Self {
        Self(Arc::new(AtomicU64::new(1)))
    }
}

impl GenSource {
    pub(crate) fn next(&self) -> ChainGen {
        ChainGen(self.0.fetch_add(1, Ordering::Relaxed))
    }
}

/// The chain a subscriber reads, by generation. The only way a subscriber learns of a chain.
#[derive(Clone)]
pub struct ChainSource {
    pub gen: ChainGen,
    pub(crate) state: SourceState,
    guard: Arc<GenGuard>,
}

/// A chain's state, in the crate only: managers read a live chain only through
/// [`SpvChainHost::subscribe`] and [`SpvChainHost::pinned`] (Q10).
#[derive(Clone)]
pub(crate) enum SourceState {
    Live {
        feeds: LiveFeeds,
        reader: ChainReader,
    },
    /// The chain of `gen` is being dropped and its store reset.
    Replacing,
    Stopped,
}

/// A live chain's feeds, opaque outside the crate (DEC-1954): only a [`ChainSub`] registers on
/// them, so every live feed the writer waits on is in the lag table, and, outside a concurrent
/// `stop_subscribers()` close (DEC-1966), a step parks at most its [`LagBudget`]'s `time`, one
/// slice and the oversleep of the park that crosses them. Neither the field's type nor its
/// tuple field reaches the inner handle:
///
/// ```compile_fail
/// fn raw(s: &dash_spv::client::chain::SourceState) -> Option<&dash_chain::ChainFeeds> {
///     match s {
///         dash_spv::client::chain::SourceState::Live { feeds, .. } => Some(feeds),
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail
/// fn raw(s: &dash_spv::client::chain::SourceState) -> Option<&dash_chain::ChainFeeds> {
///     match s {
///         dash_spv::client::chain::SourceState::Live { feeds, .. } => Some(&feeds.0),
///         _ => None,
///     }
/// }
/// ```
#[derive(Clone)]
pub struct LiveFeeds(pub(crate) ChainFeeds);

impl ChainSource {
    fn live<H: StoreHandle>(gen: ChainGen, chain: &Chain<H>, guard: &Arc<GenGuard>) -> Self {
        Self {
            gen,
            state: SourceState::Live {
                feeds: LiveFeeds(chain.feeds()),
                reader: chain.reader(),
            },
            guard: Arc::clone(guard),
        }
    }

    fn with(&self, state: SourceState) -> Self {
        Self {
            gen: self.gen,
            state,
            guard: Arc::clone(&self.guard),
        }
    }
}

/// What the host opens and builds chains with.
#[derive(Clone)]
pub struct ChainHostSetup {
    pub config: ClientConfig,
    pub llmq: Arc<LlmqConfig>,
    pub packs: Vec<AnchorPack>,
    /// The wallets' birth height, as the client resolves it.
    pub wallet_birth: Option<u32>,
    pub fail: Arc<SpvFailStop>,
    /// SPORK_19 as the client sees it: the one instance every chain the host builds reads,
    /// shared with the client's `ChainLockManager` (PLAN-r1 §2.2.4).
    pub sporks: Arc<StaticSporks>,
    /// The chain's feeds: SPV's defaults.
    pub feeds: FeedConfig,
    /// The resident window: default [`HEADER_WINDOW`]; tests shrink it.
    pub window: u32,
    /// How long a header step waits for its subscribers: SPV's defaults.
    pub lag: LagBudget,
    #[cfg(test)]
    pub(crate) mn_probe: Option<Arc<MnProbe>>,
    /// Each [`LegacyOpen`] the host's open logs, in order.
    pub legacy_opens: Arc<parking_lot::Mutex<Vec<LegacyOpen>>>,
    /// The client's generations: [`Self::new`] starts a source at 1.
    pub(crate) gens: GenSource,
}

impl ChainHostSetup {
    /// The setup with the network's embedded anchor packs and the client's spork instance.
    pub fn new(
        config: ClientConfig,
        llmq: Arc<LlmqConfig>,
        wallet_birth: Option<u32>,
        fail: Arc<SpvFailStop>,
        sporks: Arc<StaticSporks>,
    ) -> Self {
        let packs = CheckpointManager::for_network(config.network)
            .checkpoints()
            .filter_map(Checkpoint::anchor_pack)
            .collect();
        Self {
            config,
            llmq,
            packs,
            wallet_birth,
            fail,
            sporks,
            feeds: FeedConfig::spv(),
            window: HEADER_WINDOW,
            lag: LagBudget::spv(&FeedConfig::spv()),
            #[cfg(test)]
            mn_probe: None,
            legacy_opens: Arc::default(),
            gens: GenSource::default(),
        }
    }

    fn services(&self) -> Services {
        Services {
            clock: Arc::clone(&self.config.clock),
            sporks: self.sporks.clone(),
            fail: self.fail.clone(),
        }
    }

    /// Logs `notice` once under [`LEGACY_OPEN`] and keeps it in [`Self::legacy_opens`].
    fn legacy_open(&self, notice: LegacyOpen) {
        tracing::warn!(target: LEGACY_OPEN, notice = ?notice, "{notice}");
        self.legacy_opens.lock().push(notice);
    }

    /// `r`, with a failure tripping the fail-stop: the store's state after it is unknown.
    fn durably<T>(&self, r: spv_store::Result<T>, what: &str) -> Result<T, SpvError> {
        r.map_err(|e| {
            let message = format!("{what}: {e}");
            self.fail.trip_cause(FailStopCause::new(FailStopSource::Storage, message));
            SpvError::Storage(e.into())
        })
    }

    /// The height and anchor a Reanchor for wallets born at `birth` targets: none when the client
    /// starts from an explicit height (DEC-2479 (1)); else the candidate at the start height the
    /// birth gives, floored as the client's is (Q-3).
    fn birth_anchor(&self, birth: u32) -> Option<(u32, Anchor)> {
        if self.config.start_from_height.is_some() {
            return None;
        }
        let start = birth.max(self.config.birth_floor());
        let (now, history) = (self.config.clock.node_now(), self.llmq.history_blocks());
        let params = self.llmq.params();
        let to = anchor_candidate(&self.packs, params, (start > 0).then_some(start), now, history);
        Some((anchor_pack(&to).map_or(0, |p| p.height), to))
    }
}

/// The lowest birth above 0 among `wallet`'s wallets. A birth of 0 names no height, so it must not
/// hide a wallet beside it that names one.
pub(crate) fn lowest_known_birth<W: WalletInterface>(wallet: &W) -> Option<u32> {
    let ids = wallet.wallets_behind(u32::MAX).into_iter();
    ids.filter_map(|id| wallet.wallet_birth_height(&id)).filter(|birth| *birth > 0).min()
}

pub type Chain<H> = HeaderChain<SpvChainStore<H>, Evicting>;

/// Owns the header task's handles and the initial sync's driver.
pub struct SpvChainHost {
    handle: HeaderHandle,
    stop: tokio_util::sync::CancellationToken,
    source: watch::Receiver<ChainSource>,
    status: watch::Receiver<HeaderSyncState>,
    subs: Arc<sub::SubTable>,
    ingress: Option<(HeaderIngress, IngressReplies)>,
    /// The driver, until [`drive`](Self::drive) takes it.
    sync: Option<InitialSync>,
}

impl SpvChainHost {
    /// Opens the store's chain, or creates one (`open_chain`), in one store job, and starts
    /// the header task on it, `Live` at the setup's next generation.
    pub async fn open(store: SpvStore, setup: ChainHostSetup) -> Result<Self, SpvError> {
        Self::open_on(store, setup).await
    }

    pub(crate) async fn open_on<H: StoreHandle>(
        h: H,
        setup: ChainHostSetup,
    ) -> Result<Self, SpvError> {
        let job = {
            let (h, setup) = (h.clone(), setup.clone());
            move || open_chain(&h, &setup)
        };
        let (chain, sync) = h.job(job).await??;
        let subs = sub::SubTable::new();
        let t = task::spawn(h, setup, chain, Arc::clone(&subs));
        Ok(Self {
            handle: t.handle,
            stop: t.stop,
            source: t.source,
            status: t.status,
            subs,
            ingress: Some((t.ingress, t.replies)),
            sync: Some(sync),
        })
    }

    pub fn handle(&self) -> HeaderHandle {
        self.handle.clone()
    }

    /// The task's ingress and its replies, for the headers manager: `None` once taken.
    pub fn take_ingress(&mut self) -> Option<(HeaderIngress, IngressReplies)> {
        self.ingress.take()
    }

    pub fn source(&self) -> watch::Receiver<ChainSource> {
        self.source.clone()
    }

    /// The chain's sync state, updated after each step and each [`Round`], as
    /// [`HeaderSyncState`] says.
    pub fn status(&self) -> watch::Receiver<HeaderSyncState> {
        self.status.clone()
    }

    /// A subscriber of the chain, across its generations (PLAN-r1 §2.4). It returns nothing
    /// until [`start_subscribers`](Self::start_subscribers).
    pub fn subscribe(&self, kind: SubKind) -> ChainSub {
        ChainSub::new(kind, self.source(), self.status(), Arc::clone(&self.subs))
    }

    /// The chain's [`SyncEvent`] feed (PLAN-r1 §2.4.4), a [`SubKind::Progress`] subscriber that
    /// sends on `events` once [`run`](ChainEventBridge::run).
    pub fn event_bridge(&self, events: broadcast::Sender<SyncEvent>) -> ChainEventBridge {
        ChainEventBridge::new(self.subscribe(SubKind::Progress), self.source(), events)
    }

    /// Starts every subscriber, those made later too.
    ///
    /// # Errors
    ///
    /// The store's anchor is not Established: nothing is started.
    pub async fn start_subscribers(&self) -> Result<(), SpvError> {
        start_subscribers(&self.status, &self.subs)
    }

    /// The chain as its latest publication left it; `None` while it is being replaced or once
    /// the task has stopped.
    pub fn pinned(&self) -> Option<PinnedChain> {
        pinned(&self.source)
    }

    /// The initial sync's driver, until the host runs it.
    #[cfg(test)]
    pub(crate) fn initial_sync(&self) -> Option<&InitialSync> {
        self.sync.as_ref()
    }

    /// Closes every subscriber's feed, so a header step parked on a pump returns: a stop calls
    /// it before it drains the store. A subscriber still in `next()` resyncs.
    pub fn stop_subscribers(&self) {
        self.subs.close_all("stop");
    }

    /// Ends the header task at its next input, whatever [`HeaderHandle`]s are still alive.
    pub(crate) fn stop_task(&self) {
        self.stop.cancel();
    }
}

/// The `reply` to a command sent on `cmd`, or `None` once the queue closed without one. The end of
/// the reply's own channel is not enough: a command sent just as its task drops the queue stays in
/// it, with its reply sender, until the last command sender is gone.
pub(crate) async fn reply_or_closed<C, F: Future + Unpin>(
    cmd: &mpsc::Sender<C>,
    mut reply: F,
) -> Option<F::Output> {
    tokio::select! {
        biased;
        r = &mut reply => return Some(r),
        () = cmd.closed() => {}
    }
    // A reply sent before the queue closed is there by now.
    tokio::select! {
        biased;
        r = tokio::task::unconstrained(reply) => Some(r),
        () = std::future::ready(()) => None,
    }
}

/// The chain `source` last published; `None` while it is being replaced or once stopped.
pub(crate) fn pinned(source: &watch::Receiver<ChainSource>) -> Option<PinnedChain> {
    let source = source.borrow();
    match &source.state {
        SourceState::Live {
            reader,
            ..
        } => Some(PinnedChain::new(reader, source.gen, Arc::clone(&source.guard))),
        SourceState::Replacing | SourceState::Stopped => None,
    }
}

/// Starts every subscriber, refused unless the store's anchor is Established.
fn start_subscribers(
    status: &watch::Receiver<HeaderSyncState>,
    subs: &sub::SubTable,
) -> Result<(), SpvError> {
    if !status.borrow().established {
        return Err(SyncError::InvalidState(
            "chain subscribers start on an Established header chain only".into(),
        )
        .into());
    }
    subs.start();
    Ok(())
}

/// The store's chain, as the initial sync decides it:
/// - a store no reset wrote whose `meta` is derived, holding a checkpoint's window, is
///   re-anchored there ([`spv_store::Store::reanchor`]) and opened as a stored `meta` is;
/// - a stored `meta` opens it (a Candidate whose reset is not yet followed by the anchor's
///   first step is created again);
/// - a fresh store, a legacy one (headers no reset wrote) and a Candidate whose pack is gone
///   get one Durable reset to a candidate anchor, then a new chain and its first step; a
///   legacy store's candidate is born at most at the store's start, unless
///   `start_from_height` names a start. The reset clears every subscriber's rows and
///   locator, so each subscriber starts again at the anchor; recovery follows it;
/// - with masternode sync off, the new chain is established at once.
///
/// Every read re-hashes the records it returns; a failed write trips the fail-stop.
pub(crate) fn open_chain<H: StoreHandle>(
    h: &H,
    setup: &ChainHostSetup,
) -> Result<(Chain<H>, InitialSync), SpvError> {
    let opened = open_store_chain(h, setup);
    if opened.as_ref().err().is_some_and(rehash_failed) {
        if let Err(e) = crate::storage::mark_damaged_chain(h.store()) {
            tracing::error!("confirming the open's header mismatch: {e}");
        }
    }
    opened
}

/// A failed open a stored record's re-hash can cause: the chain's, the anchor window's, or a
/// row's.
fn rehash_failed(e: &SpvError) -> bool {
    matches!(
        e,
        SpvError::Storage(StorageError::Corruption(_))
            | SpvError::StoredAnchor(
                super::anchor::StoredAnchorError::Rehash { .. }
                    | super::anchor::StoredAnchorError::Storage(StoreError::Corrupt(_))
            )
    )
}

fn open_store_chain<H: StoreHandle>(
    h: &H,
    setup: &ChainHostSetup,
) -> Result<(Chain<H>, InitialSync), SpvError> {
    let store = h.store();
    let mut legacy = store.legacy_start();
    let mut kept = None;
    if legacy.is_some() {
        let floor = setup.llmq.params().consensus.pow_dgw_height.to_u32().saturating_add(24);
        match setup.durably(store.reanchor(&setup.packs, floor), "re-anchoring the header store")? {
            Ok(done) => {
                setup.legacy_open(LegacyOpen::Reanchored(done));
                legacy = None;
            }
            Err(why) => kept = store.start().map(|from| (from, why)),
        }
    }
    let birth = match legacy {
        Some(start) => Some(setup.wallet_birth.map_or(start, |b| b.min(start))),
        None => setup.wallet_birth,
    };
    let mut sync =
        InitialSync::new(setup.config.clone(), Arc::clone(&setup.llmq), setup.packs.clone(), birth);
    let stored = match legacy {
        Some(_) => None,
        None => StoredChain::read(store)?,
    };
    let established =
        stored.as_ref().is_some_and(|s| s.meta().anchor_state == AnchorState::Established);
    let mut chain = None;
    for out in sync.advance(Input::Opened(stored))? {
        match out {
            Output::Diagnostic(d) => tracing::warn!("{d}"),
            Output::Reset(meta) => {
                let done = match legacy {
                    Some(_) => store.reset_legacy(meta),
                    None => store.reset(meta),
                };
                setup.durably(done.and_then(|()| store.recover()), "resetting the header store")?;
                #[cfg(any(test, feature = "test-utils"))]
                crash_at::reach(crash_at::CrashPoint::AfterResetAtOpen);
                let to = (meta.anchor.1, meta.anchor.0);
                setup.legacy_open(match kept {
                    Some((from, why)) => LegacyOpen::Reset {
                        from,
                        to,
                        why,
                    },
                    None => LegacyOpen::Anchored(to),
                });
            }
            Output::BuildChain(anchor) => chain = Some(build(h, setup, &anchor, established)?),
            Output::EstablishUnguarded => {
                setup.durably(store.establish(), "establishing the header chain")?
            }
            Output::StartSubscribers | Output::SyncHeaders => {}
            other => return Err(SyncError::InvalidState(format!("{other:?} at open")).into()),
        }
    }
    let chain = chain.ok_or_else(|| SyncError::InvalidState("no chain at open".into()))?;
    Ok((chain, sync))
}

/// The log target of [`LegacyOpen`].
pub const LEGACY_OPEN: &str = "dash_spv::legacy_open";

/// What the host's open did with a store no reset wrote, or one it resets to a new candidate,
/// logged once under [`LEGACY_OPEN`] with the value in its `notice` field, and kept in
/// [`ChainHostSetup::legacy_opens`]. Heights and hashes are `(height, hash)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyOpen {
    /// Re-anchored at a held checkpoint, every header kept.
    Reanchored(spv_store::Reanchored),
    /// Reset to a candidate anchor, every header and subscriber row cleared.
    Reset {
        from: (u32, BlockHash),
        to: (u32, BlockHash),
        why: spv_store::NoReanchor,
    },
    /// A store with no chain (a first open), or a candidate whose pack is gone: reset to a
    /// candidate anchor, whose header step the open writes (Q-8).
    Anchored((u32, BlockHash)),
}

impl std::fmt::Display for LegacyOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LegacyOpen::Reanchored(r) => write!(
                f,
                "the header store's start {} {} is kept; its anchor is the checkpoint {} {}",
                r.from.0, r.from.1, r.to.0, r.to.1
            ),
            LegacyOpen::Reset {
                from,
                to,
                why,
            } => write!(
                f,
                "the header store from start {} {} is reset to the candidate anchor {} {} ({why})",
                from.0, from.1, to.0, to.1
            ),
            LegacyOpen::Anchored(to) => {
                write!(f, "the header chain is anchored at the candidate {} {}", to.0, to.1)
            }
        }
    }
}

/// Replacement's store job: the old generation `retired` once its pinned reads in flight are
/// done, one Durable reset to a Candidate at `anchor` (refused on an Established store), then
/// the new chain and its first step.
fn replace_chain<H: StoreHandle>(
    h: &H,
    setup: &ChainHostSetup,
    anchor: &Anchor,
    retired: &GenGuard,
) -> Result<Chain<H>, SpvError> {
    retired.retire();
    let meta = candidate_meta(setup.llmq.params(), anchor);
    setup.durably(h.store().reset(meta), "resetting the header store")?;
    #[cfg(any(test, feature = "test-utils"))]
    crash_at::reach(crash_at::CrashPoint::AfterResetAfterFallback);
    build(h, setup, anchor, false)
}

/// A Reanchor's store job: `retired`, `to`'s pack check, then one Durable reset from `from` to a
/// Candidate at `to` keeping the best ChainLock and observed spork (Q-4). Masternode sync off:
/// the new chain and its establish, as open's; on: the next open's initial sync establishes.
fn lower_chain<H: StoreHandle>(
    h: &H,
    setup: &ChainHostSetup,
    to: &Anchor,
    from: &ChainMeta,
    retired: &GenGuard,
) -> Result<Option<Chain<H>>, SpvError> {
    retired.retire();
    if let Some(pack) = anchor_pack(to) {
        let (params, store) = (Arc::clone(setup.llmq.params_arc()), SpvChainStore(h.clone()));
        let cfg = ChainConfig::spv(&params, setup.window);
        Chain::new_anchored(params, cfg, setup.services(), store, &pack)
            .map_err(|e| pack_error(pack.height, e))?;
    }
    let meta = ChainMeta {
        cl: ClPersisted {
            floor: None,
            ..from.cl
        },
        ..candidate_meta(setup.llmq.params(), to)
    };
    let done = h.store().reset_lower(meta, from.anchor);
    setup.durably(done, "lowering the header store for a wallet's birth")?;
    if setup.config.enable_masternodes {
        return Ok(None);
    }
    let chain = build(h, setup, to, false)?;
    setup.durably(h.store().establish(), "establishing the header chain")?;
    Ok(Some(chain))
}

/// The chain at `anchor`: opened when the store holds one, else new with its first step, which
/// carries the ChainLock state a lowering reset kept.
fn build<H: StoreHandle>(
    h: &H,
    setup: &ChainHostSetup,
    anchor: &Anchor,
    established: bool,
) -> Result<Chain<H>, SpvError> {
    let params = Arc::clone(setup.llmq.params_arc());
    let mut cfg = ChainConfig::spv(&params, setup.window);
    cfg.feeds = setup.feeds;
    let store = SpvChainStore(h.clone());
    if established || h.store().view().active.hi.is_some() {
        return HeaderChain::open(params, cfg, setup.services(), store).map_err(open_error);
    }
    let mut chain = match anchor_pack(anchor) {
        None => HeaderChain::new_genesis(params, cfg, setup.services(), store).map_err(chain_error),
        Some(pack) => HeaderChain::new_anchored(params, cfg, setup.services(), store, &pack)
            .map_err(|e| pack_error(pack.height, e)),
    }?;
    if let Some(cl) = h.store().view().meta.map(|m| m.cl) {
        if cl.best.is_some() || cl.enabled_observed {
            chain.restore_cl_state(cl).map_err(chain_error)?;
        }
    }
    let (tip, _) =
        chain.private_tip().ok_or_else(|| SyncError::InvalidState("a new chain's tip".into()))?;
    let mut step = setup.durably(h.store().begin_step(), "the anchor's header step")?;
    let tail = chain.write_header_step(None, &mut step).map_err(chain_error)?;
    setup.durably(step.commit(&tail, Durability::Durable), "the anchor's header step")?;
    chain.activate_segmented(tip, &mut || {}).map_err(chain_error)?;
    chain.records_committed();
    Ok(chain)
}

fn anchor_pack(anchor: &Anchor) -> Option<AnchorPack> {
    match anchor {
        Anchor::Genesis => None,
        Anchor::Checkpoint {
            height,
            hash,
            chain_work,
            window,
        } => Some(AnchorPack {
            height: *height,
            hash: *hash,
            chain_work: *chain_work,
            headers: **window,
        }),
    }
}

fn store_error(e: StoreError) -> SpvError {
    match e {
        StoreError::Corrupt(what) => StorageError::Corruption(what),
        e => StorageError::ReadFailed(e.to_string()),
    }
    .into()
}

fn chain_error(e: ChainError) -> SpvError {
    match e {
        ChainError::Storage(e) => store_error(e),
        e => SyncError::InvalidState(format!("header chain: {e}")).into(),
    }
}

/// [`chain_error`] for a new chain on the compiled pack at `height`: a pack its check refuses
/// is [`AnchorFailure::PackRefused`] (DEC-2216).
fn pack_error(height: u32, e: ChainError) -> SpvError {
    match e {
        ChainError::Anchor(cause) => AnchorFailure::PackRefused {
            height,
            cause: cause.to_string(),
        }
        .into(),
        e => chain_error(e),
    }
}

fn open_error(e: OpenError) -> SpvError {
    match e {
        OpenError::Storage(e) => store_error(e),
        OpenError::Corrupt(c) => StorageError::Corruption(c.to_string()).into(),
        OpenError::Config(e) => SpvError::Config(e.to_string()),
        e => SyncError::InvalidState(format!("opening the header chain: {e}")).into(),
    }
}
