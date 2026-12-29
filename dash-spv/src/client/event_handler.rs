//! Event handler trait for receiving SPV client events.
//!
//! Provides `EventHandler`, a trait with default no-op implementations that
//! consumers override to receive push-based event notifications. The monitoring
//! infrastructure subscribes to internal channels and dispatches to the handler.

use std::fmt::Display;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dash_chain::AncestryError;
use dash_primitives::BlockHash as ChainHash;
use futures::future::BoxFuture;
use tokio::sync::{broadcast, mpsc, watch, Notify, RwLock};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use super::chain::PinnedChain;
use super::FailStopCause;
use crate::error::SpvError;
use crate::network::NetworkEvent;
use crate::storage::{BlockHeaderStorage, PersistentBlockHeaderStorage};
use crate::sync::{SyncEvent, SyncProgress, SyncState};
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::prelude::CoreBlockHeight;
use key_wallet_manager::{WalletEvent, WalletInterface};

/// Minimum time between two logged progress values while no manager changes state.
const PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// The event bus whose events an [`EventHandler`] missed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventBus {
    Sync,
    Network,
    Wallet,
}

impl EventBus {
    /// The name its monitor logs events under.
    fn name(self) -> &'static str {
        match self {
            EventBus::Sync => "SyncEvent",
            EventBus::Network => "NetworkEvent",
            EventBus::Wallet => "WalletEvent",
        }
    }
}

/// The connected peers and the best height they advertised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeersSnapshot {
    pub connected: u32,
    pub best_height: u32,
}

/// The client's state read after a lag, for a handler to resync from.
#[derive(Clone, Debug)]
pub struct LagSnapshot {
    pub progress: SyncProgress,
    pub peers: PeersSnapshot,
}

/// Reads a [`LagSnapshot`] of the running client.
pub(crate) type LagSource = Arc<dyn Fn() -> BoxFuture<'static, LagSnapshot> + Send + Sync>;

/// What a broadcast monitor resyncs the handlers from after a lag.
#[derive(Clone)]
pub(crate) struct LagResync {
    /// Has the progress monitor deliver the current progress again.
    pub(crate) progress: Arc<Notify>,
    pub(crate) latest: LagSource,
}

/// Trait for receiving SPV client events.
///
/// All methods have default no-op implementations, so consumers only
/// need to override the events they care about.
///
/// A monitor that falls behind skips events, reports them to `on_events_lagged` and resyncs
/// `on_progress`; derive state from `SyncProgress`, not from single events.
pub trait EventHandler: Send + Sync + 'static {
    /// Called for sync lifecycle events (headers stored, sync complete, etc.).
    fn on_sync_event(&self, _event: &SyncEvent) {}
    /// Called when peer connections change (connect, disconnect, peer list update).
    fn on_network_event(&self, _event: &NetworkEvent) {}
    /// Called when overall sync progress changes.
    fn on_progress(&self, _progress: &SyncProgress) {}
    /// Called for wallet events (transaction received, balance updated).
    fn on_wallet_event(&self, _event: &WalletEvent) {}
    /// Called on fatal errors (start failure, monitor channel failure, sync loop error), except
    /// a fail-stop, which goes to `on_fail_stop` alone.
    fn on_error(&self, _error: &str) {}
    /// Called in place of `on_error` with the error itself, which it passes on to `on_error` by
    /// default. After [`SyncError::AnchorLowered`](crate::SyncError::AnchorLowered) the client only
    /// has to run again.
    fn on_run_error(&self, error: &SpvError) {
        self.on_error(&error.to_string());
    }
    /// Called once per client, in place of `on_error`, when its fail-stop latch has tripped: a
    /// running client is stopping itself. Its runs fail from then on, so go on with a new client.
    ///
    /// A trip with no sync loop left to report it, during a caller's stop or after a failed start,
    /// reaches this only when `run` is called again. `try_stop`, or that start, returned an error.
    ///
    /// Events queued before the stop may still be delivered after it.
    fn on_fail_stop(&self, _cause: &FailStopCause) {}
    /// Called once per lag of `bus`, before its next event: `missed` events were skipped, and
    /// `latest` was read after the miss.
    ///
    /// After a resync, the events the bus still retained are delivered; they are older than
    /// the snapshot, so delivered tips may step back until that backlog drains.
    fn on_events_lagged(&self, _bus: EventBus, _missed: u64, _latest: &LagSnapshot) {}
}

/// No-op implementation for consumers that don't need event notifications.
impl EventHandler for () {}

/// Spawns a task that monitors a broadcast channel and dispatches events to the handler.
///
/// Every received event is mirrored into `tracing::info!` as `"<name>: <event>"`
/// before consumer handlers run, so installing a tracing subscriber is enough to
/// get event log output. To silence event logs without affecting other
/// subscribers, set a per-target filter such as
/// `dash_spv::client::event_handler=warn`.
///
/// A lag skips the missed events, has the progress delivered again, reports the lag to
/// `on_events_lagged` with a snapshot read after it, and keeps receiving.
/// An unexpected close goes to `on_failure`. On `shutdown` it delivers the events
/// already queued before it exits.
pub(crate) fn spawn_broadcast_monitor<E, F>(
    bus: EventBus,
    mut receiver: broadcast::Receiver<E>,
    handlers: Arc<Vec<Arc<dyn EventHandler>>>,
    resync: LagResync,
    shutdown: CancellationToken,
    on_failure: mpsc::Sender<String>,
    dispatch_fn: F,
) -> JoinHandle<()>
where
    E: Clone + Display + Send + 'static,
    F: Fn(&dyn EventHandler, &E) + Send + Sync + 'static,
{
    let name = bus.name();
    tokio::spawn(async move {
        tracing::debug!("{} monitoring task started", name);
        let dispatch = |event: E| {
            tracing::info!("{}: {}", name, event);
            for handler in handlers.iter() {
                dispatch_fn(handler.as_ref(), &event);
            }
        };
        loop {
            tokio::select! {
                result = receiver.recv() => {
                    match result {
                        Ok(event) => dispatch(event),
                        Err(broadcast::error::RecvError::Closed) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Closed) => {
                            let msg = format!("{} monitor channel closed unexpectedly", name);
                            tracing::error!("{}", msg);
                            let _ = on_failure.try_send(msg);
                            break;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!("{} monitor lagged, skipped {} events", name, n);
                            resync.progress.notify_one();
                            let latest = (resync.latest)().await;
                            for handler in handlers.iter() {
                                handler.on_events_lagged(bus, n, &latest);
                            }
                        }
                    }
                }
                _ = shutdown.cancelled() => {
                    // What was sent before the stop is still owed to the handlers, such as
                    // the departures the network announces while it stops.
                    loop {
                        match receiver.try_recv() {
                            Ok(event) => dispatch(event),
                            Err(broadcast::error::TryRecvError::Lagged(n)) => {
                                tracing::warn!(
                                    "{} monitor lagged while stopping, missed {} events",
                                    name,
                                    n
                                );
                            }
                            Err(_) => break,
                        }
                    }
                    break;
                }
            }
        }
        tracing::debug!("{} monitoring task exiting", name);
    })
}

/// Spawns a task that monitors a watch channel for progress updates.
///
/// Sends the initial progress value, then every change, to the consumer handlers. A
/// `resync` signal delivers the current value again.
///
/// A value is mirrored into `tracing::info!` when a manager changes state or
/// [`PROGRESS_LOG_INTERVAL`] has passed since the last logged one.
pub(crate) fn spawn_progress_monitor(
    mut receiver: watch::Receiver<SyncProgress>,
    handlers: Arc<Vec<Arc<dyn EventHandler>>>,
    resync: Arc<Notify>,
    shutdown: CancellationToken,
    on_failure: mpsc::Sender<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tracing::debug!("Progress monitoring task started");

        let mut logged: Option<(Instant, Vec<SyncState>)> = None;
        let mut dispatch = |progress: &SyncProgress| {
            let states = progress.manager_states();
            let due = logged.as_ref().is_none_or(|(at, logged_states)| {
                *logged_states != states || at.elapsed() >= PROGRESS_LOG_INTERVAL
            });
            if due {
                tracing::info!("SyncProgress: {}", progress);
                logged = Some((Instant::now(), states));
            }
            for handler in handlers.iter() {
                handler.on_progress(progress);
            }
        };

        dispatch(&receiver.borrow_and_update());

        loop {
            tokio::select! {
                result = receiver.changed() => {
                    match result {
                        Ok(()) => dispatch(&receiver.borrow_and_update()),
                        Err(_) if shutdown.is_cancelled() => break,
                        Err(_) => {
                            let msg = "Progress monitor channel closed unexpectedly".to_string();
                            tracing::error!("{}", msg);
                            let _ = on_failure.try_send(msg);
                            break;
                        }
                    }
                }
                _ = resync.notified() => dispatch(&receiver.borrow_and_update()),
                _ = shutdown.cancelled() => break,
            }
        }
        tracing::debug!("Progress monitoring task exiting");
    })
}

/// How often a held chainlock is re-checked while no other signal comes: removing a wallet
/// emits none.
const CHAIN_LOCK_RECHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Where [`spawn_chainlock_wallet_dispatch`] reads whether the wallets' synced chain holds a
/// chainlock's block.
pub(crate) enum ChainView {
    /// The header storage's block at the chainlock's height, for a run with no chain host.
    Headers(Arc<RwLock<PersistentBlockHeaderStorage>>),
    /// Each wallet's checkpoint on the chain host's pinned chain. The pinner returns `None`
    /// while the chain is replaced or stopped.
    Chain(Arc<dyn Fn() -> Option<PinnedChain> + Send + Sync>),
}

/// Where a lagged [`spawn_chainlock_wallet_dispatch`] reads the best chainlock to resync from.
pub(crate) enum ChainLockResync {
    /// On the owner path, the best lock the owner verified in this run; empty until one verifies.
    Verified(watch::Receiver<Option<ChainLock>>),
}

/// Spawns a task that drives chainlock-driven wallet promotion.
///
/// Subscribes to [`SyncEvent::ChainLockReceived`] and [`SyncEvent::SyncComplete`],
/// serializing all `apply_chain_lock` calls on a single task. Only validated chainlocks
/// advance the wallet.
///
/// During the initial sync the newest chainlock is buffered, not applied, and its height is
/// passed on (`note_chain_lock_height`). The first `SyncComplete` (cycle 0, or a later cycle
/// while the initial sync has not completed) moves it into the hold.
///
/// After the initial sync a chainlock is held until the wallets' synced chain holds its block,
/// and then applied once per delivery. At most one chainlock is held: a newer one replaces it,
/// a lower or equal one is ignored. Once applied it is no longer held, so the same chainlock
/// delivered again (the masternode-ready re-broadcast, a lag resync) is applied again, which
/// the wallet ignores. A held chainlock never notes its height. What "holds" means depends on
/// the `view`:
///
/// - [`ChainView::Headers`]: the header storage's block at its height is its block. There is
///   no wait on the wallets' synced heights. The buffered chainlock is noted as it arrives.
/// - [`ChainView::Chain`]: every wallet is synced to its height, every wallet's locator top is
///   on the pinned chain at that wallet's synced height, and that block's ancestor at the
///   chainlock's height is its block. An unknown or retired block, a failed read or a missing
///   locator holds it. The buffered chainlock is noted only once it would pass, and it waits
///   in the buffer until then.
///
/// The readiness check and the apply (or the note) run under one wallet write guard. A held
/// or waiting chainlock is re-checked on the next chainlock, `SyncComplete`, a lag on either
/// channel, a wallet's [`WalletEvent::SyncHeightAdvanced`], and every
/// [`CHAIN_LOCK_RECHECK_INTERVAL`] while it waits.
///
/// A lag resyncs: synced progress completes the initial sync, then the best chainlock read from
/// `resync` (`None` when ChainLocks are off) takes the validated path.
///
/// This is the single-writer point that the architecture relies on:
/// promotions never interleave with each other.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_chainlock_wallet_dispatch<W>(
    sync_event_rx: broadcast::Receiver<SyncEvent>,
    wallet_event_rx: broadcast::Receiver<WalletEvent>,
    progress: watch::Receiver<SyncProgress>,
    resync: Option<ChainLockResync>,
    wallet: Arc<RwLock<W>>,
    view: ChainView,
    shutdown: CancellationToken,
    on_failure: mpsc::Sender<String>,
) -> JoinHandle<()>
where
    W: WalletInterface + 'static,
{
    run_chainlock_wallet_dispatch(
        ChainLockDispatch::new(wallet, view),
        sync_event_rx,
        wallet_event_rx,
        progress,
        resync,
        shutdown,
        on_failure,
    )
}

/// Spawns `dispatch`'s event loop: see [`spawn_chainlock_wallet_dispatch`].
fn run_chainlock_wallet_dispatch<W>(
    mut dispatch: ChainLockDispatch<W>,
    mut sync_event_rx: broadcast::Receiver<SyncEvent>,
    mut wallet_event_rx: broadcast::Receiver<WalletEvent>,
    progress: watch::Receiver<SyncProgress>,
    resync: Option<ChainLockResync>,
    shutdown: CancellationToken,
    on_failure: mpsc::Sender<String>,
) -> JoinHandle<()>
where
    W: WalletInterface + 'static,
{
    const NAME: &str = "ChainLock→wallet dispatch";
    tokio::spawn(async move {
        tracing::debug!("{} task started", NAME);
        let mut recheck = tokio::time::interval(CHAIN_LOCK_RECHECK_INTERVAL);
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let fail = |what: &str| {
            let msg = format!("{} {} channel closed unexpectedly", NAME, what);
            tracing::error!("{}", msg);
            let _ = on_failure.try_send(msg);
        };
        loop {
            let waiting = dispatch.waiting();
            tokio::select! {
                result = sync_event_rx.recv() => {
                    match result {
                        Ok(SyncEvent::ChainLockReceived { chain_lock, validated: true }) => {
                            dispatch.chain_lock(chain_lock).await;
                        }
                        Ok(SyncEvent::SyncComplete { cycle, .. })
                            if cycle == 0 || !dispatch.initial_sync_complete =>
                        {
                            dispatch.complete_initial_sync().await;
                        }
                        Ok(SyncEvent::SyncComplete { .. }) => dispatch.recheck().await,
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Closed) => {
                            fail("SyncEvent");
                            break;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!("{} monitor lagged, skipped {} events", NAME, n);
                            let synced = progress.borrow().is_synced();
                            if synced && !dispatch.initial_sync_complete {
                                dispatch.complete_initial_sync().await;
                            }
                            if let Some(chain_lock) = resync_chain_lock(NAME, resync.as_ref()).await
                            {
                                dispatch.chain_lock(chain_lock).await;
                            }
                            dispatch.recheck().await;
                        }
                    }
                }
                result = wallet_event_rx.recv() => {
                    match result {
                        Ok(WalletEvent::SyncHeightAdvanced { .. }) => dispatch.recheck().await,
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Closed) => {
                            fail("WalletEvent");
                            break;
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) if shutdown.is_cancelled() => break,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            tracing::warn!("{} wallet events lagged, skipped {} events", NAME, n);
                            dispatch.recheck().await;
                        }
                    }
                }
                _ = recheck.tick(), if waiting => dispatch.recheck().await,
                _ = shutdown.cancelled() => break,
            }
            if !waiting && dispatch.waiting() {
                recheck.reset();
            }
        }
        tracing::debug!("{} task exiting", NAME);
    })
}

/// The wallet state [`spawn_chainlock_wallet_dispatch`] keeps between events.
struct ChainLockDispatch<W> {
    wallet: Arc<RwLock<W>>,
    view: ChainView,
    initial_sync_complete: bool,
    /// The newest chainlock seen during the initial sync.
    deferred_chain_lock: Option<ChainLock>,
    /// The buffered chainlock's height was noted.
    deferred_noted: bool,
    /// The chainlock waiting for the wallets' synced chain to hold its block.
    held: Option<ChainLock>,
    /// Every chainlock [`Self::hold`] took or ignored, in order.
    #[cfg(test)]
    holds: Option<watch::Sender<Vec<Hold>>>,
}

/// What [`ChainLockDispatch::hold`] did with a chainlock at a height.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    Held(CoreBlockHeight),
    Ignored(CoreBlockHeight),
}

impl<W: WalletInterface> ChainLockDispatch<W> {
    fn new(wallet: Arc<RwLock<W>>, view: ChainView) -> Self {
        Self {
            wallet,
            view,
            initial_sync_complete: false,
            deferred_chain_lock: None,
            deferred_noted: false,
            held: None,
            #[cfg(test)]
            holds: None,
        }
    }

    /// A validated chainlock: held once the initial sync completed, buffered before.
    async fn chain_lock(&mut self, chain_lock: ChainLock) {
        if self.initial_sync_complete {
            self.hold(chain_lock);
            self.try_apply().await;
        } else if self
            .deferred_chain_lock
            .as_ref()
            .is_none_or(|buffered| chain_lock.block_height > buffered.block_height)
        {
            self.deferred_chain_lock = Some(chain_lock);
            self.deferred_noted = false;
            self.note_buffered().await;
        }
    }

    /// The end of the initial sync: the buffered chainlock moves into the hold.
    async fn complete_initial_sync(&mut self) {
        self.initial_sync_complete = true;
        if let Some(chain_lock) = self.deferred_chain_lock.take() {
            self.hold(chain_lock);
        }
        self.try_apply().await;
    }

    /// A chainlock is held, or a buffered one waits to be noted.
    fn waiting(&self) -> bool {
        self.held.is_some() || (self.deferred_chain_lock.is_some() && !self.deferred_noted)
    }

    async fn recheck(&mut self) {
        self.note_buffered().await;
        self.try_apply().await;
    }

    /// Holds `chain_lock` unless the held one is at or above its height.
    fn hold(&mut self, chain_lock: ChainLock) {
        let height = chain_lock.block_height;
        match &self.held {
            Some(held) if height <= held.block_height => {
                tracing::debug!(
                    "Ignoring ChainLock at height {}: the one at {} is held",
                    height,
                    held.block_height
                );
                #[cfg(test)]
                self.observe(Hold::Ignored(height));
            }
            _ => {
                tracing::debug!(
                    "Holding ChainLock at height {} until the wallets' chain holds its block",
                    height
                );
                self.held = Some(chain_lock);
                #[cfg(test)]
                self.observe(Hold::Held(height));
            }
        }
    }

    #[cfg(test)]
    fn observe(&self, hold: Hold) {
        if let Some(holds) = &self.holds {
            holds.send_modify(|holds| holds.push(hold));
        }
    }

    /// Notes the buffered chainlock's height once: in the chain view only once it is ready.
    async fn note_buffered(&mut self) {
        let Some(chain_lock) = self.deferred_chain_lock.as_ref().filter(|_| !self.deferred_noted)
        else {
            return;
        };
        let mut wallet = self.wallet.write().await;
        let ready = match &self.view {
            ChainView::Headers(_) => true,
            ChainView::Chain(pinner) => chain_holds(&*wallet, pinner.as_ref(), chain_lock),
        };
        if ready {
            wallet.note_chain_lock_height(chain_lock.block_height);
            self.deferred_noted = true;
        }
    }

    /// Applies the held chainlock once the wallets' synced chain holds its block.
    async fn try_apply(&mut self) {
        let Some(chain_lock) = self.held.as_ref() else {
            return;
        };
        let header_holds = match &self.view {
            ChainView::Headers(headers) => Some(header_holds(headers, chain_lock).await),
            ChainView::Chain(_) => None,
        };
        if header_holds == Some(false) {
            return;
        }
        let mut wallet = self.wallet.write().await;
        let ready = match &self.view {
            ChainView::Headers(_) => true,
            ChainView::Chain(pinner) => chain_holds(&*wallet, pinner.as_ref(), chain_lock),
        };
        if let Some(chain_lock) = self.held.take_if(|_| ready) {
            wallet.apply_chain_lock(chain_lock);
        }
    }
}

/// The header storage's block at `chain_lock`'s height is its block.
async fn header_holds(
    headers: &RwLock<PersistentBlockHeaderStorage>,
    chain_lock: &ChainLock,
) -> bool {
    match headers.read().await.get_header(chain_lock.block_height).await {
        Ok(header) => header.is_some_and(|header| *header.hash() == chain_lock.block_hash),
        Err(e) => {
            tracing::warn!(
                "Could not read the header at {} for a held chainlock: {}",
                chain_lock.block_height,
                e
            );
            false
        }
    }
}

/// Every wallet is synced to `chain_lock`'s height, on a branch that holds its block.
fn chain_holds<W: WalletInterface>(
    wallet: &W,
    pinner: &(dyn Fn() -> Option<PinnedChain> + Send + Sync),
    chain_lock: &ChainLock,
) -> bool {
    let height = chain_lock.block_height;
    if wallet.synced_height() < height {
        return false;
    }
    let Some(pin) = pinner() else {
        return false;
    };
    let locked = ChainHash::from(chain_lock.block_hash.to_byte_array());
    wallet.wallets_behind(CoreBlockHeight::MAX).iter().all(|wallet_id| {
        let Some(top) = wallet.wallet_synced_locator(wallet_id).and_then(|l| l.first().copied())
        else {
            return false;
        };
        let top = ChainHash::from(top.to_byte_array());
        let synced = wallet.wallet_synced_height(wallet_id);
        match ancestor_of_checkpoint(&pin, &top, synced, height) {
            Ok(ancestor) => ancestor == Some(locked),
            Err(e) => {
                tracing::debug!("A held chainlock's branch check failed: {}", e);
                false
            }
        }
    })
}

/// The ancestor at `height` of the wallet checkpoint `top`, when `pin` holds `top` at `synced`.
fn ancestor_of_checkpoint(
    pin: &PinnedChain,
    top: &ChainHash,
    synced: CoreBlockHeight,
    height: CoreBlockHeight,
) -> Result<Option<ChainHash>, AncestryError> {
    let Some(id) = pin.lookup(top)? else {
        return Ok(None);
    };
    if pin.entry(id)?.height != synced {
        return Ok(None);
    }
    pin.ancestor_hash(top, height)
}

/// The best chainlock a lagged dispatch resyncs from.
pub(super) async fn resync_chain_lock(
    name: &str,
    resync: Option<&ChainLockResync>,
) -> Option<ChainLock> {
    let ChainLockResync::Verified(verified) = resync?;
    let chain_lock = verified.borrow().clone();
    match &chain_lock {
        Some(chain_lock) => tracing::info!(
            "{} resyncs from the verified best chainlock at height {}",
            name,
            chain_lock.block_height
        ),
        None => tracing::info!("{} has no verified best chainlock to resync from", name),
    }
    chain_lock
}

/// How often the reservation-sweep task wakes to reclaim expired reservations.
const RESERVATION_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Periodically reclaim receive-address reservations that were handed out but
/// never funded and never explicitly released, which would otherwise pin
/// gap-limit headroom forever.
///
/// The wallet keeps no clock, so this task supplies `now` from the system clock
/// and the caller-supplied `ttl` (seconds). A system-clock failure yields a
/// `now` of `0`, which the wallet treats as "no clock" and reclaims nothing.
/// Runs until `shutdown` is cancelled.
pub(crate) fn spawn_reservation_sweep<W>(
    wallet: Arc<RwLock<W>>,
    ttl_secs: u64,
    shutdown: CancellationToken,
) -> JoinHandle<()>
where
    W: WalletInterface + 'static,
{
    const NAME: &str = "Reservation sweep";
    tokio::spawn(async move {
        tracing::debug!("{} task started", NAME);
        let mut interval = tokio::time::interval(RESERVATION_SWEEP_INTERVAL);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let reclaimed = wallet.write().await.sweep_expired_reservations(now, ttl_secs);
                    if reclaimed > 0 {
                        tracing::debug!("{}: reclaimed {} expired reservation(s)", NAME, reclaimed);
                    }
                }
                _ = shutdown.cancelled() => break,
            }
        }
        tracing::debug!("{} task exiting", NAME);
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::sync::{broadcast, mpsc, watch, Notify};
    use tokio_util::sync::CancellationToken;

    use super::{
        spawn_broadcast_monitor, spawn_progress_monitor, EventBus, EventHandler, LagResync,
        LagSnapshot, PeersSnapshot,
    };
    use crate::network::NetworkEvent;
    use crate::sync::{BlockHeadersProgress, ManagerIdentifier, SyncEvent, SyncProgress};
    use crate::test_utils::{lag_harness, test_socket_address};
    use key_wallet_manager::WalletEvent;
    use parking_lot::Mutex;

    struct RecordingHandler {
        sync_count: AtomicUsize,
        network_count: AtomicUsize,
        progress_count: AtomicUsize,
        wallet_count: AtomicUsize,
        error_count: AtomicUsize,
    }

    impl RecordingHandler {
        fn new() -> Self {
            Self {
                sync_count: AtomicUsize::new(0),
                network_count: AtomicUsize::new(0),
                progress_count: AtomicUsize::new(0),
                wallet_count: AtomicUsize::new(0),
                error_count: AtomicUsize::new(0),
            }
        }
    }

    impl EventHandler for RecordingHandler {
        fn on_sync_event(&self, _event: &SyncEvent) {
            self.sync_count.fetch_add(1, Ordering::SeqCst);
        }
        fn on_network_event(&self, _event: &NetworkEvent) {
            self.network_count.fetch_add(1, Ordering::SeqCst);
        }
        fn on_progress(&self, _progress: &SyncProgress) {
            self.progress_count.fetch_add(1, Ordering::SeqCst);
        }
        fn on_wallet_event(&self, _event: &WalletEvent) {
            self.wallet_count.fetch_add(1, Ordering::SeqCst);
        }
        fn on_error(&self, _error: &str) {
            self.error_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn handlers(
        entries: impl IntoIterator<Item = Arc<dyn EventHandler>>,
    ) -> Arc<Vec<Arc<dyn EventHandler>>> {
        Arc::new(entries.into_iter().collect())
    }

    fn resync() -> Arc<Notify> {
        Arc::new(Notify::new())
    }

    fn lag_resync(progress: Arc<Notify>) -> LagResync {
        LagResync {
            progress,
            latest: Arc::new(|| {
                Box::pin(async {
                    LagSnapshot {
                        progress: SyncProgress::default(),
                        peers: PeersSnapshot {
                            connected: 0,
                            best_height: 0,
                        },
                    }
                })
            }),
        }
    }

    #[tokio::test]
    async fn noop_handler_does_not_panic() {
        let handler: () = ();
        let event = SyncEvent::BlockHeadersStored {
            tip_height: 100,
        };
        handler.on_sync_event(&event);
        handler.on_network_event(&NetworkEvent::PeersUpdated {
            addresses: vec![],
            best_height: 0,
        });
        handler.on_progress(&SyncProgress::default());
        handler.on_error("test error");
    }

    #[tokio::test]
    async fn broadcast_monitor_dispatches_events() {
        let (tx, rx) = broadcast::channel(16);
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_broadcast_monitor(
            EventBus::Sync,
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            lag_resync(resync()),
            shutdown.clone(),
            failure_tx,
            |h, event: &SyncEvent| h.on_sync_event(event),
        );

        tx.send(SyncEvent::BlockHeadersStored {
            tip_height: 1,
        })
        .unwrap();
        tx.send(SyncEvent::BlockHeadersStored {
            tip_height: 2,
        })
        .unwrap();
        tx.send(SyncEvent::SyncStart {
            identifier: ManagerIdentifier::BlockHeader,
        })
        .unwrap();

        // Give the task time to process
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        shutdown.cancel();
        task.await.unwrap();

        assert_eq!(handler.sync_count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn broadcast_monitor_exits_on_shutdown() {
        let (_tx, rx) = broadcast::channel::<SyncEvent>(16);
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_broadcast_monitor(
            EventBus::Sync,
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            lag_resync(resync()),
            shutdown.clone(),
            failure_tx,
            |h, event: &SyncEvent| h.on_sync_event(event),
        );

        shutdown.cancel();
        task.await.unwrap();

        assert_eq!(handler.sync_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn broadcast_monitor_fails_on_unexpected_channel_close() {
        let (tx, rx) = broadcast::channel::<SyncEvent>(16);
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, mut failure_rx) = mpsc::channel(1);

        let task = spawn_broadcast_monitor(
            EventBus::Sync,
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            lag_resync(resync()),
            shutdown.clone(),
            failure_tx,
            |h, event: &SyncEvent| h.on_sync_event(event),
        );

        // Drop sender without cancelling shutdown — this is unexpected
        drop(tx);
        task.await.unwrap();

        let msg = failure_rx.try_recv().expect("should have received failure message");
        assert!(msg.contains("closed unexpectedly"));
        assert_eq!(handler.error_count.load(Ordering::SeqCst), 0);
    }

    /// Every sync event's height and every lag, in delivery order.
    #[derive(Default)]
    struct LagRecorder(Mutex<Vec<Delivered>>);

    #[derive(Clone, Debug, PartialEq)]
    enum Delivered {
        Tip(u32),
        Lagged {
            bus: EventBus,
            missed: u64,
            tip: u32,
            peers: PeersSnapshot,
        },
        Progress,
        Error,
    }

    impl EventHandler for LagRecorder {
        fn on_sync_event(&self, event: &SyncEvent) {
            if let SyncEvent::BlockHeadersStored {
                tip_height,
            } = event
            {
                self.0.lock().push(Delivered::Tip(*tip_height));
            }
        }
        fn on_progress(&self, _progress: &SyncProgress) {
            self.0.lock().push(Delivered::Progress);
        }
        fn on_error(&self, _error: &str) {
            self.0.lock().push(Delivered::Error);
        }
        fn on_events_lagged(&self, bus: EventBus, missed: u64, latest: &LagSnapshot) {
            self.0.lock().push(Delivered::Lagged {
                bus,
                missed,
                tip: latest.progress.headers().unwrap().tip_height(),
                peers: latest.peers,
            });
        }
    }

    /// One lag is reported once, with a snapshot read after the miss and before the events the
    /// bus retained; the monitor keeps running.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lagged_sync_bus_resyncs_once() {
        let stored = |tip_height| SyncEvent::BlockHeadersStored {
            tip_height,
        };
        let recorder = Arc::new(LagRecorder::default());
        let mut harness = lag_harness(recorder.clone(), EventBus::Sync, 2, |h, e| {
            h.on_sync_event(e);
        });
        let mut headers = BlockHeadersProgress::default();
        headers.update_tip_height(777);
        let mut latest = SyncProgress::default();
        latest.update_headers(headers);
        harness.overflow(stored(1), (2..=6).map(stored), latest).await;

        let mut expected = vec![
            Delivered::Tip(1),
            Delivered::Lagged {
                bus: EventBus::Sync,
                missed: 3,
                tip: 777,
                peers: PeersSnapshot {
                    connected: 3,
                    best_height: 1000,
                },
            },
            Delivered::Tip(5),
            Delivered::Tip(6),
        ];
        let delivered = async |count: usize| {
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while recorder.0.lock().len() < count {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the monitor delivers");
            recorder.0.lock().clone()
        };
        assert_eq!(delivered(4).await, expected);

        harness.tx.send(stored(7)).unwrap();
        expected.push(Delivered::Tip(7));
        assert_eq!(delivered(5).await, expected);
        assert!(!harness.task.is_finished());
        assert!(harness.failure.try_recv().is_err());
        harness.shutdown.cancel();
        harness.task.await.unwrap();
        assert_eq!(*recorder.0.lock(), expected);
    }

    #[tokio::test]
    async fn progress_monitor_sends_initial_and_updates() {
        let (tx, rx) = watch::channel(SyncProgress::default());
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_progress_monitor(
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            resync(),
            shutdown.clone(),
            failure_tx,
        );

        // Give the task time to send initial progress
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Send two updates
        tx.send_modify(|_| {});
        tx.send_modify(|_| {});
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        shutdown.cancel();
        task.await.unwrap();

        // 1 initial + at least 1 update (watch coalesces rapid updates)
        assert!(handler.progress_count.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn progress_monitor_fails_on_unexpected_sender_drop() {
        let (tx, rx) = watch::channel(SyncProgress::default());
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, mut failure_rx) = mpsc::channel(1);

        let task = spawn_progress_monitor(
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            resync(),
            shutdown.clone(),
            failure_tx,
        );

        // Give it time to send initial
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Drop sender without cancelling shutdown — this is unexpected
        drop(tx);
        task.await.unwrap();

        // At least the initial progress was sent, failure sent via channel
        assert!(handler.progress_count.load(Ordering::SeqCst) >= 1);
        assert_eq!(handler.error_count.load(Ordering::SeqCst), 0);
        let msg = failure_rx.try_recv().expect("should have received failure message");
        assert!(msg.contains("closed unexpectedly"));
    }

    /// Events sent before the shutdown are still delivered, such as the departures
    /// the network announces while it stops.
    #[tokio::test]
    async fn network_event_dispatch() {
        let (tx, rx) = broadcast::channel(64);
        let handler = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_broadcast_monitor(
            EventBus::Network,
            rx,
            handlers([handler.clone() as Arc<dyn EventHandler>]),
            lag_resync(resync()),
            shutdown.clone(),
            failure_tx,
            |h, event: &NetworkEvent| h.on_network_event(event),
        );

        for id in 0..16 {
            let addr = test_socket_address(id);
            tx.send(NetworkEvent::PeerConnected(addr)).unwrap();
            tx.send(NetworkEvent::PeerDisconnected(addr)).unwrap();
        }
        // Before the monitor first runs, so all the events are still queued.
        shutdown.cancel();
        task.await.unwrap();

        assert_eq!(handler.network_count.load(Ordering::SeqCst), 32);
    }

    #[tokio::test]
    async fn broadcast_monitor_dispatches_to_all_handlers() {
        let (tx, rx) = broadcast::channel(16);
        let first = Arc::new(RecordingHandler::new());
        let second = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_broadcast_monitor(
            EventBus::Sync,
            rx,
            handlers([
                first.clone() as Arc<dyn EventHandler>,
                second.clone() as Arc<dyn EventHandler>,
            ]),
            lag_resync(resync()),
            shutdown.clone(),
            failure_tx,
            |h, event: &SyncEvent| h.on_sync_event(event),
        );

        tx.send(SyncEvent::BlockHeadersStored {
            tip_height: 1,
        })
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        shutdown.cancel();
        task.await.unwrap();

        assert_eq!(first.sync_count.load(Ordering::SeqCst), 1);
        assert_eq!(second.sync_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn progress_monitor_dispatches_to_all_handlers() {
        let (tx, rx) = watch::channel(SyncProgress::default());
        let first = Arc::new(RecordingHandler::new());
        let second = Arc::new(RecordingHandler::new());
        let shutdown = CancellationToken::new();
        let (failure_tx, _failure_rx) = mpsc::channel(1);

        let task = spawn_progress_monitor(
            rx,
            handlers([
                first.clone() as Arc<dyn EventHandler>,
                second.clone() as Arc<dyn EventHandler>,
            ]),
            resync(),
            shutdown.clone(),
            failure_tx,
        );

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tx.send_modify(|_| {});
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        shutdown.cancel();
        task.await.unwrap();

        assert!(first.progress_count.load(Ordering::SeqCst) >= 2);
        assert!(second.progress_count.load(Ordering::SeqCst) >= 2);
    }

    /// The ChainLock dispatch in the Headers view: a lock is applied once the header storage
    /// holds its block.
    mod hold {
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use std::time::Duration;

        use dashcore::bls_sig_utils::BLSSignature;
        use dashcore::ephemerealdata::chain_lock::ChainLock;
        use dashcore::ephemerealdata::instant_lock::InstantLock;
        use dashcore::prelude::CoreBlockHeight;
        use dashcore::{
            Address, Block, BlockHash, Header, OutPoint, ScriptBuf, Transaction, TxMerkleNode,
        };
        use tokio::sync::{broadcast, mpsc, watch, RwLock};
        use tokio_util::sync::CancellationToken;

        use super::super::{
            run_chainlock_wallet_dispatch, spawn_chainlock_wallet_dispatch, ChainLockDispatch,
            ChainLockResync, ChainView, Hold,
        };
        use crate::storage::{
            BlockHeaderStorage, DiskStorageManager, MetadataStorage, StorageManager,
        };
        use crate::sync::{
            BlockHeadersProgress, SyncEvent, SyncProgress, SyncState,
            BEST_CHAINLOCK_METADATA_STORAGE_KEY,
        };
        use crate::types::HashedBlockHeader;
        use key_wallet_manager::{
            BlockProcessingResult, MempoolTransactionResult, WalletError, WalletEvent, WalletId,
            WalletInterface,
        };

        /// The sync event bus's default capacity.
        fn sync_event_bus() -> broadcast::Sender<SyncEvent> {
            broadcast::Sender::new(10_000)
        }

        pub(super) fn synced_progress() -> SyncProgress {
            let mut headers = BlockHeadersProgress::default();
            headers.set_state(SyncState::Synced);
            let mut progress = SyncProgress::default();
            progress.update_headers(headers);
            assert!(progress.is_synced());
            progress
        }

        /// The header at `height` on `branch`: branch 0 is `Header::dummy`'s.
        pub(super) fn header(height: u32, branch: u8) -> Header {
            Header {
                merkle_root: TxMerkleNode::from_byte_array([branch; 32]),
                ..Header::dummy(height)
            }
        }

        /// A chainlock on branch 0's block at `block_height`.
        pub(super) fn chain_lock(block_height: u32) -> ChainLock {
            chain_lock_on(block_height, 0)
        }

        pub(super) fn chain_lock_on(block_height: u32, branch: u8) -> ChainLock {
            ChainLock {
                block_height,
                block_hash: header(block_height, branch).block_hash(),
                signature: BLSSignature::from([0u8; 96]),
            }
        }

        /// Stores `branch`'s headers at `heights`, replacing those stored at and above its start.
        pub(super) async fn store_headers(
            storage: &DiskStorageManager,
            heights: std::ops::Range<u32>,
            branch: u8,
        ) {
            let headers = storage.block_headers();
            let mut headers = headers.write().await;
            if heights.start > 0 {
                headers.truncate_above(heights.start - 1).await.unwrap();
            }
            let batch: Vec<_> =
                heights.clone().map(|h| HashedBlockHeader::from(header(h, branch))).collect();
            headers.store_headers_at_height(&batch, heights.start).await.unwrap();
        }

        /// Stores `chain_lock` as the ChainLock manager's best.
        pub(super) async fn store_best_chain_lock(
            storage: &DiskStorageManager,
            chain_lock: &ChainLock,
        ) {
            let bytes = serde_json::to_vec(chain_lock).unwrap();
            storage
                .metadata()
                .write()
                .await
                .store_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY, &bytes)
                .await
                .unwrap();
        }

        pub(super) async fn wait_until(what: &str, mut done: impl AsyncFnMut() -> bool) {
            for _ in 0..1000 {
                if done().await {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("timed out waiting until {what}");
        }

        /// Records the chainlocks the dispatch hands the wallet. Every wallet is synced to 0.
        pub(super) struct ChainLockWallet {
            pub(super) applied: Vec<u32>,
            pub(super) noted: Vec<u32>,
            pub(super) events: broadcast::Sender<WalletEvent>,
        }

        impl Default for ChainLockWallet {
            fn default() -> Self {
                Self {
                    applied: Vec::new(),
                    noted: Vec::new(),
                    events: broadcast::channel(16).0,
                }
            }
        }

        #[async_trait::async_trait]
        impl WalletInterface for ChainLockWallet {
            async fn process_block_for_wallets(
                &mut self,
                _block: &Block,
                _block_hash: BlockHash,
                _height: CoreBlockHeight,
                _wallets: &BTreeSet<WalletId>,
            ) -> BlockProcessingResult {
                BlockProcessingResult::default()
            }
            async fn process_mempool_transaction(
                &mut self,
                _tx: &Transaction,
                _instant_lock: Option<InstantLock>,
            ) -> MempoolTransactionResult {
                MempoolTransactionResult::default()
            }
            fn monitored_addresses(&self) -> Vec<Address> {
                Vec::new()
            }
            fn monitored_script_pubkeys_for(&self, _wallet_id: &WalletId) -> Vec<ScriptBuf> {
                Vec::new()
            }
            fn watched_outpoints(&self) -> Vec<OutPoint> {
                Vec::new()
            }
            fn last_processed_height(&self) -> CoreBlockHeight {
                0
            }
            fn synced_height(&self) -> CoreBlockHeight {
                0
            }
            fn wallets_behind(&self, _height: CoreBlockHeight) -> BTreeSet<WalletId> {
                BTreeSet::new()
            }
            fn wallet_synced_height(&self, _wallet_id: &WalletId) -> CoreBlockHeight {
                0
            }
            fn update_wallet_synced_height(
                &mut self,
                _wallet_id: &WalletId,
                _height: CoreBlockHeight,
            ) {
            }
            fn truncate_above(&mut self, _height: CoreBlockHeight) -> Result<(), WalletError> {
                Ok(())
            }
            fn update_wallet_last_processed_height(
                &mut self,
                _wallet_id: &WalletId,
                _height: CoreBlockHeight,
            ) {
            }
            fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
                self.events.subscribe()
            }
            fn apply_chain_lock(&mut self, chain_lock: ChainLock) {
                self.applied.push(chain_lock.block_height);
            }
            fn note_chain_lock_height(&mut self, height: CoreBlockHeight) {
                self.noted.push(height);
            }
        }

        /// A dispatch in the Headers view over its storage's block headers.
        pub(super) struct Dispatch {
            pub(super) bus: broadcast::Sender<SyncEvent>,
            pub(super) wallet: Arc<RwLock<ChainLockWallet>>,
            pub(super) failures: mpsc::Receiver<String>,
            pub(super) shutdown: CancellationToken,
            pub(super) task: tokio::task::JoinHandle<()>,
            pub(super) storage: DiskStorageManager,
            pub(super) holds: watch::Receiver<Vec<Hold>>,
        }

        /// With chain locks on, a resync whose verified lock is the store's best chainlock row.
        pub(super) async fn verified_resync(
            storage: &DiskStorageManager,
            chain_locks_on: bool,
        ) -> Option<ChainLockResync> {
            if !chain_locks_on {
                return None;
            }
            let metadata = storage.metadata();
            let row =
                metadata.read().await.load_metadata(BEST_CHAINLOCK_METADATA_STORAGE_KEY).await;
            let verified = watch::Sender::new(row.unwrap());
            Some(ChainLockResync::Verified(verified.subscribe()))
        }

        impl Dispatch {
            /// Branch 0's headers at 0..=200, and its block at 100 the stored best chainlock.
            pub(super) async fn seeded_storage() -> DiskStorageManager {
                let storage = DiskStorageManager::with_temp_dir().await.unwrap();
                store_headers(&storage, 0..201, 0).await;
                store_best_chain_lock(&storage, &chain_lock(100)).await;
                storage
            }

            pub(super) async fn spawn(
                storage: DiskStorageManager,
                bus: broadcast::Sender<SyncEvent>,
                progress: SyncProgress,
                chain_locks_on: bool,
            ) -> Self {
                let resync = verified_resync(&storage, chain_locks_on).await;
                Self::spawn_with(storage, bus, progress, resync).await
            }

            pub(super) async fn spawn_with(
                storage: DiskStorageManager,
                bus: broadcast::Sender<SyncEvent>,
                progress: SyncProgress,
                resync: Option<ChainLockResync>,
            ) -> Self {
                let wallet = Arc::new(RwLock::new(ChainLockWallet::default()));
                let shutdown = CancellationToken::new();
                let (failure_tx, failures) = mpsc::channel(1);
                let wallet_events = wallet.read().await.subscribe_events();
                let (holds_tx, holds) = watch::channel(Vec::new());
                let mut dispatch = ChainLockDispatch::new(
                    wallet.clone(),
                    ChainView::Headers(storage.block_headers()),
                );
                dispatch.holds = Some(holds_tx);
                let task = run_chainlock_wallet_dispatch(
                    dispatch,
                    bus.subscribe(),
                    wallet_events,
                    watch::channel(progress).1,
                    resync,
                    shutdown.clone(),
                    failure_tx,
                );
                Self {
                    bus,
                    wallet,
                    failures,
                    shutdown,
                    task,
                    storage,
                    holds,
                }
            }

            /// A dispatch whose initial sync completed.
            pub(super) async fn synced(storage: DiskStorageManager) -> Self {
                let dispatch =
                    Self::spawn(storage, sync_event_bus(), synced_progress(), true).await;
                dispatch.send(SyncEvent::SyncComplete {
                    header_tip: 200,
                    cycle: 0,
                });
                dispatch
            }

            pub(super) fn send(&self, event: SyncEvent) {
                self.bus.send(event).unwrap();
            }

            pub(super) fn send_lock(&self, chain_lock: ChainLock) {
                self.send(SyncEvent::ChainLockReceived {
                    chain_lock,
                    validated: true,
                });
            }

            /// A wallet's synced height advanced.
            pub(super) async fn advance(&self) {
                let event = WalletEvent::SyncHeightAdvanced {
                    wallet_id: [0; 32],
                    height: 0,
                    locator: Vec::new(),
                };
                self.wallet.read().await.events.send(event).unwrap();
            }

            pub(super) async fn wait_for_noted(&self, height: u32) {
                wait_until(&format!("the wallet noted height {height}"), async || {
                    self.wallet.read().await.noted.contains(&height)
                })
                .await;
            }

            pub(super) async fn wait_for_applied(&self, heights: &[u32]) {
                wait_until(&format!("the wallet applied exactly {heights:?}"), async || {
                    self.wallet.read().await.applied == heights
                })
                .await;
            }

            /// What the hold did with the first `n` chainlocks the dispatch handed it.
            pub(super) async fn wait_for_holds(&self, n: usize) -> Vec<Hold> {
                let mut holds = self.holds.clone();
                let seen = tokio::time::timeout(
                    Duration::from_secs(60),
                    holds.wait_for(|holds| holds.len() >= n),
                )
                .await
                .unwrap_or_else(|_| {
                    panic!("timed out waiting until {n} chainlocks reached the hold")
                })
                .unwrap()
                .clone();
                assert_eq!(seen.len(), n, "{seen:?}");
                seen
            }

            pub(super) async fn stop(mut self) {
                assert!(matches!(self.failures.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
                self.shutdown.cancel();
                self.task.await.unwrap();
            }
        }

        /// The Headers view has no synced-height wait (DEC-2317 (1)): with no wallet synced
        /// past 0, as with filters off, a lock whose header matches is applied at once.
        #[tokio::test]
        async fn a_headers_view_lock_applies_with_filters_off() {
            let dispatch = Dispatch::synced(Dispatch::seeded_storage().await).await;
            dispatch.send_lock(chain_lock(50));
            dispatch.wait_for_applied(&[50]).await;
            assert!(dispatch.wallet.read().await.noted.is_empty());
            dispatch.stop().await;
        }

        /// A lock whose block is not the stored header at its height is held, never applied;
        /// a newer lock on the stored chain is applied alone.
        #[tokio::test]
        async fn held_lock_off_the_stored_chain_is_never_applied() {
            let storage = Dispatch::seeded_storage().await;
            store_headers(&storage, 50..201, 1).await;
            let dispatch = Dispatch::synced(storage).await;
            dispatch.send_lock(chain_lock(50));
            dispatch.advance().await;
            dispatch.send_lock(chain_lock_on(55, 1));
            dispatch.wait_for_applied(&[55]).await;
            dispatch.stop().await;
        }

        /// Branch 0 at 0..=100 with its block at 90 the stored best chainlock, then a fork
        /// truncation at 80 to branch 1 up to 120: the stored lock names a block the header
        /// storage no longer holds.
        pub(super) async fn storage_truncated_below_its_best_lock() -> DiskStorageManager {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            store_headers(&storage, 0..101, 0).await;
            store_best_chain_lock(&storage, &chain_lock(90)).await;
            store_headers(&storage, 81..121, 1).await;
            storage
        }

        /// A stored best lock above a fork's truncation is not applied when a masternode-ready
        /// re-broadcast delivers it as validated. A later lock on the stored chain is.
        #[tokio::test]
        async fn a_rebroadcast_lock_above_a_truncation_is_not_applied() {
            let dispatch = Dispatch::synced(storage_truncated_below_its_best_lock().await).await;
            dispatch.send(SyncEvent::ChainLockReceived {
                chain_lock: chain_lock(90),
                validated: true,
            });
            dispatch.send_lock(chain_lock_on(95, 1));
            dispatch.wait_for_applied(&[95]).await;
            dispatch.stop().await;
        }

        /// The stale stored lock delivered during the initial sync, as the masternode-ready
        /// re-broadcast usually is: buffered and noted as before, then held at `SyncComplete`,
        /// never applied. A later lock on the stored chain is.
        #[tokio::test]
        async fn a_stale_lock_buffered_before_sync_complete_is_not_applied() {
            let dispatch = Dispatch::spawn(
                storage_truncated_below_its_best_lock().await,
                sync_event_bus(),
                SyncProgress::default(),
                true,
            )
            .await;
            dispatch.send_lock(chain_lock(90));
            dispatch.wait_for_noted(90).await;
            dispatch.send(SyncEvent::SyncComplete {
                header_tip: 120,
                cycle: 0,
            });
            dispatch.send_lock(chain_lock_on(95, 1));
            dispatch.wait_for_applied(&[95]).await;
            assert_eq!(dispatch.wallet.read().await.noted, [90]);
            dispatch.stop().await;
        }

        /// A wallet event channel that closes while the dispatch runs is reported once on the
        /// failure channel, and the dispatch ends.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_closed_wallet_channel_fails_the_dispatch() {
            let storage = Dispatch::seeded_storage().await;
            let bus = sync_event_bus();
            let (failure_tx, mut failures) = mpsc::channel(1);
            let task = spawn_chainlock_wallet_dispatch(
                bus.subscribe(),
                broadcast::channel::<WalletEvent>(1).1,
                watch::channel(synced_progress()).1,
                None,
                Arc::new(RwLock::new(ChainLockWallet::default())),
                ChainView::Headers(storage.block_headers()),
                CancellationToken::new(),
                failure_tx,
            );
            let failure = tokio::time::timeout(Duration::from_secs(10), failures.recv())
                .await
                .expect("a failure within 10 s");
            assert_eq!(
                failure.as_deref(),
                Some("ChainLock→wallet dispatch WalletEvent channel closed unexpectedly")
            );
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect("the dispatch ended")
                .unwrap();
            assert!(matches!(failures.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        }

        /// One lock is held: a newer one replaces it, an equal or lower one is ignored.
        #[tokio::test]
        async fn newer_lock_replaces_the_held_one() {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            store_headers(&storage, 0..41, 0).await;
            let dispatch = Dispatch::synced(storage).await;
            for chain_lock in [chain_lock(50), chain_lock(70), chain_lock_on(70, 1), chain_lock(60)]
            {
                dispatch.send_lock(chain_lock);
            }
            assert_eq!(
                dispatch.wait_for_holds(4).await,
                [Hold::Held(50), Hold::Held(70), Hold::Ignored(70), Hold::Ignored(60)]
            );
            assert!(dispatch.wallet.read().await.applied.is_empty());

            store_headers(&dispatch.storage, 41..101, 0).await;
            dispatch.advance().await;
            dispatch.wait_for_applied(&[70]).await;
            dispatch.stop().await;
        }
    }

    #[cfg(feature = "__fault-hooks")]
    mod lag {
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
        use std::sync::{mpsc as std_mpsc, Arc, Barrier};
        use std::time::Duration;

        use tokio::sync::{mpsc, watch};
        use tokio_util::sync::CancellationToken;

        use super::super::{
            spawn_broadcast_monitor, spawn_progress_monitor, ChainLockResync, EventBus,
            EventHandler, Hold,
        };
        use super::hold::{
            chain_lock, chain_lock_on, storage_truncated_below_its_best_lock,
            store_best_chain_lock, store_headers, synced_progress, verified_resync, wait_until,
            Dispatch,
        };
        use super::{handlers, lag_resync, resync};
        use crate::fault_hooks::with_sync_event_capacity;
        use crate::storage::DiskStorageManager;
        use crate::sync::{sync_event_bus, SyncEvent, SyncProgress};

        fn headers_stored(tip_height: u32) -> SyncEvent {
            SyncEvent::BlockHeadersStored {
                tip_height,
            }
        }

        /// Holds event 0 until the sender's burst is sent, then sleeps 50 ms per event, so its
        /// monitor lags once. The first event after the lag changes the progress silently.
        struct SlowHandler {
            burst_sent: Barrier,
            entered: AtomicBool,
            progress: watch::Sender<SyncProgress>,
            last_tip: AtomicU32,
            synced_seen: watch::Sender<Vec<bool>>,
            error_count: AtomicUsize,
        }

        impl EventHandler for SlowHandler {
            fn on_sync_event(&self, event: &SyncEvent) {
                let SyncEvent::BlockHeadersStored {
                    tip_height,
                } = event
                else {
                    return;
                };
                if *tip_height == 0 {
                    self.entered.store(true, Ordering::SeqCst);
                    self.burst_sent.wait();
                } else {
                    if self.last_tip.load(Ordering::SeqCst) == 0 {
                        self.progress.send_if_modified(|progress| {
                            *progress = synced_progress();
                            false
                        });
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                self.last_tip.store(*tip_height, Ordering::SeqCst);
            }
            fn on_progress(&self, progress: &SyncProgress) {
                self.synced_seen.send_modify(|seen| seen.push(progress.is_synced()));
            }
            fn on_error(&self, _error: &str) {
                self.error_count.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// The warnings logged on this thread while the returned guard lives.
        struct Warnings {
            lines: std_mpsc::Receiver<Vec<u8>>,
            text: String,
            _guard: tracing::subscriber::DefaultGuard,
            /// A second live dispatcher, so a callsite another thread registers first is not
            /// disabled for this one.
            _second: tracing::Dispatch,
        }

        struct WarningWriter(std_mpsc::Sender<Vec<u8>>);

        impl std::io::Write for WarningWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.send(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl Warnings {
            fn capture() -> Self {
                let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
                let (sender, lines) = std_mpsc::channel();
                let subscriber = tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::WARN)
                    .with_ansi(false)
                    .with_writer(move || WarningWriter(sender.clone()))
                    .finish();
                let guard = tracing::subscriber::set_default(subscriber);
                tracing::callsite::rebuild_interest_cache();
                Self {
                    lines,
                    text: String::new(),
                    _guard: guard,
                    _second: second,
                }
            }

            fn count(&mut self, needle: &str) -> usize {
                while let Ok(chunk) = self.lines.try_recv() {
                    self.text.push_str(&String::from_utf8_lossy(&chunk));
                }
                self.text.matches(needle).count()
            }
        }

        impl Dispatch {
            /// On a 4-event bus, lagged while the test holds the wallet lock: it buffers the
            /// chainlock at height 50, then misses `SyncComplete { cycle: 0 }` and the events
            /// after it.
            async fn lagged(
                storage: DiskStorageManager,
                progress: SyncProgress,
                chain_locks_on: bool,
            ) -> Self {
                let resync = verified_resync(&storage, chain_locks_on).await;
                Self::lagged_with(storage, progress, resync).await
            }

            /// A dispatch that lags across the end of the initial sync, after a live lock at 50,
            /// and resyncs from `resync`.
            async fn lagged_with(
                storage: DiskStorageManager,
                progress: SyncProgress,
                resync: Option<ChainLockResync>,
            ) -> Self {
                let bus = with_sync_event_capacity(4, async { sync_event_bus() }).await;
                let dispatch = Self::spawn_with(storage, bus, progress, resync).await;
                let held = dispatch.wallet.write().await;
                dispatch.send(SyncEvent::ChainLockReceived {
                    chain_lock: chain_lock(50),
                    validated: true,
                });
                tokio::time::sleep(Duration::from_millis(20)).await;
                dispatch.send(SyncEvent::SyncComplete {
                    header_tip: 100,
                    cycle: 0,
                });
                for tip_height in 0..8 {
                    dispatch.send(headers_stored(tip_height));
                }
                drop(held);
                dispatch
            }
        }

        /// A handler too slow for the bus makes its monitor lag once: it skips what it missed
        /// and keeps delivering, and the progress monitor resyncs the current progress once.
        #[tokio::test]
        async fn slow_handler_lag_resyncs_and_keeps_running() {
            let mut warnings = Warnings::capture();
            let bus = with_sync_event_capacity(4, async { sync_event_bus() }).await;
            let (progress, progress_rx) = watch::channel(SyncProgress::default());
            let handler = Arc::new(SlowHandler {
                burst_sent: Barrier::new(2),
                entered: AtomicBool::new(false),
                progress,
                last_tip: AtomicU32::new(u32::MAX),
                synced_seen: watch::Sender::new(Vec::new()),
                error_count: AtomicUsize::new(0),
            });
            let all = handlers([handler.clone() as Arc<dyn EventHandler>]);
            let progress_resync = resync();
            let shutdown = CancellationToken::new();
            let (failure_tx, mut failure_rx) = mpsc::channel(1);
            let progress_task = spawn_progress_monitor(
                progress_rx,
                all.clone(),
                progress_resync.clone(),
                shutdown.clone(),
                failure_tx.clone(),
            );
            let task = spawn_broadcast_monitor(
                EventBus::Sync,
                bus.subscribe(),
                all,
                lag_resync(progress_resync),
                shutdown.clone(),
                failure_tx,
                |h, event: &SyncEvent| h.on_sync_event(event),
            );
            wait_until("the initial progress was delivered", async || {
                handler.synced_seen.borrow().len() == 1
            })
            .await;

            let sender = {
                let bus = bus.clone();
                let handler = handler.clone();
                std::thread::spawn(move || {
                    bus.send(headers_stored(0)).unwrap();
                    while !handler.entered.load(Ordering::SeqCst) {
                        std::thread::yield_now();
                    }
                    for tip_height in 1..64 {
                        bus.send(headers_stored(tip_height)).unwrap();
                    }
                    handler.burst_sent.wait();
                })
            };
            wait_until("the monitor delivered the last of the 64 events", async || {
                handler.last_tip.load(Ordering::SeqCst) == 63
            })
            .await;
            sender.join().unwrap();
            wait_until("the progress was resynced", async || {
                handler.synced_seen.borrow().len() == 2
            })
            .await;

            bus.send(headers_stored(1000)).unwrap();
            wait_until("the monitor delivered the next event", async || {
                handler.last_tip.load(Ordering::SeqCst) == 1000
            })
            .await;

            assert!(matches!(failure_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
            assert_eq!(warnings.count("SyncEvent monitor lagged, skipped"), 1, "{}", warnings.text);
            assert_eq!(*handler.synced_seen.borrow(), vec![false, true]);
            assert_eq!(handler.error_count.load(Ordering::SeqCst), 0);

            shutdown.cancel();
            task.await.unwrap();
            progress_task.await.unwrap();
        }

        /// A dispatch that lags across the end of the initial sync resyncs from the progress
        /// and the stored best chainlock, so the wallet still gets the chainlocks it missed.
        #[tokio::test]
        async fn chainlock_dispatch_lag_applies_the_deferred_lock() {
            let mut warnings = Warnings::capture();
            let dispatch =
                Dispatch::lagged(Dispatch::seeded_storage().await, synced_progress(), true).await;
            dispatch.wait_for_applied(&[50, 100]).await;
            assert_eq!(dispatch.wallet.read().await.noted, vec![50]);
            dispatch.stop().await;
            assert_eq!(
                warnings.count("ChainLock→wallet dispatch monitor lagged, skipped"),
                1,
                "{}",
                warnings.text
            );

            let dispatch =
                Dispatch::lagged(Dispatch::seeded_storage().await, SyncProgress::default(), true)
                    .await;
            dispatch.wait_for_noted(100).await;
            assert!(dispatch.wallet.read().await.applied.is_empty());
            dispatch
                .bus
                .send(SyncEvent::SyncComplete {
                    header_tip: 100,
                    cycle: 1,
                })
                .unwrap();
            dispatch.wait_for_applied(&[100]).await;
            assert_eq!(dispatch.wallet.read().await.noted, vec![50, 100]);
            dispatch.stop().await;
            assert_eq!(warnings.count("ChainLock→wallet dispatch monitor lagged, skipped"), 2);
        }

        /// With ChainLocks off the resync reads no stored chainlock, so the wallet gets none
        /// of it, while the dispatch keeps running.
        #[tokio::test]
        async fn chainlock_dispatch_lag_with_chain_locks_off_applies_no_stored_lock() {
            let mut warnings = Warnings::capture();
            let dispatch =
                Dispatch::lagged(Dispatch::seeded_storage().await, synced_progress(), false).await;
            dispatch.wait_for_applied(&[50]).await;
            dispatch
                .bus
                .send(SyncEvent::ChainLockReceived {
                    chain_lock: chain_lock(150),
                    validated: true,
                })
                .unwrap();
            dispatch.wait_for_applied(&[50, 150]).await;
            assert_eq!(dispatch.wallet.read().await.noted, vec![50]);
            dispatch.stop().await;
            assert_eq!(warnings.count("ChainLock→wallet dispatch monitor lagged, skipped"), 1);
        }

        /// On the owner path the lagged resync applies the lock the owner verified in this run,
        /// not the metadata row.
        #[tokio::test]
        async fn owner_path_lag_applies_the_verified_lock() {
            let verified = watch::Sender::new(Some(chain_lock(120)));
            let resync = Some(ChainLockResync::Verified(verified.subscribe()));
            let dispatch =
                Dispatch::lagged_with(Dispatch::seeded_storage().await, synced_progress(), resync)
                    .await;
            dispatch.wait_for_applied(&[50, 120]).await;
            assert_eq!(dispatch.wait_for_holds(2).await, [Hold::Held(50), Hold::Held(120)]);
            dispatch.stop().await;
        }

        /// On the owner path, before any lock verified in this run, the lagged resync applies
        /// nothing, though the metadata row holds a lock.
        #[tokio::test]
        async fn owner_path_lag_without_a_verified_lock_applies_nothing() {
            let verified = watch::Sender::new(None);
            let resync = Some(ChainLockResync::Verified(verified.subscribe()));
            let dispatch =
                Dispatch::lagged_with(Dispatch::seeded_storage().await, synced_progress(), resync)
                    .await;
            dispatch.wait_for_applied(&[50]).await;
            dispatch.send_lock(chain_lock(150));
            dispatch.wait_for_applied(&[50, 150]).await;
            assert_eq!(dispatch.wait_for_holds(2).await, [Hold::Held(50), Hold::Held(150)]);
            dispatch.stop().await;
        }

        /// A stored best lock above a fork's truncation is not applied when the lagged resync
        /// delivers it. A later lock on the stored chain is.
        #[tokio::test]
        async fn a_stored_lock_above_a_truncation_is_not_applied() {
            let dispatch = Dispatch::lagged(
                storage_truncated_below_its_best_lock().await,
                synced_progress(),
                true,
            )
            .await;
            dispatch.wait_for_applied(&[50]).await;
            assert_eq!(dispatch.wait_for_holds(2).await, [Hold::Held(50), Hold::Held(90)]);
            dispatch.send_lock(chain_lock_on(95, 1));
            dispatch.wait_for_applied(&[50, 95]).await;
            dispatch.stop().await;
        }

        /// The lagged resync's stored lock goes through the hold: above the stored headers it
        /// waits, and it is applied once its header is stored.
        #[tokio::test]
        async fn lagged_resync_lock_goes_through_the_hold() {
            let storage = DiskStorageManager::with_temp_dir().await.unwrap();
            store_headers(&storage, 0..100, 0).await;
            store_best_chain_lock(&storage, &chain_lock(100)).await;
            let dispatch = Dispatch::lagged(storage, synced_progress(), true).await;
            dispatch.wait_for_applied(&[50]).await;
            assert_eq!(dispatch.wait_for_holds(2).await, [Hold::Held(50), Hold::Held(100)]);
            assert_eq!(dispatch.wallet.read().await.applied, [50]);

            store_headers(&dispatch.storage, 100..101, 0).await;
            dispatch.advance().await;
            dispatch.wait_for_applied(&[50, 100]).await;
            assert_eq!(dispatch.wallet.read().await.noted, [50]);
            dispatch.stop().await;
        }
    }
}
