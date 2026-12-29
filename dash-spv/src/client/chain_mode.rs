//! The run's header chain (DEC-2317): one value gives the ChainLock dispatch its view and the
//! managers their chain inputs, so neither half of the switch is built without the other.

use std::sync::Arc;
use std::time::Duration;

use key_wallet_manager::WalletInterface;
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio::task::JoinHandle;

use super::chain::{
    self, BirthReanchor, ChainSource, ChainSub, HeaderIngress, IngressReplies, MnRoute, MnRun,
    OwnerLinkRx, SourceState, SpvChainHost, SubKind, WalletOpenCheck,
};
use super::event_handler::{ChainLockResync, ChainView};
use super::quorum_lookup::MnQueries;
use super::SpvFailStop;
use crate::error::{SpvError, SyncError};
use crate::storage::PersistentBlockHeaderStorage;
use crate::sync::{ChainIo, SyncEvent};

/// Where a run's managers and its ChainLock dispatch read the header chain from.
pub(super) enum ChainMode {
    /// The header storage, with no chain input: the managers `new` builds for the stored
    /// progress, and tests.
    Headers(Arc<RwLock<PersistentBlockHeaderStorage>>),
    /// The chain host's chain, which stores every header.
    Chain(ChainRun),
}

/// How long a stop waits for the header task's `Stopped`.
const HEADER_STOP_BOUND: Duration = Duration::from_secs(30);

/// A header task whose stop timed out, with that stop's bound, kept until it publishes
/// `Stopped`: until then nothing may open, clear or drain the store it may still write.
#[derive(Default)]
pub(super) struct LateHeaderTask(
    parking_lot::Mutex<Option<(watch::Receiver<ChainSource>, Duration)>>,
);

impl LateHeaderTask {
    fn keep(&self, source: watch::Receiver<ChainSource>, limit: Duration) {
        *self.0.lock() = Some((source, limit));
    }

    /// Waits up to its stop's bound for a kept task's `Stopped`, then forgets it: `true` once a
    /// kept task has stopped, `false` with none kept, and the timed-out error while it runs on.
    pub(super) async fn wait(&self) -> Result<bool, SpvError> {
        let Some((mut source, limit)) = self.0.lock().clone() else {
            return Ok(false);
        };
        let stopped = source.wait_for(|s| matches!(s.state, SourceState::Stopped));
        if tokio::time::timeout(limit, stopped).await.is_err() {
            return Err(SyncError::HeaderTaskStopTimedOut {
                limit,
            }
            .into());
        }
        *self.0.lock() = None;
        Ok(true)
    }
}

/// The chain host a run opened, and the tasks that start and follow it.
pub(super) struct ChainRun {
    pub(super) host: Arc<SpvChainHost>,
    pub(super) ingress: Option<(HeaderIngress, IngressReplies)>,
    /// With masternodes on: the initial sync's driver, then its owner.
    pub(super) mn: Option<Box<MnRun>>,
    fail: Arc<SpvFailStop>,
    starter: Option<JoinHandle<()>>,
    bridge: Option<JoinHandle<()>>,
    pub(super) stop_bound: Duration,
    /// Where a timed-out stop keeps the task.
    late: Arc<LateHeaderTask>,
    /// The filters manager's Reanchor.
    pub(super) reanchor: BirthReanchor,
}

impl ChainRun {
    pub(super) fn new(
        mut host: SpvChainHost,
        mn: Option<Box<MnRun>>,
        fail: Arc<SpvFailStop>,
        late: Arc<LateHeaderTask>,
    ) -> Self {
        Self {
            ingress: host.take_ingress(),
            reanchor: BirthReanchor::new(&host.handle()),
            host: Arc::new(host),
            mn,
            fail,
            starter: None,
            bridge: None,
            stop_bound: HEADER_STOP_BOUND,
            late,
        }
    }
}

impl ChainMode {
    /// The dispatch's view of whether the wallets' chain holds a chainlock's block.
    pub(super) fn dispatch_view(&self) -> ChainView {
        match self {
            ChainMode::Headers(headers) => ChainView::Headers(Arc::clone(headers)),
            ChainMode::Chain(run) => {
                let source = run.host.source();
                ChainView::Chain(Arc::new(move || chain::pinned(&source)))
            }
        }
    }

    /// Where a lagged ChainLock dispatch resyncs from while `on`: on the owner path the lock the
    /// owner verified in this run. Without a masternode route, or not `on`, it resyncs no lock.
    pub(super) fn chain_lock_resync(&self, on: bool) -> Option<ChainLockResync> {
        match self {
            ChainMode::Chain(ChainRun {
                mn: Some(mn),
                ..
            }) if on => Some(ChainLockResync::Verified(mn.verified.subscribe())),
            _ => None,
        }
    }

    /// The best ChainLock verified by the masternode owner in this run, if any.
    pub(super) fn best_verified_chainlock(
        &self,
    ) -> Option<dashcore::ephemerealdata::chain_lock::ChainLock> {
        match self {
            ChainMode::Chain(ChainRun {
                mn: Some(mn),
                ..
            }) => mn.verified.borrow().clone(),
            _ => None,
        }
    }

    /// A subscriber of `kind`; none without a chain.
    pub(super) fn subscribe(&self, kind: SubKind) -> Option<ChainSub> {
        match self {
            ChainMode::Headers(_) => None,
            ChainMode::Chain(run) => Some(run.host.subscribe(kind)),
        }
    }

    /// The masternodes manager's route to the driver and the owner; none with masternodes off
    /// or without a chain.
    pub(super) fn mn_route(&self) -> Option<MnRoute> {
        match self {
            ChainMode::Chain(ChainRun {
                mn: Some(mn),
                ..
            }) => Some(mn.route()),
            _ => None,
        }
    }

    /// The filters manager's subscriber, the latch its refused wallet rewind trips, and its
    /// Reanchor, which no other manager gets: with them its commits store locators, without
    /// them heights alone.
    pub(super) fn filters_chain(&self) -> Option<(ChainSub, Arc<SpvFailStop>, BirthReanchor)> {
        match self {
            ChainMode::Headers(_) => None,
            ChainMode::Chain(run) => Some((
                run.host.subscribe(SubKind::Filters),
                Arc::clone(&run.fail),
                run.reanchor.clone(),
            )),
        }
    }

    /// The chain's fail-stop latch, which the ChainLock manager's failed save trips.
    pub(super) fn fail_stop(&self) -> Option<Arc<SpvFailStop>> {
        match self {
            ChainMode::Headers(_) => None,
            ChainMode::Chain(run) => Some(Arc::clone(&run.fail)),
        }
    }

    /// The heights of a Reanchor that ends the run (Q-1 (c)); none without a chain.
    pub(super) fn ended(&self) -> Option<watch::Receiver<Option<(u32, u32)>>> {
        match self {
            ChainMode::Headers(_) => None,
            ChainMode::Chain(run) => Some(run.reanchor.ended()),
        }
    }

    /// The headers manager's way to the header task, once: a chain whose ingress is gone is an
    /// error, not a headers manager that drops every header while the rest follow the chain.
    pub(super) fn chain_io(&mut self) -> Result<Option<ChainIo>, SpvError> {
        match self {
            ChainMode::Headers(_) => Ok(None),
            ChainMode::Chain(run) => {
                let (ingress, replies) = run.ingress.take().ok_or_else(|| {
                    SyncError::InvalidState("the header task's ingress was taken".into())
                })?;
                Ok(Some(ChainIo::new(ingress, replies, run.host.status())))
            }
        }
    }

    /// Spawns the chain's event bridge onto `events`, and the task that starts the chain's
    /// subscribers: with masternodes on it first waits for the driver's owner, linked after its
    /// ready and the Durable barrier, and for the stored ChainLock's check, then runs the wallets'
    /// open check (DEC-2271) and starts the subscribers. A failure there, or the driver's, reaches
    /// `failure`.
    pub(super) fn start<W: WalletInterface + 'static>(
        &mut self,
        wallet: Arc<RwLock<W>>,
        check: Arc<WalletOpenCheck>,
        events: broadcast::Sender<SyncEvent>,
        failure: mpsc::Sender<String>,
        queries: Option<Arc<MnQueries>>,
    ) {
        let ChainMode::Chain(run) = self else {
            return;
        };
        run.bridge = Some(tokio::spawn(run.host.event_bridge(events).run()));
        let link = run.mn.as_mut().map(|mn| {
            mn.start(failure.clone(), queries, run.host.source());
            mn.route().link
        });
        let (host, fail) = (Arc::clone(&run.host), Arc::clone(&run.fail));
        run.starter = Some(tokio::spawn(async move {
            if let Err(e) = start_chain(&host, &wallet, &check, &fail, link).await {
                let _ = failure.try_send(format!("starting the header chain: {e}"));
            }
        }));
    }

    /// Closes the subscribers' feeds, so a header step parked on a pump returns.
    pub(super) fn stop_subscribers(&self) {
        if let ChainMode::Chain(run) = self {
            run.host.stop_subscribers();
        }
    }

    /// Stops the masternode sync before the managers: the route's intake, the driver, then the
    /// owner's `Stop`, ack and `sync_wal`, so the lock arms close on the owner's dropped sender.
    /// Its error has tripped the fail-stop.
    pub(super) async fn stop_masternodes(&mut self) -> Result<(), SpvError> {
        match self {
            ChainMode::Chain(ChainRun {
                mn,
                ..
            }) => match mn.take() {
                Some(mn) => mn.stop().await,
                None => Ok(()),
            },
            ChainMode::Headers(_) => Ok(()),
        }
    }

    /// Ends the starter, stops the masternode sync unless that ran, stops the header task and
    /// waits until it has published `Stopped`, which ends the bridge. The managers have ended
    /// first. Past the bound the task may still write the store: the fail-stop is tripped, the
    /// task is kept in [`LateHeaderTask`] and the stop fails, so no drain follows.
    pub(super) async fn stop(mut self) -> Result<(), SpvError> {
        let masternodes = self.stop_masternodes().await;
        let ChainMode::Chain(run) = self else {
            return Ok(());
        };
        if let Some(starter) = run.starter {
            starter.abort();
            let _ = starter.await;
        }
        let mut source = run.host.source();
        run.host.stop_task();
        drop(run.host);
        let stopped = source.wait_for(|s| matches!(s.state, SourceState::Stopped));
        if tokio::time::timeout(run.stop_bound, stopped).await.is_err() {
            let e = SyncError::HeaderTaskStopTimedOut {
                limit: run.stop_bound,
            };
            run.fail.trip(e.to_string());
            run.late.keep(source, run.stop_bound);
            return Err(e.into());
        }
        if let Some(bridge) = run.bridge {
            let _ = bridge.await;
        }
        masternodes
    }
}

/// The starter's steps, in order. With masternodes on, `link` is the driver's: the driver
/// establishes, and its owner is linked after the owner's ready and the Durable barrier.
async fn start_chain<W: WalletInterface>(
    host: &SpvChainHost,
    wallet: &RwLock<W>,
    check: &WalletOpenCheck,
    fail: &SpvFailStop,
    link: Option<OwnerLinkRx>,
) -> Result<(), SpvError> {
    if let Some(mut link) = link {
        let restored = link
            .wait_for(Option::is_some)
            .await
            .map_err(|_| {
                SpvError::from(SyncError::InvalidState(
                    "the masternode sync ended before the owner was linked".into(),
                ))
            })?
            .as_ref()
            .and_then(|owner| owner.restored.lock().take());
        if let Some(restored) = restored {
            let _ = restored.await;
        }
    }
    let mut status = host.status();
    status.wait_for(|s| s.established).await.map_err(|_| stopped())?;
    let pin = host.pinned().ok_or_else(stopped)?;
    check.rewind_wallets_to_chain(&pin, wallet, fail).await?;
    let started = host.start_subscribers().await;
    started.inspect_err(|e| fail.trip(format!("starting the chain's subscribers: {e}")))
}

fn stopped() -> SpvError {
    SyncError::InvalidState("the header task stopped".into()).into()
}
