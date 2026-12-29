//! A client run's masternode sync (SB15 §2.7, §2.4): the initial sync's driver, the owner it
//! hands over once the anchor is Established, and the owner's link, which the lock managers and
//! the masternodes manager read.

use std::sync::Arc;

use dashcore::ephemerealdata::chain_lock::ChainLock;
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::driver::{Driver, MnProbe, WeakTx};
use super::mn_owner::{MnInput, MnOwner, MnReply};
use super::pump::MnNet;
use super::task::{is_stop, WeakHeaderHandle};
use super::{ChainHostSetup, LockSeam, OwnerLink, OwnerLinkRx, SpvChainHost};
use crate::client::anchor::Phase;
use crate::client::quorum_lookup::MnQueries;
use crate::client::{FailStopSource, SpvFailStop};
use crate::error::SpvError;
use crate::storage::SpvStore;

type Ended = Result<Option<MnOwner>, SpvError>;

const DRIVER: &str = "the masternode sync's driver";

/// The driver's task, then, once [`MnRun::start`] ran, the task that publishes its owner's link.
pub(crate) struct MnRun {
    stop: CancellationToken,
    task: JoinHandle<Ended>,
    link: Option<watch::Sender<Option<Arc<OwnerLink>>>>,
    headers: WeakHeaderHandle,
    pub(crate) restored: Option<tokio::sync::oneshot::Receiver<()>>,
    /// The best lock the owner verified in this run, which the CL manager sends and the lagged
    /// wallet dispatch reads; empty until a lock verifies.
    pub(crate) verified: watch::Sender<Option<ChainLock>>,
    route: MnRoute,
    h: SpvStore,
    fail: Arc<SpvFailStop>,
    pub(crate) probe: Arc<MnProbe>,
}

impl SpvChainHost {
    /// Runs the initial sync's driver with its pump on `net`, the subscribers' start left to the
    /// client's starter: `None` once the driver was taken.
    pub(crate) fn drive_run(
        &mut self,
        h: SpvStore,
        setup: ChainHostSetup,
        net: MnNet,
    ) -> Option<MnRun> {
        let fail = Arc::clone(&setup.fail);
        let Driver {
            tx,
            stop,
            phase,
            task,
            probe,
            ..
        } = self.drive_with(h.clone(), setup, Some(net), false)?;
        let (link, link_rx) = watch::channel(None);
        Some(MnRun {
            stop,
            task,
            link: Some(link),
            headers: self.handle().downgrade(),
            restored: None,
            verified: watch::Sender::new(None),
            route: MnRoute {
                driver: tx.downgrade(),
                phase,
                link: link_rx,
                probe: Arc::clone(&probe),
                intake: CancellationToken::new(),
            },
            h,
            fail,
            probe,
        })
    }
}

impl MnRun {
    pub(crate) fn route(&self) -> MnRoute {
        self.route.clone()
    }

    /// Publishes the owner's link once the driver hands it over, and gives `queries` its handle.
    /// A driver error other than a stop trips the fail-stop and goes to `failure`; the link then
    /// closes with no owner.
    pub(crate) fn start(
        &mut self,
        failure: mpsc::Sender<String>,
        queries: Option<Arc<MnQueries>>,
        source: watch::Receiver<super::ChainSource>,
    ) {
        let Some(link) = self.link.take() else {
            return;
        };
        let (headers, probe, fail) =
            (self.headers.clone(), Arc::clone(&self.probe), Arc::clone(&self.fail));
        let restored = self.restored.take();
        let driver = std::mem::replace(&mut self.task, tokio::spawn(async { Ok(None) }));
        self.task = tokio::spawn(async move {
            let ended = driver.await.unwrap_or_else(|e| {
                Err(SpvError::ChannelFailure("masternode driver".into(), e.to_string()))
            });
            match ended {
                Ok(Some(mut owner)) => {
                    if let Some(headers) = headers.upgrade() {
                        let pending =
                            std::mem::replace(&mut owner.pending, mpsc::unbounded_channel().1);
                        link.send_replace(Some(Arc::new(OwnerLink {
                            handle: owner.handle.clone(),
                            pending: Mutex::new(Some(pending)),
                            headers,
                            source,
                            restored: Mutex::new(restored),
                            probe,
                            inputs: owner.inputs.clone(),
                        })));
                        if let Some(queries) = queries {
                            queries.link(&owner.handle);
                        }
                    }
                    Ok(Some(owner))
                }
                Ok(None) => Ok(None),
                Err(e) => {
                    if !is_stop(&e) {
                        fail.trip_error(DRIVER, &e, FailStopSource::Other);
                        let _ = failure.try_send(format!("masternode sync: {e}"));
                    }
                    Err(e)
                }
            }
        });
    }

    /// Stops the masternodes manager's route to the driver and the owner, then the driver, then
    /// the owner it handed over (`Stop`, its ack, then `sync_wal`). A driver error other than a
    /// stop, or the owner's, has tripped the fail-stop and is returned.
    pub(crate) async fn stop(self) -> Result<(), SpvError> {
        self.route.intake.cancel();
        self.stop.cancel();
        drop(self.link);
        let ended = self.task.await.unwrap_or_else(|e| {
            Err(SpvError::ChannelFailure("masternode driver".into(), e.to_string()))
        });
        match ended {
            Ok(Some(owner)) => owner.stop(&self.h).await,
            Ok(None) => Ok(()),
            Err(e) if is_stop(&e) => Ok(()),
            Err(e) => {
                self.fail.trip_error(DRIVER, &e, FailStopSource::Other);
                Err(e)
            }
        }
    }
}

/// Where the masternodes manager sends each `mnlistdiff` and `qrinfo`, and what it reports
/// progress from: the driver until Established, then the owner.
#[derive(Clone)]
pub(crate) struct MnRoute {
    driver: WeakTx,
    /// The initial sync's phase.
    pub(crate) phase: watch::Receiver<Phase>,
    /// The owner's link, once the driver handed it over.
    pub(crate) link: OwnerLinkRx,
    probe: Arc<MnProbe>,
    /// Cancelled first at the client's stop: no reply reaches the driver or the owner after it.
    intake: CancellationToken,
}

impl MnRoute {
    /// A lock seam that waits for the owner's link.
    pub(crate) fn seam<O>(&self) -> LockSeam<O> {
        LockSeam::Waiting(Arc::clone(&self.probe), self.link.clone())
    }

    /// The owner's link, once published.
    pub(crate) fn owner(&self) -> Option<Arc<OwnerLink>> {
        self.link.borrow().clone()
    }

    /// Tests: ends the driver with `error`; `false` once it has ended.
    #[cfg(test)]
    pub(crate) fn driver_fault(&self, error: SpvError) -> bool {
        self.driver.fault(error)
    }

    /// Tests: a masternodes tick read the owner's `owed`, with no list.
    #[cfg(test)]
    pub(crate) fn owed_read(&self, owed: usize) {
        self.probe.owed_reads.lock().push(owed);
    }

    /// Tests: `reply` to the driver's queue alone, given back if the queue refuses it.
    #[cfg(test)]
    #[expect(clippy::result_large_err, reason = "the reply comes back")]
    pub(crate) fn driver_reply(&self, reply: MnReply) -> Result<(), MnReply> {
        self.driver.reply(reply)
    }

    /// Sends `reply` to the owner once it is linked, else to the driver's queue while it is open.
    /// The driver closes it once the sync is Established, and the replies it had taken go to the
    /// owner's inputs; a reply the queue refuses waits for the owner's link. Dropped once the
    /// route is stopped, or when the driver ends with no owner.
    pub(crate) async fn reply(&self, reply: MnReply) {
        if self.intake.is_cancelled() {
            return;
        }
        let reply = match self.owner() {
            Some(_) => reply,
            None => match self.driver.reply(reply) {
                Ok(()) => return,
                Err(reply) => reply,
            },
        };
        let mut link = self.link.clone();
        let owner = tokio::select! {
            owner = link.wait_for(Option::is_some) => owner.ok().and_then(|o| o.clone()),
            () = self.intake.cancelled() => None,
        };
        if let Some(owner) = owner {
            let _ = owner.inputs.send(MnInput::Reply(reply)).await;
        }
    }
}
