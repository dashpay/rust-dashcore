//! The lock managers' verifier seam (SB15 §2.8): the masternode owner, no engine, or nothing
//! before Established. The running client's managers wait for the owner; a manager built without
//! a masternode route has no engine.

use crate::network::PeerRef;
use std::sync::Arc;

use dash_evo::locks::LockReject;
use dash_mnlist::{LockOutcome, VerifiedChainLock, VerifiedIsLock};
use dash_p2p_core::{ClSig, IsdLock};
use tokio::sync::{mpsc, oneshot, watch};

use super::driver::MnProbe;
use super::mn_owner::MnInput;
use super::{reply_or_closed, HeaderHandle, PendingVerified};
use crate::client::mn_status::{MnCommand, MnHandle, MnStatus};
use crate::error::{SyncError, SyncResult};
use parking_lot::Mutex;

/// How a lock manager verifies its locks. `O` is what its owner path holds.
pub(crate) enum LockSeam<O> {
    /// No engine, the default without a masternode route: each lock reads `NoQuorum`.
    NoEngine(Arc<MnProbe>),
    /// Before Established: each lock is counted and dropped.
    Dropping(Arc<MnProbe>),
    /// As `Dropping` until the owner's link is published, then as `Owner`. The manager's task
    /// takes the link at its start and binds the owner when it resolves.
    Waiting(Arc<MnProbe>, OwnerLinkRx),
    /// The masternode owner, one command per lock.
    Owner(O),
}

/// What a `Waiting` seam binds once the masternode owner exists.
pub(crate) struct OwnerLink {
    pub(crate) handle: MnHandle,
    /// The owner's `PendingVerified` receiver, which the ChainLock manager takes.
    pub(crate) pending: Mutex<Option<PendingRx>>,
    pub(crate) headers: HeaderHandle,
    pub(crate) source: watch::Receiver<super::ChainSource>,
    pub(crate) restored: Mutex<Option<oneshot::Receiver<()>>>,
    pub(crate) probe: Arc<MnProbe>,
    /// The owner's input queue, which the masternodes manager sends its replies to.
    pub(crate) inputs: mpsc::Sender<MnInput>,
}

/// `None` until the owner's link is published.
pub(crate) type OwnerLinkRx = watch::Receiver<Option<Arc<OwnerLink>>>;

impl<O> LockSeam<O> {
    /// Takes a `Waiting` seam's link, leaving it `Dropping` until the link is bound.
    pub(crate) fn take_link(&mut self) -> Option<OwnerLinkRx> {
        let Self::Waiting(probe, link) = self else {
            return None;
        };
        let link = link.clone();
        *self = Self::Dropping(probe.clone());
        Some(link)
    }
}

/// What a manager does with a lock check's outcome (§2.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Verified,
    /// A signature its quorum's key rejects: terminal.
    Invalid,
    /// No verdict yet (`QuorumUnavailable`, `BlsUnsupported`, `UnknownCycle`): the retry set's.
    Retry,
    /// Held by the engine until headers reach it.
    Held,
    /// Any other outcome: terminal, with no penalty.
    Terminal,
}

/// The verdict on `r`; `Stopped` is the fail-stop.
pub(crate) fn verdict<T>(r: &Result<T, LockOutcome>) -> SyncResult<Verdict> {
    Ok(match r {
        Ok(_) => Verdict::Verified,
        Err(LockOutcome::Rejected(LockReject::InvalidSignature)) => Verdict::Invalid,
        Err(
            LockOutcome::Rejected(LockReject::QuorumUnavailable | LockReject::UnknownCycle)
            | LockOutcome::BlsUnsupported,
        ) => Verdict::Retry,
        Err(LockOutcome::Pending) => Verdict::Held,
        Err(LockOutcome::Stopped(e)) => {
            return Err(SyncError::MasternodeSyncFailed(format!("a lock check stopped: {e}")))
        }
        Err(_) => Verdict::Terminal,
    })
}

/// What a no-engine check answers.
pub(crate) fn no_quorum<T>() -> (Result<T, LockOutcome>, u64) {
    (Err(LockOutcome::Rejected(LockReject::NoQuorum)), 0)
}

/// A lock in a retry set: its peer, and `g_lock`, the `gen` on the reply to its last check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Retry {
    pub(crate) peer: PeerRef,
    pub(crate) g_lock: u64,
}

impl Retry {
    /// Whether it is re-sent at `gen`: once per `gen` value past its own.
    pub(crate) fn due(&self, gen: u64) -> bool {
        self.g_lock < gen
    }
}

/// The owner's side of the seam: its commands, and its status, cloned before the first command.
pub(crate) struct OwnerSeam {
    cmd: mpsc::Sender<MnCommand>,
    status: watch::Receiver<MnStatus>,
    pub(crate) probe: Arc<MnProbe>,
}

impl OwnerSeam {
    pub(crate) fn new(handle: &MnHandle, probe: Arc<MnProbe>) -> Self {
        Self {
            cmd: handle.cmd.clone(),
            status: handle.status.clone(),
            probe,
        }
    }

    pub(crate) async fn chainlock(
        &self,
        cl: ClSig,
        peer: Option<PeerRef>,
    ) -> SyncResult<(Result<VerifiedChainLock, LockOutcome>, u64, bool)> {
        self.probe.lock_check(true);
        #[cfg(test)]
        if let Some(verified) = self.probe.verified_chainlock(&cl) {
            return Ok((Ok(verified), self.status.borrow().gen, false));
        }
        let (reply, answer) = oneshot::channel();
        self.cmd
            .send(MnCommand::VerifyChainLock {
                cl,
                peer,
                reply,
            })
            .await
            .map_err(|_| owner_stopped())?;
        #[cfg(test)]
        self.probe.retry_reply.pass().await;
        self.answered(answer).await
    }

    pub(crate) async fn clear_chainlock(&self, cl: ClSig) -> SyncResult<(bool, u64)> {
        self.ask(|reply| MnCommand::ClearPendingChainLock {
            cl,
            reply,
        })
        .await
    }

    pub(crate) async fn islock(
        &self,
        is: IsdLock,
        peer: PeerRef,
    ) -> SyncResult<(Result<VerifiedIsLock, LockOutcome>, u64)> {
        self.probe.lock_check(false);
        self.ask(|reply| MnCommand::VerifyIsLock {
            is,
            peer,
            reply,
        })
        .await
    }

    async fn answered<T>(&self, answer: oneshot::Receiver<T>) -> SyncResult<T> {
        reply_or_closed(&self.cmd, answer).await.and_then(Result::ok).ok_or_else(owner_stopped)
    }

    async fn ask<T>(&self, cmd: impl FnOnce(oneshot::Sender<T>) -> MnCommand) -> SyncResult<T> {
        let (reply, answer) = oneshot::channel();
        self.cmd.send(cmd(reply)).await.map_err(|_| owner_stopped())?;
        self.answered(answer).await
    }

    /// The `tip_seq` the owner last published.
    pub(crate) fn tip_seq(&self) -> u64 {
        self.status.borrow().tip_seq
    }

    /// A lock manager's wake-ups: this seam's status and, for ChainLocks, the owner's
    /// `PendingVerified` receiver.
    pub(crate) fn lock_input(&self, pending: Option<PendingRx>) -> LockInput {
        LockInput {
            status: self.status.clone(),
            pending,
            stopped: false,
        }
    }

    /// Waits until the owner's `gen` is past `g` and returns it. The latest status is read first,
    /// so a publication since the reply that carried `g` is not missed.
    pub(crate) async fn wake(&mut self, g: u64) -> SyncResult<u64> {
        let status = self.status.wait_for(|s| s.gen > g || s.stopped).await;
        match status.map(|s| (!s.stopped).then_some(s.gen)) {
            Ok(Some(gen)) => Ok(gen),
            _ => Err(owner_stopped()),
        }
    }
}

pub(crate) type PendingRx = mpsc::UnboundedReceiver<PendingVerified>;

/// A lock manager's wake-ups on the owner seam (§2.8), which its task's loop waits on.
pub struct LockInput {
    status: watch::Receiver<MnStatus>,
    pending: Option<PendingRx>,
    stopped: bool,
}

/// One wake-up from a [`LockInput`].
pub struct LockWake(pub(crate) Wake);

pub(crate) enum Wake {
    /// The held mark's check on a tip change.
    Ready(Box<PendingVerified>),
    /// The owner's `gen`, past the least `g_lock` waited from.
    Gen(u64),
}

impl LockInput {
    /// The next `PendingVerified`, or the owner's `gen` once it passes `from`. Cancel-safe: only
    /// the channel and watch waits are polled, so a reply that arrived stays queued. A closed
    /// channel or a stopped owner turns its half off.
    pub(crate) async fn next(&mut self, from: Option<u64>) -> LockWake {
        loop {
            let Self {
                status,
                pending,
                stopped,
            } = self;
            let ready = async {
                match pending {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            let gen = async {
                match from.filter(|_| !*stopped) {
                    Some(g) => status
                        .wait_for(|s| s.gen > g || s.stopped)
                        .await
                        .ok()
                        .and_then(|s| (!s.stopped).then_some(s.gen)),
                    None => std::future::pending().await,
                }
            };
            let woke = tokio::select! {
                biased;
                p = ready => Ok(p),
                g = gen => Err(g),
            };
            match woke {
                Ok(Some(p)) => return LockWake(Wake::Ready(Box::new(p))),
                Ok(None) => self.pending = None,
                Err(Some(g)) => return LockWake(Wake::Gen(g)),
                Err(None) => self.stopped = true,
            }
        }
    }

    /// Drains the `PendingVerified` receiver until the owner drops its sender, after its `Stop`
    /// ack (§2.4), so the receiver is never dropped before the owner. A held mark stays durable.
    pub(crate) async fn close(mut self) {
        if let Some(rx) = self.pending.as_mut() {
            while rx.recv().await.is_some() {}
        }
    }
}

fn owner_stopped() -> SyncError {
    SyncError::MasternodeSyncFailed("the masternode owner stopped".into())
}
