//! The header task: it owns the chain, runs its steps and the host's commands.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dash_chain::{
    Anchor, AnchorState, BlockId, ChainLockRef, ChainMeta, ChainReadSnapshot, ClOutcome,
    HeaderStop, Notify, Parker, PeerId,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use super::ingress::{HeaderIngress, IngressReply, Queued, INGRESS_CAP};
use super::no_wait::{self, SpvReply, SubError};
use super::score::{HeaderMisbehaviour, Refused, Unconnecting};
use super::status::{tip_ref, Asked, EstablishGuard, GuardedEstablish, HeaderSyncState, Round};
use super::step::{self, Lead, StepError, StepInput, StepOut};
use super::sub::SubTable;
use super::{
    chain_error, lower_chain, replace_chain, reply_or_closed, Chain, ChainGen, ChainHostSetup,
    ChainSource, GenGuard, SourceState, StoreHandle,
};
use crate::bridge::headers::BridgedHeaders;
use crate::client::FailStopSource;
use crate::error::{SpvError, StorageError, SyncError};

const CMD_CAP: usize = 16;

/// BL-1091 (DEC-2459): the failed runs the task remembers, oldest out.
const FAILED_RUNS: usize = 64;

/// The ChainLock timer (SB4 §9.1): `CheckActiveState` and `EnforceBestChainLock`.
const TICK: Duration = Duration::from_secs(5);

pub(super) enum HeaderCmd {
    #[cfg(test)]
    Count {
        peer: PeerId,
        reply: oneshot::Sender<Option<u32>>,
    },
    Forget {
        peer: PeerId,
    },
    Replace {
        anchor: Anchor,
        reply: oneshot::Sender<ReplaceOutcome>,
    },
    Lowers {
        birth: u32,
        reply: oneshot::Sender<bool>,
    },
    Reanchor {
        birth: u32,
        reply: oneshot::Sender<ReanchorOutcome>,
    },
    Headers {
        peer: PeerId,
        headers: BridgedHeaders,
        reply: oneshot::Sender<Result<HeadersReply, SpvError>>,
    },
    Step {
        input: StepInput,
        reply: oneshot::Sender<Result<Stepped, SpvError>>,
    },
    Establish {
        guard: Option<EstablishGuard>,
        reply: oneshot::Sender<GuardedEstablish>,
    },
}

/// The header task's command side. Each reply is sent once its command is done. A chain
/// subscriber's pump never awaits one: there it fails at once ([`SubError::WaitOnNoWaitTask`]).
#[derive(Clone)]
pub struct HeaderHandle {
    cmd: mpsc::Sender<HeaderCmd>,
    /// The commands whose send has completed.
    #[cfg(test)]
    sent: Arc<AtomicUsize>,
}

/// A [`HeaderHandle`] that does not keep the task running.
#[derive(Clone)]
pub(super) struct WeakHeaderHandle {
    cmd: mpsc::WeakSender<HeaderCmd>,
    #[cfg(test)]
    sent: Arc<AtomicUsize>,
}

impl WeakHeaderHandle {
    /// The handle, while the task still runs.
    pub(super) fn upgrade(&self) -> Option<HeaderHandle> {
        Some(HeaderHandle {
            cmd: self.cmd.upgrade()?,
            #[cfg(test)]
            sent: Arc::clone(&self.sent),
        })
    }
}

/// The replies to the batches a [`HeaderIngress`] queued, in the order the task took them.
pub type IngressReplies = mpsc::UnboundedReceiver<IngressReply>;

#[derive(Debug)]
pub enum ReplaceOutcome {
    /// The chain of this generation is live at the new anchor.
    Replaced(ChainGen),
    /// The store's chain is Established, so nothing was done: the chain, its generation and
    /// the published source are unchanged and the task runs on. Replacing an Established
    /// chain is S6's (Reanchor, `clear_storage`).
    Refused(String),
    /// The reset or the new chain failed: the fail-stop is tripped and the task has stopped.
    /// Also the answer, with nothing tripped, when the task had already stopped or the caller
    /// is a chain subscriber's pump.
    FailedDurably(SpvError),
}

/// A Reanchor's result (DEC-2198); heights are `(from, to)`.
#[derive(Debug)]
pub(crate) enum ReanchorOutcome {
    /// Nothing written or published: no compiled pack nor Genesis is strictly below the anchor
    /// for the birth, or the client starts from an explicit height.
    Unchanged,
    /// The store is not yet Established, so the initial sync owns its anchor: nothing was done.
    Refused,
    /// The next generation's chain is live, Established at the lower anchor.
    Lowered(u32, u32),
    /// With masternode sync on, the store is a Candidate at the lower anchor and the task has
    /// stopped: the run ends, and the next run's initial sync establishes it (Q-1 (c)).
    Ended(u32, u32),
    /// As [`ReplaceOutcome::FailedDurably`].
    Failed(SpvError),
}

/// The filters manager's only way to post a Reanchor (DEC-2198 (1)), kept weakly; it records
/// the heights of a Reanchor that ended the run.
#[derive(Clone)]
pub(crate) struct BirthReanchor {
    cmd: WeakHeaderHandle,
    pub(super) ended: Arc<watch::Sender<Option<(u32, u32)>>>,
}

impl BirthReanchor {
    pub(crate) fn new(handle: &HeaderHandle) -> Self {
        Self {
            cmd: handle.downgrade(),
            ended: Arc::new(watch::Sender::new(None)),
        }
    }

    /// The heights of the Reanchor that ended the run, once one has.
    pub(crate) fn ended(&self) -> watch::Receiver<Option<(u32, u32)>> {
        self.ended.subscribe()
    }

    /// Whether [`reanchor`](Self::reanchor) would lower the anchor for `birth` now.
    pub(crate) async fn lowers(&self, birth: u32) -> Result<bool, SpvError> {
        let handle = self.cmd.upgrade().ok_or_else(stopped)?;
        let cmd = |reply| HeaderCmd::Lowers {
            birth,
            reply,
        };
        Ok(handle.request(cmd).await?)
    }

    /// Lowers the stored Established anchor for wallets born at `birth`, as the client's start
    /// height would place it, when that is strictly lower.
    pub(crate) async fn reanchor(&self, birth: u32) -> ReanchorOutcome {
        let Some(handle) = self.cmd.upgrade() else {
            return ReanchorOutcome::Failed(stopped());
        };
        let cmd = |reply| HeaderCmd::Reanchor {
            birth,
            reply,
        };
        let out = handle.request(cmd).await.unwrap_or_else(|e| ReanchorOutcome::Failed(e.into()));
        if let ReanchorOutcome::Ended(from, to) = out {
            self.ended.send_replace(Some((from, to)));
        }
        out
    }
}

/// A header batch's result, once its steps are committed and published.
#[derive(Debug)]
pub struct HeadersReply {
    /// The generation of the chain that took the batch.
    pub gen: ChainGen,
    /// Why the batch stopped early, if it did: a rejected header or one below the anchor.
    pub stop: Option<HeaderStop>,
    /// Core's `pindexLast`: the last header accepted or already known.
    pub last_accepted: Option<BlockId>,
    /// A step stored a header the chain did not have.
    pub inserted: bool,
    /// The batch was not handed to `accept`, by Core's checks before it.
    pub refused: Option<Refused>,
    /// The peer's misbehaviour for the batch, with Core's weight.
    pub misbehaviour: Option<HeaderMisbehaviour>,
    /// The snapshot published after the last step.
    pub snap: Arc<ChainReadSnapshot>,
}

/// A ChainLock's result, once its step is committed and published.
#[derive(Debug)]
pub struct ClReply {
    /// `Pending` when its header is not known yet: the lock is the best one, and the floor
    /// moves when the header arrives.
    pub outcome: ClOutcome,
    pub gen: ChainGen,
    pub snap: Arc<ChainReadSnapshot>,
}

pub(super) struct Stepped {
    out: StepOut,
    gen: ChainGen,
    snap: Arc<ChainReadSnapshot>,
}

impl HeaderHandle {
    /// Drops the chain, durably resets the store to a Candidate at `anchor`, and builds the
    /// chain of the next generation there.
    pub async fn replace(&self, anchor: Anchor) -> ReplaceOutcome {
        let cmd = |reply| HeaderCmd::Replace {
            anchor,
            reply,
        };
        self.request(cmd).await.unwrap_or_else(|e| ReplaceOutcome::FailedDurably(e.into()))
    }

    /// Sends a command and awaits its reply, which a chain subscriber's pump never does.
    async fn request<T>(
        &self,
        cmd: impl FnOnce(oneshot::Sender<T>) -> HeaderCmd,
    ) -> Result<T, SubError> {
        no_wait::check()?;
        let (reply, done) = oneshot::channel();
        self.cmd.send(cmd(reply)).await.map_err(|_| SubError::Stopped)?;
        #[cfg(test)]
        self.sent.fetch_add(1, Ordering::SeqCst);
        self.answer(done).await
    }

    /// The task's reply; `Stopped` once it ended without one.
    async fn answer<T>(&self, done: oneshot::Receiver<T>) -> Result<T, SubError> {
        reply_or_closed(&self.cmd, SpvReply::new(done)).await.unwrap_or(Err(SubError::Stopped))
    }

    /// Accepts `headers` from `peer` (Core's `ProcessNewBlockHeaders`) as one command: one step
    /// per `step_headers` of them, back to back with no other command between them, so one
    /// generation takes the whole batch (`net_processing.cpp:3367`), stopping at the first step
    /// that stops early. The reply is the whole batch's: the stop's index counts from its first
    /// header, and `last_accepted` is the last header any step accepted or knew. An empty batch
    /// runs no step and is answered with the published snapshot (`:3333-3336`). Only the bridge
    /// makes the batch, so every hash `accept` reads is the X11 `dash-consensus` computed
    /// (SB12a). An error is fatal: the fail-stop is tripped and the task has stopped, except at a
    /// stop (the store closing, or the stop token between steps), when the task stops with
    /// nothing tripped. The headers
    /// manager queues its peers' batches through [`HeaderIngress`] instead, which never waits.
    pub async fn headers(
        &self,
        peer: PeerId,
        headers: BridgedHeaders,
    ) -> Result<HeadersReply, SpvError> {
        let cmd = |reply| HeaderCmd::Headers {
            peer,
            headers,
            reply,
        };
        self.request(cmd).await?
    }

    /// Applies a ChainLock whose signature is verified (Core's `ProcessNewChainLock` after
    /// `VerifyChainLock`). While the chain observes SPORK_19 off, the lock is recorded but
    /// neither enforced nor a bound on fork choice. Errors as [`headers`](Self::headers).
    pub async fn apply_chainlock(&self, cl: ChainLockRef) -> Result<ClReply, SpvError> {
        let s = self.step(StepInput::ChainLock(cl)).await?;
        let outcome = s.out.cl.ok_or_else(|| {
            SyncError::InvalidState("a ChainLock step without its outcome".into())
        })?;
        Ok(ClReply {
            outcome,
            gen: s.gen,
            snap: s.snap,
        })
    }

    async fn step(&self, input: StepInput) -> Result<Stepped, SpvError> {
        let cmd = |reply| HeaderCmd::Step {
            input,
            reply,
        };
        self.request(cmd).await?
    }

    /// Establishes the store's anchor at a publication boundary, between two steps, if the chain
    /// is still at `guard`'s generation and published `tip_seq`, caught up and not behind; else
    /// `Stale` with the current state, and nothing written. The status says `established` before
    /// the reply. A failed write trips the fail-stop and stops the task.
    pub async fn establish_guarded(&self, guard: EstablishGuard) -> GuardedEstablish {
        self.establish_with(Some(guard)).await
    }

    /// [`establish_guarded`](Self::establish_guarded) with no guard: the path with masternode
    /// sync off.
    pub async fn establish(&self) -> GuardedEstablish {
        self.establish_with(None).await
    }

    pub(super) fn downgrade(&self) -> WeakHeaderHandle {
        WeakHeaderHandle {
            cmd: self.cmd.downgrade(),
            #[cfg(test)]
            sent: Arc::clone(&self.sent),
        }
    }

    /// The commands whose send has completed, on any clone of this handle.
    #[cfg(test)]
    pub(super) fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }

    async fn establish_with(&self, guard: Option<EstablishGuard>) -> GuardedEstablish {
        let cmd = |reply| HeaderCmd::Establish {
            guard,
            reply,
        };
        self.request(cmd).await.unwrap_or_else(|e| GuardedEstablish::Failed(e.into()))
    }
}

fn offset(stop: HeaderStop, by: usize) -> HeaderStop {
    match stop {
        HeaderStop::Invalid {
            index,
            reject,
        } => HeaderStop::Invalid {
            index: by + index,
            reject,
        },
        HeaderStop::BelowAnchor {
            index,
        } => HeaderStop::BelowAnchor {
            index: by + index,
        },
    }
}

pub(super) fn stopped() -> SpvError {
    SpvError::ChannelFailure("header task".into(), "stopped".into())
}

/// `e` ends a clean stop: the store closing, or the task already stopped.
pub(crate) fn is_stop(e: &SpvError) -> bool {
    match e {
        SpvError::Storage(StorageError::ShuttingDown) => true,
        SpvError::ChannelFailure(what, why) => what == "header task" && why == "stopped",
        _ => false,
    }
}

struct HeaderTask<H: StoreHandle> {
    h: Option<H>,
    setup: ChainHostSetup,
    chain: Option<Chain<H>>,
    gen: ChainGen,
    source: watch::Sender<ChainSource>,
    /// Its only lasting owner: the ingress holds it weakly to publish unknown-hash observations,
    /// so the watch closes when the task stops.
    status: Arc<watch::Sender<HeaderSyncState>>,
    cmd: mpsc::Receiver<HeaderCmd>,
    ingress: mpsc::Receiver<Queued>,
    /// Signalled after each batch the task takes off `ingress`.
    space: Arc<tokio::sync::Notify>,
    replies: mpsc::UnboundedSender<IngressReply>,
    /// The chain's `step_headers`: `accept` refuses a larger batch.
    step_headers: usize,
    /// The writer's one wake, on every chain of the task (SB5 §4.8).
    parker: Arc<Parker>,
    /// A step's `UpdatedBlockTip` scheduled a check.
    scheduled: bool,
    unconnecting: Unconnecting,
    /// The subscribers' pumps, which the writer waits on.
    subs: Arc<SubTable>,
    /// Ends the task at its next input, before any queued command.
    stop: CancellationToken,
}

/// The task's handles: commands, its stop, the published source and status, and its ingress
/// with the replies.
pub(super) struct Spawned {
    pub(super) handle: HeaderHandle,
    pub(super) stop: CancellationToken,
    pub(super) source: watch::Receiver<ChainSource>,
    pub(super) status: watch::Receiver<HeaderSyncState>,
    pub(super) ingress: HeaderIngress,
    pub(super) replies: IngressReplies,
}

/// Starts the task on `chain`, published `Live` at the setup's next generation. It stops on its
/// stop, when every handle is gone, a step fails or a replacement fails, stops its generation
/// (marks it stopping, then retires it) and publishes `Stopped`. A command still queued at the
/// stop is answered as by a stopped task.
pub(super) fn spawn<H: StoreHandle>(
    h: H,
    setup: ChainHostSetup,
    chain: Chain<H>,
    subs: Arc<SubTable>,
) -> Spawned {
    let gen = setup.gens.next();
    let step_headers = chain.config().feeds.step_headers as usize;
    let parker = Parker::new();
    chain.set_producer_wake(Notify::Thread(Arc::clone(&parker)));
    let (source, sub) = watch::channel(ChainSource::live(gen, &chain, &Arc::default()));
    let (status, sync) =
        watch::channel(HeaderSyncState::new(gen, &chain.snapshot(), established(&h)));
    let status = Arc::new(status);
    let weak = Arc::downgrade(&status);
    let (cmd, commands) = mpsc::channel(CMD_CAP);
    let (queue, ingress) = mpsc::channel(INGRESS_CAP);
    let (replies, answers) = mpsc::unbounded_channel();
    let space = Arc::new(tokio::sync::Notify::new());
    let stop = CancellationToken::new();
    let genesis = dashcore::BlockHash::from_byte_array(
        *setup.llmq.params().consensus.hash_genesis_block.as_bytes(),
    );
    let task = HeaderTask {
        h: Some(h),
        setup,
        chain: Some(chain),
        gen,
        source,
        status,
        cmd: commands,
        ingress,
        space: Arc::clone(&space),
        replies,
        step_headers,
        parker,
        scheduled: false,
        unconnecting: Unconnecting::default(),
        subs,
        stop: stop.clone(),
    };
    tokio::spawn(task.run());
    let ingress = HeaderIngress::new(sub.clone(), genesis, queue, space, weak, cmd.downgrade());
    Spawned {
        handle: HeaderHandle {
            cmd,
            #[cfg(test)]
            sent: Arc::default(),
        },
        stop,
        source: sub,
        status: sync,
        ingress,
        replies: answers,
    }
}

fn established<H: StoreHandle>(h: &H) -> bool {
    h.store().view().meta.is_some_and(|m| m.anchor_state == AnchorState::Established)
}

/// The task's next input.
enum Next {
    Tick,
    Cmd(HeaderCmd),
    Queued(Queued),
}

/// However the task ends, its chain and store handle are dropped, its generation is stopped
/// (marked stopping, then retired), then `Stopped` is published: a read in between answers
/// `Retired` on a generation that is no longer live. A panic trips the fail-stop.
impl<H: StoreHandle> Drop for HeaderTask<H> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.setup.fail.trip("the header task panicked");
        }
        drop(self.chain.take());
        drop(self.h.take());
        let guard = Arc::clone(&self.source.borrow().guard);
        guard.stop();
        #[cfg(test)]
        self.subs.task.stopping();
        self.source.send_modify(|s| {
            *s = s.with(SourceState::Stopped);
            #[cfg(test)]
            self.subs.task.published();
        });
        #[cfg(test)]
        self.subs.task.stopped();
    }
}

impl<H: StoreHandle> HeaderTask<H> {
    fn h(&self) -> &H {
        self.h.as_ref().expect("taken only in the drop")
    }

    async fn run(mut self) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + TICK, TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Each failed run's last hash, its sender, and the peer whose data it failed on.
        let mut failed_runs: std::collections::VecDeque<(_, PeerId, PeerId)> =
            std::collections::VecDeque::with_capacity(FAILED_RUNS);
        loop {
            if self.stop.is_cancelled() {
                break;
            }
            let next = if std::mem::take(&mut self.scheduled) {
                Next::Tick
            } else {
                tokio::select! {
                    biased;
                    () = self.stop.cancelled() => break,
                    _ = tick.tick() => Next::Tick,
                    cmd = self.cmd.recv() => match cmd {
                        Some(cmd) => Next::Cmd(cmd),
                        None => break,
                    },
                    Some(q) = self.ingress.recv() => Next::Queued(q),
                }
            };
            let failed = match next {
                Next::Tick => self.step(StepInput::Tick, true).await.is_err(),
                Next::Cmd(cmd) => self.command(cmd).await,
                Next::Queued(Queued {
                    peer,
                    headers,
                    round,
                    gen,
                }) => {
                    self.space.notify_one();
                    #[cfg(test)]
                    self.subs.task.batch().await;
                    let round = round.filter(|r| self.asks_now(r.asked));
                    // A batch on a failed run's last hash, which the chain doesn't hold, failed
                    // on that run's data: only its own sender's own failure is attributable.
                    let ends = headers.ends();
                    let continued = ends.and_then(|(parent, _)| {
                        let &(_, sender, responsible) =
                            failed_runs.iter().rev().find(|(last, ..)| *last == parent)?;
                        let stored = self.chain.as_ref()?.reader().lookup(&parent).is_some();
                        (!stored).then_some((sender, responsible))
                    });
                    let attributable = gen == self.gen
                        && continued.is_none_or(|(sender, by)| sender == peer && by == peer);
                    let reply = self.headers(peer, headers, round, attributable).await;
                    if let (Some((_, last)), Ok(r)) = (ends, &reply) {
                        if r.stop.is_some() || r.refused.is_some() {
                            if failed_runs.len() == FAILED_RUNS {
                                failed_runs.pop_front();
                            }
                            let by = continued.map_or(peer, |(_, by)| by);
                            failed_runs.push_back((last, peer, by));
                        }
                    }
                    let failed = reply.is_err();
                    let _ = self.replies.send(IngressReply {
                        attributable,
                        peer,
                        reply,
                    });
                    failed
                }
            };
            if failed {
                break;
            }
        }
    }

    /// Runs `cmd` and answers it; whether it failed, which stops the task.
    async fn command(&mut self, cmd: HeaderCmd) -> bool {
        match cmd {
            #[cfg(test)]
            HeaderCmd::Count {
                peer,
                reply,
            } => {
                let _ = reply.send(self.unconnecting.count(peer));
                false
            }
            HeaderCmd::Forget {
                peer,
            } => {
                self.unconnecting.forget(peer);
                false
            }
            HeaderCmd::Replace {
                anchor,
                reply,
            } => {
                let out = self.replace(anchor).await;
                let failed = matches!(out, ReplaceOutcome::FailedDurably(_));
                let _ = reply.send(out);
                failed
            }
            HeaderCmd::Lowers {
                birth,
                reply,
            } => {
                let _ = reply.send(self.lower_anchor(birth).is_ok());
                false
            }
            HeaderCmd::Reanchor {
                birth,
                reply,
            } => {
                let out = self.reanchor(birth).await;
                let ends = matches!(out, ReanchorOutcome::Ended(..) | ReanchorOutcome::Failed(_));
                let _ = reply.send(out);
                ends
            }
            HeaderCmd::Headers {
                peer,
                headers,
                reply,
            } => {
                let out = self.headers(peer, headers, None, true).await;
                let failed = out.is_err();
                let _ = reply.send(out);
                failed
            }
            HeaderCmd::Step {
                input,
                reply,
            } => {
                let out = self.step(input, true).await;
                let failed = out.is_err();
                let _ = reply.send(out);
                failed
            }
            HeaderCmd::Establish {
                guard,
                reply,
            } => {
                let out = self.establish(guard).await;
                let failed = matches!(out, GuardedEstablish::Failed(_));
                let _ = reply.send(out);
                failed
            }
        }
    }

    /// Whether `asked` names the generation and the tip the next batch starts from.
    fn asks_now(&self, asked: Asked) -> bool {
        asked.gen == self.gen
            && self.chain.as_ref().is_some_and(|c| tip_ref(&c.snapshot()) == asked.tip)
    }

    /// PLAN-r1 §2.11 at the task's publication boundary: the last step's job has returned, so
    /// its publication and drain are done, no hold is open, and no step starts before the reply.
    async fn establish(&mut self, guard: Option<EstablishGuard>) -> GuardedEstablish {
        let now = *self.status.borrow();
        let Some(chain) = self.chain.as_ref() else {
            return GuardedEstablish::Failed(stopped());
        };
        if let Some(g) = guard {
            let published = chain.snapshot().tip_seq;
            if g.gen != self.gen || g.tip_seq != published || !now.caught_up || now.behind {
                return GuardedEstablish::Stale(now);
            }
        }
        if !now.established {
            let h = self.h().clone();
            let done = self.h().job(move || h.store().establish()).await;
            match done.and_then(|r| r.map_err(|e| SpvError::Storage(e.into()))) {
                Ok(()) => {}
                Err(e @ SpvError::Storage(StorageError::ShuttingDown)) => {
                    return GuardedEstablish::Failed(e)
                }
                Err(e) => {
                    self.setup.fail.trip_error(
                        "establishing the header chain",
                        &e,
                        FailStopSource::Other,
                    );
                    return GuardedEstablish::Failed(e);
                }
            }
            self.status.send_modify(|s| s.established = true);
        }
        GuardedEstablish::Established
    }

    /// The batch's steps, then its `round`'s state, with no other input between them. A batch
    /// with a round publishes no state of its own steps: the round's update names their tip. A
    /// stop ends the batch between two steps, answered as by a stopped task, so a stop waits
    /// for one step, not the whole batch (BL-1167).
    async fn headers(
        &mut self,
        peer: PeerId,
        headers: BridgedHeaders,
        round: Option<Round>,
        attributable: bool,
    ) -> Result<HeadersReply, SpvError> {
        let mut reply = HeadersReply {
            gen: self.gen,
            stop: None,
            last_accepted: None,
            inserted: false,
            refused: None,
            misbehaviour: None,
            snap: self.chain.as_ref().ok_or_else(stopped)?.snapshot(),
        };
        if headers.is_empty() {
            return Ok(self.settle(round, reply).await);
        }
        let mut lead = Some(Lead {
            len: headers.len(),
            continuous: headers.continuous(),
        });
        let mut first = 0;
        for batch in headers.batches(self.step_headers) {
            if self.stop.is_cancelled() {
                return Err(stopped());
            }
            let n = batch.headers.len();
            let s = self
                .step(
                    StepInput::Headers {
                        peer,
                        batch,
                        lead: lead.take(),
                    },
                    round.is_none(),
                )
                .await?;
            reply.snap = s.snap;
            reply.last_accepted = s.out.last_accepted.or(reply.last_accepted);
            reply.inserted |= s.out.inserted;
            reply.stop = s.out.stop.map(|stop| offset(stop, first));
            reply.refused = s.out.refused;
            if reply.stop.is_some() || reply.refused.is_some() {
                break;
            }
            #[cfg(test)]
            self.subs.task.stepped(peer).await;
            first += n;
        }
        if attributable {
            reply.misbehaviour =
                self.unconnecting.score(peer, reply.refused.as_ref(), reply.stop.as_ref());
        }
        if let Some(m) = &reply.misbehaviour {
            tracing::debug!("peer={}: {} (weight {})", peer.0, m.reason, m.weight);
        }
        Ok(self.settle(round, reply).await)
    }

    /// Publishes `round`'s state at `reply`'s snapshot, when the batch has a round, reading the
    /// outstanding observation in the same update. A batch without one has published its
    /// state with its steps, the last carrying how it ended.
    async fn settle(&mut self, round: Option<Round>, reply: HeadersReply) -> HeadersReply {
        #[cfg(test)]
        self.subs.task.settle().await;
        if let Some(round) = round {
            self.status.send_if_modified(|s| {
                let new = s.after(round, &reply);
                replace_if_new(s, new)
            });
        }
        reply
    }

    /// One step in one store job, the chain moved in and handed back (PLAN-r1 §2.2.2): any
    /// error trips the fail-stop and the task stops taking input. A step refused because the
    /// store is closing for a stop (BL-911) never ran: nothing is tripped, and the task stops
    /// with it. The state is updated to the step's snapshot when `status`, with how the step
    /// ended.
    async fn step(&mut self, input: StepInput, status: bool) -> Result<Stepped, SpvError> {
        let mut chain = self.chain.take().ok_or_else(stopped)?;
        let (h, parker) = (self.h().clone(), Arc::clone(&self.parker));
        let (subs, gen, lag) = (Arc::clone(&self.subs), self.gen, self.setup.lag);
        let clock = Arc::clone(&self.setup.config.clock);
        let ran = self
            .h()
            .job(move || {
                let mut wait = step::StepWait::new(&parker, &subs, gen, lag);
                let out = step::step(&mut chain, &h, input, &mut wait, clock.node_now());
                (chain, out)
            })
            .await;
        let e = match ran {
            Ok((chain, Ok(out))) => {
                self.scheduled |= out.schedule;
                let snap = chain.snapshot();
                if status {
                    self.status.send_if_modified(|s| {
                        let new = s.at(&snap, &out);
                        replace_if_new(s, new)
                    });
                }
                self.chain = Some(chain);
                return Ok(Stepped {
                    out,
                    gen: self.gen,
                    snap,
                });
            }
            Ok((_, Err(StepError::Chain(e)))) => chain_error(e),
            Ok((_, Err(StepError::Store(e)))) => SpvError::Storage(e.into()),
            Err(e @ SpvError::Storage(StorageError::ShuttingDown)) => return Err(e),
            Err(e) => e,
        };
        self.setup.fail.trip_error("a header step", &e, FailStopSource::Chain);
        Err(e)
    }

    /// PLAN-r1 §2.3's replacement, in order: `Replacing` at the current generation, the chain
    /// dropped with the unconnecting counts, one store job doing the Durable reset and the
    /// build, then the first state of the setup's next generation and its source `Live` with the
    /// task's wake. On a failure the fail-stop is tripped and the caller stops the task. An
    /// Established store is refused before any of it; the store's own refusal stays behind it.
    async fn replace(&mut self, anchor: Anchor) -> ReplaceOutcome {
        let state = self.h().store().view().meta.map(|m| m.anchor_state);
        if state == Some(AnchorState::Established) {
            return ReplaceOutcome::Refused("replacing an Established header chain".into());
        }
        let retired = self.drop_chain();
        let (h, setup) = (self.h().clone(), self.setup.clone());
        let built = self.h().job(move || replace_chain(&h, &setup, &anchor, &retired)).await;
        let chain = match built.and_then(|chain| chain) {
            Ok(chain) => chain,
            Err(e) => {
                self.setup.fail.trip_error("replacing the header chain", &e, FailStopSource::Chain);
                return ReplaceOutcome::FailedDurably(e);
            }
        };
        ReplaceOutcome::Replaced(self.go_live(chain, false))
    }

    /// The stored Established anchor and the lower one for wallets born at `birth`, with its
    /// height; else what a Reanchor answers, having done nothing.
    fn lower_anchor(&self, birth: u32) -> Result<(ChainMeta, u32, Anchor), ReanchorOutcome> {
        let view = self.h().store().view().meta;
        let from = view
            .filter(|m| m.anchor_state == AnchorState::Established)
            .ok_or(ReanchorOutcome::Refused)?;
        let to = self.setup.birth_anchor(birth).filter(|(height, _)| *height < from.anchor.1);
        let (to_height, to) = to.ok_or(ReanchorOutcome::Unchanged)?;
        Ok((from, to_height, to))
    }

    /// The Reanchor for wallets born at `birth` (plan §3.2): refused unless the store is
    /// Established (Q-2), unchanged unless the birth's anchor is strictly lower; else
    /// [`replace`](Self::replace)'s steps with a lowering reset, then the chain Established and
    /// live, or with masternode sync on the task stopped. A store closing for a stop trips
    /// nothing (Q9); any other failure trips the fail-stop once and stops the task.
    async fn reanchor(&mut self, birth: u32) -> ReanchorOutcome {
        let (from, to_height, to) = match self.lower_anchor(birth) {
            Ok(lower) => lower,
            Err(out) => return out,
        };
        let from_height = from.anchor.1;
        let retired = self.drop_chain();
        let (h, setup) = (self.h().clone(), self.setup.clone());
        let built = self.h().job(move || lower_chain(&h, &setup, &to, &from, &retired)).await;
        match built.and_then(|chain| chain) {
            Ok(Some(chain)) => {
                self.go_live(chain, true);
                ReanchorOutcome::Lowered(from_height, to_height)
            }
            Ok(None) => ReanchorOutcome::Ended(from_height, to_height),
            Err(e) => {
                if !is_stop(&e) {
                    let what = "lowering the header chain for a wallet's birth";
                    self.setup.fail.trip_error(what, &e, FailStopSource::Chain);
                }
                ReanchorOutcome::Failed(e)
            }
        }
    }

    /// `Replacing` published, the chain dropped with its scheduled check and unconnecting counts:
    /// the generation's guard, to retire.
    fn drop_chain(&mut self) -> Arc<GenGuard> {
        let retired = Arc::clone(&self.source.borrow().guard);
        self.source.send_modify(|s| *s = s.with(SourceState::Replacing));
        drop(self.chain.take());
        self.scheduled = false;
        self.unconnecting.clear();
        retired
    }

    /// `chain` live at the next generation with the task's wake, its state before its source.
    fn go_live(&mut self, chain: Chain<H>, established: bool) -> ChainGen {
        chain.set_producer_wake(Notify::Thread(Arc::clone(&self.parker)));
        self.gen = self.setup.gens.next();
        let (gen, snap) = (self.gen, chain.snapshot());
        self.status.send_modify(|s| {
            *s = s.replaced(gen, &snap);
            s.established = established;
        });
        self.source.send_replace(ChainSource::live(gen, &chain, &Arc::default()));
        self.chain = Some(chain);
        gen
    }
}

/// Sets `*s` to `new`; whether it changed.
fn replace_if_new(s: &mut HeaderSyncState, new: HeaderSyncState) -> bool {
    std::mem::replace(s, new) != new
}

#[cfg(test)]
mod count {
    impl super::HeaderHandle {
        /// The task's unconnecting count for `peer`, asked on the command queue.
        pub(crate) async fn count(&self, peer: dash_chain::PeerId) -> Option<u32> {
            let cmd = |reply| super::HeaderCmd::Count {
                peer,
                reply,
            };
            self.request(cmd).await.expect("the task answers")
        }

        /// Takes a slot of the command queue now, for a command sent and awaited when the result
        /// is called.
        pub(crate) async fn late_count(
            &self,
            peer: dash_chain::PeerId,
        ) -> impl AsyncFnOnce() -> Result<Option<u32>, super::SubError> {
            let slot = self.cmd.clone().reserve_owned().await.expect("the task runs");
            let handle = self.clone();
            async move || {
                let (reply, done) = super::oneshot::channel();
                slot.send(super::HeaderCmd::Count {
                    peer,
                    reply,
                });
                handle.answer(done).await
            }
        }
    }
}
