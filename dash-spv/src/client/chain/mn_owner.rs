//! The masternode owner (SB15 §2.4): one task holds the engine by value and runs each input's
//! engine work on one pin of the header chain, in the order the inputs arrive.

use crate::network::{InboundMessage, PeerRef};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dash_chain::AnchorState;

use dash_consensus::primitives::{P2pMnListDiff, P2pQrInfo};
use dash_kv::{Commit, KvEngine};
use dash_mnlist::VerifiedChainLock;
use dash_mnlist::{
    FetchLookupError, LlmqConfig, LockOutcome, Lookup, MasternodeListEngine, MnChange, MnReject,
    MnViewError, MnWrites, Mode, RequestKey,
};
use dash_p2p_core::ClSig;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::driver::MnProbe;
use super::locks::{verdict, Verdict};
use super::pump::{next_event, tip_want, HostPump, KeyClass, MnNet, PumpOut};
use super::{
    open_mn_engine, reply_or_closed, store_error, ChainGen, ChainNotice, ChainSource, ChainSub,
    MnOpenError, PinnedChain, PinnedMnChain, SourceState, StoreHandle, SubError, SubItem,
};
#[cfg(test)]
use super::{SpvChainHost, SubKind};
use crate::client::anchor::Phase;
use crate::client::mn_status::{MnCommand, MnHandle, MnStatus, Resolved};
use crate::client::quorum_lookup::QuorumQuery;
use crate::client::{FailStopSource, SpvFailStop};
use crate::error::{SpvError, StorageError, SyncError};
use crate::storage::mark_refused;
use crate::storage::store::hdr::io::HdrIo;
use crate::storage::store::{self as spv_store, Store, Subscriber};

const CAP: usize = 16;

/// A reply to the owner's engine, or a request the host gave up on.
pub(crate) enum MnPayload {
    Diff(Box<P2pMnListDiff>),
    QrInfo(Box<P2pQrInfo>),
    #[cfg_attr(not(test), expect(dead_code, reason = "the pump reports its failures itself"))]
    Failed(RequestKey),
}

pub(crate) struct MnReply {
    pub(crate) peer: PeerRef,
    pub(crate) payload: MnPayload,
}

impl MnReply {
    pub(crate) fn from_inbound(msg: &InboundMessage, payload: MnPayload) -> Option<Self> {
        Some(Self {
            peer: msg.sender()?.clone(),
            payload,
        })
    }
}

/// An input to the owner besides chain notices and commands.
pub(crate) enum MnInput {
    /// Applies the payload, then answers with the engine's result and the owner's `gen` after
    /// the call. A failed request answers `Ok` with no change.
    #[cfg_attr(not(test), expect(dead_code, reason = "tests apply payloads"))]
    Payload {
        payload: MnPayload,
        reply: oneshot::Sender<(Result<MnChange, MnReject>, u64)>,
    },
    /// A reply from `peer`: applied only if the pump correlates it with a request in flight.
    Reply(MnReply),
    /// Tests: a pump event, in the input order.
    #[cfg(test)]
    Pump(super::pump::PumpEvent),
    #[cfg(test)]
    EarlierPin(PinnedChain, oneshot::Sender<()>),
    /// Tests: reads the engine between two inputs.
    #[cfg(test)]
    Read(Box<dyn FnOnce(&MasternodeListEngine) + Send>),
    /// Tests: reads the pump between two inputs.
    #[cfg(test)]
    ReadPump(Box<dyn FnOnce(&super::pump::Pump) + Send>),
    /// Tests: right after the next command's reply, before any other input, applies each
    /// payload the function returns until it returns `None`.
    #[cfg(test)]
    AfterNextCommand(NextPayload),
    /// Tests: ends the owner with `error`, as a fault, touching neither the engine nor the store.
    #[cfg(test)]
    Fault(SpvError),
}

#[cfg(test)]
pub(crate) type NextPayload = Box<dyn FnMut(&MasternodeListEngine) -> Option<MnPayload> + Send>;

/// Tests: what the owner did with the store and the engine.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Probe {
    /// The generation of each engine opened.
    pub(crate) opened: parking_lot::Mutex<Vec<ChainGen>>,
    /// How each engine was opened.
    pub(crate) outcomes: parking_lot::Mutex<Vec<super::MnOpened>>,
    /// The engine's `take_dirty` calls.
    pub(crate) takes: AtomicUsize,
    /// The owner's `commit_mn` calls.
    pub(crate) commits: AtomicUsize,
    /// Each key `flush` reported with `request_failed`, in order.
    pub(crate) failed: parking_lot::Mutex<Vec<RequestKey>>,
    /// Each status the owner sent, in order.
    pub(crate) statuses: parking_lot::Mutex<Vec<MnStatus>>,
}

/// The ready lock's check on its tip-change pin, stamped after the commit.
pub(crate) struct PendingVerified {
    pub(crate) cl: ClSig,
    pub(crate) peer: Option<PeerRef>,
    pub(crate) outcome: Result<VerifiedChainLock, LockOutcome>,
    pub(crate) gen: u64,
}

#[derive(Default)]
pub(super) struct PendingCl {
    pub(super) pending_peer: Option<(ClSig, Option<PeerRef>)>,
    cl_handoff: Option<ClSig>,
}

impl PendingCl {
    pub(super) fn clear(&mut self, engine: &mut MasternodeListEngine, cl: &ClSig) -> bool {
        let cleared = engine.clear_pending_chainlock(cl);
        if cleared {
            *self = Self::default();
        }
        cleared
    }

    pub(super) fn verify(
        &mut self,
        engine: &mut MasternodeListEngine,
        chain: &dyn dash_mnlist::MnChain,
        llmq: &LlmqConfig,
        cl: &ClSig,
        peer: Option<PeerRef>,
        held: bool,
    ) -> Result<(Result<VerifiedChainLock, LockOutcome>, bool), Halt> {
        let progress = engine.progress();
        let outcome = lock_answer(engine.verify_chainlock(cl, chain, llmq))?;
        let mut marked = false;
        match verdict(&outcome).map_err(|e| Halt::Fault(e.into()))? {
            Verdict::Held if engine.progress() != progress => {
                self.pending_peer = Some((cl.clone(), peer));
                self.cl_handoff = None;
                marked = true;
            }
            Verdict::Verified => {
                if held
                    || lock_answer(engine.pending_chainlock_ready(chain))?.ok().flatten().as_ref()
                        == Some(cl)
                {
                    self.cl_handoff = Some(cl.clone());
                }
            }
            Verdict::Invalid | Verdict::Terminal => {
                self.clear(engine, cl);
            }
            Verdict::Held | Verdict::Retry => {}
        }
        Ok((outcome, marked))
    }
}

/// The running owner: its handle, its input queue and its task.
pub(crate) struct MnOwner {
    pub(crate) handle: MnHandle,
    pub(crate) inputs: mpsc::Sender<MnInput>,
    pub(crate) pending: mpsc::UnboundedReceiver<PendingVerified>,
    pub(crate) task: JoinHandle<Result<(), SpvError>>,
    fail: Arc<SpvFailStop>,
    #[cfg(test)]
    pub(crate) probe: Arc<Probe>,
}

impl MnOwner {
    /// Stops the owner, then runs the store's Durable barrier: `Stop`, its ack once the owner's
    /// current input is committed (or the queue's close, when the owner ended before it), the
    /// task's end, then `sync_wal` on `h`. A drain that fails, a task that ended with an error or
    /// never ended cleanly, trips the fail-stop and is returned before the barrier, which then
    /// does not run.
    pub(crate) async fn stop<H: StoreHandle>(self, h: &H) -> Result<(), SpvError> {
        let (ack, acked) = oneshot::channel();
        if self.handle.cmd.send(MnCommand::Stop(ack)).await.is_ok() {
            let _ = reply_or_closed(&self.handle.cmd, acked).await;
        }
        let drained = self.task.await.unwrap_or_else(|e| {
            Err(SpvError::ChannelFailure("masternode owner".into(), e.to_string()))
        });
        let barrier = match drained {
            Ok(()) => {
                let store = h.clone();
                h.job(move || store.store().sync_wal()).await
            }
            Err(e) => Err(e),
        };
        barrier.and_then(|r| r.map_err(|e| SpvError::Storage(e.into()))).inspect_err(|e| {
            self.fail.trip_error("masternode owner stop", e, FailStopSource::Other);
        })
    }
}

/// A tip read for the tip diff that failed: a store fault halts, any other failure reads as no
/// view, so nothing new is sent.
fn tip_unread<T>(e: MnViewError) -> Result<Option<T>, Halt> {
    match e {
        MnViewError::Storage(s) => Err(Halt::Fault(store_error(s))),
        e => {
            tracing::debug!("the tip diff was not read: {e}");
            Ok(None)
        }
    }
}

/// Why an input's engine work stopped before its end.
pub(super) enum Halt {
    /// The pin's generation was replaced: pin again and run the input again.
    Retired,
    /// A store fault, or a failure the owner cannot answer: the fail-stop.
    Fault(SpvError),
}

/// Why the owner's loop ends.
enum Exit {
    /// The chain stopped, or a `Stop` came: the owner stops cleanly.
    Stop,
    Fault(SpvError),
}

impl From<Halt> for Exit {
    fn from(h: Halt) -> Self {
        match h {
            Halt::Retired => Exit::Stop,
            Halt::Fault(e) => Exit::Fault(e),
        }
    }
}

/// The engine the owner starts with, handed over once the anchor is Established (SB15 §2.7,
/// "After `Established`"): the covered engine and the latest publication, on which its first
/// input ends deferral, or none, and the owner opens one from the store. `ready` is sent once
/// that first input is committed.
pub(crate) struct Handover {
    pub(crate) covered: Option<(MasternodeListEngine, PinnedChain)>,
    pub(crate) ready: oneshot::Sender<()>,
    pub(crate) probe: Arc<MnProbe>,
    /// The driver's pump: its keys move to `Engine`.
    pub(crate) pump: Option<HostPump>,
}

/// A chain read's error: `Retired` re-pins, a store fault stops, anything else is `None`.
pub(super) fn view_halt(e: &MnViewError) -> Option<Halt> {
    match e {
        MnViewError::Retired => Some(Halt::Retired),
        MnViewError::Storage(s) => Some(Halt::Fault(store_error(s.clone()))),
        _ => None,
    }
}

/// A rejection that is a chain read's `Retired` or store fault, as a halt.
pub(super) fn reject_halt(e: &MnReject) -> Option<Halt> {
    match e {
        MnReject::View(v) => view_halt(v),
        _ => None,
    }
}

/// An engine call that must not fail: any rejection halts.
fn must(r: Result<impl Sized, MnReject>, what: &str) -> Result<(), Halt> {
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(reject_halt(&e).unwrap_or_else(|| {
            Halt::Fault(SyncError::InvalidState(format!("masternode {what}: {e}")).into())
        })),
    }
}

fn store_fault(e: impl Into<StorageError>) -> Halt {
    Halt::Fault(SpvError::Storage(e.into()))
}

fn open_halt(e: MnOpenError) -> Halt {
    match e {
        e if e.is_retired() => Halt::Retired,
        MnOpenError::Store(e) => store_fault(e),
        MnOpenError::Load(dash_mnlist::MnLoadError::View(v)) => {
            view_halt(&v).unwrap_or_else(|| {
                store_fault(StorageError::ReadFailed(format!("masternode rows: {v}")))
            })
        }
        MnOpenError::Load(e) => store_fault(StorageError::ReadFailed(e.to_string())),
    }
}

/// `Resolve`'s answer to a rejected lookup or fetch: `Unavailable` with no re-ask spent, unless
/// the rejection is `Retired` or a store fault.
fn rejected(e: &MnReject) -> Result<Resolved, Halt> {
    match reject_halt(e) {
        Some(halt) => Err(halt),
        None => Ok(Resolved::Answer {
            lookup: Lookup::Unavailable,
            reasked: false,
        }),
    }
}

/// A lock check's answer: a store fault halts.
fn lock_answer<T>(r: Result<T, LockOutcome>) -> Result<Result<T, LockOutcome>, Halt> {
    match r {
        Err(LockOutcome::Stopped(s)) => Err(Halt::Fault(store_error(s))),
        r => Ok(r),
    }
}

/// Spawns the owner on `host`'s chain, with `h` its store. It opens the engine on its first
/// pin, then takes chain notices from a [`SubKind::Masternodes`] subscriber, `inputs` and
/// commands. `phase` is the status's phase.
#[cfg(test)]
pub(crate) fn spawn_mn_owner<H: StoreHandle>(
    h: H,
    host: &SpvChainHost,
    llmq: Arc<LlmqConfig>,
    fail: Arc<SpvFailStop>,
    phase: Phase,
) -> MnOwner {
    let sub = host.subscribe(SubKind::Masternodes);
    spawn_owner(h, host.source(), sub, llmq, fail, phase, None, None)
}

/// [`spawn_mn_owner`] on `source` and `sub`, starting from `handover` when there is one, its
/// pump the handover's, or one on `net`.
#[expect(clippy::too_many_arguments, reason = "the owner's inputs, each its own")]
pub(crate) fn spawn_owner<H: StoreHandle>(
    h: H,
    source: watch::Receiver<ChainSource>,
    sub: ChainSub,
    llmq: Arc<LlmqConfig>,
    fail: Arc<SpvFailStop>,
    phase: Phase,
    handover: Option<Handover>,
    net: Option<MnNet>,
) -> MnOwner {
    let empty = MasternodeListEngine::new(Mode::Client);
    let (status, status_rx) = watch::channel(MnStatus {
        gen: 0,
        tip_seq: 0,
        snapshot: empty.snapshot(),
        lookup_waits: 0,
        max_lookup_waits: empty.max_lookup_waits(),
        phase,
        stopped: false,
        owed: 0,
    });
    let (cmd, commands) = mpsc::channel(CAP);
    let (inputs, queue) = mpsc::channel(CAP);
    #[cfg(test)]
    let probe = Arc::new(Probe::default());
    let (verified, pending) = mpsc::unbounded_channel();
    let owner = Owner {
        verified,
        #[cfg(test)]
        earlier: None,
        pending: PendingCl::default(),
        h,
        source,
        llmq,
        fail: Arc::clone(&fail),
        engine: None,
        progress: 0,
        replaced: false,
        tip_seq: 0,
        status,
        handover,
        pump: None,
        net,
        replying: false,
        kept: None,
        #[cfg(test)]
        after: Vec::new(),
        #[cfg(test)]
        probe: Arc::clone(&probe),
    };
    let task = tokio::spawn(owner.run(sub, commands, queue));
    MnOwner {
        pending,
        handle: MnHandle {
            status: status_rx,
            cmd,
        },
        inputs,
        task,
        fail,
        #[cfg(test)]
        probe,
    }
}

struct Owner<H: StoreHandle> {
    pending: PendingCl,
    verified: mpsc::UnboundedSender<PendingVerified>,
    #[cfg(test)]
    earlier: Option<PinnedChain>,
    h: H,
    source: watch::Receiver<ChainSource>,
    llmq: Arc<LlmqConfig>,
    fail: Arc<SpvFailStop>,
    /// The engine, and the generation of the chain it was opened on.
    engine: Option<(MasternodeListEngine, ChainGen)>,
    /// The engine's progress at the last publication.
    progress: u64,
    /// The engine was opened since the last publication.
    replaced: bool,
    /// The `tip_seq` of the pin the owner last ran on.
    tip_seq: u64,
    status: watch::Sender<MnStatus>,
    handover: Option<Handover>,
    pump: Option<HostPump>,
    net: Option<MnNet>,
    /// A correlated reply's own engine call is running: its reconcile and publication wait for
    /// the outcome.
    replying: bool,
    /// The pin a correlated reply's call committed on, settled after its outcome; cleared when
    /// the call halts.
    kept: Option<PinnedMnChain>,
    #[cfg(test)]
    after: Vec<NextPayload>,
    #[cfg(test)]
    probe: Arc<Probe>,
}

impl<H: StoreHandle> Owner<H> {
    async fn run(
        mut self,
        mut sub: ChainSub,
        mut commands: mpsc::Receiver<MnCommand>,
        mut queue: mpsc::Receiver<MnInput>,
    ) -> Result<(), SpvError> {
        self.pump = match self.handover.as_mut().and_then(|h| h.pump.take()) {
            Some(mut pump) => {
                pump.pump.set_class(KeyClass::Engine);
                Some(pump)
            }
            None => match self.net.take() {
                Some(net) => Some(HostPump::start(net, KeyClass::Engine).await),
                None => None,
            },
        };
        let exit = match self.first().await {
            Ok(()) => self.serve(&mut sub, &mut commands, &mut queue).await,
            Err(e) => e,
        };
        match exit {
            Exit::Stop => {
                self.status.send_modify(|s| s.stopped = true);
                Ok(())
            }
            Exit::Fault(e) => {
                self.fail.trip_error("masternode owner", &e, FailStopSource::Other);
                self.engine = None;
                self.status.send_modify(|s| s.stopped = true);
                Err(e)
            }
        }
    }

    /// The first input: the handed-over engine ends deferral on its pin, or an engine is
    /// opened on the latest publication; then `ready`.
    async fn first(&mut self) -> Result<(), Exit> {
        let Some(Handover {
            covered,
            ready,
            probe,
            ..
        }) = self.handover.take()
        else {
            return self.input(None, false, |_, _, _, _| Ok(())).await.map(drop);
        };
        let pin = covered.map(|(engine, pin)| {
            self.engine = Some((engine, pin.gen));
            self.replaced = true;
            pin
        });
        self.input(pin, false, |engine, chain, llmq, _| {
            if !engine.is_deferred() {
                return Ok(());
            }
            probe.end_deferral(chain.pin());
            must(engine.end_deferral(chain, llmq), "end of deferral")
        })
        .await?;
        let _ = ready.send(());
        Ok(())
    }

    async fn serve(
        &mut self,
        sub: &mut ChainSub,
        commands: &mut mpsc::Receiver<MnCommand>,
        queue: &mut mpsc::Receiver<MnInput>,
    ) -> Exit {
        if let Err(exit) = self.flush().await {
            return exit;
        }
        loop {
            let step = tokio::select! {
                biased;
                item = sub.next() => match item {
                    Ok(SubItem::Notice(n)) => self.notice(n).await,
                    Ok(SubItem::Sync(_)) => Ok(()),
                    Ok(SubItem::Stop) | Err(SubError::Stopped) => Err(Exit::Stop),
                    Err(e) => Err(Exit::Fault(e.into())),
                },
                Some(input) = queue.recv() => self.queued(input).await,
                command = commands.recv() => match command {
                    Some(command) => self.command(command).await,
                    None => Err(Exit::Stop),
                },
                event = next_event(&mut self.pump) => {
                    self.pump.as_mut().expect("a pump event").on(event);
                    Ok(())
                }
            };
            let step = match step {
                Ok(()) => self.flush().await,
                Err(exit) => Err(exit),
            };
            if let Err(exit) = step {
                return exit;
            }
        }
    }

    /// `Advanced`, `Reorg` and `Resync` are each one `tip_changed` on the notice's own pin.
    async fn notice(&mut self, n: ChainNotice) -> Result<(), Exit> {
        let pin = match n {
            ChainNotice::Advanced {
                pin,
                ..
            }
            | ChainNotice::Reorg {
                pin,
                ..
            }
            | ChainNotice::Resync {
                pin,
                ..
            } => pin,
        };
        self.input(Some(pin), true, |engine, chain, llmq, _| {
            must(engine.tip_changed(chain, llmq), "tip change")
        })
        .await
        .map(drop)
    }

    async fn queued(&mut self, input: MnInput) -> Result<(), Exit> {
        match input {
            MnInput::Payload {
                payload,
                reply,
            } => {
                let r = self.payload(None, payload).await?;
                let _ = reply.send((r, self.gen()));
            }
            MnInput::Reply(MnReply {
                peer,
                payload,
            }) => self.reply(peer, payload).await?,
            #[cfg(test)]
            MnInput::Pump(event) => {
                if let Some(pump) = self.pump.as_mut() {
                    pump.on(event);
                }
            }
            #[cfg(test)]
            MnInput::EarlierPin(pin, applied) => {
                self.earlier = Some(pin.clone());
                self.input(Some(pin), true, |engine, chain, llmq, _| {
                    must(engine.tip_changed(chain, llmq), "tip change")
                })
                .await?;
                let _ = applied.send(());
            }
            #[cfg(test)]
            MnInput::Read(read) => {
                if let Some((engine, _)) = &self.engine {
                    read(engine);
                }
            }
            #[cfg(test)]
            MnInput::ReadPump(read) => {
                if let Some(pump) = &self.pump {
                    read(&pump.pump);
                }
            }
            #[cfg(test)]
            MnInput::AfterNextCommand(next) => self.after.push(next),
            #[cfg(test)]
            MnInput::Fault(e) => return Err(Exit::Fault(e)),
        }
        Ok(())
    }

    /// A reply from `peer`: correlated by the pump on the latest publication, then applied there.
    /// Its outcome by blame is recorded on the attempt that received it, and only then does the
    /// pump reconcile against the engine's requests after the apply on the pin the call ran on,
    /// and the owner publish once. A call that ends the owner publishes nothing: the status keeps
    /// the last completed publication. An uncorrelated reply is dropped with no engine call. So
    /// is one whose correlation read fails `Retired` or with another non-storage view error: the
    /// reply is dropped, the key's deadline or cooldown runs on, and a later engine call
    /// reconciles against its own pin.
    async fn reply(&mut self, peer: PeerRef, payload: MnPayload) -> Result<(), Exit> {
        if self.pump.is_none() {
            return Ok(());
        }
        let pin = self.latest().await?;
        let anchor = self.h.store().view().meta.map_or(0, |m| m.anchor.1);
        let chain = PinnedMnChain::new(pin.clone(), anchor);
        let pump = self.pump.as_mut().expect("a pump");
        let correlated = match pump.pump.correlate(peer.clone(), &payload, &chain, &self.llmq) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(()),
            Err(MnViewError::Storage(s)) => return Err(Exit::Fault(store_error(s))),
            Err(e) => {
                tracing::debug!("a masternode reply from {peer:?} was not correlated: {e}");
                return Ok(());
            }
        };
        self.replying = true;
        let r = self.payload(Some(pin), payload).await;
        self.replying = false;
        let kept = self.kept.take();
        let r = r?;
        if let Some(pump) = self.pump.as_mut() {
            let now = pump.now();
            pump.pump.outcome(&correlated, peer, r.as_ref().map(drop), now);
        }
        self.settle(kept.as_ref().unwrap_or(&chain)).map_err(Exit::from)
    }

    /// The pump's sends and reports; an `Engine` key that spent its rounds is noted to the tip
    /// slot, then `request_failed`, then `after_call`.
    async fn flush(&mut self) -> Result<(), Exit> {
        loop {
            let Some(pump) = self.pump.as_mut() else {
                return Ok(());
            };
            let outs = pump.flush().await;
            if outs.is_empty() {
                return Ok(());
            }
            for out in outs {
                if let PumpOut::Failed(key) = out {
                    if let Some(pump) = self.pump.as_mut() {
                        pump.pump.engine_failed(key);
                    }
                    #[cfg(test)]
                    let probe = Arc::clone(&self.probe);
                    self.input(None, false, |engine, _, _, _| {
                        #[cfg(test)]
                        probe.failed.lock().push(key);
                        engine.request_failed(key);
                        Ok(())
                    })
                    .await?;
                }
            }
        }
    }

    async fn payload(
        &mut self,
        pin: Option<PinnedChain>,
        payload: MnPayload,
    ) -> Result<Result<MnChange, MnReject>, Exit> {
        if let (MnPayload::Failed(key), Some(pump)) = (&payload, self.pump.as_mut()) {
            pump.pump.engine_failed(*key);
        }
        let applied = self
            .input(pin, false, |engine, chain, llmq, _| {
                let r = match &payload {
                    MnPayload::Diff(d) => engine.apply_diff(d, chain, llmq),
                    MnPayload::QrInfo(q) => engine.apply_qrinfo(q, chain, llmq),
                    MnPayload::Failed(key) => {
                        engine.request_failed(*key);
                        Ok(MnChange::default())
                    }
                };
                match r.as_ref().err().and_then(reject_halt) {
                    Some(halt) => Err(halt),
                    None => Ok(r),
                }
            })
            .await?;
        Ok(applied.expect("not a notice"))
    }

    /// Runs `command` and replies with the `gen` after it; `Err` ends the owner.
    async fn command(&mut self, command: MnCommand) -> Result<(), Exit> {
        match command {
            MnCommand::VerifyChainLock {
                cl,
                peer,
                reply,
            } => {
                let r = self
                    .input(None, false, |engine, chain, llmq, pending| {
                        pending.verify(engine, chain, llmq, &cl, peer.clone(), false)
                    })
                    .await?;
                let (outcome, marked) = r.expect("not a notice");
                if reply.send((outcome, self.gen(), marked)).is_err()
                    && self.pending.cl_handoff.as_ref() == Some(&cl)
                {
                    self.pending.cl_handoff = None;
                }
            }
            MnCommand::VerifyIsLock {
                is,
                reply,
                ..
            } => {
                let r = self
                    .input(None, false, |engine, chain, llmq, _| {
                        lock_answer(engine.verify_islock(&is, chain, llmq))
                    })
                    .await?;
                let _ = reply.send((r.expect("not a notice"), self.gen()));
            }
            MnCommand::Resolve {
                query,
                reask,
                reply,
            } => {
                let r = self
                    .input(None, false, |engine, chain, llmq, _| {
                        resolve(engine, chain, llmq, query, reask)
                    })
                    .await?;
                let _ = reply.send((r.expect("not a notice"), self.gen()));
            }
            MnCommand::ClearPendingChainLock {
                cl,
                reply,
            } => {
                let r = self
                    .input(None, false, |engine, _, _, pending| Ok(pending.clear(engine, &cl)))
                    .await?;
                let _ = reply.send((r.expect("not a notice"), self.gen()));
            }
            MnCommand::Stop(ack) => {
                self.commit().map_err(Exit::from)?;
                self.status.send_modify(|s| s.stopped = true);
                let _ = ack.send(());
                return Err(Exit::Stop);
            }
        }
        #[cfg(test)]
        for mut next in std::mem::take(&mut self.after) {
            while let Some(payload) = self.engine.as_ref().and_then(|(e, _)| next(e)) {
                let _ = self.payload(None, payload).await?;
            }
        }
        Ok(())
    }

    fn gen(&self) -> u64 {
        self.status.borrow().gen
    }

    /// One input: its whole engine work, then its commit and publication, on one pin. A notice
    /// brings its own pin; any other input pins the latest publication. On `Retired` it pins
    /// again and runs once more. `None` for a notice older than the engine's generation.
    async fn input<T>(
        &mut self,
        mut pin: Option<PinnedChain>,
        notice: bool,
        mut op: impl FnMut(
            &mut MasternodeListEngine,
            &PinnedMnChain,
            &LlmqConfig,
            &mut PendingCl,
        ) -> Result<T, Halt>,
    ) -> Result<Option<T>, Exit> {
        loop {
            let pin = match pin.take() {
                Some(pin) => pin,
                None => self.latest().await?,
            };
            if notice && self.engine.as_ref().is_some_and(|(_, gen)| pin.gen < *gen) {
                return Ok(None);
            }
            let r = self.on_pin(&pin, notice, &mut op);
            if r.is_err() {
                self.kept = None;
            }
            match r {
                Ok(t) => return Ok(Some(t)),
                Err(Halt::Retired) if self.live_at(pin.gen) => {
                    return Err(Exit::Fault(
                        SyncError::InvalidState(format!(
                            "a read of the live generation {} answered Retired",
                            pin.gen.0
                        ))
                        .into(),
                    ))
                }
                Err(Halt::Retired) => self.past(pin.gen).await?,
                Err(Halt::Fault(e)) => return Err(Exit::Fault(e)),
            }
        }
    }

    fn on_pin<T>(
        &mut self,
        pin: &PinnedChain,
        notice: bool,
        op: &mut impl FnMut(
            &mut MasternodeListEngine,
            &PinnedMnChain,
            &LlmqConfig,
            &mut PendingCl,
        ) -> Result<T, Halt>,
    ) -> Result<T, Halt> {
        let anchor = self.h.store().view().meta.map_or(0, |m| m.anchor.1);
        let chain = PinnedMnChain::new(pin.clone(), anchor);
        if self.engine.as_ref().is_none_or(|(_, gen)| *gen != pin.gen) {
            self.open(&chain)?;
        }
        let (engine, _) = self.engine.as_mut().expect("opened");
        let t = op(engine, &chain, &self.llmq, &mut self.pending)?;
        if notice {
            self.after_tip(&chain)?;
        } else {
            self.after_call(&chain)?;
        }
        Ok(t)
    }

    /// Discards the engine, opens one from the store on `chain`, and runs `tip_changed` on it. The
    /// owner runs in no store job, so it marks the damage itself before it halts on it (D52).
    fn open(&mut self, chain: &PinnedMnChain) -> Result<(), Halt> {
        self.engine = None;
        self.pending = PendingCl::default();
        let (mut engine, how) = open_mn_engine(self.h.store(), chain).map_err(|e| {
            mark_refused(self.h.store());
            open_halt(e)
        })?;
        #[cfg(test)]
        {
            self.probe.opened.lock().push(chain.gen());
            self.probe.outcomes.lock().push(how);
        }
        #[cfg(not(test))]
        let _ = how;
        must(engine.tip_changed(chain, &self.llmq), "tip change")?;
        self.engine = Some((engine, chain.gen()));
        self.replaced = true;
        self.after_tip(chain)
    }

    fn after_tip(&mut self, chain: &PinnedMnChain) -> Result<(), Halt> {
        let (engine, _) = self.engine.as_mut().expect("opened");
        let ready = lock_answer(engine.pending_chainlock_ready(chain))?.unwrap_or_default();
        let Some(cl) = ready.filter(|cl| Some(cl) != self.pending.cl_handoff.as_ref()) else {
            return self.after_call(chain);
        };
        let peer = self
            .pending
            .pending_peer
            .as_ref()
            .filter(|(held, _)| held == &cl)
            .and_then(|(_, p)| p.clone());
        let (outcome, _) =
            self.pending.verify(engine, chain, &self.llmq, &cl, peer.clone(), true)?;
        self.after_call(chain)?;
        #[cfg(any(test, feature = "test-utils"))]
        if matches!(
            outcome,
            Err(LockOutcome::Rejected(dash_evo::locks::LockReject::QuorumUnavailable))
        ) {
            super::crash_at::reach(super::crash_at::CrashPoint::PendingClAfterRetryCommit);
        }
        self.verified
            .send(PendingVerified {
                cl,
                peer,
                outcome,
                gen: self.gen(),
            })
            .map_err(|_| {
                Halt::Fault(
                    SyncError::InvalidState("pending ChainLock receiver stopped".into()).into(),
                )
            })
    }

    /// After every engine call: the commit, then [`Self::settle`]. A correlated reply's call keeps
    /// its pin instead, and settles on it after its outcome. A pin retired during the call halts
    /// it first, with nothing committed.
    fn after_call(&mut self, chain: &PinnedMnChain) -> Result<(), Halt> {
        if let Err(e) = chain.pin().active_tip() {
            return Err(match e {
                dash_chain::AncestryError::Retired => Halt::Retired,
                e => store_fault(StorageError::ReadFailed(e.to_string())),
            });
        }
        self.commit()?;
        if self.replying {
            self.kept = Some(chain.clone());
            return Ok(());
        }
        self.settle(chain)
    }

    /// The reconcile on `chain`, then one publication at its `tip_seq` with what is owed after
    /// it. A reconcile that fails still publishes, with `owed` as it was.
    fn settle(&mut self, chain: &PinnedMnChain) -> Result<(), Halt> {
        let owed = self.reconcile(chain);
        self.publish(chain.pin().snap.tip_seq, owed.as_ref().ok().copied());
        owed.map(drop)
    }

    /// The pump against the engine's requests and, when Established, the tip diff on `chain`
    /// (§2.6), then what the owner owes: the engine's requests and the tip diff, read from the
    /// engine when there is no pump. A tip read that fails but for a store fault gives the slot no
    /// view: it sends nothing new. It writes no status: the caller publishes what it returns.
    fn reconcile(&mut self, chain: &PinnedMnChain) -> Result<usize, Halt> {
        let Some((engine, _)) = &self.engine else {
            return Ok(0);
        };
        let established =
            self.h.store().view().meta.is_some_and(|m| m.anchor_state == AnchorState::Established);
        let requests = engine.requests();
        let owed = requests.len();
        let tip_owed = match self.pump.as_mut() {
            Some(pump) => {
                let view = established
                    .then(|| pump.pump.tip_view(engine, chain, &self.llmq))
                    .transpose()
                    .or_else(tip_unread)?;
                let now = pump.now();
                pump.pump.reconcile_tip(requests, view, now);
                pump.pump.tip_owed()
            }
            None => established
                .then(|| tip_want(engine, chain, &self.llmq))
                .transpose()
                .or_else(tip_unread)?
                .flatten()
                .is_some(),
        };
        Ok(owed + usize::from(tip_owed))
    }

    /// After-call's commit, on the owner's engine.
    fn commit(&mut self) -> Result<(), Halt> {
        let Some((engine, _)) = self.engine.as_mut() else {
            return Ok(());
        };
        #[cfg(test)]
        let takes = &self.probe.takes;
        let committed = commit_mn_writes(self.h.store(), || {
            #[cfg(test)]
            takes.fetch_add(1, Ordering::SeqCst);
            engine.take_dirty()
        })
        .map_err(|e| {
            mark_refused(self.h.store());
            store_fault(e)
        })?;
        #[cfg(test)]
        self.probe.commits.fetch_add(usize::from(committed == Some(true)), Ordering::SeqCst);
        #[cfg(not(test))]
        let _ = committed;
        Ok(())
    }

    /// At most one status update per engine call: the snapshot, lookup waits, `gen`, `tip_seq` and `owed`
    /// together, so `owed` is what is owed at that snapshot and tip; `None` keeps `owed`. `gen`
    /// moves when the engine was replaced, or its progress or `tip_seq` moved.
    fn publish(&mut self, tip_seq: u64, owed: Option<usize>) {
        let Some((engine, _)) = &self.engine else {
            return;
        };
        let progress = engine.progress();
        let moved = self.replaced || progress != self.progress || tip_seq != self.tip_seq;
        (self.replaced, self.progress, self.tip_seq) = (false, progress, tip_seq);
        let (waits, max, snapshot) =
            (engine.lookup_waits(), engine.max_lookup_waits(), engine.snapshot());
        self.status.send_if_modified(|s| {
            let owed = owed.unwrap_or(s.owed);
            let changed = moved
                || s.lookup_waits != waits
                || s.max_lookup_waits != max
                || s.snapshot != snapshot
                || s.owed != owed;
            if moved {
                s.gen += 1;
                s.tip_seq = tip_seq;
            }
            (s.lookup_waits, s.max_lookup_waits, s.snapshot, s.owed) = (waits, max, snapshot, owed);
            #[cfg(test)]
            if changed {
                self.probe.statuses.lock().push(s.clone());
            }
            changed
        });
    }

    /// The latest live publication, waiting while the chain is replaced.
    async fn latest(&mut self) -> Result<PinnedChain, Exit> {
        #[cfg(test)]
        if let Some(pin) = &self.earlier {
            return Ok(pin.clone());
        }
        loop {
            {
                let source = self.source.borrow_and_update();
                match &source.state {
                    SourceState::Live {
                        reader,
                        ..
                    } => {
                        return Ok(PinnedChain::new(reader, source.gen, Arc::clone(&source.guard)))
                    }
                    SourceState::Stopped => return Err(Exit::Stop),
                    SourceState::Replacing => {}
                }
            }
            self.source.changed().await.map_err(|_| Exit::Stop)?;
        }
    }

    /// Whether the source is still `gen`'s live chain: a `Retired` read there is a fault, as no
    /// replacement follows to end the wait for it. A stopping generation is not live: its
    /// `Stopped` follows.
    fn live_at(&self, gen: ChainGen) -> bool {
        let source = self.source.borrow();
        source.gen == gen
            && matches!(source.state, SourceState::Live { .. })
            && !source.guard.stopping()
    }

    /// Waits until the source is past `gen`'s live chain.
    async fn past(&mut self, gen: ChainGen) -> Result<(), Exit> {
        self.source
            .wait_for(|s| s.gen > gen || !matches!(s.state, SourceState::Live { .. }))
            .await
            .map(drop)
            .map_err(|_| Exit::Stop)
    }
}

/// After-call's commit (SB15 §2.4): nothing while the store's anchor is not Established
/// (`None`, and `take_dirty` is not called); else the engine's writes since the last commit,
/// taken by `take_dirty`, committed Buffered when they hold a row or move the stored locator
/// (`Some` of whether they were).
pub(crate) fn commit_mn_writes<E: KvEngine, F: HdrIo>(
    store: &Store<E, F>,
    take_dirty: impl FnOnce() -> MnWrites,
) -> spv_store::Result<Option<bool>> {
    if store.view().meta.is_none_or(|m| m.anchor_state != AnchorState::Established) {
        return Ok(None);
    }
    let w = take_dirty();
    let stored = store.locator(Subscriber::Masternodes)?;
    if w.is_empty() && stored == w.locator().map(|(hash, height)| (*hash.as_bytes(), height)) {
        return Ok(Some(false));
    }
    store.commit_mn(w, Commit::Buffered)?;
    Ok(Some(true))
}

/// §2.4's `Resolve`, in one input: the lookup; on `Fetch`, or `Unavailable` with `reask`, the
/// fetch; then the lookup again, `Asked` if it still fetches and a wait is registered.
fn resolve(
    engine: &mut MasternodeListEngine,
    chain: &PinnedMnChain,
    llmq: &LlmqConfig,
    q: QuorumQuery,
    reask: bool,
) -> Result<Resolved, Halt> {
    let lookup = |engine: &MasternodeListEngine| {
        engine.lookup_quorum(q.llmq_type, &q.quorum_hash, q.height, chain, llmq)
    };
    let reasked = match lookup(engine) {
        Ok(Lookup::Fetch) => false,
        Ok(Lookup::Unavailable) if reask => true,
        Ok(lookup) => {
            return Ok(Resolved::Answer {
                lookup,
                reasked: false,
            })
        }
        Err(e) => return rejected(&e),
    };
    match engine.fetch_lookup(q.llmq_type, &q.quorum_hash, q.height, chain, llmq) {
        Ok(()) => {}
        Err(FetchLookupError::Busy {
            ..
        }) => return Ok(Resolved::Busy),
        Err(FetchLookupError::Reject(e)) => return rejected(&e),
    }
    let lookup = match lookup(engine) {
        Ok(lookup) => lookup,
        Err(e) => return rejected(&e),
    };
    Ok(if lookup == Lookup::Fetch && engine.is_waiting(q.llmq_type, &q.quorum_hash, q.height) {
        Resolved::Asked {
            reasked,
        }
    } else {
        Resolved::Answer {
            lookup,
            reasked,
        }
    })
}
