//! The initial sync's driver on the chain host (SB15 §2.7): fed from the header task's state and
//! source, its outputs run against the header task, a deferred coverage engine and, once the
//! anchor is Established, the masternode owner.

use crate::network::PeerRef;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use dash_chain::BlockRef;
use dash_mnlist::{MasternodeListEngine, MnReject, MnViewError, Mode};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::mn_owner::{
    reject_halt, spawn_owner, view_halt, Halt, Handover, MnInput, MnOwner, MnPayload, MnReply,
};
use super::pump::{next_event, HostPump, KeyClass, MnNet, PumpOut};
use super::status::tip_ref;
use super::sub::SubTable;
use super::task::{is_stop, stopped, WeakHeaderHandle};
use super::{
    start_subscribers, ChainGen, ChainHostSetup, ChainSource, ChainSub, EstablishGuard,
    GuardedEstablish, HeaderSyncState, PinnedChain, PinnedMnChain, ReplaceOutcome, SourceState,
    SpvChainHost, StoreHandle, SubKind,
};
use crate::client::anchor::{EstablishOutcome, HeaderState, InitialSync, Input, Output, Phase};
use crate::client::FailStopSource;
use crate::error::{SpvError, SyncError};

#[cfg(any(test, feature = "test-utils"))]
use super::crash_at::{self, CrashPoint};
#[cfg(any(test, feature = "test-utils"))]
pub(crate) use hooks::{EstablishReplyGate, MnProbe};
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use inert::{EstablishReplyGate, MnProbe};

/// One input on the driver's queue. Its generations are stamped when the driver takes it.
pub(crate) enum Queued {
    Header(HeaderSyncState),
    /// The source changed: live at this generation, or `None` once the task has stopped.
    Source(Option<ChainGen>),
    Result {
        id: u64,
        cand_gen: u64,
        outcome: GuardedEstablish,
    },
    /// Tests: a payload applied with no correlation, as the tip diffs are until the tip slot.
    #[cfg_attr(not(test), expect(dead_code, reason = "tests queue payloads"))]
    Payload(MnPayload),
    /// A reply from `peer`: applied only if the pump correlates it with a coverage request.
    Reply(MnReply),
    /// Tests: a pump event, in the input order.
    #[cfg(test)]
    Pump(super::pump::PumpEvent),
    /// Tests: ends the driver with `error`, as a fault, touching neither the engine nor the store.
    #[cfg(test)]
    Fault(SpvError),
}

/// The running driver: its queue, its phase, and its task, which ends with the masternode
/// owner once subscribers have started, or with the error that stopped it.
pub(crate) struct Driver {
    pub(super) tx: Tx,
    pub(super) stop: CancellationToken,
    pub(crate) phase: watch::Receiver<Phase>,
    pub(crate) task: JoinHandle<Result<Option<MnOwner>, SpvError>>,
    pub(crate) probe: Arc<MnProbe>,
    #[cfg_attr(not(test), expect(dead_code, reason = "tests pause the establish reply"))]
    pub(crate) gate: Arc<EstablishReplyGate>,
}

#[cfg(test)]
impl Driver {
    /// Tests: queues a payload for the coverage engine with no correlation; `false` once the
    /// driver has ended.
    pub(crate) fn payload(&self, payload: MnPayload) -> bool {
        self.tx.send(Queued::Payload(payload))
    }

    /// Queues a reply from `peer` for the pump's correlation; `false` once the driver has ended.
    pub(crate) fn reply(&self, reply: MnReply) -> bool {
        self.tx.send(Queued::Reply(reply))
    }

    /// Tests: queues a pump event.
    pub(crate) fn pump_event(&self, event: super::pump::PumpEvent) -> bool {
        self.tx.send(Queued::Pump(event))
    }

    /// Ends the task before its next input, with the stopped error and nothing tripped.
    pub(crate) fn stop(&self) {
        self.stop.cancel();
    }
}

/// The driver's queue, counting each input enqueued.
#[derive(Clone)]
pub(super) struct Tx {
    tx: mpsc::UnboundedSender<Queued>,
    probe: Arc<MnProbe>,
}

impl Tx {
    fn send(&self, q: Queued) -> bool {
        self.try_send(q).is_ok()
    }

    /// Queues `q`, or gives it back once the driver has ended.
    #[expect(clippy::result_large_err, reason = "given back once, when the driver has ended")]
    fn try_send(&self, q: Queued) -> Result<(), Queued> {
        let kind = self.probe.kind(&q);
        self.tx.send(q).map_err(|e| e.0)?;
        self.probe.enqueued(kind);
        Ok(())
    }

    /// The queue's side that does not keep it open.
    pub(super) fn downgrade(&self) -> WeakTx {
        WeakTx {
            tx: self.tx.downgrade(),
            probe: Arc::clone(&self.probe),
        }
    }
}

/// A [`Tx`] that does not keep the driver's queue open.
#[derive(Clone)]
pub(crate) struct WeakTx {
    tx: mpsc::WeakUnboundedSender<Queued>,
    probe: Arc<MnProbe>,
}

impl WeakTx {
    /// Queues a reply for the pump's correlation, or gives it back once the driver has ended.
    #[expect(clippy::result_large_err, reason = "given back once, when the driver has ended")]
    pub(crate) fn reply(&self, reply: MnReply) -> Result<(), MnReply> {
        let Some(tx) = self.tx.upgrade() else {
            return Err(reply);
        };
        let tx = Tx {
            tx,
            probe: Arc::clone(&self.probe),
        };
        match tx.try_send(Queued::Reply(reply)) {
            Ok(()) => Ok(()),
            Err(Queued::Reply(reply)) => Err(reply),
            Err(_) => unreachable!("the reply comes back"),
        }
    }

    /// Tests: ends the driver with `error`; `false` once it has ended.
    #[cfg(test)]
    pub(crate) fn fault(&self, error: SpvError) -> bool {
        self.tx.upgrade().is_some_and(|tx| {
            Tx {
                tx,
                probe: Arc::clone(&self.probe),
            }
            .send(Queued::Fault(error))
        })
    }
}

impl SpvChainHost {
    /// Runs the initial sync's driver on this host's chain, `h` its store. `None` once taken.
    #[cfg(test)]
    pub(crate) fn drive<H: StoreHandle>(&mut self, h: H, setup: ChainHostSetup) -> Option<Driver> {
        self.drive_on(h, setup, None)
    }

    /// [`Self::drive`], with coverage's requests sent through a pump on `net`.
    #[cfg(test)]
    pub(crate) fn drive_on<H: StoreHandle>(
        &mut self,
        h: H,
        setup: ChainHostSetup,
        net: Option<MnNet>,
    ) -> Option<Driver> {
        self.drive_with(h, setup, net, true)
    }

    /// [`Self::drive_on`]; with `subscribers` false the driver leaves the subscribers' start to
    /// its caller, which runs the wallets' open check first (DEC-2271).
    pub(super) fn drive_with<H: StoreHandle>(
        &mut self,
        h: H,
        setup: ChainHostSetup,
        net: Option<MnNet>,
        subscribers: bool,
    ) -> Option<Driver> {
        let sync = self.sync.take()?;
        #[cfg(test)]
        let probe = setup.mn_probe.clone().unwrap_or_default();
        #[cfg(not(test))]
        #[cfg_attr(
            not(feature = "test-utils"),
            expect(clippy::default_constructed_unit_structs, reason = "a unit struct here only")
        )]
        let probe = Arc::new(MnProbe::default());
        #[cfg_attr(
            not(any(test, feature = "test-utils")),
            expect(clippy::default_constructed_unit_structs, reason = "a unit struct here only")
        )]
        let gate = Arc::new(EstablishReplyGate::default());
        let (tx, rx) = mpsc::unbounded_channel();
        let tx = Tx {
            tx,
            probe: Arc::clone(&probe),
        };
        let (phase_tx, phase) = watch::channel(sync.phase().clone());
        let gen = self.source.borrow().gen;
        let stop = CancellationToken::new();
        let run = Run {
            bound: BTreeMap::from([(gen, sync.cand_gen())]),
            tips: BTreeMap::new(),
            engine: None,
            coverage: None,
            reset: false,
            failed: None,
            stopped: false,
            h,
            setup,
            sync,
            handle: self.handle().downgrade(),
            source: self.source(),
            status: self.status(),
            subs: Arc::clone(&self.subs),
            tx: tx.tx.downgrade(),
            queue: rx,
            phase: phase_tx,
            probe: Arc::clone(&probe),
            gate: Arc::clone(&gate),
            net,
            pump: None,
            stop: stop.clone(),
            subscribers,
        };
        feed(self.status(), tx.clone(), |s| Some(Queued::Header(*s)));
        feed(self.source(), tx.clone(), |s| match s.state {
            SourceState::Live {
                ..
            } => Some(Queued::Source(Some(s.gen))),
            SourceState::Stopped => Some(Queued::Source(None)),
            SourceState::Replacing => None,
        });
        Some(Driver {
            tx,
            stop,
            phase,
            task: tokio::spawn(run.run()),
            probe,
            gate,
        })
    }
}

/// Queues `f` of `watch`'s value now and after each change, until the watch or the queue closes.
fn feed<T: Send + Sync + 'static>(
    mut watch: watch::Receiver<T>,
    tx: Tx,
    f: impl Fn(&T) -> Option<Queued> + Send + 'static,
) {
    tokio::spawn(async move {
        loop {
            let q = f(&watch.borrow_and_update());
            if q.is_some_and(|q| !tx.send(q)) {
                return;
            }
            tokio::select! {
                changed = watch.changed() => if changed.is_err() { return },
                _ = tx.tx.closed() => return,
            }
        }
    });
}

/// The pin a `RunCoverage` ran on, and its generations.
struct CoverageRun {
    chain: PinnedMnChain,
    tip_gen: u64,
    cand_gen: u64,
}

struct Run<H: StoreHandle> {
    h: H,
    setup: ChainHostSetup,
    sync: InitialSync,
    /// Upgraded for each command only, so the driver never keeps the header task running.
    handle: WeakHeaderHandle,
    source: watch::Receiver<ChainSource>,
    status: watch::Receiver<HeaderSyncState>,
    subs: Arc<SubTable>,
    /// Weak, so the queue closes once the feeds and the [`Driver`] are gone.
    tx: mpsc::WeakUnboundedSender<Queued>,
    /// The queue's receiver, closed once the sync is Established: the driver reads no more.
    queue: mpsc::UnboundedReceiver<Queued>,
    /// Each chain's `cand_gen`: one per `ChainGen`, a `Reset`'s bound to the generation its
    /// `replace()` returned.
    bound: BTreeMap<ChainGen, u64>,
    /// Each chain's last caught-up tip, and its `tip_gen`.
    tips: BTreeMap<ChainGen, (Option<BlockRef>, u64)>,
    /// The deferred coverage engine: none with masternode sync off.
    engine: Option<MasternodeListEngine>,
    coverage: Option<CoverageRun>,
    /// A `Reset` was emitted; its `BuildChain` runs the replacement.
    reset: bool,
    /// The error of a failed establish, which its `FailStop` returns.
    failed: Option<SpvError>,
    /// The header task stopped. While `Establishing` the driver ends once the result is handled.
    stopped: bool,
    phase: watch::Sender<Phase>,
    probe: Arc<MnProbe>,
    gate: Arc<EstablishReplyGate>,
    /// The network coverage's pump starts on: none sends nothing.
    net: Option<MnNet>,
    pump: Option<HostPump>,
    /// [`Driver::stop`]: checked before each input.
    stop: CancellationToken,
    /// Whether the driver starts the subscribers after the barrier.
    subscribers: bool,
}

impl<H: StoreHandle> Run<H> {
    async fn run(mut self) -> Result<Option<MnOwner>, SpvError> {
        if let Some(net) = self.net.take() {
            self.pump = Some(HostPump::start(net, KeyClass::Coverage).await);
        }
        if self.sync.phase() == &Phase::Established {
            return self.established().await;
        }
        self.new_engine();
        loop {
            if self.stop.is_cancelled() {
                return Err(stopped());
            }
            let input = tokio::select! {
                () = self.stop.cancelled() => return Err(stopped()),
                q = self.queue.recv() => {
                    let Some(q) = q else { break };
                    let kind = self.probe.kind(&q);
                    let input = self.take(q)?;
                    self.probe.handled(kind);
                    input
                }
                event = next_event(&mut self.pump) => {
                    self.pump.as_mut().expect("a pump event").on(event);
                    None
                }
            };
            let mut inputs: VecDeque<Input> = input.into_iter().collect();
            loop {
                while let Some(input) = inputs.pop_front() {
                    if let Some(owner) = self.advance(input).await? {
                        return Ok(owner);
                    }
                }
                inputs.extend(self.flush().await);
                if inputs.is_empty() {
                    break;
                }
            }
            if self.stopped && !matches!(self.sync.phase(), Phase::Establishing { .. }) {
                return Err(stopped());
            }
        }
        Err(stopped())
    }

    /// The pump's sends; each spent round as `CoverageRoundSpent` on the current coverage run.
    async fn flush(&mut self) -> Vec<Input> {
        let Some(pump) = self.pump.as_mut() else {
            return Vec::new();
        };
        let outs = pump.flush().await;
        let Some(run) = &self.coverage else {
            return Vec::new();
        };
        let probe = &self.probe;
        outs.into_iter()
            .filter_map(|out| match out {
                PumpOut::RoundSpent {
                    key,
                    tried,
                } => Some(Input::CoverageRoundSpent {
                    key,
                    tried,
                    tip_gen: run.tip_gen,
                    cand_gen: run.cand_gen,
                }),
                _ => None,
            })
            .inspect(|_| probe.round_spent())
            .collect()
    }

    /// The pump against the coverage engine's requests: none without a coverage run.
    fn reconcile(&mut self) {
        let Some(pump) = self.pump.as_mut() else {
            return;
        };
        let wanted = match (&self.coverage, &self.engine) {
            (Some(_), Some(engine)) => engine.requests(),
            _ => Vec::new(),
        };
        let now = pump.now();
        pump.pump.reconcile(wanted, now);
    }

    /// A queued input as the driver takes it, stamped: `None` when there is nothing to feed.
    fn take(&mut self, q: Queued) -> Result<Option<Input>, SpvError> {
        Ok(match q {
            Queued::Header(s) => self.header(&s),
            Queued::Source(Some(gen)) => self.replaced(gen)?,
            Queued::Source(None) => {
                self.stopped = true;
                None
            }
            Queued::Result {
                id,
                cand_gen,
                outcome,
            } => Some(Input::EstablishResult {
                id,
                cand_gen,
                outcome: match outcome {
                    GuardedEstablish::Established => EstablishOutcome::Established,
                    GuardedEstablish::Stale(s) => EstablishOutcome::Stale(self.state(&s)),
                    GuardedEstablish::Failed(e) => {
                        let why = e.to_string();
                        self.failed = Some(e);
                        EstablishOutcome::Failed(why)
                    }
                },
            }),
            Queued::Payload(p) => self.payload(p, None)?,
            Queued::Reply(MnReply {
                peer,
                payload,
            }) => self.reply(peer, payload)?,
            #[cfg(test)]
            Queued::Pump(event) => {
                if let Some(pump) = self.pump.as_mut() {
                    pump.on(event);
                }
                None
            }
            #[cfg(test)]
            Queued::Fault(e) => return Err(e),
        })
    }

    /// A reply the pump correlates with a coverage request, applied on the coverage run's pin.
    fn reply(&mut self, peer: PeerRef, payload: MnPayload) -> Result<Option<Input>, SpvError> {
        if !matches!(self.sync.phase(), Phase::Coverage { .. }) {
            return Ok(None);
        }
        let (Some(run), Some(pump)) = (&self.coverage, self.pump.as_mut()) else {
            return Ok(None);
        };
        match pump.pump.correlate(peer.clone(), &payload, &run.chain, &self.setup.llmq) {
            Ok(Some(c)) => self.payload(payload, Some((c, peer))),
            Ok(None) => Ok(None),
            Err(e) => {
                let gen = run.chain.pin().gen;
                match view_halt(&e) {
                    Some(halt) => self.halt(halt, gen),
                    None => Ok(None),
                }
            }
        }
    }

    /// A header state stamped from its own chain's `cand_gen`: none for a chain the host has
    /// not bound yet, whose state is fed again once it is.
    fn header(&mut self, s: &HeaderSyncState) -> Option<Input> {
        let cand_gen = *self.bound.get(&s.gen)?;
        Some(match self.state(s) {
            HeaderState::CaughtUp {
                tip,
                tip_gen,
            } => Input::HeadersCaughtUp {
                tip,
                tip_gen,
                cand_gen,
            },
            HeaderState::Behind {
                tip_gen,
            } => Input::HeadersBehind {
                tip_gen,
                cand_gen,
            },
        })
    }

    /// `s` as the driver reads it: caught up at its tip, whose `tip_gen` rises with each caught-up
    /// tip that differs from its chain's last; anything else is behind.
    fn state(&mut self, s: &HeaderSyncState) -> HeaderState {
        let (last, tip_gen) = self.tips.entry(s.gen).or_insert((None, 0));
        if !s.caught_up || s.behind {
            return HeaderState::Behind {
                tip_gen: *tip_gen,
            };
        }
        if *last != Some(s.tip) {
            *last = Some(s.tip);
            *tip_gen += 1;
        }
        HeaderState::CaughtUp {
            tip: s.tip,
            tip_gen: *tip_gen,
        }
    }

    /// A live generation newer than every bound one is a replacement the driver did not
    /// request: bound to a new `cand_gen` and fed as `Replaced` at the store's anchor.
    fn replaced(&mut self, gen: ChainGen) -> Result<Option<Input>, SpvError> {
        if self.bound.last_key_value().is_some_and(|(newest, _)| gen <= *newest) {
            return Ok(None);
        }
        let meta = self.h.store().view().meta.ok_or_else(|| {
            SyncError::InvalidState("a replaced header chain with no meta".into())
        })?;
        let Some(anchor) = self.sync.stored_anchor(&meta) else {
            let e = SyncError::InvalidState(format!(
                "the replaced header chain's anchor {:?} has no anchor pack",
                meta.anchor
            ));
            self.setup.fail.trip(e.to_string());
            return Err(e.into());
        };
        let cand_gen =
            self.bound.values().copied().max().unwrap_or(0).max(self.sync.cand_gen()) + 1;
        self.bound.insert(gen, cand_gen);
        Ok(Some(Input::Replaced {
            anchor,
            cand_gen,
        }))
    }

    /// Applies a payload on the current coverage run's pin, then the outcome of the reply it
    /// was correlated as, then coverage again there.
    fn payload(
        &mut self,
        payload: MnPayload,
        correlated: Option<(super::pump::Correlated, PeerRef)>,
    ) -> Result<Option<Input>, SpvError> {
        if !matches!(self.sync.phase(), Phase::Coverage { .. }) {
            return Ok(None);
        }
        let (Some(run), Some(engine)) = (&self.coverage, &mut self.engine) else {
            return Ok(None);
        };
        let gen = run.chain.pin().gen;
        let llmq = &self.setup.llmq;
        self.probe.engine_call(engine);
        let applied = match &payload {
            MnPayload::Diff(d) => engine.apply_diff(d, &run.chain, llmq).map(drop),
            MnPayload::QrInfo(q) => engine.apply_qrinfo(q, &run.chain, llmq).map(drop),
            MnPayload::Failed(key) => {
                engine.request_failed(*key);
                Ok(())
            }
        };
        if let (Some((c, peer)), Some(pump)) = (correlated, self.pump.as_mut()) {
            let now = pump.now();
            pump.pump.outcome(&c, peer, applied.as_ref().map(drop), now);
        }
        if let Some(halt) = applied.as_ref().err().and_then(reject_halt) {
            return self.halt(halt, gen);
        }
        if let Err(e) = applied {
            tracing::debug!("a coverage reply was refused: {e}");
        }
        let result = engine.coverage(&run.chain, llmq);
        let (tip_gen, cand_gen) = (run.tip_gen, run.cand_gen);
        self.covered(result, tip_gen, cand_gen)
    }

    /// A coverage result as the driver's input.
    fn covered(
        &mut self,
        result: Result<dash_mnlist::Coverage, MnViewError>,
        tip_gen: u64,
        cand_gen: u64,
    ) -> Result<Option<Input>, SpvError> {
        let run = self.coverage.as_ref().expect("a coverage run");
        let gen = run.chain.pin().gen;
        match result {
            Ok(result) => {
                self.probe.coverage(run.chain.pin(), result);
                self.reconcile();
                #[cfg(any(test, feature = "test-utils"))]
                if result == dash_mnlist::Coverage::Pending {
                    crash_at::reach(CrashPoint::CoverageWait);
                }
                Ok(Some(Input::Coverage {
                    result,
                    tip_gen,
                    cand_gen,
                }))
            }
            Err(e) => match view_halt(&e) {
                Some(halt) => self.halt(halt, gen),
                None => self.halt(
                    Halt::Fault(
                        SyncError::InvalidState(format!("masternode coverage: {e}")).into(),
                    ),
                    gen,
                ),
            },
        }
    }

    /// A read on the pin of generation `gen` that halted. `Retired` while the source is still
    /// live at `gen`, and not stopping, has no replacement to follow and is a fault. Otherwise
    /// the replacement's `Replaced` and the latest state fed again restart coverage on the new
    /// generation, or the stop's `Stopped` ends the driver, so nothing is fed. A fault stops.
    fn halt<T>(&mut self, halt: Halt, gen: ChainGen) -> Result<Option<T>, SpvError> {
        self.coverage = None;
        self.reconcile();
        let halt = match halt {
            Halt::Retired if self.live_at(gen) => Halt::Fault(
                SyncError::InvalidState(format!(
                    "a read of the live generation {} answered Retired",
                    gen.0
                ))
                .into(),
            ),
            halt => halt,
        };
        match halt {
            Halt::Retired => Ok(None),
            Halt::Fault(e) => {
                self.setup.fail.trip_error("initial sync coverage", &e, FailStopSource::Other);
                Err(e)
            }
        }
    }

    /// Feeds `input` and runs its outputs, then each input they lead to. After a `cand_gen`
    /// change the coverage engine is discarded for a new one and the latest header state is fed
    /// again. `Some` once subscribers have started.
    async fn advance(&mut self, input: Input) -> Result<Option<Option<MnOwner>>, SpvError> {
        let mut next = Some(input);
        while let Some(input) = next.take() {
            let cand_gen = self.sync.cand_gen();
            #[cfg(any(test, feature = "test-utils"))]
            if matches!(self.sync.phase(), Phase::Candidate { .. })
                && matches!(&input, Input::HeadersCaughtUp { tip, cand_gen: at, .. }
                    if *at == cand_gen
                        && self.h.store().view().meta.is_some_and(|m| tip.height > m.anchor.1))
            {
                crash_at::reach(CrashPoint::CandidateHeaders);
            }
            let outs = self.sync.advance(input)?;
            self.phase.send_replace(self.sync.phase().clone());
            for out in outs {
                match out {
                    Output::Diagnostic(d) => tracing::info!("initial sync: {d}"),
                    Output::Fallback(anchor) => {
                        tracing::info!("initial sync: fallback to {anchor:?}")
                    }
                    Output::SyncHeaders => {}
                    Output::Reset(_) => self.reset = true,
                    Output::BuildChain(anchor) => self.rebuild(anchor).await?,
                    Output::RunCoverage {
                        tip,
                        tip_gen,
                        cand_gen,
                    } => next = self.run_coverage(tip, tip_gen, cand_gen)?,
                    Output::Establish {
                        id,
                        cand_gen,
                        ..
                    } => self.establish(id, cand_gen),
                    Output::StartSubscribers => return self.established().await.map(Some),
                    Output::FailStop(e) => {
                        let failed = self
                            .failed
                            .take()
                            .unwrap_or_else(|| SyncError::InvalidState(e.clone()).into());
                        if !is_stop(&failed) {
                            let what = "establishing the header chain";
                            self.setup.fail.trip_error(what, &failed, FailStopSource::Other);
                        }
                        return Err(failed);
                    }
                    Output::EstablishUnguarded => {
                        return Err(SyncError::InvalidState(
                            "an unguarded establish after open".into(),
                        )
                        .into())
                    }
                }
            }
            if self.sync.cand_gen() != cand_gen {
                self.new_engine();
                let latest = *self.status.borrow();
                self.probe.refed();
                next = next.or_else(|| self.header(&latest));
            }
        }
        Ok(None)
    }

    /// The driver's `Reset` then `BuildChain`: one replacement by the header task, its
    /// generation bound to the driver's new `cand_gen`.
    async fn rebuild(&mut self, anchor: dash_chain::Anchor) -> Result<(), SpvError> {
        if !std::mem::take(&mut self.reset) {
            return Err(SyncError::InvalidState("a chain built with no reset".into()).into());
        }
        let handle = self.handle.upgrade().ok_or_else(stopped)?;
        match handle.replace(anchor).await {
            ReplaceOutcome::Replaced(gen) => {
                self.bound.insert(gen, self.sync.cand_gen());
                Ok(())
            }
            ReplaceOutcome::Refused(why) => {
                let e = SyncError::InvalidState(format!("the driver's reset was refused: {why}"));
                self.setup.fail.trip(e.to_string());
                Err(e.into())
            }
            ReplaceOutcome::FailedDurably(e) => Err(e),
        }
    }

    /// Coverage on the latest publication, if it is `tip` on the chain of `cand_gen`: otherwise
    /// a newer header input or the replacement's follows.
    fn run_coverage(
        &mut self,
        tip: BlockRef,
        tip_gen: u64,
        cand_gen: u64,
    ) -> Result<Option<Input>, SpvError> {
        self.coverage = None;
        self.probe.run(cand_gen, tip);
        let Some(pin) = self.pinned() else {
            return Ok(None);
        };
        if self.bound.get(&pin.gen) != Some(&cand_gen) || tip_ref(&pin.snap) != tip {
            return Ok(None);
        }
        let Some(engine) = self.engine.as_mut() else {
            return Err(SyncError::InvalidState("coverage with no engine".into()).into());
        };
        let anchor = self.h.store().view().meta.map_or(0, |m| m.anchor.1);
        let chain = PinnedMnChain::new(pin, anchor);
        let llmq = &self.setup.llmq;
        self.probe.engine_call(engine);
        if let Err(e) = engine.tip_changed(&chain, llmq) {
            return self.rejected(e, chain.pin().gen);
        }
        let result = engine.coverage(&chain, llmq);
        self.coverage = Some(CoverageRun {
            chain,
            tip_gen,
            cand_gen,
        });
        self.covered(result, tip_gen, cand_gen)
    }

    fn rejected<T>(&mut self, e: MnReject, gen: ChainGen) -> Result<Option<T>, SpvError> {
        let halt = reject_halt(&e).unwrap_or_else(|| {
            Halt::Fault(SyncError::InvalidState(format!("masternode tip change: {e}")).into())
        });
        self.halt(halt, gen)
    }

    /// The source is live at `gen`, and not stopping: a stopping generation's `Stopped` follows.
    fn live_at(&self, gen: ChainGen) -> bool {
        let source = self.source.borrow();
        source.gen == gen
            && matches!(source.state, SourceState::Live { .. })
            && !source.guard.stopping()
    }

    /// The guarded establish on the pin `Covered` was computed on, awaited in a task of its own
    /// that queues exactly one result with the command's `id` and `cand_gen`.
    fn establish(&mut self, id: u64, cand_gen: u64) {
        let pin = self.coverage.as_ref().expect("Covered comes from a coverage run").chain.pin();
        let guard = EstablishGuard {
            gen: pin.gen,
            tip_seq: pin.snap.tip_seq,
        };
        let Some(tx) = self.tx.upgrade() else {
            return;
        };
        let tx = Tx {
            tx,
            probe: Arc::clone(&self.probe),
        };
        let (handle, gate) = (self.handle.upgrade(), Arc::clone(&self.gate));
        tokio::spawn(async move {
            let outcome = match handle {
                Some(handle) => handle.establish_guarded(guard).await,
                None => GuardedEstablish::Failed(stopped()),
            };
            gate.pass().await;
            tx.send(Queued::Result {
                id,
                cand_gen,
                outcome,
            });
        });
    }

    /// After `Established`: the driver's queue closes, so a reply routed from now on waits for
    /// the owner's link. With masternode sync on, the owner takes the covered engine (or, on an
    /// anchor Established at open, opens one from the store) and ends its deferral on the latest
    /// publication, and the replies the queue had taken go to its inputs; then the sync-complete
    /// Durable barrier, then the subscribers unless the caller starts them.
    async fn established(&mut self) -> Result<Option<MnOwner>, SpvError> {
        self.queue.close();
        let owner = match self.setup.config.enable_masternodes {
            true => {
                #[cfg(any(test, feature = "test-utils"))]
                crash_at::reach(CrashPoint::EstablishedBeforeFirstMnCommit);
                let owner = self.owner().await?;
                while let Ok(queued) = self.queue.try_recv() {
                    if let Queued::Reply(reply) = queued {
                        let _ = owner.inputs.send(MnInput::Reply(reply)).await;
                    }
                }
                #[cfg(test)]
                self.probe.forwarded.pass().await;
                Some(owner)
            }
            false => None,
        };
        let h = self.h.clone();
        let barrier = self.h.job(move || h.store().sync_wal()).await;
        if let Err(e) = barrier.and_then(|r| r.map_err(|e| SpvError::Storage(e.into()))) {
            if !is_stop(&e) {
                self.setup.fail.trip_error(
                    "the initial sync's Durable barrier",
                    &e,
                    FailStopSource::Other,
                );
            }
            return Err(e);
        }
        if !self.subscribers {
            return Ok(owner);
        }
        if let Err(e) = start_subscribers(&self.status, &self.subs) {
            self.setup.fail.trip(format!("starting the chain subscribers: {e}"));
            return Err(e);
        }
        self.probe.started();
        Ok(owner)
    }

    async fn owner(&mut self) -> Result<MnOwner, SpvError> {
        let covered = match self.engine.take() {
            Some(engine) => {
                let pin = self.pinned().ok_or_else(stopped)?;
                self.probe.handed(self.h.store().view().meta.map(|m| m.anchor_state));
                Some((engine, pin))
            }
            None => None,
        };
        let (ready, started) = oneshot::channel();
        let sub = ChainSub::new(
            SubKind::Masternodes,
            self.source.clone(),
            self.status.clone(),
            Arc::clone(&self.subs),
        );
        let owner = spawn_owner(
            self.h.clone(),
            self.source.clone(),
            sub,
            Arc::clone(&self.setup.llmq),
            Arc::clone(&self.setup.fail),
            Phase::Established,
            Some(Handover {
                covered,
                ready,
                probe: Arc::clone(&self.probe),
                pump: self.pump.take(),
            }),
            None,
        );
        if started.await.is_ok() {
            return Ok(owner);
        }
        let ended = owner.task.await.unwrap_or_else(|e| {
            Err(SpvError::ChannelFailure("masternode owner".into(), e.to_string()))
        });
        Err(ended.err().unwrap_or_else(stopped))
    }

    /// The latest publication: `None` while the chain is replaced or once the task stopped.
    fn pinned(&self) -> Option<PinnedChain> {
        let source = self.source.borrow();
        match &source.state {
            SourceState::Live {
                reader,
                ..
            } => Some(PinnedChain::new(reader, source.gen, Arc::clone(&source.guard))),
            SourceState::Replacing | SourceState::Stopped => None,
        }
    }

    /// A new deferred coverage engine, with masternode sync on.
    fn new_engine(&mut self) {
        self.coverage = None;
        self.reconcile();
        self.engine = self.setup.config.enable_masternodes.then(|| {
            self.probe.engine();
            MasternodeListEngine::new(Mode::Client).with_deferred_verification()
        });
    }
}

/// Tests' view of the driver (PLAN-r3 §2.7 race hooks, A5's counts): deterministic, no timing.
#[cfg(any(test, feature = "test-utils"))]
pub(crate) mod hooks {
    use crate::network::PeerRef;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use dash_chain::{AnchorState, BlockRef};
    use dash_mnlist::{Coverage, MasternodeListEngine};
    use dash_primitives::BlockHash;
    use parking_lot::Mutex;
    use tokio::sync::Notify;

    use super::{ChainGen, PinnedChain, Queued};
    use crate::client::chain::Reported;

    /// An input's kind, for [`MnProbe::driver_inputs`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub(crate) enum InputKind {
        HeadersCaughtUp(BlockHash),
        /// Any header state not caught up.
        HeadersBehind,
        Source,
        EstablishResult,
        Payload,
        Reply,
        #[cfg_attr(not(test), expect(dead_code, reason = "tests queue pump events"))]
        Pump,
        #[cfg(test)]
        Fault,
    }

    /// What the driver and the owner it hands over to did.
    #[derive(Debug, Default)]
    pub(crate) struct MnProbe {
        inputs: Mutex<HashMap<InputKind, (usize, usize)>>,
        /// Each `RunCoverage`: its `cand_gen` and tip.
        pub(crate) runs: Mutex<Vec<(u64, BlockHash)>>,
        /// Each coverage result: the pin's generation and tip, and the result.
        pub(crate) coverage: Mutex<Vec<(ChainGen, BlockHash, Coverage)>>,
        /// Coverage engines made.
        pub(crate) engines: AtomicUsize,
        /// Coverage-engine calls on an engine whose step 5 is not deferred.
        pub(crate) undeferred: AtomicUsize,
        /// The store's anchor state at each handover of the coverage engine.
        pub(crate) handed: Mutex<Vec<Option<AnchorState>>>,
        /// The pin (generation, tip, `tip_seq`) of each `end_deferral`.
        pub(crate) end_deferral: Mutex<Vec<(ChainGen, BlockHash, u64)>>,
        /// `start_subscribers` calls.
        pub(crate) start_subscribers: AtomicUsize,
        /// The latest header state fed again after a `cand_gen` change.
        pub(crate) refed: AtomicUsize,
        /// Pump rounds fed as `CoverageRoundSpent`.
        pub(crate) rounds_spent: AtomicUsize,
        /// Lock checks sent through the verifier seam: ChainLocks, then IS locks.
        pub(crate) lock_checks: [AtomicUsize; 2],
        pub(crate) step7_reply: EstablishReplyGate,
        #[cfg(test)]
        pub(crate) retry_reply: EstablishReplyGate,
        #[cfg(test)]
        pub(crate) restore: EstablishReplyGate,
        /// The driver after it forwarded its queued replies to the owner, before the barrier.
        #[cfg(test)]
        pub(crate) forwarded: EstablishReplyGate,
        /// The owner's `owed` each masternodes tick read, with no list.
        #[cfg(test)]
        pub(crate) owed_reads: Mutex<Vec<usize>>,
        pub(crate) step7_outcomes: Mutex<Vec<dash_chain::ClOutcome>>,
        pub(crate) cleared: Mutex<Vec<bool>>,
        /// Locks the `Dropping` verifier dropped.
        pub(crate) dropped_locks: AtomicUsize,
        /// Locks the `NoEngine` adapter answered.
        pub(crate) no_engine: AtomicUsize,
        /// Each step-7 command: the lock's height and its peer.
        pub(crate) step7: Mutex<Vec<(u32, Option<PeerRef>)>>,
        /// Each lock report: the peer, and what the choke point did with it.
        pub(crate) reports: Mutex<Vec<(PeerRef, Reported)>>,
        /// The ChainLocks that verify at the owner seam in place of the owner's check.
        #[cfg(test)]
        pub(crate) verifies: ClVerifier,
    }

    /// Says which ChainLocks verify, and as what; `None` leaves a lock to the owner's check.
    #[cfg(test)]
    pub(crate) type VerifyCl =
        Box<dyn Fn(&dash_p2p_core::ClSig) -> Option<dash_mnlist::VerifiedChainLock> + Send + Sync>;

    #[cfg(test)]
    #[derive(Default)]
    pub(crate) struct ClVerifier(pub(crate) Mutex<Option<VerifyCl>>);

    #[cfg(test)]
    impl std::fmt::Debug for ClVerifier {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(if self.0.lock().is_some() {
                "ClVerifier(set)"
            } else {
                "ClVerifier"
            })
        }
    }

    impl MnProbe {
        /// Inputs enqueued and handled, by kind.
        #[cfg(test)]
        pub(crate) fn driver_inputs(&self) -> HashMap<InputKind, (usize, usize)> {
            self.inputs.lock().clone()
        }

        pub(super) fn kind(&self, q: &Queued) -> InputKind {
            match q {
                Queued::Header(s) if s.caught_up && !s.behind => {
                    InputKind::HeadersCaughtUp(s.tip.hash)
                }
                Queued::Header(_) => InputKind::HeadersBehind,
                Queued::Source(_) => InputKind::Source,
                Queued::Result {
                    ..
                } => InputKind::EstablishResult,
                Queued::Payload(_) => InputKind::Payload,
                Queued::Reply(_) => InputKind::Reply,
                #[cfg(test)]
                Queued::Pump(_) => InputKind::Pump,
                #[cfg(test)]
                Queued::Fault(_) => InputKind::Fault,
            }
        }

        pub(super) fn enqueued(&self, kind: InputKind) {
            self.inputs.lock().entry(kind).or_default().0 += 1;
        }

        pub(super) fn handled(&self, kind: InputKind) {
            self.inputs.lock().entry(kind).or_default().1 += 1;
        }

        pub(super) fn run(&self, cand_gen: u64, tip: BlockRef) {
            self.runs.lock().push((cand_gen, tip.hash));
        }

        pub(super) fn coverage(&self, pin: &PinnedChain, result: Coverage) {
            self.coverage.lock().push((pin.gen, pin.snap.tip.tip_hash, result));
        }

        pub(super) fn engine(&self) {
            self.engines.fetch_add(1, Ordering::SeqCst);
        }

        pub(super) fn engine_call(&self, engine: &MasternodeListEngine) {
            self.undeferred.fetch_add(usize::from(!engine.is_deferred()), Ordering::SeqCst);
        }

        pub(super) fn handed(&self, state: Option<AnchorState>) {
            self.handed.lock().push(state);
        }

        pub(crate) fn end_deferral(&self, pin: &PinnedChain) {
            self.end_deferral.lock().push((pin.gen, pin.snap.tip.tip_hash, pin.snap.tip_seq));
        }

        pub(super) fn started(&self) {
            self.start_subscribers.fetch_add(1, Ordering::SeqCst);
        }

        pub(super) fn refed(&self) {
            self.refed.fetch_add(1, Ordering::SeqCst);
        }

        pub(super) fn round_spent(&self) {
            self.rounds_spent.fetch_add(1, Ordering::SeqCst);
        }

        pub(crate) fn lock_check(&self, chainlock: bool) {
            self.lock_checks[usize::from(!chainlock)].fetch_add(1, Ordering::SeqCst);
        }

        pub(crate) fn lock_dropped(&self) {
            self.dropped_locks.fetch_add(1, Ordering::SeqCst);
        }

        pub(crate) fn no_engine(&self) {
            self.no_engine.fetch_add(1, Ordering::SeqCst);
        }

        pub(crate) fn step7(&self, height: u32, peer: Option<PeerRef>) {
            self.step7.lock().push((height, peer));
        }

        pub(crate) fn reported(&self, peer: PeerRef, reported: Reported) {
            self.reports.lock().push((peer, reported));
        }

        /// The test's verdict on `cl` in place of the owner's check, if it gives one.
        #[cfg(test)]
        pub(crate) fn verified_chainlock(
            &self,
            cl: &dash_p2p_core::ClSig,
        ) -> Option<dash_mnlist::VerifiedChainLock> {
            self.verifies.0.lock().as_ref().and_then(|verifies| verifies(cl))
        }
    }

    /// When armed, the establish task parks after `establish_guarded` returns and before it
    /// queues its result: it signals [`held`](Self::held) and waits for
    /// [`release`](Self::release).
    #[derive(Debug, Default)]
    pub(crate) struct EstablishReplyGate {
        armed: AtomicBool,
        held: Notify,
        release: Notify,
    }

    impl EstablishReplyGate {
        #[cfg(test)]
        pub(crate) fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        /// Waits until a reply is held.
        #[cfg(test)]
        pub(crate) async fn held(&self) {
            self.held.notified().await
        }

        #[cfg(test)]
        pub(crate) fn release(&self) {
            self.release.notify_one();
        }

        pub(crate) async fn pass(&self) {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.held.notify_one();
                self.release.notified().await;
            }
        }
    }
}

/// The hooks' calls, doing nothing outside tests.
#[cfg(not(any(test, feature = "test-utils")))]
mod inert {
    use crate::network::PeerRef;

    use dash_chain::{AnchorState, BlockRef};
    use dash_mnlist::{Coverage, MasternodeListEngine};

    use super::{PinnedChain, Queued};
    use crate::client::chain::Reported;

    #[derive(Clone, Copy)]
    pub(super) struct InputKind;

    #[derive(Default)]
    pub(crate) struct MnProbe;

    impl MnProbe {
        pub(super) fn kind(&self, _: &Queued) -> InputKind {
            InputKind
        }
        pub(super) fn enqueued(&self, _: InputKind) {}
        pub(super) fn handled(&self, _: InputKind) {}
        pub(super) fn run(&self, _: u64, _: BlockRef) {}
        pub(super) fn coverage(&self, _: &PinnedChain, _: Coverage) {}
        pub(super) fn engine(&self) {}
        pub(super) fn engine_call(&self, _: &MasternodeListEngine) {}
        pub(super) fn handed(&self, _: Option<AnchorState>) {}
        pub(crate) fn end_deferral(&self, _: &PinnedChain) {}
        pub(super) fn started(&self) {}
        pub(super) fn refed(&self) {}
        pub(super) fn round_spent(&self) {}
        pub(crate) fn lock_check(&self, _: bool) {}
        pub(crate) fn lock_dropped(&self) {}
        pub(crate) fn no_engine(&self) {}
        pub(crate) fn step7(&self, _: u32, _: Option<PeerRef>) {}
        pub(crate) fn reported(&self, _: PeerRef, _: Reported) {}
    }

    #[derive(Default)]
    pub(crate) struct EstablishReplyGate;

    impl EstablishReplyGate {
        pub(crate) async fn pass(&self) {}
    }
}
