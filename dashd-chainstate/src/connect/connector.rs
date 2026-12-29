//! [`CoreConnector`]: CH3a's [`BlockConnector`] (CH3 §2.1), the EV attempt's bracket (§3.2)
//! around the serial core ([`SerialCore`], CH3a D73).

use std::sync::{Arc, Mutex, TryLockError};
use std::time::Instant;

use dash_chain::BlockRef;
use dash_consensus::coins::CoinsView;
use dash_consensus::payments::MnRewardEra;
use dash_consensus::{
    Amount, Block, BlockId, BlockValidationError, BlockValidationResult, BlsCtx, Tx,
    TxValidationError,
};
use dash_dml::DmlMemo;
use dash_evo::EffectSink;
use dash_kv::ErrorKind;
use dash_params::ChainSetup;
use dash_primitives::BlockHash;
use dashd_store::KvEngine;
use dashd_store::flatfile::FlatFs;

use super::bench_log;
use super::digest::{ConnectAttempt, DigestAttempt, DigestSink, DisconnectAttempt, Rewind};
use super::disconnect::{UNDO_SPECIAL_FAILED, undo_entry_scheme};
use super::evo::{
    AttemptId, BlockAt, ClBest, EvoAttempt, EvoDigest, EvoHooks, FinishReport, SpecialTxFailure,
    SpecialTxRules,
};
use super::helper::{ChainHelper, TemplateGovernance, TemplateGovernanceSlot};
use super::proposal::DummyIndex;
use super::scratch::VerifyScratch;
use super::serial::{AttemptSteps, Finish, SerialCore, coins_failed};
use crate::chain::seams::scheme_guard_logs;
use crate::chain::{
    AbortPath, BlockConnector, BlockStatusWriter, ConnectCx, ConnectOutcome, DisconnectResult,
    EhfRows, EvoReads, EvoTarget, Fatal, ProposalChecks, SchemeGuardHolder, ScratchParent,
    ScratchView, TipCoinsCall, VContext, ViewTarget,
};
use crate::checkqueue::CheckQueue;
use crate::coins::{BlockOverlay, CoinsCache};
use crate::sigcache::ScriptCaches;
use crate::stats::millis;
use crate::store::sites::UNWIND_SITE;
use crate::store::{Caught, CoinsReadError, Failure, GlobalFailStop, GuardedFiles, HookTry};

/// The active coins (CH3 D2): shared by the connector, CH2b's production `FlushSite` and MP1's
/// coins commands, all on V's thread. The mutex is a V-only leaf, taken with `try_lock` (D50).
pub type ChainstateCell<E> = Arc<Mutex<CoinsCache<E>>>;

/// CH3a's connector: `ConnectBlock` over the active coins or a scratch target, its EV attempt
/// and its undo files.
pub struct CoreConnector<E: KvEngine + 'static, F: FlatFs, H: EvoHooks> {
    coins: ChainstateCell<E>,
    files: Arc<GuardedFiles<F>>,
    hooks: H,
    /// Beside the hooks, never inside them; each attempt opens on a local clone (CH3a D56).
    facade: Arc<H::Facade>,
    core: SerialCore,
    /// V's abort path: its latch, which an unwinding attempt trips, and its sink, which reports
    /// an unwind no tip hold covers (CH3a D71).
    abort: AbortPath,
    /// The StateDigest log of the attempts, if any (CH3 §2.15).
    digest: Option<Box<dyn DigestSink>>,
    /// The fault behind the last disconnect's `Failed`, its log's failed application: one nobody
    /// reported (CH7 D103) or a refused write's, its store's (D102)
    /// ([`BlockConnector::take_undo_fault`]).
    undo_fault: Option<Fatal>,
    template_gov: TemplateGovernanceSlot,
    caches: Arc<ScriptCaches>,
    queue: Arc<CheckQueue>,
}

/// What [`CoreConnector::new`] takes besides the hooks.
pub struct ConnectorParts<E: KvEngine + 'static, F: FlatFs> {
    pub coins: ChainstateCell<E>,
    pub files: Arc<GuardedFiles<F>>,
    /// CS6's queue, built once from `-par` (`CheckQueue::serial()` for `-par=1`; CH3 §2.9).
    pub queue: Arc<CheckQueue>,
    /// The process's one `ScriptCaches`, shared with the mempool (CH3 D10).
    pub caches: Arc<ScriptCaches>,
    pub helper: Box<dyn ChainHelper>,
    /// V's abort path (CH3 §2.1.1).
    pub abort: AbortPath,
    /// `-assumevalid`; `None` for 0.
    pub assume_valid: Option<BlockHash>,
    /// Records each attempt (CH3 §2.15, O8 §8.1); `None` records nothing.
    pub digest: Option<Box<dyn DigestSink>>,
    /// `-consensusxcheck` ([`SerialCore::set_xcheck`]): the node's flag, via `CoinsSetup::xcheck`
    /// (O9b S1); on in the L2 replay and `NodeSut` (CH3a D189).
    pub xcheck: bool,
}

impl<E: KvEngine + 'static, F: FlatFs, H: EvoHooks> CoreConnector<E, F, H> {
    /// # Errors
    ///
    /// [`Fatal`] for parameters the core cannot use.
    pub fn new(
        params: &ChainSetup,
        parts: ConnectorParts<E, F>,
        hooks: H,
        facade: Arc<H::Facade>,
    ) -> Result<Self, Fatal> {
        let abort = parts.abort.clone();
        let mut core = SerialCore::new(
            params,
            parts.caches.clone(),
            parts.queue.clone(),
            parts.helper,
            parts.abort,
            parts.assume_valid,
        )?;
        core.set_xcheck(parts.xcheck);
        Ok(CoreConnector {
            coins: parts.coins,
            files: parts.files,
            hooks,
            facade,
            core,
            abort,
            digest: parts.digest,
            undo_fault: None,
            template_gov: TemplateGovernanceSlot::default(),
            caches: parts.caches,
            queue: parts.queue,
        })
    }

    /// Uses `slot` as this connector's template-governance capability owner.
    pub fn with_template_governance(mut self, slot: TemplateGovernanceSlot) -> Self {
        self.template_gov = slot;
        self
    }

    /// Arms a planted bug on the core ([`SerialCore::plant`]).
    #[cfg(feature = "planted-bugs")]
    pub fn plant(&mut self, bug: Option<crate::Planted>) {
        self.core.plant(bug);
    }

    /// The last block's streamed `CBlockUndo` (tests compare it with CS5a's encoder).
    #[cfg(test)]
    pub(crate) fn last_undo(&self) -> &[u8] {
        self.core.last_undo()
    }

    /// The last block's script work: how many transactions built their signature-hash data, and
    /// how many inputs had their spent script copied.
    #[cfg(test)]
    pub(crate) fn last_script_work(&self) -> (usize, usize) {
        self.core.last_script_work()
    }
}

/// The attempt's outcome once `finish_attempt` has applied its log (CH3a D75): an outcome
/// already reported keeps its kind, so V still emits the `BlockChecked` of a system error
/// (v:3431-3432), and the apply failure is logged; after `Connected` or `Invalid` the apply
/// failure is the outcome.
pub(super) fn finished_outcome(
    out: Result<ConnectOutcome, Fatal>,
    finished: Result<(), Fatal>,
) -> Result<ConnectOutcome, Fatal> {
    match (out, finished) {
        (out, Ok(())) => out,
        (out @ (Ok(ConnectOutcome::SystemError(_)) | Err(_)), Err(f)) => {
            tracing::error!("finish_attempt: {}", f.0);
            out
        }
        (Ok(_), Err(f)) => Err(f),
    }
}

// Core: evo/specialtxman.cpp:1086-1090 at v24.0.0
/// `UndoSpecialTxsInBlock`'s catch: it restores the scheme the undo was `entered` with and logs
/// it, then the exception's `what` (CH3a D191).
fn log_undo_catch(entered: BlsCtx, what: &str) {
    tracing::info!(
        "CSpecialTxProcessor::UndoSpecialTxsInBlock -- bls_legacy_scheme={}",
        u8::from(entered == BlsCtx::LEGACY)
    );
    tracing::error!("CSpecialTxProcessor::UndoSpecialTxsInBlock -- FAILURE! {what}");
}

/// O8 §8.3 as O8's patch has it (CH3a D137): a failed record fails the recording, never the
/// attempt. The patch records inside the `noexcept` `AttemptScope::Guard`, where a failure
/// reaches `Fail` (through `AttemptScope::Failed`, or from `WriteLine`): an `AbortNode` that
/// starts the shutdown. The patched `ConnectBlock` and `DisconnectBlock` return their own
/// outcome after it ("a recorder failure from here on only fails the recording"). So the
/// failure is reported through V's abort path, which trips the node latch, and the attempt's
/// outcome goes on unchanged: its commit, `InvalidBlockFound` or flush runs, and V stops on the
/// latch after it. The report follows the `Fatal`'s own policy: a store fault that tripped the
/// latch was reported there (BL-683).
fn report_failed_record(core: &SerialCore, recorded: Result<(), Fatal>) {
    if let Err(f) = recorded {
        core.abort.abort_fatal(&f);
    }
}

/// The connect attempt's record (O8 §8.1), once its outcome is decided and before the commit:
/// O8's patch writes its `C` or `R` as `ConnectBlock` returns, before `ConnectTip` flushes the
/// view (`validation.cpp:3446-3448`).
#[expect(clippy::too_many_arguments, reason = "the attempt's parts, as ConnectAttempt holds them")]
fn record_connect(
    digest: &mut Option<Box<dyn DigestSink>>,
    core: &SerialCore,
    cx: &ConnectCx<'_>,
    block: &Block,
    at: &BlockAt,
    just_check: bool,
    active: bool,
    out: &Result<ConnectOutcome, Fatal>,
    evo: Option<&Result<EvoDigest, Fatal>>,
    finish: &FinishReport,
) {
    let Some(sink) = digest else {
        return;
    };
    // A `C`: its undo is the one this connect streamed (genesis's returns before, `v:2534-2540`),
    // and on the active coins the coinstats index adds its subsidy.
    let connected = !just_check && matches!(out, Ok(ConnectOutcome::Connected));
    let undo = (connected && at.prev.is_some()).then(|| core.last_undo());
    let subsidy = (connected && active).then(|| core.subsidy_of(cx, block, at)).transpose();
    let recorded = subsidy.and_then(|subsidy| {
        let attempt = ConnectAttempt {
            block,
            at,
            just_check,
            active,
            outcome: out,
            undo,
            subsidy,
            script_checks: core.last_script_checks(),
            // H11's value reaches a `C` only: after a finish failure the record is the failed
            // attempt's `R`, and the value is dropped unwritten (CH7a-5b X1).
            evo: evo.filter(|_| connected),
            finish,
        };
        sink.record(cx, &DigestAttempt::Connect(attempt))
    });
    report_failed_record(core, recorded);
}

/// The disconnect attempt's record (O8 §8.1), before the commit, as the patch writes its `D` when
/// `DisconnectBlock` returns (`DisconnectTip` flushes after, `validation.cpp:3296-3298` at
/// v24.0.0). A clean disconnect of the active coins passes the coinstats index's rewind its undo
/// and subsidy.
fn record_disconnect(
    digest: &mut Option<Box<dyn DigestSink>>,
    core: &SerialCore,
    cx: &ConnectCx<'_>,
    block: &Block,
    at: &BlockAt,
    active: bool,
    out: &Result<DisconnectResult, Fatal>,
) {
    let Some(sink) = digest else {
        return;
    };
    let rewinds = active && matches!(out, Ok(DisconnectResult::Ok));
    let subsidy = rewinds.then(|| core.subsidy_of(cx, block, at)).transpose();
    let recorded = subsidy.and_then(|subsidy| {
        let attempt = DisconnectAttempt {
            block,
            at,
            outcome: out,
            rewind: subsidy.map(|subsidy| Rewind {
                undo: core.read_undo(),
                subsidy,
            }),
        };
        sink.record(cx, &DigestAttempt::Disconnect(attempt))
    });
    report_failed_record(core, recorded);
}

// Core: validation.cpp:4963-4978 at v24.0.0
/// `TestBlockValidity`'s pre-checks on the dummy, in Core's order, each failure with Core's
/// `LogError` line (CH3 §2.14 step 3): the first rejection, if any.
fn pre_checks(
    checks: &dyn ProposalChecks,
    block: &Block,
    prev: BlockId,
    check_pow: bool,
    check_merkle: bool,
) -> Result<Option<BlockValidationError>, Fatal> {
    // NOTE: CheckBlockHeader is called by CheckBlock
    if let Err(err) = checks.contextual_check_block_header(block, prev)? {
        tracing::error!("TestBlockValidity: Consensus::ContextualCheckBlockHeader: {err}");
        return Ok(Some(err));
    }
    if let Err(err) = checks.check_block(block, check_pow, check_merkle) {
        tracing::error!("TestBlockValidity: Consensus::CheckBlock: {err}");
        return Ok(Some(err));
    }
    if let Err(err) = checks.contextual_check_block(block, prev) {
        tracing::error!("TestBlockValidity: Consensus::ContextualCheckBlock: {err}");
        return Ok(Some(err));
    }
    Ok(None)
}

/// The active cell's guard: the V-only leaf (D50) is never contended, so a held or poisoned
/// mutex is a wiring error.
pub(crate) fn lock<E: KvEngine>(cell: &Mutex<CoinsCache<E>>) -> Result<CoinsGuard<'_, E>, Fatal> {
    let guard = cell.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => Fatal::new("the coins cell is held outside V's leaf rule"),
        TryLockError::Poisoned(_) => Fatal::new("the coins cell is poisoned"),
    })?;
    Ok(CoinsGuard {
        guard,
        _order: crate::chain::mempool_turn::LockOrderGuard::enter(
            crate::chain::mempool_turn::LockRank::Coins,
        ),
    })
}

pub(crate) struct CoinsGuard<'a, E: KvEngine> {
    guard: std::sync::MutexGuard<'a, CoinsCache<E>>,
    _order: crate::chain::mempool_turn::LockOrderGuard,
}

impl<E: KvEngine> std::ops::Deref for CoinsGuard<'_, E> {
    type Target = CoinsCache<E>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<E: KvEngine> std::ops::DerefMut for CoinsGuard<'_, E> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<E: KvEngine + 'static, F: FlatFs, H: EvoHooks> BlockConnector for CoreConnector<E, F, H> {
    fn template_governance(&self) -> Option<&dyn TemplateGovernance> {
        self.template_gov.get()
    }
    // Core: validation.cpp:3423-3448 (ConnectTip's view, ConnectBlock, the flush and the evo
    // commit), as CH3 §3.2's bracket
    fn connect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        mut target: ViewTarget<'_>,
        block: &Block,
        checked: bool,
        id: BlockId,
        st: &mut BlockStatusWriter<'_>,
    ) -> Result<ConnectOutcome, Fatal> {
        let start = Instant::now();
        // What can fail before the attempt opens is resolved first; between `begin_attempt` and
        // `finish_attempt` every failure is a value (D33, CH3a D74).
        // Core: validation.cpp:2487 at v24.0.0
        let e =
            cx.reader.entry(id).ok_or_else(|| Fatal::assert("ConnectBlock: an unindexed block"))?;
        let best = BlockRef {
            id,
            hash: e.hash,
            height: e.height,
        };
        if let ViewTarget::Scratch(view) = &mut target
            && !view.split().0.is::<E>()
        {
            return Err(Fatal::new("a scratch view over another engine"));
        }
        let active = matches!(target, ViewTarget::Active);
        let facade = Arc::clone(&self.facade);
        let mut att =
            self.hooks.begin_attempt(&facade, v, cx, AttemptId::next(), cx.origin, &target)?;
        // CH3a D71: ABC's `ConnectTip` is the only active caller, inside its tip hold, which
        // reports an unwind; VerifyDB's scratch connect has no hold, so the attempt reports it.
        let unwind = AttemptUnwind::armed(&self.abort, active);
        let (scratch, mut evo) = target.split();
        // The Active cell after L3 (CH3 §5.2: L-cell is never held while taking it), held until
        // the overlay drops.
        let mut held = None;
        let mut ov = match scratch {
            Some(s) => s.overlay::<E>().ok_or_else(|| Fatal::new("a scratch view changed engine")),
            None => lock(&self.coins).map(|g| BlockOverlay::new(&mut **held.insert(g))),
        };
        // Whether `ConnectBlock` ran, so the attempt has a record (O8 §8.1).
        let mut ran = false;
        let mut caught = false;
        // H10 opens over a view only (Opus a3 r1 F4): a failed lock or scratch overlay never
        // begins the evo transaction, so there is none to roll back below.
        let out = match &mut ov {
            Ok(ov) => self.hooks.begin_tx(&mut att, &mut evo).and_then(|()| {
                let mut steps = HookSteps::<H> {
                    hooks: &mut self.hooks,
                    att: &mut att,
                    evo: &mut evo,
                    updates: H::ListUpdates::default(),
                    held: None,
                    caught: None,
                    memo: None,
                };
                ran = true;
                // BL-440: a refusal on VerifyDB's scratch view is kept, unreported, for VerifyDB
                // (DEC-993, CH5-1b).
                self.core.set_verify(!active);
                let out =
                    self.core.connect(&mut steps, cx, ov, &self.files, block, checked, id, st);
                self.core.set_verify(false);
                caught = steps.caught.is_some();
                out
            }),
            Err(f) => Err(f.clone()),
        };
        let at = BlockAt {
            hash: e.hash,
            height: e.height,
            prev: e.prev,
            id: Some(id),
        };
        // Hook H11 inside the attempt (CH3 §5.4, CH7a-5b X1): once the body connected and before
        // `finish_attempt`, on either target, for complete hooks writing a record. Its value goes
        // to the record only, never into the block's outcome; a failure fails the record (X3).
        let evo_fields =
            (H::COMPLETE && self.digest.is_some() && matches!(out, Ok(ConnectOutcome::Connected)))
                .then(|| self.hooks.digest_fields(&mut att, &mut evo, &at));
        // BL-787: a read that failed in startup's walk outside every hook's `try` is Core's throw
        // to init's catch, which skips every line until then (CH5 D23).
        let threw = !active && matches!(&ov, Ok(ov) if ov.tip().db().threw_here());
        // `ConnectBlock`'s guard runs no destructor after one of Core's asserts or a coins read
        // fault, which end Core's process; a throw unwinds through it (CH3b D231, OD-CP-184).
        if !scheme_guard_logs(out.as_ref().err(), threw) {
            self.hooks.mark_unlogged(&mut att);
        }
        // D33: the log is applied on every outcome, before V acts on it and before the commit.
        // The report goes to the record (PLAN-LK1b §5.3 item 7).
        let report = self.hooks.finish_attempt_reported(att);
        let finished = report.result.clone();
        // D35: the attempt's removed view ends with it.
        self.core.end_attempt();
        let out = match finished {
            // BL-787: the read H4's `try`, or one nested in it, caught tripped the latch, which
            // refuses the log. Core's throw came before the hook's later writes, and VerifyDB's
            // transaction drops the rest, so the block's verdict stands (CH5 D23).
            Err(f) if caught || (threw && out.is_err()) => {
                tracing::debug!("finish_attempt: {}", f.0);
                out
            }
            finished => finished_outcome(out, finished),
        };
        if ran && self.digest.is_some() {
            let evo_fields = evo_fields.as_ref();
            record_connect(
                &mut self.digest,
                &self.core,
                cx,
                block,
                &at,
                false,
                active,
                &out,
                evo_fields,
                &report,
            );
        }
        let out = match (out, ov) {
            (Ok(ConnectOutcome::Connected), Ok(ov)) => {
                // `ConnectTip`'s own lines: VerifyDB's `ConnectBlock` has none.
                let flush = active.then(|| bench_log::CONNECT_TOTAL.done(start));
                let committed = ov.commit(best).map_err(coins_failed);
                match committed.and_then(|()| self.hooks.commit_tx(&mut evo)) {
                    Ok(()) => {
                        if let Some(flush) = flush {
                            bench_log::FLUSH.done(flush);
                        }
                        Ok(ConnectOutcome::Connected)
                    }
                    Err(f) => {
                        self.hooks.rollback_tx(&mut evo);
                        Err(f)
                    }
                }
            }
            // `begin_tx` ran, and failed or the block did not connect (D75).
            (out, Ok(_)) => {
                self.hooks.rollback_tx(&mut evo);
                out
            }
            (out, Err(_)) => out,
        };
        // D71: armed through the commit (Opus a3 r1 F3).
        unwind.disarm();
        out
    }

    // Core: validation.cpp:3287-3299 at v24.0.0 (DisconnectTip's view, DisconnectBlock, the flush
    // and the evo commit), as CH3 §3.2's bracket; with a scratch target, VerifyDB's DisconnectBlock
    // into its own view (:5125 at v24.0.0)
    fn disconnect_block(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        mut target: ViewTarget<'_>,
        block: &Block,
        id: BlockId,
    ) -> Result<DisconnectResult, Fatal> {
        let start = Instant::now();
        self.undo_fault = None;
        // As for a connect, what can fail before the attempt opens is resolved first (D74).
        let e =
            cx.reader.entry(id).ok_or_else(|| Fatal::new("DisconnectBlock: an unindexed block"))?;
        let prev = e.prev.ok_or_else(|| Fatal::new("DisconnectBlock: genesis"))?;
        let parent = cx
            .reader
            .entry(prev)
            .ok_or_else(|| Fatal::new("DisconnectBlock: an unindexed parent"))?;
        let best = BlockRef {
            id: prev,
            hash: parent.hash,
            height: parent.height,
        };
        if let ViewTarget::Scratch(view) = &mut target
            && !view.split().0.is::<E>()
        {
            return Err(Fatal::new("a scratch view over another engine"));
        }
        let tip = matches!(target, ViewTarget::Active);
        let facade = Arc::clone(&self.facade);
        let mut att =
            self.hooks.begin_attempt(&facade, v, cx, AttemptId::next(), cx.origin, &target)?;
        // CH3a D192, CH5 D1: the scheme guard is the caller's, `DisconnectTip`'s or VerifyDB's.
        self.hooks.mark_disconnect(&mut att);
        // CH3a D71: ABC's `DisconnectTip` is the only active caller, inside its tip hold;
        // VerifyDB's scratch disconnect has no hold, so the attempt reports an unwind.
        let unwind = AttemptUnwind::armed(&self.abort, tip);
        let (scratch, mut evo) = target.split();
        let mut held = None;
        let mut ov = match scratch {
            Some(s) => s.overlay::<E>().ok_or_else(|| Fatal::new("a scratch view changed engine")),
            None => lock(&self.coins).map(|g| BlockOverlay::new(&mut **held.insert(g))),
        };
        // Whether `DisconnectBlock` ran, so the attempt has a record (O8 §8.1).
        let mut ran = false;
        let mut after_undo = None;
        let mut caught = None;
        let out = match &mut ov {
            Ok(ov) => self.hooks.begin_tx(&mut att, &mut evo).and_then(|()| {
                let mut steps = HookSteps::<H> {
                    hooks: &mut self.hooks,
                    att: &mut att,
                    evo: &mut evo,
                    updates: H::ListUpdates::default(),
                    held: None,
                    caught: None,
                    memo: None,
                };
                ran = true;
                let out = self.core.disconnect(&mut steps, cx, ov, &self.files, block, id, tip);
                after_undo = steps.held;
                caught = steps.caught;
                out
            }),
            Err(f) => Err(f.clone()),
        };
        // BL-787: H9's `try` caught a read that failed in startup's walk; its `false` made
        // `DisconnectBlock` hold `:2322` at v24.0.0 (CH5 D23).
        let entered = undo_entry_scheme(cx.params, e.height, tip);
        if let Some(what) = &caught {
            log_undo_catch(entered, what);
            self.hooks.undo_caught(entered);
        }
        // D33: the log is applied on every outcome, before V acts on it and before the commit.
        let open = self.abort.latch().tripped_now().is_none();
        let finished = self.hooks.finish_attempt(att);
        self.core.end_attempt();
        // BL-787: a read that failed in startup's walk is Core's throw through VerifyDB's guard,
        // which skips every line until init's catch but the guard's revert.
        let threw = !tip && matches!(&ov, Ok(ov) if ov.tip().db().threw_here());
        let out = match (out, finished) {
            // CH3a D191: H9's writes are made, so `DisconnectBlock`'s line after them is logged.
            (out, Ok(())) => {
                if let Some(line) = after_undo {
                    tracing::error!("{line}");
                }
                out
            }
            // A write the latch refused after one of Core's asserts carries the assert, reported.
            // Core's flush is sequential, so its assert ended the process before the undo wrote:
            // nothing after it logs, neither the catch's lines nor a caller's, and nothing is kept
            // for a caller, whether or not the latch had tripped before the attempt ended (CH3b
            // D231; BL-775 Sol r1).
            (out, Err(apply)) if apply.is_reported_assert() => {
                if let Err(f) = &out {
                    tracing::debug!("DisconnectBlock: {}", f.0);
                }
                Err(apply)
            }
            // BL-787: the read H9's `try` caught tripped the latch, which refuses the log. Core's
            // throw came before the undo's later writes, and VerifyDB's transaction drops the
            // rest: the catch has logged, and `DisconnectBlock`'s `false` stands with its line
            // (CH5 D23).
            (out, Err(apply)) if caught.is_some() => {
                tracing::debug!("finish_attempt: {}", apply.0);
                if let Some(line) = after_undo {
                    tracing::error!("{line}");
                }
                out
            }
            // A latch tripped before the attempt ended (`open`, read before `finish_attempt`) has
            // its tripper's report (L-3): the disconnect's own failure stands.
            (Err(f), Err(apply)) if !open => {
                debug_assert!(after_undo.is_none(), "a held line is a `Failed`, not an error");
                if threw {
                    tracing::debug!("finish_attempt: {}", apply.0);
                } else {
                    tracing::error!("finish_attempt: {}", apply.0);
                }
                Err(f)
            }
            // The log is the evo undo's writes, which Core makes inside `UndoSpecialTxsInBlock`:
            // a failed one is logged in its catch (v24.0.0 `specialtxman.cpp:1086-1090`) and fails
            // the disconnect (`validation.cpp:2321-2323`), whose callers log their lines (`:3293`,
            // `:5127`). The disconnect keeps the failure for its caller
            // ([`BlockConnector::take_undo_fault`]). The undo's own failed write is a fault its
            // store only logged, which the caller reports once (OD-CP-18, OD-CP-30, CH7 D103). A
            // write the latch refused carries the failure its store reported, and no caller adds a
            // report (OD-CP-29, CH7 D102, BL-775). Core's write precedes the rest of the quorum
            // undo and the coins, so a later failure, after a write that failed or that the latch
            // refused, is Core's unreached line (BL-629, BL-772), as is a line `DisconnectBlock`
            // held after H9: v:2322's `false` path and v:2361 at v24.0.0 (CH3a D191).
            (out, Err(apply)) => {
                if let Err(f) = &out {
                    tracing::debug!("DisconnectBlock: {}", f.0);
                }
                log_undo_catch(entered, &apply.0);
                self.hooks.undo_caught(entered);
                tracing::error!("{UNDO_SPECIAL_FAILED}");
                self.undo_fault = Some(apply.latched_unreported());
                Ok(DisconnectResult::Failed)
            }
        };
        if ran && self.digest.is_some() {
            let at = BlockAt {
                hash: e.hash,
                height: e.height,
                prev: e.prev,
                id: Some(id),
            };
            record_disconnect(&mut self.digest, &self.core, cx, block, &at, tip, &out);
        }
        if matches!(out, Ok(DisconnectResult::Ok | DisconnectResult::Unclean)) {
            tracing::trace!(target: "stats", timing = millis(start), "DisconnectBlock_ms");
        }
        // The commit follows the target and its caller (D36, CH3a D106): DisconnectTip flushes its
        // view only after `DISCONNECT_OK` (v:3281-3287), while VerifyDB's view keeps an unclean
        // disconnect and goes on (v:5113-5122).
        let commit = match out {
            Ok(DisconnectResult::Ok) => true,
            Ok(DisconnectResult::Unclean) => !tip,
            Ok(DisconnectResult::Failed) | Err(_) => false,
        };
        let mut committed_coins = false;
        let out = match (out, ov) {
            (Ok(result), Ok(ov)) if commit => {
                let committed = ov.commit(best).map_err(coins_failed);
                committed_coins = committed.is_ok();
                match committed.and_then(|()| self.hooks.commit_tx(&mut evo)) {
                    Ok(()) => Ok(result),
                    Err(f) => {
                        self.hooks.rollback_tx(&mut evo);
                        Err(f)
                    }
                }
            }
            (out, Ok(_)) => {
                self.hooks.rollback_tx(&mut evo);
                out
            }
            (out, Err(_)) => out,
        };
        // CH2 §2.4.3 item 4: a prefetched coin must not outlive the coins' disconnect. Only the
        // active coins have a prefetch map; a scratch view has none. After the match, whose
        // overlay borrows `held` until it drops.
        if committed_coins && let Some(active) = held.as_mut() {
            active.clear_prefetch();
        }
        // D71: armed through the commit.
        unwind.disarm();
        out
    }

    fn test_block_validity(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
    ) -> Result<ConnectOutcome, Fatal> {
        self.test_block_validity_memo(cx, v, checks, block, prev, check_pow, check_merkle, None)
    }

    // Core: validation.cpp:4923-4974 TestBlockValidity, as CH3 §2.14 and §3.2's bracket
    fn test_block_validity_memo(
        &mut self,
        cx: &ConnectCx<'_>,
        v: &mut VContext,
        checks: &dyn ProposalChecks,
        block: &Block,
        prev: BlockId,
        check_pow: bool,
        check_merkle: bool,
        memo: Option<&DmlMemo>,
    ) -> Result<ConnectOutcome, Fatal> {
        // What can fail before the attempt opens is resolved first.
        // Core: validation.cpp:4945 at v24.0.0
        let p = cx
            .reader
            .entry(prev)
            .ok_or_else(|| Fatal::assert("TestBlockValidity: an unindexed parent"))?;
        // v:4954-4958 at v24.0.0: the dummy index, never inserted. The attempt reads
        // it through its own reader and deployments, built here once (MN0-2b-1, OD-CP-33).
        // Core: validation.cpp:4945 at v24.0.0
        let dummy = DummyIndex::new(cx, block, prev)
            .ok_or_else(|| Fatal::assert("TestBlockValidity: an unindexed parent"))?;
        let at = dummy.at();
        let cx = &dummy.cx(cx);
        // The EV attempt covers the whole call (CH3 §2.14, CH3a D122); its target is the active
        // coins and evo state, whose overlay is dropped and whose evo transaction rolls back.
        let mut target = ViewTarget::Active;
        let facade = Arc::clone(&self.facade);
        let mut att =
            self.hooks.begin_attempt(&facade, v, cx, AttemptId::next(), cx.origin, &target)?;
        // CH3a D71: no tip hold covers a proposal, so the attempt reports an unwind.
        let unwind = AttemptUnwind::armed(&self.abort, false);
        let (_, mut evo) = target.split();
        // Whether `begin_tx` ran (so `rollback_tx` must), and whether `ConnectBlock` did (so
        // the helper's attempt scope opened, CH3a D125).
        let (mut began, mut connected) = (false, false);
        // The Active cell after L3 (CH3 §5.2), held until the attempt ends.
        let mut held = None;
        let out = (|| {
            // v:4942: `CCoinsViewCache viewNew(&CoinsTip())`, dropped.
            let mut ov = BlockOverlay::new(&mut **held.insert(lock(&self.coins)?));
            // V answered a block whose parent is not its tip before this (CH3a D123).
            // Core: validation.cpp:4945 at v24.0.0
            if ov.best_block() != Some(p.hash) || block.header().prev_hash() != p.hash {
                return Err(Fatal::assert("TestBlockValidity: the parent is not the tip"));
            }
            // v:4937-4940: V's ChainLock state, not the helper: Core asks `chainlocks` itself,
            // so the check records nothing (D16), and its class is INVALID_PREV, not
            // ConnectBlock's CHAINLOCK (v:2518).
            if cx.chainlocks.has_conflicting_chainlock(at.height, &at.hash)? {
                tracing::info!("ERROR: TestBlockValidity: conflicting with chainlock");
                return Ok(ConnectOutcome::Invalid(BlockValidationError::new(
                    BlockValidationResult::InvalidPrev,
                    "bad-chainlock",
                )));
            }
            // v:4950: the evo transaction, rolled back (H10).
            began = true;
            self.hooks.begin_tx(&mut att, &mut evo)?;
            if let Some(err) = pre_checks(checks, block, prev, check_pow, check_merkle)? {
                return Ok(ConnectOutcome::Invalid(err));
            }
            // v:4968: `fChecked` is set only by a `CheckBlock` that passed with both checks on
            // (v:4424-4425), so ConnectBlock's skips it then (CH3a D118).
            let checked = check_pow && check_merkle;
            connected = true;
            let mut steps = HookSteps::<H> {
                hooks: &mut self.hooks,
                att: &mut att,
                evo: &mut evo,
                updates: H::ListUpdates::default(),
                held: None,
                caught: None,
                memo,
            };
            self.core.connect_at(
                &mut steps,
                cx,
                &mut ov,
                &self.files,
                block,
                checked,
                &at,
                Finish::JustCheck,
            )
        })();
        // C-2: a question about the dummy's child is Core's assert, whatever the attempt said.
        let out = match dummy.take_fault() {
            Some(f) => Err(f),
            None => out,
        };
        let refused = self.core.take_refused();
        // D33: the log is applied on every outcome; nothing is committed. The report goes to the
        // record (PLAN-LK1b §5.3 item 7).
        let report = self.hooks.finish_attempt_reported(att);
        let finished = report.result.clone();
        if connected {
            self.core.end_attempt();
        }
        // D75 keeps a reported system error over a failed apply; a proposal's readiness refusal
        // is unreported (CH3a D121), so after one the failed apply is the outcome, D4's AbortNode,
        // as after a verdict.
        let out = match (out, finished) {
            (Ok(ConnectOutcome::SystemError(_)), Err(f)) if refused => Err(f),
            (out, finished) => finished_outcome(out, finished),
        };
        // O8 §4.3: a proposal's `R`, only for a `ConnectBlock` that ran (CH3a D125).
        if connected {
            record_connect(
                &mut self.digest,
                &self.core,
                cx,
                block,
                &at,
                true,
                true,
                &out,
                None,
                &report,
            );
        }
        if began {
            self.hooks.rollback_tx(&mut evo);
        }
        // D71: armed through the rollback.
        unwind.disarm();
        out
    }

    fn published_bls(&self) -> Option<BlsCtx> {
        self.hooks.published_bls()
    }

    fn evo_reads(&self) -> &dyn EvoReads {
        self.hooks.evo_reads()
    }

    // Core: v24.0.0 node/miner.cpp:225-226 (`m_chainstate.CoinsTip()` read by
    // BuildNewListFromBlock)
    fn with_tip_coins(&self, f: &mut TipCoinsCall<'_>) -> Result<Option<()>, Fatal> {
        let mut guard = lock(&self.coins)?;
        let overlay = BlockOverlay::new(&mut guard);
        f(&overlay);
        Ok(Some(()))
    }

    fn with_atmp_coins(
        &mut self,
        f: &mut crate::chain::seams::AtmpCoinsCall<'_>,
    ) -> Result<Option<()>, Fatal> {
        let mut guard = lock(&self.coins)?;
        f(&mut *guard).map(|()| Some(()))
    }

    fn script_caches(&self) -> Option<Arc<ScriptCaches>> {
        Some(self.caches.clone())
    }

    fn script_queue(&self) -> Option<Arc<CheckQueue>> {
        Some(self.queue.clone())
    }

    fn ehf_rows(&self) -> Option<Arc<dyn EhfRows>> {
        self.hooks.ehf_rows()
    }

    fn verify_scratch(
        &mut self,
        parent: ScratchParent,
    ) -> Result<Option<Box<dyn ScratchView>>, Fatal> {
        let view = VerifyScratch::new(&self.coins, parent, self.hooks.scratch_layer())?;
        Ok(Some(Box::new(view)))
    }

    fn take_scratch_refusal(&mut self) -> Option<String> {
        self.core.take_verify_refusal()
    }

    fn discard_lists(&mut self, blocks: &[BlockHash]) {
        self.hooks.discard_lists(blocks);
    }

    #[cfg(test)]
    fn cached_lists(&self) -> Option<&dash_dml::store::LruListCache> {
        self.hooks.cached_lists()
    }

    fn take_undo_fault(&mut self) -> Option<Fatal> {
        self.undo_fault.take()
    }

    fn open_scheme_guard(&mut self, holder: SchemeGuardHolder) {
        self.hooks.open_scheme_guard(holder);
    }

    fn commit_scheme_guard(&mut self) {
        self.hooks.commit_scheme_guard();
    }

    fn exit_scheme_guard(&mut self, log: bool) {
        self.hooks.exit_scheme_guard(log);
    }
}

impl<E: KvEngine> crate::chain::seams::AtmpCoins for CoinsCache<E> {
    fn fetch(
        &mut self,
        outpoint: &dash_primitives::OutPoint,
    ) -> Result<Option<dash_consensus::coins::Coin>, Fatal> {
        self.fetch(&crate::coins::OutPointKey::new(outpoint))
            .map(|coin| coin.map(|coin| coin.to_coin()))
            .map_err(super::serial::read_failed)
    }

    fn have_in_cache(&self, outpoint: &dash_primitives::OutPoint) -> bool {
        self.have_in_cache(&crate::coins::OutPointKey::new(outpoint))
    }

    fn uncache(&mut self, outpoint: &dash_primitives::OutPoint) {
        self.uncache(&crate::coins::OutPointKey::new(outpoint));
    }

    fn best_block(&self) -> Option<BlockHash> {
        self.best_block().map(|block| block.hash)
    }
}

/// [`AttemptUnwind`]'s trip and report: an EV attempt that unwound.
pub(crate) const UNWOUND: &str = "an EV attempt unwound before its commit or rollback returned";

/// Who reports an unwinding attempt (CH3a D71).
enum Unwound {
    /// The tip hold's drop (`Hold`, dash-chain): the tip path.
    TipHold,
    /// The attempt: no tip hold covers it (TestBlockValidity, VerifyDB's scratch attempts).
    Itself(AbortPath),
}

/// CH3a D71: armed from `begin_attempt` until the bracket closes (`finish_attempt`, `end_attempt`,
/// then the commit or rollback, if any); dropped armed (an unwind), it trips the node latch before
/// an open attempt drops, so nothing of the attempt is flushed: an unwind in the commit can leave
/// the active coins at the block and evo at its parent in memory, and the latch refuses every
/// chainstate write and block-file mutation after it. It trips at [`UNWIND_SITE`]. On the tip
/// path the unwinding tip hold reports; with no tip hold the guard reports [`UNWOUND`] itself,
/// with Core's default user message, if its trip won (BL-601). Either way V's own report then
/// finds the latch tripped, and a failure latched first keeps its own one report.
struct AttemptUnwind(Option<(GlobalFailStop, Unwound)>);

impl AttemptUnwind {
    /// Armed over `abort`'s latch; `tip_hold` says whether a tip hold covers the attempt.
    fn armed(abort: &AbortPath, tip_hold: bool) -> AttemptUnwind {
        let who = if tip_hold {
            Unwound::TipHold
        } else {
            Unwound::Itself(abort.clone())
        };
        AttemptUnwind(Some((abort.latch().clone(), who)))
    }

    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for AttemptUnwind {
    fn drop(&mut self) {
        if let Some((latch, who)) = self.0.take() {
            let won = latch.trip(Failure {
                kind: ErrorKind::Other,
                site: UNWIND_SITE,
                message: UNWOUND.to_owned(),
            });
            if won && let Unwound::Itself(path) = &who {
                path.report_tripped(UNWOUND, None);
            }
        }
    }
}

/// The serial core's evo side over an open attempt: each step is its hook (CH3 §3.1).
struct HookSteps<'a, 'v, 't, H: EvoHooks + 'v> {
    hooks: &'a mut H,
    att: &'a mut H::Attempt<'v>,
    evo: &'a mut EvoTarget<'t>,
    /// What H4 left for H7.
    updates: H::ListUpdates,
    /// `DisconnectBlock`'s line after H9, held until the attempt's log is applied (CH3a D191).
    held: Option<&'static str>,
    /// The read that failed in startup's walk which H4's or H9's `try` caught, or a `try` nested
    /// in H4's ([`HookTry`], BL-787, CH5 D23).
    caught: Option<String>,
    /// `TestBlockValidity`'s template list build, which H4 may use for its own (A1 §2.13).
    memo: Option<&'a DmlMemo>,
}

impl<'v, H: EvoHooks + 'v> AttemptSteps for HookSteps<'_, 'v, '_, H> {
    fn complete(&self) -> bool {
        H::COMPLETE
    }

    fn bls_ctx(&mut self, params: &ChainSetup, at: &BlockAt) -> BlsCtx {
        self.hooks.bls_ctx(self.att, self.evo, params, at)
    }

    fn verify_best_block(&mut self, hash: &BlockHash) -> Result<bool, Fatal> {
        self.hooks.verify_best_block(self.att, self.evo, hash)
    }

    fn process_special_txs(
        &mut self,
        block: &Block,
        at: &BlockAt,
        rules: SpecialTxRules,
        view: &dyn CoinsView<Error = CoinsReadError>,
        subsidy: Amount,
        just_check: bool,
        check_cbtx_merkle_roots: bool,
        cl_best: &mut ClBest<'_>,
    ) -> Result<Result<(), SpecialTxFailure>, Fatal> {
        let scope = HookTry::open();
        let r = self.hooks.process_special_txs_memo(
            self.att,
            self.evo,
            block,
            at,
            rules,
            view,
            subsidy,
            just_check,
            check_cbtx_merkle_roots,
            cl_best,
            self.memo,
        );
        match scope.end() {
            // Core: evo/specialtxman.cpp:1053-1056 at v24.0.0, whatever the hook returned after
            // the read (BL-787).
            Some(Caught::Here(what)) => {
                tracing::info!("CSpecialTxProcessor::ProcessSpecialTxsInBlock -- FAILURE! {what}");
                self.caught = Some(what);
                let reason = "failed-procspectxsinblock";
                let err = BlockValidationError::new(BlockValidationResult::Consensus, reason);
                return Ok(Err(SpecialTxFailure::Invalid(err)));
            }
            // A nested catch's verdict, which the hook returns (`stm:1033-1036` at v24.0.0).
            Some(Caught::Inside(what)) => self.caught = Some(what),
            None => {}
        }
        Ok(r?.map(|updates| self.updates = updates))
    }

    fn shared_collateral_spends(
        &mut self,
        tx: &Tx,
        view: &dyn CoinsView<Error = CoinsReadError>,
    ) -> Result<Result<(), TxValidationError>, Fatal> {
        self.hooks.shared_collateral_spends(self.att, tx, view)
    }

    fn mn_payment_valid(
        &mut self,
        coinbase: &Tx,
        prev: Option<BlockId>,
        subsidy: Amount,
        fees: Amount,
        era: MnRewardEra,
        strict: bool,
    ) -> Result<bool, Fatal> {
        self.hooks.mn_payment_valid(self.att, self.evo, coinbase, prev, subsidy, fees, era, strict)
    }

    fn set_best_block(&mut self, hash: &BlockHash) -> Result<(), Fatal> {
        self.hooks.set_best_block(self.att, self.evo, hash)
    }

    fn commit_bls_scheme(&mut self) {
        self.hooks.commit_bls_scheme(self.att, self.evo);
    }

    fn remove_mineable_commitments(&mut self, block: &Block, at: &BlockAt) -> Result<(), Fatal> {
        self.hooks.remove_mineable_commitments(self.att, self.evo, block, at)
    }

    fn list_changed(&mut self, undo: bool) {
        self.hooks.list_changed(self.att, &self.updates, undo);
    }

    fn undo_special_txs(&mut self, block: &Block, at: &BlockAt) -> Result<bool, Fatal> {
        let scope = HookTry::open();
        let updates = self.hooks.undo_special_txs(self.att, self.evo, block, at);
        // Core: evo/specialtxman.cpp:1086-1090 at v24.0.0: the catch's lines are the connector's,
        // which knows the scheme the undo was entered with (BL-787).
        if let Some(what) = scope.caught() {
            self.caught = Some(what);
            return Ok(false);
        }
        Ok(updates?.map(|updates| self.updates = updates).is_some())
    }

    fn failed_after_undo(&mut self, line: &'static str) {
        self.held = Some(line);
    }

    fn undo_refusal(&mut self, at: &BlockAt) -> Result<Option<&'static str>, Fatal> {
        self.hooks.undo_refusal(self.att, at)
    }

    fn sink(&mut self) -> &mut dyn EffectSink {
        self.att.sink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::RecordingAbort;

    /// D71: only an attempt that unwinds trips the latch; on the tip path the trip reports
    /// nothing (the tip hold does).
    #[test]
    fn an_unwound_attempt_trips_the_latch() {
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingAbort::default());
        let abort = AbortPath::new(sink.clone(), latch.clone());
        AttemptUnwind::armed(&abort, true).disarm();
        AttemptUnwind::armed(&abort, false).disarm();
        assert!(latch.tripped().is_none());
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _armed = AttemptUnwind::armed(&abort, true);
            panic!("a hook panicked");
        }));
        assert!(unwound.is_err());
        let f = latch.tripped().expect("tripped");
        assert_eq!((f.site, f.message.as_str()), (UNWIND_SITE, UNWOUND));
        assert!(sink.reports().is_empty(), "the tip hold reports");
    }

    /// BL-601: with no tip hold the guard reports its own winning trip once, with Core's default
    /// user message; after a failure latched first it reports nothing, that failure's report
    /// standing.
    #[test]
    fn an_unwound_attempt_with_no_tip_hold_reports_its_winning_trip() {
        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingAbort::default());
        let abort = AbortPath::new(sink.clone(), latch.clone());
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _armed = AttemptUnwind::armed(&abort, false);
            panic!("a hook panicked");
        }));
        assert!(unwound.is_err());
        assert_eq!(
            latch.tripped().map(|f| (f.site, f.message.as_str())),
            Some((UNWIND_SITE, UNWOUND))
        );
        assert_eq!(sink.reports(), [(UNWOUND.to_owned(), None)]);

        let latch = GlobalFailStop::new();
        let sink = Arc::new(RecordingAbort::default());
        let abort = AbortPath::new(sink.clone(), latch.clone());
        let first = Failure {
            kind: ErrorKind::Other,
            site: crate::store::sites::BLOCK_FILES_WRITE_SITE,
            message: "Failed to write block".to_owned(),
        };
        assert!(latch.trip(first));
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _armed = AttemptUnwind::armed(&abort, false);
            panic!("a hook panicked");
        }));
        assert!(unwound.is_err());
        assert_eq!(latch.tripped().map(|f| f.message.as_str()), Some("Failed to write block"));
        assert!(sink.reports().is_empty(), "the lost trip reports nothing");
    }
}
