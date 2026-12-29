//! The effect channel's application (CH7 §3.8, D12): one applier per `EffectKind`, all required at
//! construction, applied in the attempt log's emission order on every outcome. The appliers whose
//! owners have not landed are stand-ins (Q5, DEC-581).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use dash_consensus::primitives::P2pCommitment;
use dash_dml::{MnList, MnListChange, MnListDiff};
use dash_evo::llmq::QuorumSnapshot;
use dash_evo::types::ProTxHash;
use dash_evo::{Effect, EffectKind};
use dash_num::Hash256;
use dash_params::LlmqType;
use dash_primitives::{BlockHash, QuorumHash};

use crate::chain::{Fatal, ValidationSignals};
use crate::connect::AttemptId;
use crate::llmq::facade::MembersFacade;
use crate::llmq::rows::RuntimeRows;

/// `StoreSnapshotForBlock` (`snap:320-329` at v24.0.0): a presumed effect (§3.8).
pub trait SnapshotApplier: Send {
    fn write(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal>;

    /// [`write`](Self::write) of an undo's log, whose failure the disconnect reports (OD-CP-18).
    /// An applier with no store writes as on a connect.
    fn write_on_undo(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal> {
        self.write(llmq_type, cycle_base, snapshot)
    }
}

/// `RemoveConflictingISLockByTx`'s removal (`v:2810-2830` at v24.0.0): LK1b's IS store.
pub trait IsLockApplier: Send {
    fn remove(&mut self, lock_hash: &Hash256) -> Result<(), Fatal>;
}

/// The mineable pool's erase (`bp:559-574`, `RemoveMineableCommitmentsForBlock`) and re-add
/// (`bp:551`, `AddMineableCommitment`), both at v24.0.2: CH7b's pool host (D14).
pub trait MineableApplier: Send {
    fn erase(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        commitment_hash: &[u8; 32],
    ) -> Result<(), Fatal>;

    fn reinsert(&mut self, commitment: &Arc<P2pCommitment>) -> Result<(), Fatal>;
}

/// `ResetPlatformBan` (`dmn:736-749` at v24.0.0): SP1's mncache meta store (BL-425).
pub trait PlatformBanApplier: Send {
    fn reset(&mut self, pro_tx_hash: &ProTxHash, height: i32) -> Result<(), Fatal>;
}

/// The MN-list signal of a VerifyDB attempt (A1 §2.10.1 row 6; `v:2379-2382`, `v:2929-2932` at
/// v24.0.0).
pub trait NotifyApplier: Send {
    fn notify(&mut self, at: &BlockHash, undo: bool) -> Result<(), Fatal>;
}

/// Proof that an attempt's whole log was applied (EV addendum §2.6): minted only by
/// [`EffectAppliers::apply_log`] for that attempt, so a release cannot follow a partial
/// application, or another attempt's.
#[derive(Debug)]
pub struct EffectsApplied {
    attempt: AttemptId,
}

impl EffectsApplied {
    /// The attempt whose log was applied.
    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// A proof for `attempt`, minted without applying its log: the release fault point of
    /// `NodeEvo` (PLAN-LK1b §6 S1f, r2c) hands it to the facade, which refuses it (D75).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn forged(attempt: AttemptId) -> EffectsApplied {
        EffectsApplied {
            attempt,
        }
    }
}

/// One applier per `EffectKind` (D12). A missing owner is a construction error, not a runtime
/// refusal.
pub struct EffectAppliers {
    pub snapshot: Box<dyn SnapshotApplier>,
    pub is_lock: Box<dyn IsLockApplier>,
    pub mineable: Box<dyn MineableApplier>,
    pub platform_ban: Box<dyn PlatformBanApplier>,
    pub notify: Box<dyn NotifyApplier>,
}

impl EffectAppliers {
    /// One effect, by its owner. Exhaustive: a new `Effect` variant does not compile here until it
    /// has an applier.
    ///
    /// # Errors
    ///
    /// The applier's fault: D5's store fault, `AbortNode` (§3.8).
    pub fn apply(&mut self, e: &Effect) -> Result<(), Fatal> {
        self.apply_as(e, false)
    }

    /// [`apply`](Self::apply), an undo's snapshot write through
    /// [`SnapshotApplier::write_on_undo`] when `undo`.
    fn apply_as(&mut self, e: &Effect, undo: bool) -> Result<(), Fatal> {
        match e {
            Effect::StoreQuorumSnapshot {
                llmq_type,
                cycle_base,
                snapshot,
            } if undo => self.snapshot.write_on_undo(*llmq_type, cycle_base, snapshot),
            Effect::StoreQuorumSnapshot {
                llmq_type,
                cycle_base,
                snapshot,
            } => self.snapshot.write(*llmq_type, cycle_base, snapshot),
            Effect::RemoveConflictingIsLock {
                lock_hash,
            } => self.is_lock.remove(lock_hash),
            Effect::EraseMineableCommitment {
                llmq_type,
                quorum_hash,
                commitment_hash,
            } => self.mineable.erase(*llmq_type, quorum_hash, commitment_hash),
            Effect::ReinsertMineableCommitment {
                commitment,
            } => self.mineable.reinsert(commitment),
            Effect::ResetPlatformBan {
                pro_tx_hash,
                height,
            } => self.platform_ban.reset(pro_tx_hash, *height),
            Effect::NotifyMnListChanged {
                at,
                undo,
            } => self.notify.notify(at, *undo),
        }
    }

    /// The attempt's log in emission order (D12), every outcome's.
    ///
    /// # Errors
    ///
    /// The first applier fault; the effects after it are not applied, and no [`EffectsApplied`]
    /// is minted, so the attempt is not released (§3.8).
    pub fn apply_log(
        &mut self,
        attempt: AttemptId,
        log: &[Effect],
    ) -> Result<EffectsApplied, Fatal> {
        self.apply_log_as(attempt, log, false).map_err(|(_, _, f)| f)
    }

    /// [`apply_log`](Self::apply_log), naming the index and the kind of the effect whose applier
    /// failed: the index is how many effects applied before it (PLAN-LK1b §5.3 item 7). With
    /// `undo` it applies an undo's attempt (H9's): a failed snapshot write is the disconnect's to
    /// report, not the store's (OD-CP-18).
    pub(crate) fn apply_log_as(
        &mut self,
        attempt: AttemptId,
        log: &[Effect],
        undo: bool,
    ) -> Result<EffectsApplied, (usize, EffectKind, Fatal)> {
        for (k, e) in log.iter().enumerate() {
            self.apply_as(e, undo).map_err(|f| (k, e.kind(), f))?;
        }
        Ok(EffectsApplied {
            attempt,
        })
    }
}

/// The production snapshot applier (§6.2, DEC-581): `StoreSnapshotForBlock` through the runtime
/// rows (EV addendum §2.6, route D): the row as a Buffered single-row batch and its cache insert
/// in one section, then the presumed-effect ledger, so the next B1 syncs the WAL first (CH2 §4.1).
/// A failed write stops the node with one report, which the node's row store makes as the write
/// fails (`write_failed`), so V does not report the `Fatal` again.
/// An undo's own failed write trips the latch and is only logged
/// (`write_on_undo_failed`): it fails the disconnect, as
/// Core's raw write fails `UndoSpecialTxsInBlock`. On `ActivateBestChainStep`'s path its "Failed to
/// disconnect block; see debug.log for details" is the one report (OD-CP-18); any other caller of
/// the disconnect reports the store's own failure as it stops V (OD-CP-30, CH7 D103). A write the
/// latch refused is reported already (OD-CP-29, D102).
// Core: evo/specialtxman.cpp:1086-1090, validation.cpp:2321-2323, :3632 at v24.0.0
pub struct StoreSnapshots {
    pub rows: Arc<RuntimeRows>,
}

impl SnapshotApplier for StoreSnapshots {
    fn write(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal> {
        self.rows.write(llmq_type, cycle_base, snapshot)
    }

    fn write_on_undo(
        &mut self,
        llmq_type: LlmqType,
        cycle_base: &BlockHash,
        snapshot: &QuorumSnapshot,
    ) -> Result<(), Fatal> {
        self.rows.write_on_undo(llmq_type, cycle_base, snapshot)
    }
}

/// The IS-lock applier until LK1b (Q5): `NodeHelper::is_conflict` reports no conflict before it,
/// so `RemoveConflictingIsLock` is never emitted; one that is fails closed.
pub struct UnreachableIsLock;

impl IsLockApplier for UnreachableIsLock {
    fn remove(&mut self, _: &Hash256) -> Result<(), Fatal> {
        Err(Fatal::new("RemoveConflictingIsLock without InstantSend (LK1b)"))
    }
}

/// The production mineable applier (D14): the facade's pool. An erase is
/// `RemoveMineableCommitmentsForBlock`'s (`bp:571-572` at v24.0.2, dashpay/dash#8104): the
/// quorum's entry and the mined commitment's hash entry, as
/// [`MineablePool::erase`](dash_dml::blockprocessor::pool::MineablePool::erase); Core's
/// `mapMinedCommitmentBlockCache` erase in `ProcessCommitment` is D91's omitted cache. A re-add is
/// `UndoBlock`'s `AddMineableCommitment` (`bp:551`, fn `bp:852-879` at v24.0.3), whose
/// higher-signer rule keeps a better entry for the quorum (LQ2 D8). The log is applied in emission
/// order on every outcome (D12); the erase is emitted only once a connect has committed
/// (`validation.cpp:2928` at v24.0.2), so a block that fails leaves the pool.
pub struct FacadeMineable(pub Arc<MembersFacade>);

impl MineableApplier for FacadeMineable {
    fn erase(
        &mut self,
        llmq_type: LlmqType,
        quorum_hash: &QuorumHash,
        commitment_hash: &[u8; 32],
    ) -> Result<(), Fatal> {
        self.0.mineable().erase(llmq_type, quorum_hash, commitment_hash);
        Ok(())
    }

    fn reinsert(&mut self, commitment: &Arc<P2pCommitment>) -> Result<(), Fatal> {
        // Core discards the inv the re-add returns.
        self.0.mineable().add(commitment);
        Ok(())
    }
}

/// The mineable applier of a node without the pool, for tests and tools that connect no non-null
/// commitment: only a processed or undone one emits an effect, and one emitted fails closed.
pub struct UnreachableMineable;

impl MineableApplier for UnreachableMineable {
    fn erase(&mut self, _: LlmqType, _: &QuorumHash, _: &[u8; 32]) -> Result<(), Fatal> {
        Err(Fatal::new("EraseMineableCommitment without the mineable pool (CH7b)"))
    }

    fn reinsert(&mut self, _: &Arc<P2pCommitment>) -> Result<(), Fatal> {
        Err(Fatal::new("ReinsertMineableCommitment without the mineable pool (CH7b)"))
    }
}

/// The MN-list signal `NodeEvo` raises (CH7 D15) on the node's [`ValidationSignals`]: H7 runs
/// the listeners of an Active attempt inline; a VerifyDB attempt's signal goes through the effect
/// log (§3.8), its lists queued here for [`SignalsNotify`] to dispatch. `Effect` carries only the
/// block and the direction, as `dash-evo` cannot name `dash-dml`'s lists (CH7-notes D61).
#[derive(Clone)]
#[cfg_attr(test, derive(Default))]
pub struct MnListSignal {
    signals: ValidationSignals,
    queued: Arc<Mutex<VecDeque<Notice>>>,
}

/// A queued VerifyDB signal: its effect's fields and the lists it carries.
struct Notice {
    at: BlockHash,
    undo: bool,
    old: Arc<MnList>,
    diff: Arc<MnListDiff>,
}

impl MnListSignal {
    pub fn new(signals: ValidationSignals) -> Self {
        Self {
            signals,
            queued: Arc::default(),
        }
    }

    /// The applier for [`EffectAppliers::notify`].
    pub fn applier(&self) -> SignalsNotify {
        SignalsNotify(self.clone())
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, VecDeque<Notice>> {
        // Pushes and pops are whole: a panic cannot leave one half-done.
        self.queued.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Drops the notices of a log that was never applied: a new attempt's log starts empty.
    pub(crate) fn reset(&self) {
        self.queue().clear();
    }

    /// An Active attempt's signal, inline.
    pub(crate) fn notify(&self, undo: bool, change: &MnListChange) {
        self.signals.notify_masternode_list_changed(undo, &change.old, &change.diff);
    }

    /// A VerifyDB attempt's signal: queues its lists and returns the effect that dispatches
    /// them.
    pub(crate) fn defer(&self, at: BlockHash, undo: bool, change: &MnListChange) -> Effect {
        self.queue().push_back(Notice {
            at,
            undo,
            old: Arc::clone(&change.old),
            diff: Arc::clone(&change.diff),
        });
        Effect::NotifyMnListChanged {
            at,
            undo,
        }
    }
}

/// The notify applier: a VerifyDB attempt's signal to the listeners registered when its log is
/// applied, which for startup's VerifyDB are none (D15; Core registers `CDSNotificationInterface`
/// at `init.cpp:2194`, after `VerifyLoadedChainstate` at `:2096`; both at v24.0.0).
pub struct SignalsNotify(MnListSignal);

impl NotifyApplier for SignalsNotify {
    /// # Errors
    ///
    /// An effect with no queued lists, or another block's: the log and the queue disagree.
    fn notify(&mut self, at: &BlockHash, undo: bool) -> Result<(), Fatal> {
        let notice = self.0.queue().pop_front();
        let Some(n) = notice.filter(|n| n.at == *at && n.undo == undo) else {
            return Err(Fatal::new("NotifyMnListChanged without its queued lists (D15)"));
        };
        self.0.signals.notify_masternode_list_changed(n.undo, &n.old, &n.diff);
        Ok(())
    }
}

/// A platform-ban applier for this crate's tests: it records each reset it is handed and applies
/// none. Core's rule (`ResetPlatformBan` only for a masternode with an entry, `SetPlatformBan`'s
/// heights; `meta.cpp:187-195`, `meta.h:73-84` at v24.0.0) has one port, SP1's masternode meta
/// store, which the node applies resets to (`dashd-node`'s `MetaPlatformBans`, BL-425; CH7-notes
/// D55). Every ProUpServTx in a real connect emits a reset (`dmn:736-749` at v24.0.0).
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct MemPlatformBans {
    /// Every reset handed over, with its masternode and height; the clones share it.
    resets: Arc<std::sync::Mutex<Vec<(ProTxHash, i32)>>>,
}

#[cfg(test)]
impl MemPlatformBans {
    /// The resets handed over so far, in order.
    pub fn resets(&self) -> Vec<(ProTxHash, i32)> {
        self.resets.lock().expect("resets").clone()
    }
}

#[cfg(test)]
impl PlatformBanApplier for MemPlatformBans {
    fn reset(&mut self, pro_tx_hash: &ProTxHash, height: i32) -> Result<(), Fatal> {
        self.resets.lock().expect("resets").push((*pro_tx_hash, height));
        Ok(())
    }
}

#[cfg(test)]
#[path = "effects_tests.rs"]
mod tests;
