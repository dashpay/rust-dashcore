//! The decision seam (CH3 §3.3, D18): what `ConnectBlock` asks Core's `m_chain_helper`, and
//! readiness guard G2's predicate (CH3 §2.17).

use std::sync::{Arc, OnceLock};

use dash_consensus::Tx;
use dash_evo::payments::{GovernanceView, PaymentLine};
use dash_evo::{Effect, EffectSink};
use dash_num::Hash256;
use dash_params::ChainSetup;
use dash_primitives::{BlockHash, TxHash, TxOut};

use super::evo::BlockAt;
use crate::chain::{ChainLockSig, ConnectCx, Fatal, GuardScope};

/// An InstantSend lock a transaction conflicts with: Core's `(islock hash, txid)`
/// (`evo/chainhelper.cpp:79-85`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IsLockRef {
    /// `::SerializeHash(*islock)`.
    pub hash: Hash256,
    /// The locked transaction.
    pub txid: TxHash,
}

/// O8 §7.1's queries, exactly, as `ConnectBlock` asks them (CH3 §3.3, D18): a recorded helper
/// answers from O8's decision stream, and a decision miss is a [`Fatal`] that stops the replay.
/// The live answers read V's state through the call's [`ConnectCx`].
pub trait ChainHelper: Send {
    /// `HasConflictingChainLock(pindex->nHeight, hash)` (`validation.cpp:2516`).
    fn cl_conflict(&mut self, cx: &ConnectCx<'_>, h: u32, hash: &BlockHash) -> Result<bool, Fatal>;

    /// `IsInitialBlockDownload()` (`:2801`).
    fn ibd(&mut self, cx: &ConnectCx<'_>) -> Result<bool, Fatal>;

    /// `HasChainLock(pindex->nHeight, hash)` (`:2803`).
    fn cl_has(&mut self, cx: &ConnectCx<'_>, h: u32, hash: &BlockHash) -> Result<bool, Fatal>;

    /// `chainlocks.GetBestChainLock()` (`evo/specialtxman.cpp:151` at v24.0.0;
    /// `chainlock/chainlock.cpp:37-41`), which H4's step 10 asks once per CbTx past its version
    /// gate: `None` is Core's null sig.
    fn cl_best(&mut self, cx: &ConnectCx<'_>) -> Result<Option<Arc<ChainLockSig>>, Fatal>;

    /// `ConflictingISLockIfAny(tx)` (`:2806`), the loop condition: the only query that advances a
    /// recorded cursor (D35). It excludes every lock in this attempt's removed view.
    fn is_conflict(&mut self, tx: &Tx) -> Result<Option<IsLockRef>, Fatal>;

    /// `RemoveConflictingISLockByTx(tx)` (`:2810`) on the lock `is_conflict` just returned: emits
    /// `Effect::RemoveConflictingIsLock`, and adds Core's removal closure (the lock and its chained
    /// descendants, `instantsend.cpp:342-353` at v24.0.0) to the attempt's removed view. It answers
    /// no query and consumes no recorded entry.
    fn remove_conflicting_is_lock(&mut self, lock: &IsLockRef, sink: &mut dyn EffectSink);

    /// A `ConnectBlock` begins for the block `at` (CH3a D125): the helper's attempt scope opens,
    /// so a proposal's ChainLock and pre-check rejections open none. Its O8 key is `at.hash` and
    /// `cx.origin` (O8 §7.2); [`Self::end_attempt`] closes it.
    ///
    /// # Errors
    ///
    /// A recorded helper's decision miss (no such attempt): the replay stops.
    fn begin_attempt(&mut self, cx: &ConnectCx<'_>, at: &BlockAt) -> Result<(), Fatal> {
        let _ = (cx, at);
        Ok(())
    }

    /// The attempt is over (its log applied or failed): the removed view ends here, on every
    /// path (CH3a D76). The connector calls it right after `finish_attempt`, also after an attempt
    /// whose `ConnectBlock` never began.
    fn end_attempt(&mut self) {}

    /// `IsSuperblockValidationRequired(pindex)` (`:2841`; `evo/chainhelper.cpp:41-52`).
    fn sb_required(&mut self, cx: &ConnectCx<'_>, at: &BlockAt) -> Result<bool, Fatal>;

    /// `m_superblocks.IsValid()`: governance has its data (`masternode/payments.cpp:355`, `:404` at
    /// v24.0.0).
    fn gov_valid(&mut self) -> Result<bool, Fatal>;

    /// `IsSuperblockTriggered(nBlockHeight)` (`governance/superblock.cpp:578`).
    fn sb_triggered(&mut self, h: u32) -> Result<bool, Fatal>;

    /// The best superblock's payments at `h` (`GetSuperblockPayments`,
    /// `governance/superblock.cpp:632-650`), which EV3's `IsValidSuperblock` checks the coinbase
    /// against; `None` with no best superblock.
    fn sb_payments(&mut self, h: u32) -> Result<Option<Vec<TxOut>>, Fatal>;

    /// The hash of the governance object behind [`Self::sb_payments`], in internal order, and its
    /// number of payments, asked for a debug line only. Not an O8 query and never recorded.
    fn sb_object(&mut self, h: u32) -> Option<([u8; 32], usize)> {
        let _ = h;
        None
    }

    /// Readiness guard G2 (CH3 §2.17, D31): the capability this build lacks to judge the block
    /// `hash` at `h`, which the connector refuses. Not an O8 query and never recorded.
    ///
    /// # Errors
    ///
    /// A fault reading V's ChainLock state.
    fn interim_refusal(
        &mut self,
        cx: &ConnectCx<'_>,
        h: u32,
        hash: &BlockHash,
    ) -> Result<Option<&'static str>, Fatal> {
        let _ = (cx, h, hash);
        Ok(None)
    }
}

/// The governance answer used when constructing a block template.
pub enum SuperblockTemplate {
    /// No governance back end is registered for this node.
    Unavailable {
        owner: &'static str,
    },
    /// Governance is available and no superblock is triggered at this height.
    NotTriggered,
    /// The triggered superblock's outputs, in payment order. May be empty: a triggered
    /// height whose payments lookup fails (Core `GetSuperblockPayments` returning false,
    /// `governance/superblock.cpp:638-640`) maps to `Triggered(vec![])`.
    Triggered(Vec<TxOut>),
}

/// The immutable governance capability used by template reads.
pub trait TemplateGovernance: Send + Sync {
    /// Answers the superblock trigger and, when triggered, its payments.
    fn superblock_for_template(
        &self,
        h: u32,
        dmn_tip_list: &dash_dml::MnList,
    ) -> Result<SuperblockTemplate, Fatal>;
}

/// A process-local, set-once owner for the template-governance capability.
#[derive(Clone, Default)]
pub struct TemplateGovernanceSlot(Arc<OnceLock<Arc<dyn TemplateGovernance>>>);

impl TemplateGovernanceSlot {
    /// Registers the governance back end. Registration is accepted at most once.
    pub fn register(
        &self,
        gov: Arc<dyn TemplateGovernance>,
    ) -> Result<(), Arc<dyn TemplateGovernance>> {
        self.0.set(gov)
    }

    /// Returns the registered back end, if any.
    pub fn get(&self) -> Option<&dyn TemplateGovernance> {
        self.0.get().map(Arc::as_ref)
    }
}

/// [`ChainHelper`]'s governance answers as EV3's [`GovernanceView`] (CH3a D62): a query that cannot
/// be answered (a recorded replay's decision miss) stops the connect as a [`Fatal`].
pub(crate) struct HelperGov<'h>(pub &'h mut dyn ChainHelper);

impl GovernanceView for HelperGov<'_> {
    type Error = Fatal;

    fn gov_valid(&mut self) -> Result<bool, Fatal> {
        self.0.gov_valid()
    }

    fn sb_triggered(&mut self, height: u32) -> Result<bool, Fatal> {
        self.0.sb_triggered(height)
    }

    fn sb_payments(&mut self, height: u32) -> Result<Option<Vec<TxOut>>, Fatal> {
        self.0.sb_payments(height)
    }

    fn line(&mut self, line: PaymentLine) {
        if line.is_gobject() {
            tracing::debug!(target: "gobject", "{line}");
        } else {
            tracing::debug!(target: "mnpayments", "{line}");
        }
    }
}

/// What G2 names as missing (CH3 §2.17): the connector's refusal text carries it.
pub const INTERIM_REFUSAL: &str = "superblock and budget validation (SP1, GV1b)";

// Core: governance/superblock.cpp:119-124 CSuperblock::IsValidBlockHeight;
// masternode/payments.cpp:262-295 IsOldBudgetBlockValueValid's window
/// Whether `h` is where Core with a finished masternode sync could judge the coinbase's value
/// differently (CH3 §2.17): a superblock height, or a height inside an old-budget payment window.
pub fn is_governance_height(params: &ChainSetup, h: u32) -> bool {
    let c = &params.consensus;
    let h = i64::from(h);
    let (sb_start, sb_cycle) =
        (i64::from(c.superblock_start.0.to_u32()), i64::from(c.superblock_cycle));
    let (budget_start, budget_cycle, budget_window) = (
        i64::from(c.budget_payments_start_block.to_u32()),
        i64::from(c.budget_payments_cycle_blocks),
        i64::from(c.budget_payments_window_blocks),
    );
    let superblock = h >= sb_start && sb_cycle > 0 && h % sb_cycle == 0;
    let budget =
        h >= budget_start && h < sb_start && budget_cycle > 0 && h % budget_cycle < budget_window;
    superblock || budget
}

// Core: evo/chainhelper.cpp:47-49
/// `IsSuperblockValidationRequired`'s line for a node whose masternode sync has not finished.
fn log_not_synced(at: &BlockAt) {
    tracing::debug!(
        target: "mnpayments",
        "IsSuperblockValidationRequired -- WARNING! Node is not fully synced, checked superblock \
         for block={} max bounds only",
        at.hash
    );
}

/// The governance back end `ConnectBlock`'s superblock queries read (GV1b): Core's
/// `m_superblocks` with its published trigger set. `dashd-governance` implements it; this crate
/// names no governance type.
pub trait SuperblockSource: Send {
    /// A `ConnectBlock` begins: the answers until the next call read one published trigger set,
    /// pinned here.
    fn begin_block(&mut self);

    /// `m_superblocks.IsValid()`: the governance cache is loaded.
    fn gov_valid(&mut self) -> bool;

    /// `IsSuperblockTriggered(tip_mn_list, h)`, which updates the sentinel flags of the
    /// triggers at `h`.
    fn sb_triggered(&mut self, h: u32) -> bool;

    /// `GetSuperblockPayments(tip_mn_list, h)`: the best trigger's payments at `h`.
    fn sb_payments(&mut self, h: u32) -> Option<Vec<TxOut>>;

    /// The hash of that trigger's object, in internal order, and its number of payments.
    fn sb_object(&mut self, h: u32) -> Option<([u8; 32], usize)> {
        let _ = h;
        None
    }
}

/// Core's superblock manager with `-disablegovernance` (`v24.0.6 src/init.cpp:2262-2263`): its
/// `IsValid()` (`governance/superblock.h:151`) stays false (`governance/governance.cpp:110`).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnloadedGovernance;

impl SuperblockSource for UnloadedGovernance {
    fn begin_block(&mut self) {}

    fn gov_valid(&mut self) -> bool {
        false
    }

    fn sb_triggered(&mut self, _: u32) -> bool {
        false
    }

    fn sb_payments(&mut self, _: u32) -> Option<Vec<TxOut>> {
        None
    }
}

/// SP1's `m_mn_sync.IsSynced()`, read when `ConnectBlock` asks.
pub type MnSynced = Arc<dyn Fn() -> bool + Send + Sync>;

/// The production helper (M3; CH3 §3.3). ChainLocks come from V's state through the call's
/// [`ConnectCx`] (LK1a feeds it; a node without LK1a has none), `ibd` from V's latch there, and
/// no InstantSend lock conflicts until the IS owner lands. Masternode sync (SP1) and governance
/// (GV1b) come in through [`NodeHelper::with_governance`] ([`UnloadedGovernance`] when disabled).
/// Without them `mn_synced` and `gov_valid` are false, Core with an unloaded governance manager
/// and an unfinished sync (n1, D18), and G2 refuses where that differs.
#[derive(Default)]
pub struct NodeHelper {
    superblocks: Option<Box<dyn SuperblockSource>>,
    mn_synced: Option<MnSynced>,
}

/// The helper without SP1 and GV1b, as every caller built it before they were wired.
#[allow(non_upper_case_globals, reason = "the value of the former unit struct")]
pub const NodeHelper: NodeHelper = NodeHelper {
    superblocks: None,
    mn_synced: None,
};

impl NodeHelper {
    /// The helper with governance's back end and SP1's sync state. Either may be missing, and
    /// G2 keeps refusing until both are present.
    pub fn with_governance(
        superblocks: Option<Box<dyn SuperblockSource>>,
        mn_synced: Option<MnSynced>,
    ) -> Self {
        Self {
            superblocks,
            mn_synced,
        }
    }

    /// `mn_sync.IsSynced()`: false without SP1.
    fn mn_synced(&self) -> bool {
        self.mn_synced.as_ref().is_some_and(|synced| synced())
    }

    /// SP1 and GV1b, which lift G2, are both present.
    fn governance_built(&self) -> bool {
        self.superblocks.is_some() && self.mn_synced.is_some()
    }
}

impl std::fmt::Debug for NodeHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeHelper")
            .field("superblocks", &self.superblocks.is_some())
            .field("mn_synced", &self.mn_synced.is_some())
            .finish()
    }
}

impl ChainHelper for NodeHelper {
    fn cl_conflict(&mut self, cx: &ConnectCx<'_>, h: u32, hash: &BlockHash) -> Result<bool, Fatal> {
        cx.chainlocks.has_conflicting_chainlock(h, hash)
    }

    fn ibd(&mut self, cx: &ConnectCx<'_>) -> Result<bool, Fatal> {
        Ok(cx.is_ibd)
    }

    fn cl_has(&mut self, cx: &ConnectCx<'_>, h: u32, hash: &BlockHash) -> Result<bool, Fatal> {
        cx.chainlocks.has_chainlock(h, hash)
    }

    fn cl_best(&mut self, cx: &ConnectCx<'_>) -> Result<Option<Arc<ChainLockSig>>, Fatal> {
        Ok(cx.chainlocks.best_chainlock())
    }

    fn is_conflict(&mut self, _: &Tx) -> Result<Option<IsLockRef>, Fatal> {
        Ok(None)
    }

    fn remove_conflicting_is_lock(&mut self, lock: &IsLockRef, sink: &mut dyn EffectSink) {
        sink.emit(Effect::RemoveConflictingIsLock {
            lock_hash: lock.hash,
        });
    }

    // Core: v24.0.6 src/evo/chainhelper.cpp:47-58 CChainstateHelper::IsSuperblockValidationRequired
    fn sb_required(&mut self, cx: &ConnectCx<'_>, at: &BlockAt) -> Result<bool, Fatal> {
        if cx.chainlocks.has_chainlock(at.height, &at.hash)? {
            tracing::debug!(
                target: "mnpayments",
                "IsSuperblockValidationRequired -- validation of chainlocked block={} is skipped",
                at.hash
            );
            return Ok(false);
        }
        if !self.mn_synced() {
            log_not_synced(at);
            return Ok(false);
        }
        Ok(true)
    }

    /// The pin: one published trigger set per `ConnectBlock`, a dry run's included.
    fn begin_attempt(&mut self, _: &ConnectCx<'_>, _: &BlockAt) -> Result<(), Fatal> {
        if let Some(source) = &mut self.superblocks {
            source.begin_block();
        }
        Ok(())
    }

    fn gov_valid(&mut self) -> Result<bool, Fatal> {
        Ok(self.superblocks.as_mut().is_some_and(|s| s.gov_valid()))
    }

    fn sb_triggered(&mut self, h: u32) -> Result<bool, Fatal> {
        Ok(self.superblocks.as_mut().is_some_and(|s| s.sb_triggered(h)))
    }

    fn sb_payments(&mut self, h: u32) -> Result<Option<Vec<TxOut>>, Fatal> {
        Ok(self.superblocks.as_mut().and_then(|s| s.sb_payments(h)))
    }

    fn sb_object(&mut self, h: u32) -> Option<([u8; 32], usize)> {
        self.superblocks.as_mut().and_then(|s| s.sb_object(h))
    }

    /// G2: a live network, past IBD, at a governance height, for a block no ChainLock covers by
    /// height and hash (`v24.0.6 src/evo/chainhelper.cpp:49`), without both SP1 and GV1b, which
    /// every node's helper has: there SP1's sync state decides, with Core's resets. IBD and
    /// reindex pass, as Core is in the not-synced regime there; regtest and devnet keep D18's
    /// declared regime, and startup's VerifyDB ([`GuardScope::Startup`]) checks bounds only, as
    /// Core's does before masternode sync.
    fn interim_refusal(
        &mut self,
        cx: &ConnectCx<'_>,
        h: u32,
        hash: &BlockHash,
    ) -> Result<Option<&'static str>, Fatal> {
        let refused = cx.guard == GuardScope::Live
            && !cx.is_ibd
            && is_governance_height(cx.params, h)
            && !self.governance_built()
            && !cx.chainlocks.has_chainlock(h, hash)?;
        Ok(refused.then_some(INTERIM_REFUSAL))
    }
}

/// The helper for L2 mainnet and testnet replays (CH3 §3.3): Core's answers during
/// `-reindex-chainstate` of a node with no ChainLocks and an unfinished masternode sync. They
/// hold for the pre-DIP3 windows, where no ChainLock exists; `gov_valid`'s answer cannot change a
/// verdict on the `NoCheck` path, the only one this helper yields.
#[derive(Clone, Copy, Debug, Default)]
pub struct IbdHelper;

impl ChainHelper for IbdHelper {
    fn cl_conflict(&mut self, _: &ConnectCx<'_>, _: u32, _: &BlockHash) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn ibd(&mut self, _: &ConnectCx<'_>) -> Result<bool, Fatal> {
        Ok(true)
    }

    fn cl_has(&mut self, _: &ConnectCx<'_>, _: u32, _: &BlockHash) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn cl_best(&mut self, _: &ConnectCx<'_>) -> Result<Option<Arc<ChainLockSig>>, Fatal> {
        Ok(None)
    }

    fn is_conflict(&mut self, _: &Tx) -> Result<Option<IsLockRef>, Fatal> {
        Ok(None)
    }

    /// Never asked: `is_conflict` reports no lock.
    fn remove_conflicting_is_lock(&mut self, _: &IsLockRef, _: &mut dyn EffectSink) {
        debug_assert!(false, "IbdHelper reports no InstantSend conflict");
    }

    /// Core's unsynced answer with its line: no ChainLock covers the block (there are none).
    fn sb_required(&mut self, _: &ConnectCx<'_>, at: &BlockAt) -> Result<bool, Fatal> {
        log_not_synced(at);
        Ok(false)
    }

    fn gov_valid(&mut self) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn sb_triggered(&mut self, _: u32) -> Result<bool, Fatal> {
        Ok(false)
    }

    fn sb_payments(&mut self, _: u32) -> Result<Option<Vec<TxOut>>, Fatal> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network, Release};

    use super::*;

    fn params(network: Network) -> ChainSetup {
        ChainParamsBuilder::new(network, Release::V24_0).build().expect("Core's parameters")
    }

    /// Core's two sets at their boundaries, from each network's own parameters.
    #[test]
    fn governance_heights_are_superblocks_and_old_budget_windows() {
        for network in [Network::Main, Network::Testnet3, Network::Regtest] {
            let p = params(network);
            let c = &p.consensus;
            let (start, cycle) = (c.superblock_start.0.to_u32(), c.superblock_cycle as u32);
            let first = start.div_ceil(cycle) * cycle;
            assert!(is_governance_height(&p, first), "{network:?}: the first superblock");
            assert!(!is_governance_height(&p, first + 1), "{network:?}");
            assert!(is_governance_height(&p, first + cycle), "{network:?}");
            let (b_start, b_cycle, b_window) = (
                c.budget_payments_start_block.to_u32(),
                c.budget_payments_cycle_blocks as u32,
                c.budget_payments_window_blocks as u32,
            );
            // A cycle multiple below the start is no superblock: only a budget window holds it.
            if first >= cycle && first - cycle < start {
                let h = first - cycle;
                let window = h >= b_start && h % b_cycle < b_window;
                assert_eq!(is_governance_height(&p, h), window, "{network:?}: below the start");
            }
            // The first whole budget window at or above the start that ends below the superblocks.
            let w = b_start.div_ceil(b_cycle) * b_cycle;
            if w + b_cycle < start {
                assert!(is_governance_height(&p, w), "{network:?}: a window's first height");
                assert!(is_governance_height(&p, w + b_window - 1), "{network:?}: its last");
                assert!(!is_governance_height(&p, w + b_window), "{network:?}: past it");
            }
            if b_start > 0 {
                assert!(!is_governance_height(&p, b_start - 1), "{network:?}: before budgets");
            }
        }
    }

    /// Mainnet's literal values (`chainparams.cpp`): superblocks every 16616 blocks from 614820;
    /// budget windows of 100 blocks every 16616 from 328008.
    #[test]
    fn mainnet_governance_heights() {
        let p = params(Network::Main);
        assert!(is_governance_height(&p, 38 * 16_616));
        assert!(!is_governance_height(&p, 38 * 16_616 + 1));
        assert!(is_governance_height(&p, 36 * 16_616), "below 614820: an old-budget window");
        assert!(!is_governance_height(&p, 36 * 16_616 + 100), "past that window");
        assert!(is_governance_height(&p, 20 * 16_616 + 99), "inside 332320's window");
        assert!(!is_governance_height(&p, 20 * 16_616 + 100));
        assert!(!is_governance_height(&p, 19 * 16_616), "below 328008: no budgets yet");
    }

    #[test]
    fn ibd_helper_answers_reindex() {
        let mut h = IbdHelper;
        assert_eq!(h.gov_valid(), Ok(false));
        assert_eq!(h.sb_triggered(0), Ok(false));
        assert_eq!(h.sb_payments(0), Ok(None));
    }

    #[test]
    fn node_helper_emits_the_removal() {
        let lock = IsLockRef {
            hash: Hash256::from([7; 32]),
            txid: TxHash::from([9; 32]),
        };
        let mut log = Vec::new();
        NodeHelper::default().remove_conflicting_is_lock(&lock, &mut log);
        assert_eq!(
            log,
            [Effect::RemoveConflictingIsLock {
                lock_hash: lock.hash
            }]
        );
    }
}
