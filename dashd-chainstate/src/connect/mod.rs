//! CH3a's connector, around the seam V calls ([`BlockConnector`](crate::chain::BlockConnector),
//! CH3 §2.1): the two seams it calls in turn.
//!
//! - [`EvoHooks`] (CH3 §3.1, §3.2): the evo half of `ConnectBlock` and `DisconnectBlock`, each
//!   call one attempt opened from V's [`VContext`](crate::chain::VContext) and the hooks'
//!   [`Facade`](EvoHooks::Facade); [`NoEvo`] until CH7a.
//! - [`ChainHelper`] (CH3 §3.3): the decisions `ConnectBlock` asks Core's `m_chain_helper`, O8's
//!   recorded queries; [`NodeHelper`](struct@NodeHelper) in production, [`IbdHelper`] for replays, and
//!   `ReplayChainHelper` (feature `statedigest`) for replays of O8's recordings.
//!
//! Beside them, a [`DigestSink`] records each attempt (CH3 §2.15): `DigestLog`, O8's StateDigest
//! log, behind the `statedigest` feature.
//!
//! Semantics are Dash Core v24.0.0-rc.3's; `validation.cpp` cites are at that tag.

pub mod bench;
pub(crate) mod bench_log;
mod connector;
mod digest;
#[cfg(feature = "statedigest")]
mod digest_log;
mod disconnect;
mod evo;
mod guard;
mod helper;
pub(crate) mod payment_log;
mod proposal;
#[cfg(feature = "statedigest")]
mod recorded;
#[cfg(all(feature = "statedigest", any(test, feature = "test-support")))]
mod recording;
mod scratch;
#[cfg(any(test, feature = "test-support"))]
mod scripted;
mod serial;
mod tx_coins;

#[cfg(test)]
pub(crate) use connector::UNWOUND;
pub(crate) use connector::lock as lock_cell;
pub use connector::{ChainstateCell, ConnectorParts, CoreConnector};
pub use digest::{ConnectAttempt, DigestAttempt, DigestSink, DisconnectAttempt, Rewind};
#[cfg(feature = "statedigest")]
pub use digest_log::{DigestLog, FxSource, MuHashAt, RewindObserver, Rewound};
pub use disconnect::UNDO_READ_FAILED;
pub(crate) use evo::tx_reject;
pub use evo::{
    AttemptId, BlockAt, ClBest, CreditPoolDigest, EffectCoverage, EvoAttempt, EvoDigest, EvoHooks,
    FinishReport, NoEvo, NoEvoAttempt, SPECIAL_VERSION_CBTX, SpecialTxFailure, SpecialTxRules,
    ipv4_optional_active_at, pre_dip3_cbtx, pre_dip3_special_tx, pre_dip3_special_txs,
};
pub use guard::{g1_capability, g1_rule, g2_refusal_text, refusal_text};
pub use helper::{
    ChainHelper, INTERIM_REFUSAL, IbdHelper, IsLockRef, MnSynced, NodeHelper, SuperblockSource,
    SuperblockTemplate, TemplateGovernance, TemplateGovernanceSlot, UnloadedGovernance,
    is_governance_height,
};
#[cfg(test)]
pub(crate) use proposal::DummyIndex;
#[cfg(feature = "statedigest")]
pub use recorded::{AttemptChoice, MissSlot, ReplayChainHelper};
#[cfg(all(feature = "statedigest", any(test, feature = "test-support")))]
pub use recording::{DecisionTap, RecordingHelper, TapedLog};
pub use scratch::VerifyScratch;
#[cfg(any(test, feature = "test-support"))]
pub use scripted::{ScriptedEvo, ScriptedEvoHandle};
#[cfg(test)]
pub(crate) use serial::wrong_superblock_start;
pub use serial::{
    AttemptSteps, BlockScratch, CORRUPT_BLOCK, DISK_SPACE_LOW, EVODB_INCONSISTENCY,
    FLUSH_UNDO_FAILED, MN_PAYEE_CAPABILITY, SerialCore, WRITE_UNDO_FAILED, block_subsidy_after,
};
pub(crate) use serial::{NoCheckpoints, read_failed};
