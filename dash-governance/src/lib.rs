//! Dash Core v24's governance rules, pure (GV1a; notes in
//! `docs/node-program/designs/GV1a-notes.md`).
//!
//! - [`object`] has the object hashes, the collateral fee, local validity and the collateral check.
//! - [`proposal`] is `governance::ValidateProposal`.
//! - [`trigger`] is `CSuperblock`: the trigger format, its parse, heights, limit and expiry.
//! - [`vote`] has the vote hashes, signatures and validity.
//! - [`tally`] has an object's votes, `ProcessVote`, the counts and the sentinel flags.
//! - [`superblocks`] has the held triggers, the best superblock and EV3's `GovernanceView`.
//! - [`manager`] owns the in-memory object, vote, orphan and postponed state.
//! - [`signer`] is `GovernanceSigner`'s decisions: the superblock plan, the trigger and the votes.
//! - [`rate`] is `CRateCheckBuffer` and `MasternodeRateCheck`.
//! - [`json`] and [`strings`] are the Core helpers these read data with.
//!
//! Time, the masternode list and the collateral lookup come in as arguments: the crate reads no
//! clock, store or network. Persistence, sync and message handling are GV1b's runtime (notes D21).
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate self as dash_governance;

pub mod exception;
pub mod json;
pub mod manager;
pub mod object;
pub mod proposal;
pub mod rate;
pub mod signer;
pub mod strings;
pub mod superblocks;
pub mod tally;
#[cfg(test)]
mod test_frames;
pub mod trigger;
pub mod vote;

use dash_evo::payments::{PaymentsParams, PaymentsParamsError};
use dash_params::{ChainSetup, Network};

/// The chain parameters the rules read.
#[derive(Clone, Debug)]
pub struct GovParams {
    chain: ChainSetup,
    payments: PaymentsParams,
}

impl GovParams {
    pub fn from_chain_params(chain: &ChainSetup) -> Result<Self, PaymentsParamsError> {
        Ok(GovParams {
            payments: PaymentsParams::from_chain_params(chain)?,
            chain: chain.clone(),
        })
    }

    pub fn chain(&self) -> &ChainSetup {
        &self.chain
    }

    /// EV3's parameters (`CSuperblock::IsValid`, `GetPaymentsLimit`).
    pub fn payments(&self) -> &PaymentsParams {
        &self.payments
    }

    /// `nSuperblockCycle`.
    pub fn superblock_cycle(&self) -> i32 {
        self.payments.subsidy().config().superblocks.cycle()
    }

    /// `nSuperblockStartBlock`.
    pub fn superblock_start(&self) -> i32 {
        self.payments.superblock_start()
    }

    /// `nGovernanceMinQuorum`.
    pub fn min_quorum(&self) -> i32 {
        self.chain.consensus.governance_min_quorum
    }

    /// `nSuperblockMaturityWindow`.
    pub fn superblock_maturity_window(&self) -> i32 {
        self.chain.consensus.superblock_maturity_window
    }

    /// `nPowTargetSpacing`.
    pub fn target_spacing(&self) -> i64 {
        self.chain.consensus.pow_target_spacing
    }

    /// Whether DIP0003 vote cleanup is enforced at a block height.
    // Core: deploymentstatus.h:65-69
    pub fn dip0003_enforced(&self, height: i32) -> bool {
        height >= 0
            && u32::try_from(height)
                .is_ok_and(|height| height >= self.chain.consensus.dip0003_enforcement.0.to_u32())
    }

    /// `NetworkIDString() == CBaseChainParams::TESTNET`: ECDSA vote signatures sign the hash.
    pub fn is_testnet(&self) -> bool {
        self.chain.network == Network::Testnet3
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use dash_params::{ChainOption, ChainParamsBuilder, ChainSetup, Network, Release};

    use crate::GovParams;

    pub fn chain(network: Network) -> ChainSetup {
        let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
        if network == Network::Devnet {
            builder = builder.arg(ChainOption::Devnet, "gv1a");
        }
        builder.build().expect("Core's parameters")
    }

    pub fn params(network: Network) -> GovParams {
        GovParams::from_chain_params(&chain(network)).expect("Core's parameters")
    }
}
