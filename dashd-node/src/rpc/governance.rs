//! `gobject`'s reads of `node.govman` (RP2b G-1): GV1b's handle, V's tip list and the txindex.
//! `getgovernanceinfo`'s tip and tip list, read from V without `node.govman` (RP2b G-2).
//! `masternode winners` and `payments`' superblock check over GV1b's back end (RP2b M-2).
//! `gobject check`'s time offset, from the network core (RP2b G-3). `gobject submit`'s object, as
//! one governance command, and the wallet's commands (WL5).

use std::sync::Arc;

use dash_dml::MnList;
use dash_governance::manager::{Manager, Submitted, VoteOutcome};
use dash_governance::{GovParams, vote};
use dash_primitives::{GovObject, GovVote};
use dashd_chainstate::connect::SuperblockSource as _;
use dashd_governance::GovernanceBackend;
use dashd_governance::sync::DmnTip;
use dashd_rpc::core_write::CollateralTxLookup;
use dashd_rpc::governance::{GovernanceChainRead, GovernanceRead, NodeGovernanceRead, TimeOffset};
use dashd_rpc::masternode::{NodeSuperblocks, Superblock};
use dashd_rpc::server::RpcServer;
use dashd_rpc::wallet::WalletRpc;

use super::{ChainSlot, NetSlot, SyncSlot};
use crate::governance::NodeGovernance;

/// The command table's `node.govman`: the governance init attached to the slot.
pub(super) struct GovernanceRpc {
    pub(super) chain: Arc<ChainSlot>,
    pub(super) sync: Arc<SyncSlot>,
}

impl NodeGovernanceRead for GovernanceRpc {
    fn govman(&self) -> Option<Arc<dyn GovernanceRead>> {
        let governance = self.sync.governance.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
        Some(Arc::new(Govman {
            governance,
            chain: Arc::clone(&self.chain),
        }))
    }
}

/// Registers the wallet's `gobject` commands over `wallet`. The wallet's own commands are
/// registered beside them, and neither are with `-disablewallet`.
// Core: rpc/governance.cpp v24.0.7 GetWalletGovernanceRPCCommands
pub fn register_governance_wallet_commands(
    server: &RpcServer,
    wallet: &Arc<WalletRpc>,
    chain: Arc<ChainSlot>,
    sync: Arc<SyncSlot>,
) {
    let node: Arc<dyn NodeGovernanceRead> = Arc::new(GovernanceRpc {
        chain,
        sync,
    });
    dashd_rpc::governance::register_governance_wallet_commands(server, wallet, &node);
}

struct Govman {
    governance: Arc<NodeGovernance>,
    chain: Arc<ChainSlot>,
}

impl GovernanceRead for Govman {
    /// The published view's list: no V turn.
    fn tip_list(&self) -> Arc<MnList> {
        self.governance.tip_list()
    }

    fn block_until_synced(&self) {
        CollateralTxLookup::block_until_synced(&*self.chain);
    }

    /// The handle's lock only: `f` reads the manager and the parameters.
    fn read(&self, f: &mut dyn FnMut(&Manager, &GovParams)) {
        let params = self.governance.params();
        self.governance.handle().read(|m| f(m, params));
    }

    fn last_diff_time(&self) -> i64 {
        self.governance.handle().last_diff_time()
    }

    fn update_last_diff_time(&self) {
        self.governance.handle().update_last_diff_time();
    }

    /// `vote.IsValid(tip_mn_list, use_voting_key)` then `ProcessVoteAndRelay`.
    // Core: rpc/governance.cpp v24.0.6:930-935
    fn vote_raw(&self, vote: &GovVote, list: &MnList, use_voting_key: bool) -> Option<VoteOutcome> {
        let handle = self.governance.handle();
        vote::is_valid(vote, list, use_voting_key, handle.adjusted_time(), self.governance.params())
            .then(|| handle.process_local_vote(vote, list))
    }

    fn vote(&self, vote: &GovVote, list: &MnList) -> VoteOutcome {
        self.governance.handle().process_local_vote(vote, list)
    }

    fn blockchain_synced(&self) -> bool {
        self.governance.handle().blockchain_synced()
    }

    fn adjusted_time(&self) -> i64 {
        self.governance.handle().adjusted_time()
    }

    fn submit(&self, obj: GovObject) -> Option<Submitted> {
        self.governance.handle().submit(obj).wait()
    }
}

impl GovernanceChainRead for ChainSlot {
    // Core: rpc/governance.cpp v24.0.2:973, :985
    fn tip(&self) -> Option<(i32, Arc<MnList>)> {
        let view = self.tip_view()?;
        Some((i32::try_from(view.snap.tip.tip_height).ok()?, Arc::clone(&view.mn_list)))
    }
}

/// The tip list the caller read from V before the check: the back end never reads V.
struct HeldList(Arc<MnList>);

impl DmnTip for HeldList {
    fn dmn_tip_list(&self) -> Arc<MnList> {
        Arc::clone(&self.0)
    }
}

impl NodeSuperblocks for GovernanceRpc {
    /// A fresh back end over the handle, pinned to the published view, as a template's read is:
    /// the trigger check's sentinel updates are written back under the governance lock. With
    /// `-disablegovernance`, or before init attaches governance, no trigger is held, so none is
    /// triggered, as Core's empty trigger set answers.
    // Core: governance/superblock.cpp v24.0.2:578-620, :633-666
    fn superblock(&self, tip_list: &Arc<MnList>, height: i32) -> Superblock {
        let governance = self.sync.governance.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let (Some(governance), Ok(h)) = (governance.filter(|g| g.enabled()), u32::try_from(height))
        else {
            return Superblock::NotTriggered;
        };
        let dmn = Arc::new(HeldList(Arc::clone(tip_list)));
        let mut backend = GovernanceBackend::new(Arc::clone(governance.handle()), dmn);
        backend.begin_block();
        if !backend.sb_triggered(h) {
            return Superblock::NotTriggered;
        }
        backend.sb_payments(h).map_or(Superblock::Failed, Superblock::Payments)
    }
}

impl TimeOffset for NetSlot {
    /// The network core's offset once step 12 attaches it; no peer has a sample before.
    fn time_offset(&self) -> i64 {
        self.slot().as_ref().map_or(0, |parts| parts.core.time_offset())
    }
}

#[cfg(test)]
mod tests {
    use dash_primitives::BlockHash;

    use super::*;

    /// Before init attaches governance no trigger is held, so the check finds none at any height.
    #[test]
    fn superblock_before_governance_attaches_is_not_triggered() {
        let rpc = GovernanceRpc {
            chain: Arc::default(),
            sync: Arc::default(),
        };
        let list = Arc::new(MnList::new(BlockHash::from([7; 32]), 0, 0));
        for height in [-1, 0, 20, i32::MAX] {
            assert_eq!(rpc.superblock(&list, height), Superblock::NotTriggered, "{height}");
        }
    }
}
