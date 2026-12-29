//! What the wallet's `protx` commands need of the node: Core's `ProviderTxService` over V, the mempool and
//! the peer manager.

use std::sync::Arc;

use dash_consensus::TxRef;
use dash_consensus::ctx::{Deployment, DeploymentView as _};
use dash_dml::ProTxHash;
use dash_dml::netinfo::NetInfoRules;
use dash_params::{BuriedDeployment, ChainSetup, DeploymentPos};
use dash_primitives::OutPoint;
use dashd_chainstate::chain::mempool_turn::{AdmissionFault, MempoolTurn, TipFacts as _};
use dashd_chainstate::chain::{ChainCommand, ChainHandle, Fatal, MempoolCompletion, reply};
use dashd_chainstate::connect::ipv4_optional_active_at;
use dashd_mempool::accept::special::check_special_tx_at_tip;
use dashd_rpc::blockchain::ABORTED;
use dashd_rpc::evo::{
    RegisterRpc, RegistrationNode, RegistrationSnapshot, SpecialTxRefusal,
    register_protx_wallet_commands,
};
use dashd_rpc::mempool::{DEFAULT_MAX_RAW_TX_FEE_RATE, submit_transaction};
use dashd_rpc::protocol::{RPC_DATABASE_ERROR, RPC_INTERNAL_ERROR, RpcError};
use dashd_rpc::server::RpcServer;
use dashd_rpc::wallet::WalletRpc;

use crate::rpc::mempool::NodeBroadcast;
use crate::rpc::{ChainSlot, DeprecatedRpc, NetSlot};

/// Registers `protx register*`, `update_service*`, `update_registrar*`, `revoke` and the shared
/// masternode's commands over `wallet`: the wallet's own commands are registered beside them, and
/// neither are with `-disablewallet`.
// Core: init.cpp:1636 RegisterAllCoreRPCCommands; rpc/evo.cpp GetWalletEvoRPCCommands
pub fn register_protx_commands(
    server: &RpcServer,
    wallet: Arc<WalletRpc>,
    params: Arc<ChainSetup>,
    (chain, net): (Arc<ChainSlot>, Arc<NetSlot>),
    net_info: NetInfoRules,
    deprecated: DeprecatedRpc,
) {
    let node = NodeRegistration(NodeBroadcast {
        chain,
        net,
    });
    let ctx = RegisterRpc {
        wallet,
        node: Arc::new(node),
        params,
        net_info,
        legacy_mn: deprecated.legacy_mn,
        permissive_bool: deprecated.permissive_bool,
    };
    register_protx_wallet_commands(server, Arc::new(ctx));
}

struct NodeRegistration(NodeBroadcast);

/// V stopped before it answered.
fn aborted() -> RpcError {
    RpcError::new(RPC_DATABASE_ERROR, ABORTED)
}

impl NodeRegistration {
    fn chain(&self) -> Result<ChainHandle, RpcError> {
        let slot = self.0.chain.slot();
        let chain = slot.as_ref().map(|writer| writer.chain.clone());
        chain.ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Node chainman not found"))
    }
}

impl RegistrationNode for NodeRegistration {
    // Core: evo/providertx_service.cpp SnapshotChain
    fn snapshot(
        &self,
        pro_tx: Option<ProTxHash>,
        collateral: Option<OutPoint>,
    ) -> Result<RegistrationSnapshot, RpcError> {
        let read = self.chain()?.query_or_stop(move |q| {
            let at = q.chain.private_tip().map(|(tip, _)| tip);
            let tip = at.map(|tip| tip.id);
            let v19 = Deployment::Buried(BuriedDeployment::V19);
            let v19 = q.deployments.active_after(tip, v19);
            let active = |pos| q.deployments.try_active_after(tip, Deployment::Versionbits(pos));
            let (v24, shared_evo) =
                match (active(DeploymentPos::V24), active(DeploymentPos::EvoShares)) {
                    (Ok(v24), Ok(shared_evo)) => (v24, shared_evo),
                    (Err(e), _) | (_, Err(e)) => return Ok(Err(RpcError::Runtime(e.to_string()))),
                };
            let median_time_past =
                tip.and_then(|tip| q.chain.reader().entry(tip)).map_or(0, |entry| entry.mtp);
            let masternode = match pro_tx {
                Some(pro_tx) => match q.evo_view().dmn_list() {
                    Ok(list) => list.get(&pro_tx).cloned(),
                    Err(e) => return Ok(Err(RpcError::Runtime(e.to_string()))),
                },
                None => None,
            };
            let collateral_script = match collateral {
                Some(outpoint) => q
                    .evo_view()
                    .with_tip_coins(|coins| {
                        coins.coin(&outpoint).map(|coin| {
                            coin.filter(|coin| !coin.is_spent())
                                .map(|coin| coin.to_coin().script_pubkey().as_slice().to_vec())
                        })
                    })?
                    .transpose()
                    .map_err(|e| Fatal::new(e.to_string()))?
                    .flatten(),
                None => None,
            };
            Ok(Ok(RegistrationSnapshot {
                v19,
                v24,
                shared_evo,
                height: at.map_or(0, |tip| tip.height),
                median_time_past,
                masternode,
                collateral_script,
            }))
        });
        read.recv().ok().and_then(Result::ok).ok_or_else(aborted)?
    }

    // Core: evo/providertx_service.cpp IPv4OptionalActive
    fn ipv4_optional(&self) -> Result<bool, RpcError> {
        let read = self.chain()?.query(|q| {
            let next = q.chain.private_tip().map_or(0, |(tip, _)| tip.height + 1);
            ipv4_optional_active_at(q.chain.params(), next)
        });
        read.recv().map_err(|_| aborted())
    }

    // Core: evo/providertx_service.cpp Preflight
    fn check_special_tx(&self, tx: &TxRef) -> Result<(), SpecialTxRefusal> {
        let chain = self.chain().map_err(SpecialTxRefusal::Failed)?;
        let (sender, verdict) = reply();
        let tx = Arc::clone(tx);
        let _ = chain.send(ChainCommand::Mempool(Box::new(move |turn| {
            let verdict = match preflight(turn, &tx) {
                Ok(verdict) => verdict,
                Err(AdmissionFault::Unavailable(what) | AdmissionFault::DbError(what)) => {
                    Err(SpecialTxRefusal::Failed(RpcError::Runtime(what)))
                }
                Err(AdmissionFault::Fatal(fault)) => return Err(fault),
            };
            Ok(MempoolCompletion {
                uncache: Vec::new(),
                reply: Box::new(move || sender.send(verdict)),
            })
        })));
        verdict.recv().unwrap_or_else(|_| Err(SpecialTxRefusal::Failed(aborted())))
    }

    // Core: evo/providertx_service.cpp Broadcast
    fn broadcast(&self, tx: &TxRef) -> Result<(), RpcError> {
        submit_transaction(&*self.0.chain, &self.0, tx, DEFAULT_MAX_RAW_TX_FEE_RATE, false)
    }
}

fn preflight(
    turn: &mut MempoolTurn<'_>,
    tx: &TxRef,
) -> Result<Result<(), SpecialTxRefusal>, AdmissionFault> {
    if !turn.deployment_active_after(Deployment::Buried(BuriedDeployment::Dip0003))? {
        return Ok(Err(SpecialTxRefusal::Dip3NotActive {
            activation_height: turn.params().consensus.dip0003_height.to_u32(),
            tip_height: turn.tip_height(),
        }));
    }
    let rules = turn.special_tx_rules()?;
    Ok(check_special_tx_at_tip(turn, tx, rules)?.map_err(SpecialTxRefusal::Rejected))
}

#[cfg(test)]
mod tests {
    use dash_clock::{Clock, MockClock};
    use dash_consensus::Tx;
    use dash_primitives::{Transaction, TxHash, TxType};
    use dashd_chainstate::chain::{
        MemBlockFiles, NoFlush, NullConnector, RecordingAbort, genesis_block,
    };

    use super::*;
    use crate::chain::Chain;
    use crate::chain::tests::{fresh, imported, regtest, startup_over};

    /// The reads and the check over regtest's genesis, where neither DIP3 nor V24 is active, and
    /// Core's error for each call without a chain.
    #[test]
    fn a_registration_reads_the_node_at_its_tip() {
        let params = regtest();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let mut v =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .unwrap();
        startup_over(&mut v, Box::new(NullConnector), Box::new(NoFlush));
        imported(&mut v);
        let slot = Arc::new(ChainSlot::default());
        let node = NodeRegistration(NodeBroadcast {
            chain: Arc::clone(&slot),
            net: Arc::default(),
        });
        let tx = Transaction::new(3, TxType::ProviderRegister, vec![], vec![], 0, vec![]);
        let tx: TxRef = Arc::new(Tx::new(tx));
        let missing = RpcError::new(RPC_INTERNAL_ERROR, "Node chainman not found");
        assert_eq!(node.snapshot(None, None).unwrap_err(), missing);
        assert_eq!(node.ipv4_optional(), Err(missing.clone()));
        let refusal = node.check_special_tx(&tx).unwrap_err();
        assert_eq!(RpcError::from(refusal), missing);

        slot.attach(v.handle(), v.signals(), None, None, None);
        let unknown = OutPoint::new(TxHash::from([7; 32]), 0);
        let no_masternode = ProTxHash::from([7; 32]);
        for (pro_tx, collateral) in [(None, None), (Some(no_masternode), Some(unknown))] {
            let snapshot = node.snapshot(pro_tx, collateral).unwrap();
            assert!(snapshot.v19, "regtest has V19 from its first block");
            assert!(!snapshot.v24 && !snapshot.shared_evo);
            let genesis = i64::from(genesis_block(&params).header().raw().time());
            assert_eq!((snapshot.height, snapshot.median_time_past), (0, genesis));
            assert!(snapshot.masternode.is_none() && snapshot.collateral_script.is_none());
        }
        let ipv4_optional = params.consensus.ipv4_optional_height.to_u32();
        assert_eq!(node.ipv4_optional(), Ok(ipv4_optional <= 1));
        let refusal = node.check_special_tx(&tx).unwrap_err();
        let activation = params.consensus.dip0003_height.to_u32();
        assert!(
            matches!(
                refusal,
                SpecialTxRefusal::Dip3NotActive { activation_height, tip_height: Some(0) }
                    if activation_height == activation
            ),
            "{refusal:?}"
        );
        // The slot has no mempool, so the broadcast is Core's without one.
        assert!(node.broadcast(&tx).is_err());
        slot.detach();
        v.stop();
    }
}
