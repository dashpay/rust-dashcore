use std::sync::Arc;

use dash_chain::EntryView;
use dash_dml::{Dmn, MnList, ProTxHash};
use dash_p2p_core::GetQrInfo;
use dash_params::ChainSetup;
use dash_params::LlmqType;
use dash_primitives::BlockHash;
use dash_types::Numeric;
use dashd_chainstate::chain::{ChainQuery, ChainView};
use dashd_chainstate::llmq::facade::MembersFacade;
use dashd_masternode::active::{ActiveMasternode, ActiveState};
use dashd_masternode::meta::MasternodeMetaMan;
use dashd_rpc::UniValue;
use dashd_rpc::evo::{
    BlockArg, BlockFailure, DkgInfoFacts, DkgRole, EvoError, MnListAt, MnListDiffFacts,
    MnListRequest, NodeEvo, QuorumFacts, QuorumListFacts, QuorumRotationInfoFacts, SmlDiffFacts,
};
use dashd_rpc::masternode::{ActiveMnStatus, MnListTip, NodeMasternode};
use dashd_rpc::protocol::RpcError;

use super::ChainSlot;
use crate::p2p::evo_serve::qrinfo::NodeQrInfoVSource;
pub(crate) use recsig::RpcSigning;
pub use register::register_protx_commands;
pub(crate) use sign::RpcSign;

mod payments;
pub(crate) mod protx;
pub(crate) mod quorum;
pub(crate) mod recsig;
mod register;
mod sign;
#[cfg(all(test, feature = "dkg-runtime"))]
pub(crate) use quorum::{ConnBase, ConnRead, write_dkg_status};
pub(crate) mod sml;

/// V's built quorums, wherever they were built, and the chain's parameters.
#[derive(Clone)]
pub(super) struct QuorumCache {
    params: Arc<ChainSetup>,
    facade: Arc<MembersFacade>,
}

impl ChainSlot {
    pub(super) fn set_llmq_types(&self, params: &ChainSetup) {
        let _ = self.llmq_types.set(params.consensus.llmqs.iter().map(Numeric::to_base).collect());
    }

    /// The published view of a chain that has a tip: the masternode list and the tip height in
    /// it are of one publication, and reading them takes no turn on V. So a caller has an answer
    /// also while startup's activation runs, and after V stopped on an `AbortNode`, as in Core.
    pub(super) fn tip_view(&self) -> Option<Arc<ChainView>> {
        let view = self.slot().as_ref()?.chain.view();
        view.snap.has_tip().then_some(view)
    }

    pub fn set_meta(&self, meta: Arc<MasternodeMetaMan>) {
        let _ = self.meta.set(meta);
    }

    /// Step 7c on a masternode or an observer: what `quorum dkgstatus` reads outside V.
    pub fn set_dkg_status(&self, source: Arc<dyn DkgStatusSource>) {
        let _ = self.dkg.set(source);
    }

    /// Step 7c: the NetQuorum `quorum getdata` requests through.
    pub fn set_net_quorum(&self, net_quorum: crate::p2p::quorum_net::NodeNetQuorum) {
        *self.net_quorum.lock().unwrap_or_else(|p| p.into_inner()) = Some(net_quorum);
    }

    /// Step 7c: the caches of V's members facade.
    pub fn set_quorum_cache(&self, params: Arc<ChainSetup>, facade: Arc<MembersFacade>) {
        *self.quorum_cache.lock().unwrap_or_else(|p| p.into_inner()) = Some(QuorumCache {
            params,
            facade,
        });
    }

    #[cfg(test)]
    pub(crate) fn has_quorum_cache(&self) -> bool {
        self.quorum_cache.lock().unwrap().is_some()
    }

    /// The rate store step 7c gives the DKG runtime.
    #[cfg(feature = "dkg-runtime")]
    pub fn dkg_sim(&self) -> &Arc<dashd_quorums::dkg::runtime::SimRates> {
        &self.dkg_sim
    }

    /// Step 7c on a masternode: the active masternode `masternode status` reads.
    pub fn set_active(&self, active: Arc<ActiveMasternode>) {
        let _ = self.active.set(active);
    }
}

fn active_status(state: &ActiveState) -> ActiveMnStatus {
    ActiveMnStatus {
        outpoint: state.outpoint(),
        service: state.service.clone(),
        pro_tx_hash: state.pro_tx_hash.map(ProTxHash::from),
        state: state.state_string(),
        status: state.status(),
    }
}

impl NodeMasternode for ChainSlot {
    fn active_mn(&self) -> Option<ActiveMnStatus> {
        Some(active_status(&self.active.get()?.snapshot()))
    }

    fn tip_mn(&self, pro_tx_hash: &ProTxHash) -> Result<Option<Arc<Dmn>>, EvoError> {
        Ok(self.tip_list()?.get(pro_tx_hash).cloned())
    }

    fn tip_list(&self) -> Result<Arc<MnList>, EvoError> {
        let view = self.tip_view().ok_or(EvoError::Unavailable)?;
        Ok(Arc::clone(&view.mn_list))
    }

    fn tip_details(&self) -> Result<MnListTip, EvoError> {
        protx::tip_details(self)
    }
}

/// What `quorum dkgstatus` reads outside V: the context's `CDKGDebugManager`, the active
/// masternode's proTxHash and `CConnman`'s nodes.
pub trait DkgStatusSource: Send + Sync {
    /// `dkgdbgman->ToJson(detail)`: `time`, `timeStr` and `session`.
    // Core: v24.0.0 src/rpc/quorums.cpp:363-367, src/llmq/debug.cpp:126-152
    fn debug_json(&self, detail: i32) -> UniValue;
    /// `nodeman->GetProTxHash()` on a masternode, the null hash before its `Init`; `None` without
    /// `active_ctx`.
    // Core: v24.0.0 src/rpc/quorums.cpp:374
    fn active_pro_tx(&self) -> Option<[u8; 32]>;
    /// The verified proTxHash and `addr.ToStringAddrPort()` of each node `ForEachNode` visits, in
    /// table order.
    // Core: v24.0.0 src/rpc/quorums.cpp:400-405
    fn connected_pro_txs(&self) -> Vec<([u8; 32], String)>;
    /// `IsAllMembersConnectedEnabled(type)`, spork 21 now.
    // Core: v24.0.0 src/llmq/utils.cpp:754-756
    fn all_members_connected(&self, llmq_type: LlmqType) -> bool;
    /// `dkgdbgman.GetSessionCount()`, `quorum dkginfo`'s `active_dkgs`.
    // Core: v24.0.2 src/rpc/quorums.cpp:1046-1049, src/llmq/debug.cpp:121-124
    fn session_count(&self) -> usize;
}

impl NodeEvo for ChainSlot {
    fn permissive_bool(&self) -> bool {
        self.deprecated.get().is_some_and(|d| d.permissive_bool)
    }
    fn mn_list(&self, request: MnListRequest) -> Result<MnListAt, EvoError> {
        protx::list(self, request)
    }
    fn mn_list_diff(&self, base: BlockArg, block: BlockArg) -> Result<MnListDiffFacts, EvoError> {
        protx::list_diff(self, base, block)
    }
    fn sml_diff(
        &self,
        base: BlockArg,
        block: BlockArg,
        extended: Result<bool, RpcError>,
    ) -> Result<SmlDiffFacts, EvoError> {
        sml::diff(self, base, block, extended)
    }
    fn quorum_list(&self, count: Option<i32>) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError> {
        quorum::list(self, count)
    }
    fn quorum_list_extended(&self, height: Option<i32>) -> Result<Vec<QuorumListFacts>, EvoError> {
        quorum::list_extended(self, height)
    }
    fn llmq_type_known(&self, llmq_type: u8) -> bool {
        self.llmq_types.get().is_some_and(|types| types.contains(&llmq_type))
    }
    fn chainman_context(&self) -> Result<(), EvoError> {
        self.slot().is_some().then_some(()).ok_or(EvoError::ChainmanUnavailable)
    }
    fn llmq_context(&self) -> Result<(), EvoError> {
        quorum::llmq_context(self)
    }
    fn quorum_rotation_info(
        &self,
        block: BlockHash,
        extra_share: bool,
        bases: Vec<BlockHash>,
    ) -> Result<QuorumRotationInfoFacts, EvoError> {
        let req = GetQrInfo::new(bases, block, extra_share);
        sml::rotation_info(self, Arc::new(NodeQrInfoVSource), req)
    }
    fn quorum_info(
        &self,
        llmq_type: u8,
        hash: BlockHash,
        include_sk_share: bool,
    ) -> Result<QuorumFacts, EvoError> {
        quorum::info(self, llmq_type, hash, include_sk_share)
    }
    fn quorum_getdata(
        &self,
        node_id: i64,
        llmq_type: u8,
        quorum_hash: BlockHash,
        data_mask: u16,
        pro_tx_hash: ProTxHash,
    ) -> Result<bool, EvoError> {
        quorum::get_data(self, node_id, llmq_type, quorum_hash, data_mask, pro_tx_hash)
    }
    fn dkg_status(&self, detail: i32) -> Result<UniValue, EvoError> {
        quorum::dkg_status(self, detail)
    }
    fn dkg_sim_error(&self, kind: &str, rate: i32) -> Result<bool, EvoError> {
        quorum::dkg_sim_error(self, kind, rate)
    }
    fn quorum_member_of(
        &self,
        pro_tx_hash: ProTxHash,
        count: Option<i32>,
    ) -> Result<Option<Vec<QuorumListFacts>>, EvoError> {
        quorum::member_of(self, pro_tx_hash, count)
    }
    fn dkg_role(&self) -> Result<DkgRole, EvoError> {
        quorum::dkg_role(self)
    }
    fn dkg_info(&self, pro_tx_hash: Option<ProTxHash>) -> Result<DkgInfoFacts, EvoError> {
        quorum::dkg_info(self, pro_tx_hash)
    }
    fn evodb(
        &self,
        start: Option<BlockArg>,
        stop: Option<BlockArg>,
        repair: bool,
    ) -> Result<dash_dml::RecalcDiffsResult, EvoError> {
        use dashd_rpc::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER};
        let writer = self.slot().clone().ok_or(EvoError::Unavailable)?;
        let read = writer.chain.query(move |q| {
            let dip3 = q.chain.params().consensus.dip0003_height.to_u32() as i32;
            let reader = q.chain.reader();
            let err = |c, m: String| EvoError::Param(RpcError::new(c, m));
            let resolve = |arg: Option<BlockArg>, def: Option<_>, missing: &str, who: &str| {
                let id = match arg {
                    None => def.ok_or_else(|| err(RPC_INTERNAL_ERROR, missing.into()))?,
                    Some(arg) => reader
                        .lookup(&block_hash(q, &arg)?)
                        .filter(|&id| q.chain.active_contains_private(id))
                        .ok_or_else(|| {
                            err(
                                RPC_INVALID_PARAMETER,
                                format!("{who} block not found in active chain"),
                            )
                        })?,
                };
                Ok::<_, EvoError>((
                    id,
                    reader.entry(id).ok_or(EvoError::Unavailable)?.height as i32,
                ))
            };
            let dip3_id = q.chain.ancestor_private(dip3 as u32);
            let tip_id = q.chain.private_tip().map(|(t, _)| t.id);
            let (_, sh) = resolve(start, dip3_id, "Cannot find DIP0003 activation block", "Start")?;
            let (stop_id, eh) = resolve(stop, tip_id, "Cannot find chain tip", "Stop")?;
            if eh < sh {
                return Err(err(RPC_INVALID_PARAMETER, "stopBlock must be >= startBlock".into()));
            }
            let ev = q.evo_view();
            let rebuild = repair.then(|| ev.dml_rebuild(stop_id)).transpose()?;
            Ok((ev.pin_dml()?, rebuild, dip3, sh, eh, stop_id, reader.clone()))
        });
        let (pin, rebuild, dip3, sh, eh, stop_id, reader) =
            read.recv().map_err(|_| EvoError::Unavailable)??;
        let at = move |h: i32| {
            let id = reader.ancestor(stop_id, u32::try_from(h).ok()?)?;
            reader.entry(id).map(|e| e.hash)
        };
        let mut res = pin.run(move |r| match rebuild {
            None => dash_dml::verify_diffs(r, dip3, sh, eh, at, None),
            Some(b) => {
                let mut rebuild = |h, l: &dash_dml::MnList| b.rebuild(r, h, l);
                dash_dml::verify_diffs(r, dip3, sh, eh, at, Some(&mut rebuild))
            }
        })??;
        let rows = std::mem::take(&mut res.repaired);
        if !rows.is_empty() {
            let write = writer.chain.query(move |q| q.evo_view().write_mn_diffs(&rows));
            write.recv().map_err(|_| EvoError::Unavailable)??;
        }
        Ok(res)
    }
}

fn block_hash(q: &ChainQuery<'_>, arg: &BlockArg) -> Result<BlockHash, EvoError> {
    let tip = q.chain.private_tip().ok_or(EvoError::Unavailable)?.0.height as i32;
    arg.hash(tip, |height| {
        q.chain
            .ancestor_private(height as u32)
            .and_then(|id| q.chain.reader().entry(id))
            .map(|e| e.hash)
    })
}

fn block_index(
    q: &ChainQuery<'_>,
    arg: &BlockArg,
    hash: BlockHash,
    genesis_alias: bool,
) -> Result<EntryView, EvoError> {
    let reader = q.chain.reader();
    let id = if genesis_alias && hash == BlockHash::from([0; 32]) {
        q.chain.ancestor_private(0)
    } else {
        reader.lookup(&hash)
    };
    id.and_then(|id| reader.entry(id)).ok_or_else(|| arg.failure(BlockFailure::NotFound(hash)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Chain;
    use crate::chain::tests::{fresh, imported, regtest, startup_over};
    use crate::logging::Logger;
    use crate::rpc::{DeprecatedRpc, command_table};
    use crate::scheduler::Scheduler;
    use crate::shutdown::ShutdownState;
    use dash_clock::{Clock, MockClock};
    use dash_dml::ProTxHash;
    use dash_params::{ChainParamsBuilder, Network, Release};
    use dashd_chainstate::chain::{MemBlockFiles, NoFlush, NullConnector, RecordingAbort};
    use dashd_rpc::UniValue;
    use dashd_rpc::evo::BlockRef;
    use dashd_rpc::protocol::RPC_INTERNAL_ERROR;
    use dashd_rpc::request::JsonRpcRequest;

    #[test]
    fn node_registers_evo_and_connects_its_options() {
        let chain = Arc::new(ChainSlot::default());
        assert!(!chain.permissive_bool());
        let meta = Arc::new(MasternodeMetaMan::new());
        chain.set_meta(Arc::clone(&meta));
        assert!(Arc::ptr_eq(chain.meta.get().unwrap(), &meta));
        let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        let table = command_table(
            &params,
            &Arc::new(Logger::new()),
            &Arc::new(ShutdownState::new()),
            &Arc::new(MockClock::at(1_700_000_000)),
            (true, &Scheduler::new()),
            &chain,
            &Arc::default(),
            &Arc::default(),
            &Arc::default(),
            DeprecatedRpc {
                permissive_bool: true,
                ..Default::default()
            },
            "regtest".into(),
        );
        table.start();
        table.set_warmup_finished();
        assert!(chain.permissive_bool());
        assert!(chain.llmq_type_known(100));
        assert!(!chain.llmq_type_known(255));
        for (family, sub) in [("protx", "list"), ("quorum", "list")] {
            let error = table
                .execute(&JsonRpcRequest {
                    method: family.into(),
                    params: UniValue::Arr(vec![sub.into()]),
                    ..Default::default()
                })
                .unwrap_err();
            assert_eq!(error.code(), RPC_INTERNAL_ERROR);
        }
        let error = table
            .execute(&JsonRpcRequest {
                method: "masternode".into(),
                params: UniValue::Arr(vec!["status".into()]),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(
            error.to_object(),
            RpcError::new(RPC_INTERNAL_ERROR, "This node does not run an active masternode.")
                .to_object()
        );
    }

    /// `masternode status` reads each state of the active masternode as Core's
    /// `GetStateString()`, `GetStatus()`, `GetOutPoint()`, `GetService()` and `GetProTxHash()`.
    // Core: v24.0.2 src/active/masternode.cpp:67-110
    #[test]
    fn active_status_reads_each_state() {
        use dash_primitives::{OutPoint, TxHash};
        use dashd_masternode::active::State;
        let null = format!("{}-4294967295", "0".repeat(64));
        for (state, text, status) in [
            (State::WaitingForProtx, "WAITING_FOR_PROTX", "Waiting for ProTx to appear on-chain"),
            (State::PoseBanned, "POSE_BANNED", "Masternode was PoSe banned"),
            (State::Removed, "REMOVED", "Masternode removed from list"),
            (State::OperatorKeyChanged, "OPERATOR_KEY_CHANGED", "Operator key changed or revoked"),
            (State::ProtxIpChanged, "PROTX_IP_CHANGED", "IP address specified in ProTx changed"),
            (State::Ready, "READY", "Ready"),
            (
                State::SomeError,
                "ERROR",
                "Error. Local address does not match the address from ProTx",
            ),
        ] {
            let mut active = ActiveState {
                state,
                error: "Local address does not match the address from ProTx".into(),
                ..ActiveState::default()
            };
            let read = active_status(&active);
            assert_eq!((read.state, read.status.as_str()), (text, status));
            let outpoint = format!("{}-{}", read.outpoint.txid(), read.outpoint.index());
            assert_eq!((outpoint, read.pro_tx_hash), (null.clone(), None));
            assert_eq!(read.service.to_string(), "[::]:0");
            active.outpoint = Some(OutPoint::new(TxHash::from([3; 32]), 1));
            active.pro_tx_hash = Some([4; 32]);
            active.service = dash_netaddr::Service {
                addr: dash_netaddr::NetAddr::ipv4([127, 0, 0, 1]),
                port: 19899,
            };
            let read = active_status(&active);
            assert_eq!(read.outpoint, OutPoint::new(TxHash::from([3; 32]), 1));
            assert_eq!(read.pro_tx_hash, Some(ProTxHash::from([4; 32])));
            assert_eq!(read.service.to_string(), "127.0.0.1:19899");
        }
    }

    /// DK1-L3 r1 m1: a build without `dkg-runtime` answers `quorum dkgstatus` as before L3
    /// registered it, the `quorum` family's unknown-subcommand error, and never a Core-shaped
    /// object without `session`; BL-1053: `quorum dkginfo` likewise; C4-0: so does a valid
    /// `quorum dkgsimerror`.
    #[cfg(not(feature = "dkg-runtime"))]
    #[test]
    fn quorum_dkgstatus_without_a_dkg_source_answers_as_an_unknown_subcommand() {
        let chain = Arc::new(ChainSlot::default());
        let params = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        let table = command_table(
            &params,
            &Arc::new(Logger::new()),
            &Arc::new(ShutdownState::new()),
            &Arc::new(MockClock::at(1_700_000_000)),
            (true, &Scheduler::new()),
            &chain,
            &Arc::default(),
            &Arc::default(),
            &Arc::default(),
            DeprecatedRpc::default(),
            "regtest".into(),
        );
        table.start();
        table.set_warmup_finished();
        let quorum = |params: Vec<UniValue>| {
            table
                .execute(&JsonRpcRequest {
                    method: "quorum".into(),
                    params: UniValue::Arr(params),
                    ..Default::default()
                })
                .unwrap_err()
                .to_object()
        };
        let unknown = RpcError::new(-8, "Must be a valid command").to_object();
        assert_eq!(quorum(vec!["nosuchcommand".into()]), unknown);
        assert_eq!(quorum(vec!["dkgstatus".into()]), unknown);
        assert_eq!(quorum(vec!["dkgstatus".into(), 2.into()]), unknown);
        assert_eq!(quorum(vec!["dkginfo".into()]), unknown);
        assert_eq!(quorum(vec!["dkginfo".into(), "".into()]), unknown);
        assert_eq!(quorum(vec!["dkgsimerror".into(), "commit-omit".into(), 0.into()]), unknown);
    }

    #[test]
    fn adapters_validate_in_v_before_unavailable_data_reads() {
        let params = regtest();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let mut v =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .unwrap();
        startup_over(&mut v, Box::new(NullConnector), Box::new(NoFlush));
        imported(&mut v);
        let slot = ChainSlot::default();
        slot.attach(v.handle(), v.signals(), None, None, None);
        let arg = |name, value: &str, syntax| BlockArg {
            name,
            value_str: value.into(),
            syntax,
        };
        let bad = RpcError::Runtime("target syntax fixture".into());
        let bool_error = RpcError::new(-8, "extended fixture");
        let unknown_a = BlockHash::from([0xab; 32]);
        let unknown_b = BlockHash::from([0xcd; 32]);
        let base = || arg("baseBlock", &unknown_a.to_string(), Ok(BlockRef::Hash(unknown_a)));
        let block = || arg("block", &unknown_b.to_string(), Ok(BlockRef::Hash(unknown_b)));
        assert_eq!(
            slot.sml_diff(
                arg("baseBlock", "0", Ok(BlockRef::Height(0))),
                arg("block", "zz", Err(bad.clone())),
                Err(bool_error.clone())
            )
            .unwrap_err(),
            EvoError::Block {
                name: "baseBlock",
                value_str: "0".into(),
                failure: BlockFailure::BadArg
            }
        );
        assert_eq!(
            slot.sml_diff(base(), arg("block", "zz", Err(bad.clone())), Err(bool_error.clone()))
                .unwrap_err(),
            EvoError::Param(bad)
        );
        assert_eq!(
            slot.sml_diff(base(), block(), Err(bool_error.clone())).unwrap_err(),
            EvoError::Param(bool_error)
        );
        assert_eq!(
            slot.sml_diff(base(), block(), Ok(true)).unwrap_err(),
            base().failure(BlockFailure::NotFound(unknown_a))
        );
        let zero =
            || arg("baseBlock", &"0".repeat(64), Ok(BlockRef::Hash(BlockHash::from([0; 32]))));
        assert_eq!(
            slot.sml_diff(zero(), block(), Ok(false)).unwrap_err(),
            block().failure(BlockFailure::NotFound(unknown_b))
        );
        assert_eq!(
            slot.mn_list_diff(base(), arg("block", "zz", Err(RpcError::Runtime("syntax".into()))))
                .unwrap_err(),
            base().failure(BlockFailure::BadArg)
        );
        let genesis = v.handle().view().snap.tip.tip_hash;
        assert_eq!(
            slot.sml_diff(
                zero(),
                arg("block", &genesis.to_string(), Ok(BlockRef::Hash(genesis))),
                Ok(false)
            )
            .unwrap_err(),
            EvoError::Unavailable
        );
        assert_eq!(
            slot.mn_list(MnListRequest::Info {
                pro_tx_hash: ProTxHash::from([1; 32]),
                block: Some(unknown_b)
            })
            .unwrap_err(),
            EvoError::Block {
                name: "blockHash",
                value_str: unknown_b.to_string(),
                failure: BlockFailure::NotFound(unknown_b)
            }
        );
        assert_eq!(
            slot.mn_list(MnListRequest::Height {
                height: Some(0),
                mn_type: dashd_rpc::evo::MnListType::Registered,
                detailed: false
            })
            .unwrap_err(),
            EvoError::InvalidHeight
        );
        slot.detach();
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
        assert!(abort.messages().is_empty());
    }

    /// Without evo state V drops the `OnV` turn, and `protx diff` still answers its argument
    /// and lookup errors in Core's order before `Unavailable`.
    // Core: rpc/evo.cpp:1899-1903, evo/smldiff.cpp:159-193
    #[test]
    fn protx_diff_without_evo_state_answers_arguments_first() {
        let params = regtest();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let mut v =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .unwrap();
        startup_over(&mut v, Box::new(NullConnector), Box::new(NoFlush));
        imported(&mut v);
        assert!(v.handle().on_v(|_, _| ()).recv().is_err(), "V has no evo state");
        let slot = ChainSlot::default();
        slot.attach(v.handle(), v.signals(), None, None, None);
        let arg = |name, value: &str, syntax| BlockArg {
            name,
            value_str: value.into(),
            syntax,
        };
        let hash_arg =
            |name, hash: BlockHash| arg(name, &hash.to_string(), Ok(BlockRef::Hash(hash)));
        let syntax = RpcError::Runtime("block syntax fixture".into());
        let bool_error = RpcError::new(-8, "extended fixture");
        let unknown = BlockHash::from([0xab; 32]);
        let genesis = v.handle().view().snap.tip.tip_hash;
        let cases = [
            (
                arg("baseBlock", "0", Ok(BlockRef::Height(0))),
                hash_arg("block", genesis),
                Ok(false),
                EvoError::Block {
                    name: "baseBlock",
                    value_str: "0".into(),
                    failure: BlockFailure::BadArg,
                },
            ),
            (
                hash_arg("baseBlock", genesis),
                arg("block", "zz", Err(syntax.clone())),
                Err(bool_error.clone()),
                EvoError::Param(syntax),
            ),
            (
                hash_arg("baseBlock", unknown),
                hash_arg("block", genesis),
                Err(bool_error.clone()),
                EvoError::Param(bool_error),
            ),
            (
                hash_arg("baseBlock", unknown),
                hash_arg("block", genesis),
                Ok(true),
                hash_arg("baseBlock", unknown).failure(BlockFailure::NotFound(unknown)),
            ),
            (
                hash_arg("baseBlock", genesis),
                hash_arg("block", unknown),
                Ok(true),
                hash_arg("block", unknown).failure(BlockFailure::NotFound(unknown)),
            ),
            (
                hash_arg("baseBlock", genesis),
                hash_arg("block", genesis),
                Ok(true),
                EvoError::Unavailable,
            ),
        ];
        for (base, block, extended, want) in cases {
            assert_eq!(slot.sml_diff(base, block, extended).unwrap_err(), want);
        }
        slot.detach();
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
        assert!(abort.messages().is_empty());
    }

    /// `quorum info`'s context is the chain slot the read uses: absent before attach and after
    /// detach, present once the slot holds a chain.
    // Core: v24.0.3 src/rpc/quorums.cpp:297-300
    #[test]
    fn quorum_info_context_follows_the_chain_slot() {
        let params = regtest();
        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_296_688_662));
        let abort = Arc::new(RecordingAbort::default());
        let mut v =
            Chain::start(fresh(&params, &clock, &abort, Box::new(MemBlockFiles::default())))
                .unwrap();
        startup_over(&mut v, Box::new(NullConnector), Box::new(NoFlush));
        imported(&mut v);
        let slot = ChainSlot::default();
        assert_eq!(slot.llmq_context(), Err(EvoError::LlmqUnavailable));
        assert_eq!(slot.chainman_context(), Err(EvoError::ChainmanUnavailable));
        slot.attach(v.handle(), v.signals(), None, None, None);
        assert_eq!(slot.llmq_context(), Ok(()));
        assert_eq!(slot.chainman_context(), Ok(()));
        slot.detach();
        assert_eq!(slot.llmq_context(), Err(EvoError::LlmqUnavailable));
        assert_eq!(slot.chainman_context(), Err(EvoError::ChainmanUnavailable));
        assert!(v.stop().is_some_and(|exit| exit.fatal.is_none()));
        assert!(abort.messages().is_empty());
    }

    /// `quorum getdata` steps 6 and 7 on `ChainSlot`:
    /// - unset chain or net_quorum slot -> `LlmqUnavailable`, before the quorum lookup;
    /// - unknown quorum -> `QuorumNotFound` before any peer is consulted;
    /// - with a found quorum: verified peer -> `true`, same request again -> `false`,
    ///   unverified / not fully connected / disconnecting / unknown peer -> `false`.
    // Core: v24.0.7 src/rpc/quorums.cpp:913-915, 935-947
    #[test]
    fn quorum_getdata_slot_lookup_and_peer_routing() {
        use dash_p2p::{ConnectionType, Permissions};
        use dashd_masternode::sync::{MasternodeSync, NodeSyncNotifier};
        use dashd_p2p::fingerprint::{IdentityOptions, local_identity};
        use dashd_p2p::sim::Sim;
        use dashd_quorums::Role;

        struct QuietSync;
        impl NodeSyncNotifier for QuietSync {
            fn sync_reset(&self) {}
            fn sync_finished(&self) {}
        }

        let zero = ProTxHash::from([0; 32]);
        let unknown_quorum = BlockHash::from([0x11; 32]);

        // Unattached slot -> LlmqUnavailable.
        let empty = ChainSlot::default();
        assert_eq!(
            empty.quorum_getdata(0, 100, unknown_quorum, 1, zero),
            Err(EvoError::LlmqUnavailable)
        );

        // Load the first 155 blocks of the recorded feature_llmq_simplepose regtest chain
        // (height 155 mines the first LLMQ_TEST quorum).
        let vec_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../test-vectors/statedigest/regtest-v24/feature_llmq_simplepose/node0");
        let extract: serde_json::Value =
            serde_json::from_reader(std::fs::File::open(vec_dir.join("extract.json")).unwrap())
                .unwrap();
        let chain_args: Vec<String> = extract["chain_args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_owned())
            .collect();
        let raw =
            zstd::decode_all(std::fs::File::open(vec_dir.join("blocks.dat.zst")).unwrap()).unwrap();
        let (mut rest, mut blocks) = (raw.as_slice(), Vec::new());
        while blocks.len() <= 155 {
            let (header, tail) = rest.split_at(8);
            let size = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
            let (mut bytes, tail) = tail.split_at(size);
            let block = dash_consensus::primitives::decode_block(&mut bytes).expect("a block");
            blocks.push(Arc::new(block.into_value()));
            rest = tail;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut argv: Vec<&str> = chain_args.iter().map(String::as_str).collect();
        argv.extend(["-connect=0", "-dnsseed=0", "-assumevalid=0"]);
        let mut node = crate::p2p::amb::node(dir.path(), &argv);
        node.stop_net();
        let chain = node.chain().unwrap();
        for b in &blocks[1..=155] {
            let r = chain.handle().process_block(Arc::clone(b), true, None, true).recv();
            assert!(r.is_ok_and(|r| r.accepted), "accepted block");
        }

        let slot = ChainSlot::default();
        slot.attach(chain.handle(), chain.signals(), None, None, None);
        let groups = slot.quorum_list(None).unwrap();
        let found_hash = groups
            .iter()
            .find(|g| g.type_name == "llmq_test")
            .and_then(|g| g.quorums.first())
            .copied()
            .expect("a mined llmq_test quorum");
        let llmq_type = LlmqType::LlmqTest.to_base();

        // The unset net_quorum slot answers before the quorum lookup, as Core's Ensure* calls
        // come before GetQuorum.
        assert_eq!(
            slot.quorum_getdata(0, llmq_type, unknown_quorum, 1, zero),
            Err(EvoError::LlmqUnavailable)
        );
        // Found quorum with unset net_quorum slot -> LlmqUnavailable.
        assert_eq!(
            slot.quorum_getdata(0, llmq_type, found_hash, 1, zero),
            Err(EvoError::LlmqUnavailable)
        );

        // Node's own ChainSlot got set_net_quorum in step 7c (unknown peer -> false, not LlmqUnavailable).
        assert_eq!(
            node.rpc_chain().quorum_getdata(9999, llmq_type, found_hash, 1, zero),
            Ok(false)
        );

        // Wire a NodeNetQuorum over a sim NetCore with verified, unverified, not-connected,
        // and disconnecting peers.
        let params = Arc::new(node.params().chain.clone());
        let identity = local_identity(&params, &IdentityOptions::new()).unwrap();
        let sim = Sim::new(Arc::clone(&params), identity);
        let verified = sim.connect(1, ConnectionType::Inbound, Permissions::NONE);
        verified.handle.set_successfully_connected_for_tests();
        assert!(sim.core.try_mark_verified(verified.handle.id(), [0x11; 32], [0x21; 32]));

        let unverified = sim.connect(2, ConnectionType::Inbound, Permissions::NONE);
        unverified.handle.set_successfully_connected_for_tests();

        let not_connected = sim.connect(3, ConnectionType::Inbound, Permissions::NONE);
        assert!(sim.core.try_mark_verified(not_connected.handle.id(), [0x13; 32], [0x23; 32]));

        let disconnecting = sim.connect(4, ConnectionType::Inbound, Permissions::NONE);
        disconnecting.handle.set_successfully_connected_for_tests();
        assert!(sim.core.try_mark_verified(disconnecting.handle.id(), [0x14; 32], [0x24; 32]));
        sim.core.disconnect(disconnecting.handle.id(), dash_p2p::Why::Discouraged);

        let clock: Arc<dyn Clock> = Arc::new(MockClock::at(1_700_000_000));
        let sync = Arc::new(MasternodeSync::new(Arc::clone(&clock), Box::new(QuietSync)));
        let sporks =
            crate::sporks::spork_manager(&dash_args::ArgsManager::new(), &params, clock).unwrap();
        let quorums = crate::init::quorums::init_node_quorums(
            &params,
            dir.path(),
            0,
            Default::default(),
            &mut None,
            &mut None,
        );
        let qnet = crate::p2p::quorum_net::quorum_net(
            &params,
            &quorums,
            chain.handle(),
            &sim.core,
            &sync,
            &sporks,
            None,
            Role::None,
        );
        let tracked = qnet.net_quorum.clone();
        slot.set_net_quorum(qnet.net_quorum);

        // Unknown LLMQ type maps as quorum info does.
        assert_eq!(
            slot.quorum_getdata(0, 1, found_hash, 1, zero),
            Err(EvoError::InvalidQuorumType)
        );

        // Found quorum + verified peer -> true, registered under the peer's verified proTxHash
        // with the call's type, hash, mask and proTxHash; duplicate request -> false.
        let pro_tx = ProTxHash::from([0x33; 32]);
        assert_eq!(
            slot.quorum_getdata(verified.handle.id(), llmq_type, found_hash, 3, pro_tx),
            Ok(true)
        );
        let key = dash_llmq::qdata::tracker::Key {
            pro_reg_tx: ProTxHash::from([0x11; 32]),
            we_requested: true,
            quorum_hash: found_hash,
            llmq_type: LlmqType::LlmqTest,
        };
        let req = tracked.with_tracker(|t| t.entry(&key).map(|e| e.req)).expect("registered");
        assert_eq!(
            (req.llmq_type, req.quorum_hash, req.data_mask, req.pro_tx, req.error),
            (
                LlmqType::LlmqTest,
                found_hash,
                3,
                pro_tx,
                dash_llmq::qdata::tracker::Request::ERROR_UNDEFINED
            )
        );
        assert_eq!(
            slot.quorum_getdata(verified.handle.id(), llmq_type, found_hash, 3, pro_tx),
            Ok(false)
        );
        // Unverified, not-fully-connected, disconnecting, and unknown peer -> false.
        assert_eq!(
            slot.quorum_getdata(unverified.handle.id(), llmq_type, found_hash, 1, zero),
            Ok(false)
        );
        assert_eq!(
            slot.quorum_getdata(not_connected.handle.id(), llmq_type, found_hash, 1, zero),
            Ok(false)
        );
        assert_eq!(
            slot.quorum_getdata(disconnecting.handle.id(), llmq_type, found_hash, 1, zero),
            Ok(false)
        );
        assert_eq!(slot.quorum_getdata(9999, llmq_type, found_hash, 1, zero), Ok(false));
        // Unknown quorum still returns QuorumNotFound with verified peer and net_quorum set.
        assert_eq!(
            slot.quorum_getdata(verified.handle.id(), llmq_type, unknown_quorum, 1, zero),
            Err(EvoError::QuorumNotFound)
        );

        slot.detach();
        node.shutdown();
    }
}
