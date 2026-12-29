use dash_dml::ProTxHash;
use dash_primitives::BlockHash;

use super::{
    DkgInfoFacts, DkgParticipation, DkgRole, EvoError, NodeEvo, QuorumFacts, parse_llmq_type,
};
use crate::UniValue;
use crate::blockchain::{get_hex, parse_hash_v};
use crate::core_write::TxJsonParams;
use crate::core_write::evo::{AddressMode, EvoNet, lazy_key};
use crate::core_write::sml::quorum_rotation_info_to_json;
use crate::descriptor::hex;
use crate::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RpcError};
use crate::request::{JsonRpcRequest, get_array, get_int_i32, get_int_i64, param, parse_bool_v};

// Core: rpc/quorums.cpp:80
pub(super) fn list(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let count = optional_int(param(&request.params, 0))?;
    if count.is_some_and(|count| count < -1) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "count can't be negative"));
    }
    let mut ret = UniValue::new_object();
    for group in evo.quorum_list(count).map_err(rpc_error)? {
        ret.push_kv_end(
            group.type_name,
            UniValue::Arr(
                group.quorums.iter().map(|hash| get_hex(hash.as_bytes()).into()).collect(),
            ),
        );
    }
    Ok(ret)
}

// Core: rpc/quorums.cpp:147
pub(super) fn list_extended(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let height = optional_int(param(&request.params, 0))?;
    let mut ret = UniValue::new_object();
    for group in evo.quorum_list_extended(height).map_err(rpc_error)? {
        let quorums = group
            .quorums
            .iter()
            .map(|quorum| {
                let mut details = UniValue::new_object();
                if quorum.rotated {
                    details.push_kv_end("quorumIndex", i64::from(quorum.index).into());
                }
                details.push_kv_end("creationHeight", i64::from(quorum.base_height).into());
                details
                    .push_kv_end("minedBlockHash", get_hex(quorum.mined_block.as_bytes()).into());
                details.push_kv_end("numValidMembers", (quorum.valid_count as u64).into());
                let ratio = if quorum.members.is_empty() {
                    0.0
                } else {
                    quorum.valid_count as f64 / quorum.members.len() as f64
                };
                details.push_kv_end("healthRatio", format!("{ratio:.2}").into());
                UniValue::Obj(vec![(get_hex(quorum.hash.as_bytes()), details)])
            })
            .collect();
        ret.push_kv_end(group.type_name, UniValue::Arr(quorums));
    }
    Ok(ret)
}

// Core: v24.0.3 src/rpc/quorums.cpp:258-316
pub(super) fn info(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let quorum = read_info(request, evo)?;
    Ok(info_json(&quorum, p, true))
}

/// `quorum memberof`: each scanned quorum with `pro_tx_hash` among its members, per enabled type
/// in `quorum list`'s order, with `IsValidMember` and `GetMemberIndex` (the first match).
// Core: v24.0.2 src/rpc/quorums.cpp:470-511
pub(super) fn member_of(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let hash: BlockHash = parse_hash_v(param(&request.params, 0), "proTxHash")?;
    let pro_tx_hash = ProTxHash::from(*hash.as_bytes());
    let count = optional_int(param(&request.params, 1))?;
    if count.is_some_and(|count| count <= 0) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "invalid scanQuorumsCount parameter"));
    }
    let groups = evo
        .quorum_member_of(pro_tx_hash, count)
        .map_err(rpc_error)?
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "masternode not found"))?;
    let mut ret = UniValue::new_array();
    for quorum in groups.iter().flat_map(|group| &group.quorums) {
        let Some(index) = quorum.members.iter().position(|(m, _)| m.pro_tx_hash == pro_tx_hash)
        else {
            continue;
        };
        let mut json = info_json(quorum, p, false);
        json.push_kv_end("isValidMember", quorum.members[index].1.into());
        json.push_kv_end("memberIndex", (index as i64).into());
        ret.push_back(json);
    }
    Ok(ret)
}

// Core: v24.0.3 src/rpc/quorums.cpp:297-311
pub(super) fn read_info(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
) -> Result<QuorumFacts, RpcError> {
    // Core: v24.0.3 src/rpc/quorums.cpp:297-300
    evo.llmq_context().map_err(rpc_error)?;
    let llmq_type = parse_llmq_type(param(&request.params, 0), evo)?;
    let hash = parse_hash_v(param(&request.params, 1), "quorumHash")?;
    let include = param(&request.params, 2);
    let include_sk_share =
        !include.is_null() && parse_bool_v(include, "includeSkShare", evo.permissive_bool())?;
    evo.quorum_info(llmq_type, hash, include_sk_share).map_err(rpc_error)
}

// Core: v24.0.0 src/rpc/quorums.cpp:336-454 quorum_dkgstatus
pub(super) fn dkg_status(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let detail = optional_int(param(&request.params, 0))?.unwrap_or(0);
    if !(0..=2).contains(&detail) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "invalid detail_level"));
    }
    evo.dkg_status(detail).map_err(rpc_error)
}

/// `quorum dkginfo`: the context gate, then the proTxHash (an empty string is the default, the
/// active masternode's own, which is null before its `Init`); with a null one there is neither a
/// `proTxHash` field nor `upcoming_dkgs`.
// Core: v24.0.2 src/rpc/quorums.cpp:1007-1175 quorum_dkginfo
pub(super) fn dkg_info(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let role = evo.dkg_role().map_err(rpc_error)?;
    // Core: v24.0.2 src/rpc/quorums.cpp:1043-1045
    if role == DkgRole::Neither {
        return Err(RpcError::new(
            RPC_INTERNAL_ERROR,
            "Only available in masternode or watch-only mode.",
        ));
    }
    // Core: v24.0.2 src/rpc/quorums.cpp:1085-1092
    let arg = param(&request.params, 0);
    let pro_tx_hash = if !arg.is_null() && !arg.get_str()?.is_empty() {
        let hash: BlockHash = parse_hash_v(arg, "proTxHash")?;
        ProTxHash::from(*hash.as_bytes())
    } else if let DkgRole::Masternode(own) = role {
        own
    } else {
        ProTxHash::from([0; 32])
    };
    let pro_tx_hash = (pro_tx_hash != ProTxHash::from([0; 32])).then_some(pro_tx_hash);
    let facts = evo.dkg_info(pro_tx_hash).map_err(rpc_error)?;
    Ok(dkg_info_json(pro_tx_hash, &facts))
}

/// `quorum rotationinfo`: `EnsureChainman`, `EnsureLLMQContext`, the request hash, `extraShare`,
/// `baseBlockHashes`, then `BuildQuorumRotationInfo(..., false)`.
// Core: v24.0.7 src/rpc/quorums.cpp:952-998
pub(super) fn rotation_info(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    p: &TxJsonParams,
    control: &dyn crate::server::NodeControl,
    _: Option<&dyn crate::core_write::CollateralTxLookup>,
) -> Result<UniValue, RpcError> {
    evo.chainman_context().map_err(rpc_error)?;
    evo.llmq_context().map_err(rpc_error)?;
    let block = parse_hash_v(param(&request.params, 0), "blockRequestHash")?;
    let extra = param(&request.params, 1);
    let extra_share = !extra.is_null() && parse_bool_v(extra, "extraShare", evo.permissive_bool())?;
    let bases = match param(&request.params, 2) {
        UniValue::Null => &[][..],
        b => get_array(b)?,
    };
    let bases = bases.iter().map(|v| parse_hash_v(v, "baseBlockHash")).collect::<Result<_, _>>()?;
    let facts = evo.quorum_rotation_info(block, extra_share, bases).map_err(rpc_error)?;
    quorum_rotation_info_to_json(&facts, p).map_err(|e| e.into_rpc_error(control))
}

// Core: v24.0.2 src/rpc/quorums.cpp:1048-1173
fn dkg_info_json(pro_tx_hash: Option<ProTxHash>, facts: &DkgInfoFacts) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("active_dkgs", (facts.active_dkgs as u64).into());
    ret.push_kv_end("next_dkg", i64::from(facts.next_dkg).into());
    let Some(pro_tx_hash) = pro_tx_hash else {
        return ret;
    };
    ret.push_kv_end("proTxHash", pro_tx_hash.to_string().into());
    let upcoming = facts
        .upcoming
        .iter()
        .map(|dkg| {
            let mut obj = UniValue::new_object();
            obj.push_kv_end("llmqType", i64::from(dkg.llmq_type).into());
            obj.push_kv_end("quorumIndex", i64::from(dkg.quorum_index).into());
            obj.push_kv_end("quorumHeight", i64::from(dkg.quorum_height).into());
            obj.push_kv_end("blocksUntilStart", i64::from(dkg.blocks_until_start).into());
            match &dkg.participation {
                DkgParticipation::PreV20 => {
                    obj.push_kv_end("known", false.into());
                    obj.push_kv_end(
                        "reason",
                        "pre-v20 quorum selection needs future quorum base block hash".into(),
                    );
                }
                DkgParticipation::NoPrediction => {
                    obj.push_kv_end("known", false.into());
                    obj.push_kv_end(
                        "reason",
                        "rotated quorum snapshots are not available yet".into(),
                    );
                }
                DkgParticipation::Known {
                    is_member,
                    work_height,
                    work_hash,
                } => {
                    obj.push_kv_end("known", true.into());
                    obj.push_kv_end("isMember", (*is_member).into());
                    obj.push_kv_end("workBlockHeight", i64::from(*work_height).into());
                    obj.push_kv_end("workBlockHash", work_hash.to_string().into());
                }
            }
            obj
        })
        .collect();
    ret.push_kv_end("upcoming_dkgs", UniValue::Arr(upcoming));
    ret
}

// Core: v24.0.2 src/rpc/quorums.cpp:870-894 quorum_dkgsimerror
pub(super) fn dkg_sim_error(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    let kind = param(&request.params, 0).get_str()?;
    let rate = get_int_i32(param(&request.params, 1))?;
    if !(0..=100).contains(&rate) {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "invalid rate. Must be between 0 and 100",
        ));
    }
    if !evo.dkg_sim_error(kind, rate).map_err(rpc_error)? {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "invalid type. See DKGError class implementation",
        ));
    }
    Ok(UniValue::Null)
}

/// `quorum getdata`: Send a QGETDATA message to the specified peer.
// Core: v24.0.7 src/rpc/quorums.cpp:894-950
pub(super) fn get_data(
    request: &JsonRpcRequest,
    evo: &dyn NodeEvo,
    _p: &TxJsonParams,
) -> Result<UniValue, RpcError> {
    const ENCRYPTED_CONTRIBUTIONS: u16 = 0x0002;
    // Core: v24.0.7 src/rpc/quorums.cpp:913-915
    evo.llmq_context().map_err(rpc_error)?;
    let node_id = get_int_i64(param(&request.params, 0))?;
    let llmq_type = parse_llmq_type(param(&request.params, 1), evo)?;
    let quorum_hash: BlockHash = parse_hash_v(param(&request.params, 2), "quorumHash")?;
    let data_mask = get_int_i32(param(&request.params, 3))? as u16;
    let mut pro_tx_hash = ProTxHash::from([0; 32]);
    if data_mask & ENCRYPTED_CONTRIBUTIONS != 0 {
        let arg = param(&request.params, 4);
        if arg.is_null() {
            return Err(RpcError::new(RPC_INVALID_PARAMETER, "proTxHash missing"));
        }
        let hash: BlockHash = parse_hash_v(arg, "proTxHash")?;
        pro_tx_hash = ProTxHash::from(*hash.as_bytes());
        if pro_tx_hash == ProTxHash::from([0; 32]) {
            return Err(RpcError::new(RPC_INVALID_PARAMETER, "proTxHash invalid"));
        }
    }
    Ok(evo
        .quorum_getdata(node_id, llmq_type, quorum_hash, data_mask, pro_tx_hash)
        .map_err(rpc_error)?
        .into())
}

/// A valid single-member share is the operator key; a multi-member one is the share the node
/// computed, which a node without the quorum's verification vector omits (for example an
/// observer that neither watched the DKG nor recovered the vector).
// Core: rpc/quorums.cpp:192
fn info_json(quorum: &QuorumFacts, p: &TxJsonParams, include_members: bool) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("height", i64::from(quorum.base_height).into());
    ret.push_kv_end("type", quorum.type_name.clone().into());
    ret.push_kv_end("quorumHash", get_hex(quorum.hash.as_bytes()).into());
    ret.push_kv_end("quorumIndex", i64::from(quorum.index).into());
    ret.push_kv_end("minedBlock", get_hex(quorum.mined_block.as_bytes()).into());
    if let Some(failures) = quorum.prev_failures {
        ret.push_kv_end("previousConsecutiveDKGFailures", i64::from(failures).into());
    }
    if include_members {
        ret.push_kv_end("members", members_json(quorum, p));
    }
    ret.push_kv_end("quorumPublicKey", hex(&quorum.quorum_pk).into());
    if include_members && let Some(sk) = &quorum.sk_share {
        ret.push_kv_end("secretKeyShare", hex(sk).into());
    }
    ret
}

fn members_json(quorum: &QuorumFacts, p: &TxJsonParams) -> UniValue {
    UniValue::Arr(
        quorum
            .members
            .iter()
            .enumerate()
            .map(|(i, (member, valid))| {
                let cold = &member.cold;
                let net = EvoNet::new(
                    &cold.net_info,
                    member.mn_type.0,
                    Some(cold.platform_p2p_port),
                    Some(cold.platform_http_port),
                );
                let mut ret = UniValue::new_object();
                ret.push_kv_end("proTxHash", member.pro_tx_hash.to_string().into());
                if p.service {
                    ret.push_kv_end("service", net.service());
                }
                ret.push_kv_end("addresses", net.addresses(AddressMode::FullState));
                ret.push_kv_end("pubKeyOperator", lazy_key(&cold.pub_key_operator));
                ret.push_kv_end("valid", (*valid).into());
                if *valid {
                    if quorum.single_member {
                        ret.push_kv_end("pubKeyShare", lazy_key(&cold.pub_key_operator));
                    } else if let Some(Some(share)) = quorum.pub_key_shares.get(i) {
                        ret.push_kv_end("pubKeyShare", hex(share).into());
                    }
                }
                ret
            })
            .collect(),
    )
}

fn optional_int(value: &UniValue) -> Result<Option<i32>, RpcError> {
    if value.is_null() {
        Ok(None)
    } else {
        get_int_i32(value).map(Some)
    }
}

fn rpc_error(error: EvoError) -> RpcError {
    error
        .into_rpc(|_| RpcError::new(RPC_INTERNAL_ERROR, "Unexpected block argument for quorum RPC"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evo::{
        BlockArg, MnListAt, MnListDiffFacts, MnListRequest, QuorumListFacts, SmlDiffFacts,
        UpcomingDkg, register_evo_commands,
    };
    use crate::protocol::RPC_TYPE_ERROR;
    use crate::request::find_value;
    use crate::server::RpcServer;
    use dash_consensus::BlsCtx;
    use dash_dml::Dmn;
    use dash_primitives::BlockHash;
    use std::sync::{Arc, Mutex};

    struct Node {
        permissive: bool,
        chainman: bool,
        context: bool,
        groups: Vec<QuorumListFacts>,
        asked: Mutex<Vec<String>>,
        gates: Mutex<Vec<&'static str>>,
        role: Mutex<DkgRole>,
        rotation: Mutex<Option<Result<crate::evo::QuorumRotationInfoFacts, EvoError>>>,
        getdata: Mutex<Option<Result<bool, EvoError>>>,
    }

    impl NodeEvo for Node {
        fn permissive_bool(&self) -> bool {
            self.permissive
        }
        fn mn_list(&self, _: MnListRequest) -> Result<MnListAt, EvoError> {
            Err(EvoError::Unavailable)
        }
        fn mn_list_diff(&self, _: BlockArg, _: BlockArg) -> Result<MnListDiffFacts, EvoError> {
            Err(EvoError::Unavailable)
        }
        fn sml_diff(
            &self,
            _: BlockArg,
            _: BlockArg,
            _: Result<bool, RpcError>,
        ) -> Result<SmlDiffFacts, EvoError> {
            Err(EvoError::Unavailable)
        }
        fn quorum_list(
            &self,
            count: Option<i32>,
        ) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError> {
            self.asked.lock().unwrap().push(format!("list {count:?}"));
            let hashes = |group: &QuorumListFacts| QuorumListFacts {
                type_name: group.type_name.clone(),
                quorums: group.quorums.iter().map(|q| q.hash).collect(),
            };
            Ok(self.groups.iter().map(hashes).collect())
        }
        fn quorum_list_extended(
            &self,
            height: Option<i32>,
        ) -> Result<Vec<QuorumListFacts>, EvoError> {
            self.asked.lock().unwrap().push(format!("extended {height:?}"));
            if height.is_some_and(|h| !(0..=10).contains(&h)) {
                Err(EvoError::HeightOutOfRange)
            } else {
                Ok(self.groups.clone())
            }
        }
        fn llmq_type_known(&self, llmq_type: u8) -> bool {
            llmq_type == 100
        }
        fn chainman_context(&self) -> Result<(), EvoError> {
            self.gates.lock().unwrap().push("chainman");
            if self.chainman {
                Ok(())
            } else {
                Err(EvoError::ChainmanUnavailable)
            }
        }
        fn llmq_context(&self) -> Result<(), EvoError> {
            self.gates.lock().unwrap().push("llmq");
            if self.context {
                Ok(())
            } else {
                Err(EvoError::LlmqUnavailable)
            }
        }
        fn quorum_rotation_info(
            &self,
            block: BlockHash,
            extra_share: bool,
            bases: Vec<BlockHash>,
        ) -> Result<crate::evo::QuorumRotationInfoFacts, EvoError> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("rotationinfo {block} {extra_share} {}", bases.len()));
            self.rotation.lock().unwrap().clone().unwrap_or_else(|| Ok(rotation_facts(extra_share)))
        }
        fn dkg_role(&self) -> Result<DkgRole, EvoError> {
            self.asked.lock().unwrap().push("dkgrole".into());
            Ok(*self.role.lock().unwrap())
        }
        fn dkg_info(&self, pro_tx_hash: Option<ProTxHash>) -> Result<DkgInfoFacts, EvoError> {
            self.asked.lock().unwrap().push(format!("dkginfo {pro_tx_hash:?}"));
            Ok(dkg_facts())
        }
        fn dkg_sim_error(&self, kind: &str, rate: i32) -> Result<bool, EvoError> {
            self.asked.lock().unwrap().push(format!("dkgsimerror {kind} {rate}"));
            Ok(SIM_KINDS.contains(&kind))
        }
        fn quorum_getdata(
            &self,
            node_id: i64,
            llmq_type: u8,
            quorum_hash: BlockHash,
            data_mask: u16,
            pro_tx_hash: ProTxHash,
        ) -> Result<bool, EvoError> {
            self.asked.lock().unwrap().push(format!(
                "getdata {node_id} {llmq_type} {quorum_hash} {data_mask} {pro_tx_hash}"
            ));
            self.getdata.lock().unwrap().clone().unwrap_or(Ok(true))
        }
        /// Listed: every member of a group's quorum, and proTxHash `[9; 32]`.
        fn quorum_member_of(
            &self,
            pro_tx_hash: ProTxHash,
            count: Option<i32>,
        ) -> Result<Option<Vec<QuorumListFacts>>, EvoError> {
            self.asked.lock().unwrap().push(format!("memberof {count:?}"));
            let member = self
                .groups
                .iter()
                .flat_map(|g| &g.quorums)
                .any(|q| q.members.iter().any(|(m, _)| m.pro_tx_hash == pro_tx_hash));
            let listed = member || pro_tx_hash == ProTxHash::from([9; 32]);
            Ok(listed.then(|| self.groups.clone()))
        }
        fn quorum_info(
            &self,
            llmq_type: u8,
            hash: BlockHash,
            include_sk_share: bool,
        ) -> Result<QuorumFacts, EvoError> {
            self.asked.lock().unwrap().push(format!("info {llmq_type} {hash} {include_sk_share}"));
            if llmq_type != 100 {
                return Err(EvoError::InvalidQuorumType);
            }
            self.groups
                .iter()
                .flat_map(|g| &g.quorums)
                .find(|q| q.hash == hash)
                .cloned()
                .map(|mut q| {
                    q.sk_share = q.sk_share.filter(|_| include_sk_share);
                    q
                })
                .ok_or(EvoError::QuorumNotFound)
        }
    }

    const SIM_KINDS: [&str; 7] = [
        "contribution-omit",
        "contribution-lie",
        "justify-omit",
        "justify-lie",
        "complain-lie",
        "commit-omit",
        "commit-lie",
    ];

    fn member() -> Arc<Dmn> {
        member_with(1)
    }

    /// A regular masternode whose proTxHash is `pro_tx` repeated.
    fn member_with(pro_tx: u8) -> Arc<Dmn> {
        let mut bytes = vec![pro_tx; 32];
        bytes.push(0);
        bytes.extend([2; 32]);
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(0u16.to_le_bytes());
        for n in [2i32, 1, 0, 0, 0, -1, -1] {
            bytes.extend(n.to_le_bytes());
        }
        bytes.extend(0u16.to_le_bytes());
        bytes.extend([0; 64 + 20 + 48 + 20]);
        bytes.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 2, 3, 4]);
        bytes.extend(19999u16.to_be_bytes());
        bytes.extend([0; 2 + 20]);
        bytes.extend(26656u16.to_le_bytes());
        bytes.extend(443u16.to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        let mut input = bytes.as_slice();
        let dmn = dash_dml::codec::core_disk::decode_dmn(&mut input).unwrap();
        assert!(input.is_empty());
        Arc::new(dmn)
    }

    fn quorum() -> QuorumFacts {
        QuorumFacts {
            type_name: "llmq_test".into(),
            rotated: true,
            base_height: 5,
            hash: BlockHash::from([1; 32]),
            index: 2,
            mined_block: BlockHash::from([2; 32]),
            prev_failures: Some(3),
            members: vec![(member(), true), (member(), false), (member(), true)],
            valid_count: 2,
            single_member: false,
            bls: BlsCtx::from_legacy(false),
            quorum_pk: [0; 48],
            pub_key_shares: vec![],
            sk_share: None,
        }
    }

    fn setup(permissive: bool, groups: Vec<QuorumListFacts>) -> (Arc<RpcServer>, Arc<Node>) {
        setup_context(permissive, groups, true)
    }

    fn setup_context(
        permissive: bool,
        groups: Vec<QuorumListFacts>,
        context: bool,
    ) -> (Arc<RpcServer>, Arc<Node>) {
        let node = Arc::new(Node {
            permissive,
            chainman: true,
            context,
            groups,
            asked: Mutex::default(),
            gates: Mutex::default(),
            role: Mutex::new(DkgRole::Neither),
            rotation: Mutex::default(),
            getdata: Mutex::default(),
        });
        let server = Arc::new(RpcServer::new(Arc::new(crate::testutil::FakeControl::default())));
        register_evo_commands(&server, node.clone(), params(false), None, None);
        server.start();
        server.set_warmup_finished();
        (server, node)
    }

    fn params(service: bool) -> TxJsonParams {
        TxJsonParams {
            key_io: crate::testutil::regtest(),
            service,
        }
    }

    fn call(server: &RpcServer, method: &str, args: &str) -> Result<UniValue, RpcError> {
        server.execute(&JsonRpcRequest {
            method: method.into(),
            params: UniValue::read(args.as_bytes()).unwrap(),
            ..Default::default()
        })
    }

    fn error(server: &RpcServer, method: &str, args: &str, code: i32, text: &str) {
        assert_eq!(
            call(server, method, args).unwrap_err().to_object(),
            RpcError::new(code, text).to_object(),
            "{method} {args}"
        );
    }

    fn field<'a>(value: &'a UniValue, name: &str) -> &'a UniValue {
        let UniValue::Obj(fields) = value else {
            panic!("{}", value.write())
        };
        find_value(fields, name)
    }

    #[test]
    fn quorum_list_parameters_and_order() {
        let first = quorum();
        let mut second = first.clone();
        second.hash = BlockHash::from(std::array::from_fn(|i| i as u8));
        let (server, node) = setup(
            false,
            vec![
                QuorumListFacts {
                    type_name: "z".into(),
                    quorums: vec![first.clone(), second.clone()],
                },
                QuorumListFacts {
                    type_name: "a".into(),
                    quorums: vec![],
                },
            ],
        );
        let second_hash = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
        let expected = format!(r#"{{"z":["{}","{second_hash}"],"a":[]}}"#, first.hash);
        for (args, count) in [
            ("[]", "None"),
            ("[null]", "None"),
            ("[-1]", "Some(-1)"),
            ("[0]", "Some(0)"),
            ("[1]", "Some(1)"),
            ("[25]", "Some(25)"),
        ] {
            assert_eq!(call(&server, "quorum list", args).unwrap().write(), expected);
            assert_eq!(node.asked.lock().unwrap().last().unwrap(), &format!("list {count}"));
        }
        for (method, args) in [
            ("quorum", r#"["list",1]"#),
            ("quorum", r#"{"command":"list","count":1}"#),
            ("quorum list", r#"{"count":1}"#),
        ] {
            assert_eq!(call(&server, method, args).unwrap().write(), expected);
        }
        error(&server, "quorum list", "[-2]", -8, "count can't be negative");
    }

    #[test]
    fn quorum_integer_and_dispatch_errors() {
        let (server, _) = setup(false, vec![]);
        for method in ["quorum list", "quorum listextended"] {
            for args in ["[1.0]", "[1e0]", "[1.5]", "[2147483648]", "[-2147483649]"] {
                error(&server, method, args, -1, "JSON integer out of range");
            }
            error(&server, method, "[null,null]", -1, dash_rpc_spec::command(method).unwrap().help);
            for (value, kind) in
                [(r#""x""#, "string"), ("true", "bool"), ("[]", "array"), ("{}", "object")]
            {
                let name = if method.ends_with("listextended") {
                    "height"
                } else {
                    "count"
                };
                error(
                    &server,
                    method,
                    &format!("[{value}]"),
                    -3,
                    &format!(
                        "Wrong type passed:\n{{\n    \"Position 1 ({name})\": \"JSON value of type {kind} is not of expected type number\"\n}}"
                    ),
                );
            }
        }
        for args in ["[]", "[100]", r#"[100,"x",false,1]"#] {
            error(
                &server,
                "quorum info",
                args,
                -1,
                dash_rpc_spec::command("quorum info").unwrap().help,
            );
        }
        for value in ["1.5", "1e0", "2147483648"] {
            error(
                &server,
                "quorum info",
                &format!(r#"[{value},"x"]"#),
                -1,
                "JSON integer out of range",
            );
        }
        for (value, kind) in [
            ("null", "null"),
            (r#""x""#, "string"),
            ("true", "bool"),
            ("[]", "array"),
            ("{}", "object"),
        ] {
            error(
                &server,
                "quorum info",
                &format!(r#"[{value},"x"]"#),
                -3,
                &format!(
                    "Wrong type passed:\n{{\n    \"Position 1 (llmqType)\": \"JSON value of type {kind} is not of expected type number\"\n}}"
                ),
            );
        }
        for (value, kind) in
            [("null", "null"), ("1", "number"), ("true", "bool"), ("[]", "array"), ("{}", "object")]
        {
            error(
                &server,
                "quorum info",
                &format!("[100,{value}]"),
                -3,
                &format!(
                    "Wrong type passed:\n{{\n    \"Position 2 (quorumHash)\": \"JSON value of type {kind} is not of expected type string\"\n}}"
                ),
            );
        }
    }

    #[test]
    fn quorum_extended_heights_and_health() {
        let q = quorum();
        let (server, node) = setup(
            false,
            vec![QuorumListFacts {
                type_name: q.type_name.clone(),
                quorums: vec![q.clone()],
            }],
        );
        let expected = format!(
            r#"{{"llmq_test":[{{"{}":{{"quorumIndex":2,"creationHeight":5,"minedBlockHash":"{}","numValidMembers":2,"healthRatio":"0.67"}}}}]}}"#,
            q.hash, q.mined_block
        );
        for (args, height) in [
            ("[]", "None"),
            ("[null]", "None"),
            ("[0]", "Some(0)"),
            ("[5]", "Some(5)"),
            ("[10]", "Some(10)"),
            (r#"{"height":5}"#, "Some(5)"),
        ] {
            assert_eq!(call(&server, "quorum listextended", args).unwrap().write(), expected);
            assert_eq!(node.asked.lock().unwrap().last().unwrap(), &format!("extended {height}"));
        }
        for args in ["[-1]", "[11]"] {
            error(&server, "quorum listextended", args, -8, "Block height out of range");
        }
        let mut empty = q;
        empty.rotated = false;
        empty.members.clear();
        empty.valid_count = 0;
        let (server, _) = setup(
            false,
            vec![QuorumListFacts {
                type_name: "empty".into(),
                quorums: vec![empty],
            }],
        );
        let result = call(&server, "quorum listextended", "[]").unwrap().write();
        assert!(result.contains(r#""numValidMembers":0,"healthRatio":"0.00""#));
        assert!(!result.contains("quorumIndex"));
    }

    #[test]
    fn quorum_info_members_and_observer_shares() {
        let mut q = quorum();
        for service in [false, true] {
            let result = info_json(&q, &params(service), true);
            let text = result.write();
            assert!(text.starts_with(&format!(r#"{{"height":5,"type":"llmq_test","quorumHash":"{}","quorumIndex":2,"minedBlock":"{}","previousConsecutiveDKGFailures":3,"members":["#, q.hash, q.mined_block)));
            let UniValue::Arr(members) = field(&result, "members") else {
                panic!()
            };
            assert_eq!(members.len(), 3);
            assert_eq!(field(&members[1], "valid"), &false.into());
            assert_eq!(text.contains(r#""service":"1.2.3.4:19999""#), service);
            assert!(text.contains(r#""addresses":{"core_p2p":["1.2.3.4:19999"],"platform_https":["1.2.3.4:443"],"platform_p2p":["1.2.3.4:26656"]},"pubKeyOperator":"#));
            assert!(!text.contains("pubKeyShare"));
            assert!(!text.contains("secretKeyShare"));
        }
        q.single_member = true;
        q.members.truncate(1);
        q.valid_count = 1;
        q.rotated = false;
        q.prev_failures = None;
        let result = info_json(&q, &params(false), true);
        let UniValue::Arr(members) = field(&result, "members") else {
            panic!()
        };
        assert_eq!(field(&members[0], "pubKeyShare"), field(&members[0], "pubKeyOperator"));
        assert!(!result.write().contains("previousConsecutiveDKGFailures"));
        q.members[0].1 = false;
        assert!(!info_json(&q, &params(false), true).write().contains("pubKeyShare"));
    }

    #[test]
    fn quorum_info_member_shares_and_requested_secret_share() {
        let mut q = quorum();
        q.pub_key_shares = vec![Some([3; 48]), Some([9; 48]), None];
        q.sk_share = Some([5; 32]);
        let result = info_json(&q, &params(false), true);
        let UniValue::Arr(members) = field(&result, "members") else {
            panic!()
        };
        assert_eq!(field(&members[0], "pubKeyShare"), &hex(&[3; 48]).into());
        assert!(!members[1].write().contains("pubKeyShare"));
        assert!(!members[2].write().contains("pubKeyShare"));
        assert!(result.write().ends_with(&format!(
            r#""quorumPublicKey":"{}","secretKeyShare":"{}"}}"#,
            hex(&[0; 48]),
            hex(&[5; 32])
        )));
        let (server, node) = setup(
            false,
            vec![QuorumListFacts {
                type_name: q.type_name.clone(),
                quorums: vec![q.clone()],
            }],
        );
        for (tail, shown) in [("", false), (",null", false), (",false", false), (",true", true)] {
            let text = call(&server, "quorum info", &format!(r#"[100,"{}"{tail}]"#, q.hash))
                .unwrap()
                .write();
            assert_eq!(text.contains("secretKeyShare"), shown, "{tail}");
            assert!(text.contains(&hex(&[3; 48])));
        }
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("info 100 {} true", q.hash)
        );
    }

    #[test]
    fn quorum_info_hash_types_and_type_range() {
        let q = quorum();
        let (server, _) = setup(
            false,
            vec![QuorumListFacts {
                type_name: q.type_name.clone(),
                quorums: vec![q.clone()],
            }],
        );
        let expected = info_json(&q, &params(false), true);
        for tail in ["", ",null", ",false", ",true"] {
            assert_eq!(
                call(&server, "quorum info", &format!(r#"[100,"{}"{tail}]"#, q.hash)).unwrap(),
                expected
            );
        }
        assert_eq!(
            call(
                &server,
                "quorum info",
                &format!(r#"{{"quorumHash":"{}","llmqType":100}}"#, q.hash)
            )
            .unwrap(),
            expected
        );
        // Core: v24.0.3 src/rpc/quorums.cpp:50-57; test/functional/feature_llmq_signing.py:140
        for t in ["356", "-156", "256", "-1", "-0"] {
            error(
                &server,
                "quorum info",
                &format!(r#"[{t},"{}"]"#, q.hash),
                -1,
                "JSON integer out of range",
            );
        }
        error(
            &server,
            "quorum info",
            &format!(r#"{{"quorumHash":"{}","llmqType":356}}"#, q.hash),
            -1,
            "JSON integer out of range",
        );
        for t in [255, 0] {
            error(
                &server,
                "quorum info",
                &format!(r#"[{t},"{}"]"#, q.hash),
                -8,
                "invalid LLMQ type",
            );
        }
        error(
            &server,
            "quorum info",
            r#"[100,"x"]"#,
            -8,
            "quorumHash must be of length 64 (not 1, for 'x')",
        );
        let bad = "g".repeat(64);
        error(
            &server,
            "quorum info",
            &format!(r#"[100,"{bad}"]"#),
            -8,
            &format!("quorumHash must be hexadecimal string (not '{bad}')"),
        );
        error(
            &server,
            "quorum info",
            &format!(r#"[100,"{}"]"#, "0".repeat(64)),
            -8,
            "quorum not found",
        );
    }

    #[test]
    fn quorum_info_combined_invalid_parameters() {
        let q = quorum();
        let (server, node) = setup(
            false,
            vec![QuorumListFacts {
                type_name: q.type_name.clone(),
                quorums: vec![q.clone()],
            }],
        );
        for t in ["1.5", "-1", "-0", "356"] {
            error(
                &server,
                "quorum info",
                &format!(r#"[{t},"x","x"]"#),
                -1,
                "JSON integer out of range",
            );
        }
        for t in [255, 0] {
            for hash in ["x".to_string(), "0".repeat(64)] {
                for tail in ["", r#", "x""#, ", {}"] {
                    error(
                        &server,
                        "quorum info",
                        &format!(r#"[{t},"{hash}"{tail}]"#),
                        -8,
                        "invalid LLMQ type",
                    );
                }
            }
        }
        error(
            &server,
            "quorum info",
            r#"[100,"x","x"]"#,
            -8,
            "quorumHash must be of length 64 (not 1, for 'x')",
        );
        error(
            &server,
            "quorum info",
            &format!(r#"[100,"{}","x"]"#, "0".repeat(64)),
            -8,
            "includeSkShare must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.",
        );
        assert!(node.asked.lock().unwrap().is_empty());
        assert_eq!(
            call(&server, "quorum info", &format!(r#"[100,"{}"]"#, q.hash)).unwrap(),
            info_json(&q, &params(false), true)
        );
        assert_eq!(node.asked.lock().unwrap().as_slice(), [format!("info 100 {} false", q.hash)]);
        for error in
            [RpcError::new(-8, "invalid parameter"), RpcError::Runtime("read failed".into())]
        {
            assert_eq!(rpc_error(EvoError::Param(error.clone())).to_object(), error.to_object());
        }
    }

    // Core: v24.0.3 src/rpc/quorums.cpp:297-300
    #[test]
    fn quorum_info_context_precedes_parameter_errors() {
        let q = quorum();
        let groups = vec![QuorumListFacts {
            type_name: q.type_name.clone(),
            quorums: vec![q],
        }];
        let (missing, node) = setup_context(false, groups.clone(), false);
        // Numbers pass RPCHelpMan's type check and reach `read_info`. A bad type, one this mock
        // does not know, an out-of-range number, and a valid type with a bad hash are all the
        // context error.
        for args in [r#"[255,"x"]"#, r#"[0,"x"]"#, r#"[1.5,"x"]"#, r#"[356,"x"]"#, r#"[100,"x"]"#] {
            error(&missing, "quorum info", args, -32603, "Node LLMQ context not found");
        }
        // A JSON non-number is `RPCHelpMan`'s type check, before the handler.
        // Core: rpc/util.cpp:525-551
        error(
            &missing,
            "quorum info",
            r#"["nope","x"]"#,
            -3,
            "Wrong type passed:\n{\n    \"Position 1 (llmqType)\": \"JSON value of type string is not of expected type number\"\n}",
        );
        let request = JsonRpcRequest {
            params: UniValue::read(br#"["nope","x"]"#).unwrap(),
            ..Default::default()
        };
        assert_eq!(
            read_info(&request, node.as_ref()).unwrap_err().to_object(),
            RpcError::new(-32603, "Node LLMQ context not found").to_object()
        );
        assert!(node.asked.lock().unwrap().is_empty());
        let (present, node) = setup_context(false, groups, true);
        for t in [255, 0] {
            error(&present, "quorum info", &format!(r#"[{t},"x"]"#), -8, "invalid LLMQ type");
        }
        assert!(node.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn quorum_info_bool_forms_and_error_precedence() {
        for permissive in [false, true] {
            let q = quorum();
            let (server, _) = setup(
                permissive,
                vec![QuorumListFacts {
                    type_name: q.type_name.clone(),
                    quorums: vec![q.clone()],
                }],
            );
            for value in ["true", "false", "null", "1", "0", r#""YES""#, r#""no""#, r#""1""#] {
                let args = format!(r#"[100,"{}",{value}]"#, q.hash);
                if permissive || ["true", "false", "null"].contains(&value) {
                    assert_eq!(
                        call(&server, "quorum info", &args).unwrap(),
                        info_json(&q, &params(false), true)
                    );
                } else {
                    error(
                        &server,
                        "quorum info",
                        &args,
                        -8,
                        "includeSkShare must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.",
                    );
                }
            }
            for value in ["1.0", "1e0", "2147483648", r#""X""#, "[]", "{}", "2"] {
                let args = format!(r#"[100,"{}",{value}]"#, "0".repeat(64));
                let (code, message) = if !permissive {
                    (-8, "includeSkShare must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.".to_string())
                } else if ["1.0", "1e0", "2147483648"].contains(&value) {
                    (-1, "JSON integer out of range".to_string())
                } else {
                    let text = if value == r#""X""# {
                        "x"
                    } else if value == "2" {
                        "2"
                    } else {
                        ""
                    };
                    (
                        -8,
                        format!(
                            "includeSkShare must be true, false, yes, no, 1 or 0 (not '{text}')"
                        ),
                    )
                };
                error(&server, "quorum info", &args, code, &message);
            }
        }
    }

    /// The quorums of two types: `a` has a rotated quorum with members 4 (valid) and 5
    /// (invalid), and a plain one with member 6; `b` has a plain one with 5 (valid) at index 1.
    fn member_groups() -> Vec<QuorumListFacts> {
        let rotated = QuorumFacts {
            members: vec![(member_with(4), true), (member_with(5), false)],
            valid_count: 1,
            pub_key_shares: vec![Some([3; 48]), None],
            sk_share: Some([5; 32]),
            ..quorum()
        };
        let plain = |hash: u8, members: Vec<(Arc<Dmn>, bool)>| QuorumFacts {
            type_name: "b".into(),
            rotated: false,
            hash: BlockHash::from([hash; 32]),
            index: 0,
            prev_failures: None,
            valid_count: members.iter().filter(|(_, v)| *v).count(),
            members,
            ..quorum()
        };
        vec![
            QuorumListFacts {
                type_name: "a".into(),
                quorums: vec![rotated, plain(7, vec![(member_with(6), true)])],
            },
            QuorumListFacts {
                type_name: "b".into(),
                quorums: vec![plain(8, vec![(member_with(6), false), (member_with(5), true)])],
            },
        ]
    }

    fn keys(value: &UniValue) -> Vec<&str> {
        let UniValue::Obj(fields) = value else {
            panic!("{}", value.write())
        };
        fields.iter().map(|(k, _)| k.as_str()).collect()
    }

    /// Core's argument checks come first: the proTxHash, then the count, then the tip list.
    // Core: v24.0.2 src/rpc/quorums.cpp:476-490
    #[test]
    fn quorum_memberof_errors() {
        let (server, node) = setup(false, member_groups());
        let hex = |b: u8| format!("{b:02x}").repeat(32);
        for count in ["0", "-1", "-2147483648"] {
            let args = format!(r#"["{}",{count}]"#, hex(5));
            error(&server, "quorum memberof", &args, -8, "invalid scanQuorumsCount parameter");
        }
        assert!(node.asked.lock().unwrap().is_empty());
        error(
            &server,
            "quorum memberof",
            r#"["xx"]"#,
            -8,
            "proTxHash must be of length 64 (not 2, for 'xx')",
        );
        let help = dash_rpc_spec::command("quorum memberof").unwrap().help;
        error(&server, "quorum memberof", "[]", -1, help);
        error(&server, "quorum memberof", &format!(r#"["{}",1,2]"#, hex(5)), -1, help);
        for args in [format!(r#"["{}"]"#, hex(3)), format!(r#"["{}",2]"#, hex(3))] {
            error(&server, "quorum memberof", &args, -8, "masternode not found");
        }
    }

    /// A masternode in no, one or two quorums, across types in the scan's order, with Core's
    /// keys in order: `BuildQuorumInfo` without members, then `isValidMember` and `memberIndex`.
    // Core: v24.0.2 src/rpc/quorums.cpp:491-508, :192-245
    #[test]
    fn quorum_memberof_lists_each_quorum_with_the_member() {
        let (server, node) = setup(false, member_groups());
        let hex = |b: u8| format!("{b:02x}").repeat(32);
        let members = |b: u8, args: &str| {
            let reply = call(&server, "quorum memberof", &args.replace('@', &hex(b))).unwrap();
            reply.get_values().unwrap().into_iter().cloned().collect::<Vec<_>>()
        };
        assert!(members(9, r#"["@"]"#).is_empty());
        let four = members(4, r#"["@"]"#);
        assert_eq!(four.len(), 1);
        assert_eq!(
            keys(&four[0]),
            [
                "height",
                "type",
                "quorumHash",
                "quorumIndex",
                "minedBlock",
                "previousConsecutiveDKGFailures",
                "quorumPublicKey",
                "isValidMember",
                "memberIndex"
            ]
        );
        assert_eq!(
            four[0].write(),
            format!(
                r#"{{"height":5,"type":"llmq_test","quorumHash":"{}","quorumIndex":2,"minedBlock":"{}","previousConsecutiveDKGFailures":3,"quorumPublicKey":"{}","isValidMember":true,"memberIndex":0}}"#,
                BlockHash::from([1; 32]),
                BlockHash::from([2; 32]),
                "00".repeat(48)
            )
        );
        let five = members(5, r#"["@",3]"#);
        let summary = |entries: &[UniValue]| {
            entries
                .iter()
                .map(|e| {
                    format!(
                        "{} {} {}",
                        field(e, "quorumHash").get_str().unwrap()[..2].to_owned(),
                        field(e, "isValidMember").write(),
                        field(e, "memberIndex").write()
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(summary(&five), ["01 false 1", "08 true 1"]);
        assert_eq!(
            keys(&five[1]),
            [
                "height",
                "type",
                "quorumHash",
                "quorumIndex",
                "minedBlock",
                "quorumPublicKey",
                "isValidMember",
                "memberIndex"
            ]
        );
        assert_eq!(summary(&members(6, r#"{"proTxHash":"@"}"#)), ["07 true 0", "08 false 0"]);
        assert_eq!(
            *node.asked.lock().unwrap(),
            ["memberof None", "memberof None", "memberof Some(3)", "memberof None"]
        );
        let named = call(
            &server,
            "quorum",
            &format!(r#"{{"command":"memberof","proTxHash":"{}","scanQuorumsCount":3}}"#, hex(5)),
        );
        assert_eq!(named.unwrap().write(), UniValue::Arr(five).write());
    }

    fn dkg_facts() -> DkgInfoFacts {
        let known = |is_member| DkgParticipation::Known {
            is_member,
            work_height: 40,
            work_hash: BlockHash::from([4; 32]),
        };
        let upcoming = |llmq_type, quorum_index, participation| UpcomingDkg {
            llmq_type,
            quorum_index,
            quorum_height: 48 + quorum_index,
            blocks_until_start: 7 + quorum_index,
            participation,
        };
        DkgInfoFacts {
            active_dkgs: 2,
            next_dkg: 7,
            upcoming: vec![
                upcoming(100, 0, known(true)),
                upcoming(103, 1, DkgParticipation::NoPrediction),
                upcoming(104, 0, DkgParticipation::PreV20),
                upcoming(106, 0, known(false)),
            ],
        }
    }

    /// A node with neither context answers the gate's error for any argument of the right type,
    /// before the proTxHash is parsed; the server's type and count checks come first.
    // Core: v24.0.2 src/rpc/quorums.cpp:1043-1045; src/rpc/util.cpp:525-547
    #[test]
    fn quorum_dkginfo_gate_precedes_the_protxhash() {
        let (server, node) = setup(false, vec![]);
        let gate = "Only available in masternode or watch-only mode.";
        for args in [
            "[]".to_owned(),
            "[null]".to_owned(),
            r#"[""]"#.to_owned(),
            r#"["xx"]"#.to_owned(),
            format!(r#"["{}"]"#, "05".repeat(32)),
            r#"{"proTxHash":"xx"}"#.to_owned(),
        ] {
            error(&server, "quorum dkginfo", &args, -32603, gate);
        }
        error(&server, "quorum", r#"["dkginfo","xx"]"#, -32603, gate);
        error(&server, "quorum", r#"{"command":"dkginfo","proTxHash":"xx"}"#, -32603, gate);
        assert_eq!(node.asked.lock().unwrap().len(), 8);
        assert!(node.asked.lock().unwrap().iter().all(|a| a == "dkgrole"));
        node.asked.lock().unwrap().clear();
        *node.role.lock().unwrap() = DkgRole::Observer;
        for args in ["[5]", "[true]", "[{}]", "[[]]", r#"{"proTxHash":5}"#] {
            assert_eq!(call(&server, "quorum dkginfo", args).unwrap_err().code(), -3, "{args}");
        }
        let help = dash_rpc_spec::command("quorum dkginfo").unwrap().help;
        error(&server, "quorum dkginfo", r#"["",1]"#, -1, help);
        assert!(node.asked.lock().unwrap().is_empty());
    }

    /// The proTxHash: a non-empty argument is parsed as `ParseHashV` parses it, else the active
    /// masternode's own; a null one, given or the default, asks for no upcoming sessions.
    // Core: v24.0.2 src/rpc/quorums.cpp:1085-1092
    #[test]
    fn quorum_dkginfo_protxhash_argument() {
        let (server, node) = setup(false, vec![]);
        let hex = |b: u8| format!("{b:02x}").repeat(32);
        let observer = DkgRole::Observer;
        let before_init = DkgRole::Masternode(ProTxHash::from([0; 32]));
        let own = DkgRole::Masternode(ProTxHash::from([7; 32]));
        for role in [observer, before_init, own] {
            *node.role.lock().unwrap() = role;
            let too_short = "proTxHash must be of length 64 (not 2, for 'xx')";
            error(&server, "quorum dkginfo", r#"["xx"]"#, -8, too_short);
            error(&server, "quorum dkginfo", r#"{"proTxHash":"xx"}"#, -8, too_short);
            let z = "z".repeat(64);
            let not_hex = format!("proTxHash must be hexadecimal string (not '{z}')");
            error(&server, "quorum dkginfo", &format!(r#"["{z}"]"#), -8, &not_hex);
        }
        assert!(node.asked.lock().unwrap().iter().all(|a| a == "dkgrole"));
        let some = |b: u8| format!("dkginfo {:?}", Some(ProTxHash::from([b; 32])));
        let none = format!("dkginfo {:?}", None::<ProTxHash>);
        let given = format!(r#"["{}"]"#, hex(5));
        let zero = format!(r#"["{}"]"#, hex(0));
        let named = format!(r#"{{"proTxHash":"{}"}}"#, hex(5));
        for (role, args, asked) in [
            (observer, "[]", &none),
            (observer, "[null]", &none),
            (observer, r#"[""]"#, &none),
            (observer, &zero, &none),
            (observer, &given, &some(5)),
            (observer, &named, &some(5)),
            (before_init, "[]", &none),
            (before_init, r#"[""]"#, &none),
            (before_init, &given, &some(5)),
            (own, "[]", &some(7)),
            (own, "[null]", &some(7)),
            (own, r#"[""]"#, &some(7)),
            (own, &zero, &none),
            (own, &given, &some(5)),
            (own, &named, &some(5)),
        ] {
            *node.role.lock().unwrap() = role;
            node.asked.lock().unwrap().clear();
            call(&server, "quorum dkginfo", args).unwrap();
            assert_eq!(*node.asked.lock().unwrap(), ["dkgrole", asked.as_str()], "{role:?} {args}");
        }
        *node.role.lock().unwrap() = own;
        let squashed = format!(r#"{{"command":"dkginfo","proTxHash":"{}"}}"#, hex(5));
        assert_eq!(
            call(&server, "quorum", &squashed).unwrap().write(),
            call(&server, "quorum dkginfo", &given).unwrap().write()
        );
    }

    /// Core's keys in order: the count and `next_dkg`, then with a proTxHash the hash and each
    /// upcoming session, its membership known with the work block, or not with Core's reason.
    // Core: v24.0.2 src/rpc/quorums.cpp:1048-1173
    #[test]
    fn quorum_dkginfo_result_shape() {
        let (server, node) = setup(false, vec![]);
        *node.role.lock().unwrap() = DkgRole::Observer;
        assert_eq!(
            call(&server, "quorum dkginfo", "[]").unwrap().write(),
            r#"{"active_dkgs":2,"next_dkg":7}"#
        );
        let hex = |b: u8| format!("{b:02x}").repeat(32);
        let reply = call(&server, "quorum dkginfo", &format!(r#"["{}"]"#, hex(5))).unwrap();
        let entry = |t: u8, i: i32, tail: &str| {
            format!(
                r#"{{"llmqType":{t},"quorumIndex":{i},"quorumHeight":{},"blocksUntilStart":{},{tail}}}"#,
                48 + i,
                7 + i
            )
        };
        let known = |member: bool| {
            format!(
                r#""known":true,"isMember":{member},"workBlockHeight":40,"workBlockHash":"{}""#,
                hex(4)
            )
        };
        let expected = format!(
            r#"{{"active_dkgs":2,"next_dkg":7,"proTxHash":"{}","upcoming_dkgs":[{},{},{},{}]}}"#,
            hex(5),
            entry(100, 0, &known(true)),
            entry(
                103,
                1,
                r#""known":false,"reason":"rotated quorum snapshots are not available yet""#
            ),
            entry(
                104,
                0,
                r#""known":false,"reason":"pre-v20 quorum selection needs future quorum base block hash""#
            ),
            entry(106, 0, &known(false)),
        );
        assert_eq!(reply.write(), expected);
    }

    #[test]
    fn dkg_sim_error_server_checks_come_first_and_never_reach_the_node() {
        let (server, node) = setup(false, vec![]);
        let help = dash_rpc_spec::command("quorum dkgsimerror").unwrap().help;
        for args in ["[]", r#"["commit-omit"]"#, r#"["commit-omit", 0, 0]"#, r#"[5, "x", 0]"#] {
            assert_eq!(
                call(&server, "quorum dkgsimerror", args).unwrap_err().to_object(),
                RpcError::Runtime(help.into()).to_object(),
                "{args}"
            );
        }
        let position = |n: u8, name: &str, got: &str, want: &str| {
            format!(
                "\"Position {n} ({name})\": \"JSON value of type {got} is not of expected type {want}\""
            )
        };
        let type_pos = |got| position(1, "type", got, "string");
        let rate_pos = |got| position(2, "rate", got, "number");
        for (args, mismatch) in [
            ("[5, 0]", vec![type_pos("number")]),
            ("[null, 0]", vec![type_pos("null")]),
            (r#"[["commit-omit"], 0]"#, vec![type_pos("array")]),
            (r#"["commit-omit", "0"]"#, vec![rate_pos("string")]),
            (r#"["commit-omit", null]"#, vec![rate_pos("null")]),
            (r#"["commit-omit", true]"#, vec![rate_pos("bool")]),
            (r#"[5, 101]"#, vec![type_pos("number")]),
            (r#"["nosuchkind", "101"]"#, vec![rate_pos("string")]),
            (r#"[5, "x"]"#, vec![type_pos("number"), rate_pos("string")]),
        ] {
            let text = format!("Wrong type passed:\n{{\n    {}\n}}", mismatch.join(",\n    "));
            error(&server, "quorum dkgsimerror", args, RPC_TYPE_ERROR, &text);
        }
        for args in [
            r#"["commit-omit", 1.5]"#,
            r#"["commit-omit", 1e2]"#,
            r#"["commit-omit", 2147483648]"#,
            r#"["nosuchkind", -2147483649]"#,
        ] {
            assert_eq!(
                call(&server, "quorum dkgsimerror", args).unwrap_err().to_object(),
                RpcError::Runtime("JSON integer out of range".into()).to_object(),
                "{args}"
            );
        }
        assert!(node.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn dkg_sim_error_checks_the_rate_before_the_type() {
        let (server, node) = setup(false, vec![]);
        for args in [
            r#"["commit-omit", -1]"#,
            r#"["commit-omit", 101]"#,
            r#"["commit-omit", -2147483648]"#,
            r#"["commit-omit", 2147483647]"#,
            r#"["nosuchkind", -1]"#,
            r#"["nosuchkind", 101]"#,
        ] {
            error(
                &server,
                "quorum dkgsimerror",
                args,
                RPC_INVALID_PARAMETER,
                "invalid rate. Must be between 0 and 100",
            );
        }
        assert!(node.asked.lock().unwrap().is_empty());
        for rate in [0, 100] {
            let args = format!(r#"["commit-lie", {rate}]"#);
            assert_eq!(call(&server, "quorum dkgsimerror", &args).unwrap(), UniValue::Null);
        }
        assert_eq!(
            *node.asked.lock().unwrap(),
            ["dkgsimerror commit-lie 0", "dkgsimerror commit-lie 100"]
        );
    }

    #[test]
    fn dkg_sim_error_refuses_an_unknown_type_and_answers_null_for_each_known_one() {
        let (server, node) = setup(false, vec![]);
        let unknown = ["", "nosuchkind", "COMMIT-OMIT", " commit-omit", "commit_omit"];
        for kind in unknown {
            error(
                &server,
                "quorum dkgsimerror",
                &format!(r#"["{kind}", 0]"#),
                RPC_INVALID_PARAMETER,
                "invalid type. See DKGError class implementation",
            );
        }
        for kind in SIM_KINDS {
            let direct = call(&server, "quorum dkgsimerror", &format!(r#"["{kind}", 0]"#));
            assert_eq!(direct.unwrap(), UniValue::Null, "{kind}");
            let dispatched = call(&server, "quorum", &format!(r#"["dkgsimerror", "{kind}", 0]"#));
            assert_eq!(dispatched.unwrap(), UniValue::Null, "{kind}");
        }
        let asked: Vec<String> = unknown
            .into_iter()
            .chain(SIM_KINDS.into_iter().flat_map(|kind| [kind, kind]))
            .map(|kind| format!("dkgsimerror {kind} 0"))
            .collect();
        assert_eq!(*node.asked.lock().unwrap(), asked);
    }

    /// A failed `CHECK_NONFATAL` while printing answers Core's full message, with the node's
    /// identity, as `protx diff` does.
    #[test]
    fn quorum_rotationinfo_check_failure_answers_with_the_node_identity() {
        use dash_primitives::{AddrV2, NIEntry, NIPurpose, NetInfo, NetInfoV2, ServiceV2};
        let mut facts = rotation_facts(false);
        let entry = &mut facts.0.diff_tip.entries[0].entry;
        entry.mn_type.0 = crate::core_write::evo::MN_TYPE_EVO;
        let service = NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, 4]), 19999));
        entry.net_info =
            NetInfo::Extended(NetInfoV2::new(1, vec![(NIPurpose::CoreP2p, vec![service])]));
        let check =
            crate::core_write::sml::sml_diff_to_json(&facts.0.diff_tip, false, &params(true))
                .unwrap_err();
        assert_eq!(check.check, "obj.netInfo->HasEntries(NetInfoPurpose::PLATFORM_HTTPS)");
        let control = crate::testutil::FakeControl::default();
        let expected = check.into_rpc_error(&control);
        let (_, node) = setup(false, vec![]);
        *node.rotation.lock().unwrap() = Some(Ok(facts));
        let server = Arc::new(RpcServer::new(Arc::new(control)));
        register_evo_commands(&server, node, params(true), None, None);
        server.start();
        server.set_warmup_finished();
        let reply =
            call(&server, "quorum rotationinfo", &format!(r#"["{}"]"#, BlockHash::from([1; 32])));
        assert_eq!(reply.unwrap_err().to_object(), expected.to_object());
    }

    fn bare_commitment() -> dash_consensus::primitives::P2pCommitment {
        let bytes = crate::request::parse_hex(
            include_str!("../../tests/data/evo/bare-commitment-v3.hex").trim(),
        )
        .unwrap();
        dash_consensus::primitives::P2pCommitment::decode(&mut bytes.as_slice()).unwrap()
    }

    fn rotation_facts(extra_share: bool) -> crate::evo::QuorumRotationInfoFacts {
        use dash_consensus::ChainAncestry as _;
        use dash_dml::mnlistdiff::{MnListDiffError, QuorumKey};
        use dash_dml::qrinfo::{QrInfoParams, QrInfoRequest, QrInfoSource, build_qrinfo};
        use dash_dml::testkit::MemChain;
        use dash_evo::llmq::{
            MinedCommitment, MinedCommitmentReader, MinedFamily, MinedIndexEntry, QuorumSnapshot,
        };
        use dash_params::{ChainParamsBuilder, LlmqType, Network, Release};
        use dash_primitives::QuorumHash;

        let setup = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        let llmq_type = setup.consensus.llmq_type_dip0024_instant_send;
        let c = 24u32;
        let tip = 6 * c + 6;
        let req_h = 5 * c + 10;
        let mut chain = MemChain::new();
        let mut active = vec![chain.genesis()];
        for _ in 0..tip {
            active.push(chain.child(*active.last().unwrap()));
        }
        let mut dmn = (*member_with(7)).clone();
        dmn.mn_type.0 = 0;
        let mut cold = (*dmn.cold).clone();
        cold.version = 2;
        cold.script_payout = vec![
            0x76, 0xa9, 0x14, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0x88,
            0xac,
        ];
        dmn.cold = Arc::new(cold);
        let dmn = Arc::new(dmn);
        let entry = crate::evo::SmlEntryFacts {
            entry: dmn.to_sml_entry(),
            dmn,
        };

        struct FakeSrc {
            chain: MemChain,
            active: Vec<dash_consensus::BlockId>,
            entry: crate::evo::SmlEntryFacts,
        }
        impl MinedCommitmentReader for FakeSrc {
            type Error = dash_dml::StoreError;
            fn chain(&self) -> &dyn dash_consensus::ChainAncestry {
                &self.chain
            }
            fn mined_commitment(
                &self,
                _: LlmqType,
                _: &QuorumHash,
                _: dash_consensus::BlockId,
            ) -> Result<Option<MinedCommitment>, dash_dml::StoreError> {
                unreachable!()
            }
            fn mined_index(
                &self,
                _: LlmqType,
                family: MinedFamily,
                _: dash_consensus::BlockId,
                _: u32,
                limit: usize,
            ) -> Result<Vec<MinedIndexEntry>, dash_dml::StoreError> {
                let MinedFamily::Rotated {
                    quorum_index: 0,
                } = family
                else {
                    return Ok(Vec::new());
                };
                Ok(vec![MinedIndexEntry {
                    mined_height: 4 * 24 + 12,
                    base_height: 4 * 24,
                }]
                .into_iter()
                .take(limit)
                .collect())
            }
        }
        impl QrInfoSource for FakeSrc {
            type Error = dash_dml::StoreError;
            type Diff = SmlDiffFacts;
            fn lookup(&self, hash: &BlockHash) -> Option<dash_consensus::BlockId> {
                self.active.iter().copied().find(|id| self.chain.hash(*id) == *hash)
            }
            fn active_genesis(&self) -> Option<dash_consensus::BlockId> {
                Some(self.active[0])
            }
            fn active_tip(&self) -> Option<dash_consensus::BlockId> {
                self.active.last().copied()
            }
            fn in_active_chain(&self, _: dash_consensus::BlockId) -> bool {
                true
            }
            fn have_data(&self, _: dash_consensus::BlockId) -> bool {
                true
            }
            fn quorum_snapshot(
                &self,
                _: LlmqType,
                cycle: &BlockHash,
            ) -> Result<Option<Arc<QuorumSnapshot>>, dash_dml::StoreError> {
                let h = self.chain.header(self.lookup(cycle).unwrap()).height as i32;
                Ok(Some(Arc::new(QuorumSnapshot {
                    active_quorum_members: vec![true, false, true],
                    skip_list_mode: 1,
                    skip_list: vec![h],
                })))
            }
            fn mined(&self) -> &dyn MinedCommitmentReader<Error = dash_dml::StoreError> {
                self
            }
            fn commitment(&self, _: &QuorumKey) -> Result<Option<Vec<u8>>, dash_dml::StoreError> {
                Ok(Some(vec![1]))
            }
            fn mnlistdiff(
                &self,
                base: &BlockHash,
                block: &BlockHash,
            ) -> Result<SmlDiffFacts, MnListDiffError<dash_dml::StoreError>> {
                Ok(SmlDiffFacts {
                    base_hash_echo: *base,
                    block_hash: *block,
                    cbtx_hex: "00".into(),
                    merkle_tree_hex: "01".into(),
                    deleted: vec![],
                    entries: vec![self.entry.clone()],
                    deleted_quorums: vec![],
                    new_quorums: vec![],
                    roots: None,
                    cl_sigs: vec![],
                    bls: BlsCtx::BASIC,
                })
            }
        }
        let src = FakeSrc {
            chain,
            active,
            entry,
        };
        let params = QrInfoParams {
            llmq_type,
            params: setup.consensus.llmq(llmq_type).unwrap(),
            genesis_hash: src.chain.hash(src.active[0]),
        };
        let req = QrInfoRequest {
            base_block_hashes: &[],
            block_request_hash: src.chain.hash(src.active[req_h as usize]),
            extra_share,
        };
        let info = build_qrinfo(&src, &params, &req, false).unwrap();
        crate::evo::QuorumRotationInfoFacts(info, vec![bare_commitment()])
    }

    #[test]
    fn quorum_rotationinfo_gate_order_precedes_arguments() {
        let make = |chainman, context| {
            let node = Arc::new(Node {
                permissive: false,
                chainman,
                context,
                groups: vec![],
                asked: Mutex::default(),
                gates: Mutex::default(),
                role: Mutex::new(DkgRole::Neither),
                rotation: Mutex::default(),
                getdata: Mutex::default(),
            });
            let server =
                Arc::new(RpcServer::new(Arc::new(crate::testutil::FakeControl::default())));
            register_evo_commands(&server, node.clone(), params(false), None, None);
            server.start();
            server.set_warmup_finished();
            (server, node)
        };
        let (no_chainman, node) = make(false, false);
        error(&no_chainman, "quorum rotationinfo", r#"["bad"]"#, -32603, "Node chainman not found");
        assert_eq!(*node.gates.lock().unwrap(), ["chainman"]);
        let (no_llmq, node) = make(true, false);
        error(&no_llmq, "quorum rotationinfo", r#"["bad"]"#, -32603, "Node LLMQ context not found");
        assert_eq!(*node.gates.lock().unwrap(), ["chainman", "llmq"]);
    }

    #[test]
    fn quorum_rotationinfo_arguments_and_errors() {
        let h1 = BlockHash::from([1; 32]).to_string();
        let h2 = BlockHash::from([2; 32]).to_string();
        let bad_hex = "g".repeat(64);
        for permissive in [false, true] {
            let (server, node) = setup(permissive, vec![]);
            error(
                &server,
                "quorum rotationinfo",
                &format!(r#"["{bad_hex}"]"#),
                -8,
                &format!("blockRequestHash must be hexadecimal string (not '{bad_hex}')"),
            );
            error(
                &server,
                "quorum rotationinfo",
                r#"["abcd"]"#,
                -8,
                "blockRequestHash must be of length 64 (not 4, for 'abcd')",
            );
            assert_eq!(
                call(&server, "quorum rotationinfo", "[5]").unwrap_err().code(),
                RPC_TYPE_ERROR
            );
            // extraShare: omitted / null -> false, non-bool strict vs permissive
            for args in [format!(r#"["{h1}"]"#), format!(r#"["{h1}",null]"#)] {
                node.asked.lock().unwrap().clear();
                let reply = call(&server, "quorum rotationinfo", &args).unwrap();
                assert_eq!(*field(&reply, "extraShare"), false.into());
                assert_eq!(
                    node.asked.lock().unwrap().last().unwrap(),
                    &format!("rotationinfo {h1} false 0")
                );
            }
            let yes = call(&server, "quorum rotationinfo", &format!(r#"["{h1}","yes"]"#));
            if permissive {
                assert_eq!(*field(&yes.unwrap(), "extraShare"), true.into());
            } else {
                assert_eq!(
                    yes.unwrap_err().to_object(),
                    RpcError::new(-8, "extraShare must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.").to_object()
                );
            }
            // baseBlockHashes: omitted, null, [], non-array, bad entry after good one
            for args in [
                format!(r#"["{h1}",false]"#),
                format!(r#"["{h1}",false,null]"#),
                format!(r#"["{h1}",false,[]]"#),
            ] {
                node.asked.lock().unwrap().clear();
                call(&server, "quorum rotationinfo", &args).unwrap();
                assert_eq!(
                    node.asked.lock().unwrap().last().unwrap(),
                    &format!("rotationinfo {h1} false 0")
                );
            }
            assert_eq!(
                call(&server, "quorum rotationinfo", &format!(r#"["{h1}",false,{{}}]"#))
                    .unwrap_err()
                    .code(),
                RPC_TYPE_ERROR
            );
            error(
                &server,
                "quorum rotationinfo",
                &format!(r#"["{h1}",false,["{h2}","xx"]]"#),
                -8,
                "baseBlockHash must be of length 64 (not 2, for 'xx')",
            );
            node.asked.lock().unwrap().clear();
            call(&server, "quorum rotationinfo", &format!(r#"["{h1}",true,["{h2}"]]"#)).unwrap();
            assert_eq!(
                node.asked.lock().unwrap().last().unwrap(),
                &format!("rotationinfo {h1} true 1")
            );
        }
        // InvalidRequest -> -32600 with text; Unavailable -> -32603
        let (server, node) = setup(false, vec![]);
        *node.rotation.lock().unwrap() =
            Some(Err(EvoError::InvalidRequest("Cannot find quorum snapshot".into())));
        error(
            &server,
            "quorum rotationinfo",
            &format!(r#"["{h1}"]"#),
            -32600,
            "Cannot find quorum snapshot",
        );
        *node.rotation.lock().unwrap() = Some(Err(EvoError::Unavailable));
        error(
            &server,
            "quorum rotationinfo",
            &format!(r#"["{h1}"]"#),
            -32603,
            "Node evo context unavailable",
        );
    }

    #[test]
    fn quorum_rotationinfo_json_key_order_snapshot_commitment_and_diffs() {
        let p = params(false);
        let snap = dash_evo::llmq::QuorumSnapshot {
            active_quorum_members: vec![true, false],
            skip_list_mode: 2,
            skip_list: vec![3, 7],
        };
        assert_eq!(
            crate::core_write::sml::quorum_snapshot_to_json(&snap).write(),
            r#"{"activeQuorumMembers":[true,false],"mnSkipListMode":2,"mnSkipList":[3,7]}"#
        );

        let no_extra = quorum_rotation_info_to_json(&rotation_facts(false), &p).unwrap();
        assert_eq!(
            keys(&no_extra),
            [
                "extraShare",
                "quorumSnapshotAtHMinusC",
                "quorumSnapshotAtHMinus2C",
                "quorumSnapshotAtHMinus3C",
                "mnListDiffTip",
                "mnListDiffH",
                "mnListDiffAtHMinusC",
                "mnListDiffAtHMinus2C",
                "mnListDiffAtHMinus3C",
                "lastCommitmentPerIndex",
                "quorumSnapshotList",
                "mnListDiffList",
            ]
        );
        assert_eq!(*field(&no_extra, "extraShare"), false.into());
        let expected_c = crate::core_write::evo::commitment_to_json(&bare_commitment());
        let UniValue::Arr(commitments) = field(&no_extra, "lastCommitmentPerIndex") else {
            panic!()
        };
        assert_eq!(commitments.as_slice(), &[expected_c]);
        let UniValue::Arr(list) = field(&no_extra, "mnListDiffList") else {
            panic!()
        };
        let named = keys(&no_extra).into_iter().filter(|k| k.starts_with("mnListDiff"));
        let named = named.filter(|k| *k != "mnListDiffList").map(|k| field(&no_extra, k));
        for diff in named.chain(list.iter()) {
            let UniValue::Arr(entries) = field(diff, "mnList") else {
                panic!()
            };
            assert!(!keys(&entries[0]).contains(&"payoutAddress"), "extended must be false");
        }
        assert_eq!(list.len(), 1);
        let skip = |k: &str| field(field(&no_extra, k), "mnSkipList").clone();
        assert_eq!(skip("quorumSnapshotAtHMinusC"), UniValue::Arr(vec![96i64.into()]));
        assert_eq!(skip("quorumSnapshotAtHMinus2C"), UniValue::Arr(vec![72i64.into()]));
        let block = |k: &str| field(field(&no_extra, k), "blockHash").clone();
        assert_ne!(block("mnListDiffTip"), block("mnListDiffH"));

        let with_extra = quorum_rotation_info_to_json(&rotation_facts(true), &p).unwrap();
        assert_eq!(
            keys(&with_extra),
            [
                "extraShare",
                "quorumSnapshotAtHMinusC",
                "quorumSnapshotAtHMinus2C",
                "quorumSnapshotAtHMinus3C",
                "quorumSnapshotAtHMinus4C",
                "mnListDiffTip",
                "mnListDiffH",
                "mnListDiffAtHMinusC",
                "mnListDiffAtHMinus2C",
                "mnListDiffAtHMinus3C",
                "mnListDiffAtHMinus4C",
                "lastCommitmentPerIndex",
                "quorumSnapshotList",
                "mnListDiffList",
            ]
        );
        assert_eq!(*field(&with_extra, "extraShare"), true.into());
    }

    #[test]
    fn quorum_getdata_arguments_and_errors() {
        let (server, node) = setup(false, vec![]);
        let qhash = BlockHash::from([0x11; 32]).to_string();
        let bad_hex = "g".repeat(64);
        let short_63 = "a".repeat(63);
        let zero = ProTxHash::from([0; 32]).to_string();
        let protx = ProTxHash::from([0x22; 32]).to_string();

        // nodeId not a number
        error(
            &server,
            "quorum getdata",
            &format!(r#"["0",100,"{qhash}",1]"#),
            -3,
            "Wrong type passed:\n{\n    \"Position 1 (nodeId)\": \"JSON value of type string is not of expected type number\"\n}",
        );
        error(
            &server,
            "quorum getdata",
            &format!(r#"[1.5,100,"{qhash}",1]"#),
            -1,
            "JSON integer out of range",
        );

        // llmqType out of u8 and unknown
        for bad in ["256", "-1"] {
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,{bad},"{qhash}",1]"#),
                -1,
                "JSON integer out of range",
            );
        }
        error(&server, "quorum getdata", &format!(r#"[0,1,"{qhash}",1]"#), -8, "invalid LLMQ type");

        // quorumHash bad hex, 63 characters, a number
        error(
            &server,
            "quorum getdata",
            &format!(r#"[0,100,"{bad_hex}",1]"#),
            -8,
            &format!("quorumHash must be hexadecimal string (not '{bad_hex}')"),
        );
        error(
            &server,
            "quorum getdata",
            &format!(r#"[0,100,"{short_63}",1]"#),
            -8,
            &format!("quorumHash must be of length 64 (not 63, for '{short_63}')"),
        );
        error(
            &server,
            "quorum getdata",
            r#"[0,100,123,1]"#,
            -3,
            "Wrong type passed:\n{\n    \"Position 3 (quorumHash)\": \"JSON value of type number is not of expected type string\"\n}",
        );

        // dataMask beyond i32
        for bad in ["2147483648", "-2147483649"] {
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,100,"{qhash}",{bad}]"#),
                -1,
                "JSON integer out of range",
            );
        }

        // step 5: masks 2 and 3, each with no NodeEvo call recorded
        for mask in [2, 3] {
            for args in [
                format!(r#"[0,100,"{qhash}",{mask}]"#),
                format!(r#"[0,100,"{qhash}",{mask},null]"#),
            ] {
                error(&server, "quorum getdata", &args, -8, "proTxHash missing");
            }
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,100,"{qhash}",{mask},"{zero}"]"#),
                -8,
                "proTxHash invalid",
            );
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,100,"{qhash}",{mask},"{bad_hex}"]"#),
                -8,
                &format!("proTxHash must be hexadecimal string (not '{bad_hex}')"),
            );
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,100,"{qhash}",{mask},""]"#),
                -8,
                "proTxHash must be of length 64 (not 0, for '')",
            );
        }
        // Cast 65538 -> 2 without proTxHash fails step 5 before NodeEvo
        error(
            &server,
            "quorum getdata",
            &format!(r#"[0,100,"{qhash}",65538]"#),
            -8,
            "proTxHash missing",
        );
        assert!(node.asked.lock().unwrap().is_empty());

        // Fake errors and bool pass-through
        *node.getdata.lock().unwrap() = Some(Err(EvoError::QuorumNotFound));
        error(
            &server,
            "quorum getdata",
            &format!(r#"[0,100,"{qhash}",1]"#),
            -8,
            "quorum not found",
        );
        *node.getdata.lock().unwrap() = Some(Err(EvoError::LlmqUnavailable));
        error(
            &server,
            "quorum getdata",
            &format!(r#"[0,100,"{qhash}",1]"#),
            -32603,
            "Node LLMQ context not found",
        );
        for want in [true, false] {
            *node.getdata.lock().unwrap() = Some(Ok(want));
            assert_eq!(
                call(&server, "quorum getdata", &format!(r#"[5,100,"{qhash}",3,"{protx}"]"#))
                    .unwrap(),
                want.into()
            );
        }
    }

    #[test]
    fn quorum_getdata_pro_tx_mask_cast_and_named() {
        let (server, node) = setup(false, vec![]);
        let qhash = BlockHash::from([0x11; 32]).to_string();
        let bad_hex = "z".repeat(64);
        let zero = ProTxHash::from([0; 32]).to_string();
        let protx = ProTxHash::from([0x22; 32]).to_string();

        // mask 1 ignores proTxHash (even bad hex) and forwards all-zero proTxHash
        assert_eq!(
            call(&server, "quorum getdata", &format!(r#"[7,100,"{qhash}",1,"{bad_hex}"]"#))
                .unwrap(),
            true.into()
        );
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("getdata 7 100 {qhash} 1 {zero}")
        );

        // cast: 65538 -> 2, 65537 -> 1
        assert_eq!(
            call(&server, "quorum getdata", &format!(r#"[9,100,"{qhash}",65538,"{protx}"]"#))
                .unwrap(),
            true.into()
        );
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("getdata 9 100 {qhash} 2 {protx}")
        );
        assert_eq!(
            call(&server, "quorum getdata", &format!(r#"[9,100,"{qhash}",65537]"#)).unwrap(),
            true.into()
        );
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("getdata 9 100 {qhash} 1 {zero}")
        );

        // named arguments reach the same values
        for (method, args) in [
            (
                "quorum getdata",
                format!(
                    r#"{{"nodeId":42,"llmqType":100,"quorumHash":"{qhash}","dataMask":3,"proTxHash":"{protx}"}}"#
                ),
            ),
            (
                "quorum",
                format!(
                    r#"{{"command":"getdata","nodeId":42,"llmqType":100,"quorumHash":"{qhash}","dataMask":3,"proTxHash":"{protx}"}}"#
                ),
            ),
        ] {
            assert_eq!(call(&server, method, &args).unwrap(), true.into());
            assert_eq!(
                node.asked.lock().unwrap().last().unwrap(),
                &format!("getdata 42 100 {qhash} 3 {protx}")
            );
        }
        assert_eq!(
            call(
                &server,
                "quorum getdata",
                &format!(r#"{{"nodeId":42,"llmqType":100,"quorumHash":"{qhash}","dataMask":1}}"#)
            )
            .unwrap(),
            true.into()
        );
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("getdata 42 100 {qhash} 1 {zero}")
        );

        // Asymmetric hashes reach the node unreversed.
        let asym_q = BlockHash::from(std::array::from_fn::<u8, 32, _>(|i| i as u8 + 1));
        let asym_p = ProTxHash::from(std::array::from_fn::<u8, 32, _>(|i| 32 - i as u8));
        assert_eq!(
            call(&server, "quorum getdata", &format!(r#"[4,100,"{asym_q}",2,"{asym_p}"]"#))
                .unwrap(),
            true.into()
        );
        assert_eq!(
            node.asked.lock().unwrap().last().unwrap(),
            &format!("getdata 4 100 {asym_q} 2 {asym_p}")
        );

        // static_cast<uint16_t> of a negative or i32::MAX mask
        for mask in [-1, 2147483647] {
            error(
                &server,
                "quorum getdata",
                &format!(r#"[0,100,"{qhash}",{mask}]"#),
                -8,
                "proTxHash missing",
            );
        }
        for (mask, sent) in [(-65535, 1), (0, 0)] {
            assert_eq!(
                call(&server, "quorum getdata", &format!(r#"[3,100,"{qhash}",{mask}]"#)).unwrap(),
                true.into()
            );
            assert_eq!(
                node.asked.lock().unwrap().last().unwrap(),
                &format!("getdata 3 100 {qhash} {sent} {zero}")
            );
        }
    }

    /// Core's EnsureLLMQContext comes before any argument is read.
    #[test]
    fn quorum_getdata_needs_the_llmq_context_first() {
        let (server, node) = setup_context(false, vec![], false);
        let bad_hex = "z".repeat(64);
        error(
            &server,
            "quorum getdata",
            &format!(r#"[1.5,100,"{bad_hex}",1]"#),
            -32603,
            "Node LLMQ context not found",
        );
        assert!(node.asked.lock().unwrap().is_empty());
    }
}
