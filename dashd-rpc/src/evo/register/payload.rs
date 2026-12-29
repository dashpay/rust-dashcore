// SPDX-License-Identifier: MIT
//! The `CProRegTx` of a registration.

use dash_consensus::primitives::{ProRegTxUnsigned, protx_key_scheme, write_bytes};
use dash_dml::MnType;
use dash_dml::netinfo::{NetInfoRules, NetInfoStatus, add_entry, has_entries, is_empty, primary};
use dash_dml::specialtx::network::{ProviderNetworkFields, check_provider_network_fields};
use dash_dml::specialtx::sig::inputs_hash_of;
use dash_netaddr::Service;
use dash_pkc::bls::{BlsLazyPk, BlsPkBytes};
use dash_primitives::{
    AddrV1, InputsHash, MnType as PayloadMnType, NIPurpose, NetInfo, NetInfoV1, NetInfoV2,
    OperatorKey, OutPoint, PayoutShare, PlatformNodeId, ProRegTx, ProTxVersion, ServiceV1, TxIn,
};
use dash_types::Numeric as _;

use super::request::{Endpoints, Platform, Registration, extended_payouts_refused, port_only};
use super::{RegisterRpc, invalid};
use crate::protocol::RpcError;

/// The payload but for its collateral, inputs hash and signature.
pub(super) struct Draft {
    pub(super) mn_type: MnType,
    pub(super) operator: BlsLazyPk,
    version: ProTxVersion,
    net: Network,
    node_id: Option<PlatformNodeId>,
    owner: [u8; 20],
    voting: [u8; 20],
    operator_reward: u16,
    /// Script and reward.
    payouts: Vec<(Vec<u8>, u16)>,
}

/// The network fields of a registration or a service update.
pub(super) struct Network {
    pub(super) info: NetInfo,
    /// The Platform ports of an EvoNode's payload whose `info` cannot hold them.
    pub(super) p2p_port: Option<u16>,
    pub(super) https_port: Option<u16>,
}

pub(super) fn payload_type(mn_type: MnType) -> PayloadMnType {
    match mn_type {
        MnType::Regular => PayloadMnType::Regular,
        MnType::Evo => PayloadMnType::Evo,
    }
}

/// `CalcTxInputsHash`.
pub(super) fn inputs_hash(inputs: &[TxIn]) -> InputsHash {
    InputsHash::from_lendian(inputs_hash_of(inputs))
}

/// `scriptPayout` and `payouts` of a payload of `version`, which holds one of them. `payouts` is
/// not empty.
pub(super) fn payout_fields(
    version: ProTxVersion,
    payouts: &[(Vec<u8>, u16)],
) -> (Vec<u8>, Vec<PayoutShare>) {
    if version < ProTxVersion::CoreV24 {
        return (payouts[0].0.clone(), Vec::new());
    }
    let share =
        |(script, reward): &(Vec<u8>, u16)| PayoutShare::new(script.clone().into(), *reward);
    (Vec::new(), payouts.iter().map(share).collect())
}

impl Draft {
    /// The payload's fields, refused as `BuildRegistration` refuses them.
    // Core: evo/providertx_service.cpp BuildRegistration
    pub(super) fn new(
        ctx: &RegisterRpc,
        request: &Registration,
        mn_type: MnType,
        version: ProTxVersion,
    ) -> Result<Draft, RpcError> {
        let platform = request.platform.as_ref();
        let net = Network::new(&request.core_p2p, platform, true, version, &ctx.net_info)?;
        // The version is read again since the arguments were parsed.
        if version < ProTxVersion::CoreV24 && request.extended_payouts {
            return Err(extended_payouts_refused());
        }
        let node_id = platform.map(|p| PlatformNodeId::from(p.node_id));
        net.check(ctx, mn_type, version, node_id.as_ref(), true)?;
        Ok(Draft {
            mn_type,
            operator: request.operator.clone(),
            version,
            net,
            node_id,
            owner: request.owner,
            voting: request.voting,
            operator_reward: request.operator_reward,
            payouts: request.payouts.iter().map(|(dest, n)| (dest.script(), *n)).collect(),
        })
    }

    fn operator_bytes(&self) -> [u8; 48] {
        self.operator.clone().get().to_bytes(protx_key_scheme(self.version))
    }

    /// The payload for `collateral` in a transaction with `inputs`. Its signature is empty.
    pub(super) fn payload(&self, collateral: OutPoint, inputs: &[TxIn]) -> ProRegTx {
        let (script_payout, payouts) = payout_fields(self.version, &self.payouts);
        ProRegTx::new(
            self.version,
            payload_type(self.mn_type),
            0,
            collateral.txid(),
            collateral.index(),
            self.net.info.clone(),
            self.owner.into(),
            OperatorKey::from(BlsPkBytes::from_bytes(self.operator_bytes())),
            self.voting.into(),
            self.operator_reward,
            script_payout.into(),
            payouts,
            Vec::new(),
            Vec::new(),
            0,
            0,
            inputs_hash(inputs),
            self.node_id,
            self.net.p2p_port,
            self.net.https_port,
        )
    }

    /// `payload` serialized with `signature`.
    pub(super) fn bytes(&self, payload: &ProRegTx, signature: &[u8]) -> Vec<u8> {
        let unsigned = ProRegTxUnsigned {
            payload,
            operator_key: self.operator_bytes(),
        };
        let mut bytes = unsigned.bytes();
        write_bytes(signature, &mut bytes);
        bytes
    }
}

/// `NISToString`.
// Core: evo/netinfo.h:43-66
fn status_text(status: NetInfoStatus) -> &'static str {
    match status {
        NetInfoStatus::BadAddress => "invalid address",
        NetInfoStatus::BadInput => "invalid input",
        NetInfoStatus::BadPort => "invalid port",
        NetInfoStatus::BadType => "invalid address type",
        NetInfoStatus::Duplicate => "duplicate",
        NetInfoStatus::NotRoutable => "unroutable address",
        NetInfoStatus::Malformed => "malformed",
        NetInfoStatus::MaxLimit => "too many entries",
        NetInfoStatus::Success => "success",
    }
}

impl Network {
    /// `MakeNetInfo`, then `ApplyNetInfo(payload, net_info, platform, optional)`. `platform` is
    /// set for an EvoNode. Unless `optional`, `core_p2p` is not empty.
    // Core: evo/providertx_service.cpp ApplyNetInfo
    pub(super) fn new(
        core_p2p: &[String],
        platform: Option<&Platform>,
        optional: bool,
        version: ProTxVersion,
        rules: &NetInfoRules,
    ) -> Result<Network, RpcError> {
        let info = if version >= ProTxVersion::CoreV24 {
            NetInfo::Extended(NetInfoV2::new(1, Vec::new()))
        } else {
            let unset = ServiceV1::new(AddrV1::from_bytes([0; 16]), 0);
            NetInfo::Legacy(NetInfoV1::new(unset))
        };
        let mut net = Network {
            info,
            p2p_port: None,
            https_port: None,
        };
        for (i, entry) in core_p2p.iter().enumerate() {
            net.add(NIPurpose::CoreP2p, "coreP2PAddrs", i, entry, rules)?;
        }
        if let Some(Platform {
            p2p,
            https,
            ..
        }) = platform
        {
            let purpose = NIPurpose::PlatformP2p;
            net.p2p_port = net.apply(purpose, "platformP2PAddrs", p2p, optional, rules)?;
            let purpose = NIPurpose::PlatformHttps;
            net.https_port = net.apply(purpose, "platformHTTPSAddrs", https, optional, rules)?;
        }
        Ok(net)
    }

    /// `ValidateNetworkFields`.
    // Core: evo/providertx_service.cpp ValidateNetworkFields
    pub(super) fn check(
        &self,
        ctx: &RegisterRpc,
        mn_type: MnType,
        version: ProTxVersion,
        node_id: Option<&PlatformNodeId>,
        allow_empty: bool,
    ) -> Result<(), RpcError> {
        let fields = ProviderNetworkFields {
            net_info: &self.info,
            mn_type,
            version: u16::from(version),
            platform_node_id: node_id,
            platform_p2p_port: self.p2p_port.unwrap_or(0),
            platform_http_port: self.https_port.unwrap_or(0),
        };
        let ipv4_optional = ctx.node.ipv4_optional()?;
        check_provider_network_fields(&fields, allow_empty, ipv4_optional, &ctx.net_info)
            .map_err(|state| RpcError::Runtime(state.to_string()))
    }

    fn add(
        &mut self,
        purpose: NIPurpose,
        field: &str,
        index: usize,
        entry: &str,
        rules: &NetInfoRules,
    ) -> Result<(), RpcError> {
        if entry.is_empty() {
            return Err(invalid(format!("Invalid param for {field}[{index}], cannot be empty")));
        }
        match add_entry(&mut self.info, purpose, entry, rules) {
            NetInfoStatus::Success => Ok(()),
            status => Err(invalid(format!(
                "Error setting {field}[{index}] to '{entry}' ({})",
                status_text(status)
            ))),
        }
    }

    /// `ApplyPlatformField`: a port that goes to the payload's own field is returned.
    fn apply(
        &mut self,
        purpose: NIPurpose,
        field: &str,
        endpoints: &Endpoints,
        optional: bool,
        rules: &NetInfoRules,
    ) -> Result<Option<u16>, RpcError> {
        let holds_platform = matches!(self.info, NetInfo::Extended(_));
        match endpoints {
            Endpoints::Port(port) if !holds_platform => return Ok(Some(*port)),
            Endpoints::Port(port) => {
                if !has_entries(&self.info, NIPurpose::CoreP2p) {
                    return Err(invalid(format!(
                        "Cannot set param for {field}, must specify coreP2PAddrs first"
                    )));
                }
                let service = Service::new(primary(&self.info).addr, *port);
                self.add(purpose, field, 0, &service.to_string(), rules)?;
            }
            Endpoints::Empty if !optional => {
                return Err(invalid(format!("Invalid param for {field}, cannot be empty")));
            }
            Endpoints::Empty if !is_empty(&self.info) => {
                return Err(invalid(format!(
                    "Invalid param for {field}, cannot be empty if other fields populated"
                )));
            }
            _ if !holds_platform => return Err(port_only(field)),
            Endpoints::Empty => {}
            Endpoints::Addresses(entries) => {
                for (i, entry) in entries.iter().enumerate() {
                    self.add(purpose, field, i, entry, rules)?;
                }
            }
        }
        Ok(None)
    }
}
