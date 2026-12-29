//! The special payloads' `ToJson` (`evo/core_write.cpp`, `llmq/core_write.cpp`) and what they
//! stand on: `PayoutListToJson`, `ShareListToJson` and the network info's `ToJson` with
//! `GetNetInfoWithLegacyFields`.
//!
//! A BLS field Core prints under its process-wide scheme flag (a CbTx's `bestCLSignature`, an
//! asset unlock's `quorumSig`, an MnHF signal's `sig`) prints under the flag the caller passes.

use dash_consensus::BlsCtx;
use dash_consensus::primitives::{CommitmentBls, CorePayload, P2pCommitment};
use dash_netaddr::Service;
use dash_pkc::bls::{BlsEagerSig, BlsGlobalSig, BlsLazyPk, BlsSchemeKind};
use dash_primitives::{
    AssetLock, AssetUnlock, CoinbaseCommitment, CollateralShare, Commitment, DynBitset,
    FinalCommitment, MnHardFork, NIEntry, NIPurpose, NetInfo, PayoutShare, ProDisTx, ProRegTx,
    ProUpRegTx, ProUpRevTx, ProUpServTx, ProUpShareTx, ProUpSharedRegTx, SpecialPayload, TxType,
};
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;

use super::{CheckFailed, TxJsonParams, script_to_univ};
use crate::UniValue;
use crate::descriptor::hex;
use crate::key_io::{
    Destination, KeyIoParams, PlatformDestination, encode_destination, encode_platform_destination,
    extract_destination,
};
use crate::peers::amount;

/// `ProTxVersion::ExtAddr`.
// Core: evo/types.h:19
pub(crate) const PROTX_EXT_ADDR: u16 = 3;
/// `MnType::Evo`.
// Core: evo/dmn_types.h
pub(crate) const MN_TYPE_EVO: u16 = 1;

/// The payload object `TxToUniv` prints under its key, or `None` where it prints none: Core
/// prints only a payload `GetTxPayload` reads whole and of a type it knows. A provider payload
/// of an unknown version is its version bytes (Core's reader returns after them): ProUpReg and
/// ProUpRev print their default objects, and ProReg and ProUpServ, without a network info,
/// print none.
// Core: core_write.cpp v24.0.2:291-342, :292, :296 (dashpay/dash#8099); evo/providertx.h:162-171
pub(crate) fn payload_to_json(
    decoded: &CorePayload,
    p: &TxJsonParams,
    bls: BlsCtx,
) -> Result<Option<(&'static str, UniValue)>, CheckFailed> {
    Ok(Some(match decoded.payload() {
        SpecialPayload::ProviderRegister(b) => {
            ("proRegTx", pro_reg_tx(b, provider_operator_key(decoded), p)?)
        }
        SpecialPayload::ProviderUpdateService(b) => ("proUpServTx", pro_up_serv_tx(b, p)?),
        SpecialPayload::ProviderUpdateRegistrar(b) => {
            ("proUpRegTx", pro_up_reg_tx(b, provider_operator_key(decoded), p))
        }
        SpecialPayload::ProviderUpdateRevoke(b) => ("proUpRevTx", pro_up_rev_tx(b)),
        SpecialPayload::CoinbaseCommitment(b) => {
            ("cbTx", cbtx_to_json(b, decoded.best_cl_signature(), bls))
        }
        SpecialPayload::QuorumCommitment(b) => (
            "qcTx",
            qc_tx(
                b,
                decoded
                    .commitment_bls()
                    .expect("the side-car holds this payload's commitment BLS fields"),
            ),
        ),
        SpecialPayload::MnhfSignal(b) => (
            "mnhfTx",
            mnhf_tx(
                b,
                decoded.mnhf_sig().expect("the side-car holds this payload's MnHF signature"),
                bls,
            ),
        ),
        SpecialPayload::AssetLock(b) => ("assetLockTx", asset_lock_tx(b, p)),
        SpecialPayload::AssetUnlock(b) => (
            "assetUnlockTx",
            asset_unlock_tx(
                b,
                decoded
                    .asset_unlock_quorum_sig()
                    .expect("the side-car holds this payload's quorum signature"),
                bls,
            ),
        ),
        SpecialPayload::ProviderDissolve(b) => ("proDisTx", pro_dis_tx(b)),
        SpecialPayload::ProviderUpdateShare(b) => ("proUpShareTx", pro_up_share_tx(b, p)),
        SpecialPayload::ProviderUpdateSharedRegistrar(b) => {
            ("proUpSharedRegTx", pro_up_shared_reg_tx(b, provider_operator_key(decoded), p))
        }
        SpecialPayload::UnknownProTxVersion {
            tx_type,
            version,
        } => match tx_type {
            // Core: core_write.cpp v24.0.2:292, :296 (dashpay/dash#8099)
            TxType::ProviderRegister | TxType::ProviderUpdateService => return Ok(None),
            TxType::ProviderUpdateRegistrar => ("proUpRegTx", default_pro_up_reg_tx(*version, p)),
            TxType::ProviderUpdateRevoke => ("proUpRevTx", default_pro_up_rev_tx(*version)),
            _ => return Ok(None),
        },
        SpecialPayload::Unknown {
            ..
        } => return Ok(None),
    }))
}

/// A default `uint256`'s or `CKeyID`'s `ToString()`.
fn zero_hex(len: usize) -> UniValue {
    hex(&vec![0; len]).into()
}

/// `CProUpRegTx::ToJson` of the default object Core's reader leaves after an unknown version:
/// null hashes and key, an empty payout script (no address), and the default lazy operator key,
/// whose zero bytes print as zeros.
// Core: evo/core_write.cpp:235-249, bls/bls.h:395-411
fn default_pro_up_reg_tx(version: u16, p: &TxJsonParams) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(version).into());
    ret.push_kv_end("proTxHash", zero_hex(32));
    ret.push_kv_end(
        "votingAddress",
        encode_destination(&Destination::PkHash([0; 20]), &p.key_io).into(),
    );
    if version >= PROTX_EXT_ADDR {
        ret.push_kv_end("payouts", UniValue::new_array());
    }
    ret.push_kv_end("pubKeyOperator", zero_hex(dash_pkc::bls::BLS_PK_LEN));
    ret.push_kv_end("inputsHash", zero_hex(32));
    ret
}

/// `CProUpRevTx::ToJson` of the default object after an unknown version.
// Core: evo/core_write.cpp:251-259
fn default_pro_up_rev_tx(version: u16) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(version).into());
    ret.push_kv_end("proTxHash", zero_hex(32));
    ret.push_kv_end("reason", 0i64.into());
    ret.push_kv_end("inputsHash", zero_hex(32));
    ret
}

/// A global BLS field's `ToString()` under the process flag: the object Core read under `bls`
/// (valid when the bytes are canonical in that scheme, else invalid), serialized under it, so
/// zeros when invalid.
// Core: bls/bls.h:183-232
fn global_sig(sig: &BlsGlobalSig, bls: BlsCtx) -> UniValue {
    hex(&sig.get(bls).to_bytes(bls.scheme())).into()
}

/// A field's wire bytes.
fn wire<T: BaseCodec>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    v.encode(&mut out);
    out
}

/// `uint256::ToString()` / `uint160::ToString()`: the wire bytes reversed, in hex.
pub(crate) fn uint_hex<T: BaseCodec>(v: &T) -> UniValue {
    let mut bytes = wire(v);
    bytes.reverse();
    hex(&bytes).into()
}

/// `EncodeDestination(PKHash(key_id))`.
pub(crate) fn key_address<T: BaseCodec>(key_id: &T, p: &TxJsonParams) -> UniValue {
    key_address_text(key_id, p).into()
}

/// [`key_address`] as text.
pub(crate) fn key_address_text<T: BaseCodec>(key_id: &T, p: &TxJsonParams) -> String {
    encode_destination(&key_destination(key_id), &p.key_io)
}

/// `PKHash(keyID)`.
pub(crate) fn key_destination<T: BaseCodec>(key_id: &T) -> Destination {
    Destination::PkHash(wire(key_id).try_into().expect("a key id is 20 bytes"))
}

/// `ExtractDestination(script)`, encoded.
pub(crate) fn script_address(script: &[u8], p: &TxJsonParams) -> Option<UniValue> {
    script_address_text(script, p).map(Into::into)
}

/// [`script_address`] as text.
pub(crate) fn script_address_text(script: &[u8], p: &TxJsonParams) -> Option<String> {
    extract_destination(script).map(|d| encode_destination(&d, &p.key_io))
}

/// `PayoutListToJson`. Every payout script is P2PKH or P2SH (`IsPayoutListTriviallyValid`), so
/// Core prints the address it extracts; for any other script it prints `CNoDestination`'s "".
// Core: evo/providertx_util.cpp:36-50
pub(crate) fn payout_list(payouts: &[PayoutShare], p: &TxJsonParams) -> UniValue {
    let mut out = UniValue::new_array();
    for payout in payouts {
        let script = payout.script_payout().as_bytes();
        let mut o = UniValue::new_object();
        o.push_kv_end("address", script_address(script, p).unwrap_or_else(|| "".into()));
        o.push_kv_end("script", hex(script).into());
        o.push_kv_end("reward", i64::from(payout.reward()).into());
        out.push_back(o);
    }
    out
}

/// `ShareListToJson`: the reward script is `RewardScript()`, the refund script when none is set.
// Core: evo/providertx_util.cpp:66-85
pub(crate) fn share_list(shares: &[CollateralShare], p: &TxJsonParams) -> UniValue {
    let mut out = UniValue::new_array();
    for share in shares {
        let refund = share.script_refund().as_bytes();
        let reward = match share.script_reward().as_bytes() {
            [] => refund,
            reward => reward,
        };
        let mut o = UniValue::new_object();
        o.push_kv_end("amount", share.amount().into());
        o.push_kv_end("refundAddress", script_address(refund, p).unwrap_or_else(|| "".into()));
        o.push_kv_end("refundScript", hex(refund).into());
        o.push_kv_end("rewardAddress", script_address(reward, p).unwrap_or_else(|| "".into()));
        o.push_kv_end("rewardScript", hex(reward).into());
        o.push_kv_end("ownerAddress", key_address(&share.key_id_owner(), p));
        out.push_back(o);
    }
    out
}

/// A ProTx's network info as Core holds it after reading (`MnNetInfo` or `ExtNetInfo`).
/// base-sdk marks an extended entry Core reads as invalid [`NIEntry::Invalid`], and keeps the
/// purpose groups known, ascending and unique, as Core's reader requires.
struct NetInfoView<'a>(&'a NetInfo);

/// `NetInfoEntry::ToStringAddrPort()` of an invalid entry.
// Core: evo/netinfo.cpp:264-275
const INVALID_ENTRY: &str = "[invalid entry]";

/// `ExtNetInfo::CURRENT_VERSION`.
// Core: evo/netinfo.h:378
const EXT_NET_INFO_VERSION: u8 = 1;

impl NetInfoView<'_> {
    /// `MnNetInfo`'s entry: the legacy service when valid (`NetInfoEntry(CService)`).
    // Core: evo/netinfo.h:212-217, :343-349
    fn legacy_service(&self) -> Option<Service> {
        match self.0 {
            NetInfo::Legacy(v1) => {
                Some(Service::from_v1(v1.service())).filter(|service| service.addr.is_valid())
            }
            NetInfo::Extended(_) => None,
        }
    }

    /// The purpose groups Core's map holds: none for an unknown `ExtNetInfo` version.
    ///
    /// The version guard here and in `is_empty` is defensive: base-sdk's decoder already leaves
    /// an unknown version without entries, as Core's `Unserialize` does, so only a hand-built
    /// `NetInfoV2` can tell the guard from its absence.
    // Core: evo/netinfo.h:419-424
    fn groups(&self) -> &[(NIPurpose, Vec<NIEntry>)] {
        match self.0 {
            NetInfo::Extended(v2) if v2.version() == EXT_NET_INFO_VERSION => v2.groups(),
            _ => &[],
        }
    }

    /// `CanStorePlatform()`.
    fn can_store_platform(&self) -> bool {
        matches!(self.0, NetInfo::Extended(_))
    }

    /// `IsEmpty()`.
    // Core: evo/netinfo.h:355, :442
    fn is_empty(&self) -> bool {
        match self.0 {
            NetInfo::Legacy(_) => self.legacy_service().is_none(),
            NetInfo::Extended(v2) => v2.version() == EXT_NET_INFO_VERSION && v2.groups().is_empty(),
        }
    }

    /// The first entry of `purpose`'s group.
    fn first(&self, purpose: NIPurpose) -> Option<&NIEntry> {
        self.groups().iter().find(|(p, _)| *p == purpose).and_then(|(_, g)| g.first())
    }

    /// `GetPrimary()`: the first `CORE_P2P` service, or `CService{}` (`[::]:0`).
    // Core: evo/netinfo.cpp:343-349, :566-579
    fn primary(&self) -> Service {
        let service = match self.0 {
            NetInfo::Legacy(_) => self.legacy_service(),
            NetInfo::Extended(_) => match self.first(NIPurpose::CoreP2p) {
                Some(NIEntry::Service(s)) => Some(service_v2(s)),
                _ => None,
            },
        };
        service.unwrap_or_default()
    }

    /// `ToJson()`: each purpose's entries by `PurposeToString`, as `ToStringAddrPort()`.
    // Core: evo/netinfo.cpp:359-374, :640-656
    fn to_json(&self) -> UniValue {
        let mut ret = UniValue::new_object();
        if let Some(service) = self.legacy_service() {
            ret.push_kv_end("core_p2p", array_of(service.to_string()));
        }
        for (purpose, entries) in self.groups() {
            let mut arr = UniValue::new_array();
            for entry in entries {
                arr.push_back(entry_addr_port(entry).into());
            }
            ret.push_kv_end(purpose_to_string(*purpose), arr);
        }
        ret
    }
}

/// `netInfo->ToJson(NetInfoPurpose::CORE_P2P)`.
// Core: evo/netinfo.cpp:380-388, :656-665
pub(crate) fn core_p2p_json(net_info: &NetInfo) -> UniValue {
    let info = NetInfoView(net_info);
    let legacy = info.legacy_service().map(|service| service.to_string());
    let groups = info.groups().iter().filter(|(purpose, _)| *purpose == NIPurpose::CoreP2p);
    let entries = groups.flat_map(|(_, entries)| entries.iter().map(entry_addr_port));
    UniValue::Arr(legacy.into_iter().chain(entries).map(UniValue::from).collect())
}

fn service_v2(s: &dash_primitives::ServiceV2) -> Service {
    Service::new(dash_netaddr::NetAddr::from_addrv2(s.addr()), s.port())
}

fn array_of(s: String) -> UniValue {
    let mut arr = UniValue::new_array();
    arr.push_back(s.into());
    arr
}

/// `NetInfoEntry::ToStringAddrPort()`.
// Core: evo/netinfo.cpp:264-275
fn entry_addr_port(entry: &NIEntry) -> String {
    match entry {
        NIEntry::Service(s) => service_v2(s).to_string(),
        NIEntry::Domain {
            name,
            port,
        } => format!("{}:{port}", String::from_utf8_lossy(name)),
        NIEntry::Invalid => INVALID_ENTRY.into(),
    }
}

/// `NetInfoEntry::ToString()`.
// Core: evo/netinfo.cpp v24.0.7:257-270
fn entry_text(entry: &NIEntry) -> String {
    match entry {
        NIEntry::Service(s) => service_text(&service_v2(s)),
        NIEntry::Domain {
            name,
            port,
        } => format!("DomainPort(addr={}, port={port})", String::from_utf8_lossy(name)),
        NIEntry::Invalid => INVALID_ENTRY.into(),
    }
}

fn service_text(service: &Service) -> String {
    format!("CService(addr={}, port={})", service.addr, service.port)
}

/// `NetInfoInterface::ToString()`.
// Core: evo/netinfo.cpp v24.0.7:397-402, :678-694
pub(crate) fn net_info_text(net_info: &NetInfo) -> String {
    let info = NetInfoView(net_info);
    let list = |purpose, entries: &str| {
        format!("NetInfo(purpose={}, [{entries}])", purpose_to_string(purpose))
    };
    if let NetInfo::Legacy(_) = net_info {
        let service = info.legacy_service();
        let service = service.map(|s| list(NIPurpose::CoreP2p, &service_text(&s)));
        return format!("MnNetInfo({})", service.unwrap_or_default());
    }
    let lists = info.groups().iter().map(|(purpose, entries)| {
        let entries: Vec<_> = entries.iter().map(entry_text).collect();
        let entries = if entries.is_empty() {
            "invalid list".to_owned()
        } else {
            entries.join(", ")
        };
        list(*purpose, &entries)
    });
    format!("ExtNetInfo({})", lists.collect::<Vec<_>>().join(", "))
}

/// Each script's address, or its hex when it has none, with its number, as both of
/// `PayoutListToString`'s forms list them.
// Core: evo/providertx_util.cpp v24.0.7:24-34, :53-62
pub(crate) fn script_list_text<'a, N: std::fmt::Display>(
    scripts: impl Iterator<Item = (&'a [u8], N)>,
    key_io: &KeyIoParams,
) -> String {
    let texts = scripts.map(|(script, number)| {
        let address = extract_destination(script).map(|d| encode_destination(&d, key_io));
        format!("{}:{number}", address.unwrap_or_else(|| hex(script)))
    });
    texts.collect::<Vec<_>>().join(",")
}

/// `NetInfoEntry::GetPort()`: 0 for an invalid entry.
fn entry_port(entry: &NIEntry) -> u16 {
    match entry {
        NIEntry::Service(s) => s.port(),
        NIEntry::Domain {
            port,
            ..
        } => *port,
        NIEntry::Invalid => 0,
    }
}

/// `PurposeToString`: "" for a purpose it does not name, which base-sdk never decodes.
// Core: evo/netinfo.h:92-103
fn purpose_to_string(purpose: NIPurpose) -> &'static str {
    match purpose {
        NIPurpose::CoreP2p => "core_p2p",
        NIPurpose::PlatformP2p => "platform_p2p",
        NIPurpose::PlatformHttps => "platform_https",
        NIPurpose::Unknown(_) => "",
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AddressMode {
    FullState,
    Sml,
}

pub(crate) struct EvoNet<'a> {
    net_info: NetInfoView<'a>,
    evo: bool,
    /// `platformP2PPort`, kept only beside a legacy network info.
    p2p_port: Option<u16>,
    /// `platformHTTPPort`, likewise.
    http_port: Option<u16>,
}

impl<'a> EvoNet<'a> {
    pub(crate) fn new(
        net_info: &'a NetInfo,
        mn_type: u16,
        p2p_port: Option<u16>,
        http_port: Option<u16>,
    ) -> Self {
        Self {
            net_info: NetInfoView(net_info),
            evo: mn_type == MN_TYPE_EVO,
            p2p_port,
            http_port,
        }
    }

    /// `GetDeprecatedServiceField`.
    // Core: evo/core_write.cpp:30-34
    pub(crate) fn service(&self) -> UniValue {
        self.net_info.primary().to_string().into()
    }

    /// `GetNetInfoWithLegacyFields`: an Evo node's legacy network info also lists its platform
    /// endpoints, the primary address at the two stored ports.
    // Core: evo/core_write.cpp:37-57
    pub(crate) fn addresses(&self, mode: AddressMode) -> UniValue {
        let mut ret = self.net_info.to_json();
        if !self.evo || self.net_info.is_empty() || self.net_info.can_store_platform() {
            return ret;
        }
        let addr = self.net_info.primary().addr;
        let at =
            |port: Option<u16>| array_of(Service::new(addr.clone(), port.unwrap_or(0)).to_string());
        ret.push_kv_end("platform_https", at(self.http_port));
        if matches!(mode, AddressMode::FullState) {
            ret.push_kv_end("platform_p2p", at(self.p2p_port));
        }
        ret
    }

    /// `GetPlatformPort<is_p2p>`: the stored port beside a legacy network info, else the first
    /// entry's port of the platform purpose, or −1 for an empty one. A non-empty extended info
    /// without the purpose (an unknown `ExtNetInfo` version among them) fails Core's
    /// `CHECK_NONFATAL`; it cannot pass `Validate` for an Evo node (D41, D62).
    // Core: evo/core_write.cpp:60-93
    pub(crate) fn platform_port(&self, p2p: bool) -> Result<UniValue, CheckFailed> {
        let (stored, purpose, check) = if p2p {
            (
                self.p2p_port,
                NIPurpose::PlatformP2p,
                "obj.netInfo->HasEntries(NetInfoPurpose::PLATFORM_P2P)",
            )
        } else {
            (
                self.http_port,
                NIPurpose::PlatformHttps,
                "obj.netInfo->HasEntries(NetInfoPurpose::PLATFORM_HTTPS)",
            )
        };
        if !self.net_info.can_store_platform() {
            return Ok(i64::from(stored.unwrap_or(0)).into());
        }
        if self.net_info.is_empty() {
            return Ok((-1i64).into());
        }
        match self.net_info.first(purpose) {
            Some(entry) => Ok(i64::from(entry_port(entry)).into()),
            None => Err(CheckFailed {
                check,
                func: "GetPlatformPort",
                file: file!(),
                line: line!(),
            }),
        }
    }

    /// `platformNodeID` and, under `-deprecatedrpc=service`, the two platform ports: an Evo
    /// node's fields.
    pub(crate) fn push_evo_fields(
        &self,
        node_id: Option<&dash_primitives::PlatformNodeId>,
        ret: &mut UniValue,
        p: &TxJsonParams,
    ) -> Result<(), CheckFailed> {
        if !self.evo {
            return Ok(());
        }
        ret.push_kv_end("platformNodeID", node_id.map_or_else(|| hex(&[0; 20]).into(), uint_hex));
        if p.service {
            ret.push_kv_end("platformP2PPort", self.platform_port(true)?);
            ret.push_kv_end("platformHTTPPort", self.platform_port(false)?);
        }
        Ok(())
    }

    /// `ToStringAddrPort()` of each of `netInfo->GetEntries()`: every purpose's entries in
    /// purpose order.
    // Core: evo/netinfo.cpp:353-360, :575-582
    pub(crate) fn entry_texts(&self) -> Vec<String> {
        let legacy = self.net_info.legacy_service().map(|s| s.to_string());
        let groups = self.net_info.groups().iter().flat_map(|(_, g)| g.iter().map(entry_addr_port));
        legacy.into_iter().chain(groups).collect()
    }

    /// `netInfo->ToJson()` alone, without the legacy platform endpoints.
    pub(crate) fn net_info_json(&self) -> UniValue {
        self.net_info.to_json()
    }

    /// `netInfo->IsEmpty()`.
    pub(crate) fn is_empty(&self) -> bool {
        self.net_info.is_empty()
    }

    /// `netInfo->CanStorePlatform()`.
    pub(crate) fn can_store_platform(&self) -> bool {
        self.net_info.can_store_platform()
    }

    /// `GetEntries(purpose)[0].GetPort()` of a platform purpose, `None` without entries.
    pub(crate) fn first_platform_port(&self, p2p: bool) -> Option<u16> {
        let purpose = if p2p {
            NIPurpose::PlatformP2p
        } else {
            NIPurpose::PlatformHttps
        };
        self.net_info.first(purpose).map(entry_port)
    }

    /// `ArrFromService(CService(netInfo->GetPrimary(), port))`.
    pub(crate) fn primary_at(&self, port: u16) -> UniValue {
        array_of(Service::new(self.net_info.primary().addr, port).to_string())
    }
}

/// A lazy operator key's `ToString()`: `Get()` under the scheme it was read with, which is the
/// stored key when valid and zeros otherwise.
// Core: bls/bls.h:571-574
pub(crate) fn lazy_key(key: &BlsLazyPk) -> UniValue {
    lazy_key_text(key).into()
}

/// [`lazy_key`] as text.
pub(crate) fn lazy_key_text(key: &BlsLazyPk) -> String {
    hex(&key.get().to_bytes(key.scheme()))
}

/// The operator key of the cached payload `decoded`. Called only for a ProRegTx, ProUpRegTx or
/// ProUpSharedRegTx, whose side-car holds the key.
fn provider_operator_key(decoded: &CorePayload) -> &BlsLazyPk {
    decoded.operator_key().expect("the side-car holds this payload's operator key")
}

/// `CProRegTx::ToJson`.
// Core: evo/core_write.cpp:198-233
fn pro_reg_tx(b: &ProRegTx, key: &BlsLazyPk, p: &TxJsonParams) -> Result<UniValue, CheckFailed> {
    let net = EvoNet::new(
        b.net_info(),
        b.mn_type().to_base(),
        b.platform_p2p_port(),
        b.platform_http_port(),
    );
    let shared = !b.shares().is_empty();
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("type", i64::from(b.mn_type().to_base()).into());
    ret.push_kv_end("collateralHash", uint_hex(&b.collateral_hash()));
    ret.push_kv_end("collateralIndex", i64::from(b.collateral_index()).into());
    if p.service {
        ret.push_kv_end("service", net.service());
    }
    ret.push_kv_end("addresses", net.addresses(AddressMode::FullState));
    if !shared {
        ret.push_kv_end("ownerAddress", key_address(&b.key_id_owner(), p));
    }
    ret.push_kv_end("votingAddress", key_address(&b.key_id_voting(), p));
    if shared {
        ret.push_kv_end("shares", share_list(b.shares(), p));
        ret.push_kv_end("earlyPeriodBlocks", i64::from(b.early_period_blocks()).into());
        ret.push_kv_end("earlyPenalty", b.early_penalty().into());
    } else if u16::from(b.version()) >= PROTX_EXT_ADDR {
        ret.push_kv_end("payouts", payout_list(b.payouts(), p));
    } else if let Some(address) = script_address(b.script_payout().as_bytes(), p) {
        ret.push_kv_end("payoutAddress", address);
    }
    ret.push_kv_end("pubKeyOperator", lazy_key(key));
    let reward = f64::from(b.operator_reward()) / 100.0;
    ret.push_kv_end("operatorReward", UniValue::from_f64(reward).expect("a finite reward"));
    net.push_evo_fields(b.platform_node_id().as_ref(), &mut ret, p)?;
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    Ok(ret)
}

/// `CProUpServTx::ToJson`.
// Core: evo/core_write.cpp:296-318
fn pro_up_serv_tx(b: &ProUpServTx, p: &TxJsonParams) -> Result<UniValue, CheckFailed> {
    let net = EvoNet::new(
        b.net_info(),
        b.mn_type().to_base(),
        b.platform_p2p_port(),
        b.platform_http_port(),
    );
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("type", i64::from(b.mn_type().to_base()).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    if p.service {
        ret.push_kv_end("service", net.service());
    }
    ret.push_kv_end("addresses", net.addresses(AddressMode::FullState));
    if let Some(address) = script_address(b.script_operator_payout().as_bytes(), p) {
        ret.push_kv_end("operatorPayoutAddress", address);
    }
    net.push_evo_fields(b.platform_node_id().as_ref(), &mut ret, p)?;
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    Ok(ret)
}

/// `CProUpRegTx::ToJson`.
// Core: evo/core_write.cpp:235-249
fn pro_up_reg_tx(b: &ProUpRegTx, key: &BlsLazyPk, p: &TxJsonParams) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    ret.push_kv_end("votingAddress", key_address(&b.key_id_voting(), p));
    if u16::from(b.version()) >= PROTX_EXT_ADDR {
        ret.push_kv_end("payouts", payout_list(b.payouts(), p));
    } else if let Some(address) = script_address(b.script_payout().as_bytes(), p) {
        ret.push_kv_end("payoutAddress", address);
    }
    ret.push_kv_end("pubKeyOperator", lazy_key(key));
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    ret
}

/// `CProUpRevTx::ToJson`.
// Core: evo/core_write.cpp:251-259
fn pro_up_rev_tx(b: &ProUpRevTx) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    ret.push_kv_end("reason", i64::from(b.reason().to_base()).into());
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    ret
}

/// `CProDisTx::ToJson`.
// Core: evo/core_write.cpp:261-269
fn pro_dis_tx(b: &ProDisTx) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(b.version()).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    ret.push_kv_end("actorIndex", i64::from(b.actor_index()).into());
    ret.push_kv_end("sigCount", (b.sigs().len() as u64).into());
    ret
}

/// `CProUpShareTx::ToJson`.
// Core: evo/core_write.cpp:271-282
fn pro_up_share_tx(b: &ProUpShareTx, p: &TxJsonParams) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(b.version()).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    ret.push_kv_end("shareIndex", i64::from(b.share_index()).into());
    if let Some(address) = script_address(b.script_reward().as_bytes(), p) {
        ret.push_kv_end("rewardAddress", address);
    }
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    ret
}

/// `CProUpSharedRegTx::ToJson`.
// Core: evo/core_write.cpp:284-294
fn pro_up_shared_reg_tx(b: &ProUpSharedRegTx, key: &BlsLazyPk, p: &TxJsonParams) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(b.version()).into());
    ret.push_kv_end("proTxHash", uint_hex(&b.pro_tx_hash()));
    ret.push_kv_end("votingAddress", key_address(&b.key_id_voting(), p));
    ret.push_kv_end("pubKeyOperator", lazy_key(key));
    ret.push_kv_end("inputsHash", uint_hex(&b.inputs_hash()));
    ret.push_kv_end("sigCount", (b.sigs().len() as u64).into());
    ret
}

/// `CCbTx::ToJson`: each version adds its fields, which base-sdk decodes exactly for it.
// Core: evo/core_write.cpp:134-152
pub(crate) fn cbtx_to_json(
    b: &CoinbaseCommitment,
    best_cl_signature: Option<&BlsGlobalSig>,
    bls: BlsCtx,
) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(b.version().to_base()).into());
    ret.push_kv_end("height", i64::from(b.height().to_u32().cast_signed()).into());
    ret.push_kv_end("merkleRootMNList", uint_hex(&b.merkle_root_mn_list()));
    if let Some(root) = &b.merkle_root_quorums() {
        ret.push_kv_end("merkleRootQuorums", uint_hex(root));
    }
    if let (Some(diff), Some(sig), Some(balance)) =
        (b.best_cl_height_diff(), best_cl_signature, b.credit_pool_balance())
    {
        ret.push_kv_end("bestCLHeightDiff", diff.into());
        ret.push_kv_end("bestCLSignature", global_sig(sig, bls));
        ret.push_kv_end("creditPoolBalance", amount(balance));
    }
    if let Some(root) = &b.merkle_root_asset_unlocks() {
        ret.push_kv_end("merkleRootAssetUnlocks", uint_hex(root));
    }
    ret
}

/// `CFinalCommitment::BitsVectorToHexStr`: the bits packed LSB first.
// Core: llmq/commitment.h:137-144
fn bits_hex(bits: &DynBitset) -> UniValue {
    let mut bytes = vec![0u8; bits.num_bits().div_ceil(8) as usize];
    for i in 0..bits.num_bits() {
        if bits.get(i) == Some(true) {
            bytes[(i / 8) as usize] |= 1 << (i % 8);
        }
    }
    hex(&bytes).into()
}

/// The set bits among the first `num_bits` (`CountSigners`, `CountValidMembers`).
fn count_bits(bits: &DynBitset) -> UniValue {
    ((0..bits.num_bits()).filter(|&i| bits.get(i) == Some(true)).count() as u64).into()
}

/// `CFinalCommitmentTxPayload::ToJson` and `CFinalCommitment::ToJson`: the BLS fields under the
/// legacy scheme for versions 1 and 2, as Core prints them.
// Core: llmq/core_write.cpp:15-40
fn qc_tx(b: &FinalCommitment, bls: CommitmentBls<'_>) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(b.version()).into());
    ret.push_kv_end("height", i64::from(b.height().to_u32()).into());
    ret.push_kv_end("commitment", commitment_to_json_with_bls(b.commitment(), bls));
    ret
}

/// `CFinalCommitment::ToJson`.
pub fn commitment_to_json(q: &P2pCommitment) -> UniValue {
    commitment_to_json_with_bls(q, q.bls())
}

fn commitment_to_json_with_bls(q: &Commitment, bls: CommitmentBls<'_>) -> UniValue {
    let scheme = BlsSchemeKind::from_legacy(q.version() == 1 || q.version() == 2);
    let mut c = UniValue::new_object();
    c.push_kv_end("version", i64::from(q.version()).into());
    c.push_kv_end("llmqType", i64::from(q.llmq_type().to_base()).into());
    c.push_kv_end("quorumHash", uint_hex(&q.quorum_hash()));
    c.push_kv_end("quorumIndex", i64::from(q.quorum_index().unwrap_or(0)).into());
    c.push_kv_end("signersCount", count_bits(q.signers()));
    c.push_kv_end("signers", bits_hex(q.signers()));
    c.push_kv_end("validMembersCount", count_bits(q.valid_members()));
    c.push_kv_end("validMembers", bits_hex(q.valid_members()));
    c.push_kv_end("quorumPublicKey", hex(&bls.quorum_public_key.to_bytes(scheme)).into());
    c.push_kv_end("quorumVvecHash", uint_hex(&q.quorum_vvec_hash()));
    c.push_kv_end("quorumSig", hex(&bls.quorum_sig.to_bytes(scheme)).into());
    c.push_kv_end("membersSig", hex(&bls.members_sig.to_bytes(scheme)).into());
    c
}

/// `MNHFTxPayload::ToJson` and `MNHFTx::ToJson`: the signature, read under the basic scheme,
/// prints under the process flag.
// Core: evo/core_write.cpp:421-436, evo/mnhftx.h:49
fn mnhf_tx(b: &MnHardFork, sig: &BlsEagerSig, bls: BlsCtx) -> UniValue {
    let mut signal = UniValue::new_object();
    signal.push_kv_end("versionBit", i64::from(b.version_bit()).into());
    signal.push_kv_end("quorumHash", uint_hex(&b.quorum_hash()));
    signal.push_kv_end("sig", hex(&sig.to_bytes(bls.scheme())).into());
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("signal", signal);
    ret
}

/// `CAssetLockPayload::ToJson`: version 2 adds each credit output's DIP-18 Platform address.
// Core: evo/core_write.cpp:97-120
fn asset_lock_tx(b: &AssetLock, p: &TxJsonParams) -> UniValue {
    let mut outputs = UniValue::new_array();
    for out in b.credit_outputs() {
        let script = out.script_pubkey().as_bytes();
        let mut o = UniValue::new_object();
        o.push_kv_end("value", amount(out.value()));
        o.push_kv_end("valueSat", out.value().into());
        o.push_kv_end("scriptPubKey", script_to_univ(script, true, false, &p.key_io));
        if b.version() >= 2
            && p.key_io.platform_hrp.is_some()
            && let Some(dest) = platform_destination_from_script(script)
        {
            o.push_kv_end("address", encode_platform_destination(&dest, &p.key_io).into());
        }
        outputs.push_back(o);
    }
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("creditOutputs", outputs);
    ret
}

/// `PlatformDestinationFromScript`: the Platform destination of a script `ExtractDestination`
/// reads as a key hash (P2PK included) or a script hash.
// Core: key_io.cpp:319-330
fn platform_destination_from_script(script: &[u8]) -> Option<PlatformDestination> {
    Some(match extract_destination(script)? {
        Destination::PkHash(h) => PlatformDestination::P2pkh(h),
        Destination::ScriptHash(h) => PlatformDestination::P2sh(h),
    })
}

/// `CAssetUnlockPayload::ToJson`.
// Core: evo/core_write.cpp:122-132
fn asset_unlock_tx(b: &AssetUnlock, quorum_sig: &BlsGlobalSig, bls: BlsCtx) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("version", i64::from(u16::from(b.version())).into());
    ret.push_kv_end("index", b.index().into());
    ret.push_kv_end("fee", i64::from(b.fee()).into());
    ret.push_kv_end("requestedHeight", i64::from(b.requested_height()).into());
    ret.push_kv_end("quorumHash", uint_hex(&b.quorum_hash()));
    ret.push_kv_end("quorumSig", global_sig(quorum_sig, bls));
    ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use dash_pkc::bls::{BlsEagerPk, BlsSchemeSource};
    use dash_primitives::{AddrV1, AddrV2, NetInfoV1, NetInfoV2, ServiceV1, ServiceV2};

    #[test]
    fn legacy_addresses_share_the_primary_but_sml_omits_p2p() {
        let mut addr = [0; 16];
        addr[10..].copy_from_slice(&[255, 255, 1, 2, 3, 4]);
        let info = NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(AddrV1::from_bytes(addr), 19999)));
        let net = EvoNet::new(&info, MN_TYPE_EVO, Some(26656), Some(443));
        assert_eq!(net.service(), "1.2.3.4:19999".into());
        assert_eq!(net.platform_port(true).unwrap(), 26656.into());
        assert_eq!(net.platform_port(false).unwrap(), 443.into());
        assert_eq!(
            net.addresses(AddressMode::FullState).write(),
            r#"{"core_p2p":["1.2.3.4:19999"],"platform_https":["1.2.3.4:443"],"platform_p2p":["1.2.3.4:26656"]}"#
        );
        assert_eq!(
            net.addresses(AddressMode::Sml).write(),
            r#"{"core_p2p":["1.2.3.4:19999"],"platform_https":["1.2.3.4:443"]}"#
        );
        assert_eq!(
            EvoNet::new(&info, 0, None, None).addresses(AddressMode::FullState).write(),
            r#"{"core_p2p":["1.2.3.4:19999"]}"#
        );
        for (mode, expected) in [(AddressMode::FullState, true), (AddressMode::Sml, false)] {
            for service in [false, true] {
                let mut object = UniValue::new_object();
                if service {
                    object.push_kv_end("service", net.service());
                }
                object.push_kv_end("addresses", net.addresses(mode));
                assert_eq!(object.write().contains("\"service\":"), service);
                assert_eq!(object.write().contains("platform_p2p"), expected);
            }
        }
        let extended = NetInfo::Extended(NetInfoV2::new(
            1,
            vec![
                (
                    NIPurpose::CoreP2p,
                    vec![NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, 4]), 19999))],
                ),
                (
                    NIPurpose::PlatformP2p,
                    vec![NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, 4]), 26656))],
                ),
                (
                    NIPurpose::PlatformHttps,
                    vec![NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, 4]), 443))],
                ),
            ],
        ));
        let net = EvoNet::new(&extended, MN_TYPE_EVO, None, None);
        assert_eq!(net.addresses(AddressMode::FullState), NetInfoView(&extended).to_json());
        assert_eq!(net.addresses(AddressMode::Sml), NetInfoView(&extended).to_json());
    }

    #[test]
    fn sidecar_bls_payload_json_matches_payload_fields() {
        use std::io::BufRead as _;

        let path = format!(
            "{}/tests/data/txtouniv/decoderawtransaction-v24.0.0-rc.4.jsonl.gz",
            env!("CARGO_MANIFEST_DIR")
        );
        let file = std::fs::File::open(path).expect("the fixture");
        let (mut cbtx_cl, mut cbtx_no_cl, mut asset_unlock, mut mnhf, mut qc) =
            (0usize, 0usize, 0usize, 0usize, 0usize);

        for line in std::io::BufReader::new(flate2::read::GzDecoder::new(file)).lines() {
            let row = UniValue::read(line.unwrap().as_bytes()).expect("a JSON line");
            let field = |name: &str| match &row {
                UniValue::Obj(fields) => fields.iter().find(|(k, _)| k == name).unwrap().1.clone(),
                _ => panic!("an object"),
            };
            let key_io = match field("net").get_str().unwrap() {
                "main" => crate::testutil::mainnet(),
                _ => crate::testutil::regtest(),
            };
            let p = TxJsonParams {
                key_io,
                service: field("service").get_bool().unwrap(),
            };
            let tx_hex = field("hex").get_str().unwrap().to_owned();
            let tx = crate::mining::decode_hex_tx(&tx_hex).expect("fixture tx");
            let Some(Ok(decoded)) = tx.payload() else {
                continue;
            };
            if !decoded.is_complete() {
                continue;
            }
            for bls in [BlsCtx::BASIC, BlsCtx::LEGACY] {
                let old = match decoded.payload() {
                    SpecialPayload::CoinbaseCommitment(b) => {
                        let sig = b
                            .best_cl_signature()
                            .map(|s| BlsGlobalSig::decode(s.as_bytes()).expect("canonical"));
                        if bls == BlsCtx::BASIC
                            && sig.as_ref().is_some_and(|s| s.get(bls).is_valid())
                        {
                            cbtx_cl += 1;
                        }
                        if bls == BlsCtx::BASIC && sig.is_none() {
                            cbtx_no_cl += 1;
                        }
                        ("cbTx", cbtx_to_json(b, sig.as_ref(), bls))
                    }
                    SpecialPayload::AssetUnlock(b) => {
                        if bls == BlsCtx::BASIC {
                            asset_unlock += 1;
                        }
                        let sig =
                            BlsGlobalSig::decode(b.quorum_sig().as_bytes()).expect("canonical");
                        ("assetUnlockTx", asset_unlock_tx(b, &sig, bls))
                    }
                    SpecialPayload::MnhfSignal(b) => {
                        if bls == BlsCtx::BASIC {
                            mnhf += 1;
                        }
                        let sig =
                            BlsEagerSig::decode(b.sig().as_bytes(), BlsSchemeSource::AlwaysBasic)
                                .expect("canonical");
                        ("mnhfTx", mnhf_tx(b, &sig, bls))
                    }
                    SpecialPayload::QuorumCommitment(b) => {
                        if bls == BlsCtx::BASIC {
                            qc += 1;
                        }
                        let q = b.commitment();
                        let source = BlsSchemeSource::Version(
                            dash_consensus::primitives::commitment_bls_scheme(q.version()),
                        );
                        let pk = BlsEagerPk::decode(q.quorum_public_key().as_bytes(), source)
                            .expect("canonical");
                        let sig = BlsEagerSig::decode(q.quorum_sig().as_bytes(), source)
                            .expect("canonical");
                        let members = BlsEagerSig::decode(q.members_sig().as_bytes(), source)
                            .expect("canonical");
                        let old_bls = CommitmentBls {
                            quorum_public_key: &pk,
                            quorum_sig: &sig,
                            members_sig: &members,
                        };
                        ("qcTx", qc_tx(b, old_bls))
                    }
                    _ => continue,
                };
                let (key, sidecar) = payload_to_json(decoded, &p, bls)
                    .expect("payload_to_json")
                    .expect("known payload");
                assert_eq!(key, old.0, "{tx_hex}");
                assert_eq!(sidecar.write(), old.1.write(), "{key} {tx_hex}");
            }
        }

        assert!(cbtx_cl > 0, "expected CbTx fixtures with a valid bestCLSignature");
        assert!(cbtx_no_cl > 0, "expected CbTx fixtures without a bestCLSignature");
        assert!(asset_unlock > 0, "expected AssetUnlock fixtures");
        assert!(mnhf > 0, "expected MnhfSignal fixtures");
        assert!(qc > 0, "expected QuorumCommitment fixtures");
    }
}
