// SPDX-License-Identifier: MIT
//! The arguments of `protx register*`, parsed in Core's order, and the parsers the other `protx`
//! commands share with them.

use dash_consensus::primitives::pro_tx_operator_key;
use dash_dml::MnType;
use dash_governance::strings::parse_fixed_point;
use dash_pkc::bls::core::BlsPkValue;
use dash_pkc::bls::{BlsLazyPk, BlsPkBytes, BlsSchemeKind};
use dash_primitives::{OperatorKey, OutPoint, ProTxVersion, TxHash};

use super::{Action, RegisterRpc, Variant, invalid, invalid_key, provider_version};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::key_io::{Destination, KeyIoParams, decode_destination};
use crate::protocol::RpcError;
use crate::request::{
    find_value, get_int_i32, get_int_i64, get_obj, param, parse_bool_v, parse_hex,
};

/// `ProviderRegistrationRequest`.
pub(super) struct Registration {
    pub(super) collateral: Collateral,
    pub(super) core_p2p: Vec<String>,
    pub(super) owner: [u8; 20],
    pub(super) operator: BlsLazyPk,
    pub(super) voting: [u8; 20],
    pub(super) operator_reward: u16,
    /// Never empty.
    pub(super) payouts: Vec<(Destination, u16)>,
    /// The payouts came as an array.
    pub(super) extended_payouts: bool,
    /// Set for an EvoNode.
    pub(super) platform: Option<Platform>,
    pub(super) fee_source: Option<Destination>,
    pub(super) submit: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Collateral {
    Fund(Destination),
    Existing(OutPoint),
}

pub(super) struct Platform {
    pub(super) node_id: [u8; 20],
    pub(super) p2p: Endpoints,
    pub(super) https: Endpoints,
}

/// `ProviderPlatformEndpoints`.
pub(super) enum Endpoints {
    /// None, or an empty list of addresses.
    Empty,
    Port(u16),
    Addresses(Vec<String>),
}

/// `MasternodePayoutShare::MAX_REWARD`.
pub(super) const MAX_REWARD: u16 = 10_000;

/// Core's text for more than a port in a payload that holds ports only.
pub(super) fn port_only(field: &str) -> RpcError {
    invalid(format!(
        "Invalid param for {field}, this ProTx version only accepts a bare port number; the \
         \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx"
    ))
}

// Core: rpc/evo.cpp protx_register_common_wrapper
pub(super) fn parse(
    ctx: &RegisterRpc,
    params: &UniValue,
    variant: Variant,
) -> Result<Registration, RpcError> {
    let key_io = &ctx.wallet.key_io;
    let (collateral, mut at) = match variant.action {
        Action::Fund => {
            let address = param(params, 0).get_str()?;
            let dest = decode_destination(address, key_io)
                .ok_or_else(|| invalid_key(format!("invalid collateral address: {address}")))?;
            (Collateral::Fund(dest), 1)
        }
        Action::External | Action::Prepare => {
            let hash: TxHash = parse_hash_v(param(params, 0), "collateralHash")?;
            let index = get_int_i32(param(params, 1))?;
            match u32::try_from(index) {
                Ok(n) if !hash.is_null() => (Collateral::Existing(OutPoint::new(hash, n)), 2),
                _ => return Err(invalid_key(format!("invalid hash or index: {hash}-{index}"))),
            }
        }
    };

    let core_p2p = core_p2p_addrs(param(params, at), true)?;
    let owner = key_id(param(params, at + 1).get_str()?, "owner address", key_io)?;
    let operator = operator_key(param(params, at + 2).get_str()?, variant.legacy)?;
    let voting = match param(params, at + 3).get_str()? {
        "" => owner,
        address => key_id(address, "voting address", key_io)?,
    };
    let operator_reward = operator_reward(param(params, at + 4))?;
    let v24 = ctx.node.snapshot(None, None)?.v24;
    let extended = provider_version(v24, variant.legacy) >= ProTxVersion::CoreV24;
    let payouts = param(params, at + 5);
    let extended_payouts = matches!(payouts, UniValue::Arr(_));
    if extended_payouts && !extended {
        return Err(extended_payouts_refused());
    }
    let payouts = parse_payouts(payouts, key_io)?;
    let platform = match variant.mn_type {
        MnType::Regular => None,
        MnType::Evo => {
            at += 3;
            Some(platform(params, at + 3, extended)?)
        }
    };
    let fee_source = fee_source(param(params, at + 6), key_io)?;
    let submit = variant.action == Action::Prepare || submit(ctx, param(params, at + 7))?;
    Ok(Registration {
        collateral,
        core_p2p,
        owner,
        operator,
        voting,
        operator_reward,
        payouts,
        extended_payouts,
        platform,
        fee_source,
        submit,
    })
}

pub(super) fn extended_payouts_refused() -> RpcError {
    invalid("payouts array requires provider transaction version 3")
}

/// `ParseFeeSource`.
pub(super) fn fee_source(
    value: &UniValue,
    key_io: &KeyIoParams,
) -> Result<Option<Destination>, RpcError> {
    (!value.is_null()).then(|| required_fee_source(value, key_io)).transpose()
}

/// `ParseRequiredFeeSource`.
pub(super) fn required_fee_source(
    value: &UniValue,
    key_io: &KeyIoParams,
) -> Result<Destination, RpcError> {
    let address = value.get_str()?;
    decode_destination(address, key_io)
        .ok_or_else(|| invalid_key(format!("Invalid Dash address: {address}")))
}

/// The `submit` argument, which is true by default.
pub(super) fn submit(ctx: &RegisterRpc, value: &UniValue) -> Result<bool, RpcError> {
    Ok(value.is_null() || parse_bool_v(value, "submit", ctx.permissive_bool)?)
}

/// An EvoNode's three Platform arguments, from `at`.
pub(super) fn platform(params: &UniValue, at: usize, extended: bool) -> Result<Platform, RpcError> {
    Ok(Platform {
        node_id: platform_node_id(param(params, at))?,
        p2p: endpoints(param(params, at + 1), "platformP2PAddrs", extended)?,
        https: endpoints(param(params, at + 2), "platformHTTPSAddrs", extended)?,
    })
}

/// `ParseCoreNetInfo(input, optional)`.
pub(super) fn core_p2p_addrs(input: &UniValue, optional: bool) -> Result<Vec<String>, RpcError> {
    match input {
        UniValue::Str(address) if address.is_empty() && !optional => {
            Err(invalid("Invalid param for coreP2PAddrs[0], cannot be empty"))
        }
        UniValue::Arr(entries) if entries.is_empty() && !optional => {
            Err(invalid("Invalid param for coreP2PAddrs, cannot be empty"))
        }
        UniValue::Str(address) if address.is_empty() => Ok(Vec::new()),
        UniValue::Str(address) => Ok(vec![address.clone()]),
        UniValue::Arr(entries) => entries
            .iter()
            .enumerate()
            .map(|(i, entry)| match entry {
                UniValue::Str(address) => Ok(address.clone()),
                _ => Err(invalid(format!("Invalid param for coreP2PAddrs[{i}], must be string"))),
            })
            .collect(),
        _ => Err(invalid("Invalid param for coreP2PAddrs, must be string or array")),
    }
}

/// `ParsePubKeyIDFromAddress`.
pub(super) fn key_id(
    address: &str,
    name: &str,
    key_io: &KeyIoParams,
) -> Result<[u8; 20], RpcError> {
    match decode_destination(address, key_io) {
        Some(Destination::PkHash(id)) => Ok(id),
        _ => Err(invalid(format!("{name} must be a valid P2PKH address, not {address}"))),
    }
}

/// The prime of the field of a key's `x`.
const FIELD_PRIME: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// What Core writes for a legacy key that it read from `bytes`, or `None` where it refuses them.
/// Two of the three flag bits are dropped, and an `x` that is not below the prime reads as 0. Any
/// other `x` counts as a key, on the curve or not. The key with `x` 0 and no sign is written as
/// zeros, which nobody can read as a key again.
// Core: bls/bls.h SetBytes; dashbls/src/elements.cpp G1Element::FromBytesUnchecked
fn legacy_key(mut bytes: [u8; 48]) -> Option<[u8; 48]> {
    if bytes == [0; 48] || bytes[0] & 0xc0 == 0xc0 {
        return None;
    }
    let sign = bytes[0] & 0x80;
    bytes[0] &= 0x1f;
    if bytes >= FIELD_PRIME {
        bytes = [0; 48];
    }
    bytes[0] |= sign;
    Some(bytes)
}

/// `ParseBLSPubKey`.
pub(super) fn operator_key(text: &str, legacy: bool) -> Result<BlsLazyPk, RpcError> {
    let read = |bytes: Vec<u8>| {
        if legacy {
            let bytes = BlsPkBytes::from_bytes(legacy_key(bytes.try_into().ok()?)?);
            Some(pro_tx_operator_key(&OperatorKey::from(bytes), ProTxVersion::LegacyBls))
        } else {
            let value = BlsPkValue::from_set_bytes_basic(&bytes);
            value.is_valid().then(|| BlsLazyPk::from_value(value, BlsSchemeKind::Basic))
        }
    };
    parse_hex(text).and_then(read).ok_or_else(|| {
        invalid(format!("operator BLS address must be a valid BLS public key, not {text}"))
    })
}

pub(super) fn operator_reward(value: &UniValue) -> Result<u16, RpcError> {
    let reward = parse_fixed_point(value.get_val_str().as_bytes(), 2)
        .ok_or_else(|| invalid("operatorReward must be a number"))?;
    u16::try_from(reward)
        .ok()
        .filter(|reward| *reward <= 10_000)
        .ok_or_else(|| invalid("operatorReward must be between 0 and 100"))
}

/// `ParsePayouts(value, "payouts")`.
pub(super) fn parse_payouts(
    value: &UniValue,
    key_io: &KeyIoParams,
) -> Result<Vec<(Destination, u16)>, RpcError> {
    let destination = |address: &str| {
        decode_destination(address, key_io)
            .ok_or_else(|| invalid_key(format!("invalid payout address: {address}")))
    };
    let UniValue::Arr(entries) = value else {
        return Ok(vec![(destination(value.get_str()?)?, MAX_REWARD)]);
    };
    if entries.is_empty() {
        return Err(invalid("payouts must contain at least one entry"));
    }
    if entries.len() > 8 {
        return Err(invalid("payouts must not contain more than 8 entries"));
    }
    let payout = |entry: &UniValue| {
        let entry = get_obj(entry).map_err(|_| invalid("payouts entries must be objects"))?;
        let (address, reward) = (find_value(entry, "address"), find_value(entry, "reward"));
        let (UniValue::Str(address), UniValue::Num(_)) = (address, reward) else {
            return Err(invalid("payouts entries must include address and numeric reward"));
        };
        let dest = destination(address)?;
        let reward = u16::try_from(get_int_i64(reward)?)
            .map_err(|_| invalid("payout reward out of range"))?;
        Ok((dest, reward))
    };
    entries.iter().map(payout).collect()
}

/// `ParsePlatformNodeID`: hex digits as `uint160::SetHex` reads them.
fn platform_node_id(value: &UniValue) -> Result<[u8; 20], RpcError> {
    let bytes = parse_hex(value.get_str()?)
        .ok_or_else(|| invalid("platformNodeID must be hexadecimal string"))?;
    let mut id = [0; 20];
    for (to, from) in id.iter_mut().zip(bytes.iter().rev()) {
        *to = *from;
    }
    Ok(id)
}

/// Whether Core's `find_first_not_of("0123456789")` finds nothing.
fn only_digits(text: &str) -> bool {
    text.bytes().all(|c| c.is_ascii_digit())
}

/// `ParsePlatformNetInfo`.
fn endpoints(input: &UniValue, field: &str, extended: bool) -> Result<Endpoints, RpcError> {
    match input {
        UniValue::Arr(entries) => {
            if entries.is_empty() {
                return Ok(Endpoints::Empty);
            }
            if !extended {
                return Err(port_only(field));
            }
            entries
                .iter()
                .enumerate()
                .map(|(i, entry)| match entry {
                    UniValue::Str(address) if !only_digits(address) => Ok(address.clone()),
                    _ => Err(invalid(format!("Invalid param for {field}[{i}], must be string"))),
                })
                .collect::<Result<_, _>>()
                .map(Endpoints::Addresses)
        }
        UniValue::Num(_) | UniValue::Str(_) => {
            let value = input.get_val_str();
            if value.is_empty() {
                return Ok(Endpoints::Empty);
            }
            match value.parse::<i32>().ok().and_then(|port| u16::try_from(port).ok()) {
                Some(port) if port != 0 => Ok(Endpoints::Port(port)),
                _ if input.is_str() && !only_digits(value) => {
                    Ok(Endpoints::Addresses(vec![value.to_string()]))
                }
                _ => Err(invalid(format!(
                    "Invalid param for {field}, must be a valid port [1-65535]"
                ))),
            }
        }
        _ => Err(invalid(format!("Invalid param for {field}, must be array, number or string"))),
    }
}
