// SPDX-License-Identifier: MIT
//! `wallet/rpc/addresses.cpp`: the wallet's addresses, their labels and the key pool.

use std::collections::{BTreeSet, HashMap};

use dashd_wallet_api::{
    AddressPurpose, IsMine, SolvingData, WalletError, WalletKind, WalletOps, flags,
};

use super::lifecycle::hash_hex;
use super::{
    Entry, WalletRpc, address, address_book_label, destination, ensure_legacy, ensure_unlocked,
    has_flag, label_from_value, locked, locked_keeping, locked_synced, wallet_for_request,
};
use crate::UniValue;
use crate::core_write::TxoutType;
use crate::descriptor::{
    KeyOrigin, SigningProvider, format_hd_keypath, hex, infer_descriptor_with,
};
use crate::key_io::{
    Destination, KeyIoParams, decode_destination, decode_destination_with_error,
    decode_platform_destination, encode_destination, encode_platform_destination,
    extract_destination, hash160,
};
use crate::peers::amount;
use crate::protocol::{
    RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_WALLET_ERROR,
    RPC_WALLET_INVALID_LABEL_NAME, RPC_WALLET_KEYPOOL_RAN_OUT, RpcError,
};
use crate::request::{JsonRpcRequest, get_array, get_int_i32, param, parse_hex};
use crate::sign::solver_solutions;
use crate::util::{describe_address, hex_to_pubkey, multisig_redeem};

pub(super) const COMMANDS: &[Entry] = &[
    ("addmultisigaddress", addmultisigaddress),
    ("getaddressesbylabel", getaddressesbylabel),
    ("getaddressinfo", getaddressinfo),
    ("getnewaddress", getnewaddress),
    ("getrawchangeaddress", getrawchangeaddress),
    ("keypoolrefill", keypoolrefill),
    ("listaddressgroupings", listaddressgroupings),
    ("listlabels", listlabels),
    ("newkeypool", newkeypool),
    ("setlabel", setlabel),
    ("walletdisplayaddress", walletdisplayaddress),
];

fn no_keys() -> RpcError {
    RpcError::new(RPC_WALLET_ERROR, "Error: This wallet has no available keys")
}

fn ran_out(e: WalletError) -> RpcError {
    RpcError::new(RPC_WALLET_KEYPOOL_RAN_OUT, e.to_string())
}

// Core: wallet/rpc/addresses.cpp:38-56
fn getnewaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        if !ops.can_get_addresses(false) {
            return Err(no_keys());
        }
        let label = label_from_value(param(&request.params, 0))?;
        let script = ops.new_destination(label, None).map_err(ran_out)?;
        Ok(address(&script, &ctx.key_io).into())
    })
}

// Core: wallet/rpc/addresses.cpp:74-89
fn getrawchangeaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        if !ops.can_get_addresses(true) {
            return Err(no_keys());
        }
        let script = ops.new_change_destination().map_err(ran_out)?;
        Ok(address(&script, &ctx.key_io).into())
    })
}

// Core: wallet/rpc/addresses.cpp:107-127
fn setlabel(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let script = destination(param(&request.params, 0), &ctx.key_io)?.script();
        let label = label_from_value(param(&request.params, 1))?;
        let purpose = if ops.is_mine(&script).is_empty() {
            AddressPurpose::Send
        } else {
            AddressPurpose::Receive
        };
        ops.set_address_book(&script, label, Some(purpose))?;
        Ok(UniValue::Null)
    })
}

// Core: wallet/rpc/addresses.cpp:157-187
fn listaddressgroupings(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let balances: HashMap<_, _> = ops.address_balances().into_iter().collect();
        let entry = |script: &Vec<u8>| {
            let balance = balances.get(script).copied().unwrap_or(0);
            let mut entry = vec![address(script, &ctx.key_io).into(), amount(balance)];
            entry.extend(address_book_label(ops, script).map(UniValue::from));
            UniValue::Arr(entry)
        };
        let groups = ops.address_groupings();
        let group = |scripts: &Vec<_>| UniValue::Arr(scripts.iter().map(entry).collect());
        Ok(UniValue::Arr(groups.iter().map(group).collect()))
    })
}

/// `AddrToPubKey`.
// Core: rpc/util.cpp:233-252
fn address_to_pubkey(
    ops: &dyn WalletOps,
    text: &str,
    p: &KeyIoParams,
) -> Result<Vec<u8>, RpcError> {
    let error = |message| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, message);
    match decode_destination(text, p) {
        None => Err(error(format!("Invalid address: {text}"))),
        Some(Destination::ScriptHash(_)) => Err(error(format!("'{text}' does not refer to a key"))),
        Some(Destination::PkHash(id)) => match ops.pubkey(&id) {
            Some(info) => Ok(info.pubkey),
            None => Err(error(format!("no full public key for address {text}"))),
        },
    }
}

// Core: wallet/rpc/addresses.cpp:224-260
fn addmultisigaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    locked(&*wallet, |ops| {
        let label = label_from_value(param(&request.params, 2))?;
        let required = get_int_i32(param(&request.params, 0))?;
        let mut pubkeys = Vec::new();
        for key in get_array(param(&request.params, 1))? {
            let text = key.get_str()?;
            pubkeys.push(if parse_hex(text).is_some() && matches!(text.len(), 66 | 130) {
                hex_to_pubkey(text)?
            } else {
                address_to_pubkey(ops, text, &ctx.key_io)?
            });
        }
        let redeem = multisig_redeem(required, &pubkeys)?;
        let dest = Destination::ScriptHash(hash160(&redeem));
        let script = dest.script();
        // Core: outputtype.cpp:59-68
        ops.import_scripts(&[&redeem, &script], 0)?;
        ops.set_address_book(&script, label, Some(AddressPurpose::Send))?;
        let provider = provider(ops, &script);
        let mut result = UniValue::new_object();
        result.push_kv_end("address", encode_destination(&dest, &ctx.key_io).into());
        result.push_kv_end("redeemScript", hex(&redeem).into());
        let descriptor = infer_descriptor_with(&script, &provider, &ctx.key_io);
        result.push_kv_end("descriptor", descriptor.into());
        Ok(result)
    })
}

// Core: wallet/rpc/addresses.cpp:278-304
fn keypoolrefill(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_keeping(&*wallet, |ops| {
        let descriptors = wallet.kind() == WalletKind::Descriptor;
        if !descriptors && has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(RpcError::new(
                RPC_WALLET_ERROR,
                "Error: Private keys are disabled for this wallet",
            ));
        }
        let size = match param(&request.params, 0) {
            v if v.is_null() => 0,
            v => u32::try_from(get_int_i32(v)?).map_err(|_| {
                RpcError::new(RPC_INVALID_PARAMETER, "Invalid parameter, expected valid size.")
            })?,
        };
        ensure_unlocked(ops)?;
        // Core looks at the pool's size only.
        let _ = ops.top_up((size > 0).then_some(size));
        // An HD wallet keeps as many internal keys.
        let hd = descriptors || ops.hd_info().is_some();
        let wanted = u64::from(size) * (1 + u64::from(hd));
        if u64::from(ops.key_pool_size()) < wanted {
            return Err(RpcError::new(RPC_WALLET_ERROR, "Error refreshing keypool."));
        }
        Ok(UniValue::Null)
    })
}

// Core: wallet/rpc/addresses.cpp:326-336
fn newkeypool(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    locked(&*wallet, |ops| Ok(ops.new_keypool()?))?;
    Ok(UniValue::Null)
}

// Core: wallet/rpc/addresses.cpp:710-731, wallet/wallet.cpp:2859-2871
fn walletdisplayaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let text = param(&request.params, 0).get_str()?;
        let dest = decode_destination(text, &ctx.key_io)
            .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address"))?;
        let script = dest.script();
        if !has_flag(ops, flags::EXTERNAL_SIGNER) || ops.solving_data(&script).is_none() {
            return Err(RpcError::new(RPC_MISC_ERROR, "Failed to display address"));
        }
        let descriptor = infer_descriptor_with(&script, &provider(ops, &script), &ctx.key_io);
        let shown = ctx.signer.display_address(&descriptor);
        shown.map_err(|e| RpcError::new(RPC_MISC_ERROR, e))?;
        let mut result = UniValue::new_object();
        result.push_kv_end("address", text.into());
        Ok(result)
    })
}

/// The wallet's `GetSolvingProvider`; empty when it knows nothing of `script`.
pub(super) fn provider(ops: &dyn WalletOps, script: &[u8]) -> SigningProvider {
    let SolvingData {
        redeem_scripts,
        pubkeys,
    } = ops.solving_data(script).unwrap_or_default();
    let mut provider = SigningProvider::default();
    for script in redeem_scripts {
        provider.add_script(script);
    }
    for key in pubkeys {
        if let Some(origin) = key.origin {
            let origin = KeyOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path,
            };
            provider.add_origin(&key.pubkey, origin);
        }
        provider.add_pubkey(key.pubkey);
    }
    provider
}

/// `DescribeWalletAddress`: what the chain, then the wallet, knows of an address.
// Core: wallet/rpc/addresses.cpp:340-417
fn describe_wallet_address(
    ret: &mut UniValue,
    dest: &Destination,
    provider: &SigningProvider,
    p: &KeyIoParams,
) {
    describe_address(ret, dest);
    match dest {
        Destination::PkHash(id) => {
            if let Some(pubkey) = provider.pubkey(id) {
                ret.push_kv_end("pubkey", hex(pubkey).into());
                ret.push_kv_end("iscompressed", (pubkey.len() == 33).into());
            }
        }
        Destination::ScriptHash(id) => {
            if let Some(subscript) = provider.script(id) {
                describe_subscript(ret, subscript, provider, p);
            }
        }
    }
}

/// `ProcessSubScript`.
fn describe_subscript(
    ret: &mut UniValue,
    subscript: &[u8],
    provider: &SigningProvider,
    p: &KeyIoParams,
) {
    let (kind, solutions) = solver_solutions(subscript);
    ret.push_kv_end("script", kind.name().into());
    ret.push_kv_end("hex", hex(subscript).into());
    if let Some(dest) = extract_destination(subscript) {
        let mut embedded = UniValue::new_object();
        describe_wallet_address(&mut embedded, &dest, provider, p);
        embedded.push_kv_end("address", encode_destination(&dest, p).into());
        embedded.push_kv_end("scriptPubKey", hex(subscript).into());
        if let UniValue::Obj(members) = &embedded
            && let Some((_, pubkey)) = members.iter().find(|(key, _)| key == "pubkey")
        {
            ret.push_kv_end("pubkey", pubkey.clone());
        }
        ret.push_kv_end("embedded", embedded);
    } else if kind == TxoutType::Multisig {
        let keys = &solutions[1..solutions.len() - 1];
        let addresses =
            keys.iter().map(|k| encode_destination(&Destination::PkHash(hash160(k)), p).into());
        ret.push_kv_end("pubkeys", UniValue::Arr(keys.iter().map(|k| hex(k).into()).collect()));
        ret.push_kv_end("addresses", UniValue::Arr(addresses.collect()));
        ret.push_kv_end("sigsrequired", i64::from(solutions[0][0]).into());
    }
}

// Core: wallet/rpc/addresses.cpp:477-575
fn getaddressinfo(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let p = &ctx.key_io;
    let text = param(&request.params, 0).get_str()?;
    let mut ret = UniValue::new_object();
    let dest = match decode_destination_with_error(text, p) {
        Ok(dest) => {
            ret.push_kv_end("address", encode_destination(&dest, p).into());
            dest
        }
        Err((error, _)) => {
            let platform = decode_platform_destination(text, p)
                .map_err(|_| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, error))?;
            ret.push_kv_end("address", encode_platform_destination(&platform, p).into());
            ret.push_kv_end("isplatform", true.into());
            platform.l1()
        }
    };
    let script = dest.script();
    ret.push_kv_end("scriptPubKey", hex(&script).into());
    let (info, provider) =
        locked(&*wallet, |ops| Ok((ops.address_info(&script), provider(ops, &script))))?;
    ret.push_kv_end("ismine", info.is_mine.contains(IsMine::SPENDABLE).into());
    ret.push_kv_end("solvable", info.solvable.into());
    if info.solvable {
        ret.push_kv_end("desc", infer_descriptor_with(&script, &provider, p).into());
    }
    if let Some(parent) = info.parent_descriptor {
        ret.push_kv_end("parent_desc", parent.into());
    }
    ret.push_kv_end("iswatchonly", info.is_mine.contains(IsMine::WATCH_ONLY).into());
    describe_wallet_address(&mut ret, &dest, &provider, p);
    ret.push_kv_end("ischange", info.is_change.into());
    if let Some(timestamp) = info.timestamp {
        ret.push_kv_end("timestamp", timestamp.into());
        if let Some(id) = info.hd_chain_id {
            ret.push_kv_end("hdchainid", hash_hex(id).into());
        }
        if let Some(origin) = info.origin {
            let apostrophe = wallet.kind() == WalletKind::Legacy;
            let path = format!("m{}", format_hd_keypath(&origin.path, apostrophe));
            ret.push_kv_end("hdkeypath", path.into());
            ret.push_kv_end("hdmasterfingerprint", hex(&origin.fingerprint).into());
        }
    }
    let labels = info.label.into_iter().map(UniValue::from).collect();
    ret.push_kv_end("labels", UniValue::Arr(labels));
    Ok(ret)
}

/// `PurposeToString`.
// Core: wallet/wallet.h:267-275
fn purpose_name(purpose: AddressPurpose) -> &'static str {
    match purpose {
        AddressPurpose::Receive => "receive",
        AddressPurpose::Send => "send",
        AddressPurpose::Refund => "refund",
    }
}

// Core: wallet/rpc/addresses.cpp:600-635
fn getaddressesbylabel(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let label = label_from_value(param(&request.params, 0))?;
        let mut found = Vec::new();
        ops.address_book(&mut |entry| {
            if entry.label.as_deref() == Some(label) {
                let mut value = UniValue::new_object();
                let purpose = entry.purpose.map_or("unknown", purpose_name);
                value.push_kv_end("purpose", purpose.into());
                found.push((address(&entry.script, &ctx.key_io), value));
            }
        });
        if found.is_empty() {
            return Err(RpcError::new(
                RPC_WALLET_INVALID_LABEL_NAME,
                format!("No addresses with label {label}"),
            ));
        }
        Ok(UniValue::Obj(found))
    })
}

// Core: wallet/rpc/addresses.cpp:663-689
fn listlabels(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let wanted = match param(&request.params, 0) {
            v if v.is_null() => None,
            v => match v.get_str()? {
                "" => None,
                "receive" => Some(AddressPurpose::Receive),
                "send" => Some(AddressPurpose::Send),
                "refund" => Some(AddressPurpose::Refund),
                _ => {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'.",
                    ));
                }
            },
        };
        let mut labels = BTreeSet::new();
        ops.address_book(&mut |entry| {
            if (wanted.is_none() || entry.purpose == wanted)
                && let Some(label) = &entry.label
            {
                labels.insert(label.clone());
            }
        });
        Ok(UniValue::Arr(labels.into_iter().map(UniValue::from).collect()))
    })
}
