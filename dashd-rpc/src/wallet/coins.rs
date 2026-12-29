// SPDX-License-Identifier: MIT
//! `wallet/rpc/coins.cpp`: balances, unspent outputs and coin locks.

use std::collections::HashSet;

use dash_args::univalue::ValueType;
use dash_consensus::primitives::{OutPoint, TxHash};
use dashd_wallet_api::{CoinFilter, CoinType, WalletOps, flags};

use super::addresses::provider;
use super::{
    Entry, WalletRpc, address, address_book_label, avoid_reuse_flag, destination, has_flag,
    include_watch_only, label_from_value, locked, locked_synced, member, optional_bool,
    optional_i32, push_last_block, push_parent_descriptors, type_check_obj, wallet_for_request,
};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::descriptor::{hex, infer_descriptor_with};
use crate::key_io::{Destination, decode_destination, encode_destination, extract_destination};
use crate::peers::amount;
use crate::protocol::{
    RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_METHOD_DEPRECATED, RPC_TYPE_ERROR,
    RPC_WALLET_ERROR, RpcError,
};
use crate::rawtransaction::{amount_from_value, type_check_field};
use crate::request::{
    JsonRpcRequest, find_value, get_array, get_int_i32, get_int_i64, get_obj, param,
};

pub(super) const COMMANDS: &[Entry] = &[
    ("getbalance", getbalance),
    ("getbalances", getbalances),
    ("getreceivedbyaddress", getreceivedbyaddress),
    ("getreceivedbylabel", getreceivedbylabel),
    ("getunconfirmedbalance", getunconfirmedbalance),
    ("listaddressbalances", listaddressbalances),
    ("listlockunspent", listlockunspent),
    ("listunspent", listunspent),
    ("lockunspent", lockunspent),
    ("masternode outputs", masternode_outputs),
];

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

/// `GetReceived`: what `scripts` got, of the wallet's own ones.
// Core: wallet/rpc/coins.cpp:33-76
fn received(
    ctx: &WalletRpc,
    ops: &dyn WalletOps,
    mut scripts: HashSet<Vec<u8>>,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    scripts.retain(|script| !ops.is_mine(script).is_empty());
    if scripts.is_empty() {
        return Err(RpcError::new(RPC_WALLET_ERROR, "Address not found in wallet"));
    }
    let min_depth = optional_i32(param(params, 1))?.unwrap_or(1);
    let add_locked = optional_bool(param(params, 2))?.unwrap_or(false);
    let include_immature = optional_bool(param(params, 3))?.unwrap_or(false);
    let mut total = 0;
    ops.txs_ordered(&mut |tx| {
        let depth = ops.depth(tx);
        // A coinbase with no confirmation is no longer in the chain.
        let counts = !(tx.tx.is_coinbase() && depth < 1)
            && (include_immature || ops.blocks_to_maturity(tx) <= 0)
            && (depth >= min_depth
                || add_locked && ctx.chain.is_instant_send_locked(&tx.tx.txid()));
        if counts {
            for out in tx.tx.raw().outputs() {
                if scripts.contains(out.script_pubkey().as_bytes()) {
                    total += out.value();
                }
            }
        }
        true
    });
    Ok(amount(total))
}

// Core: wallet/rpc/coins.cpp:105-116
fn getreceivedbyaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let script = destination(param(&request.params, 0), &ctx.key_io)?.script();
        received(ctx, ops, HashSet::from([script]), &request.params)
    })
}

// Core: wallet/rpc/coins.cpp:146-157
fn getreceivedbylabel(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let label = label_from_value(param(&request.params, 0))?;
        let mut scripts = HashSet::new();
        ops.address_book(&mut |entry| {
            if entry.label.as_deref() == Some(label) {
                scripts.insert(entry.script.clone());
            }
        });
        if scripts.is_empty() {
            return Err(RpcError::new(RPC_WALLET_ERROR, "Label not found in wallet"));
        }
        received(ctx, ops, scripts, &request.params)
    })
}

// Core: wallet/rpc/coins.cpp:181-201
fn listaddressbalances(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let min = match param(&request.params, 0) {
            v if v.is_null() => 0,
            v => amount_from_value(v)?,
        };
        if min < 0 {
            return Err(RpcError::new(RPC_TYPE_ERROR, "Invalid amount"));
        }
        let mut balances = UniValue::new_object();
        for (script, balance) in ops.address_balances() {
            if balance >= min {
                balances.push_kv_end(address(&script, &ctx.key_io), amount(balance));
            }
        }
        Ok(balances)
    })
}

// Core: wallet/rpc/coins.cpp:231-263
fn getbalance(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let arg = |i| param(&request.params, i);
        if !arg(0).is_null() && arg(0).get_str()? != "*" {
            return Err(RpcError::new(
                RPC_METHOD_DEPRECATED,
                "dummy first argument must be excluded or set to \"*\".",
            ));
        }
        let min_depth = optional_i32(arg(1))?.unwrap_or(0);
        let add_locked = optional_bool(arg(2))?.unwrap_or(false);
        let watch_only = include_watch_only(arg(3), ops)?;
        let avoid_reuse = avoid_reuse_flag(arg(4), ops)?;
        let balances = ops.balances(min_depth, avoid_reuse, add_locked);
        let watched = if watch_only {
            balances.watchonly_trusted
        } else {
            0
        };
        Ok(amount(balances.trusted + watched))
    })
}

// Core: wallet/rpc/coins.cpp:275-286
fn getunconfirmedbalance(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| Ok(amount(ops.balances(0, true, false).untrusted_pending)))
}

// Core: wallet/rpc/coins.cpp:334-422
fn lockunspent(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let unlock = param(&request.params, 0).get_bool()?;
        let persistent = optional_bool(param(&request.params, 2))?.unwrap_or(false);
        let outputs = param(&request.params, 1);
        if outputs.is_null() {
            if unlock {
                ops.unlock_all_coins()
                    .map_err(|_| RpcError::new(RPC_WALLET_ERROR, "Unlocking coins failed"))?;
            }
            return Ok(true.into());
        }
        let mut outpoints = Vec::new();
        for output in get_array(outputs)? {
            let output = get_obj(output)?;
            type_check_field(output, "txid", ValueType::Str)?;
            type_check_field(output, "vout", ValueType::Num)?;
            let txid: TxHash = parse_hash_v(find_value(output, "txid"), "txid")?;
            let vout = u32::try_from(get_int_i32(find_value(output, "vout"))?)
                .map_err(|_| invalid("Invalid parameter, vout cannot be negative"))?;
            let tx =
                ops.tx(&txid).ok_or_else(|| invalid("Invalid parameter, unknown transaction"))?;
            if vout as usize >= tx.tx.raw().outputs().len() {
                return Err(invalid("Invalid parameter, vout index out of bounds"));
            }
            let outpoint = OutPoint::new(txid, vout);
            if ops.is_spent(&outpoint) {
                return Err(invalid("Invalid parameter, expected unspent output"));
            }
            let is_locked = ops.is_locked_coin(&outpoint);
            if unlock && !is_locked {
                return Err(invalid("Invalid parameter, expected locked output"));
            }
            if !unlock && is_locked && !persistent {
                return Err(invalid("Invalid parameter, output already locked"));
            }
            outpoints.push(outpoint);
        }
        for outpoint in &outpoints {
            let (done, failed) = if unlock {
                (ops.unlock_coin(outpoint, true), "Unlocking coin failed")
            } else {
                (ops.lock_coin(outpoint, persistent), "Locking coin failed")
            };
            done.map_err(|_| RpcError::new(RPC_WALLET_ERROR, failed))?;
        }
        Ok(true.into())
    })
}

// Core: wallet/rpc/coins.cpp:455-470
fn listlockunspent(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let mut ret = UniValue::new_array();
        for outpoint in ops.locked_coins() {
            let mut o = UniValue::new_object();
            push_outpoint(&mut o, &outpoint);
            ret.push_back(o);
        }
        Ok(ret)
    })
}

fn push_outpoint(o: &mut UniValue, outpoint: &OutPoint) {
    o.push_kv_end("txid", outpoint.txid().to_string().into());
    o.push_kv_end("vout", i64::from(outpoint.index()).into());
}

// Core: wallet/rpc/coins.cpp:504-542
fn getbalances(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let bal = ops.balances(0, true, false);
        let mut mine = UniValue::new_object();
        mine.push_kv_end("trusted", amount(bal.trusted));
        mine.push_kv_end("untrusted_pending", amount(bal.untrusted_pending));
        mine.push_kv_end("immature", amount(bal.immature));
        if has_flag(ops, flags::AVOID_REUSE) {
            let full = ops.balances(0, false, false);
            let used = full.trusted + full.untrusted_pending - bal.trusted - bal.untrusted_pending;
            mine.push_kv_end("used", amount(used));
        }
        mine.push_kv_end("coinjoin", amount(bal.coinjoin));
        let mut balances = UniValue::new_object();
        balances.push_kv_end("mine", mine);
        if ops.have_watch_only() {
            let mut watched = UniValue::new_object();
            watched.push_kv_end("trusted", amount(bal.watchonly_trusted));
            watched.push_kv_end("untrusted_pending", amount(bal.watchonly_untrusted_pending));
            watched.push_kv_end("immature", amount(bal.watchonly_immature));
            balances.push_kv_end("watchonly", watched);
        }
        push_last_block(&mut balances, ops)?;
        Ok(balances)
    })
}

/// `listunspent`'s `query_options`.
// Core: wallet/rpc/coins.cpp:653-690
fn query_options(options: &UniValue, filter: &mut CoinFilter) -> Result<(), RpcError> {
    type_check_obj(
        get_obj(options)?,
        &[
            ("coinType", Some(ValueType::Num)),
            ("include_immature_coinbase", Some(ValueType::Bool)),
            ("maximumAmount", None),
            ("maximumCount", Some(ValueType::Num)),
            ("minimumAmount", None),
            ("minimumSumAmount", None),
        ],
    )?;
    if let Some(v) = member(options, "minimumAmount") {
        filter.min_amount = amount_from_value(v)?;
    }
    if let Some(v) = member(options, "maximumAmount") {
        filter.max_amount = amount_from_value(v)?;
    }
    if let Some(v) = member(options, "minimumSumAmount") {
        filter.min_sum = amount_from_value(v)?;
    }
    if let Some(v) = member(options, "maximumCount") {
        // Core's `max_count` is unsigned.
        filter.max_count = get_int_i64(v)? as u64;
    }
    if let Some(v) = member(options, "coinType") {
        filter.coin_type = match get_int_i64(v)? {
            0 => CoinType::All,
            1 => CoinType::OnlyFullyMixed,
            2 => CoinType::OnlyReadyToMix,
            3 => CoinType::OnlyNonDenominated,
            4 => CoinType::OnlyMasternodeCollateral,
            5 => CoinType::OnlyCoinJoinCollateral,
            _ => return Err(invalid("Invalid coinType selected. Available range: 0 - 5")),
        };
    }
    if let Some(v) = member(options, "include_immature_coinbase") {
        filter.include_immature_coinbase = v.get_bool()?;
    }
    Ok(())
}

// Core: wallet/rpc/coins.cpp:613-775
fn listunspent(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    let mut filter = CoinFilter {
        min_depth: optional_i32(arg(0))?.unwrap_or(1),
        max_depth: optional_i32(arg(1))?.unwrap_or(9_999_999),
        min_amount: 0,
        only_spendable: false,
        ..CoinFilter::default()
    };
    let mut wanted: HashSet<Destination> = HashSet::new();
    if !arg(2).is_null() {
        for input in get_array(arg(2))? {
            let text = input.get_str()?;
            let dest = decode_destination(text, &ctx.key_io).ok_or_else(|| {
                RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, format!("Invalid Dash address: {text}"))
            })?;
            if !wanted.insert(dest) {
                return Err(invalid(format!("Invalid parameter, duplicated address: {text}")));
            }
        }
    }
    filter.only_safe = !optional_bool(arg(3))?.unwrap_or(true);
    if !arg(4).is_null() {
        query_options(arg(4), &mut filter)?;
    }
    locked_synced(&*wallet, |ops| {
        let avoid_reuse = has_flag(ops, flags::AVOID_REUSE);
        let mut results = UniValue::new_array();
        for coin in ops.available_coins(&filter) {
            let dest = extract_destination(&coin.script);
            if !wanted.is_empty() && !dest.is_some_and(|dest| wanted.contains(&dest)) {
                continue;
            }
            let provider = provider(ops, &coin.script);
            let mut entry = UniValue::new_object();
            push_outpoint(&mut entry, &coin.outpoint);
            if let Some(dest) = dest {
                entry.push_kv_end("address", encode_destination(&dest, &ctx.key_io).into());
                if let Some(label) = address_book_label(ops, &dest.script()) {
                    entry.push_kv_end("label", label.into());
                }
                if let Destination::ScriptHash(id) = dest
                    && let Some(redeem) = provider.script(&id)
                {
                    entry.push_kv_end("redeemScript", hex(redeem).into());
                }
            }
            entry.push_kv_end("scriptPubKey", hex(&coin.script).into());
            entry.push_kv_end("amount", amount(coin.value));
            entry.push_kv_end("confirmations", coin.depth.into());
            if coin.depth == 0 {
                let ancestry = ctx.chain.transaction_ancestry(&coin.outpoint.txid());
                if ancestry.ancestors > 0 {
                    entry.push_kv_end("ancestorcount", ancestry.ancestors.into());
                    entry.push_kv_end("ancestorsize", ancestry.ancestor_size.into());
                    entry.push_kv_end("ancestorfees", (ancestry.ancestor_fees as u64).into());
                }
            }
            entry.push_kv_end("spendable", coin.spendable.into());
            entry.push_kv_end("solvable", coin.solvable.into());
            if coin.solvable {
                let descriptor = infer_descriptor_with(&coin.script, &provider, &ctx.key_io);
                entry.push_kv_end("desc", descriptor.into());
            }
            push_parent_descriptors(&mut entry, ops, &coin.script);
            if avoid_reuse {
                entry.push_kv_end("reused", coin.reused.into());
            }
            entry.push_kv_end("safe", coin.safe.into());
            entry.push_kv_end("coinjoin_rounds", coin.coinjoin_rounds.into());
            results.push_back(entry);
        }
        Ok(results)
    })
}

/// The coins of a collateral's amount, locked ones included, that the wallet sees now: Core does
/// not wait for its wallet here.
// Core: rpc/masternode.cpp:144
fn masternode_outputs(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let filter = CoinFilter {
        coin_type: CoinType::OnlyMasternodeCollateral,
        only_spendable: false,
        ..CoinFilter::default()
    };
    locked(&*wallet, |ops| {
        let mut outputs = UniValue::new_array();
        for coin in ops.available_coins(&filter) {
            let outpoint = coin.outpoint;
            outputs.push_back(format!("{}-{}", outpoint.txid(), outpoint.index()).into());
        }
        Ok(outputs)
    })
}
