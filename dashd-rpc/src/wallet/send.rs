// SPDX-License-Identifier: MIT
//! `wallet/rpc/spend.cpp`'s `send` and `sendall`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::coins::is_unspendable;
use dash_consensus::primitives::{Transaction, TxIn, TxOut, compact_size_len};
use dash_consensus::script::SIGHASH_ALL;
use dash_consensus::{CoreSerialize as _, Tx};
use dashd_wallet_api::{
    Amount, CoinControl, CoinFilter, CoinType, FeeReason, IsMine, Wallet, WalletOps,
};

use super::psbt::{FillOptions, fill_psbt, move_input_sizes, options_of};
use super::spend::{
    MAX_STANDARD_TX_SIZE, coin_control, fund, invalid, set_fee_estimate_mode, use_coinjoin,
};
use super::{Entry, WalletRpc, address, include_watch_only, locked_synced, wallet_for_request};
use crate::UniValue;
use crate::commands::internal_bug;
use crate::descriptor::hex;
use crate::mempool::get_fee;
use crate::protocol::{RPC_WALLET_ERROR, RPC_WALLET_INSUFFICIENT_FUNDS, RpcError};
use crate::psbt::Psbt;
use crate::rawtransaction::construct_transaction;
use crate::rawtransaction::psbt::to_base64;
use crate::request::{JsonRpcRequest, find_value, get_array, get_int_i32, param};

pub(super) const COMMANDS: &[Entry] = &[("send", send), ("sendall", sendall)];

/// The options object of `send` and `sendall`, with the fee arguments put in.
struct Options(Vec<(String, UniValue)>);

impl Options {
    /// `InterpretFeeEstimationInstructions` and `PreventOutdatedOptions`: `fee` are the target,
    /// the mode and the rate given as arguments.
    // Core: wallet/rpc/spend.cpp:77-97, :142-162
    fn read(options: &UniValue, fee: [&UniValue; 3]) -> Result<Options, RpcError> {
        let mut options = Options(options_of(options)?);
        let [target, mode, rate] = fee;
        if options.has("conf_target") || options.has("estimate_mode") {
            if !target.is_null() || !mode.is_null() {
                return Err(invalid(
                    "Pass conf_target and estimate_mode either as arguments or in the options object, but not both",
                ));
            }
        } else {
            options.0.push(("conf_target".into(), target.clone()));
            options.0.push(("estimate_mode".into(), mode.clone()));
        }
        if options.has("fee_rate") {
            if !rate.is_null() {
                return Err(invalid(
                    "Pass the fee_rate either as an argument, or in the options object, but not both",
                ));
            }
        } else {
            options.0.push(("fee_rate".into(), rate.clone()));
        }
        let mode = options.get("estimate_mode");
        if !options.get("conf_target").is_null() && (mode.is_null() || mode.get_str()? == "unset") {
            return Err(invalid("Specify estimate_mode"));
        }
        for (old, new) in [
            ("feeRate", "fee_rate (duff/B)"),
            ("changeAddress", "change_address"),
            ("changePosition", "change_position"),
            ("includeWatching", "include_watching"),
            ("lockUnspents", "lock_unspents"),
            ("subtractFeeFromOutputs", "subtract_fee_from_outputs"),
        ] {
            if options.has(old) {
                return Err(invalid(format!("Use {new} instead of {old}")));
            }
        }
        Ok(options)
    }

    /// `exists`: true for a null too.
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(known, _)| known == name)
    }

    fn get(&self, name: &str) -> &UniValue {
        find_value(&self.0, name)
    }

    /// A boolean option, where a null is an error.
    fn flag(&self, name: &str, default: bool) -> Result<bool, RpcError> {
        if self.has(name) {
            Ok(self.get(name).get_bool()?)
        } else {
            Ok(default)
        }
    }
}

/// `FinishTransaction`: signs `tx` and commits it, or gives it back when it is not complete or the
/// options say so.
// Core: wallet/rpc/spend.cpp:99-140
fn finish(
    ctx: &WalletRpc,
    wallet: &dyn Wallet,
    ops: &mut dyn WalletOps,
    options: &Options,
    tx: Transaction,
) -> Result<UniValue, RpcError> {
    let mut psbt = Psbt::new(tx);
    // First without `sign`: an external signer reads the key origins this adds.
    let fill = |sign| FillOptions {
        hash_type: SIGHASH_ALL,
        sign,
        bip32derivs: !sign,
        finalize: true,
    };
    let _ = fill_psbt(ctx, wallet, ops, &mut psbt, fill(false));
    // When a device refuses or fails, the command's coin locks and its change address are undone
    // too, which Core keeps. What it finished is sent as it is, as in Core.
    fill_psbt(ctx, wallet, ops, &mut psbt, fill(true))?;
    let signed = psbt.finalize_and_extract();

    let mut result = UniValue::new_object();
    let psbt_opt_in = options.flag("psbt", false)?;
    let add_to_wallet = options.flag("add_to_wallet", true)?;
    if psbt_opt_in || signed.is_none() || !add_to_wallet {
        result.push_kv_end("psbt", to_base64(&psbt));
    }
    let complete = signed.is_some();
    if let Some(signed) = signed {
        let tx = Arc::new(Tx::new(signed));
        result.push_kv_end("txid", tx.txid().to_string().into());
        if add_to_wallet && !psbt_opt_in {
            let mut values = BTreeMap::new();
            if *options.get("use_cj") == UniValue::Bool(true) {
                values.insert("DS".into(), "1".into());
            }
            ops.commit_transaction(tx, values, Vec::new())?;
        } else {
            result.push_kv_end("hex", hex(&tx.core_serialize()).into());
        }
    }
    result.push_kv_end("complete", complete.into());
    Ok(result)
}

// Core: wallet/rpc/spend.cpp:1052-1073
fn send(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let mut options = Options::read(arg(4), [arg(1), arg(2), arg(3)])?;
        let inputs = options.get("inputs").clone();
        let tx = construct_transaction(&ctx.key_io, &inputs, arg(0), options.get("locktime"))?;
        let mut control = coin_control(ctx);
        control.allow_other_inputs = tx.inputs().is_empty();
        move_input_sizes(&inputs, &mut options.0)?;
        let all = UniValue::Obj(options.0.clone());
        let created = fund(ctx, ops, Arc::new(Tx::new(tx)), &all, control, false)?;
        finish(ctx, &*wallet, ops, &options, created.tx.raw().clone())
    })
}

/// `CFeeRate::ToString(FeeEstimateMode::DUFF_B)`.
// Core: policy/feerate.cpp:39-45
fn rate_text(rate: Amount) -> String {
    format!("{}.{:03} duff/B", rate / 1000, rate % 1000)
}

/// `IsDust`.
// Core: policy/policy.cpp:29-49
fn is_dust(out: &TxOut, relay_dust_fee: Amount) -> bool {
    let script = out.script_pubkey().as_bytes();
    if is_unspendable(script) {
        return out.value() < 0;
    }
    let size = 8 + compact_size_len(script.len() as u64) + script.len() + 148;
    out.value() < get_fee(relay_dust_fee, size as u32)
}

/// The recipients as `ConstructTransaction` takes them, and those without an amount.
// Core: wallet/rpc/spend.cpp:1167-1181
fn sendall_recipients(recipients: &UniValue) -> Result<(UniValue, BTreeSet<String>), RpcError> {
    let mut outputs = Vec::new();
    let mut without_amount = BTreeSet::new();
    for recipient in get_array(recipients)? {
        if let UniValue::Str(address) = recipient {
            outputs.push(UniValue::Obj(vec![(address.clone(), 0.into())]));
            without_amount.insert(address.clone());
        } else {
            outputs.push(recipient.clone());
        }
    }
    if without_amount.is_empty() {
        return Err(invalid("Must provide at least one address without a specified amount"));
    }
    Ok((UniValue::Arr(outputs), without_amount))
}

/// `sendall`'s coin control.
// Core: wallet/rpc/spend.cpp:1187-1213
fn sendall_control(
    ctx: &WalletRpc,
    ops: &dyn WalletOps,
    options: &Options,
) -> Result<CoinControl, RpcError> {
    let mut control = coin_control(ctx);
    let fee = |name| options.get(name);
    let (target, mode, rate) = (fee("conf_target"), fee("estimate_mode"), fee("fee_rate"));
    set_fee_estimate_mode(ctx, &mut control, target, mode, rate, false)?;
    control.allow_watch_only = include_watch_only(options.get("include_watching"), ops)?;
    use_coinjoin(&mut control, options.flag("use_cj", false)?);
    if options.has("minconf") {
        control.min_depth = get_int_i32(options.get("minconf"))?;
        if control.min_depth < 0 {
            return Err(invalid(format!(
                "Invalid minconf (minconf cannot be negative): {}",
                control.min_depth
            )));
        }
    }
    if options.has("maxconf") {
        control.max_depth = get_int_i32(options.get("maxconf"))?;
        if control.max_depth < control.min_depth {
            return Err(invalid(format!(
                "maxconf can't be lower than minconf: {} < {}",
                control.max_depth, control.min_depth
            )));
        }
    }
    Ok(control)
}

/// The value of the inputs the caller chose.
// Core: wallet/rpc/spend.cpp:1236-1249
fn chosen_value(
    ops: &dyn WalletOps,
    inputs: &[TxIn],
    control: &CoinControl,
) -> Result<Amount, RpcError> {
    let mut total: Amount = 0;
    for input in inputs {
        let coin = input.prevout();
        let refuse = |why: &str, end: &str| {
            Err(invalid(format!("{why}. UTXO ({}:{}) {end}", coin.txid(), coin.index())))
        };
        if ops.is_spent(&coin) {
            return refuse("Input not available", "was already spent.");
        }
        let from = ops.tx(&coin.txid());
        let out = from.as_ref().and_then(|from| from.tx.outputs().get(coin.index() as usize));
        let mut wanted = IsMine::SPENDABLE;
        if control.allow_watch_only {
            wanted |= IsMine::WATCH_ONLY;
        }
        let Some(out) =
            out.filter(|out| ops.is_mine(out.script_pubkey().as_bytes()).intersects(wanted))
        else {
            return refuse("Input not found", "is not part of wallet.");
        };
        if control.coin_type == CoinType::OnlyFullyMixed && !ops.is_fully_mixed(&coin) {
            return refuse("Input not available", "is not fully mixed.");
        }
        total += out.value();
    }
    Ok(total)
}

/// `outputs` with what is left of `remainder` shared among those of `without_amount`; the first
/// also takes the rest of the division.
// Core: wallet/rpc/spend.cpp:1299-1322
fn share_remainder(
    ctx: &WalletRpc,
    outputs: &[TxOut],
    without_amount: &BTreeSet<String>,
    remainder: Amount,
) -> Result<Vec<TxOut>, RpcError> {
    let count = without_amount.len() as Amount;
    let dust_fee = ctx.chain.relay_dust_fee();
    let mut rest = remainder % count;
    let mut shared = Vec::with_capacity(outputs.len());
    for out in outputs {
        let to = address(out.script_pubkey().as_bytes(), &ctx.key_io);
        let dynamic = without_amount.contains(&to);
        let out = if dynamic {
            let value = remainder / count + std::mem::take(&mut rest);
            TxOut::from_duffs(value, out.script_pubkey().clone())
        } else {
            out.clone()
        };
        if is_dust(&out, dust_fee) {
            return Err(if dynamic {
                RpcError::new(
                    RPC_WALLET_INSUFFICIENT_FUNDS,
                    "Dynamically assigned remainder results in dust output.",
                )
            } else {
                invalid(format!("Specified output amount to {to} is below dust threshold."))
            });
        }
        shared.push(out);
    }
    Ok(shared)
}

// Core: wallet/rpc/spend.cpp:1154-1330
fn sendall(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    let poor = |message: &str| RpcError::new(RPC_WALLET_INSUFFICIENT_FUNDS, message);
    locked_synced(&*wallet, |ops| {
        let options = Options::read(arg(4), [arg(1), arg(2), arg(3)])?;
        let (recipients, without_amount) = sendall_recipients(arg(0))?;
        let control = sendall_control(ctx, ops, &options)?;
        let (fee_rate, reason) = ops.minimum_fee_rate(&control);
        if let Some(wanted) = control.fee_rate.filter(|wanted| fee_rate > *wanted) {
            return Err(invalid(format!(
                "Fee rate ({}) is lower than the minimum fee rate setting ({})",
                rate_text(wanted),
                rate_text(fee_rate)
            )));
        }
        let limits = ops.fee_limits();
        if reason == FeeReason::Fallback && !limits.fallback_allowed {
            return Err(RpcError::new(
                RPC_WALLET_ERROR,
                "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.",
            ));
        }

        let (inputs, locktime) = (options.get("inputs"), options.get("locktime"));
        let tx = construct_transaction(&ctx.key_io, inputs, &recipients, locktime)?;
        let mut inputs = tx.inputs().clone();
        let send_max = options.flag("send_max", false)?;
        let total = if options.has("inputs") {
            if options.has("send_max") {
                return Err(invalid("Cannot combine send_max with specific inputs."));
            }
            if options.has("minconf") || options.has("maxconf") {
                return Err(invalid("Cannot combine minconf or maxconf with specific inputs."));
            }
            chosen_value(ops, &inputs, &control)?
        } else {
            let mut total = 0;
            for coin in ops.available_coins(&CoinFilter {
                coin_type: control.coin_type,
                min_depth: control.min_depth,
                max_depth: control.max_depth,
                include_watch_only: control.allow_watch_only,
                min_amount: 0,
                ..CoinFilter::default()
            }) {
                let size = coin.input_bytes.filter(|size| *size > 0).ok_or_else(|| {
                    let check = "output.input_bytes > 0";
                    internal_bug(&*ctx.control, check, file!(), line!(), "operator()")
                })?;
                if send_max && get_fee(fee_rate, size) > coin.value {
                    continue;
                }
                inputs.push(TxIn::new(coin.outpoint, Vec::new().into(), u32::MAX));
                total += coin.value;
            }
            total
        };
        let with = |inputs: Vec<TxIn>, outputs: Vec<TxOut>| {
            Transaction::new(
                tx.version(),
                tx.tx_type(),
                inputs,
                outputs,
                tx.lock_time(),
                tx.extra_payload().clone(),
            )
        };

        // Core's -1, for an input it cannot size, is the largest size as a `uint32_t`.
        let sized = Arc::new(Tx::new(with(inputs.clone(), tx.outputs().clone())));
        let size = ops.max_signed_size(&sized);
        let fee = get_fee(fee_rate, size.unwrap_or(u32::MAX));
        let effective = total - fee;
        if fee > limits.max_tx_fee {
            return Err(RpcError::new(
                RPC_WALLET_ERROR,
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
            ));
        }
        if effective <= 0 {
            return Err(poor(if send_max {
                "Total value of UTXO pool too low to pay for transaction, try using lower feerate."
            } else {
                "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option."
            }));
        }
        if size.is_some_and(|size| i64::from(size) > MAX_STANDARD_TX_SIZE) {
            return Err(RpcError::new(RPC_WALLET_ERROR, "Transaction too large."));
        }
        let claimed: Amount = tx.outputs().iter().map(TxOut::value).sum();
        if claimed > total {
            return Err(poor("Assigned more value to outputs than available funds."));
        }
        let remainder = effective - claimed;
        if remainder < 0 {
            return Err(poor("Insufficient funds for fees after creating specified outputs."));
        }
        let outputs = share_remainder(ctx, tx.outputs(), &without_amount, remainder)?;
        if options.flag("lock_unspents", false)? {
            for input in &inputs {
                ops.lock_coin(&input.prevout(), false)?;
            }
        }
        finish(ctx, &*wallet, ops, &options, with(inputs, outputs))
    })
}

#[cfg(test)]
mod tests;
