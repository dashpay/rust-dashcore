// SPDX-License-Identifier: MIT
//! `wallet/rpc/spend.cpp`: sending, funding and signing. `send` and `sendall` are in
//! [`send`](super::send), the PSBT commands in [`psbt`](super::psbt).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use dash_args::univalue::ValueType;
use dash_consensus::coins::Coin;
use dash_consensus::primitives::{OutPoint, Transaction, TxHash};
use dash_consensus::subsidy::COIN;
use dash_consensus::{CoreSerialize as _, TxRef};
use dashd_wallet_api::{
    CoinControl, CoinType, Created, FeeEstimateMode, FeeReason, KeyOrigin, KeyUse, PubKeyInfo,
    Recipient, Wallet, WalletKind, WalletOps, flags,
};

use super::backup::signing_key;
use super::psbt::script_keys;
use super::{
    Entry, WalletRpc, avoid_reuse_flag, ensure_unlocked, has_flag, include_watch_only, locked,
    locked_synced, member, optional_bool, type_check_obj, wallet_for_request,
};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::descriptor::{ParsedDescriptor, SigningProvider, hex};
use crate::key_io::{
    Destination, KeyIoParams, decode_destination, decode_destination_with_error,
    decode_platform_destination, hash160,
};
use crate::mempool::{fee_mode, parse_confirm_target};
use crate::mining::decode_hex_tx;
use crate::peers::amount;
use crate::protocol::{
    RPC_DESERIALIZATION_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_WALLET_ERROR,
    RPC_WALLET_INSUFFICIENT_FUNDS, RpcError,
};
use crate::rawtransaction::{
    amount_from_value, amount_with_decimals, parse_prevouts, parse_sighash_string, sign_result,
};
use crate::request::{
    JsonRpcRequest, find_value, get_array, get_int_i32, get_int_i64, get_obj, param, parse_hex,
};
use crate::sign::{
    FillableSigningProvider, KeyId, SigningProvider as _, data_from_transaction, sign_transaction,
};
use crate::util::hex_to_pubkey;

pub(super) const COMMANDS: &[Entry] = &[
    ("fundrawtransaction", fundrawtransaction),
    ("sendmany", sendmany),
    ("sendtoaddress", sendtoaddress),
    ("settxfee", settxfee),
    ("signrawtransactionwithwallet", signrawtransactionwithwallet),
];

/// `MAX_STANDARD_TX_SIZE`.
// Core: policy/policy.h:27
pub(super) const MAX_STANDARD_TX_SIZE: i64 = 100_000;
/// The size of an input with an empty scriptSig.
const MIN_INPUT_SIZE: i64 = 41;

pub(super) fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

/// `ParseRecipients`: `subtract_fee` are the addresses whose amount pays the fee.
// Core: wallet/rpc/spend.cpp:26-75
fn parse_recipients(
    ctx: &WalletRpc,
    amounts: &[(String, UniValue)],
    subtract_fee: &[UniValue],
) -> Result<Vec<Recipient>, RpcError> {
    // A Platform address and a base58 one can pay the same script.
    let mut scripts = HashSet::new();
    let mut pay_fee: Option<HashSet<&str>> = None;
    let mut recipients = Vec::with_capacity(amounts.len());
    for (address, value) in amounts {
        let (script, platform) = match decode_destination_with_error(address, &ctx.key_io) {
            Ok(dest) => (dest.script(), false),
            Err((error, _)) => {
                let platform = decode_platform_destination(address, &ctx.key_io).map_err(|_| {
                    RpcError::new(
                        RPC_INVALID_ADDRESS_OR_KEY,
                        format!("Invalid Dash address: {address} ({error})"),
                    )
                })?;
                if !ctx.chain.is_v24_active() {
                    return Err(invalid(format!(
                        "Invalid param for {address}, paying a Platform address requires an asset lock transaction of version 2, which is only valid after v24 activation"
                    )));
                }
                (platform.script(), true)
            }
        };
        if !scripts.insert(script.clone()) {
            return Err(invalid(format!("Invalid parameter, duplicated address: {address}")));
        }
        let amount = amount_from_value(value)?;
        let pay_fee = match &mut pay_fee {
            Some(addresses) => addresses,
            none => {
                none.insert(subtract_fee.iter().map(UniValue::get_str).collect::<Result<_, _>>()?)
            }
        };
        let pays_fee = pay_fee.contains(address.as_str());
        if platform && pays_fee {
            return Err(invalid("subtractfeefromamount is not supported for Platform addresses"));
        }
        recipients.push(Recipient {
            script,
            amount,
            subtract_fee: pays_fee,
            platform,
        });
    }
    Ok(recipients)
}

/// `SetFeeEstimateMode`.
// Core: wallet/rpc/spend.cpp:207-227
pub(super) fn set_fee_estimate_mode(
    ctx: &WalletRpc,
    control: &mut CoinControl,
    conf_target: &UniValue,
    estimate_mode: &UniValue,
    fee_rate: &UniValue,
    override_min_fee: bool,
) -> Result<(), RpcError> {
    if !fee_rate.is_null() {
        if !conf_target.is_null() {
            return Err(invalid(
                "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ));
        }
        if !estimate_mode.is_null() && estimate_mode.get_str()? != "unset" {
            return Err(invalid("Cannot specify both estimate_mode and fee_rate"));
        }
        // Duffs per byte with three decimals are duffs per kB.
        control.fee_rate = Some(amount_with_decimals(fee_rate, 3)?);
        control.override_fee_rate |= override_min_fee;
        return Ok(());
    }
    if !estimate_mode.is_null() {
        control.fee_mode = match fee_mode(estimate_mode.get_str()?)? {
            "economical" => FeeEstimateMode::Economical,
            "conservative" => FeeEstimateMode::Conservative,
            _ => FeeEstimateMode::Unset,
        };
    }
    if !conf_target.is_null() {
        let target = parse_confirm_target(conf_target, ctx.chain.estimate_max_blocks())?;
        control.confirm_target = Some(target);
    }
    Ok(())
}

/// `UseCoinJoin`.
// Core: wallet/coincontrol.h:85-88
pub(super) fn use_coinjoin(control: &mut CoinControl, on: bool) {
    control.coin_type = if on {
        CoinType::OnlyFullyMixed
    } else {
        CoinType::All
    };
}

/// `StringForFeeReason`.
// Core: util/fees.cpp:17-35
fn fee_reason_text(reason: FeeReason) -> &'static str {
    match reason {
        FeeReason::None => "None",
        FeeReason::HalfEstimate => "Half Target 60% Threshold",
        FeeReason::FullEstimate => "Target 85% Threshold",
        FeeReason::DoubleEstimate => "Double Target 95% Threshold",
        FeeReason::Conservative => "Conservative Double Target longer horizon",
        FeeReason::MempoolMin => "Mempool Min Fee",
        FeeReason::PayTxFee => "PayTxFee set",
        FeeReason::Fallback => "Fallback fee",
        FeeReason::Required => "Minimum Required Fee",
    }
}

/// `SendMoney`.
// Core: wallet/rpc/spend.cpp:164-192
fn send_money(
    ops: &mut dyn WalletOps,
    control: &CoinControl,
    recipients: &[Recipient],
    mut values: BTreeMap<String, String>,
    verbose: bool,
) -> Result<UniValue, RpcError> {
    ensure_unlocked(ops)?;
    if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            "Error: Private keys are disabled for this wallet",
        ));
    }
    if control.coin_type == CoinType::OnlyFullyMixed {
        values.insert("DS".into(), "1".into());
    }
    let created = ops
        .create_transaction(recipients, control, Some(KeyUse::General))
        .map_err(|e| RpcError::new(RPC_WALLET_INSUFFICIENT_FUNDS, e.to_string()))?;
    let txid = ops.commit_transaction(created.tx, values, Vec::new())?.to_string();
    if !verbose {
        return Ok(txid.into());
    }
    let mut entry = UniValue::new_object();
    entry.push_kv_end("txid", txid.into());
    entry.push_kv_end("fee_reason", fee_reason_text(created.fee_reason).into());
    Ok(entry)
}

/// The `mapValue` entries of the arguments that are not empty.
fn comments(entries: &[(&str, &UniValue)]) -> Result<BTreeMap<String, String>, RpcError> {
    let mut values = BTreeMap::new();
    for (key, value) in entries {
        if !value.is_null() && !value.get_str()?.is_empty() {
            values.insert((*key).to_owned(), value.get_str()?.to_owned());
        }
    }
    Ok(values)
}

// Core: wallet/rpc/spend.cpp:281-331
fn sendtoaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let values = comments(&[("comment", arg(2)), ("to", arg(3))])?;
        let subtract_fee = optional_bool(arg(4))?.unwrap_or(false);
        let mut control = coin_control(ctx);
        use_coinjoin(&mut control, optional_bool(arg(6))?.unwrap_or(false));
        control.avoid_address_reuse = avoid_reuse_flag(arg(9), ops)?;
        // Avoiding reuse avoids partial spends too.
        control.avoid_partial_spends |= control.avoid_address_reuse;
        set_fee_estimate_mode(ctx, &mut control, arg(7), arg(8), arg(10), false)?;
        ensure_unlocked(ops)?;
        let address = arg(0).get_str()?.to_owned();
        let subtract: &[_] = if subtract_fee {
            &[address.as_str().into()]
        } else {
            &[]
        };
        let recipients = parse_recipients(ctx, &[(address, arg(1).clone())], subtract)?;
        let verbose = optional_bool(arg(11))?.unwrap_or(false);
        send_money(ops, &control, &recipients, values, verbose)
    })
}

// Core: wallet/rpc/spend.cpp:393-431
fn sendmany(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        if !arg(0).is_null() && !arg(0).get_str()?.is_empty() {
            return Err(invalid("Dummy value must be set to \"\""));
        }
        let amounts = get_obj(arg(1))?;
        let values = comments(&[("comment", arg(4))])?;
        let subtract_fee = if arg(5).is_null() {
            &[]
        } else {
            get_array(arg(5))?
        };
        let mut control = coin_control(ctx);
        use_coinjoin(&mut control, optional_bool(arg(7))?.unwrap_or(false));
        set_fee_estimate_mode(ctx, &mut control, arg(8), arg(9), arg(10), false)?;
        let recipients = parse_recipients(ctx, amounts, subtract_fee)?;
        let verbose = optional_bool(arg(11))?.unwrap_or(false);
        send_money(ops, &control, &recipients, values, verbose)
    })
}

/// `CCoinControl`'s constructor.
// Core: wallet/coincontrol.cpp:10-14
pub(crate) fn coin_control(ctx: &WalletRpc) -> CoinControl {
    CoinControl {
        avoid_partial_spends: ctx.avoid_partial_spends,
        ..CoinControl::default()
    }
}

/// `CFeeRate::ToString`.
// Core: policy/feerate.cpp:39-45
fn fee_rate_text(rate: i64) -> String {
    format!("{}.{:08} DASH/kB", rate / COIN, rate % COIN)
}

// Core: wallet/rpc/spend.cpp:450-473
fn settxfee(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let rate = amount_from_value(param(&request.params, 0))?;
        let limits = ops.fee_limits();
        let relay = ctx.chain.relay_min_fee();
        let refused = |bound: &str, limit| {
            Err(invalid(format!("txfee cannot be {bound} ({})", fee_rate_text(limit))))
        };
        if rate != 0 {
            if rate < relay {
                return refused("less than min relay tx fee", relay);
            }
            if rate < limits.wallet_min_fee {
                return refused("less than wallet min fee", limits.wallet_min_fee);
            }
            if rate > limits.max_tx_fee {
                return refused("more than wallet max tx fee", limits.max_tx_fee);
            }
        }
        ops.set_pay_tx_fee(rate)?;
        Ok(true.into())
    })
}

/// `FundTransaction`'s options, by name; `None` for any type.
// Core: wallet/rpc/spend.cpp:530-558
const FUND_OPTIONS: &[(&str, Option<ValueType>)] = &[
    ("add_inputs", Some(ValueType::Bool)),
    ("add_to_wallet", Some(ValueType::Bool)),
    ("changeAddress", Some(ValueType::Str)),
    ("changePosition", Some(ValueType::Num)),
    ("change_address", Some(ValueType::Str)),
    ("change_position", Some(ValueType::Num)),
    ("conf_target", Some(ValueType::Num)),
    ("estimate_mode", Some(ValueType::Str)),
    ("feeRate", None),
    ("fee_rate", None),
    ("includeWatching", Some(ValueType::Bool)),
    ("include_unsafe", Some(ValueType::Bool)),
    ("include_watching", Some(ValueType::Bool)),
    ("input_sizes", Some(ValueType::Arr)),
    ("inputs", Some(ValueType::Arr)),
    ("lockUnspents", Some(ValueType::Bool)),
    ("lock_unspents", Some(ValueType::Bool)),
    ("locktime", Some(ValueType::Num)),
    ("maxconf", Some(ValueType::Num)),
    ("minconf", Some(ValueType::Num)),
    ("psbt", Some(ValueType::Bool)),
    ("solving_data", Some(ValueType::Obj)),
    ("subtractFeeFromOutputs", Some(ValueType::Arr)),
    ("subtract_fee_from_outputs", Some(ValueType::Arr)),
    ("use_cj", Some(ValueType::Bool)),
];

/// What a funding command's options ask for besides the coin control.
struct Funding<'a> {
    change_pos: Option<i32>,
    lock_unspents: bool,
    subtract_fee: &'a [UniValue],
}

/// `FundTransaction`'s reading of `options`, a null, a boolean or an object.
// Core: wallet/rpc/spend.cpp:512-639
fn fund_options<'a>(
    ctx: &WalletRpc,
    ops: &dyn WalletOps,
    tx: &Transaction,
    options: &'a UniValue,
    control: &mut CoinControl,
    override_min_fee: bool,
) -> Result<Funding<'a>, RpcError> {
    let mut funding = Funding {
        change_pos: None,
        lock_unspents: false,
        subtract_fee: &[],
    };
    if options.is_null() {
        control.allow_watch_only = include_watch_only(options, ops)?;
        return Ok(funding);
    }
    if let UniValue::Bool(watch_only) = options {
        control.allow_watch_only = *watch_only;
        return Ok(funding);
    }
    type_check_obj(get_obj(options)?, FUND_OPTIONS)?;
    let option = |key| member(options, key);
    // The option's first spelling wins.
    let either = |new, old| option(new).or_else(|| option(old));
    if let Some(v) = option("add_inputs") {
        control.allow_other_inputs = v.get_bool()?;
    }
    if let Some(v) = either("change_address", "changeAddress") {
        let dest = decode_destination(v.get_str()?, &ctx.key_io).ok_or_else(|| {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Change address must be a valid Dash address")
        })?;
        control.change_script = Some(dest.script());
    }
    if let Some(v) = either("change_position", "changePosition") {
        funding.change_pos = Some(get_int_i32(v)?).filter(|pos| *pos != -1);
    }
    let watching = either("include_watching", "includeWatching").unwrap_or(&UniValue::Null);
    control.allow_watch_only = include_watch_only(watching, ops)?;
    if let Some(v) = either("lock_unspents", "lockUnspents") {
        funding.lock_unspents = v.get_bool()?;
    }
    if let Some(v) = option("include_unsafe") {
        control.include_unsafe_inputs = v.get_bool()?;
    }
    if let Some(v) = option("feeRate") {
        if option("fee_rate").is_some() {
            return Err(invalid("Cannot specify both fee_rate (duff/B) and feeRate (DASH/kB)"));
        }
        if option("conf_target").is_some() {
            return Err(invalid(
                "Cannot specify both conf_target and feeRate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            ));
        }
        if option("estimate_mode").is_some() {
            return Err(invalid("Cannot specify both estimate_mode and feeRate"));
        }
        control.fee_rate = Some(amount_from_value(v)?);
        control.override_fee_rate = true;
    }
    if let Some(v) = either("subtract_fee_from_outputs", "subtractFeeFromOutputs") {
        funding.subtract_fee = get_array(v)?;
    }
    if let Some(v) = option("use_cj") {
        use_coinjoin(control, v.get_bool()?);
        if control.coin_type == CoinType::OnlyFullyMixed {
            for input in tx.inputs() {
                let coin = input.prevout();
                if !ops.is_fully_mixed(&coin) {
                    return Err(invalid(format!(
                        "Input not available. UTXO ({}:{}) is not fully mixed.",
                        coin.txid(),
                        coin.index()
                    )));
                }
            }
        }
    }
    if let Some(v) = option("minconf") {
        control.min_depth = get_int_i32(v)?;
        if control.min_depth < 0 {
            return Err(invalid("Negative minconf"));
        }
    }
    if let Some(v) = option("maxconf") {
        control.max_depth = get_int_i32(v)?;
        if control.max_depth < control.min_depth {
            return Err(invalid(format!(
                "maxconf can't be lower than minconf: {} < {}",
                control.max_depth, control.min_depth
            )));
        }
    }
    let fee = |key| option(key).unwrap_or(&UniValue::Null);
    let (target, mode, rate) = (fee("conf_target"), fee("estimate_mode"), fee("fee_rate"));
    set_fee_estimate_mode(ctx, control, target, mode, rate, override_min_fee)?;
    if let Some(v) = option("solving_data") {
        solving_data(v, &ctx.key_io, control)?;
    }
    if let Some(v) = option("input_sizes") {
        input_sizes(get_array(v)?, control)?;
    }
    Ok(funding)
}

/// The `solving_data` option: what solves the inputs that are not the wallet's.
// Core: wallet/rpc/spend.cpp:641-679
fn solving_data(
    data: &UniValue,
    p: &KeyIoParams,
    control: &mut CoinControl,
) -> Result<(), RpcError> {
    let list = |key| member(data, key).map_or(Ok(&[][..]), get_array);
    get_obj(data)?;
    let mut provider = SigningProvider::default();
    for key in list("pubkeys")? {
        let pubkey = hex_to_pubkey(key.get_str()?)?;
        provider.add_script(Destination::PkHash(hash160(&pubkey)).script());
        provider.add_pubkey(pubkey);
    }
    for script in list("scripts")? {
        let text = script.get_str()?;
        let script = parse_hex(text).ok_or_else(|| {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, format!("'{text}' is not hex"))
        })?;
        provider.add_script(script);
    }
    for descriptor in list("descriptors")? {
        let text = descriptor.get_str()?;
        let parsed = ParsedDescriptor::parse(text, p, true)
            .map_err(|e| invalid(format!("Unable to parse descriptor '{text}': {e}")))?;
        // One that does not derive adds nothing.
        let _ = parsed.expand_into(0, &mut provider);
    }
    let external = &mut control.external_provider;
    external.redeem_scripts.extend(provider.scripts().map(<[u8]>::to_vec));
    external.pubkeys.extend(provider.pubkeys().map(|(pubkey, origin)| PubKeyInfo {
        pubkey: pubkey.to_vec(),
        origin: origin.map(|origin| KeyOrigin {
            fingerprint: origin.fingerprint,
            path: origin.path.clone(),
        }),
    }));
    Ok(())
}

/// The `input_sizes` option.
// Core: wallet/rpc/spend.cpp:681-710
fn input_sizes(inputs: &[UniValue], control: &mut CoinControl) -> Result<(), RpcError> {
    for input in inputs {
        // Core reads what is not an object as one without members.
        let input = match input {
            UniValue::Obj(members) => &members[..],
            _ => &[],
        };
        let txid: TxHash = parse_hash_v(find_value(input, "txid"), "txid")?;
        let vout = find_value(input, "vout");
        if !vout.is_num() {
            return Err(invalid("Invalid parameter, missing vout key"));
        }
        let vout = u32::try_from(get_int_i32(vout)?)
            .map_err(|_| invalid("Invalid parameter, vout cannot be negative"))?;
        let size = find_value(input, "size");
        if !size.is_num() {
            return Err(invalid("Invalid parameter, missing size key"));
        }
        let size = get_int_i64(size)?;
        if size < MIN_INPUT_SIZE {
            return Err(invalid(
                "Invalid parameter, size cannot be less than 41 bytes (size of outpoint + sequence + empty scriptSig)",
            ));
        }
        if size > MAX_STANDARD_TX_SIZE {
            return Err(invalid(format!(
                "Invalid parameter, size cannot be greater than the maximum standard tx size of {MAX_STANDARD_TX_SIZE}"
            )));
        }
        control.input_weights.insert(OutPoint::new(txid, vout), size);
    }
    Ok(())
}

/// `subtractFeeFromOutputs`' positions among `outputs` outputs.
// Core: wallet/rpc/spend.cpp:718-727
fn fee_positions(positions: &[UniValue], outputs: usize) -> Result<BTreeSet<u32>, RpcError> {
    let mut found = BTreeSet::new();
    for position in positions {
        let pos = get_int_i32(position)?;
        let known = u32::try_from(pos);
        if known.is_ok_and(|pos| found.contains(&pos)) {
            return Err(invalid(format!("Invalid parameter, duplicated position: {pos}")));
        }
        let known =
            known.map_err(|_| invalid(format!("Invalid parameter, negative position: {pos}")))?;
        if known as usize >= outputs {
            return Err(invalid(format!("Invalid parameter, position too large: {pos}")));
        }
        found.insert(known);
    }
    Ok(found)
}

/// `FundTransaction`.
// Core: wallet/rpc/spend.cpp:512-734
pub(super) fn fund(
    ctx: &WalletRpc,
    ops: &mut dyn WalletOps,
    tx: TxRef,
    options: &UniValue,
    mut control: CoinControl,
    override_min_fee: bool,
) -> Result<Created, RpcError> {
    let funding = fund_options(ctx, ops, tx.raw(), options, &mut control, override_min_fee)?;
    let outputs = tx.raw().outputs().len();
    if outputs == 0 {
        return Err(invalid("TX must have at least one output"));
    }
    let change_pos = funding.change_pos.map(u32::try_from).transpose();
    let change_pos = change_pos
        .ok()
        .filter(|pos| pos.is_none_or(|pos| pos as usize <= outputs))
        .ok_or_else(|| invalid("changePosition out of bounds"))?;
    let subtract_fee = fee_positions(funding.subtract_fee, outputs)?;
    ops.fund_transaction(tx, change_pos, &subtract_fee, &control, funding.lock_unspents)
        .map_err(|e| RpcError::new(RPC_WALLET_ERROR, e.to_string()))
}

// Core: wallet/rpc/spend.cpp:835-859
fn fundrawtransaction(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let tx = decode_hex_tx(param(&request.params, 0).get_str()?)
        .ok_or_else(|| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
    let options = param(&request.params, 1);
    let created = locked_synced(&*wallet, |ops| {
        fund(ctx, ops, Arc::new(tx), options, coin_control(ctx), true)
    })?;
    let mut result = UniValue::new_object();
    result.push_kv_end("hex", hex(&created.tx.raw().core_serialize()).into());
    result.push_kv_end("fee", amount(created.fee));
    result.push_kv_end("changepos", created.change_pos.map_or(-1, i64::from).into());
    Ok(result)
}

/// Whether `GetAllScriptPubKeyMans` has any: a descriptor wallet without a descriptor has none.
// Core: wallet/wallet.cpp:4297-4304
pub(crate) fn has_key_manager(wallet: &dyn Wallet, ops: &dyn WalletOps) -> Result<bool, RpcError> {
    let mut has = wallet.kind() == WalletKind::Legacy;
    if !has {
        ops.descriptors(false, &mut |_, _| has = true)?;
    }
    Ok(has)
}

/// The secret keys and redeem scripts the wallet has for `scripts`.
pub(crate) fn signing_keys(
    ops: &dyn WalletOps,
    scripts: &[&[u8]],
) -> Result<FillableSigningProvider, RpcError> {
    let mut keystore = FillableSigningProvider::default();
    ops.with_signing_data(scripts, KeyUse::General, &mut |data| {
        for script in &data.public.redeem_scripts {
            keystore.add_cscript(script);
        }
        for public in &data.public.pubkeys {
            if let Some(key) = data.key(&hash160(&public.pubkey)) {
                keystore.add_key(signing_key(key));
            }
        }
    })?;
    Ok(keystore)
}

/// Adds the wallet's secret key of `id`, if it has one.
pub(super) fn add_signing_key(
    ops: &dyn WalletOps,
    id: &KeyId,
    keystore: &mut FillableSigningProvider,
) -> Result<(), RpcError> {
    if keystore.get_key(id).is_none() {
        ops.with_key(id, KeyUse::General, &mut |key| keystore.add_key(signing_key(key)))?;
    }
    Ok(())
}

/// `CWallet::SignTransaction`: signs what the wallet can of `tx`, whose inputs spend `coins`, and
/// gives a text for each input that is not fully signed. In Core a legacy wallet is itself the
/// provider, so its keys are also found by the redeem script that an input already shows.
// Core: wallet/wallet.cpp:2370-2383, wallet/scriptpubkeyman.cpp:745, :2699
pub(crate) fn sign_inputs(
    wallet: &dyn Wallet,
    ops: &dyn WalletOps,
    tx: &mut Transaction,
    coins: &BTreeMap<OutPoint, Coin>,
    hash_type: i32,
) -> Result<BTreeMap<usize, String>, RpcError> {
    let scripts: Vec<&[u8]> = coins.values().map(|coin| coin.script_pubkey().as_slice()).collect();
    let mut keystore = signing_keys(ops, &scripts)?;
    if wallet.kind() == WalletKind::Legacy {
        for (n, input) in tx.inputs().iter().enumerate() {
            let Some(coin) = coins.get(&input.prevout()) else {
                continue;
            };
            let shown = data_from_transaction(tx, n, coin.script_pubkey().as_slice());
            for (id, _) in script_keys(&shown.redeem_script) {
                add_signing_key(ops, &id, &mut keystore)?;
            }
        }
    }
    Ok(sign_transaction(tx, &keystore, coins, hash_type))
}

// Core: wallet/rpc/spend.cpp:915-950
fn signrawtransactionwithwallet(
    ctx: &WalletRpc,
    request: &JsonRpcRequest,
) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let mut mtx = decode_hex_tx(param(&request.params, 0).get_str()?)
        .ok_or_else(|| {
            RpcError::new(
                RPC_DESERIALIZATION_ERROR,
                "TX decode failed. Make sure the tx has at least one input.",
            )
        })?
        .into_raw();
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let mut found = mtx.inputs().iter().map(|input| (input.prevout(), None)).collect();
        ctx.chain.find_coins(&mut found);
        let mut coins: BTreeMap<OutPoint, Coin> = found
            .into_iter()
            .filter_map(|(out, coin)| {
                let coin = coin?;
                let height = u32::try_from(coin.height).unwrap_or(0);
                Some((out, Coin::new(coin.value, &coin.script, height, coin.coinbase)))
            })
            .collect();
        parse_prevouts(param(&request.params, 1), None, &mut coins)?;
        let hash_type = parse_sighash_string(param(&request.params, 2))?;
        // Core tries each of the wallet's key managers in turn: without one there is no error to
        // report.
        if !has_key_manager(&*wallet, ops)? {
            return Ok(sign_result(&mtx, false, &BTreeMap::new()));
        }
        let errors = sign_inputs(&*wallet, ops, &mut mtx, &coins, hash_type)?;
        Ok(sign_result(&mtx, errors.is_empty(), &errors))
    })
}
