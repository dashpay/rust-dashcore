// SPDX-License-Identifier: MIT
//! `wallet/rpc/backup.cpp`: keys, scripts and descriptors into and out of a wallet, and whole
//! wallet files.

use std::path::Path;

use dash_signing::secret::SecretBytes;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressPurpose, Birth, BlockMeta, DescriptorImport, KeyUse, PubKeyInfo, RescanReservation,
    Wallet, WalletError, WalletKey, WalletKind, WalletOps, flags,
};

use super::lifecycle::loaded;
use super::{
    Entry, NO_LAST_BLOCK, WalletRpc, address_book_label, destination, ensure_legacy,
    ensure_unlocked, has_flag, label_from_value, locked, locked_keeping, member, optional_bool,
    push_warnings, rescanning, wallet_for_request,
};
use crate::descriptor::ParsedDescriptor;
use crate::key_io::{
    Destination, Key, KeyIoParams, decode_destination, decode_secret, encode_secret, hash160,
};
use crate::protocol::{
    RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR,
    RPC_WALLET_ERROR, RpcError,
};
use crate::request::{JsonRpcRequest, get_array, get_int_i64, param, parse_hex};
use crate::util::{hex_to_pubkey, parse_descriptor_range};
use crate::{KEY_MEMORY, UniValue};

pub(super) const COMMANDS: &[Entry] = &[
    ("abortrescan", abortrescan),
    ("backupwallet", backupwallet),
    ("dumpprivkey", dumpprivkey),
    ("importaddress", importaddress),
    ("importdescriptors", importdescriptors),
    ("importprivkey", importprivkey),
    ("importpubkey", importpubkey),
    ("restorewallet", restorewallet),
];

/// `TIMESTAMP_WINDOW`.
// Core: chain.h:32
pub(super) const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;

pub(super) fn wallet_error(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_WALLET_ERROR, message)
}

pub(super) fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

/// `IsAbortingRescan`.
fn aborting(wallet: &dyn Wallet) -> bool {
    wallet.scanning().is_some_and(|scan| scan.aborting)
}

/// `RescanWallet`.
// Core: wallet/rpc/backup.cpp:81-89
pub(super) fn rescan(
    wallet: &dyn Wallet,
    reservation: &dyn RescanReservation,
    time: i64,
    update: bool,
) -> Result<(), RpcError> {
    let scanned = wallet.rescan_from_time(reservation, time, update)?;
    if aborting(wallet) {
        return Err(RpcError::new(RPC_MISC_ERROR, "Rescan aborted by user."));
    }
    if scanned > time {
        return Err(wallet_error(
            "Rescan was unable to fully rescan the blockchain. Some transactions may be missing.",
        ));
    }
    Ok(())
}

/// Whether the time of an entry counts for the scan after the imports. Under a light client a
/// refused entry has nothing to look for.
pub(super) fn counts_for_scan<T>(ctx: &WalletRpc, imported: &Result<T, RpcError>) -> bool {
    imported.is_ok() || !ctx.chain.scans_for_wallets()
}

/// The reservation of an import that rescans from the genesis block; none without `wanted`.
fn reserve_full_rescan(
    ctx: &WalletRpc,
    wallet: &dyn Wallet,
    wanted: bool,
) -> Result<Option<Box<dyn RescanReservation>>, RpcError> {
    if !wanted {
        return Ok(None);
    }
    if ctx.chain.have_pruned() {
        return Err(wallet_error("Rescan is disabled when blocks are pruned"));
    }
    wallet.reserve_rescan(false).ok_or_else(rescanning).map(Some)
}

/// `ResubmitWalletTransactions(relay=false, force=true)`.
fn resubmit(wallet: &dyn Wallet) -> Result<(), RpcError> {
    locked(wallet, |ops| {
        ops.resubmit(false, true);
        Ok(())
    })
}

/// A valid key as the wallet takes it.
pub(super) fn wallet_key(key: Key) -> WalletKey {
    let mut secret = Secure::<32>::zeroed();
    secret.copy_from_slice(key.secret.bytes());
    WalletKey::new(secret, key.compressed).expect("a decoded key is valid")
}

/// A wallet's key as the signing code takes it.
pub(crate) fn signing_key(key: &WalletKey) -> Key {
    Key {
        secret: SecretBytes::new(key.secret(), &KEY_MEMORY).expect("a wallet's key is valid"),
        compressed: key.compressed(),
    }
}

/// A WIF argument of an import.
pub(super) fn private_key(text: &str, p: &KeyIoParams) -> Result<WalletKey, RpcError> {
    decode_secret(text, p)
        .map(wallet_key)
        .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key encoding"))
}

// Core: wallet/rpc/backup.cpp:136-195
fn importprivkey(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let reservation = locked_keeping(&*wallet, |ops| {
        if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(wallet_error(
                "Cannot import private keys to a wallet with private keys disabled",
            ));
        }
        ensure_legacy(&*wallet)?;
        ensure_unlocked(ops)?;
        let text = param(&request.params, 0).get_str()?;
        let label = param(&request.params, 1);
        let label_text = label_from_value(label)?;
        let wanted = optional_bool(param(&request.params, 2))?.unwrap_or(true);
        let reservation = reserve_full_rescan(ctx, &*wallet, wanted)?;
        let key = private_key(text, &ctx.key_io)?;
        let script = Destination::PkHash(key.key_id()).script();
        if !label.is_null() || address_book_label(ops, &script).is_none() {
            let _ = ops.set_address_book(&script, label_text, Some(AddressPurpose::Receive));
        }
        ops.import_key(&key, Birth::Time(1))
            .map_err(|_| wallet_error("Error adding key to wallet"))?;
        Ok(reservation)
    })?;
    if let Some(reservation) = reservation {
        rescan(&*wallet, &*reservation, 0, true)?;
    }
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:214-221
fn abortrescan(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    Ok(wallet_for_request(&*ctx.loader, request)?.abort_rescan().into())
}

// Core: wallet/rpc/backup.cpp:254-319
fn importaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    let label = label_from_value(param(&request.params, 1))?;
    let wanted = optional_bool(param(&request.params, 2))?.unwrap_or(true);
    let reservation = reserve_full_rescan(ctx, &*wallet, wanted)?;
    let p2sh = optional_bool(param(&request.params, 3))?.unwrap_or(false);
    locked(&*wallet, |ops| {
        let text = param(&request.params, 0).get_str()?;
        let mut scripts = Vec::new();
        if let Some(dest) = decode_destination(text, &ctx.key_io) {
            if p2sh {
                return Err(RpcError::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Cannot use the p2sh flag with an address - use a script instead",
                ));
            }
            scripts.push(dest.script());
        } else if let Some(script) = parse_hex(text) {
            // Core looks at none of these imports' results.
            let _ = ops.import_scripts(&[&script], 0);
            if p2sh {
                scripts.push(Destination::ScriptHash(hash160(&script)).script());
            }
            scripts.push(script);
        } else {
            return Err(RpcError::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid Dash address or script",
            ));
        }
        let scripts: Vec<_> = scripts.iter().map(Vec::as_slice).collect();
        let _ = ops.import_script_pubkeys(Some(label), &scripts, false, 1);
        Ok(())
    })?;
    if let Some(reservation) = reservation {
        rescan(&*wallet, &*reservation, 0, true)?;
        resubmit(&*wallet)?;
    }
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:442-488
fn importpubkey(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    let label = label_from_value(param(&request.params, 1))?;
    let wanted = optional_bool(param(&request.params, 2))?.unwrap_or(true);
    let reservation = reserve_full_rescan(ctx, &*wallet, wanted)?;
    let pubkey = hex_to_pubkey(param(&request.params, 0).get_str()?)?;
    locked(&*wallet, |ops| {
        let script = Destination::PkHash(hash160(&pubkey)).script();
        // Core looks at neither result.
        let _ = ops.import_script_pubkeys(Some(label), &[&script], true, 1);
        let key = PubKeyInfo {
            pubkey,
            origin: None,
        };
        let _ = ops.import_pubkeys(&[key], false, false, 1);
        Ok(())
    })?;
    if let Some(reservation) = reservation {
        rescan(&*wallet, &*reservation, 0, true)?;
        resubmit(&*wallet)?;
    }
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:855-879
fn dumpprivkey(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let text = param(&request.params, 0);
        let Destination::PkHash(id) = destination(text, &ctx.key_io)? else {
            return Err(RpcError::new(RPC_TYPE_ERROR, "Address does not refer to a key"));
        };
        let mut encoded = None;
        ops.with_key(&id, KeyUse::Export, &mut |key| {
            encoded = Some(encode_secret(&signing_key(key), &ctx.key_io));
        })?;
        encoded.map(|key| key.as_str().into()).ok_or_else(|| {
            let address = text.get_val_str();
            wallet_error(format!("Private key for address {address} is not known"))
        })
    })
}

/// `findBlock(GetLastBlockHash())`.
pub(super) fn last_block(ctx: &WalletRpc, ops: &dyn WalletOps) -> Result<BlockMeta, RpcError> {
    let last = super::last_block(ops)?;
    ctx.chain.find_block(&last.hash).ok_or_else(|| RpcError::Runtime(NO_LAST_BLOCK.into()))
}

/// `GetImportTimestamp`; `now` is the tip's median time.
// Core: wallet/rpc/backup.cpp:1468-1480
pub(super) fn import_timestamp(data: &UniValue, now: i64) -> Result<i64, RpcError> {
    match member(data, "timestamp") {
        Some(timestamp @ UniValue::Num(_)) => get_int_i64(timestamp),
        Some(UniValue::Str(text)) if text == "now" => Ok(now),
        Some(other) => Err(RpcError::new(
            RPC_TYPE_ERROR,
            format!(
                "Expected number or \"now\" timestamp value for key. got type {}",
                other.value_type().name()
            ),
        )),
        None => Err(RpcError::new(RPC_TYPE_ERROR, "Missing required timestamp field for key")),
    }
}

/// What an `importdescriptors` entry asks for, checked as far as the descriptor itself says, and
/// whether it asks to be active and cannot, having no output type.
// Core: wallet/rpc/backup.cpp:1686-1783
fn descriptor_import(
    ctx: &WalletRpc,
    data: &UniValue,
    timestamp: i64,
    private_keys_enabled: bool,
    warnings: &mut Vec<String>,
) -> Result<(DescriptorImport, bool), RpcError> {
    let flag = |key| member(data, key).map_or(Ok(false), UniValue::get_bool);
    let descriptor =
        member(data, "desc").ok_or_else(|| invalid("Descriptor not found."))?.get_str()?;
    let active = flag("active")?;
    let internal = flag("internal")?;
    let label = member(data, "label");
    let label_text = label_from_value(label.unwrap_or(&UniValue::Null))?;
    let parsed = ParsedDescriptor::parse(descriptor, &ctx.key_io, true)
        .map_err(|e| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, e))?;

    let range = member(data, "range");
    let (mut start, mut end, mut next) = (0, 1, 0);
    if parsed.is_range() {
        (start, end) = match range {
            Some(range) => {
                let (low, high) = parse_descriptor_range(range)?;
                (low, high + 1)
            }
            None => {
                warnings.push("Range not given, using default keypool range".into());
                (0, ctx.keypool)
            }
        };
        next = start;
        if let Some(index) = member(data, "next_index") {
            next = get_int_i64(index)?;
            if next < start || next >= end {
                return Err(invalid("next_index is out of range"));
            }
        }
    } else if range.is_some() {
        return Err(invalid("Range should not be specified for an un-ranged descriptor"));
    }
    if active && !parsed.is_range() {
        return Err(invalid("Active descriptors must be ranged"));
    }
    if range.is_some() && label.is_some() {
        return Err(invalid("Ranged descriptors should not have a label"));
    }
    if internal && label.is_some() {
        return Err(invalid("Internal addresses should not have a label"));
    }
    if active && !parsed.is_single_type() {
        return Err(wallet_error("Combo descriptors cannot be set to active"));
    }
    if !private_keys_enabled && parsed.has_private_keys() {
        return Err(wallet_error(
            "Cannot import private keys to a wallet with private keys disabled",
        ));
    }
    if parsed.expand(0).is_none() {
        return Err(wallet_error(
            "Cannot expand descriptor. Probably because of hardened derivations without private keys provided",
        ));
    }
    if private_keys_enabled {
        if !parsed.has_private_keys() {
            return Err(wallet_error(
                "Cannot import descriptor without private keys to a wallet with private keys enabled",
            ));
        }
        if !parsed.has_all_secrets() {
            warnings.push(
                "Not all private keys provided. Some wallet functionality may return unexpected errors"
                    .into(),
            );
        }
    }
    let typed = parsed.has_output_type();
    let import = DescriptorImport {
        descriptor: descriptor.to_owned(),
        active: active && typed,
        internal,
        // Core's `WalletDescriptor` keeps them as `int32_t`; the end is exclusive.
        range: parsed.is_range().then_some((start as i32, end as i32)),
        next_index: parsed.is_range().then_some(next as i32),
        timestamp: Birth::Time(timestamp),
        label: Some(label_text.to_owned()),
    };
    Ok((import, active && !typed))
}

/// The service leaves the descriptor out of the one error that has it in Core: it can hold a secret
/// key.
// Core: wallet/rpc/backup.cpp:1796
fn with_descriptor(error: WalletError, descriptor: &str) -> RpcError {
    match error {
        WalletError::Wallet(text) if text == "Could not add descriptor" => {
            wallet_error(format!("{text} '{descriptor}'"))
        }
        error => error.into(),
    }
}

/// A light client's scan ends after the command, so the result does not tell of it.
pub(super) const BACKGROUND_SCAN: &str = "The scan goes on in the background. Balances can be \
     incomplete until getwalletinfo shows scanning as false.";

/// The latest time that the rescan of an import goes back to. A light client scans later blocks
/// anyway, so there only the entries count.
pub(super) fn scan_limit(ctx: &WalletRpc, tip: i64) -> i64 {
    match ctx.chain.scans_for_wallets() {
        true => i64::MAX,
        false => tip,
    }
}

/// The rescan of `importmulti` and `importdescriptors` from `lowest`, and its failure in the
/// result of each entry it may have missed transactions of. `now` is the tip's median time, and
/// `entry` how the command words an entry and what it calls it.
// Core: wallet/rpc/backup.cpp:1631-1673, :1932-1970
pub(super) fn rescan_imports(
    wallet: &dyn Wallet,
    reservation: &dyn RescanReservation,
    (now, lowest): (i64, i64),
    requests: &[UniValue],
    results: &mut [UniValue],
    entry: (&str, &str),
) -> Result<(), RpcError> {
    let scanned = wallet.rescan_from_time(reservation, lowest, true)?;
    resubmit(wallet)?;
    if aborting(wallet) {
        return Err(RpcError::new(RPC_MISC_ERROR, "Rescan aborted by user."));
    }
    if scanned > lowest {
        for (data, result) in requests.iter().zip(results) {
            let timestamp = import_timestamp(data, now)?;
            if scanned > timestamp && member(result, "error").is_none() {
                *result = rescan_failed(timestamp, scanned, entry);
            }
        }
    }
    Ok(())
}

fn rescan_failed(timestamp: i64, scanned: i64, (entry, noun): (&str, &str)) -> UniValue {
    let mut result = UniValue::new_object();
    result.push_kv_end("success", false.into());
    let error = RpcError::new(
        RPC_MISC_ERROR,
        format!(
            "Rescan failed for {entry} {timestamp}. There was an error reading a block from time {}, which is after or within {TIMESTAMP_WINDOW} seconds of key creation, and could contain transactions pertaining to the {noun}. As a result, transactions and coins using this {noun} may not appear in the wallet. This error could be caused by pruning or data corruption (see dashd log for details) and could be dealt with by downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain RPC).",
            scanned - TIMESTAMP_WINDOW - 1
        ),
    );
    result.push_kv_end("error", error.to_object());
    result
}

// Core: wallet/rpc/backup.cpp:1873-1974, :1681-1819
fn importdescriptors(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    wallet.sync_with_chain()?;
    if wallet.kind() != WalletKind::Descriptor {
        return Err(wallet_error("importdescriptors is not available for non-descriptor wallets"));
    }
    let reservation = wallet.reserve_rescan(true).ok_or_else(rescanning)?;
    let requests = get_array(param(&request.params, 0))?;
    let mut results = Vec::with_capacity(requests.len());
    let mut any = false;
    // An entry that stops the command leaves the ones before it imported.
    let (now, lowest) = locked_keeping(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let tip = last_block(ctx, ops)?;
        let private_keys_enabled = !has_flag(ops, flags::DISABLE_PRIVATE_KEYS);
        let mut lowest = scan_limit(ctx, tip.time);
        for data in requests {
            let timestamp = import_timestamp(data, tip.mtp)?.max(1);
            let mut warnings = Vec::new();
            let mut result = UniValue::new_object();
            let imported =
                descriptor_import(ctx, data, timestamp, private_keys_enabled, &mut warnings)
                    .and_then(|(import, untyped)| {
                        ops.import_descriptor(&import)
                            .map_err(|e| with_descriptor(e, &import.descriptor))?;
                        Ok(untyped)
                    });
            if counts_for_scan(ctx, &imported) {
                lowest = lowest.min(timestamp);
            }
            match imported {
                Ok(untyped) => {
                    if untyped {
                        warnings
                            .push("Unknown output type, cannot set descriptor to active.".into());
                    }
                    if ctx.chain.scans_for_wallets() {
                        warnings.push(BACKGROUND_SCAN.into());
                    }
                    any = true;
                    result.push_kv_end("success", true.into());
                }
                Err(
                    e @ RpcError::Json {
                        ..
                    },
                ) => {
                    result.push_kv_end("success", false.into());
                    result.push_kv_end("error", e.to_object());
                }
                Err(e) => return Err(e),
            }
            push_warnings(&mut result, warnings);
            results.push(result);
        }
        Ok((tip.mtp, lowest))
    })?;
    if any {
        rescan_imports(
            &*wallet,
            &*reservation,
            (now, lowest),
            requests,
            &mut results,
            ("descriptor with timestamp", "desc"),
        )?;
    }
    Ok(UniValue::Arr(results))
}

// Core: wallet/rpc/backup.cpp:2134-2150
fn backupwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    wallet.sync_with_chain()?;
    let dest = param(&request.params, 0).get_str()?;
    wallet.backup(Path::new(dest)).map_err(|_| wallet_error("Error: Wallet backup failed!"))?;
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:2184-2211
fn restorewallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let backup = param(&request.params, 1).get_str()?;
    let name = param(&request.params, 0).get_str()?;
    let load_on_startup = optional_bool(param(&request.params, 2))?;
    Ok(loaded(ctx, ctx.loader.restore(Path::new(backup), name, load_on_startup)?))
}

#[cfg(test)]
mod tests;
