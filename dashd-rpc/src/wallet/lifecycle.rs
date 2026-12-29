// SPDX-License-Identifier: MIT
//! `wallet/rpc/wallet.cpp`: the wallets of the node, and each one's state and flags.

use std::collections::{HashMap, HashSet};

use dash_args::univalue::ValueType;
use dash_consensus::Amount;
use dash_consensus::primitives::OutPoint;
use dashd_wallet_api::{
    CreateOptions, IsMine, Loaded, LockState, RescanRequest, ScanStatus, SecretBytes, TxState,
    Wallet, WalletOps, flags,
};

use super::encrypt::{WRONG_WITH_NULL, incorrect};
use super::{
    Entry, WalletRpc, encrypt, endpoint_wallet, ensure_legacy, ensure_unlocked, has_flag,
    include_watch_only, locked, locked_keeping, locked_synced, not_loaded, optional_bool,
    push_last_block, push_warnings, rescanning, type_check_obj, wallet_for_request,
};
use crate::UniValue;
use crate::descriptor::hex;
use crate::key_io::decode_secret;
use crate::mining::decode_hex_tx;
use crate::peers::amount;
use crate::protocol::{
    RPC_DESERIALIZATION_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_WALLET_ALREADY_LOADED, RPC_WALLET_ERROR, RPC_WALLET_PASSPHRASE_INCORRECT,
    RPC_WALLET_UNLOCK_NEEDED, RpcError,
};
use crate::request::{JsonRpcRequest, find_value, get_array, get_int_i32, param};

pub(super) const COMMANDS: &[Entry] = &[
    ("createwallet", createwallet),
    ("getwalletinfo", getwalletinfo),
    ("listwalletdir", listwalletdir),
    ("listwallets", listwallets),
    ("loadwallet", loadwallet),
    ("migratewallet", migratewallet),
    ("sethdseed", sethdseed),
    ("setwalletflag", setwalletflag),
    ("simulaterawtransaction", simulaterawtransaction),
    ("unloadwallet", unloadwallet),
    ("upgradetohd", upgradetohd),
    ("upgradewallet", upgradewallet),
    ("wipewallettxes", wipewallettxes),
];

/// `WALLET_FLAG_MAP`.
// Core: wallet/wallet.h:159-167
const FLAGS: [(&str, u64); 7] = [
    ("avoid_reuse", flags::AVOID_REUSE),
    ("blank", flags::BLANK_WALLET),
    ("key_origin_metadata", flags::KEY_ORIGIN_METADATA),
    ("last_hardened_xpub_cached", flags::LAST_HARDENED_XPUB_CACHED),
    ("disable_private_keys", flags::DISABLE_PRIVATE_KEYS),
    ("descriptor_wallet", flags::DESCRIPTORS),
    ("external_signer", flags::EXTERNAL_SIGNER),
];

/// `MUTABLE_WALLET_FLAGS`.
// Core: wallet/wallet.h:156-157
const MUTABLE_FLAGS: u64 = flags::AVOID_REUSE;

/// `GetWalletNameFromJSONRPCRequest`'s name must be the one that is given too.
fn check_same_wallet(named: &UniValue, name: &str) -> Result<(), RpcError> {
    if named.is_null() || named.get_str()? == name {
        return Ok(());
    }
    Err(invalid("RPC endpoint wallet and wallet_name parameter specify different wallets"))
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

/// `createwallet`'s, `loadwallet`'s and `restorewallet`'s answer.
pub(super) fn loaded(ctx: &WalletRpc, loaded: Loaded) -> UniValue {
    let mut obj = UniValue::new_object();
    obj.push_kv_end("name", loaded.wallet.name().into());
    push_all_warnings(ctx, &mut obj, loaded.warnings);
    obj
}

/// The deprecated `warning` if asked for, then `warnings`.
// Core: wallet/rpc/wallet.cpp:717-721
fn push_all_warnings(ctx: &WalletRpc, obj: &mut UniValue, warnings: Vec<String>) {
    if ctx.warning_field {
        obj.push_kv_end("warning", warnings.join("\n").into());
    }
    push_warnings(obj, warnings);
}

// Core: wallet/rpc/wallet.cpp:646-724
fn createwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let arg = |i| param(&request.params, i);
    let disable_private_keys = optional_bool(arg(1))?.unwrap_or(false);
    let blank = optional_bool(arg(2))?.unwrap_or(false);
    let mut warnings = Vec::new();
    let passphrase = match arg(3) {
        v if v.is_null() => None,
        v => match v.get_str()? {
            "" => {
                warnings.push(
                    "Empty string given as passphrase, wallet will not be encrypted.".to_owned(),
                );
                None
            }
            text => Some(SecretBytes::new(text.as_bytes().to_vec())),
        },
    };
    let avoid_reuse = optional_bool(arg(4))?.unwrap_or(false);
    if !arg(5).is_null() && arg(6).is_null() {
        return Err(invalid(
            "The createwallet RPC requires specifying the 'load_on_startup' flag when param 'descriptors' is specified. Dash Core v21 introduced this requirement due to breaking changes in the createwallet RPC.",
        ));
    }
    let options = CreateOptions {
        disable_private_keys,
        blank,
        passphrase,
        avoid_reuse,
        descriptors: optional_bool(arg(5))?.unwrap_or(true),
        external_signer: optional_bool(arg(7))?.unwrap_or(false),
        load_on_startup: optional_bool(arg(6))?,
    };
    let mut created = ctx.loader.create(arg(0).get_str()?, options)?;
    warnings.append(&mut created.warnings);
    created.warnings = warnings;
    Ok(loaded(ctx, created))
}

// Core: wallet/rpc/wallet.cpp:510-542
fn loadwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let name = param(&request.params, 0).get_str()?;
    let load_on_startup = optional_bool(param(&request.params, 1))?;
    if ctx.loader.get(name).is_some() {
        return Err(RpcError::new(
            RPC_WALLET_ALREADY_LOADED,
            format!("Wallet \"{name}\" is already loaded."),
        ));
    }
    Ok(loaded(ctx, ctx.loader.load(name, load_on_startup)?))
}

// Core: wallet/rpc/wallet.cpp:748-788
fn unloadwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let named = param(&request.params, 0);
    let name = match endpoint_wallet(request) {
        Some(name) => {
            check_same_wallet(named, &name)?;
            name
        }
        None => named.get_str()?.to_owned(),
    };
    let wallet = ctx.loader.get(&name).ok_or_else(not_loaded)?;
    let warnings = {
        let _reservation = wallet.reserve_rescan(false).ok_or_else(rescanning)?;
        ctx.loader.unload(wallet, optional_bool(param(&request.params, 1))?)?
    };
    let mut result = UniValue::new_object();
    push_all_warnings(ctx, &mut result, warnings);
    Ok(result)
}

// Core: wallet/rpc/wallet.cpp:1151-1187
fn migratewallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let named = param(&request.params, 0);
    let name = match endpoint_wallet(request) {
        Some(name) => {
            check_same_wallet(named, &name)?;
            name
        }
        None if named.is_null() => {
            return Err(invalid(
                "Either RPC endpoint wallet or wallet_name parameter must be provided",
            ));
        }
        None => named.get_str()?.to_owned(),
    };
    let given = param(&request.params, 1);
    let passphrase = (!given.is_null()).then(|| encrypt::passphrase(given)).transpose()?;
    let mut convert = |legacy| (ctx.migration)(&name, legacy);
    let migrated = ctx.loader.migrate(&name, passphrase.as_ref(), &mut convert);
    let migrated = migrated.map_err(|e| RpcError::new(RPC_WALLET_ERROR, e.to_string()))?;

    let mut result = UniValue::new_object();
    result.push_kv_end("wallet_name", name.as_str().into());
    for (key, suffix) in [("watchonly_name", "_watchonly"), ("solvables_name", "_solvables")] {
        let extra = migrated.extra.iter().map(|loaded| loaded.wallet.name());
        if let Some(extra) = extra.into_iter().find(|extra| extra.ends_with(suffix)) {
            result.push_kv_end(key, extra.into());
        }
    }
    result.push_kv_end("backup_path", migrated.backup.to_string_lossy().into_owned().into());
    Ok(result)
}

// Core: wallet/rpc/wallet.cpp:273-285
fn listwalletdir(ctx: &WalletRpc, _: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let mut wallets = UniValue::new_array();
    for name in ctx.loader.list_wallet_dir()? {
        let mut wallet = UniValue::new_object();
        wallet.push_kv_end("name", name.into());
        wallets.push_back(wallet);
    }
    let mut result = UniValue::new_object();
    result.push_kv_end("wallets", wallets);
    Ok(result)
}

// Core: wallet/rpc/wallet.cpp:305-316
fn listwallets(ctx: &WalletRpc, _: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    Ok(UniValue::Arr(ctx.loader.wallets().iter().map(|w| w.name().into()).collect()))
}

// Core: wallet/rpc/wallet.cpp:571-610
fn setwalletflag(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let name = param(&request.params, 0).get_str()?;
    let value = optional_bool(param(&request.params, 1))?.unwrap_or(true);
    let Some((_, flag)) = FLAGS.iter().find(|(known, _)| *known == name) else {
        return Err(invalid(format!("Unknown wallet flag: {name}")));
    };
    if flag & MUTABLE_FLAGS == 0 {
        return Err(invalid(format!("Wallet flag is immutable: {name}")));
    }
    locked(&*wallet, |ops| {
        if has_flag(ops, *flag) == value {
            return Err(invalid(format!("Wallet flag is already set to {value}: {name}")));
        }
        Ok(ops.set_flag(*flag, value)?)
    })?;
    let mut result = UniValue::new_object();
    result.push_kv_end("flag_name", name.into());
    result.push_kv_end("flag_state", value.into());
    // `WALLET_FLAG_CAVEATS` (:45-50), whose one flag is the one that can be set.
    if value {
        result.push_kv_end(
            "warnings",
            "You need to rescan the blockchain in order to correctly mark used destinations in the past. Until this is done, some destinations may be considered unused, even if the opposite is the case.".into(),
        );
    }
    Ok(result)
}

// Core: wallet/rpc/wallet.cpp:173-248
fn getwalletinfo(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let info = ops.info();
        let mut obj = UniValue::new_object();
        obj.push_kv_end("walletname", info.name.into());
        obj.push_kv_end("walletversion", info.version.into());
        obj.push_kv_end("format", info.format.into());
        obj.push_kv_end("balance", amount(info.balances.trusted));
        obj.push_kv_end("coinjoin_balance", amount(info.balances.coinjoin));
        obj.push_kv_end("unconfirmed_balance", amount(info.balances.untrusted_pending));
        obj.push_kv_end("immature_balance", amount(info.balances.immature));
        obj.push_kv_end("txcount", (info.tx_count as u64).into());
        if let Some(time) = info.time_first_key {
            obj.push_kv_end("timefirstkey", time.into());
        }
        if let Some(time) = info.key_pool_oldest {
            obj.push_kv_end("keypoololdest", time.into());
        }
        obj.push_kv_end("keypoolsize", u64::from(info.key_pool_size).into());
        obj.push_kv_end("keypoolsize_hd_internal", u64::from(info.key_pool_size_internal).into());
        obj.push_kv_end("keys_left", info.keys_left.into());
        if let Some(until) = info.unlocked_until {
            obj.push_kv_end("unlocked_until", until.into());
        }
        obj.push_kv_end("paytxfee", amount(info.pay_tx_fee));
        if let Some(hd) = info.hd {
            obj.push_kv_end("hdchainid", hash_hex(hd.chain_id).into());
            obj.push_kv_end("hdaccountcount", (hd.accounts.len() as u64).into());
            let accounts = hd.accounts.iter().enumerate().map(|(i, account)| {
                let mut entry = UniValue::new_object();
                entry.push_kv_end("hdaccountindex", (i as u64).into());
                match account {
                    Some(account) => {
                        let (external, internal) = (account.external_index, account.internal_index);
                        entry.push_kv_end("hdexternalkeyindex", u64::from(external).into());
                        entry.push_kv_end("hdinternalkeyindex", u64::from(internal).into());
                    }
                    None => entry.push_kv_end("error", format!("account {i} is missing").into()),
                }
                entry
            });
            obj.push_kv_end("hdaccounts", UniValue::Arr(accounts.collect()));
        }
        obj.push_kv_end("private_keys_enabled", info.private_keys_enabled.into());
        obj.push_kv_end("avoid_reuse", info.avoid_reuse.into());
        let scanning = match info.scanning {
            Some(scan) => {
                let mut scanning = UniValue::new_object();
                scanning.push_kv_end("duration", scan.duration_secs.into());
                scanning.push_kv_end("progress", UniValue::from_f64(scan.progress)?);
                scanning
            }
            None => false.into(),
        };
        obj.push_kv_end("scanning", scanning);
        obj.push_kv_end("descriptors", info.descriptors.into());
        obj.push_kv_end("external_signer", info.external_signer.into());
        push_last_block(&mut obj, ops)?;
        Ok(obj)
    })
}

/// `uint256::GetHex`.
pub(super) fn hash_hex(mut hash: [u8; 32]) -> String {
    hash.reverse();
    hex(&hash)
}

// Core: wallet/rpc/wallet.cpp:975-1010
fn upgradewallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let version = match param(&request.params, 0) {
            v if v.is_null() => 0,
            v => get_int_i32(v)?,
        };
        let previous = ops.version();
        let upgraded = ops.upgrade(version);
        let current = ops.version();
        let mut obj = UniValue::new_object();
        obj.push_kv_end("wallet_name", wallet.name().into());
        obj.push_kv_end("previous_version", previous.into());
        obj.push_kv_end("current_version", current.into());
        match upgraded {
            Ok(()) if previous == current => obj.push_kv_end(
                "result",
                "Already at latest version. Wallet version unchanged.".into(),
            ),
            Ok(()) => obj.push_kv_end(
                "result",
                format!(
                    "Wallet upgraded successfully from version {previous} to version {current}."
                )
                .into(),
            ),
            Err(e) => obj.push_kv_end("error", e.to_string().into()),
        }
        Ok(obj)
    })
}

/// `CWallet::GetDisplayName`.
// Core: wallet/wallet.h:1140-1144
pub(super) fn display_name(wallet: &dyn Wallet) -> String {
    match wallet.name() {
        "" => "[default wallet]".to_owned(),
        name => format!("[{name}]"),
    }
}

// Core: wallet/rpc/wallet.cpp:806-858
fn wipewallettxes(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    const STEPS: usize = 20;
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let _reservation = wallet.reserve_rescan(false).ok_or_else(|| {
        RpcError::new(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort rescan or wait.")
    })?;
    let title = format!("{} Wiping wallet transactions…", display_name(&*wallet));
    let progress = |percent| ctx.chain.show_progress(&title, percent, false);
    let wiped = locked_keeping(&*wallet, |ops| {
        let keep_confirmed = optional_bool(param(&request.params, 0))?.unwrap_or(false);
        let batch = (ops.tx_count() / STEPS).max(1000);
        progress(0);
        let mut txids = Vec::new();
        ops.txs_ordered(&mut |tx| {
            if !(keep_confirmed && matches!(tx.state, TxState::Confirmed { .. })) {
                txids.push(tx.tx.txid());
            }
            true
        });
        let check = || match wallet.scanning().is_some_and(|scan| scan.aborting)
            || ctx.chain.shutdown_requested()
        {
            true => Err(RpcError::new(RPC_MISC_ERROR, "Wiping was aborted by user.")),
            false => Ok(()),
        };
        if txids.is_empty() {
            check()?;
        }
        for (step, txids) in txids.chunks(batch).enumerate() {
            ops.remove_txs(txids).map_err(|_| {
                RpcError::new(RPC_WALLET_ERROR, "Could not properly delete transactions.")
            })?;
            check()?;
            progress(((step * 100 / STEPS) as i32).clamp(1, 99));
        }
        Ok(())
    });
    progress(100);
    wiped?;
    Ok(UniValue::Null)
}

/// The first wallet version with HD keys.
// Core: wallet/walletutil.h:22
const FEATURE_HD: i32 = 120_200;

// Core: wallet/rpc/wallet.cpp:889-957
fn sethdseed(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    let refuse = |message: &str| RpcError::new(RPC_WALLET_ERROR, message);
    locked(&*wallet, |ops| {
        if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(refuse("Cannot set a HD seed to a wallet with private keys disabled"));
        }
        if ops.version() < FEATURE_HD {
            return Err(refuse(
                "Cannot set a HD seed on a non-HD wallet. Use the upgradewallet RPC in order to upgrade a non-HD wallet to HD",
            ));
        }
        if ops.hd_enabled() {
            return Err(refuse("Cannot set a HD seed. The wallet already has a seed"));
        }
        ensure_unlocked(ops)?;
        let new_keypool = optional_bool(param(&request.params, 0))?.unwrap_or(true);
        let seed = match param(&request.params, 1) {
            v if v.is_null() => None,
            v => {
                let key = decode_secret(v.get_str()?, &ctx.key_io).ok_or_else(|| {
                    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key")
                })?;
                Some(SecretBytes::new(key.secret.bytes().to_vec()))
            }
        };
        ops.set_hd_seed(seed.as_ref(), new_keypool)?;
        Ok(UniValue::Null)
    })
}

/// `CMnemonic`'s bounds on a passphrase.
// Core: wallet/bip39.h:35-37
const MAX_PASSPHRASE_BYTES: usize = 248;
const MAX_DEPRECATED_PASSPHRASE_BYTES: usize = 256;

/// Core locks the wallet once from the checks to the encryption. Here another command can come
/// between the upgrade and the encryption, which checks the state it needs again.
// Core: wallet/rpc/wallet.cpp:347-484
fn upgradetohd(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    let secret = |i| match arg(i) {
        v if v.is_null() => Ok(SecretBytes::new(Vec::new())),
        v => encrypt::passphrase(v),
    };
    let mnemonic = secret(0)?;
    let generate = mnemonic.as_bytes().is_empty();
    let refuse = |message: &str| RpcError::new(RPC_WALLET_ERROR, message);
    let upgrade = |ops: &mut dyn WalletOps| {
        let encrypted = ops.lock_state() != LockState::Unencrypted;
        if arg(2).is_null() && encrypted {
            return Err(RpcError::new(
                RPC_WALLET_UNLOCK_NEEDED,
                "Error: Wallet encrypted but passphrase not supplied to RPC.",
            ));
        }
        let (wallet_passphrase, passphrase) = (secret(2)?, secret(1)?);
        if ops.hd_enabled() {
            return Err(refuse("Cannot upgrade a wallet to HD if it is already upgraded to HD"));
        }
        if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(refuse("Private keys are disabled for this wallet"));
        }
        let (max, hint) = match ctx.long_mnemonics {
            true => (MAX_DEPRECATED_PASSPHRASE_BYTES, ""),
            false => (
                MAX_PASSPHRASE_BYTES,
                " Use -allow-deprecated-long-mnemonics only to recover an existing wallet.",
            ),
        };
        if passphrase.as_bytes().len() > max {
            return Err(invalid(format!(
                "Mnemonic passphrase is too long, must be at most {max} bytes.{hint}"
            )));
        }
        // It stays when the passphrase is refused.
        ops.upgrade(0)?;
        let mut add_chain = |ops: &mut dyn WalletOps| {
            ops.upgrade_to_hd((!generate).then_some(&mnemonic), Some(&passphrase))
        };
        if !encrypted {
            add_chain(ops)?;
        } else if wallet_passphrase.as_bytes().is_empty() {
            return Err(RpcError::new(
                RPC_WALLET_PASSPHRASE_INCORRECT,
                "Error: Wallet encrypted but supplied empty wallet passphrase",
            ));
        } else {
            ops.with_passphrase(&wallet_passphrase, &mut add_chain)
                .map_err(|e| incorrect(e, &wallet_passphrase, WRONG_WITH_NULL))?;
        }
        Ok((wallet_passphrase, passphrase, encrypted))
    };
    let mut upgraded = None;
    wallet.with_no_unlocked_scan(&mut |ops| {
        upgraded = Some(upgrade(ops));
        Ok(())
    })?;
    let (wallet_passphrase, passphrase, encrypted) = upgraded.expect("it has run")?;
    if !encrypted && !wallet_passphrase.as_bytes().is_empty() {
        wallet.encrypt(&wallet_passphrase).map_err(|e| {
            let state = locked(&*wallet, |ops| Ok(ops.lock_state()));
            encrypt::hd_not_encrypted(e, state.is_ok_and(|state| state == LockState::Unencrypted))
        })?;
    }

    // A new mnemonic's addresses have no transactions yet.
    if optional_bool(arg(3))?.unwrap_or(!generate) {
        let reservation = wallet.reserve_rescan(false).ok_or_else(rescanning)?;
        let scan = RescanRequest {
            start_height: 0,
            stop_height: None,
            update: true,
        };
        let failed = match wallet.rescan(&*reservation, scan)?.status {
            ScanStatus::Success | ScanStatus::Requested => None,
            ScanStatus::Failure => Some("Rescan failed. Potentially corrupted data files."),
            ScanStatus::UserAbort => Some("Rescan aborted."),
        };
        if let Some(message) = failed {
            return Err(RpcError::new(RPC_MISC_ERROR, message));
        }
    }
    Ok(if passphrase.as_bytes().contains(&0) {
        "Make sure that you have backup of your mnemonic. Your mnemonic passphrase contains a null character (ie - a zero byte). If the passphrase was created with a version of this software prior to 23.0, please try again with only the characters up to — but not including — the first null character. If this is successful, please set a new passphrase to avoid this issue in the future."
    } else {
        "Make sure that you have backup of your mnemonic."
    }
    .into())
}

// Core: wallet/rpc/wallet.cpp:1038-1115
fn simulaterawtransaction(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let mut watch_only = &UniValue::Null;
        if let UniValue::Obj(options) = param(&request.params, 1) {
            type_check_obj(options, &[("include_watchonly", Some(ValueType::Bool))])?;
            watch_only = find_value(options, "include_watchonly");
        }
        let mut filter = IsMine::SPENDABLE;
        if include_watch_only(watch_only, ops)? {
            filter |= IsMine::WATCH_ONLY;
        }
        let mine = |script: &[u8]| ops.is_mine(script).intersects(filter);
        let mut change = 0i64;
        // What the transactions before made spendable, and what they spent.
        let mut made: HashMap<OutPoint, Amount> = HashMap::new();
        let mut spent = HashSet::new();
        for hex in get_array(param(&request.params, 0))? {
            let tx = decode_hex_tx(hex.get_str()?).ok_or_else(|| {
                RpcError::new(RPC_DESERIALIZATION_ERROR, "Transaction hex string decoding failure.")
            })?;
            let mut coins = tx.inputs().iter().map(|input| (input.prevout(), None)).collect();
            ctx.chain.find_coins(&mut coins);
            for (out, coin) in tx.inputs().iter().map(|input| {
                let out = input.prevout();
                (out, &coins[&out])
            }) {
                if !spent.insert(out) {
                    return Err(invalid(
                        "Transaction(s) are spending the same output more than once",
                    ));
                }
                if let Some(value) = made.remove(&out) {
                    change = change.wrapping_sub(value);
                    continue;
                }
                if coin.is_none() {
                    return Err(invalid(
                        "One or more transaction inputs are missing or have been spent already",
                    ));
                }
                // `GetDebit`: only an output of a transaction the wallet has counts.
                // Core: wallet/wallet.cpp:1664-1677
                if let Some(prev) = ops.tx(&out.txid())
                    && let Some(prev) = prev.tx.outputs().get(out.index() as usize)
                    && mine(prev.script_pubkey().as_bytes())
                {
                    change = change.wrapping_sub(prev.value());
                }
            }
            let txid = tx.txid();
            for (i, out) in (0..).zip(tx.outputs()) {
                let value = match mine(out.script_pubkey().as_bytes()) {
                    true => out.value(),
                    false => 0,
                };
                made.insert(OutPoint::new(txid, i), value);
                change = change.wrapping_add(value);
            }
        }
        let mut result = UniValue::new_object();
        result.push_kv_end("balance_change", amount(change));
        Ok(result)
    })
}
