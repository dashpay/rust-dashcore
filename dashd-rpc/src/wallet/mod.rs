// SPDX-License-Identifier: MIT
//! `wallet/rpc/*.cpp`: the wallet's commands over the node's wallet service
//! ([`dashd_wallet_api`], WL2 design §9). Each file here is Core's of the same name,
//! `lifecycle` is its `wallet.cpp`, and `send` and `psbt` are parts of its `spend.cpp`.
//!
//! A handler finds its wallet ([`wallet_for_request`]), waits for it where Core calls
//! `BlockUntilSyncedToCurrentChain`, and does the rest in one `locked` scope, Core's
//! `LOCK(cs_wallet)`. The service words the errors Core's wallet words, the handler those Core's
//! handler does.

use std::sync::Arc;

use dash_args::univalue::ValueType;
use dash_consensus::BlsCtx;
use dashd_wallet_api::{
    BlockKey, Converted, KeyUse, Wallet, WalletChain, WalletError, WalletImport, WalletKind,
    WalletLoader, WalletOps, flags,
};

use crate::UniValue;
use crate::key_io::{
    Destination, KeyIoParams, decode_destination, encode_destination, extract_destination,
};
use crate::protocol::{
    RPC_INVALID_ADDRESS_OR_KEY, RPC_TYPE_ERROR, RPC_WALLET_ERROR, RPC_WALLET_INVALID_LABEL_NAME,
    RPC_WALLET_NOT_FOUND, RPC_WALLET_NOT_SPECIFIED, RpcError,
};
use crate::psbt::Psbt;
use crate::request::{JsonRpcRequest, find_value, get_int_i32};
use crate::server::{Command, NodeControl, RpcServer};

mod addresses;
pub(crate) mod backup;
mod coinjoin;
mod coins;
mod dump;
mod encrypt;
mod importmulti;
mod lifecycle;
mod psbt;
mod send;
mod signmessage;
pub(crate) mod spend;
mod transactions;

pub(crate) use coinjoin::info as coinjoin_info;
pub use coinjoin::{MixingInfo, MixingMasternode, MixingOff, MixingSession, NodeMixing};

/// What the commands need of the node (Core's `WalletContext`).
pub struct WalletRpc {
    pub control: Arc<dyn NodeControl>,
    pub loader: Arc<dyn WalletLoader>,
    pub chain: Arc<dyn WalletChain>,
    pub key_io: KeyIoParams,
    /// `-deprecatedrpc=walletwarningfield`: the old `warning` string beside `warnings`.
    pub warning_field: bool,
    /// `-keypool`.
    pub keypool: i64,
    /// `-deprecatedrpc=service`.
    pub service: bool,
    /// `-allow-deprecated-long-mnemonics`.
    pub long_mnemonics: bool,
    /// `-avoidpartialspends`.
    pub avoid_partial_spends: bool,
    /// Core's process flag `bls::bls_legacy_scheme` now.
    pub bls: Box<dyn Fn() -> BlsCtx + Send + Sync>,
    /// The conversion of `migratewallet`.
    pub migration: Box<Migration>,
    pub mixing: Arc<dyn NodeMixing>,
    /// `GetRandHash`.
    pub random_hash: Box<dyn Fn() -> [u8; 32] + Send + Sync>,
    /// `-deprecatedrpc=permissive_bool`.
    pub permissive_bool: bool,
    pub signer: Arc<dyn ExternalSigner>,
}

/// The one device behind `-signer`, which the wallets that keep no secret key ask. An error is what
/// Core throws: no device or several, or a command that fails.
// Core: wallet/external_signer_scriptpubkeyman.cpp
pub trait ExternalSigner: Send + Sync {
    /// Shows the address of `descriptor` on the device.
    fn display_address(&self, descriptor: &str) -> Result<(), String>;

    /// `psbt` with the device's signatures; `None` when it does not sign.
    fn sign_transaction(&self, psbt: &Psbt) -> Result<Option<Psbt>, String>;
}

/// What the legacy wallet of this name and plan becomes.
pub type Migration = dyn Fn(&str, WalletImport) -> Result<Converted, WalletError> + Send + Sync;

/// Registers the wallet's commands on `server`: `help` describes the wallet from then on.
pub fn register_wallet_commands(server: &RpcServer, ctx: Arc<WalletRpc>) {
    for (name, handler) in COMMANDS.iter().copied().flatten() {
        let ctx = Arc::clone(&ctx);
        server.append_command(Command::new(name, move |request| handler(&ctx, request)));
    }
}

/// Every command, by Core's file.
const COMMANDS: [&[Entry]; 13] = [
    addresses::COMMANDS,
    backup::COMMANDS,
    coinjoin::COMMANDS,
    coins::COMMANDS,
    dump::COMMANDS,
    encrypt::COMMANDS,
    importmulti::COMMANDS,
    lifecycle::COMMANDS,
    psbt::COMMANDS,
    send::COMMANDS,
    signmessage::COMMANDS,
    spend::COMMANDS,
    transactions::COMMANDS,
];

/// A command's name and its handler.
type Entry = (&'static str, fn(&WalletRpc, &JsonRpcRequest) -> Result<UniValue, RpcError>);

impl From<WalletError> for RpcError {
    fn from(e: WalletError) -> RpcError {
        RpcError::new(e.code(), e.to_string())
    }
}

/// Core's `UrlDecode`: `%` and two hex digits is a byte, any other `%` stands for itself.
// Core: common/url.cpp:14-39
fn url_decode(url: &str) -> Vec<u8> {
    let mut rest = url.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some((&c, after)) = rest.split_first() {
        let digit = |i: usize| after.get(i).and_then(|&b| char::from(b).to_digit(16));
        match (c, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high << 4 | low) as u8);
                rest = &after[2..];
            }
            _ => {
                out.push(c);
                rest = after;
            }
        }
    }
    out
}

/// `GetWalletNameFromJSONRPCRequest`: the name in a `/wallet/<name>` endpoint. Core compares the
/// bytes; one that is not UTF-8 names no wallet here, and reads as itself with the bad bytes
/// replaced.
// Core: wallet/rpc/util.cpp:62-70
fn endpoint_wallet(request: &JsonRpcRequest) -> Option<String> {
    let name = request.uri.strip_prefix("/wallet/")?;
    Some(String::from_utf8_lossy(&url_decode(name)).into_owned())
}

/// Error text `wallet_for_request` returns when no wallet is loaded.
pub const NO_WALLET_LOADED: &str = "No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)";

pub use transactions::not_in_wallet;

/// `GetWalletForJSONRPCRequest`: the endpoint's wallet, else the only one loaded.
// Core: wallet/rpc/util.cpp:72-94
pub fn wallet_for_request(
    loader: &dyn WalletLoader,
    request: &JsonRpcRequest,
) -> Result<Arc<dyn Wallet>, RpcError> {
    if let Some(name) = endpoint_wallet(request) {
        return loader.get(&name).ok_or_else(not_loaded);
    }
    let mut wallets = loader.wallets();
    match wallets.len() {
        1 => Ok(wallets.remove(0)),
        0 => Err(RpcError::new(RPC_WALLET_NOT_FOUND, NO_WALLET_LOADED)),
        _ => Err(RpcError::new(
            RPC_WALLET_NOT_SPECIFIED,
            "Wallet file not specified (must request wallet RPC through /wallet/<filename> uri-path).",
        )),
    }
}

/// [`wallet_for_request`] for a command that works without a wallet too: none when the wallet is
/// disabled or the request picks none.
pub fn optional_wallet(
    loader: Option<&dyn WalletLoader>,
    request: &JsonRpcRequest,
) -> Option<Arc<dyn Wallet>> {
    wallet_for_request(loader?, request).ok()
}

fn not_loaded() -> RpcError {
    RpcError::new(RPC_WALLET_NOT_FOUND, "Requested wallet does not exist or is not loaded")
}

/// `f` under the wallet lock. An error it returns undoes what it wrote, whichever type the error
/// has.
pub(crate) fn locked<T>(
    wallet: &dyn Wallet,
    f: impl FnOnce(&mut dyn WalletOps) -> Result<T, RpcError>,
) -> Result<T, RpcError> {
    let mut thrown = None;
    let result = dashd_wallet_api::with_ops(wallet, |ops| {
        f(ops).map_err(|e| {
            let undo = WalletError::Misc(String::new());
            thrown = Some(e);
            undo
        })
    });
    result.map_err(|e| thrown.unwrap_or_else(|| e.into()))
}

/// `f` under the wallet lock, keeping what it wrote when it fails, for a command that Core stops
/// halfway.
fn locked_keeping<T>(
    wallet: &dyn Wallet,
    f: impl FnOnce(&mut dyn WalletOps) -> Result<T, RpcError>,
) -> Result<T, RpcError> {
    dashd_wallet_api::with_ops(wallet, |ops| Ok(f(ops)))?
}

/// [`locked`] once the wallet has seen every block the caller could have.
fn locked_synced<T>(
    wallet: &dyn Wallet,
    f: impl FnOnce(&mut dyn WalletOps) -> Result<T, RpcError>,
) -> Result<T, RpcError> {
    wallet.sync_with_chain()?;
    locked(wallet, f)
}

fn has_flag(ops: &dyn WalletOps, flag: u64) -> bool {
    ops.flags() & flag != 0
}

/// `EnsureWalletIsUnlocked`.
// Core: wallet/rpc/util.cpp:96-101
fn ensure_unlocked(ops: &dyn WalletOps) -> Result<(), RpcError> {
    Ok(ops.require(KeyUse::General)?)
}

/// `EnsureLegacyScriptPubKeyMan`.
// Core: wallet/rpc/util.cpp:113-123
fn ensure_legacy(wallet: &dyn Wallet) -> Result<(), RpcError> {
    match wallet.kind() {
        WalletKind::Legacy => Ok(()),
        WalletKind::Descriptor => Err(RpcError::new(
            RPC_WALLET_ERROR,
            "Only legacy wallets are supported by this command",
        )),
    }
}

/// `LabelFromValue`: empty for null.
// Core: wallet/rpc/util.cpp:134-143
pub fn label_from_value(value: &UniValue) -> Result<&str, RpcError> {
    if value.is_null() {
        return Ok("");
    }
    match value.get_str()? {
        "*" => Err(RpcError::new(RPC_WALLET_INVALID_LABEL_NAME, "Invalid label name")),
        label => Ok(label),
    }
}

/// `ParseIncludeWatchonly`: by default, whether the wallet is watch-only.
// Core: wallet/rpc/util.cpp:51-60
fn include_watch_only(value: &UniValue, ops: &dyn WalletOps) -> Result<bool, RpcError> {
    if value.is_null() {
        return Ok(has_flag(ops, flags::DISABLE_PRIVATE_KEYS));
    }
    Ok(value.get_bool()?)
}

/// `GetAvoidReuseFlag`.
// Core: wallet/rpc/util.cpp:36-45
fn avoid_reuse_flag(value: &UniValue, ops: &dyn WalletOps) -> Result<bool, RpcError> {
    let can = has_flag(ops, flags::AVOID_REUSE);
    let wanted = if value.is_null() {
        can
    } else {
        value.get_bool()?
    };
    if wanted && !can {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            "wallet does not have the \"avoid reuse\" feature enabled",
        ));
    }
    Ok(wanted)
}

const NO_LAST_BLOCK: &str = "the wallet's last block is unknown";

/// A wallet that was loaded while the chain had no tip has none.
fn last_block(ops: &dyn WalletOps) -> Result<BlockKey, RpcError> {
    ops.last_block().ok_or_else(|| RpcError::Runtime(NO_LAST_BLOCK.into()))
}

/// `AppendLastProcessedBlock`.
// Core: wallet/rpc/util.cpp:181-189
fn push_last_block(entry: &mut UniValue, ops: &dyn WalletOps) -> Result<(), RpcError> {
    let last = last_block(ops)?;
    let mut block = UniValue::new_object();
    block.push_kv_end("hash", last.hash.to_string().into());
    block.push_kv_end("height", last.height.into());
    entry.push_kv_end("lastprocessedblock", block);
    Ok(())
}

/// `PushWarnings`.
// Core: rpc/util.cpp:1238-1242
fn push_warnings(obj: &mut UniValue, warnings: Vec<String>) {
    if !warnings.is_empty() {
        let warnings = warnings.into_iter().map(UniValue::from).collect();
        obj.push_kv_end("warnings", UniValue::Arr(warnings));
    }
}

/// The refusal of a second rescan.
fn rescanning() -> RpcError {
    RpcError::new(
        RPC_WALLET_ERROR,
        "Wallet is currently rescanning. Abort existing rescan or wait.",
    )
}

/// `DecodeDestination` of an argument, in the words most of the wallet's commands use.
fn destination(value: &UniValue, p: &KeyIoParams) -> Result<Destination, RpcError> {
    decode_destination(value.get_str()?, p)
        .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Dash address"))
}

/// `EncodeDestination` of a script the wallet gave an address for; empty when it has none.
fn address(script: &[u8], p: &KeyIoParams) -> String {
    extract_destination(script).map_or_else(String::new, |dest| encode_destination(&dest, p))
}

/// `FindAddressBookEntry`, which leaves change out by default.
// Core: wallet/wallet.cpp:3720-3728
fn address_book_label(ops: &dyn WalletOps, script: &[u8]) -> Option<String> {
    ops.address_book_entry(script).and_then(|entry| entry.label)
}

/// `PushParentDescriptors`.
// Core: wallet/rpc/util.cpp:145-152
fn push_parent_descriptors(entry: &mut UniValue, ops: &dyn WalletOps, script: &[u8]) {
    let parents = ops.parent_descriptors(script).into_iter().map(UniValue::from).collect();
    entry.push_kv_end("parent_descs", UniValue::Arr(parents));
}

/// `data[key]`: `None` where Core's `exists` is false.
pub fn member<'a>(data: &'a UniValue, key: &str) -> Option<&'a UniValue> {
    match data {
        UniValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

/// `RPCTypeCheckObj(o, expected, fAllowNull=true, fStrict=true)`: `expected` in byte order, as
/// Core's `std::map` walks it, `None` for any type.
// Core: rpc/util.cpp:41-66
pub fn type_check_obj(
    o: &[(String, UniValue)],
    expected: &[(&str, Option<ValueType>)],
) -> Result<(), RpcError> {
    for (key, wanted) in expected {
        let v = find_value(o, key);
        if let Some(wanted) = wanted
            && !v.is_null()
            && v.value_type() != *wanted
        {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                format!(
                    "JSON value of type {} for field {key} is not of expected type {}",
                    v.value_type().name(),
                    wanted.name()
                ),
            ));
        }
    }
    match o.iter().find(|(key, _)| expected.iter().all(|(known, _)| known != key)) {
        Some((key, _)) => Err(RpcError::new(RPC_TYPE_ERROR, format!("Unexpected key {key}"))),
        None => Ok(()),
    }
}

/// An optional `int` argument: `None` for null.
pub fn optional_i32(value: &UniValue) -> Result<Option<i32>, RpcError> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(get_int_i32(value)?))
}

/// An optional boolean argument: `None` for null.
pub fn optional_bool(value: &UniValue) -> Result<Option<bool>, RpcError> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(value.get_bool()?))
}

#[cfg(test)]
pub(crate) mod tests;
