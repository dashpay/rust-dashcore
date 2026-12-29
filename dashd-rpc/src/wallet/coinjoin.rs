// SPDX-License-Identifier: MIT
//! `rpc/coinjoin.cpp`'s wallet half: the mixing client's commands, and `setcoinjoinrounds` and
//! `setcoinjoinamount` of `wallet/rpc/wallet.cpp`.

use dash_coinjoin::manager::KEYS_THRESHOLD_WARNING;
use dash_coinjoin::options::{
    ClientOptions, MAX_COINJOIN_AMOUNT, MIN_COINJOIN_AMOUNT, MIN_COINJOIN_ROUNDS,
};
use dash_coinjoin::pool::PoolState;
use dash_coinjoin::rounds::MAX_COINJOIN_ROUNDS;
use dash_netaddr::Service;
use dash_primitives::{NetInfo, OutPoint, TxHash};
use dashd_wallet_api::{LockState, Wallet, WalletKind, flags};

use super::{Entry, WalletRpc, has_flag, locked, wallet_for_request};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::core_write::evo::core_p2p_json;
use crate::peers::amount;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RPC_INVALID_REQUEST, RPC_WALLET_ERROR,
    RPC_WALLET_UNLOCK_NEEDED, RpcError,
};
use crate::request::{JsonRpcRequest, get_int_i32, param, parse_bool_v};

pub(super) const COMMANDS: &[Entry] = &[
    ("coinjoin", command_needed),
    ("coinjoin reset", reset),
    ("coinjoin start", start),
    ("coinjoin status", status),
    ("coinjoin stop", stop),
    ("coinjoinsalt", command_needed),
    ("coinjoinsalt generate", salt_generate),
    ("coinjoinsalt get", salt_get),
    ("coinjoinsalt set", salt_set),
    ("setcoinjoinamount", setcoinjoinamount),
    ("setcoinjoinrounds", setcoinjoinrounds),
];

/// Why a wallet cannot mix on this node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MixingOff {
    /// A masternode has no client.
    Masternode,
    /// `-enablecoinjoin=0`.
    Option,
    /// Disabled while running.
    Internal,
    /// A light client has no part in the queues. Core has no such node.
    Light,
}

/// Core's `node.coinjoin_loader` and `CCoinJoinClientOptions`. The calls with a wallet's name are
/// never made under that wallet's lock.
pub trait NodeMixing: Send + Sync {
    fn off(&self) -> Option<MixingOff>;

    fn options(&self) -> ClientOptions;

    fn set_rounds(&self, rounds: i32);

    /// In whole DASH.
    fn set_amount(&self, amount: i32);

    fn is_mixing(&self, wallet: &str) -> bool;

    /// `startMixing`: false when it mixes already.
    fn start(&self, wallet: &str) -> bool;

    /// `stopMixing`: false when it does not mix.
    fn stop(&self, wallet: &str) -> bool;

    /// `resetPool`.
    fn reset(&self, wallet: &str) -> Result<(), RpcError>;

    /// `getSessionStatuses`, `None` when it does not mix.
    fn statuses(&self, wallet: &str) -> Result<Option<Vec<String>>, RpcError>;

    fn info(&self, wallet: &str) -> MixingInfo;

    /// `GetQueueSize`, `None` when the node relays no transactions.
    fn queue_size(&self) -> Option<usize>;
}

/// `CCoinJoinClientManager::getJsonInfo`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MixingInfo {
    pub running: bool,
    pub pending_inputs: usize,
    pub sessions: Vec<MixingSession>,
}

/// A session that is not idle.
#[derive(Clone, Debug, PartialEq)]
pub struct MixingSession {
    pub masternode: Option<MixingMasternode>,
    /// In duffs.
    pub denomination: i64,
    pub state: PoolState,
    pub entries_count: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MixingMasternode {
    pub pro_tx_hash: TxHash,
    pub collateral: OutPoint,
    /// `netInfo->GetPrimary()`.
    pub service: Service,
    /// `None` when it has left the list since the session began.
    pub net_info: Option<NetInfo>,
}

// Core: rpc/coinjoin.cpp:52, :225
fn command_needed(_: &WalletRpc, _: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    Err(RpcError::new(RPC_INVALID_PARAMETER, "Must be a valid command"))
}

fn internal(message: &str) -> RpcError {
    RpcError::new(RPC_INTERNAL_ERROR, message)
}

/// The masternode's refusal, then `ValidateCoinJoinArguments`.
// Core: rpc/coinjoin.cpp:36-49, :91-95
fn ensure_on(mixing: &dyn NodeMixing) -> Result<(), RpcError> {
    Err(internal(match mixing.off() {
        None => return Ok(()),
        Some(MixingOff::Masternode) => "Client-side mixing is not supported on masternodes",
        Some(MixingOff::Option) => {
            "Mixing is disabled via -enablecoinjoin=0 command line option, remove it to enable mixing again"
        }
        Some(MixingOff::Internal) => "Mixing is disabled due to an internal error",
        Some(MixingOff::Light) => "Mixing needs a full node, and this one runs with -spv",
    }))
}

// Core: rpc/coinjoin.cpp:72
fn reset(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_on(&*ctx.mixing)?;
    ctx.mixing.reset(wallet.name())?;
    Ok("Mixing was reset".into())
}

// Core: rpc/coinjoin.cpp:106
fn start(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_on(&*ctx.mixing)?;
    if locked(&*wallet, |ops| Ok(ops.lock_state()))? == LockState::Locked {
        return Err(RpcError::new(
            RPC_WALLET_UNLOCK_NEEDED,
            "Error: Please unlock wallet for mixing with walletpassphrase first.",
        ));
    }
    if !ctx.mixing.start(wallet.name()) {
        return Err(internal("Mixing has been started already."));
    }
    Ok("Mixing requested".into())
}

// Core: rpc/coinjoin.cpp:149
fn status(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_on(&*ctx.mixing)?;
    let statuses = ctx.mixing.statuses(wallet.name())?;
    let statuses = statuses.ok_or_else(|| internal("No ongoing mix session"))?;
    Ok(UniValue::Arr(statuses.into_iter().map(UniValue::from).collect()))
}

// Core: rpc/coinjoin.cpp:188
fn stop(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_on(&*ctx.mixing)?;
    if !ctx.mixing.stop(wallet.name()) {
        return Err(internal("No mix session to stop"));
    }
    Ok("Mixing was stopped".into())
}

fn ensure_can_sign(wallet: &dyn Wallet) -> Result<(), RpcError> {
    if locked(wallet, |ops| Ok(has_flag(ops, flags::DISABLE_PRIVATE_KEYS)))? {
        return Err(RpcError::new(
            RPC_INVALID_REQUEST,
            format!(
                "Wallet \"{}\" has private keys disabled, cannot perform CoinJoin!",
                wallet.name()
            ),
        ));
    }
    Ok(())
}

/// The new salt, unless the wallet mixes or, without `overwrite`, holds mixed or denominated
/// coins; `refusal` is the code of a refused write.
// Core: rpc/coinjoin.cpp:277-307, :380-411
fn change_salt(
    ctx: &WalletRpc,
    wallet: &dyn Wallet,
    salt: [u8; 32],
    overwrite: bool,
    refusal: i32,
) -> Result<UniValue, RpcError> {
    let name = wallet.name();
    if ctx.mixing.is_mixing(name) {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            format!("Wallet \"{name}\" is currently mixing, cannot change salt!"),
        ));
    }
    locked(wallet, |ops| {
        let balances = ops.balances(0, true, false);
        let balance = balances.coinjoin
            + balances.denominated_trusted
            + balances.denominated_untrusted_pending;
        if balance > 0 && !overwrite {
            return Err(RpcError::new(
                RPC_WALLET_ERROR,
                format!("Wallet \"{name}\" has CoinJoin balance, cannot continue!"),
            ));
        }
        ops.set_coinjoin_salt(salt).map_err(|_| {
            RpcError::new(
                refusal,
                format!("Unable to set new CoinJoin salt for wallet \"{name}\"!"),
            )
        })
    })?;
    Ok(true.into())
}

/// An optional `overwrite` argument.
fn overwrite(ctx: &WalletRpc, value: &UniValue) -> Result<bool, RpcError> {
    if value.is_null() {
        return Ok(false);
    }
    parse_bool_v(value, "overwrite", ctx.permissive_bool)
}

// Core: rpc/coinjoin.cpp:244
fn salt_generate(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_can_sign(&*wallet)?;
    let overwrite = overwrite(ctx, param(&request.params, 0))?;
    if !overwrite && locked(&*wallet, |ops| Ok(ops.coinjoin_salt()))? != [0; 32] {
        return Err(RpcError::new(
            RPC_INVALID_REQUEST,
            format!("Wallet \"{}\" already has set CoinJoin salt!", wallet.name()),
        ));
    }
    change_salt(ctx, &*wallet, (ctx.random_hash)(), overwrite, RPC_INVALID_REQUEST)
}

// Core: rpc/coinjoin.cpp:312
fn salt_get(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_can_sign(&*wallet)?;
    let salt = locked(&*wallet, |ops| Ok(ops.coinjoin_salt()))?;
    if salt == [0; 32] {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            format!("Wallet \"{}\" has no CoinJoin salt!", wallet.name()),
        ));
    }
    Ok(TxHash::from(salt).to_string().into())
}

// Core: rpc/coinjoin.cpp:346
fn salt_set(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let salt: TxHash = parse_hash_v(param(&request.params, 0), "salt")?;
    if salt == TxHash::default() {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid CoinJoin salt value"));
    }
    let overwrite = overwrite(ctx, param(&request.params, 1))?;
    ensure_can_sign(&*wallet)?;
    change_salt(ctx, &*wallet, *salt.as_bytes(), overwrite, RPC_WALLET_ERROR)
}

// Core: wallet/rpc/wallet.cpp:60
fn setcoinjoinrounds(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    wallet_for_request(&*ctx.loader, request)?;
    let rounds = get_int_i32(param(&request.params, 0))?;
    if !(MIN_COINJOIN_ROUNDS..=MAX_COINJOIN_ROUNDS).contains(&rounds) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid number of rounds"));
    }
    ctx.mixing.set_rounds(rounds);
    Ok(UniValue::Null)
}

// Core: wallet/rpc/wallet.cpp:91
fn setcoinjoinamount(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    wallet_for_request(&*ctx.loader, request)?;
    let amount = get_int_i32(param(&request.params, 0))?;
    if !(MIN_COINJOIN_AMOUNT..=MAX_COINJOIN_AMOUNT).contains(&amount) {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Invalid amount of DASH as mixing goal amount",
        ));
    }
    ctx.mixing.set_amount(amount);
    Ok(UniValue::Null)
}

/// `getcoinjoininfo` of a node that is no masternode.
// Core: rpc/coinjoin.cpp:481-510
pub(crate) fn info(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let options = ctx.mixing.options();
    let mut obj = UniValue::new_object();
    obj.push_kv_end("enabled", options.enabled.into());
    obj.push_kv_end("multisession", options.multi_session.into());
    obj.push_kv_end("max_sessions", options.sessions.into());
    obj.push_kv_end("max_rounds", options.rounds.into());
    obj.push_kv_end("max_amount", options.amount.into());
    obj.push_kv_end("denoms_goal", options.denoms_goal.into());
    obj.push_kv_end("denoms_hardcap", options.denoms_hard_cap.into());
    if let Some(size) = ctx.mixing.queue_size() {
        obj.push_kv_end("queue_size", (size as u64).into());
    }

    let info = ctx.mixing.info(wallet.name());
    obj.push_kv_end("running", info.running.into());
    obj.push_kv_end("pending_inputs", (info.pending_inputs as u64).into());
    let sessions = info.sessions.iter().map(|session| session_json(session, ctx.service));
    obj.push_kv_end("sessions", UniValue::Arr(sessions.collect()));

    let mut warning = "";
    if wallet.kind() == WalletKind::Legacy {
        let left = locked(&*wallet, |ops| Ok(ops.keys_left_since_backup()))?;
        obj.push_kv_end("keys_left", left.into());
        if left < KEYS_THRESHOLD_WARNING {
            warning = "WARNING: keypool is almost depleted!";
        }
    }
    obj.push_kv_end("warnings", warning.into());
    Ok(obj)
}

// Core: coinjoin/client.cpp:2456-2471
fn session_json(session: &MixingSession, with_service: bool) -> UniValue {
    let mut obj = UniValue::new_object();
    if let Some(mn) = &session.masternode {
        let service = mn.service.to_string();
        let addrs = mn.net_info.as_ref().map(core_p2p_json);
        let addrs = addrs.unwrap_or_else(|| UniValue::Arr(vec![service.clone().into()]));
        obj.push_kv_end("protxhash", mn.pro_tx_hash.to_string().into());
        let outpoint = format!("{}-{}", mn.collateral.txid(), mn.collateral.index());
        obj.push_kv_end("outpoint", outpoint.into());
        if with_service {
            obj.push_kv_end("service", service.into());
        }
        obj.push_kv_end("addrs_core_p2p", addrs);
    }
    obj.push_kv_end("denomination", amount(session.denomination));
    obj.push_kv_end("state", session.state.as_str().into());
    obj.push_kv_end("entries_count", (session.entries_count as u64).into());
    obj
}

#[cfg(test)]
pub(super) mod tests;
