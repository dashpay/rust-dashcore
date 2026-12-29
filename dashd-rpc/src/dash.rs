//! The Dash commands of `rpc/node.cpp`: `mnsync` (SP1), `spork` (RP2b) and `sporkupdate`
//! (BL-695).

use std::sync::Arc;

use dash_evo::spork::{SPORK_DEFS, SporkHash, SporkId, id_by_name};

use crate::UniValue;
use crate::peers::p2p_disabled;
use crate::protocol::{RPC_INVALID_PARAMETER, RpcError};
use crate::request::{get_int_i64, param};
use crate::server::{Command, NodeControl, RpcServer};

/// Core's `CMasternodeSync`, as `mnsync` uses it. `dashd-node` implements it over SP1's sync.
pub trait MnSync {
    /// `GetAssetID()`.
    fn asset_id(&self) -> i32;
    /// `GetAssetName()`.
    fn asset_name(&self) -> &'static str;
    /// `GetAssetStartTime()`.
    fn asset_start_time(&self) -> i64;
    /// `GetAttempt()`.
    fn attempt(&self) -> i32;
    /// `IsBlockchainSynced()`.
    fn is_blockchain_synced(&self) -> bool;
    /// `IsSynced()`.
    fn is_synced(&self) -> bool;
    /// `SwitchToNextAsset()`.
    fn switch_to_next_asset(&self);
    /// `Reset(fForce)`, notifying.
    fn reset(&self, force: bool);
}

/// The node's `NodeContext::mn_sync`.
pub trait NodeSync: Send + Sync {
    /// `None` until init constructs it (step 7, before the chainstate loads), and once shutdown
    /// has stopped the RPC server.
    fn mn_sync(&self) -> Option<Arc<dyn MnSync>>;
}

/// Core's `CSporkManager`, as `spork` reads it and `sporkupdate` updates it. `dashd-node`
/// implements it over SP0's manager.
pub trait SporkRead {
    /// `GetSporkValue(nSporkID)`.
    fn value(&self, id: SporkId) -> i64;
    /// `IsSporkActive(nSporkID)`.
    fn is_active(&self, id: SporkId) -> bool;
    /// `UpdateSpork(nSporkID, nValue)`: the signed and stored spork's hash, for the caller to
    /// relay; `None` without `-sporkkey`, or when the signed time would be too far ahead.
    // Core: v24.0.3 src/spork.cpp:138-173
    fn update(&self, id: SporkId, value: i64) -> Option<SporkHash>;
}

/// The node's `NodeContext::peerman`, as `sporkupdate` relays.
pub trait SporkRelay: Send + Sync {
    /// `EnsurePeerman`, then `PeerManager::RelayInv(CInv(MSG_SPORK, hash))`. `None` without the
    /// peer manager.
    fn relay_spork(&self, hash: &SporkHash) -> Option<()>;
}

/// The node's `NodeContext::sporkman`.
pub trait NodeSporks: Send + Sync {
    /// `None` until init constructs it (step 6), and once shutdown has stopped the RPC server.
    fn sporkman(&self) -> Option<Arc<dyn SporkRead>>;
}

/// Registers every command of this module on `server`.
pub fn register_dash_commands(
    server: &Arc<RpcServer>,
    sync: Arc<dyn NodeSync>,
    sporks: Arc<dyn NodeSporks>,
    relay: Arc<dyn SporkRelay>,
) {
    let control = Arc::clone(server.control());
    server.append_command(Command::new("mnsync", move |r| mnsync(&*control, &*sync, &r.params)));
    let control = Arc::clone(server.control());
    let read = Arc::clone(&sporks);
    server.append_command(Command::new("spork", move |r| spork(&*control, &*read, &r.params)));
    let control = Arc::clone(server.control());
    server.append_command(Command::new("sporkupdate", move |r| {
        sporkupdate(&*control, &*sporks, &*relay, &r.params)
    }));
}

/// Core's `mnsync status` JSON object.
// Core: rpc/node.cpp:124-131
pub fn mnsync_status_to_json(
    asset_id: i32,
    asset_name: &str,
    asset_start_time: i64,
    attempt: i32,
    is_blockchain_synced: bool,
    is_synced: bool,
) -> UniValue {
    let mut status = UniValue::new_object();
    status.push_kv_end("AssetID", asset_id.into());
    status.push_kv_end("AssetName", asset_name.into());
    status.push_kv_end("AssetStartTime", asset_start_time.into());
    status.push_kv_end("Attempt", attempt.into());
    status.push_kv_end("IsBlockchainSynced", is_blockchain_synced.into());
    status.push_kv_end("IsSynced", is_synced.into());
    status
}

/// Core's `mnsync`: `status`, `next` or `reset`, and `"failure"` for any other mode. The server
/// has checked that the one argument is a string.
// Core: rpc/node.cpp:95-149
fn mnsync(
    control: &dyn NodeControl,
    sync: &dyn NodeSync,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let mode = param(params, 0).get_str()?;
    let Some(sync) = sync.mn_sync() else {
        return Err(crate::commands::internal_bug(
            control,
            "node.mn_sync",
            file!(),
            line!(),
            "mnsync",
        ));
    };
    Ok(match mode {
        "status" => mnsync_status_to_json(
            sync.asset_id(),
            sync.asset_name(),
            sync.asset_start_time(),
            sync.attempt(),
            sync.is_blockchain_synced(),
            sync.is_synced(),
        ),
        "next" => {
            sync.switch_to_next_asset();
            format!("sync updated to {}", sync.asset_name()).into()
        }
        "reset" => {
            sync.reset(true);
            "success".into()
        }
        _ => "failure".into(),
    })
}

/// Core's `spork`: every `sporkDefs` spork in Core's order with its value (`show`) or whether it
/// is active (`active`), and null for any other command. The server has checked that the one
/// argument is a string.
// Core: rpc/node.cpp:156-204
fn spork(
    control: &dyn NodeControl,
    sporks: &dyn NodeSporks,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let command = param(params, 0).get_str()?;
    let Some(sporks) = sporks.sporkman() else {
        return Err(crate::commands::internal_bug(
            control,
            "node.sporkman",
            file!(),
            line!(),
            "spork",
        ));
    };
    let entry: fn(&dyn SporkRead, SporkId) -> UniValue = match command {
        "show" => |s, id| s.value(id).into(),
        "active" => |s, id| s.is_active(id).into(),
        _ => return Ok(UniValue::Null),
    };
    let mut ret = UniValue::new_object();
    for def in &SPORK_DEFS {
        ret.push_kv_end(def.name, entry(&*sporks, def.id));
    }
    Ok(ret)
}

/// Core's `sporkupdate`: the name is checked before the node, then the value is signed and
/// stored, and on success relayed (`EnsurePeerman` only then) and answered `"success"`; a refused
/// update is null. The server has checked that the name is a string and the value a number.
// Core: v24.0.2 src/rpc/node.cpp:207-245
fn sporkupdate(
    control: &dyn NodeControl,
    sporks: &dyn NodeSporks,
    relay: &dyn SporkRelay,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let Some(id) = id_by_name(param(params, 0).get_str()?) else {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid spork name"));
    };
    let Some(sporks) = sporks.sporkman() else {
        return Err(crate::commands::internal_bug(
            control,
            "node.sporkman",
            file!(),
            line!(),
            "sporkupdate",
        ));
    };
    let value = get_int_i64(param(params, 1))?;
    let Some(hash) = sporks.update(id, value) else {
        return Ok(UniValue::Null);
    };
    relay.relay_spork(&hash).ok_or_else(p2p_disabled)?;
    Ok("success".into())
}

#[cfg(test)]
mod tests;
