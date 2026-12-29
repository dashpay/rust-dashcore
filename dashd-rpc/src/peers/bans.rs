//! Core's ban commands over the node's ban list ([`NodeNet::set_ban`] and the calls after it):
//! `setban`, `listbanned`, `clearbanned` and the hidden `cleardiscouraged` (BL-691).

use super::{NodeNet, array};
use crate::UniValue;
use crate::protocol::{RPC_DATABASE_ERROR, RPC_INVALID_PARAMETER, RpcError};
use crate::request::{get_int_i64, param};

/// `setban`'s command, its arguments read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetBan {
    /// `add`, with `bantime` (0: `-bantime`) and `absolute`.
    Add {
        /// The ban time in seconds, or the end of the ban when `absolute`.
        bantime: i64,
        /// `bantime` is a UNIX time.
        absolute: bool,
    },
    /// `remove`.
    Remove,
}

/// One `listbanned` row (`CBanEntry` with its subnet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannedRow {
    /// `CSubNet::ToString`.
    pub address: String,
    /// `nCreateTime`.
    pub ban_created: i64,
    /// `nBanUntil`.
    pub banned_until: i64,
    /// `nBanUntil - nCreateTime`.
    pub ban_duration: i64,
    /// `nBanUntil - GetTime()`.
    pub time_remaining: i64,
}

/// `EnsureBanman`'s error.
// Core: v24.0.2 src/rpc/server_util.cpp:61-67
fn banman_missing() -> RpcError {
    RpcError::new(RPC_DATABASE_ERROR, "Error: Ban database not loaded")
}

/// Core's `setban`: the command is checked first, then the ban list, the address and whether it
/// is banned, and only then the ban time.
// Core: v24.0.2 src/rpc/net.cpp:743-826
pub(super) fn setban(net: &dyn NodeNet, params: &UniValue) -> Result<UniValue, RpcError> {
    let command = param(params, 1);
    let command = if command.is_null() {
        ""
    } else {
        command.get_str()?
    };
    let subnet = param(params, 0).get_str()?;
    let command = match command {
        "add" => {
            let bantime = param(params, 2);
            let bantime = if bantime.is_null() {
                Ok(0)
            } else {
                get_int_i64(bantime)
            };
            let absolute = param(params, 3);
            let absolute = !absolute.is_null() && absolute.get_bool()?;
            match bantime {
                Ok(bantime) => SetBan::Add {
                    bantime,
                    absolute,
                },
                // An add ending before now makes the earlier checks and changes nothing.
                Err(e) => {
                    let probe = SetBan::Add {
                        bantime: i64::MIN,
                        absolute: true,
                    };
                    return Err(match net.set_ban(subnet, probe) {
                        None => banman_missing(),
                        Some(Err(err)) if err.code() != RPC_INVALID_PARAMETER => err,
                        Some(Err(_)) => e,
                        Some(Ok(())) => {
                            debug_assert!(false, "probe ban applied");
                            e
                        }
                    });
                }
            }
        }
        "remove" => SetBan::Remove,
        _ => {
            // `help.ToString()`: the command's help.
            let help = dash_rpc_spec::command("setban").expect("Core's command").help;
            return Err(RpcError::Runtime(help.to_owned()));
        }
    };
    net.set_ban(subnet, command).ok_or_else(banman_missing)??;
    Ok(UniValue::Null)
}

/// Core's `listbanned`: the ban map after `SweepBanned`, in its order.
// Core: v24.0.2 src/rpc/net.cpp:828-873
pub(super) fn listbanned(net: &dyn NodeNet) -> Result<UniValue, RpcError> {
    let rows = net.banned().ok_or_else(banman_missing)?;
    Ok(array(rows.into_iter().map(|row| {
        let mut rec = UniValue::new_object();
        rec.push_kv_end("address", row.address.into());
        rec.push_kv_end("ban_created", row.ban_created.into());
        rec.push_kv_end("banned_until", row.banned_until.into());
        rec.push_kv_end("ban_duration", row.ban_duration.into());
        rec.push_kv_end("time_remaining", row.time_remaining.into());
        rec
    })))
}

/// Core's `clearbanned`: `BanMan::ClearBanned`, which saves the emptied list at once.
// Core: v24.0.2 src/rpc/net.cpp:875-894; src/banman.cpp:71-80
pub(super) fn clearbanned(net: &dyn NodeNet) -> Result<UniValue, RpcError> {
    net.clear_banned().ok_or_else(banman_missing)?;
    Ok(UniValue::Null)
}

/// Core's hidden `cleardiscouraged`: `BanMan::ClearDiscouraged`.
// Core: v24.0.2 src/rpc/net.cpp:896-915; src/banman.cpp:82-90
pub(super) fn cleardiscouraged(net: &dyn NodeNet) -> Result<UniValue, RpcError> {
    net.clear_discouraged().ok_or_else(banman_missing)?;
    Ok(UniValue::Null)
}
