// SPDX-License-Identifier: MIT
//! `wallet/rpc/signmessage.cpp`.

use dashd_wallet_api::KeyUse;

use super::backup::signing_key;
use super::{Entry, WalletRpc, ensure_unlocked, locked, wallet_for_request};
use crate::UniValue;
use crate::key_io::{Destination, decode_destination};
use crate::message::message_sign;
use crate::protocol::{RPC_INVALID_ADDRESS_OR_KEY, RPC_TYPE_ERROR, RPC_WALLET_ERROR, RpcError};
use crate::request::{JsonRpcRequest, param};

pub(super) const COMMANDS: &[Entry] = &[("signmessage", signmessage)];

// Core: wallet/rpc/signmessage.cpp:37-70
fn signmessage(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let address = param(&request.params, 0).get_str()?;
        let message = param(&request.params, 1).get_str()?;
        let id = match decode_destination(address, &ctx.key_io) {
            Some(Destination::PkHash(id)) => id,
            Some(Destination::ScriptHash(_)) => {
                return Err(RpcError::new(RPC_TYPE_ERROR, "Address does not refer to key"));
            }
            None => return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address")),
        };
        let mut signature = None;
        ops.with_key(&id, KeyUse::MessageSign, &mut |key| {
            signature = Some(message_sign(&signing_key(key), message));
        })?;
        signature
            .map(UniValue::from)
            .ok_or_else(|| RpcError::new(RPC_WALLET_ERROR, "Private key not available"))
    })
}
