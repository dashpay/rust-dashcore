//! `getspecialtxes` (RP1b-1c): a block's special transactions, as txids, hex or `TxToJSON`.

use std::sync::Arc;

use dash_consensus::CoreSerialize as _;
use dash_primitives::BlockHash;
use dash_types::Numeric as _;

use super::{NodeChain, SpentSeams, block_read_error, ensure_chainman, parse_hash_v, process_bls};
use crate::UniValue;
use crate::core_write::{TxJsonParams, push_lock_fields, tx_to_json_before_locks};
use crate::descriptor::hex;
use crate::protocol::{RPC_INVALID_PARAMETER, RpcError};
use crate::rawtransaction::IsLockView;
use crate::request::{get_int_i32, param};
use crate::server::{Command, NodeControl, RpcServer};

/// Registers `getspecialtxes` on `server`.
pub fn register_specialtx_commands(
    server: &RpcServer,
    chain: Arc<dyn NodeChain>,
    tx_json: TxJsonParams,
    islocks: Arc<dyn IsLockView>,
    spent: SpentSeams,
) {
    let control = Arc::clone(server.control());
    server.append_command(Command::new("getspecialtxes", move |r| {
        getspecialtxes(&*chain, &*control, &*islocks, &spent, &tx_json, &r.params)
    }));
}

/// An optional integer parameter: `default` when null, else `getInt<int>`.
fn int_or(v: &UniValue, default: i32) -> Result<i32, RpcError> {
    if v.is_null() {
        Ok(default)
    } else {
        get_int_i32(v)
    }
}

/// Core's `getspecialtxes`: the block's transactions with a payload field (`HasExtraPayloadField`)
/// of `type` (−1 for any), after the first `skip` of them, at most `count`. The chainman is
/// ensured first; the mempool and the InstantSend manager Core also ensures there exist whenever
/// the chainman does in dashd. At verbosity 2 each transaction's `IsLocked` is read after its
/// other fields, and a read that throws answers as Core's `dbwrapper_error`. With `-spentindex`
/// each one's spent map is collected as `TxToJSON` collects it, and the block's facts are read
/// after it for each transaction, as `TxToJSON` looks the block up under its own `cs_main`.
// Core: v24.0.3 src/rpc/blockchain.cpp:2482-2557
fn getspecialtxes(
    chain: &dyn NodeChain,
    control: &dyn NodeControl,
    islocks: &dyn IsLockView,
    spent: &SpentSeams,
    p: &TxJsonParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let chainman = ensure_chainman(chain)?;
    let hash: BlockHash = parse_hash_v(param(params, 0), "blockhash")?;
    let tx_type = int_or(param(params, 1), -1)?;
    let count = int_or(param(params, 2), 10)?;
    if count < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Negative count"));
    }
    let skip = int_or(param(params, 3), 0)?;
    if skip < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Negative skip"));
    }
    let verbosity = int_or(param(params, 4), 0)?;
    if !(0..=2).contains(&verbosity) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Verbosity must be in range 0..2"));
    }
    let (_, block) = chainman.read_block(&hash).map_err(block_read_error)?;
    let bls = process_bls(chain);
    let mut result = UniValue::new_array();
    let mut n = 0_i32;
    for tx in block.txs() {
        if !tx.has_extra_payload_field()
            || (tx_type != -1 && i32::from(tx.tx_type().to_base()) != tx_type)
        {
            continue;
        }
        n += 1;
        if n <= skip {
            continue;
        }
        if n - skip > count {
            break;
        }
        result.push_back(match verbosity {
            0 => tx.txid().to_string().into(),
            1 => hex(&tx.raw().core_serialize()).into(),
            _ => {
                let spent = spent.tx_spent_info(tx)?;
                // Core: v24.0.2 src/rpc/rawtransaction.cpp:137-161
                let facts = chainman.header_facts(&hash);
                let (mut json, chainlock) = tx_to_json_before_locks(
                    tx,
                    Some(&hash),
                    facts.as_ref(),
                    None,
                    spent.as_ref(),
                    p,
                    bls,
                )
                .map_err(|e| e.into_rpc_error(control))?;
                // Core: v24.0.2 src/rpc/rawtransaction.cpp:163
                push_lock_fields(&mut json, islocks.is_locked(&tx.txid())?, chainlock);
                json
            }
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
