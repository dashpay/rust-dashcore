//! The spent index's reads: `rpc/node.cpp`'s `getspentinfo`, and the map `TxToJSON` collects
//! for its spent fields, each from the index and then the mempool.

use std::sync::Arc;

use dash_consensus::Tx;
use dash_primitives::{OutPoint, TxHash};

use super::parse_hash_v;
use super::state::NodeChainState;
use crate::UniValue;
use crate::core_write::{SpentInfo, SpentInfoMap};
use crate::mempool::MempoolView;
use crate::protocol::{
    RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError,
};
use crate::rawtransaction::thrown;
use crate::request::{find_value, get_int_i32, get_obj, param};
use crate::server::{Command, RpcServer};

/// `node.spent_index` as `getspentinfo` and `TxToJSON` read it.
// Core: v24.0.2 src/index/spentindex.cpp:160-163; src/index/base.cpp:474-537
pub trait SpentIndexView: Send + Sync {
    /// `BlockUntilSyncedToCurrentChain()`. It may wait for the index, so a caller holds no
    /// chain lock.
    fn block_until_synced(&self) -> bool;
    /// `GetSummary()`'s `synced` and `best_block_height`.
    fn summary(&self) -> (bool, u32);
    /// `GetSpentInfo`: the input that spent `outpoint` in an indexed block. A missing row or one
    /// that doesn't decode is Core's `false`, `Ok(None)`; any other read failure is the
    /// `dbwrapper_error` Core throws, its text.
    // Core: v24.0.2 src/dbwrapper.h:287-327
    fn spent_info(&self, outpoint: &OutPoint) -> Result<Option<SpentInfo>, String>;
}

/// What the spent reads reach: Core's `node.spent_index`, through the chain state, and the
/// mempool's `getSpentIndex`.
#[derive(Clone)]
pub struct SpentSeams {
    pub chain: Arc<dyn NodeChainState>,
    pub pool: Arc<dyn MempoolView>,
}

impl SpentSeams {
    /// `TxToJSON`'s `CSpentIndexTxInfo`: `None` without `-spentindex`; else one
    /// `BlockUntilSyncedToCurrentChain`, then for each non-coinbase input's prevout and each of
    /// the transaction's outputs the index's value, then the mempool's, which overwrites it.
    /// A failed index read is the RPC's error, as Core's dispatcher reports a thrown
    /// `dbwrapper_error`.
    // Core: v24.0.2 src/rpc/rawtransaction.cpp:82-135
    pub fn tx_spent_info(&self, tx: &Tx) -> Result<Option<SpentInfoMap>, RpcError> {
        let Some(index) = self.chain.spent_index() else {
            return Ok(None);
        };
        index.block_until_synced();
        let inputs = tx.raw().inputs().iter().filter(|_| !tx.is_coinbase()).map(|i| i.prevout());
        let txid = tx.txid();
        let outputs = (0..tx.raw().outputs().len() as u32).map(|n| OutPoint::new(txid, n));
        let keys: Vec<OutPoint> = inputs.chain(outputs).collect();
        let mut map = SpentInfoMap::new();
        for key in &keys {
            if let Some(info) = index.spent_info(key).map_err(thrown)? {
                map.entry(*key).or_insert(info);
            }
        }
        for key in &keys {
            if let Some(info) = self.pool.spent_info(key) {
                map.insert(*key, info);
            }
        }
        Ok(Some(map))
    }
}

/// Registers `getspentinfo` on `server`.
// Core: v24.0.2 src/rpc/node.cpp:1245
pub fn register_spent_commands(server: &RpcServer, seams: SpentSeams) {
    server.append_command(Command::new("getspentinfo", move |r| getspentinfo(&seams, &r.params)));
}

/// Core's `getspentinfo`: the request object's `txid` (a string) and `index` (a number), the
/// index read and then the mempool's, whose value wins. A miss is a syncing error while the
/// index is behind, else "Unable to get spent info".
// Core: v24.0.2 src/rpc/node.cpp:805-891
fn getspentinfo(seams: &SpentSeams, params: &UniValue) -> Result<UniValue, RpcError> {
    let request = get_obj(param(params, 0))?;
    let (txid_v, index_v) = (find_value(request, "txid"), find_value(request, "index"));
    if !txid_v.is_str() || !index_v.is_num() {
        return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid txid or index"));
    }
    let txid: TxHash = parse_hash_v(txid_v, "txid")?;
    let index = get_int_i32(index_v)?;
    if index < 0 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid index (must be non-negative)"));
    }
    let Some(view) = seams.chain.spent_index() else {
        return Err(RpcError::new(
            RPC_MISC_ERROR,
            "Spent index is not enabled. Start with -spentindex to enable.",
        ));
    };
    view.block_until_synced();
    let key = OutPoint::new(txid, index as u32);
    let indexed = view.spent_info(&key).map_err(thrown)?;
    let Some(value) = seams.pool.spent_info(&key).or(indexed) else {
        let (synced, height) = view.summary();
        if !synced {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                format!(
                    "Unable to get spent info. Spent index is syncing, current height: {height}"
                ),
            ));
        }
        return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Unable to get spent info"));
    };
    let mut obj = UniValue::new_object();
    obj.push_kv_end("txid", value.txid.to_string().into());
    obj.push_kv_end("index", i64::from(value.input_index as i32).into());
    obj.push_kv_end("height", i64::from(value.height).into());
    Ok(obj)
}

#[cfg(test)]
pub(crate) mod tests;
