//! `rpc/node.cpp`'s address index commands over [`AddressIndexView`]: `getaddressutxos`,
//! `getaddressdeltas`, `getaddressbalance` and `getaddresstxids`; and `getaddressmempool` over
//! the mempool's address index.

use std::sync::Arc;

use dash_consensus::script::AddressType;
use dash_consensus::tx::COINBASE_MATURITY;
use dash_cxx_compat::sort::sort_by;
use dash_primitives::TxHash;

use super::state::{ChainStateParams, NodeChainState};
use crate::UniValue;
use crate::descriptor::hex;
use crate::key_io::{Destination, KeyIoParams, decode_destination, encode_destination};
use crate::mempool::{MempoolAddressRow, MempoolView};
use crate::protocol::{RPC_INVALID_ADDRESS_OR_KEY, RPC_MISC_ERROR, RpcError};
use crate::request::{find_value, get_int_i32, param};
use crate::server::{Command, RpcServer};

/// One history row of the address index: Core's `CAddressIndexKey` and its amount.
// Core: v24.0.2 src/index/addressindex_types.h:95-127
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressDelta {
    pub address_type: AddressType,
    pub address_bytes: [u8; 20],
    pub block_height: i32,
    pub block_tx_pos: u32,
    pub txid: TxHash,
    pub tx_index: u32,
    /// Positive for a receive, negative for a spend.
    pub amount: i64,
}

/// One unspent row of the address index: Core's `CAddressUnspentKey` and `CAddressUnspentValue`.
// Core: v24.0.2 src/index/addressindex_types.h:235-306
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressUnspent {
    pub address_type: AddressType,
    pub address_bytes: [u8; 20],
    pub txid: TxHash,
    pub tx_index: u32,
    pub amount: i64,
    pub script: Vec<u8>,
    pub block_height: i32,
}

/// `node.address_index` as the address commands read it.
// Core: v24.0.2 src/index/addressindex.cpp:49-115; src/index/base.cpp:474-537
pub trait AddressIndexView: Send + Sync {
    /// `BlockUntilSyncedToCurrentChain()`. It may wait for the index, so a caller holds no
    /// chain lock.
    fn block_until_synced(&self) -> bool;
    /// `GetSummary().best_block_height`.
    fn best_height(&self) -> u32;
    /// `GetAddressIndex(bytes, type, start, end)`: the address's history in key order. The seek
    /// to `start` applies only when both `start` and `end` are positive.
    ///
    /// # Errors
    ///
    /// The read's failure, as a message.
    fn address_index(
        &self,
        address_type: AddressType,
        address_bytes: [u8; 20],
        start: i32,
        end: i32,
    ) -> Result<Vec<AddressDelta>, String>;
    /// `GetAddressUnspentIndex(bytes, type, ..., false)`: the address's unspent outputs in key
    /// order.
    ///
    /// # Errors
    ///
    /// The read's failure, as a message.
    fn address_unspent(
        &self,
        address_type: AddressType,
        address_bytes: [u8; 20],
    ) -> Result<Vec<AddressUnspent>, String>;
}

type Address = (AddressType, [u8; 20]);

fn invalid_address() -> RpcError {
    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address")
}

fn no_information() -> RpcError {
    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "No information available for address")
}

/// Core's `getAddressFromIndex`.
// Core: v24.0.2 src/rpc/node.cpp:328-338
fn address_from_index(
    t: AddressType,
    bytes: [u8; 20],
    p: &KeyIoParams,
) -> Result<String, RpcError> {
    let dest = match t {
        AddressType::P2sh => Destination::ScriptHash(bytes),
        AddressType::P2pkOrP2pkh => Destination::PkHash(bytes),
        AddressType::Unknown => {
            return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type"));
        }
    };
    Ok(encode_destination(&dest, p))
}

/// Core's `getIndexKey`: every decoded destination is a key hash or a script hash.
// Core: v24.0.2 src/rpc/node.cpp:340-352
fn index_key(s: &str, p: &KeyIoParams) -> Result<Address, RpcError> {
    match decode_destination(s, p).ok_or_else(invalid_address)? {
        Destination::PkHash(h) => Ok((AddressType::P2pkOrP2pkh, h)),
        Destination::ScriptHash(h) => Ok((AddressType::P2sh, h)),
    }
}

/// Core's `getAddressesFromParams`: a string, or an object whose `addresses` is an array of
/// strings. A non-string element is `get_str`'s type error.
// Core: v24.0.2 src/rpc/node.cpp:354-383
fn addresses_from_params(params: &UniValue, p: &KeyIoParams) -> Result<Vec<Address>, RpcError> {
    match param(params, 0) {
        UniValue::Str(s) => Ok(vec![index_key(s, p)?]),
        UniValue::Obj(members) => {
            let UniValue::Arr(values) = find_value(members, "addresses") else {
                return Err(RpcError::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Addresses is expected to be an array",
                ));
            };
            values.iter().map(|v| index_key(v.get_str()?, p)).collect()
        }
        _ => Err(invalid_address()),
    }
}

fn not_enabled() -> RpcError {
    RpcError::new(
        RPC_MISC_ERROR,
        "Address index is not enabled. Start with -addressindex to enable.",
    )
}

/// `node.address_index`, with Core's not-enabled and syncing errors.
// Core: v24.0.2 src/rpc/node.cpp:494-500
fn synced_index(chain: &dyn NodeChainState) -> Result<Box<dyn AddressIndexView>, RpcError> {
    let index = chain.address_index().ok_or_else(not_enabled)?;
    if !index.block_until_synced() {
        return Err(RpcError::new(
            RPC_MISC_ERROR,
            format!("Address index is syncing. Current height: {}", index.best_height()),
        ));
    }
    Ok(index)
}

/// `start` and `end` of an object parameter when both are numbers, each `getInt<int>`; 0 and 0
/// otherwise.
// Core: v24.0.3 src/rpc/node.cpp:577-587, :750-757
fn range(params: &UniValue) -> Result<(i32, i32), RpcError> {
    let UniValue::Obj(members) = param(params, 0) else {
        return Ok((0, 0));
    };
    let (start, end) = (find_value(members, "start"), find_value(members, "end"));
    if !(start.is_num() && end.is_num()) {
        return Ok((0, 0));
    }
    Ok((get_int_i32(start)?, get_int_i32(end)?))
}

/// Each address's history appended in turn, with Core's per-address reset of a range that has a
/// non-positive bound.
// Core: v24.0.3 src/rpc/node.cpp:606-612, :770-776
fn history(
    index: &dyn AddressIndexView,
    addresses: &[Address],
    (mut start, mut end): (i32, i32),
) -> Result<Vec<AddressDelta>, RpcError> {
    let mut rows = Vec::new();
    for &(t, bytes) in addresses {
        if start <= 0 || end <= 0 {
            (start, end) = (0, 0);
        }
        let more = index.address_index(t, bytes, start, end).map_err(|_| no_information())?;
        if rows.is_empty() {
            rows = more;
        } else {
            rows.extend(more);
        }
    }
    Ok(rows)
}

/// The bytes of a transaction id in the order in which it is written.
fn shown(txid: &TxHash) -> [u8; 32] {
    let mut bytes = *txid.as_bytes();
    bytes.reverse();
    bytes
}

/// A list can have a million ids, and `to_string` grows each text four times.
fn txid_text(txid: &TxHash) -> String {
    hex(&shown(txid))
}

/// Core's `getaddressutxos`. Core's `ReadAddressUnspentIndex(..., height_sort = true)` sorts the
/// whole accumulated vector by height after each address, so with several addresses the outputs
/// are merged by height. That `std::sort` is not stable: from 17 elements on it reorders outputs
/// at one height, so this sorts as a GCC build's `std::sort` does. Only dashd's Linux and
/// Windows releases are GCC builds: macOS dashd builds with clang, whose `std::sort` orders ties
/// differently, so this matches the Linux release (the Windows one was not measured). The DIFF
/// tests' recorded runs compare against the Linux release; their one-height cases hold only
/// against a GCC-built dashd, not the macOS release that setup-dashd installs on Darwin.
// Core: v24.0.2 src/rpc/node.cpp:486-541; src/index/addressindex.cpp:108-113
pub(super) fn getaddressutxos(
    chain: &dyn NodeChainState,
    p: &ChainStateParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let addresses = addresses_from_params(params, &p.key_io)?;
    let index = synced_index(chain)?;
    let mut outputs = Vec::new();
    for (t, bytes) in addresses {
        outputs.extend(index.address_unspent(t, bytes).map_err(|_| no_information())?);
        sort_by(&mut outputs, |a: &AddressUnspent, b| a.block_height < b.block_height);
    }
    let mut result = UniValue::new_array();
    for o in outputs {
        let mut output = UniValue::new_object();
        output.push_kv_end(
            "address",
            address_from_index(o.address_type, o.address_bytes, &p.key_io)?.into(),
        );
        output.push_kv_end("txid", txid_text(&o.txid).into());
        output.push_kv_end("outputIndex", i64::from(o.tx_index).into());
        output.push_kv_end("script", hex(&o.script).into());
        output.push_kv_end("satoshis", o.amount.into());
        output.push_kv_end("height", o.block_height.into());
        result.push_back(output);
    }
    Ok(result)
}

/// Core's `getaddressdeltas`: an object's `start` and `end`, and their order, are checked before
/// the addresses are parsed. v24.0.3 reads them only from an object, where v24.0.2's `get_obj()`
/// refused any other parameter.
// Core: v24.0.3 src/rpc/node.cpp:572-632
pub(super) fn getaddressdeltas(
    chain: &dyn NodeChainState,
    p: &ChainStateParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let bounds = range(params)?;
    if bounds.1 < bounds.0 {
        return Err(RpcError::new(
            RPC_INVALID_ADDRESS_OR_KEY,
            "End value is expected to be greater than start",
        ));
    }
    let addresses = addresses_from_params(params, &p.key_io)?;
    let index = synced_index(chain)?;
    let mut result = UniValue::new_array();
    for d in history(&*index, &addresses, bounds)? {
        let address = address_from_index(d.address_type, d.address_bytes, &p.key_io)?;
        let mut delta = UniValue::new_object();
        delta.push_kv_end("satoshis", d.amount.into());
        delta.push_kv_end("txid", txid_text(&d.txid).into());
        delta.push_kv_end("index", i64::from(d.tx_index).into());
        delta.push_kv_end("blockindex", i64::from(d.block_tx_pos).into());
        delta.push_kv_end("height", d.block_height.into());
        delta.push_kv_end("address", address.into());
        result.push_back(delta);
    }
    Ok(result)
}

/// Core's `getaddressbalance`: the whole history, the height read after it, and a coinbase output
/// immature below `COINBASE_MATURITY` confirmations.
// Core: v24.0.3 src/rpc/node.cpp:661-717
pub(super) fn getaddressbalance(
    chain: &dyn NodeChainState,
    p: &ChainStateParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let addresses = addresses_from_params(params, &p.key_io)?;
    let index = synced_index(chain)?;
    let rows = history(&*index, &addresses, (0, 0))?;
    let height = i64::from(index.best_height() as i32);
    let (mut balance, mut immature, mut spendable, mut received) = (0i64, 0i64, 0i64, 0i64);
    for d in rows {
        if d.amount > 0 {
            received += d.amount;
        }
        if d.block_tx_pos == 0 && height - i64::from(d.block_height) < COINBASE_MATURITY {
            immature += d.amount;
        } else {
            spendable += d.amount;
        }
        balance += d.amount;
    }
    let mut result = UniValue::new_object();
    result.push_kv_end("balance", balance.into());
    result.push_kv_end("balance_immature", immature.into());
    result.push_kv_end("balance_spendable", spendable.into());
    result.push_kv_end("received", received.into());
    Ok(result)
}

/// Core's `getaddresstxids`: `start` and `end` only for an object parameter, read after the
/// addresses. One address lists each `(height, txid)` the first time it is seen, in index order;
/// several list Core's `std::set` order, by height and then the txid's hex.
// Core: v24.0.3 src/rpc/node.cpp:741-801
pub(super) fn getaddresstxids(
    chain: &dyn NodeChainState,
    p: &ChainStateParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let addresses = addresses_from_params(params, &p.key_io)?;
    let bounds = range(params)?;
    let index = synced_index(chain)?;
    let rows = history(&*index, &addresses, bounds)?;
    let mut txids: Vec<_> = rows.iter().map(|d| (d.block_height, shown(&d.txid))).collect();
    drop(rows);
    if addresses.len() > 1 {
        txids.sort_unstable();
    }
    // The index has the rows of one transaction one after the other.
    txids.dedup();
    let mut result = UniValue::new_array();
    for (_, txid) in txids {
        result.push_back(hex(&txid).into());
    }
    Ok(result)
}

/// Registers `getaddressmempool` on `server`: Core's `node.address_index` through `chain`, and
/// the mempool's address index through `pool`.
// Core: v24.0.2 src/rpc/node.cpp:1248
pub fn register_address_mempool_command(
    server: &RpcServer,
    chain: Arc<dyn NodeChainState>,
    pool: Arc<dyn MempoolView>,
    key_io: KeyIoParams,
) {
    server.append_command(Command::new("getaddressmempool", move |r| {
        getaddressmempool(&*chain, &*pool, &key_io, &r.params)
    }));
}

/// Core's `getaddressmempool`: the not-enabled error before the parameters, no sync wait, and
/// the rows sorted by time alone with the unstable `std::sort`.
// Core: v24.0.2 src/rpc/node.cpp:385-467
fn getaddressmempool(
    chain: &dyn NodeChainState,
    pool: &dyn MempoolView,
    p: &KeyIoParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    if chain.address_index().is_none() {
        return Err(not_enabled());
    }
    let addresses = addresses_from_params(params, p)?;
    let mut rows = pool.address_deltas(&addresses);
    sort_by(&mut rows, |a: &MempoolAddressRow, b| a.time < b.time);
    let mut result = UniValue::new_array();
    for row in rows {
        let address = address_from_index(row.address_type, row.address_bytes, p)?;
        let mut delta = UniValue::new_object();
        delta.push_kv_end("address", address.into());
        delta.push_kv_end("txid", txid_text(&row.txid).into());
        delta.push_kv_end("index", i64::from(row.index).into());
        delta.push_kv_end("satoshis", row.amount.into());
        delta.push_kv_end("timestamp", row.time.into());
        if row.amount < 0 {
            delta.push_kv_end("prevtxid", txid_text(&row.prev_txid).into());
            delta.push_kv_end("prevout", i64::from(row.prev_out).into());
        }
        result.push_back(delta);
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
