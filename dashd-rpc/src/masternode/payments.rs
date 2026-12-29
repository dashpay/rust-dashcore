//! `masternode winners` and `masternode payments` (RP2b M-2), from Core v24.0.3, whose count
//! handling differs from v24.0.2 in both.

use std::sync::Arc;

use dash_consensus::Block;
use dash_consensus::tx::inputs::asset_unlock_payload_fee;
use dash_dml::{Dmn, MnList, ProTxHash};
use dash_primitives::{BlockHash, TxOut};

use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::core_write::evo::script_address_text;
use crate::core_write::{CheckFailed, TxJsonParams};
use crate::descriptor::hex;
use crate::evo::{EvoError, info_error};
use crate::indexes::TxLookup;
use crate::protocol::{RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError};
use crate::request::{get_int_i32, get_int_i64, param};
use crate::server::{Command, NodeControl, RpcServer};

use super::list::owner_reward_scripts;

/// `masternode winners`' chain reads at the active tip, in one V turn.
#[derive(Clone, Debug)]
pub struct WinnersRead {
    /// `ActiveChain().Tip()->nHeight`.
    pub tip_height: i32,
    /// `GetListAtChainTip()`, which the superblock check reads.
    pub tip_list: Arc<MnList>,
    /// From `max(tip - count, 1)` to the tip, each height `h` with
    /// `GetListForBlock(h - 1).GetMNPayee(h - 1)`.
    pub payees: Vec<(i32, Option<Arc<Dmn>>)>,
    /// `GetListForBlock(tip).GetProjectedMNPayees(tip, 20)`.
    pub projection: Vec<Arc<Dmn>>,
}

/// One block of `masternode payments`, read in one V turn after its block was read.
#[derive(Clone, Debug)]
pub struct PaymentsEntry {
    pub height: i32,
    pub block_hash: BlockHash,
    /// `FillBlockPayments`' masternode outputs on the parent, at the block's subsidy and fees.
    pub payees: Vec<TxOut>,
    /// `GetListForBlock(pprev).GetMNPayee(pprev)`.
    pub pro_tx_hash: Option<ProTxHash>,
    /// `GetListAtChainTip()`, which `FillBlockPayments`' superblock check reads.
    pub tip_list: Arc<MnList>,
    /// The block the walk visits next: `ActiveChain().Next(pindex)` forward, `pprev` backward;
    /// `None` at the tip, at the genesis block, or where the parent is the genesis block's
    /// absent parent.
    pub next: Option<BlockHash>,
}

/// The chain reads of `masternode winners` and `masternode payments`.
pub trait NodeMnPayments: Send + Sync {
    /// `None` without an active tip. With one, `count`'s error, or the reads from
    /// `max(tip - count, 1)`.
    fn winners(&self, count: Result<i32, RpcError>) -> Result<Option<WinnersRead>, EvoError>;
    /// The walk's first block: the active tip, or `hash` once it is found and on the active
    /// chain. `None` with no tip or for the genesis block, where Core's walk stops at once.
    fn payments_start(&self, hash: Option<BlockHash>) -> Result<Option<BlockHash>, EvoError>;
    /// `ReadBlockFromDisk(pindex)`: `None` where the read fails.
    fn payments_block(&self, hash: &BlockHash) -> Option<Arc<Block>>;
    /// `block`'s entry at `fees`, whose parent is in the index.
    fn payments_entry(
        &self,
        block: Arc<Block>,
        fees: i64,
        forward: bool,
    ) -> Result<PaymentsEntry, EvoError>;
}

/// `IsSuperblockTriggered`, then `GetSuperblockPayments` when it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Superblock {
    NotTriggered,
    /// Triggered, but no payments were found.
    Failed,
    Payments(Vec<TxOut>),
}

/// `node.chain_helper->superblocks`.
pub trait NodeSuperblocks: Send + Sync {
    /// The check at `height` over `tip_list`, which updates the triggers' sentinel flags as Core
    /// does. It takes the governance lock, so the caller holds no V turn and reads the list
    /// before it.
    fn superblock(&self, tip_list: &Arc<MnList>, height: i32) -> Superblock;
}

// Core: rpc/masternode.cpp v24.0.3:845-846
pub fn register_masternode_payments_commands(
    server: &RpcServer,
    node: Arc<dyn NodeMnPayments>,
    superblocks: Arc<dyn NodeSuperblocks>,
    lookup: Arc<dyn TxLookup>,
    p: TxJsonParams,
) {
    let control = Arc::clone(server.control());
    let (n, s, q, c) = (Arc::clone(&node), Arc::clone(&superblocks), p.clone(), control.clone());
    server.append_command(Command::new("masternode winners", move |r| {
        winners(n.as_ref(), s.as_ref(), &r.params, &q, c.as_ref())
    }));
    server.append_command(Command::new("masternode payments", move |r| {
        payments(node.as_ref(), superblocks.as_ref(), lookup.as_ref(), &r.params, &p, &*control)
    }));
}

fn unreachable_check(func: &'static str) -> CheckFailed {
    CheckFailed {
        check: "Unreachable code reached (non-fatal)",
        func,
        file: file!(),
        line: line!(),
    }
}

/// `GetRequiredPaymentsString`: the payee's owner reward and operator addresses, "Unknown"
/// without a payee, then the superblock's payees when one is triggered at `height`.
// Core: rpc/masternode.cpp v24.0.3:229-270
fn required_payments(
    superblocks: &dyn NodeSuperblocks,
    tip_list: &Arc<MnList>,
    height: i32,
    payee: Option<&Dmn>,
    p: &TxJsonParams,
) -> Result<String, CheckFailed> {
    let mut payments = "Unknown".to_owned();
    if let Some(payee) = payee {
        let address = |script: &[u8]| {
            script_address_text(script, p)
                .ok_or_else(|| unreachable_check("GetRequiredPaymentsString"))
        };
        let owners: Result<Vec<_>, _> =
            owner_reward_scripts(&payee.cold).into_iter().map(address).collect();
        payments = owners?.join(", ");
        let operator = &payee.cold.script_operator_payout;
        if payee.operator_reward != 0 && !operator.is_empty() {
            payments = format!("{payments}, {}", address(operator)?);
        }
    }
    match superblocks.superblock(tip_list, height) {
        Superblock::NotTriggered => {}
        Superblock::Failed => return Ok(payments + ", error"),
        Superblock::Payments(outs) => {
            let payees: Vec<_> = outs
                .iter()
                .map(|out| {
                    script_address_text(out.script_pubkey().as_bytes(), p).unwrap_or_default()
                })
                .collect();
            let payees = if payees.is_empty() {
                "Unknown".to_owned()
            } else {
                payees.join(", ")
            };
            payments = format!("{payments}, {payees}");
        }
    }
    Ok(payments)
}

// Core: rpc/masternode.cpp v24.0.3:286-354
fn winners(
    node: &dyn NodeMnPayments,
    superblocks: &dyn NodeSuperblocks,
    params: &UniValue,
    p: &TxJsonParams,
    control: &dyn NodeControl,
) -> Result<UniValue, RpcError> {
    let count = param(params, 0);
    let count = if count.is_null() {
        Ok(10)
    } else {
        get_int_i32(count).and_then(|count| {
            if count < 0 {
                Err(RpcError::new(RPC_INVALID_PARAMETER, "Negative count"))
            } else {
                Ok(count)
            }
        })
    };
    let Some(read) = node.winners(count).map_err(info_error)? else {
        return Ok(UniValue::Null);
    };
    let filter = param(params, 1);
    let filter = if filter.is_null() {
        ""
    } else {
        filter.get_str()?
    };
    let mut obj = UniValue::new_object();
    let mut push = |height: i32, payee: Option<&Dmn>| -> Result<(), RpcError> {
        let payments = required_payments(superblocks, &read.tip_list, height, payee, p)
            .map_err(|e| e.into_rpc_error(control))?;
        if filter.is_empty() || payments.contains(filter) {
            obj.push_kv_end(height.to_string(), payments.into());
        }
        Ok(())
    };
    for (height, payee) in &read.payees {
        if let Some(payee) = payee {
            push(*height, Some(payee))?;
        }
    }
    for (i, payee) in read.projection.iter().enumerate() {
        push(read.tip_height + 1 + i as i32, Some(payee))?;
    }
    Ok(obj)
}

/// `nBlockFees` as the RPC recomputes them: each transaction's inputs, found through
/// `GetTransaction` without a block (the mempool, then the txindex), less its outputs; an asset
/// unlock's payload fee.
// Core: rpc/masternode.cpp v24.0.3:435-464
fn block_fees(
    block: &Block,
    lookup: &dyn TxLookup,
    control: &dyn NodeControl,
) -> Result<i64, RpcError> {
    let mut fees: i64 = 0;
    for tx in block.txs().iter().filter(|tx| !tx.is_coinbase()) {
        if tx.is_platform_transfer() {
            let fee = asset_unlock_payload_fee(tx).ok_or_else(|| {
                crate::commands::internal_bug(control, "payload", file!(), line!(), "operator()")
            })?;
            fees = fees.wrapping_add(fee);
            continue;
        }
        let mut value_in: i64 = 0;
        for txin in tx.inputs() {
            let prevout = txin.prevout();
            let Some((prev, _)) = lookup.get_transaction(None, &prevout.txid()) else {
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "Unable to calculate block fees: previous transaction not found. Use \
                     -txindex to enable historical transaction queries",
                ));
            };
            let Some(out) = prev.outputs().get(prevout.index() as usize) else {
                return Err(RpcError::new(
                    RPC_INTERNAL_ERROR,
                    "Unable to calculate block fees: previous output not found",
                ));
            };
            value_in = value_in.wrapping_add(out.value());
        }
        fees = fees.wrapping_add(value_in.wrapping_sub(tx.value_out()));
    }
    Ok(fees)
}

/// One block's object: its one masternode, paid `amount` in `payees`.
// Core: rpc/masternode.cpp v24.0.3:472-503
fn payments_object(entry: &PaymentsEntry, p: &TxJsonParams) -> UniValue {
    let mut payees = UniValue::new_array();
    let mut paid: i64 = 0;
    for out in &entry.payees {
        let script = out.script_pubkey().as_bytes();
        let mut obj = UniValue::new_object();
        obj.push_kv_end("address", script_address_text(script, p).unwrap_or_default().into());
        obj.push_kv_end("script", hex(script).into());
        obj.push_kv_end("amount", out.value().into());
        paid = paid.wrapping_add(out.value());
        payees.push_back(obj);
    }
    let mut masternode = UniValue::new_object();
    let pro_tx_hash = entry.pro_tx_hash.map(|h| h.to_string()).unwrap_or_default();
    masternode.push_kv_end("proTxHash", pro_tx_hash.into());
    masternode.push_kv_end("amount", paid.into());
    masternode.push_kv_end("payees", payees);
    let mut masternodes = UniValue::new_array();
    masternodes.push_back(masternode);
    let mut obj = UniValue::new_object();
    obj.push_kv_end("height", i64::from(entry.height).into());
    obj.push_kv_end("blockhash", entry.block_hash.to_string().into());
    obj.push_kv_end("amount", paid.into());
    obj.push_kv_end("masternodes", masternodes);
    obj
}

// Core: rpc/masternode.cpp v24.0.3:356-525
fn payments(
    node: &dyn NodeMnPayments,
    superblocks: &dyn NodeSuperblocks,
    lookup: &dyn TxLookup,
    params: &UniValue,
    p: &TxJsonParams,
    control: &dyn NodeControl,
) -> Result<UniValue, RpcError> {
    lookup.txindex_ready();
    let hash = param(params, 0);
    let hash = if hash.is_null() {
        None
    } else {
        Some(parse_hash_v::<BlockHash>(hash, "blockhash")?)
    };
    let mut at = node.payments_start(hash).map_err(info_error)?;
    let count = param(params, 1);
    let count = if count.is_null() {
        1
    } else {
        get_int_i64(count)?
    };
    let abs_count = count.unsigned_abs();
    let mut entries = Vec::new();
    while (entries.len() as u64) < abs_count
        && let Some(hash) = at
    {
        let block = node
            .payments_block(&hash)
            .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Can't read block from disk"))?;
        let fees = block_fees(&block, lookup, control)?;
        let entry = node.payments_entry(Arc::clone(&block), fees, count > 0).map_err(info_error)?;
        // `FillBlockPayments`' superblock check, whose payments the RPC drops.
        superblocks.superblock(&entry.tip_list, entry.height);
        entries.push(payments_object(&entry, p));
        at = entry.next;
    }
    if count < 0 {
        entries.reverse();
    }
    let mut arr = UniValue::new_array();
    for entry in entries {
        arr.push_back(entry);
    }
    Ok(arr)
}

#[cfg(test)]
mod tests;
