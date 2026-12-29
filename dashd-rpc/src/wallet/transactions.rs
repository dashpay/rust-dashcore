// SPDX-License-Identifier: MIT
//! `wallet/rpc/transactions.cpp`: the wallet's transactions, and rescans for them.

use std::collections::{BTreeMap, HashMap};

use dash_consensus::CoreSerialize as _;
use dash_consensus::primitives::{BlockHash, TxHash};
use dashd_wallet_api::{IsMine, RescanRequest, ScanStatus, TxState, WalletOps, WalletTx};

use super::{
    Entry, WalletRpc, address, address_book_label, ensure_unlocked, include_watch_only,
    label_from_value, last_block, locked, locked_synced, optional_bool, optional_i32,
    push_last_block, push_parent_descriptors, rescanning, wallet_for_request,
};
use crate::UniValue;
use crate::blockchain::parse_hash_v;
use crate::core_write::{TxJsonParams, TxVerbosity, tx_to_univ};
use crate::descriptor::hex;
use crate::key_io::{decode_destination, extract_destination};
use crate::peers::amount;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_WALLET_ERROR, RpcError,
};
use crate::request::{JsonRpcRequest, param};

pub(super) const COMMANDS: &[Entry] = &[
    ("abandontransaction", abandontransaction),
    ("gettransaction", gettransaction),
    ("listreceivedbyaddress", listreceivedbyaddress),
    ("listreceivedbylabel", listreceivedbylabel),
    ("listsinceblock", listsinceblock),
    ("listtransactions", listtransactions),
    ("rescanblockchain", rescanblockchain),
];

fn invalid(message: &str) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

/// The `isminefilter` of an `include_watchonly` argument.
fn mine_filter(value: &UniValue, ops: &dyn WalletOps) -> Result<IsMine, RpcError> {
    Ok(if include_watch_only(value, ops)? {
        IsMine::SPENDABLE | IsMine::WATCH_ONLY
    } else {
        IsMine::SPENDABLE
    })
}

/// `WalletTxToJSON`.
// Core: wallet/rpc/transactions.cpp:16-57
fn push_wallet_tx(ctx: &WalletRpc, ops: &dyn WalletOps, tx: &WalletTx, entry: &mut UniValue) {
    let txid = tx.tx.txid();
    let depth = ops.depth(tx);
    let instant = ctx.chain.is_instant_send_locked(&txid);
    let block = match &tx.state {
        TxState::Confirmed {
            block,
            height,
            pos,
        } => Some((block, *height, *pos, ctx.chain.find_block(block))),
        _ => None,
    };
    let chain_locked = depth > 0
        && matches!(&block, Some((hash, _, _, Some(meta)))
            if meta.in_active_chain && ctx.chain.has_chain_lock(meta.key.height, hash));
    entry.push_kv_end("confirmations", depth.into());
    entry.push_kv_end("instantlock", (instant || chain_locked).into());
    entry.push_kv_end("instantlock_internal", instant.into());
    entry.push_kv_end("chainlock", chain_locked.into());
    if tx.tx.is_coinbase() {
        entry.push_kv_end("generated", true.into());
    }
    if tx.tx.is_platform_transfer() {
        entry.push_kv_end("platform-transfer", true.into());
    }
    match block {
        Some((hash, height, pos, meta)) => {
            entry.push_kv_end("blockhash", hash.to_string().into());
            entry.push_kv_end("blockheight", height.into());
            entry.push_kv_end("blockindex", i64::from(pos).into());
            if let Some(meta) = meta {
                entry.push_kv_end("blocktime", meta.time.into());
            }
        }
        None => entry.push_kv_end("trusted", ops.is_trusted(tx).into()),
    }
    entry.push_kv_end("txid", txid.to_string().into());
    let conflicts = ops.conflicts(&txid).iter().map(|c| c.to_string().into()).collect();
    entry.push_kv_end("walletconflicts", UniValue::Arr(conflicts));
    let time = if tx.time_smart != 0 {
        tx.time_smart
    } else {
        tx.time_received
    };
    entry.push_kv_end("time", i64::from(time).into());
    entry.push_kv_end("timereceived", i64::from(tx.time_received).into());
    for (key, value) in &tx.values {
        entry.push_kv_end(key, value.as_str().into());
    }
}

/// What one listing keeps and how it prints it (`ListTransactions`' arguments).
struct Listing<'a> {
    ctx: &'a WalletRpc,
    ops: &'a dyn WalletOps,
    min_depth: i32,
    /// `fLong`: with each transaction's own fields.
    long: bool,
    filter: IsMine,
    label: Option<&'a str>,
    include_change: bool,
}

impl Listing<'_> {
    /// `ListTransactions`: an entry for each output `tx` sent, then for each it received.
    // Core: wallet/rpc/transactions.cpp:325-411
    fn push(&self, tx: &WalletTx, ret: &mut Vec<UniValue>) {
        let (ctx, ops) = (self.ctx, self.ops);
        let amounts = ops.amounts(tx, self.filter, self.include_change);
        let watch_only = ops.is_from_me(tx, IsMine::WATCH_ONLY);
        let abandoned = matches!(
            tx.state,
            TxState::Inactive {
                abandoned: true
            }
        );
        // The entry's start, and the label of an address.
        let start = |script: &[u8]| {
            let dest = extract_destination(script).map(|dest| dest.script());
            let mine = dest.as_ref().map_or(IsMine::empty(), |script| ops.is_mine(script));
            let mut entry = UniValue::new_object();
            if watch_only || mine.contains(IsMine::WATCH_ONLY) {
                entry.push_kv_end("involvesWatchonly", true.into());
            }
            if let Some(script) = &dest {
                entry.push_kv_end("address", address(script, &ctx.key_io).into());
            }
            (entry, dest.and_then(|script| address_book_label(ops, &script)))
        };
        if self.label.is_none() {
            let mixing = tx.values.get("DS").is_some_and(|v| v == "1");
            for sent in &amounts.sent {
                let (mut entry, label) = start(&sent.script);
                let category = if mixing {
                    "coinjoin"
                } else {
                    "send"
                };
                entry.push_kv_end("category", category.into());
                entry.push_kv_end("amount", amount(-sent.amount));
                if let Some(label) = label {
                    entry.push_kv_end("label", label.into());
                }
                entry.push_kv_end("vout", i64::from(sent.vout).into());
                entry.push_kv_end("fee", amount(-amounts.fee));
                if self.long {
                    push_wallet_tx(ctx, ops, tx, &mut entry);
                }
                entry.push_kv_end("abandoned", abandoned.into());
                ret.push(entry);
            }
        }
        let depth = ops.depth(tx);
        if amounts.received.is_empty()
            || depth < self.min_depth && !ctx.chain.is_instant_send_locked(&tx.tx.txid())
        {
            return;
        }
        let category = if tx.tx.is_coinbase() {
            if depth < 1 {
                "orphan"
            } else if ops.blocks_to_maturity(tx) > 0 {
                "immature"
            } else {
                "generate"
            }
        } else if tx.tx.is_platform_transfer() {
            "platform-transfer"
        } else {
            "receive"
        };
        for received in &amounts.received {
            let (mut entry, label) = start(&received.script);
            if self.label.is_some_and(|wanted| label.as_deref().unwrap_or("") != wanted) {
                continue;
            }
            push_parent_descriptors(&mut entry, ops, &received.script);
            entry.push_kv_end("category", category.into());
            entry.push_kv_end("amount", amount(received.amount));
            if let Some(label) = label {
                entry.push_kv_end("label", label.into());
            }
            entry.push_kv_end("vout", i64::from(received.vout).into());
            entry.push_kv_end("abandoned", abandoned.into());
            if self.long {
                push_wallet_tx(ctx, ops, tx, &mut entry);
            }
            ret.push(entry);
        }
    }
}

// Core: wallet/rpc/transactions.cpp:497-555
fn listtransactions(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let label = match arg(0) {
            v if v.is_null() || v.get_str()? == "*" => None,
            v => match label_from_value(v)? {
                "" => {
                    return Err(invalid("Label argument must be a valid label name or \"*\"."));
                }
                label => Some(label),
            },
        };
        let count = optional_i32(arg(1))?.unwrap_or(10);
        let from = optional_i32(arg(2))?.unwrap_or(0);
        let filter = mine_filter(arg(3), ops)?;
        let count = usize::try_from(count).map_err(|_| invalid("Negative count"))?;
        let from = usize::try_from(from).map_err(|_| invalid("Negative from"))?;
        let listing = Listing {
            ctx,
            ops,
            min_depth: 0,
            long: true,
            filter,
            label,
            include_change: false,
        };
        let mut ret = Vec::new();
        ops.txs_newest_first(&mut |tx| {
            listing.push(tx, &mut ret);
            ret.len() < count + from
        });
        let mut ret: Vec<_> = ret.into_iter().skip(from).take(count).collect();
        ret.reverse();
        Ok(UniValue::Arr(ret))
    })
}

// Core: wallet/rpc/transactions.cpp:614-701
fn listsinceblock(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let arg = |i| param(&request.params, i);
    locked_synced(&*wallet, |ops| {
        let last = last_block(ops)?;
        // The block given, its height, and the height of the last ancestor it shares with the
        // wallet's chain.
        let since = match arg(0) {
            v if v.is_null() || v.get_str()?.is_empty() => None,
            v => {
                let hash: BlockHash = parse_hash_v(v, "blockhash")?;
                let block = ctx.chain.find_block(&hash);
                let fork = ctx.chain.find_common_ancestor(&hash, &last.hash);
                let (Some(block), Some(fork)) = (block, fork) else {
                    return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"));
                };
                Some((hash, block.key.height, fork.height))
            }
        };
        let target_confirms = optional_i32(arg(1))?.unwrap_or(1);
        if target_confirms < 1 {
            return Err(invalid("Invalid parameter"));
        }
        let filter = mine_filter(arg(2), ops)?;
        let include_removed = optional_bool(arg(3))?.unwrap_or(true);
        let include_change = optional_bool(arg(4))?.unwrap_or(false);
        let label = match arg(5) {
            v if v.is_null() => None,
            v => Some(label_from_value(v)?),
        };
        let mut listing = Listing {
            ctx,
            ops,
            min_depth: 0,
            long: true,
            filter,
            label,
            include_change,
        };
        let depth = since.as_ref().map(|(_, _, fork)| last.height + 1 - fork);
        let mut transactions = Vec::new();
        ops.txs_unordered(&mut |tx| {
            if depth.is_none_or(|depth| ops.depth(tx).abs() < depth) {
                listing.push(tx, &mut transactions);
            }
            true
        });
        // The transactions of the blocks a reorganization took out, when one of them is given.
        let mut removed = Vec::new();
        if include_removed && let Some((mut hash, height, fork)) = since {
            listing.min_depth = -100_000_000;
            for _ in fork..height {
                let block = ctx.chain.read_block(&hash).ok().flatten().ok_or_else(|| {
                    RpcError::new(RPC_INTERNAL_ERROR, "Can't read block from disk")
                })?;
                for tx in block.txs() {
                    if let Some(tx) = ops.tx(&tx.txid()) {
                        listing.push(&tx, &mut removed);
                    }
                }
                hash = block.header().prev_hash();
            }
        }
        let target = last.height + 1 - target_confirms.min(last.height + 1);
        let last_block = ctx
            .chain
            .find_ancestor_by_height(&last.hash, target)
            .ok_or_else(|| RpcError::Runtime("the wallet's last block is unknown".into()))?;
        let mut ret = UniValue::new_object();
        ret.push_kv_end("transactions", UniValue::Arr(transactions));
        if include_removed {
            ret.push_kv_end("removed", UniValue::Arr(removed));
        }
        ret.push_kv_end("lastblock", last_block.hash.to_string().into());
        Ok(ret)
    })
}

/// Error returned when `txid` is not in the wallet.
pub fn not_in_wallet() -> RpcError {
    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id")
}

// Core: wallet/rpc/transactions.cpp:762-815
fn gettransaction(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let txid: TxHash = parse_hash_v(param(&request.params, 0), "txid")?;
        let filter = mine_filter(param(&request.params, 1), ops)?;
        let verbose = optional_bool(param(&request.params, 2))?.unwrap_or(false);
        let tx = ops.tx(&txid).ok_or_else(not_in_wallet)?;
        let debit = ops.debit(&tx, filter);
        let net = ops.credit(&tx, filter) - debit;
        let from_me = ops.is_from_me(&tx, filter);
        let fee = if from_me {
            tx.tx.value_out() - debit
        } else {
            0
        };
        let mut entry = UniValue::new_object();
        entry.push_kv_end("amount", amount(net - fee));
        if from_me {
            entry.push_kv_end("fee", amount(fee));
        }
        push_wallet_tx(ctx, ops, &tx, &mut entry);
        let mut details = Vec::new();
        let listing = Listing {
            ctx,
            ops,
            min_depth: 0,
            long: false,
            filter,
            label: None,
            include_change: false,
        };
        listing.push(&tx, &mut details);
        entry.push_kv_end("details", UniValue::Arr(details));
        entry.push_kv_end("hex", hex(&tx.tx.raw().core_serialize()).into());
        if verbose {
            let p = TxJsonParams {
                key_io: ctx.key_io.clone(),
                service: ctx.service,
            };
            let details = TxVerbosity::Details;
            let decoded = tx_to_univ(&tx.tx, None, false, None, details, None, &p, (ctx.bls)())
                .map_err(|e| e.into_rpc_error(&*ctx.control))?;
            entry.push_kv_end("decoded", decoded);
        }
        push_last_block(&mut entry, ops)?;
        Ok(entry)
    })
}

// Core: wallet/rpc/transactions.cpp:836-856
fn abandontransaction(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let txid: TxHash = parse_hash_v(param(&request.params, 0), "txid")?;
        if ops.tx(&txid).is_none() {
            return Err(not_in_wallet());
        }
        ops.abandon(&txid).map_err(|_| {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not eligible for abandonment")
        })?;
        Ok(UniValue::Null)
    })
}

/// `tallyitem`: what an address or a label got.
#[derive(Clone, Default)]
struct Tally {
    amount: i64,
    /// The fewest confirmations of its transactions; `None` without one.
    depth: Option<i32>,
    txids: Vec<TxHash>,
    watch_only: bool,
}

impl Tally {
    fn at_depth(&mut self, depth: Option<i32>) {
        self.depth = match (self.depth, depth) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }

    /// The entry up to its label; `address` for one address's.
    fn entry(&self, address: Option<String>, label: &str) -> UniValue {
        let mut obj = UniValue::new_object();
        if self.watch_only {
            obj.push_kv_end("involvesWatchonly", true.into());
        }
        if let Some(address) = address {
            obj.push_kv_end("address", address.into());
        }
        obj.push_kv_end("amount", amount(self.amount));
        obj.push_kv_end("confirmations", self.depth.unwrap_or(0).into());
        obj.push_kv_end("label", label.into());
        obj
    }
}

/// `ListReceived`.
// Core: wallet/rpc/transactions.cpp:69-201
fn list_received(
    ctx: &WalletRpc,
    ops: &dyn WalletOps,
    params: &UniValue,
    by_label: bool,
    include_immature: bool,
) -> Result<UniValue, RpcError> {
    let min_depth = optional_i32(param(params, 0))?.unwrap_or(1);
    let add_locked = optional_bool(param(params, 1))?.unwrap_or(false);
    let include_empty = optional_bool(param(params, 2))?.unwrap_or(false);
    let filter = mine_filter(param(params, 3), ops)?;
    let wanted = match param(params, 4) {
        v if by_label || v.is_null() || v.get_str()?.is_empty() => None,
        v => Some(
            decode_destination(v.get_str()?, &ctx.key_io)
                .ok_or_else(|| {
                    RpcError::new(RPC_WALLET_ERROR, "address_filter parameter was invalid")
                })?
                .script(),
        ),
    };
    let mut tallies: HashMap<Vec<u8>, Tally> = HashMap::new();
    ops.txs_unordered(&mut |tx| {
        let depth = ops.depth(tx);
        let txid = tx.tx.txid();
        if depth < min_depth && !(add_locked && ctx.chain.is_instant_send_locked(&txid))
            || tx.tx.is_coinbase() && depth < 1
            || !include_immature && ops.blocks_to_maturity(tx) > 0
        {
            return true;
        }
        for out in tx.tx.raw().outputs() {
            let Some(dest) = extract_destination(out.script_pubkey().as_bytes()) else {
                continue;
            };
            let script = dest.script();
            if wanted.as_ref().is_some_and(|wanted| *wanted != script) {
                continue;
            }
            let mine = ops.is_mine(&script);
            if !mine.intersects(filter) {
                continue;
            }
            let tally = tallies.entry(script).or_default();
            tally.amount += out.value();
            tally.at_depth(Some(depth));
            tally.txids.push(txid);
            tally.watch_only |= mine.contains(IsMine::WATCH_ONLY);
        }
        true
    });

    let mut ret = Vec::new();
    let mut labels: BTreeMap<String, Tally> = BTreeMap::new();
    let mut list = |script: &[u8], label: &str| {
        let tally = match tallies.get(script) {
            Some(tally) => tally,
            None if include_empty => &Tally::default(),
            None => return,
        };
        if by_label {
            let sum = labels.entry(label.to_owned()).or_default();
            sum.amount += tally.amount;
            sum.at_depth(tally.depth);
            sum.watch_only = tally.watch_only;
        } else {
            let mut obj = tally.entry(Some(address(script, &ctx.key_io)), label);
            let txids = tally.txids.iter().map(|txid| txid.to_string().into()).collect();
            obj.push_kv_end("txids", UniValue::Arr(txids));
            ret.push(obj);
        }
    };
    match wanted {
        Some(script) => {
            if let Some(label) = address_book_label(ops, &script) {
                list(&script, &label);
            }
        }
        None => ops.address_book(&mut |entry| {
            if let Some(label) = &entry.label {
                list(&entry.script, label);
            }
        }),
    }
    ret.extend(labels.iter().map(|(label, tally)| tally.entry(None, label)));
    Ok(UniValue::Arr(ret))
}

// Core: wallet/rpc/transactions.cpp:243-256
fn listreceivedbyaddress(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let include_immature = optional_bool(param(&request.params, 5))?.unwrap_or(false);
        list_received(ctx, ops, &request.params, false, include_immature)
    })
}

// Core: wallet/rpc/transactions.cpp:290-303
fn listreceivedbylabel(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked_synced(&*wallet, |ops| {
        let include_immature = optional_bool(param(&request.params, 4))?.unwrap_or(false);
        list_received(ctx, ops, &request.params, true, include_immature)
    })
}

// Core: wallet/rpc/transactions.cpp:885-948
fn rescanblockchain(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    wallet.sync_with_chain()?;
    let reservation = wallet.reserve_rescan(true).ok_or_else(rescanning)?;
    let (start, stop) = locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let tip = last_block(ops)?;
        let known = 0..=tip.height;
        let start = optional_i32(param(&request.params, 0))?.unwrap_or(0);
        if !known.contains(&start) {
            return Err(invalid("Invalid start_height"));
        }
        let stop = optional_i32(param(&request.params, 1))?;
        if stop.is_some_and(|stop| !known.contains(&stop)) {
            return Err(invalid("Invalid stop_height"));
        }
        if stop.is_some_and(|stop| stop < start) {
            return Err(invalid("stop_height must be greater than start_height"));
        }
        if !ctx.chain.has_blocks(&tip.hash, start, stop) {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Can't rescan beyond pruned data. Use RPC call getblockchaininfo to determine your pruned height.",
            ));
        }
        Ok((start, stop))
    })?;
    let result = wallet.rescan(
        &*reservation,
        RescanRequest {
            start_height: start,
            stop_height: stop,
            update: true,
        },
    )?;
    match result.status {
        ScanStatus::Success | ScanStatus::Requested => {}
        ScanStatus::Failure => {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Rescan failed. Potentially corrupted data files.",
            ));
        }
        ScanStatus::UserAbort => {
            return Err(RpcError::new(RPC_MISC_ERROR, "Rescan aborted."));
        }
    }
    let mut response = UniValue::new_object();
    response.push_kv_end("start_height", start.into());
    response.push_kv_end("stop_height", result.stop_height.map_or(UniValue::Null, Into::into));
    Ok(response)
}
