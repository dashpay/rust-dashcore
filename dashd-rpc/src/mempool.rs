//! `rpc/mempool.cpp`'s `getrawmempool`, `getmempoolentry` and `getmempoolinfo` over the node's
//! pool ([`MempoolView`]) and InstantSend's lock reads ([`IsLockView`]), and
//! `sendrawtransaction`, `testmempoolaccept` (one transaction or a package), `submitpackage` and
//! `prioritisetransaction` over the coins tip and the node's pool and peer manager
//! ([`TxBroadcast`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::script::AddressType;
use dash_consensus::{Tx, TxRef, TxValidationError, TxValidationResult};
use dash_primitives::{OutPoint, TxHash};

use crate::UniValue;
use crate::blockchain::{Aborted, NodeChainState, no_chainman, parse_hash_v};
use crate::mining::decode_hex_tx;
use crate::peers::{amount, p2p_disabled};
use crate::protocol::{
    RPC_CLIENT_MEMPOOL_DISABLED, RPC_DESERIALIZATION_ERROR, RPC_INTERNAL_ERROR,
    RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_TRANSACTION_ALREADY_IN_CHAIN, RPC_TRANSACTION_ERROR, RPC_TRANSACTION_REJECTED,
    RPC_TYPE_ERROR, RpcError,
};
use crate::rawtransaction::{IsLockView, amount_from_value, type_check_field};
use crate::request::{find_value, get_array, get_int_i32, get_int_i64, get_obj, param};
use crate::server::{Command, NodeControl, RpcServer};

/// One pool entry as `entryToJSON` reads it, taken under the pool's lock.
// Core: rpc/mempool.cpp:268-313
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolEntryView {
    /// `GetTx().GetHash()`.
    pub txid: TxHash,
    /// `GetTxSize()`.
    pub vsize: u64,
    /// `GetTime()`, in seconds.
    pub time: i64,
    /// `GetHeight()`.
    pub height: u32,
    /// `GetCountWithDescendants()`.
    pub descendant_count: u64,
    /// `GetSizeWithDescendants()`.
    pub descendant_size: u64,
    /// `GetCountWithAncestors()`.
    pub ancestor_count: u64,
    /// `GetSizeWithAncestors()`.
    pub ancestor_size: u64,
    /// `GetFee()`.
    pub fee: i64,
    /// `GetModifiedFee()`.
    pub modified_fee: i64,
    /// `GetModFeesWithAncestors()`.
    pub ancestor_fees: i64,
    /// `GetModFeesWithDescendants()`.
    pub descendant_fees: i64,
    /// The inputs' txids that `pool.exists`, in any order and with repeats.
    pub depends: Vec<TxHash>,
    /// `GetMemPoolChildrenConst()`, in any order.
    pub spent_by: Vec<TxHash>,
    /// `pool.IsUnbroadcastTx`.
    pub unbroadcast: bool,
}

/// The pool's figures `MempoolInfoToJSON` reads under one lock.
// Core: rpc/mempool.cpp:657-677
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolInfo {
    /// `GetLoadTried()`.
    pub loaded: bool,
    /// `size()`.
    pub size: u64,
    /// `GetTotalTxSize()`.
    pub bytes: u64,
    /// `DynamicMemoryUsage()`.
    pub usage: u64,
    /// `GetTotalFee()`.
    pub total_fee: i64,
    /// `m_max_size_bytes`.
    pub max_mempool: i64,
    /// `GetMinFee().GetFeePerK()`.
    pub min_fee_per_k: i64,
    /// `m_min_relay_feerate.GetFeePerK()`.
    pub min_relay_fee_per_k: i64,
    /// `GetInstantSendMinFee().GetFeePerK()`.
    // Core: v24.0.5 src/txmempool.cpp:2032-2037
    pub instant_send_min_fee_per_k: i64,
    /// `GetUnbroadcastTxs().size()`.
    pub unbroadcast_count: u64,
    /// `GetPendingAssetUnlockAmount()`.
    pub pending_asset_unlocks: i64,
}

/// Which in-mempool relatives to return for a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relatives {
    Ancestors,
    Descendants,
}

/// The pool's reads the mempool commands make, each under one pool lock as Core's
/// `LOCK(pool.cs)`. Before the node has a pool they are a fresh, empty pool's.
// Core: rpc/mempool.cpp:315-352, :657-677, txmempool.h:337
pub trait MempoolView: Send + Sync {
    /// Every entry's txid, and `GetSequence()`.
    // Core: rpc/mempool.cpp:334-341
    fn txids_and_sequence(&self) -> (Vec<TxHash>, u64);
    /// Every entry's `entryToJSON` fields.
    // Core: rpc/mempool.cpp:321-329
    fn entries(&self) -> Vec<MempoolEntryView>;
    /// `txid`'s `entryToJSON` fields, or `None` when the pool does not hold it.
    // Core: v24.0.2 src/rpc/mempool.cpp:540-575
    fn entry(&self, txid: &TxHash) -> Option<MempoolEntryView>;
    /// `CTxMemPool::get`.
    fn transaction(&self, txid: &TxHash) -> Option<Arc<Tx>>;
    /// `txid`'s in-mempool ancestors or descendants in txid order without `txid` itself, or
    /// `None` when the pool does not hold `txid`.
    // Core: v24.0.7 src/rpc/mempool.cpp:441-448, :505-515
    fn relatives(&self, txid: &TxHash, which: Relatives) -> Option<Vec<MempoolEntryView>>;
    /// For each outpoint in order, the txid of the pool transaction spending it.
    // Core: v24.0.7 src/rpc/mempool.cpp:636-652; src/txmempool.cpp:1930-1934
    fn spenders(&self, outpoints: &[OutPoint]) -> Vec<Option<TxHash>>;
    /// `MempoolInfoToJSON`'s pool figures.
    // Core: rpc/mempool.cpp:657-677
    fn info(&self) -> MempoolInfo;
    /// `nBytesPerSigOp` (`-bytespersigop`).
    // Core: policy/settings.cpp:10
    fn bytes_per_sigop(&self) -> u32 {
        20
    }
    /// `getSpentIndex`: the pool transaction spending `outpoint`, `None` without
    /// `-spentindex`.
    // Core: v24.0.2 src/txmempool.cpp:586-594
    fn spent_info(&self, _outpoint: &OutPoint) -> Option<crate::core_write::SpentInfo> {
        None
    }
    /// `getAddressIndex`: for each of `addresses` in turn, its rows of the mempool address
    /// index in key order. Empty without `-addressindex`.
    // Core: v24.0.2 src/txmempool.cpp:529-541
    fn address_deltas(&self, _addresses: &[(AddressType, [u8; 20])]) -> Vec<MempoolAddressRow> {
        Vec::new()
    }
}

/// One row of the mempool address index, Core's `CMempoolAddressDeltaEntry`.
// Core: v24.0.2 src/index/addressindex_types.h:40-93
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MempoolAddressRow {
    /// `m_address_type`: never `Unknown`, as unclassified scripts are skipped.
    pub address_type: AddressType,
    /// `m_address_bytes`: the key or script hash.
    pub address_bytes: [u8; 20],
    /// `m_tx_hash`: the pool transaction.
    pub txid: TxHash,
    /// The input's index for a spend, else the output's.
    pub index: u32,
    /// The entry's time in seconds.
    pub time: i64,
    /// Negative for a spend.
    pub amount: i64,
    /// The spent output, for a spend.
    pub prev_txid: TxHash,
    /// The spent output's index, for a spend.
    pub prev_out: u32,
}

/// The outcomes of `savemempool`'s node seam.
pub enum MempoolDumpResult {
    NoMempool,
    NotLoaded,
    Failed,
    Saved(String),
}

/// The node operation behind `savemempool`.
pub trait MempoolDump: Send + Sync {
    fn dump_mempool(&self) -> MempoolDumpResult;
}

/// Registers the mempool read commands and `savemempool` on `server`.
// Core: rpc/mempool.cpp:885-902
pub fn register_mempool_commands(
    server: &RpcServer,
    pool: Arc<dyn MempoolView>,
    islocks: Arc<dyn IsLockView>,
    dump: Arc<dyn MempoolDump>,
) {
    let (p, is) = (Arc::clone(&pool), Arc::clone(&islocks));
    server.append_command(Command::new("getmempoolinfo", move |_| {
        Ok(mempool_info_to_json(p.info(), &*is))
    }));
    let (ep, eis) = (Arc::clone(&pool), Arc::clone(&islocks));
    server.append_command(Command::new("getmempoolentry", move |r| {
        getmempoolentry(&*ep, &*eis, &r.params)
    }));
    let (ap, ais) = (Arc::clone(&pool), Arc::clone(&islocks));
    server.append_command(Command::new("getmempoolancestors", move |r| {
        get_mempool_relatives(&*ap, &*ais, &r.params, Relatives::Ancestors)
    }));
    let (dp, dis) = (Arc::clone(&pool), Arc::clone(&islocks));
    server.append_command(Command::new("getmempooldescendants", move |r| {
        get_mempool_relatives(&*dp, &*dis, &r.params, Relatives::Descendants)
    }));
    let sp = Arc::clone(&pool);
    server.append_command(Command::new("gettxspendingprevout", move |r| {
        gettxspendingprevout(&*sp, &r.params)
    }));
    server.append_command(Command::new("getrawmempool", move |r| {
        getrawmempool(&*pool, &*islocks, &r.params)
    }));
    server.append_command(Command::new("savemempool", move |_| savemempool(&*dump)));
}

// Core: v24.0.2 src/rpc/mempool.cpp:712-746
fn savemempool(dump: &dyn MempoolDump) -> Result<UniValue, RpcError> {
    let result = dump.dump_mempool();
    match result {
        MempoolDumpResult::NoMempool => Err(no_mempool()),
        MempoolDumpResult::NotLoaded => {
            Err(RpcError::new(RPC_MISC_ERROR, "The mempool was not loaded yet"))
        }
        MempoolDumpResult::Failed => {
            Err(RpcError::new(RPC_MISC_ERROR, "Unable to dump mempool to disk"))
        }
        MempoolDumpResult::Saved(filename) => {
            let mut result = UniValue::new_object();
            result.push_kv_end("filename", filename.into());
            Ok(result)
        }
    }
}

// Core: v24.0.2 src/rpc/mempool.cpp:540-575
fn getmempoolentry(
    pool: &dyn MempoolView,
    islocks: &dyn IsLockView,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let txid: TxHash = parse_hash_v(param(params, 0), "parameter 1")?;
    let entry = pool
        .entry(&txid)
        .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not in mempool"))?;
    Ok(entry_to_json(entry, islocks)?.1)
}

// Core: v24.0.7 src/rpc/mempool.cpp:408-470, :472-538
fn get_mempool_relatives(
    pool: &dyn MempoolView,
    islocks: &dyn IsLockView,
    params: &UniValue,
    which: Relatives,
) -> Result<UniValue, RpcError> {
    let verbose = match param(params, 1) {
        v if v.is_null() => false,
        v => v.get_bool()?,
    };
    let txid: TxHash = parse_hash_v(param(params, 0), "parameter 1")?;
    let entries = pool
        .relatives(&txid, which)
        .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not in mempool"))?;
    if !verbose {
        return Ok(UniValue::Arr(entries.iter().map(|e| e.txid.to_string().into()).collect()));
    }
    let mut o = UniValue::new_object();
    for e in entries {
        let (txid, info) = entry_to_json(e, islocks)?;
        o.push_kv_end(txid, info);
    }
    Ok(o)
}

// Core: v24.0.7 src/rpc/util.cpp:41-66
fn check_prevout_obj(o: &[(String, UniValue)]) -> Result<(), RpcError> {
    use dash_args::univalue::ValueType;
    type_check_field(o, "txid", ValueType::Str)?;
    type_check_field(o, "vout", ValueType::Num)?;
    for (k, _) in o {
        if k != "txid" && k != "vout" {
            return Err(RpcError::new(RPC_TYPE_ERROR, format!("Unexpected key {k}")));
        }
    }
    Ok(())
}

// Core: v24.0.7 src/rpc/mempool.cpp:577-657
fn gettxspendingprevout(pool: &dyn MempoolView, params: &UniValue) -> Result<UniValue, RpcError> {
    let outputs = get_array(param(params, 0))?;
    if outputs.is_empty() {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid parameter, outputs are missing"));
    }
    let mut prevouts = Vec::with_capacity(outputs.len());
    for elem in outputs {
        let o = get_obj(elem)?;
        check_prevout_obj(o)?;
        let txid: TxHash = parse_hash_v(find_value(o, "txid"), "txid")?;
        let vout = get_int_i32(find_value(o, "vout"))?;
        if vout < 0 {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Invalid parameter, vout cannot be negative",
            ));
        }
        prevouts.push(OutPoint::new(txid, vout as u32));
    }
    let spenders = pool.spenders(&prevouts);
    let mut result = UniValue::new_array();
    for (prevout, spender) in prevouts.iter().zip(spenders) {
        let mut o = UniValue::new_object();
        o.push_kv_end("txid", prevout.txid().to_string().into());
        o.push_kv_end("vout", u64::from(prevout.index()).into());
        if let Some(txid) = spender {
            o.push_kv_end("spendingtxid", txid.to_string().into());
        }
        result.push_back(o);
    }
    Ok(result)
}

/// Core's `MempoolInfoToJSON`: `mempoolminfee` is the larger of `GetMinFee()` and the minimum
/// relay feerate. `instantsendminfee` is `GetInstantSendMinFee().GetFeePerK()`.
// Core: v24.0.5 src/rpc/mempool.cpp:669-675
pub(crate) fn mempool_info_to_json(info: MempoolInfo, islocks: &dyn IsLockView) -> UniValue {
    let mut ret = UniValue::new_object();
    ret.push_kv_end("loaded", info.loaded.into());
    ret.push_kv_end("size", info.size.into());
    ret.push_kv_end("bytes", info.bytes.into());
    ret.push_kv_end("usage", info.usage.into());
    ret.push_kv_end("total_fee", amount(info.total_fee));
    ret.push_kv_end("maxmempool", info.max_mempool.into());
    ret.push_kv_end("mempoolminfee", amount(info.min_fee_per_k.max(info.min_relay_fee_per_k)));
    ret.push_kv_end("minrelaytxfee", amount(info.min_relay_fee_per_k));
    ret.push_kv_end("instantsendminfee", amount(info.instant_send_min_fee_per_k));
    ret.push_kv_end("instantsendlocks", (islocks.lock_count() as u64).into());
    ret.push_kv_end("unbroadcastcount", info.unbroadcast_count.into());
    ret.push_kv_end("pendingassetunlocks", amount(info.pending_asset_unlocks));
    ret
}

/// Core's `getrawmempool`.
// Core: rpc/mempool.cpp:354-406
fn getrawmempool(
    pool: &dyn MempoolView,
    islocks: &dyn IsLockView,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let flag = |i| match param(params, i) {
        v if v.is_null() => Ok(false),
        v => v.get_bool(),
    };
    mempool_to_json(pool, islocks, flag(0)?, flag(1)?)
}

/// Core's `MempoolToJSON`. Core lists the entries in `mapTx`'s salted-hash order, which is
/// unspecified; ours is ascending txid (`uint256 <`).
// Core: rpc/mempool.cpp:315-352
pub(crate) fn mempool_to_json(
    pool: &dyn MempoolView,
    islocks: &dyn IsLockView,
    verbose: bool,
    include_sequence: bool,
) -> Result<UniValue, RpcError> {
    if verbose {
        if include_sequence {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Verbose results cannot contain mempool sequence values.",
            ));
        }
        let mut entries = pool.entries();
        entries.sort_by_key(|e| e.txid);
        let mut o = UniValue::new_object();
        for e in entries {
            let (txid, info) = entry_to_json(e, islocks)?;
            o.push_kv_end(txid, info);
        }
        return Ok(o);
    }
    let (mut txids, sequence) = pool.txids_and_sequence();
    txids.sort();
    let a = UniValue::Arr(txids.iter().map(|t| t.to_string().into()).collect());
    if !include_sequence {
        return Ok(a);
    }
    let mut o = UniValue::new_object();
    o.push_kv_end("txids", a);
    o.push_kv_end("mempool_sequence", sequence.into());
    Ok(o)
}

/// Core's `entryToJSON`: `depends` sorted as strings (`std::set<std::string>`), `spentby` in
/// `uint256` order (`CompareIteratorByHash`), and `instantlock` as `IsLocked`'s
/// `util::to_string`, since Core's node always has an InstantSend manager.
// Core: rpc/mempool.cpp:268-313, kernel/mempool_entry.h:39-52
fn entry_to_json(
    e: MempoolEntryView,
    islocks: &dyn IsLockView,
) -> Result<(String, UniValue), RpcError> {
    let mut info = UniValue::new_object();
    info.push_kv_end("vsize", e.vsize.into());
    info.push_kv_end("time", e.time.into());
    info.push_kv_end("height", u64::from(e.height).into());
    info.push_kv_end("descendantcount", e.descendant_count.into());
    info.push_kv_end("descendantsize", e.descendant_size.into());
    info.push_kv_end("ancestorcount", e.ancestor_count.into());
    info.push_kv_end("ancestorsize", e.ancestor_size.into());
    let mut fees = UniValue::new_object();
    fees.push_kv_end("base", amount(e.fee));
    fees.push_kv_end("modified", amount(e.modified_fee));
    fees.push_kv_end("ancestor", amount(e.ancestor_fees));
    fees.push_kv_end("descendant", amount(e.descendant_fees));
    info.push_kv_end("fees", fees);
    let depends: BTreeSet<String> = e.depends.iter().map(ToString::to_string).collect();
    info.push_kv_end("depends", UniValue::Arr(depends.into_iter().map(Into::into).collect()));
    let mut spent_by = e.spent_by;
    spent_by.sort();
    info.push_kv_end(
        "spentby",
        UniValue::Arr(spent_by.iter().map(|t| t.to_string().into()).collect()),
    );
    info.push_kv_end("instantlock", islocks.is_locked(&e.txid)?.to_string().into());
    info.push_kv_end("unbroadcast", e.unbroadcast.into());
    Ok((e.txid.to_string(), info))
}

/// `DEFAULT_MAX_RAW_TX_FEE_RATE`, in duffs per kB.
// Core: v24.0.2 src/node/transaction.h:26
pub const DEFAULT_MAX_RAW_TX_FEE_RATE: i64 = dash_consensus::subsidy::COIN / 10;

// Core: v24.0.2 src/policy/packages.h:16
const MAX_PACKAGE_COUNT: usize = 25;

/// What `BroadcastTransaction` uses beside the coins tip: the node's pool, its validation
/// interface queue and its peer manager. Call it from an RPC worker, never from V's thread or
/// the signals thread (the queue's drain would wait on itself).
// Core: v24.0.2 src/node/transaction.cpp:33-125
pub trait TxBroadcast: Send + Sync {
    /// `node.mempool` is set.
    fn has_mempool(&self) -> bool;
    /// `node.peerman` is set.
    fn has_peerman(&self) -> bool;
    /// `BroadcastTransaction`'s work under its one `cs_main` lock, in one V turn: the chain check,
    /// the pool check and, for a transaction in neither, the accept. With `max_tx_fee`, the test
    /// accept and its fee check come first: the result is the accept's, or the test accept's when
    /// that refuses `tx` or its fee is missing or over.
    // Core: v24.0.7 src/node/transaction.cpp:45-83
    fn broadcast(
        &self,
        tx: &TxRef,
        bypass_limits: bool,
        max_tx_fee: Option<i64>,
    ) -> Result<Broadcast, NoVerdict>;
    /// `ProcessTransaction(tx, /*test_accept=*/true)`'s result. [`NoVerdict`] means what it does
    /// for `broadcast`.
    fn test_accept(&self, tx: &TxRef) -> Result<Processed, NoVerdict>;
    /// `ProcessNewPackage(txns, test_accept)`'s result. `txns` is non-empty: the RPCs check
    /// 1..=25 first. [`NoVerdict`] means what it does for `broadcast`.
    // Core: v24.0.2 src/validation.cpp:1763-1790
    fn process_new_package(
        &self,
        txns: Vec<TxRef>,
        test_accept: bool,
    ) -> Result<PackageProcessed, NoVerdict>;
    /// `mempool.PrioritiseTransaction(txid, fee_delta)`, waiting behind queued admissions until
    /// it applies; `false` when no pool is set.
    // Core: v24.0.2 src/txmempool.cpp:1878-1903
    fn prioritise(&self, txid: &TxHash, fee_delta: i64) -> bool;
    /// `mempool.AddUnbroadcastTx(txid)`.
    fn add_unbroadcast(&self, txid: &TxHash);
    /// Returns once every validation interface callback queued so far has run.
    // Core: v24.0.2 src/validationinterface.cpp:150-174
    fn sync_with_validation_queue(&self);
    /// `peerman.RelayTransaction(txid)`.
    fn relay_transaction(&self, txid: &TxHash);
}

/// A `VALID` or `MEMPOOL_ENTRY` result's `m_vsize`, `m_base_fees`, `m_effective_feerate` and
/// `m_txids_fee_calculations`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptedTx {
    pub vsize: Option<i64>,
    pub base_fee: Option<i64>,
    pub effective_feerate: Option<i64>,
    pub effective_includes: Option<Vec<TxHash>>,
}

/// `MempoolAcceptResult` as `BroadcastTransaction`, `testmempoolaccept` and `submitpackage` read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Processed {
    /// `VALID`, with its size and fee figures.
    Valid(AcceptedTx),
    /// `INVALID`, with its state.
    Invalid(TxValidationError),
    /// `MEMPOOL_ENTRY`: already in mempool, with its size and base fee.
    MempoolEntry(AcceptedTx),
    /// `EvoDbMissingStateError` thrown out of `ProcessTransaction`, its text: RPC_MISC_ERROR.
    // Core: rpc/server.cpp:540-541 at v24.0.3
    Unavailable(String),
}

/// What [`TxBroadcast::broadcast`] found or did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broadcast {
    /// The coins tip has an unspent output of the txid.
    InChain,
    /// The pool holds the txid, and the transaction is not a version-2 asset unlock of another
    /// instance (which the pool refreshes in place).
    InPool,
    /// The result of the test accept or the accept.
    Processed(Processed),
}

/// `PackageValidationResult`: why a package failed as a whole, or `Unset` when it did not.
// Core: v24.0.2 src/policy/packages.h:34-39
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PackageOutcome {
    /// `PCKG_RESULT_UNSET`: no package-level failure.
    #[default]
    Unset,
    /// `PCKG_POLICY`: the package broke a package policy rule.
    Policy,
    /// `PCKG_TX`: at least one transaction is invalid.
    Tx,
    /// `PCKG_MEMPOOL_ERROR`: the pool failed internally.
    MempoolError,
}

/// `PackageMempoolAcceptResult` as `testmempoolaccept` and `submitpackage` read it.
// Core: v24.0.2 src/validation.h:224-246
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageProcessed {
    /// `m_state.GetResult()`.
    pub outcome: PackageOutcome,
    /// `m_state.GetRejectReason()`.
    pub reject_reason: String,
    /// `m_tx_results`: a result per transaction that got one, by txid.
    pub tx_results: BTreeMap<TxHash, Processed>,
}

/// Why `ProcessTransaction` or `ProcessNewPackage` gave no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoVerdict {
    /// The pool has no admission worker: not attached yet, or stopped.
    NoMempool,
    /// V dropped the turn: a `Fatal` or an `AbortNode` (D9).
    Aborted,
    /// `EvoDbMissingStateError` thrown out of `ProcessNewPackage`, its text: the caller's
    /// RPC_MISC_ERROR, before it reads a result or broadcasts.
    // Core: rpc/mempool.cpp:176, :813; rpc/server.cpp:540-541 at v24.0.3
    Unavailable(String),
}

impl From<NoVerdict> for RpcError {
    fn from(e: NoVerdict) -> RpcError {
        match e {
            NoVerdict::NoMempool => no_mempool(),
            NoVerdict::Aborted => Aborted.into(),
            NoVerdict::Unavailable(what) => RpcError::Runtime(what),
        }
    }
}

/// Registers `sendrawtransaction`, `testmempoolaccept`, `submitpackage` and `prioritisetransaction`
/// on `server`.
// Core: v24.0.2 src/rpc/mempool.cpp:885-902; src/rpc/mining.cpp:1107-1124
pub fn register_broadcast_commands(
    server: &RpcServer,
    chain: Arc<dyn NodeChainState>,
    node: Arc<dyn TxBroadcast>,
) {
    let (send_chain, send_node) = (Arc::clone(&chain), Arc::clone(&node));
    server.append_command(Command::new("sendrawtransaction", move |r| {
        sendrawtransaction(&*send_chain, &*send_node, &r.params)
    }));
    let (test_chain, test_node) = (Arc::clone(&chain), Arc::clone(&node));
    server.append_command(Command::new("testmempoolaccept", move |r| {
        testmempoolaccept(&*test_chain, &*test_node, &r.params)
    }));
    let (pkg_control, pkg_node) = (Arc::clone(server.control()), Arc::clone(&node));
    server.append_command(Command::new("submitpackage", move |r| {
        submitpackage(&*pkg_control, &*chain, &*pkg_node, &r.params)
    }));
    server.append_command(Command::new("prioritisetransaction", move |r| {
        prioritisetransaction(&*node, &r.params)
    }));
}

/// Parsed arguments of `sendrawtransaction`.
pub struct SendRawTxArgs {
    pub tx: Tx,
    pub max_fee_rate: i64,
    pub max_tx_fee: i64,
    pub bypass_limits: bool,
}

/// Parses `sendrawtransaction`'s arguments as Core does: `DecodeHexTx`, `ParseFeeRate` of
/// `maxfeerate` (default 0.10 DASH/kB) turned into a fee cap for the transaction's size, and
/// `bypasslimits`.
// Core: v24.0.2 src/rpc/mempool.cpp:38-90
pub fn parse_sendrawtransaction_args(params: &UniValue) -> Result<SendRawTxArgs, RpcError> {
    let tx = decode_hex_tx(param(params, 0).get_str()?).ok_or_else(|| {
        RpcError::new(
            RPC_DESERIALIZATION_ERROR,
            "TX decode failed. Make sure the tx has at least one input.",
        )
    })?;
    let max_fee_rate = match param(params, 1) {
        UniValue::Null => DEFAULT_MAX_RAW_TX_FEE_RATE,
        v => parse_fee_rate(v)?,
    };
    let max_tx_fee = get_fee(max_fee_rate, tx.size());
    let bypass_limits = match param(params, 3) {
        UniValue::Null => false,
        v => v.get_bool()?,
    };
    Ok(SendRawTxArgs {
        tx,
        max_fee_rate,
        max_tx_fee,
        bypass_limits,
    })
}

/// Core's `-25` error when a transaction exceeds `maxfeerate`.
// Core: v24.0.2 src/util/error.cpp:32
pub fn max_fee_exceeded_error() -> RpcError {
    transaction_error(TransactionError::MaxFeeExceeded, "")
}

/// Core's `sendrawtransaction`: `DecodeHexTx`, `ParseFeeRate` of `maxfeerate` (its default
/// 0.10) as the fee of the transaction's virtual size (its size: no sigops are counted), then
/// `BroadcastTransaction` with relay and the callback wait. `instantsend` is ignored.
// Core: v24.0.2 src/rpc/mempool.cpp:38-90
fn sendrawtransaction(
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let args = parse_sendrawtransaction_args(params)?;
    let tx: TxRef = Arc::new(args.tx);
    submit_transaction(chain, node, &tx, args.max_fee_rate, args.bypass_limits)?;
    Ok(tx.txid().to_string().into())
}

/// `BroadcastTransaction` with relay and the callback wait, its error as `JSONRPCTransactionError`
/// gives it. `max_fee_rate` caps the fee of the transaction's size.
// Core: v24.0.2 src/rpc/mempool.cpp:76-87
pub fn submit_transaction(
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    tx: &TxRef,
    max_fee_rate: i64,
    bypass_limits: bool,
) -> Result<(), RpcError> {
    let max_tx_fee = get_fee(max_fee_rate, tx.size());
    broadcast_transaction(chain, node, tx, max_tx_fee, bypass_limits, Announce::RPC).map_err(|e| {
        match e {
            BroadcastError::Transaction(err, msg) => transaction_error(err, &msg),
            BroadcastError::Rpc(err) => err,
        }
    })
}

/// `ParseFeeRate`: `AmountFromValue`, below one DASH per kB.
// Core: v24.0.2 src/rpc/util.cpp:80-85
fn parse_fee_rate(v: &UniValue) -> Result<i64, RpcError> {
    let val = amount_from_value(v)?;
    if val >= dash_consensus::subsidy::COIN {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Fee rates larger than or equal to 1DASH/kB are not accepted",
        ));
    }
    Ok(val)
}

/// `CFeeRate::GetFee`: the integer product divided as a double and rounded up; at least one
/// duff (of the rate's sign) for a nonzero size.
// Core: v24.0.2 src/policy/feerate.cpp:23-37
pub(crate) fn get_fee(duffs_per_k: i64, size: u32) -> i64 {
    let fee = (duffs_per_k.wrapping_mul(i64::from(size)) as f64 / 1000.0).ceil() as i64;
    if fee == 0 && size != 0 {
        duffs_per_k.signum()
    } else {
        fee
    }
}

/// `TransactionError`'s cases `BroadcastTransaction` and `submitpackage` return here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionError {
    MissingInputs,
    AlreadyInChain,
    MempoolRejected,
    MempoolError,
    MaxFeeExceeded,
    InvalidPackage,
}

enum BroadcastError {
    Transaction(TransactionError, String),
    Rpc(RpcError),
}

/// `JSONRPCTransactionError`: `RPCErrorFromTransactionError`'s code, with `err_string`, or
/// `TransactionErrorString` when it is empty.
// Core: v24.0.2 src/rpc/util.cpp:1156-1182; src/util/error.cpp:13-45
fn transaction_error(err: TransactionError, err_string: &str) -> RpcError {
    let (code, text) = match err {
        TransactionError::MissingInputs => (RPC_TRANSACTION_ERROR, "Inputs missing or spent"),
        TransactionError::AlreadyInChain => {
            (RPC_TRANSACTION_ALREADY_IN_CHAIN, "Transaction already in block chain")
        }
        TransactionError::MempoolRejected => {
            (RPC_TRANSACTION_REJECTED, "Transaction rejected by mempool")
        }
        TransactionError::MempoolError => (RPC_TRANSACTION_ERROR, "Mempool internal error"),
        TransactionError::MaxFeeExceeded => (
            RPC_TRANSACTION_ERROR,
            "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
        ),
        TransactionError::InvalidPackage => {
            (RPC_TRANSACTION_ERROR, "Transaction rejected due to invalid package")
        }
    };
    RpcError::new(
        code,
        if err_string.is_empty() {
            text
        } else {
            err_string
        },
    )
}

/// `HandleATMPError`: `TX_MISSING_INPUTS` is `MISSING_INPUTS`, any other refusal
/// `MEMPOOL_REJECTED`, each with `state.ToString()`; a valid state is `MEMPOOL_ERROR`, "Valid".
// Core: v24.0.2 src/node/transaction.cpp:21-31; src/consensus/validation.h:105-116
fn handle_atmp_error(state: Option<&TxValidationError>) -> BroadcastError {
    match state {
        Some(state) if state.result() == TxValidationResult::MissingInputs => {
            BroadcastError::Transaction(TransactionError::MissingInputs, state.to_string())
        }
        Some(state) => {
            BroadcastError::Transaction(TransactionError::MempoolRejected, state.to_string())
        }
        None => BroadcastError::Transaction(TransactionError::MempoolError, "Valid".into()),
    }
}

/// `EnsureMemPool`'s error: the node's pool is gone or not there yet.
// Core: v24.0.2 src/rpc/server_util.cpp:47-53
fn no_mempool() -> RpcError {
    RpcError::new(RPC_CLIENT_MEMPOOL_DISABLED, "Mempool disabled or instance not found")
}

fn bad_optional_access() -> RpcError {
    RpcError::Runtime("bad optional access".into())
}

/// Core's `relay` and `wait_callback`: what follows once the pool has the transaction.
#[derive(Clone, Copy)]
struct Announce {
    relay: bool,
    wait: bool,
}

impl Announce {
    /// A transaction from an RPC.
    const RPC: Announce = Announce {
        relay: true,
        wait: true,
    };
}

/// `ChainImpl::broadcastTransaction`: a wallet's transaction to the pool, and to the peers when
/// `relay`. The error is Core's `err_string`, empty for a transaction already in the chain or over
/// `max_tx_fee`.
// Core: v24.0.7 src/node/interfaces.cpp:1553-1560
pub fn broadcast_wallet_transaction(
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    tx: &TxRef,
    max_tx_fee: i64,
    relay: bool,
) -> Result<(), String> {
    let announce = Announce {
        relay,
        wait: false,
    };
    broadcast_transaction(chain, node, tx, max_tx_fee, false, announce).map_err(|e| match e {
        BroadcastError::Transaction(_, text) => text,
        BroadcastError::Rpc(
            RpcError::Json {
                message: text,
                ..
            }
            | RpcError::Type(text)
            | RpcError::Runtime(text),
        ) => text,
    })
}

/// Core's `BroadcastTransaction(node, tx, max_tx_fee, relay, wait_callback, bypass_limits)`.
/// Core's asserts of the chainman, the pool and the peer manager are their
/// `Ensure*` errors. What Core does under `cs_main` is [`TxBroadcast::broadcast`].
// Core: v24.0.7 src/node/transaction.cpp:33-125
fn broadcast_transaction(
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    tx: &TxRef,
    max_tx_fee: i64,
    bypass_limits: bool,
    announce: Announce,
) -> Result<(), BroadcastError> {
    let _chain = chain.chain_state().ok_or_else(|| BroadcastError::Rpc(no_chainman()))?;
    if !node.has_mempool() {
        return Err(BroadcastError::Rpc(no_mempool()));
    }
    if announce.relay && !node.has_peerman() {
        return Err(BroadcastError::Rpc(p2p_disabled()));
    }
    let txid = tx.txid();
    let max = (max_tx_fee > 0).then_some(max_tx_fee);
    let outcome =
        node.broadcast(tx, bypass_limits, max).map_err(|e| BroadcastError::Rpc(e.into()))?;
    match outcome {
        Broadcast::InChain => {
            return Err(BroadcastError::Transaction(
                TransactionError::AlreadyInChain,
                String::new(),
            ));
        }
        Broadcast::InPool => {}
        Broadcast::Processed(Processed::Valid(accepted)) => {
            if let Some(max) = max {
                let fee =
                    accepted.base_fee.ok_or_else(|| BroadcastError::Rpc(bad_optional_access()))?;
                if fee > max {
                    return Err(BroadcastError::Transaction(
                        TransactionError::MaxFeeExceeded,
                        String::new(),
                    ));
                }
            }
            if announce.relay {
                node.add_unbroadcast(&txid);
            }
            if announce.wait {
                node.sync_with_validation_queue();
            }
        }
        Broadcast::Processed(Processed::Invalid(state)) => {
            return Err(handle_atmp_error(Some(&state)));
        }
        Broadcast::Processed(Processed::MempoolEntry(_)) => return Err(handle_atmp_error(None)),
        Broadcast::Processed(Processed::Unavailable(what)) => {
            return Err(BroadcastError::Rpc(RpcError::Runtime(what)));
        }
    }
    if announce.relay {
        node.relay_transaction(&txid);
    }
    Ok(())
}

// Core: v24.0.2 src/rpc/mempool.cpp:151-155, :793-797
fn parse_package_array(params: &UniValue) -> Result<&[UniValue], RpcError> {
    let raw_txs = get_array(param(params, 0))?;
    if raw_txs.is_empty() || raw_txs.len() > MAX_PACKAGE_COUNT {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("Array must contain between 1 and {MAX_PACKAGE_COUNT} transactions."),
        ));
    }
    Ok(raw_txs)
}

// Core: v24.0.2 src/rpc/mempool.cpp:159-168, :799-808
fn decode_raw_txs(raw_txs: &[UniValue]) -> Result<Vec<TxRef>, RpcError> {
    let mut txns = Vec::with_capacity(raw_txs.len());
    for rawtx in raw_txs {
        let hex = rawtx.get_str()?;
        let tx = decode_hex_tx(hex).ok_or_else(|| {
            RpcError::new(
                RPC_DESERIALIZATION_ERROR,
                format!("TX decode failed: {hex} Make sure the tx has at least one input."),
            )
        })?;
        txns.push(Arc::new(tx));
    }
    Ok(txns)
}

// Core: v24.0.2 src/rpc/mempool.cpp:216-224, :862-875
fn effective_fees_json(accepted: &AcceptedTx) -> Result<UniValue, RpcError> {
    let mut fees = UniValue::new_object();
    fees.push_kv_end("base", amount(accepted.base_fee.ok_or_else(bad_optional_access)?));
    fees.push_kv_end(
        "effective-feerate",
        amount(accepted.effective_feerate.ok_or_else(bad_optional_access)?),
    );
    let includes = accepted.effective_includes.as_ref().ok_or_else(bad_optional_access)?;
    fees.push_kv_end(
        "effective-includes",
        UniValue::Arr(includes.iter().map(|id| id.to_string().into()).collect()),
    );
    Ok(fees)
}

// Core: v24.0.2 src/rpc/mempool.cpp:96-238
fn testmempoolaccept(
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let raw_txs = parse_package_array(params)?;
    let max_fee_rate = match param(params, 1) {
        UniValue::Null => DEFAULT_MAX_RAW_TX_FEE_RATE,
        v => parse_fee_rate(v)?,
    };
    let txns = decode_raw_txs(raw_txs)?;
    if !node.has_mempool() {
        return Err(no_mempool());
    }
    let _coins = chain.chain_state().ok_or_else(no_chainman)?;
    let package_result = if txns.len() > 1 {
        node.process_new_package(txns.clone(), true)?
    } else {
        let mut tx_results = BTreeMap::new();
        tx_results.insert(txns[0].txid(), node.test_accept(&txns[0])?);
        PackageProcessed {
            outcome: PackageOutcome::Unset,
            reject_reason: String::new(),
            tx_results,
        }
    };
    let mut rpc_result = Vec::with_capacity(txns.len());
    let mut exit_early = false;
    for tx in &txns {
        let txid = tx.txid();
        let mut inner = UniValue::new_object();
        inner.push_kv_end("txid", txid.to_string().into());
        if package_result.outcome == PackageOutcome::Policy {
            inner.push_kv_end("package-error", package_result.reject_reason.as_str().into());
        }
        let tx_result = if exit_early {
            None
        } else {
            package_result.tx_results.get(&txid)
        };
        let Some(tx_result) = tx_result else {
            rpc_result.push(inner);
            continue;
        };
        match tx_result {
            Processed::Unavailable(what) => return Err(RpcError::Runtime(what.clone())),
            Processed::MempoolEntry(_) => {
                return Err(RpcError::new(
                    RPC_MISC_ERROR,
                    "Internal bug detected: tx_result.m_result_type != MempoolAcceptResult::ResultType::MEMPOOL_ENTRY",
                ));
            }
            Processed::Valid(accepted) => {
                let fee = accepted.base_fee.ok_or_else(bad_optional_access)?;
                let vsize = accepted.vsize.ok_or_else(bad_optional_access)?;
                let max_raw_tx_fee = get_fee(max_fee_rate, vsize as u32);
                if max_raw_tx_fee != 0 && fee > max_raw_tx_fee {
                    inner.push_kv_end("allowed", false.into());
                    inner.push_kv_end("reject-reason", "max-fee-exceeded".into());
                    exit_early = true;
                } else {
                    let fees = effective_fees_json(accepted)?;
                    inner.push_kv_end("allowed", true.into());
                    inner.push_kv_end("vsize", vsize.into());
                    inner.push_kv_end("fees", fees);
                }
            }
            Processed::Invalid(state) => {
                inner.push_kv_end("allowed", false.into());
                let reason = if state.result() == TxValidationResult::MissingInputs {
                    "missing-inputs"
                } else {
                    state.reject_reason()
                };
                inner.push_kv_end("reject-reason", reason.into());
            }
        }
        rpc_result.push(inner);
    }
    Ok(UniValue::Arr(rpc_result))
}

// Core: v24.0.2 src/rpc/mempool.cpp:749-883
fn submitpackage(
    control: &dyn NodeControl,
    chain: &dyn NodeChainState,
    node: &dyn TxBroadcast,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    if !control.is_mockable_chain() {
        return Err(RpcError::Runtime(
            "submitpackage is for regression testing (-regtest mode) only".into(),
        ));
    }
    let raw_txs = parse_package_array(params)?;
    let txns = decode_raw_txs(raw_txs)?;
    if !node.has_mempool() {
        return Err(no_mempool());
    }
    let _coins = chain.chain_state().ok_or_else(no_chainman)?;
    let package_result = node.process_new_package(txns.clone(), false)?;
    match package_result.outcome {
        PackageOutcome::Unset => {}
        PackageOutcome::Policy => {
            return Err(transaction_error(
                TransactionError::InvalidPackage,
                &package_result.reject_reason,
            ));
        }
        PackageOutcome::MempoolError => {
            return Err(transaction_error(
                TransactionError::MempoolError,
                &package_result.reject_reason,
            ));
        }
        PackageOutcome::Tx => {
            for tx in &txns {
                if let Some(Processed::Invalid(state)) = package_result.tx_results.get(&tx.txid()) {
                    return Err(transaction_error(
                        TransactionError::MempoolRejected,
                        &format!("{} failed: {}", tx.txid(), state.reject_reason()),
                    ));
                }
            }
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Internal bug detected: Unreachable code reached (non-fatal)",
            ));
        }
    }
    for tx in &txns {
        let num_submitted = 0usize;
        if let Err(err) = broadcast_transaction(chain, node, tx, 0, false, Announce::RPC) {
            return Err(match err {
                BroadcastError::Transaction(err, msg) => transaction_error(
                    err,
                    &format!(
                        "transaction broadcast failed: {msg} (all transactions were submitted, {num_submitted} transactions were broadcast successfully)"
                    ),
                ),
                BroadcastError::Rpc(err) => err,
            });
        }
    }
    let mut tx_result_map = UniValue::new_object();
    for tx in &txns {
        let txid = tx.txid();
        let tx_result = package_result.tx_results.get(&txid).ok_or_else(|| {
            RpcError::new(
                RPC_MISC_ERROR,
                "Internal bug detected: it != package_result.m_tx_results.end()",
            )
        })?;
        let mut inner = UniValue::new_object();
        let txid_hex = txid.to_string();
        inner.push_kv_end("txid", txid_hex.as_str().into());
        match tx_result {
            Processed::Valid(accepted) => {
                inner.push_kv_end("size", accepted.vsize.ok_or_else(bad_optional_access)?.into());
                inner.push_kv_end("fees", effective_fees_json(accepted)?);
            }
            Processed::MempoolEntry(accepted) => {
                inner.push_kv_end("size", accepted.vsize.ok_or_else(bad_optional_access)?.into());
                let mut fees = UniValue::new_object();
                fees.push_kv_end(
                    "base",
                    amount(accepted.base_fee.ok_or_else(bad_optional_access)?),
                );
                inner.push_kv_end("fees", fees);
            }
            Processed::Invalid(_) => {}
            Processed::Unavailable(what) => return Err(RpcError::Runtime(what.clone())),
        }
        tx_result_map.push_kv_end(txid_hex, inner);
    }
    let mut rpc_result = UniValue::new_object();
    rpc_result.push_kv_end("tx-results", tx_result_map);
    Ok(rpc_result)
}

// Core: v24.0.2 src/rpc/mining.cpp:499-528
fn prioritisetransaction(node: &dyn TxBroadcast, params: &UniValue) -> Result<UniValue, RpcError> {
    let txid: TxHash = parse_hash_v(param(params, 0), "txid")?;
    let fee_delta = get_int_i64(param(params, 1))?;
    if !node.prioritise(&txid, fee_delta) {
        return Err(no_mempool());
    }
    Ok(true.into())
}

/// One horizon's `estimateRawFee`: the feerate in duffs per kB (0 for none) and its
/// `EstimationResult`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RawFeeEstimate {
    pub fee_per_k: i64,
    pub decay: f64,
    pub scale: u32,
    pub pass: FeeBucket,
    pub fail: FeeBucket,
}

/// An `EstimatorBucket`: a feerate range and its counts.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FeeBucket {
    pub start: f64,
    pub end: f64,
    pub within_target: f64,
    pub total_confirmed: f64,
    pub in_mempool: f64,
    pub left_mempool: f64,
}

/// The horizons in Core's order (`ALL_FEE_ESTIMATE_HORIZONS`) and their names; a horizon is its
/// index here.
pub const FEE_ESTIMATE_HORIZONS: [&str; 3] = ["short", "medium", "long"];
const LONG_HALFLIFE: usize = 2;
const FEE_MODES: [&str; 3] = ["unset", "economical", "conservative"];

/// The node's fee estimator (`CBlockPolicyEstimator`), each read under its own lock alone.
pub trait FeeEstimatorView: Send + Sync {
    /// `HighestTargetTracked(horizon)`.
    fn highest_target_tracked(&self, horizon: usize) -> u32;
    /// `estimateSmartFee`: the feerate in duffs per kB (0 for none) and `returnedTarget`.
    fn estimate_smart_fee(&self, conf_target: u32, conservative: bool) -> (i64, i32);
    /// `estimateRawFee` at `threshold` for `horizon`.
    fn estimate_raw_fee(&self, conf_target: u32, threshold: f64, horizon: usize) -> RawFeeEstimate;
}

/// What the fee commands read from the node.
pub trait FeeEstimation: Send + Sync {
    /// The estimator, `None` when the node has none.
    fn fee_estimator(&self) -> Option<Arc<dyn FeeEstimatorView>>;
    /// The pool's `GetMinFee()` and `m_min_relay_feerate`, per kB, under the pool lock alone.
    fn fee_floors(&self) -> (i64, i64);
}

/// Registers `estimatesmartfee` and `estimaterawfee` on `server`.
// Core: rpc/fees.cpp:216-226 at v24.0.2
pub fn register_fee_commands(server: &RpcServer, fees: Arc<dyn FeeEstimation>) {
    let smart = Arc::clone(&fees);
    server.append_command(Command::new("estimatesmartfee", move |r| {
        estimatesmartfee(&*smart, &r.params)
    }));
    server
        .append_command(Command::new("estimaterawfee", move |r| estimaterawfee(&*fees, &r.params)));
}

// Core: rpc/server_util.cpp:100-111 at v24.0.2
fn ensure_fee_estimator(fees: &dyn FeeEstimation) -> Result<Arc<dyn FeeEstimatorView>, RpcError> {
    fees.fee_estimator().ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Fee estimation disabled"))
}

// Core: rpc/util.cpp:319-327 at v24.0.2
pub(crate) fn parse_confirm_target(value: &UniValue, max_target: u32) -> Result<u32, RpcError> {
    let target = get_int_i32(value)?;
    if target < 1 || target as u32 > max_target {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("Invalid conf_target, must be between 1 and {max_target}"),
        ));
    }
    Ok(target as u32)
}

/// `FeeModeFromString`: the mode's own spelling, or `InvalidEstimateModeErrorMessage`.
// Core: util/fees.cpp:40-66
pub(crate) fn fee_mode(mode: &str) -> Result<&'static str, RpcError> {
    FEE_MODES.iter().copied().find(|m| m.eq_ignore_ascii_case(mode)).ok_or_else(|| {
        RpcError::new(
            RPC_INVALID_PARAMETER,
            format!(
                "Invalid estimate_mode parameter, must be one of: \"{}\"",
                FEE_MODES.join("\", \"")
            ),
        )
    })
}

/// The estimate, raised to the pool's floors when there is one; the floors are read after the
/// estimator's lock is released.
// Core: rpc/fees.cpp:65-94 at v24.0.2
fn estimatesmartfee(fees: &dyn FeeEstimation, params: &UniValue) -> Result<UniValue, RpcError> {
    let estimator = ensure_fee_estimator(fees)?;
    let max_target = estimator.highest_target_tracked(LONG_HALFLIFE);
    let conf_target = parse_confirm_target(param(params, 0), max_target)?;
    let mode = param(params, 1);
    let conservative = if mode.is_null() {
        true
    } else {
        fee_mode(mode.get_str()?)? != "economical"
    };
    let (fee, returned_target) = estimator.estimate_smart_fee(conf_target, conservative);
    let mut result = UniValue::new_object();
    if fee != 0 {
        let (min_mempool, min_relay) = fees.fee_floors();
        result.push_kv_end("feerate", amount(fee.max(min_mempool).max(min_relay)));
    } else {
        let mut errors = UniValue::new_array();
        errors.push_back("Insufficient data or no feerate found".into());
        result.push_kv_end("errors", errors);
    }
    result.push_kv_end("blocks", returned_target.into());
    Ok(result)
}

/// Core's `UniValue::get_real`.
// Core: univalue/lib/univalue_get.cpp:72-79 at v24.0.2
fn get_real(v: &UniValue) -> Result<f64, RpcError> {
    if !v.is_num() {
        v.get_int64()?;
    }
    v.get_val_str()
        .parse::<f64>()
        .ok()
        .filter(|r| r.is_finite())
        .ok_or_else(|| RpcError::Runtime("JSON double out of range".into()))
}

/// `UniValue(double)`, whose `std::runtime_error` for a NaN or an infinity is a misc error.
fn real(v: f64) -> Result<UniValue, RpcError> {
    UniValue::from_f64(v).map_err(|e| RpcError::Runtime(e.0))
}

fn bucket_to_json(b: &FeeBucket) -> Result<UniValue, RpcError> {
    let hundredths = |v: f64| real((v * 100.0).round() / 100.0);
    let mut o = UniValue::new_object();
    o.push_kv_end("startrange", real(b.start.round())?);
    o.push_kv_end("endrange", real(b.end.round())?);
    o.push_kv_end("withintarget", hundredths(b.within_target)?);
    o.push_kv_end("totalconfirmed", hundredths(b.total_confirmed)?);
    o.push_kv_end("inmempool", hundredths(b.in_mempool)?);
    o.push_kv_end("leftmempool", hundredths(b.left_mempool)?);
    Ok(o)
}

// Core: rpc/fees.cpp:155-213 at v24.0.2
fn estimaterawfee(fees: &dyn FeeEstimation, params: &UniValue) -> Result<UniValue, RpcError> {
    let estimator = ensure_fee_estimator(fees)?;
    let max_target = estimator.highest_target_tracked(LONG_HALFLIFE);
    let conf_target = parse_confirm_target(param(params, 0), max_target)?;
    let threshold = match param(params, 1) {
        v if v.is_null() => 0.95,
        v => get_real(v)?,
    };
    if !(0.0..=1.0).contains(&threshold) {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid threshold"));
    }
    let mut result = UniValue::new_object();
    for (horizon, name) in FEE_ESTIMATE_HORIZONS.into_iter().enumerate() {
        if conf_target > estimator.highest_target_tracked(horizon) {
            continue;
        }
        let est = estimator.estimate_raw_fee(conf_target, threshold, horizon);
        let (pass, fail) = (bucket_to_json(&est.pass)?, bucket_to_json(&est.fail)?);
        let mut h = UniValue::new_object();
        if est.fee_per_k != 0 {
            h.push_kv_end("feerate", amount(est.fee_per_k));
        }
        h.push_kv_end("decay", real(est.decay)?);
        h.push_kv_end("scale", (est.scale as i32).into());
        if est.fee_per_k != 0 {
            h.push_kv_end("pass", pass);
            if est.fail.start != -1.0 {
                h.push_kv_end("fail", fail);
            }
        } else {
            h.push_kv_end("fail", fail);
            let mut errors = UniValue::new_array();
            errors.push_back("Insufficient data or no feerate found which meets threshold".into());
            h.push_kv_end("errors", errors);
        }
        result.push_kv_end(name, h);
    }
    Ok(result)
}

#[cfg(test)]
mod broadcast_tests;
#[cfg(test)]
mod fee_tests;
#[cfg(test)]
pub(crate) mod tests;
