//! The commands over the node's indexes (IX1 f): `rpc/rawtransaction.cpp`'s
//! `getrawtransaction`, which looks up a transaction in the mempool, the txindex or a given
//! block, and `getrawtransactionmulti`, its batch form, `rpc/node.cpp`'s `getindexinfo`, and
//! `rpc/blockchain.cpp`'s `getblockfilter`. With `-spentindex`, `TxToJSON` prints the spent
//! fields.

use std::sync::Arc;

use dash_consensus::coins::TxUndo;
use dash_consensus::{CoreSerialize as _, Tx};
use dash_evo::locks::{IsdLock, isdlock_bytes, islock_request_id};
use dash_primitives::{BlockHash, Transaction, TxHash};

use crate::UniValue;
use crate::blockchain::{
    Chainman, NodeChain, SpentSeams, ensure_chainman, get_hex, parse_hash_v, process_bls,
    tx_undo_at,
};
use crate::core_write::dmn::push_kv;
use crate::core_write::{TxJsonParams, push_lock_fields, tx_to_json_before_locks};
use crate::descriptor::hex;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RpcError,
};
use crate::rawtransaction::IsLockView;
use crate::request::{find_value, get_array, get_int_i32, get_obj, param, uint256_s};
use crate::server::{Command, NodeControl, RpcServer};

/// A transaction and its block, or no block for a mempool transaction.
pub type RetrievedTx = (Arc<Transaction>, Option<BlockHash>);

/// One index's `GetSummary()`.
// Core: v24.0.0 src/index/base.cpp:531-537 GetSummary
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexSummary {
    pub name: &'static str,
    pub synced: bool,
    /// The best block's height, 0 before any block.
    pub best_block_height: u32,
}

/// What the commands read of the node besides the chain: Core's `node.mempool`, `g_txindex`
/// and the running indexes. `dashd-node` implements it.
pub trait TxLookup: Send + Sync {
    /// `g_txindex->BlockUntilSyncedToCurrentChain()`, or `None` without a txindex
    /// (`-txindex=0`). It may wait for the index, so a caller holds no chain lock.
    fn txindex_ready(&self) -> Option<bool>;

    /// `GetTransaction`'s mempool and txindex steps: without `block` the mempool, then the
    /// txindex; with it only a txindex answer in that block. A read failure is a miss.
    fn get_transaction(&self, block: Option<&BlockHash>, txid: &TxHash) -> Option<RetrievedTx>;

    /// `GetTransaction`'s txindex step alone, with no mempool read (`g_txindex->FindTx`). A read
    /// failure is a miss.
    // Core: node/transaction.cpp:132-144
    fn find_tx(&self, _txid: &TxHash) -> Option<(Arc<Transaction>, BlockHash)> {
        None
    }

    /// [`Self::find_tx`], returning a txindex store error's text.
    fn try_find_tx(&self, txid: &TxHash) -> Result<Option<(Arc<Transaction>, BlockHash)>, String> {
        Ok(self.find_tx(txid))
    }

    /// [`Self::get_transaction`], returning a txindex store error's text.
    fn try_get_transaction(
        &self,
        block: Option<&BlockHash>,
        txid: &TxHash,
    ) -> Result<Option<RetrievedTx>, String> {
        Ok(self.get_transaction(block, txid))
    }

    /// Each running index's summary.
    fn summaries(&self) -> Vec<IndexSummary>;

    /// `getblockfilter`'s index read. `name` `None` is the basic filter. With no `block` the
    /// index is not waited on; with one, it is waited on and then the filter and the header are
    /// each looked up on their own. A missing block is a missed lookup.
    // Core: v24.0.2 src/rpc/blockchain.cpp:3067-3082 getblockfilter
    fn block_filter(&self, name: Option<&str>, block: Option<&BlockHash>) -> BlockFilterRead;

    /// [`Self::block_filter`], returning a filter store error's text.
    fn try_block_filter(
        &self,
        name: Option<&str>,
        block: Option<&BlockHash>,
    ) -> Result<BlockFilterRead, String> {
        Ok(self.block_filter(name, block))
    }

    /// `rest_filter_header`'s index read: the type and index, refused as
    /// [`TxLookup::block_filter`] refuses them (`Unknown` or `Disabled`), then one
    /// `BlockUntilSyncedToCurrentChain` and each block's `LookupFilterHeader` in order. No filter
    /// is read. A missing block is a miss.
    // Core: v24.0.3 src/rest.cpp:432-479 rest_filter_header
    fn filter_headers(
        &self,
        name: &str,
        blocks: &[BlockHash],
    ) -> Result<FilterHeaders, BlockFilterRead>;
}

/// What [`TxLookup::filter_headers`] answers: `BlockUntilSyncedToCurrentChain`, then each
/// block's header as stored, in internal order, or `None` for a miss.
pub type FilterHeaders = (bool, Vec<Option<[u8; 32]>>);

/// What [`TxLookup::block_filter`] answers.
// Core: v24.0.2 src/rpc/blockchain.cpp:3073-3082 getblockfilter
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockFilterRead {
    /// `BlockFilterTypeByName` failed.
    Unknown,
    /// `GetBlockFilterIndex` is null. `name` is the type name Core puts in the error.
    Disabled {
        /// The filter type's name.
        name: &'static str,
    },
    /// The index is on and was not asked for a block.
    Enabled,
    /// The index waited, then looked the block up. Each `None` is a miss of that lookup alone.
    Looked {
        /// `BlockUntilSyncedToCurrentChain`.
        ready: bool,
        /// `LookupFilter`: the encoded filter as stored.
        filter: Option<Vec<u8>>,
        /// `LookupFilterHeader`: the header as stored, in internal order.
        header: Option<[u8; 32]>,
    },
}

/// What `getrawtransaction` reads besides the chain.
pub struct IndexSeams {
    pub lookup: Arc<dyn TxLookup>,
    pub islocks: Arc<dyn IsLockView>,
    /// The genesis block's merkle root, its coinbase's txid.
    pub genesis_coinbase: TxHash,
    /// `TxToJSON`'s spent index and mempool reads.
    pub spent: SpentSeams,
}

/// Registers `getrawtransaction`, `getrawtransactionmulti`, `gettxchainlocks`, `getislocks`,
/// `getindexinfo` and `getblockfilter` on `server`.
// Core: v24.0.7 src/rpc/rawtransaction.cpp:613-777, :2029-2054, src/rpc/node.cpp:1178-1235, :1245
// Core: v24.0.2 src/rpc/blockchain.cpp:3007-3085 getblockfilter
pub fn register_index_commands(
    server: &RpcServer,
    chain: Arc<dyn NodeChain>,
    seams: IndexSeams,
    tx_json: TxJsonParams,
) {
    let lookup = Arc::clone(&seams.lookup);
    server.append_command(Command::new("getindexinfo", move |r| getindexinfo(&*lookup, &r.params)));
    let filters = Arc::clone(&seams.lookup);
    let filter_chain = Arc::clone(&chain);
    server.append_command(Command::new("getblockfilter", move |r| {
        getblockfilter(&*filter_chain, &*filters, &r.params)
    }));
    let islocks = Arc::clone(&seams.islocks);
    server.append_command(Command::new("getislocks", move |r| getislocks(&*islocks, &r.params)));
    let control = Arc::clone(server.control());
    let seams = Arc::new(seams);
    let tx_json = Arc::new(tx_json);
    let (multi_chain, multi_control, multi_seams, multi_json) =
        (Arc::clone(&chain), Arc::clone(&control), Arc::clone(&seams), Arc::clone(&tx_json));
    let (cl_chain, cl_seams) = (Arc::clone(&chain), Arc::clone(&seams));
    server.append_command(Command::new("getrawtransaction", move |r| {
        getrawtransaction(&*chain, &*control, &seams, &tx_json, &r.params)
    }));
    server.append_command(Command::new("gettxchainlocks", move |r| {
        gettxchainlocks(&*cl_chain, &cl_seams, &r.params)
    }));
    server.append_command(Command::new("getrawtransactionmulti", move |r| {
        getrawtransactionmulti(&*multi_chain, &*multi_control, &multi_seams, &multi_json, &r.params)
    }));
}

/// Core's `getblockfilter`: the block hash, then the filter type (default the basic filter).
/// An unknown type and a disabled index are refused before the chain is read. A known block is
/// then looked up in the index once it has caught up; a miss says why.
// Core: v24.0.2 src/rpc/blockchain.cpp:3007-3085 getblockfilter
fn getblockfilter(
    chain: &dyn NodeChain,
    lookup: &dyn TxLookup,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let hash: BlockHash = parse_hash_v(param(params, 0), "blockhash")?;
    let name = match param(params, 1) {
        UniValue::Null => None,
        v => Some(v.get_str()?),
    };
    if let Some(error) = filter_refused(lookup.block_filter(name, None)) {
        return Err(error);
    }
    let chainman = ensure_chainman(chain)?;
    let Some(status) = chainman.lookup_block_index(&hash) else {
        return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"));
    };
    let read = lookup.try_block_filter(name, Some(&hash)).map_err(store_err)?;
    let (ready, filter, header) = match read {
        BlockFilterRead::Looked {
            ready,
            filter,
            header,
        } => (ready, filter, header),
        other => {
            return Err(filter_refused(other)
                .unwrap_or_else(|| filter_missing(status.valid_scripts, false)));
        }
    };
    let (Some(filter), Some(header)) = (filter, header) else {
        return Err(filter_missing(status.valid_scripts, ready));
    };
    let mut result = UniValue::new_object();
    result.push_kv_end("filter", hex(&filter).into());
    result.push_kv_end("header", get_hex(&header).into());
    Ok(result)
}

/// The type and index errors, which Core throws before it reads the chain.
pub(crate) fn filter_refused(read: BlockFilterRead) -> Option<RpcError> {
    match read {
        BlockFilterRead::Unknown => {
            Some(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype"))
        }
        BlockFilterRead::Disabled {
            name,
        } => Some(RpcError::new(
            RPC_MISC_ERROR,
            format!("Index is not enabled for filtertype {name}"),
        )),
        BlockFilterRead::Enabled
        | BlockFilterRead::Looked {
            ..
        } => None,
    }
}

/// A missed filter or header: which of Core's three suffixes, and its code.
// Core: v24.0.2 src/rpc/blockchain.cpp:3076-3082
fn filter_missing(connected: bool, ready: bool) -> RpcError {
    let (code, detail) = if !connected {
        (RPC_INVALID_ADDRESS_OR_KEY, " Block was not connected to active chain.")
    } else if !ready {
        (RPC_MISC_ERROR, " Block filters are still in the process of being indexed.")
    } else {
        (RPC_INTERNAL_ERROR, " This error is unexpected and indicates index corruption.")
    };
    RpcError::new(code, format!("Filter not found.{detail}"))
}

pub(crate) fn store_err(text: String) -> RpcError {
    RpcError::new(RPC_MISC_ERROR, text)
}

/// `GetTransaction(block_index, mempool, txid)`: the seam's mempool and txindex steps, then the
/// given block's own transactions.
// Core: v24.0.0 src/node/transaction.cpp:126-156 GetTransaction
fn get_transaction(
    lookup: &dyn TxLookup,
    chainman: &dyn Chainman,
    block: Option<&BlockHash>,
    txid: &TxHash,
) -> Result<Option<(Tx, Option<BlockHash>)>, RpcError> {
    let found = lookup.try_get_transaction(block, txid).map_err(store_err)?;
    Ok(found.map(|(tx, hash)| (Tx::new((*tx).clone()), hash)).or_else(|| {
        let (_, data) = chainman.read_block(block?).ok()?;
        let tx = data.txs().iter().find(|tx| tx.txid() == *txid)?;
        Some((Tx::new(tx.to_mutable()), block.copied()))
    }))
}

const GENESIS_COINBASE_ERR: &str =
    "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved";

/// Core's `getrawtransaction`: the txid (not the genesis coinbase), the verbosity as a bool or a
/// number, and an optional block to look in; then `GetTransaction`, and on a miss the error its
/// lookup explains. The txindex's readiness is read before the lookup, without a block, and
/// answers only a miss. Verbosity 0 or less is the hex; 1 `TxToJSON`; 2 or more also each
/// input's `prevout` and the `fee`, from the block's undo data, for a non-coinbase transaction
/// of an indexed block. The spent map is collected after the undo data's range check, as
/// `TxToJSON` collects it, and outside any chain query turn; the block's chain facts are read
/// again after it, since its sync wait can outlast a reorganisation or a chainlock.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:338-509 getrawtransaction
fn getrawtransaction(
    chain: &dyn NodeChain,
    control: &dyn NodeControl,
    seams: &IndexSeams,
    p: &TxJsonParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let chainman = ensure_chainman(chain)?;
    let txid: TxHash = parse_hash_v(param(params, 0), "parameter 1")?;
    // Core: v24.0.0 src/rpc/rawtransaction.cpp:416-419
    if txid == seams.genesis_coinbase {
        return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, GENESIS_COINBASE_ERR));
    }
    let verbosity = match param(params, 1) {
        UniValue::Null => 0,
        v if v.is_bool() => i32::from(v.get_bool()?),
        v => get_int_i32(v)?,
    };
    // Core: v24.0.0 src/rpc/rawtransaction.cpp:431-439
    let block = match param(params, 2) {
        UniValue::Null => None,
        v => {
            let hash: BlockHash = parse_hash_v(v, "parameter 3")?;
            if chainman.lookup_block_index(&hash).is_none() {
                return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block hash not found"));
            }
            Some(hash)
        }
    };
    // Core: v24.0.0 src/rpc/rawtransaction.cpp:441-444
    let txindex_ready = if block.is_none() {
        seams.lookup.txindex_ready()
    } else {
        None
    };
    let Some((tx, hash_block)) =
        get_transaction(&*seams.lookup, &*chainman, block.as_ref(), &txid)?
    else {
        return Err(not_found(&*chainman, block.as_ref(), txindex_ready));
    };
    if verbosity <= 0 {
        return Ok(hex(&tx.raw().core_serialize()).into());
    }
    // The block the lookup found, if indexed: a given block is the one it was found in.
    let facts = hash_block.as_ref().and_then(|hash| chainman.header_facts(hash));
    let mut result = UniValue::new_object();
    if block.is_some() {
        let active = facts.as_ref().is_some_and(|f| f.confirmations >= 0);
        result.push_kv_end("in_active_chain", active.into());
    }
    let block_undo = if verbosity >= 2 && facts.is_some() && !tx.is_coinbase() {
        hash_block.as_ref().and_then(|hash| block_undo(&*chainman, hash))
    } else {
        None
    };
    let undo = match &block_undo {
        Some((undo, block)) => tx_undo(&tx, block, undo)?,
        None => None,
    };
    // Core: v24.0.2 src/rpc/rawtransaction.cpp:84-135, :489-506
    let spent = seams.spent.tx_spent_info(&tx)?;
    // Core: v24.0.2 src/rpc/rawtransaction.cpp:137-161
    let facts = hash_block.as_ref().and_then(|hash| chainman.header_facts(hash));
    let (mut json, chainlock) = tx_to_json_before_locks(
        &tx,
        hash_block.as_ref(),
        facts.as_ref(),
        undo,
        spent.as_ref(),
        p,
        process_bls(chain),
    )
    .map_err(|e| e.into_rpc_error(control))?;
    // Core: v24.0.2 src/rpc/rawtransaction.cpp:163
    let locked = seams.islocks.is_locked(&tx.txid())?;
    push_lock_fields(&mut json, locked, chainlock);
    if let UniValue::Obj(fields) = json {
        for (key, value) in fields {
            result.push_kv_end(key, value);
        }
    }
    Ok(result)
}

/// Core's `gettxchainlocks`: at most 100 txids; waits for the txindex if enabled, then for each
/// txid (not the genesis coinbase) answers its active-chain `height`, `chainlock`, and `mempool`
/// status (`{-1, false, false}` on a miss, `{-1, false, true}` for the mempool or an off-chain
/// or unindexed txindex hit).
// Core: v24.0.7 src/rpc/rawtransaction.cpp:695-777 gettxchainlocks
fn gettxchainlocks(
    chain: &dyn NodeChain,
    seams: &IndexSeams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let chainman = ensure_chainman(chain)?;
    let txids = get_array(param(params, 0))?;
    if txids.len() > 100 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Up to 100 txids only"));
    }
    let _ = seams.lookup.txindex_ready();
    let mut result = UniValue::new_array();
    for entry in txids {
        let txid: TxHash = parse_hash_v(entry, "txid")?;
        if txid == seams.genesis_coinbase {
            return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, GENESIS_COINBASE_ERR));
        }
        let (height, chainlock, mempool) =
            match seams.lookup.try_get_transaction(None, &txid).map_err(store_err)? {
                None => (-1, false, false),
                Some((_, hash_block)) => {
                    let (height, chainlock) = match hash_block
                        .as_ref()
                        .and_then(|hash| chainman.header_facts(hash))
                        .filter(|facts| facts.confirmations >= 0)
                    {
                        Some(facts) => (i64::from(facts.height), facts.chainlock),
                        None => (-1, false),
                    };
                    (height, chainlock, height == -1)
                }
            };
        let mut item = UniValue::new_object();
        item.push_kv_end("height", height.into());
        item.push_kv_end("chainlock", chainlock.into());
        item.push_kv_end("mempool", mempool.into());
        result.push_back(item);
    }
    Ok(result)
}

/// Core's `getrawtransactionmulti`: an object of block hashes, each read as `uint256S` reads
/// it, to arrays of txids, and the verbosity as `getrawtransaction` reads it. At most 100 keys.
/// A null hash looks in the mempool and then the txindex; an unknown block answers "None" for
/// each of its txid strings, uncounted and unparsed; a known one counts its txids towards 100 in
/// all and looks in that block. Each answer is the hex at verbosity 0 or less, else the
/// verbosity-1 `TxToJSON`, or "None" for a miss, under the txid string as given; a repeated
/// txid keeps its first place and takes its last answer.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:511-611 getrawtransactionmulti
fn getrawtransactionmulti(
    chain: &dyn NodeChain,
    control: &dyn NodeControl,
    seams: &IndexSeams,
    p: &TxJsonParams,
    params: &UniValue,
) -> Result<UniValue, RpcError> {
    let transactions = get_obj(param(params, 0))?;
    let verbosity = match param(params, 1) {
        UniValue::Null => 0,
        v if v.is_bool() => i32::from(v.get_bool()?),
        v => get_int_i32(v)?,
    };
    let chainman = ensure_chainman(chain)?;
    if transactions.len() > 100 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Up to 100 blocks and txids only"));
    }
    let mut count = 0;
    let mut result = UniValue::new_object();
    for (blockhash_str, _) in transactions {
        let blockhash = BlockHash::from(uint256_s(blockhash_str));
        let txids = get_array(find_value(transactions, blockhash_str))?;
        let block = (blockhash != BlockHash::from([0; 32])).then_some(blockhash);
        if let Some(hash) = &block
            && chainman.lookup_block_index(hash).is_none()
        {
            for txid in txids {
                push_kv(&mut result, txid.get_str()?, "None".into());
            }
            continue;
        }
        count += txids.len();
        if count > 100 {
            return Err(RpcError::new(RPC_INVALID_PARAMETER, "Up to 100 txids in total"));
        }
        for txid_v in txids {
            let txid_str = txid_v.get_str()?;
            let txid: TxHash = parse_hash_v(txid_v, "transaction id")?;
            let found = get_transaction(&*seams.lookup, &*chainman, block.as_ref(), &txid)?;
            let value = match found {
                None => "None".into(),
                Some((tx, hash_block)) if verbosity > 0 => {
                    let spent = seams.spent.tx_spent_info(&tx)?;
                    let facts = hash_block.as_ref().and_then(|hash| chainman.header_facts(hash));
                    let (mut json, chainlock) = tx_to_json_before_locks(
                        &tx,
                        hash_block.as_ref(),
                        facts.as_ref(),
                        None,
                        spent.as_ref(),
                        p,
                        process_bls(chain),
                    )
                    .map_err(|e| e.into_rpc_error(control))?;
                    push_lock_fields(&mut json, seams.islocks.is_locked(&tx.txid())?, chainlock);
                    json
                }
                Some((tx, _)) => hex(&tx.raw().core_serialize()).into(),
            };
            push_kv(&mut result, txid_str, value);
        }
    }
    Ok(result)
}

/// The miss's error: for a given block "Block not available" without its data, else Core's
/// message for where the lookup looked.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:448-466
fn not_found(
    chainman: &dyn Chainman,
    block: Option<&BlockHash>,
    txindex_ready: Option<bool>,
) -> RpcError {
    let message = match (block, txindex_ready) {
        (Some(block), _) => {
            if !chainman.lookup_block_index(block).is_some_and(|s| s.have_data) {
                return RpcError::new(RPC_MISC_ERROR, "Block not available");
            }
            "No such transaction found in the provided block"
        }
        (None, None) => {
            "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries"
        }
        (None, Some(false)) => {
            "No such mempool transaction. Blockchain transactions are still in the process of being indexed"
        }
        (None, Some(true)) => "No such mempool or blockchain transaction",
    };
    RpcError::new(
        RPC_INVALID_ADDRESS_OR_KEY,
        format!("{message}. Use gettransaction for wallet transactions."),
    )
}

/// The block's undo data and the block, as Core reads them for verbosity 2: neither pruned,
/// both read; `None` otherwise.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:489-496
fn block_undo(
    chainman: &dyn Chainman,
    hash: &BlockHash,
) -> Option<(dash_consensus::coins::BlockUndo, Arc<dash_consensus::Block>)> {
    let undo = chainman.read_undo(hash).ok()?;
    let (_, block) = chainman.read_block(hash).ok()?;
    Some((undo, block))
}

/// `tx`'s entry of the block's undo data, none if the block does not hold `tx`, by
/// [`tx_undo_at`]'s rule.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:498-505
fn tx_undo<'a>(
    tx: &Tx,
    block: &dash_consensus::Block,
    undo: &'a dash_consensus::coins::BlockUndo,
) -> Result<Option<&'a TxUndo>, RpcError> {
    let Some(i) = block.txs().iter().position(|t| t.txid() == tx.txid()) else {
        return Ok(None);
    };
    // The undo data has no entry for the coinbase: Core's `at(i - 1)`.
    tx_undo_at(undo, i.wrapping_sub(1), tx.raw().inputs().len()).map(Some)
}

/// Core's order of `getindexinfo`'s indexes: the txindex, coinstats, the filter indexes (any
/// other name), then the address, timestamp and spent indexes.
// Core: v24.0.0 src/rpc/node.cpp:1205-1227
fn core_rank(name: &str) -> u8 {
    match name {
        "txindex" => 0,
        "coinstatsindex" => 1,
        "addressindex" => 3,
        "timestampindex" => 4,
        "spentindex" => 5,
        _ => 2,
    }
}

/// Core's `getindexinfo`: each running index's `synced` and `best_block_height`, or only the
/// one named `index_name`; an empty object when none matches.
// Core: v24.0.0 src/rpc/node.cpp:1166-1232 SummaryToJSON, getindexinfo
fn getindexinfo(lookup: &dyn TxLookup, params: &UniValue) -> Result<UniValue, RpcError> {
    let name = match param(params, 0) {
        UniValue::Null => "",
        v => v.get_str()?,
    };
    let mut summaries = lookup.summaries();
    summaries.sort_by_key(|s| core_rank(s.name));
    let mut result = UniValue::new_object();
    for s in summaries.into_iter().filter(|s| name.is_empty() || name == s.name) {
        let mut entry = UniValue::new_object();
        entry.push_kv_end("synced", s.synced.into());
        entry.push_kv_end("best_block_height", i64::from(s.best_block_height).into());
        result.push_kv_end(s.name, entry);
    }
    Ok(result)
}

/// Core's `getislocks` entry for `lock`. A stored lock's signature verified before the store took
/// it, so its stored bytes are what Core prints for `signature` and inside `hex`.
// Core: v24.0.6 src/rpc/rawtransaction.cpp:666-683
fn islock_to_univ(lock: &IsdLock) -> UniValue {
    let mut obj = UniValue::new_object();
    obj.push_kv_end("txid", lock.txid().to_string().into());
    let mut inputs = UniValue::new_array();
    for out in lock.inputs() {
        let mut outpoint = UniValue::new_object();
        outpoint.push_kv_end("txid", out.txid().to_string().into());
        outpoint.push_kv_end("vout", i64::from(out.index()).into());
        inputs.push_back(outpoint);
    }
    obj.push_kv_end("inputs", inputs);
    obj.push_kv_end("id", get_hex(&islock_request_id(lock.inputs())).into());
    obj.push_kv_end("cycleHash", lock.cycle_hash().to_string().into());
    obj.push_kv_end("signature", hex(lock.sig().as_ref()).into());
    obj.push_kv_end("hex", hex(&isdlock_bytes(lock)).into());
    obj
}

/// Core's `getislocks`: at most 100 txids; the InstantSend manager must be attached; then each
/// txid is parsed and looked up in order, answering the lock's six fields or `"None"`.
// Core: v24.0.6 src/rpc/rawtransaction.cpp:613-693
// Core: v24.0.6 src/rpc/server_util.cpp:126-132
fn getislocks(islocks: &dyn IsLockView, params: &UniValue) -> Result<UniValue, RpcError> {
    let txids = get_array(param(params, 0))?;
    if txids.len() > 100 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Up to 100 txids only"));
    }
    if !islocks.has_manager() {
        return Err(RpcError::new(RPC_INTERNAL_ERROR, "Node InstantSend manager not found"));
    }
    let mut result = UniValue::new_array();
    for entry in txids {
        let txid: TxHash = parse_hash_v(entry, "txid")?;
        let item = match islocks.lock_by_txid(&txid)? {
            Some(lock) => islock_to_univ(&lock),
            None => "None".into(),
        };
        result.push_back(item);
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
