//! Unit checks of `getrawtransaction` and `getindexinfo` over fakes; the DIFF against dashd is
//! in rdashd/tests/rpc_diff.rs.

use std::sync::{Arc, Mutex};

use dash_consensus::coins::BlockUndo;
use dash_consensus::script::AddressType;
use dash_evo::locks::{IsdLock, islock_request_id};
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{BlockHash, OutPoint, Transaction, TxHash, TxType};
use dash_types::codec::BaseCodec as _;

use super::{BlockFilterRead, FilterHeaders, IndexSeams, IndexSummary, RetrievedTx, TxLookup};
use crate::UniValue;
use crate::blockchain::tests::{
    HASH_7, Live, at, block_with, call_method, facts, hash, index_server, keys, method_err, reply,
    spend_hex, spend_undo,
};
use crate::blockchain::{
    SPENT_THROWN, SpentSeams, failing_spent, spent_info, spent_on_sync, spent_rows,
};
use crate::core_write::SpentInfo;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_TYPE_ERROR,
};
use crate::rawtransaction::{IsLockView, IsReadFailed};
use crate::server::RpcServer;

/// The mempool, the txindex (absent with `ready` `None`) and the running indexes, recording
/// each call.
#[derive(Default)]
struct Fake {
    ready: Option<bool>,
    mempool: Vec<Arc<Transaction>>,
    indexed: Vec<(Arc<Transaction>, BlockHash)>,
    summaries: Vec<IndexSummary>,
    locked: Vec<TxHash>,
    /// Locks answered by `lock_by_txid`.
    islocks: Vec<IsdLock>,
    /// `has_manager` answers `false` when set.
    no_manager: bool,
    /// `IsLocked` and `lock_by_txid`'s store read throws.
    lock_fails: bool,
    /// `try_get_transaction` returns `Err(THROWN)`.
    tx_fails: bool,
    /// `try_block_filter` returns `Err(THROWN)` for a block lookup.
    filter_fails: bool,
    /// The basic filter index is running.
    filters: bool,
    /// `BlockUntilSyncedToCurrentChain` for a block lookup.
    filter_ready: bool,
    /// The one block the index holds: its hash, encoded filter and header bytes, either of which
    /// can fail to read.
    filter_row: Option<FilterRow>,
    calls: Mutex<Vec<String>>,
}

type FilterRow = (BlockHash, Option<Vec<u8>>, Option<[u8; 32]>);

fn txid_of(tx: &Transaction) -> TxHash {
    dash_consensus::Tx::new(tx.clone()).txid()
}

impl TxLookup for Fake {
    fn txindex_ready(&self) -> Option<bool> {
        self.calls.lock().unwrap().push("ready".into());
        self.ready
    }

    fn get_transaction(&self, block: Option<&BlockHash>, txid: &TxHash) -> Option<RetrievedTx> {
        let at = block.map_or("none".into(), ToString::to_string);
        self.calls.lock().unwrap().push(format!("lookup {at}"));
        if block.is_none()
            && let Some(tx) = self.mempool.iter().find(|tx| txid_of(tx) == *txid)
        {
            return Some((Arc::clone(tx), None));
        }
        self.ready?;
        let (tx, hash) = self.indexed.iter().find(|(tx, _)| txid_of(tx) == *txid)?;
        block.is_none_or(|b| b == hash).then(|| (Arc::clone(tx), Some(*hash)))
    }

    fn try_get_transaction(
        &self,
        block: Option<&BlockHash>,
        txid: &TxHash,
    ) -> Result<Option<RetrievedTx>, String> {
        if self.tx_fails {
            return Err(THROWN.into());
        }
        Ok(self.get_transaction(block, txid))
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        self.summaries.clone()
    }

    fn block_filter(&self, name: Option<&str>, block: Option<&BlockHash>) -> BlockFilterRead {
        let label = name.unwrap_or("default");
        let at = block.map_or_else(|| "none".to_owned(), ToString::to_string);
        self.calls.lock().unwrap().push(format!("filter {label} {at}"));
        if name.is_some_and(|n| n != "basic") {
            return BlockFilterRead::Unknown;
        }
        if !self.filters {
            return BlockFilterRead::Disabled {
                name: "basic",
            };
        }
        let Some(hash) = block else {
            return BlockFilterRead::Enabled;
        };
        let row = self.filter_row.as_ref().filter(|(h, _, _)| h == hash);
        BlockFilterRead::Looked {
            ready: self.filter_ready,
            filter: row.and_then(|(_, filter, _)| filter.clone()),
            header: row.and_then(|(_, _, header)| *header),
        }
    }

    fn try_block_filter(
        &self,
        name: Option<&str>,
        block: Option<&BlockHash>,
    ) -> Result<BlockFilterRead, String> {
        if self.filter_fails && block.is_some() {
            return Err(THROWN.into());
        }
        Ok(self.block_filter(name, block))
    }

    fn filter_headers(&self, _: &str, _: &[BlockHash]) -> Result<FilterHeaders, BlockFilterRead> {
        unreachable!("no REST here")
    }
}

impl IsLockView for Fake {
    fn is_locked(&self, txid: &TxHash) -> Result<bool, IsReadFailed> {
        if self.lock_fails {
            return Err(IsReadFailed(THROWN.into()));
        }
        Ok(self.locked.contains(txid))
    }
    fn lock_count(&self) -> usize {
        self.locked.len()
    }
    fn has_manager(&self) -> bool {
        !self.no_manager
    }
    fn lock_by_txid(&self, txid: &TxHash) -> Result<Option<IsdLock>, IsReadFailed> {
        self.calls.lock().unwrap().push(format!("islock {txid}"));
        if self.lock_fails {
            return Err(IsReadFailed(THROWN.into()));
        }
        Ok(self.islocks.iter().find(|l| l.txid() == *txid).cloned())
    }
}

const GENESIS_COINBASE: [u8; 32] = [9; 32];

fn server(fake: Fake) -> (Arc<RpcServer>, Arc<Mutex<Live>>, Arc<Fake>) {
    server_over(fake, crate::blockchain::no_spent())
}

/// [`server`] over `spent`.
fn server_over(fake: Fake, spent: SpentSeams) -> (Arc<RpcServer>, Arc<Mutex<Live>>, Arc<Fake>) {
    let fake = Arc::new(fake);
    let (server, live) = index_server(IndexSeams {
        lookup: Arc::clone(&fake) as _,
        islocks: Arc::clone(&fake) as _,
        genesis_coinbase: TxHash::from(GENESIS_COINBASE),
        spent,
    });
    (server, live, fake)
}

fn spend() -> Arc<Transaction> {
    let block = block_with(&[spend_hex()]);
    Arc::new(block.txs()[1].to_mutable())
}

fn coinbase() -> Arc<Transaction> {
    let block = block_with(&[spend_hex()]);
    Arc::new(block.txs()[0].to_mutable())
}

fn shown(tx: &Transaction) -> String {
    txid_of(tx).to_string()
}

fn hex_of(tx: &Transaction) -> String {
    crate::descriptor::hex(&dash_consensus::CoreSerialize::core_serialize(tx))
}

fn get(server: &RpcServer, params: &str) -> UniValue {
    call_method(server, "getrawtransaction", params).unwrap()
}

fn err(server: &RpcServer, params: &str) -> (i32, String) {
    method_err(server, "getrawtransaction", params)
}

fn miss(message: &str) -> (i32, String) {
    reply(
        RPC_INVALID_ADDRESS_OR_KEY,
        &format!("{message}. Use gettransaction for wallet transactions."),
    )
}

/// A chain whose block 1 holds the spend, with its undo data.
fn with_block(live: &Arc<Mutex<Live>>) {
    let mut live = live.lock().unwrap();
    live.indexed = true;
    live.have_data = true;
    live.facts = Some(facts(1));
    live.block = Some(Ok((facts(1), block_with(&[spend_hex()]))));
    live.undo = Some(spend_undo(7));
}

/// A txindex hit: the hex at verbosity 0, `false` or below; `TxToJSON` at 1 or `true`, with the
/// block's fields and no undo read; at 2 or more also the `fee` and each `prevout`.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:420-429, :467-507
#[test]
fn an_indexed_transaction_in_each_verbosity() {
    let tx = spend();
    let (server, live, _) = server(Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1))],
        ..Fake::default()
    });
    with_block(&live);
    let id = shown(&tx);
    for v in ["", ",0", ",false", ",-1"] {
        assert_eq!(get(&server, &format!(r#"["{id}"{v}]"#)), UniValue::from(hex_of(&tx)), "{v}");
    }
    for v in [",1", ",true"] {
        live.lock().unwrap().calls.clear();
        let json = get(&server, &format!(r#"["{id}"{v}]"#));
        assert_eq!(
            keys(&json),
            [
                "txid",
                "version",
                "type",
                "size",
                "locktime",
                "vin",
                "vout",
                "hex",
                "blockhash",
                "height",
                "confirmations",
                "time",
                "blocktime",
                "instantlock",
                "instantlock_internal",
                "chainlock"
            ],
            "{v}"
        );
        assert_eq!(at(&json, "blockhash"), UniValue::from(hash(1).to_string()));
        assert_eq!(at(&json, "hex"), UniValue::from(hex_of(&tx)));
        assert_eq!(at(&json, "height").write(), "1");
        assert_eq!(at(&json, "confirmations").write(), "1");
        assert_eq!(at(&json, "time").write(), "1296688602");
        let header = format!("header {}", hash(1));
        assert_eq!(live.lock().unwrap().calls, [header.clone(), header], "{v}");
    }
    for v in [",2", ",3"] {
        live.lock().unwrap().calls.clear();
        let json = get(&server, &format!(r#"["{id}"{v}]"#));
        assert_eq!(at(&json, "fee").write(), "0.00010000", "{v}");
        assert_eq!(at(&json, "vin.0.prevout.height").write(), "7", "{v}");
        assert_eq!(keys(&at(&json, "vin.0")), ["txid", "vout", "scriptSig", "prevout", "sequence"]);
        let h = hash(1);
        assert_eq!(
            live.lock().unwrap().calls,
            [
                format!("header {h}"),
                format!("undo {h}"),
                format!("block {h}"),
                format!("header {h}")
            ],
            "{v}"
        );
    }
    // A ChainLock on the block locks it.
    live.lock().unwrap().facts.as_mut().unwrap().chainlock = true;
    let json = get(&server, &format!(r#"["{id}",1]"#));
    assert_eq!(at(&json, "instantlock"), true.into());
    assert_eq!(at(&json, "instantlock_internal"), false.into());
    assert_eq!(at(&json, "chainlock"), true.into());
}

/// Verbosity 2 prints no `prevout` or `fee` for a coinbase, a block without undo data or one
/// whose block is not read; short undo data is `vtxundo.at`'s out-of-range error.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:485-507
#[test]
fn verbosity_2_reads_undo_data_only_where_core_does() {
    let (tx, cb) = (spend(), coinbase());
    let (server, live, _) = server(Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1)), (Arc::clone(&cb), hash(1))],
        ..Fake::default()
    });
    with_block(&live);
    let json = get(&server, &format!(r#"["{}",2]"#, shown(&cb)));
    assert!(at(&json, "fee").is_null() && at(&json, "vin.0.prevout").is_null());
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("undo")), "no undo read");
    let id = shown(&tx);
    live.lock().unwrap().undo_pruned = true;
    let json = get(&server, &format!(r#"["{id}",2]"#));
    assert!(at(&json, "fee").is_null(), "pruned");
    live.lock().unwrap().undo_pruned = false;
    live.lock().unwrap().block = Some(Err(crate::blockchain::BlockReadError::NotOnDisk));
    let json = get(&server, &format!(r#"["{id}",2]"#));
    assert!(at(&json, "fee").is_null(), "block not read");
    live.lock().unwrap().block = Some(Ok((facts(1), block_with(&[]))));
    let json = get(&server, &format!(r#"["{id}",2]"#));
    assert!(at(&json, "fee").is_null(), "not in the block read");
    live.lock().unwrap().block = Some(Ok((facts(1), block_with(&[spend_hex()]))));
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![],
    });
    let out_of_range = "vector::_M_range_check: __n (which is 0) >= this->size() (which is 0)";
    assert_eq!(err(&server, &format!(r#"["{id}",2]"#)), reply(RPC_MISC_ERROR, out_of_range));
    // An entry short of a coin per input fails the same way (D41).
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![dash_consensus::coins::TxUndo {
            coins: vec![],
        }],
    });
    assert_eq!(err(&server, &format!(r#"["{id}",2]"#)), reply(RPC_MISC_ERROR, out_of_range));
    // An unindexed block has no undo read at all.
    live.lock().unwrap().facts = None;
    let json = get(&server, &format!(r#"["{id}",2]"#));
    assert_eq!(at(&json, "blockhash"), UniValue::from(hash(1).to_string()));
    assert!(at(&json, "height").is_null() && at(&json, "fee").is_null());
}

/// A mempool transaction has no block fields, and its lock is InstantSend's alone.
// Core: v24.0.0 src/node/transaction.cpp:128-131, src/rpc/rawtransaction.cpp:149-166
#[test]
fn a_mempool_transaction_has_no_block_and_its_own_lock() {
    let tx = spend();
    let (server, live, _) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx)],
        indexed: vec![(Arc::clone(&tx), hash(1))],
        locked: vec![txid_of(&tx)],
        ..Fake::default()
    });
    with_block(&live);
    for v in ["1", "2"] {
        let json = get(&server, &format!(r#"["{}",{v}]"#, shown(&tx)));
        let k = keys(&json);
        assert_eq!(&k[k.len() - 4..], ["hex", "instantlock", "instantlock_internal", "chainlock"]);
        assert!(at(&json, "blockhash").is_null() && at(&json, "fee").is_null(), "{v}");
        assert_eq!(at(&json, "instantlock"), true.into());
        assert_eq!(at(&json, "instantlock_internal"), true.into());
        assert_eq!(at(&json, "chainlock"), false.into());
    }
    assert!(live.lock().unwrap().calls.is_empty(), "no block is read");
}

const THROWN: &str = "Fatal LevelDB error: Corruption: bad block";

/// A failed `IsLocked` read leaves a verbose `getrawtransaction` as Core's dispatcher leaves a
/// `dbwrapper_error`; the hex alone reads no lock.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:163, :466-467, src/rpc/server.cpp:540-541
#[test]
fn a_failed_lock_read_is_a_misc_error_where_the_json_reads_it() {
    let tx = spend();
    let (server, live, _) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx)],
        lock_fails: true,
        ..Fake::default()
    });
    with_block(&live);
    for v in ["1", "2"] {
        let params = format!(r#"["{}",{v}]"#, shown(&tx));
        assert_eq!(err(&server, &params), reply(RPC_MISC_ERROR, THROWN), "{v}");
    }
    assert_eq!(get(&server, &format!(r#"["{}",0]"#, shown(&tx))), hex_of(&tx).into());
}

/// The txindex's readiness is read before the lookup and answers only a miss: a hit while it
/// syncs is served, a miss names why the lookup could not find it.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:441-466
#[test]
fn a_miss_names_where_the_lookup_looked() {
    let tx = spend();
    let other = format!(r#"["{HASH_7}"]"#);
    for (ready, want) in [
        (
            None,
            "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries",
        ),
        (
            Some(false),
            "No such mempool transaction. Blockchain transactions are still in the process of being indexed",
        ),
        (Some(true), "No such mempool or blockchain transaction"),
    ] {
        let (server, _, fake) = server(Fake {
            ready,
            indexed: vec![(Arc::clone(&tx), hash(1))],
            ..Fake::default()
        });
        assert_eq!(err(&server, &other), miss(want), "{ready:?}");
        assert_eq!(*fake.calls.lock().unwrap(), ["ready", "lookup none"], "{ready:?}");
        if ready.is_some() {
            let found = get(&server, &format!(r#"["{}"]"#, shown(&tx)));
            assert_eq!(found, UniValue::from(hex_of(&tx)), "a hit is served: {ready:?}");
        }
    }
}

/// With a block hash: "Block hash not found" for an unknown block, the block's own transaction
/// read when the txindex finds none in it, `in_active_chain` first, and its misses; no mempool
/// lookup and no readiness read.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:431-439, :449-455, :472-475;
// src/node/transaction.cpp:132-156
#[test]
fn a_given_block_is_looked_in() {
    let tx = spend();
    let (server, live, fake) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx)],
        indexed: vec![(Arc::clone(&tx), hash(2))],
        ..Fake::default()
    });
    let id = shown(&tx);
    let in_block = |v: &str| format!(r#"["{id}",{v},"{}"]"#, hash(1));
    assert_eq!(
        err(&server, &in_block("1")),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Block hash not found")
    );
    with_block(&live);
    live.lock().unwrap().calls.clear();
    let json = get(&server, &in_block("1"));
    assert_eq!(keys(&json)[0], "in_active_chain");
    assert_eq!(at(&json, "in_active_chain"), true.into());
    assert_eq!(at(&json, "blockhash"), UniValue::from(hash(1).to_string()));
    let h = hash(1);
    assert_eq!(
        live.lock().unwrap().calls,
        [format!("lookup {h}"), format!("block {h}"), format!("header {h}"), format!("header {h}")]
    );
    assert_eq!(*fake.calls.lock().unwrap(), [format!("lookup {h}")], "no readiness read");
    assert_eq!(get(&server, &in_block("0")), UniValue::from(hex_of(&tx)));
    let json = get(&server, &in_block("2"));
    assert_eq!(at(&json, "fee").write(), "0.00010000");
    // Off the active chain.
    live.lock().unwrap().facts.as_mut().unwrap().confirmations = -1;
    let json = get(&server, &in_block("1"));
    assert_eq!(at(&json, "in_active_chain"), false.into());
    assert_eq!(
        (at(&json, "height").write(), at(&json, "confirmations").write()),
        ("-1".into(), "0".into())
    );
    assert!(at(&json, "time").is_null());
    // The txindex's own block.
    live.lock().unwrap().facts.as_mut().unwrap().confirmations = 1;
    live.lock().unwrap().calls.clear();
    let json = get(&server, &format!(r#"["{id}",1,"{}"]"#, hash(2)));
    assert_eq!(at(&json, "blockhash"), UniValue::from(hash(2).to_string()));
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("block")), "no block read");
    // Not in the block, with and without its data.
    live.lock().unwrap().block = Some(Ok((facts(1), block_with(&[]))));
    let missing = miss("No such transaction found in the provided block");
    assert_eq!(err(&server, &in_block("1")), missing);
    live.lock().unwrap().have_data = false;
    assert_eq!(err(&server, &in_block("1")), reply(RPC_MISC_ERROR, "Block not available"));
}

/// The genesis coinbase is refused before the verbosity or block is read; the parameters are
/// Core's `ParseHashV` names, and the verbosity is a bool or an `int`.
// Core: v24.0.0 src/rpc/rawtransaction.cpp:412-429
#[test]
fn the_genesis_coinbase_and_the_arguments_are_refused_as_core() {
    let (server, _, fake) = server(Fake::default());
    let genesis = TxHash::from(GENESIS_COINBASE).to_string();
    assert_eq!(
        err(&server, &format!(r#"["{genesis}","x","zz"]"#)),
        reply(
            RPC_INVALID_ADDRESS_OR_KEY,
            "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved"
        )
    );
    assert!(fake.calls.lock().unwrap().is_empty());
    assert_eq!(
        err(&server, r#"["zz"]"#),
        reply(RPC_INVALID_PARAMETER, "parameter 1 must be of length 64 (not 2, for 'zz')")
    );
    assert_eq!(
        err(&server, &format!(r#"["{HASH_7}",0,"zz"]"#)),
        reply(RPC_INVALID_PARAMETER, "parameter 3 must be of length 64 (not 2, for 'zz')")
    );
    let (code, _) = err(&server, &format!(r#"["{HASH_7}","1"]"#));
    assert_eq!(code, RPC_TYPE_ERROR);
}

/// No chain: Core's `EnsureChainman` before anything is read.
#[test]
fn without_a_chain_the_chainman_is_missing() {
    let server = crate::blockchain::tests::unloaded_index_server(Arc::new(Fake::default()));
    assert_eq!(
        method_err(&server, "getrawtransaction", r#"["zz"]"#),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

fn summary(name: &'static str, synced: bool, height: u32) -> IndexSummary {
    IndexSummary {
        name,
        synced,
        best_block_height: height,
    }
}

/// `getindexinfo`: every running index in Core's order, or the one named; `{}` for none.
// Core: v24.0.0 src/rpc/node.cpp:1166-1232
#[test]
fn getindexinfo_lists_the_running_indexes() {
    let (empty, _, _) = server(Fake::default());
    let info = |params: &str| call_method(&empty, "getindexinfo", params).unwrap().write();
    assert_eq!(info("[]"), "{}");
    assert_eq!(info(r#"["txindex"]"#), "{}");
    let (server, _, _) = server(Fake {
        summaries: vec![
            summary("txindex", true, 5),
            summary("basic block filter index", false, 3),
            summary("coinstatsindex", false, 0),
        ],
        ..Fake::default()
    });
    let info = |params: &str| call_method(&server, "getindexinfo", params).unwrap().write();
    let all = r#"{"txindex":{"synced":true,"best_block_height":5},"coinstatsindex":{"synced":false,"best_block_height":0},"basic block filter index":{"synced":false,"best_block_height":3}}"#;
    assert_eq!(info("[]"), all);
    assert_eq!(info(r#"[""]"#), all);
    assert_eq!(info(r#"["txindex"]"#), r#"{"txindex":{"synced":true,"best_block_height":5}}"#);
    assert_eq!(
        info(r#"{"index_name":"coinstatsindex"}"#),
        r#"{"coinstatsindex":{"synced":false,"best_block_height":0}}"#
    );
    assert_eq!(info(r#"["nosuch"]"#), "{}");
}

fn filter_err(server: &RpcServer, params: &str) -> (i32, String) {
    method_err(server, "getblockfilter", params)
}

fn indexed(live: &Arc<Mutex<Live>>, scripts_invalid: bool) {
    let mut live = live.lock().unwrap();
    live.indexed = true;
    live.scripts_invalid = scripts_invalid;
}

fn on_index(ready: bool, row: Option<FilterRow>) -> Fake {
    Fake {
        filters: true,
        filter_ready: ready,
        filter_row: row,
        ..Fake::default()
    }
}

/// The default and an explicit `"basic"` both return the encoded filter and its header, in
/// that key order, including when the index has not caught up but already holds the row.
// Core: v24.0.2 src/rpc/blockchain.cpp:3067-3084 getblockfilter
#[test]
fn getblockfilter_returns_the_filter_and_header() {
    let block = hash(1);
    let bytes = vec![0x01, 0x6a, 0x05, 0xc0];
    let header = "ab".repeat(32);
    let row = Some((block, Some(bytes.clone()), Some([0xab; 32])));
    let (ready, live, fake) = server(on_index(true, row.clone()));
    indexed(&live, false);
    let id = block.to_string();
    let want = format!(r#"{{"filter":"{}","header":"{header}"}}"#, crate::descriptor::hex(&bytes));
    for (params, label) in
        [(format!(r#"["{id}"]"#), "default"), (format!(r#"["{id}","basic"]"#), "basic")]
    {
        fake.calls.lock().unwrap().clear();
        live.lock().unwrap().calls.clear();
        let json = call_method(&ready, "getblockfilter", &params).unwrap();
        assert_eq!(keys(&json), ["filter", "header"], "{params}");
        assert_eq!(json.write(), want, "{params}");
        assert_eq!(
            fake.calls.lock().unwrap().as_slice(),
            [format!("filter {label} none"), format!("filter {label} {id}")],
            "{params}"
        );
        assert_eq!(live.lock().unwrap().calls, [format!("lookup {id}")], "{params}");
    }

    let (indexing, live, _) = server(on_index(false, row));
    indexed(&live, false);
    let json = call_method(&indexing, "getblockfilter", &format!(r#"["{id}"]"#)).unwrap();
    assert_eq!(json.write(), want);
}

/// The header string is Core's `uint256::GetHex()`: the internal bytes reversed. A palindrome
/// would hide a second reversal.
// Core: v24.0.2 src/rpc/blockchain.cpp:3078-3080 getblockfilter; uint256.h GetHex
#[test]
fn getblockfilter_header_is_byte_reversed() {
    let mut bytes = [0u8; 32];
    bytes[0] = 0x01;
    bytes[31] = 0xef;
    let forward: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let reversed: String = bytes.iter().rev().map(|b| format!("{b:02x}")).collect();
    assert_ne!(forward, reversed);
    let block = hash(1);
    let (server, live, _) = server(on_index(true, Some((block, Some(vec![0x01]), Some(bytes)))));
    indexed(&live, false);
    let json = call_method(&server, "getblockfilter", &format!(r#"["{block}"]"#)).unwrap().write();
    assert!(json.contains(&format!(r#""header":"{reversed}""#)), "{json}");
    assert!(!json.contains(&format!(r#""header":"{forward}""#)), "{json}");
}

/// An unknown type is refused before the chain is read, and a known type with the index off
/// names that type. Both precede `LookupBlockIndex`, even with no chain.
// Core: v24.0.2 src/rpc/blockchain.cpp:3073-3076
#[test]
fn an_unknown_filter_type_or_a_disabled_index_is_refused() {
    let (off, live, fake) = server(Fake::default());
    let id = hash(1).to_string();
    assert_eq!(
        filter_err(&off, &format!(r#"["{id}","nope"]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype")
    );
    assert_eq!(
        filter_err(&off, &format!(r#"["{id}","BASIC"]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype")
    );
    assert!(live.lock().unwrap().calls.is_empty());
    for params in [format!(r#"["{id}"]"#), format!(r#"["{id}","basic"]"#)] {
        assert_eq!(
            filter_err(&off, &params),
            reply(RPC_MISC_ERROR, "Index is not enabled for filtertype basic"),
            "{params}"
        );
    }
    assert!(live.lock().unwrap().calls.is_empty(), "{:?}", fake.calls.lock().unwrap());

    let unloaded = crate::blockchain::tests::unloaded_index_server(Arc::new(Fake::default()));
    assert_eq!(
        method_err(&unloaded, "getblockfilter", &format!(r#"["{HASH_7}","nope"]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype")
    );
    assert_eq!(
        method_err(&unloaded, "getblockfilter", &format!(r#"["{HASH_7}"]"#)),
        reply(RPC_MISC_ERROR, "Index is not enabled for filtertype basic")
    );
    let unloaded = crate::blockchain::tests::unloaded_index_server(Arc::new(on_index(true, None)));
    assert_eq!(
        method_err(&unloaded, "getblockfilter", &format!(r#"["{HASH_7}"]"#)),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

/// A hash the block index does not hold, with the index on.
// Core: v24.0.2 src/rpc/blockchain.cpp:3067-3074
#[test]
fn a_missing_block_is_not_found_before_the_index_is_waited_on() {
    let (on, live, fake) = server(on_index(true, None));
    let id = hash(1).to_string();
    assert_eq!(
        filter_err(&on, &format!(r#"["{id}"]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
    );
    assert_eq!(fake.calls.lock().unwrap().as_slice(), ["filter default none".to_string()]);
    assert_eq!(live.lock().unwrap().calls, [format!("lookup {id}")]);
    assert_eq!(
        filter_err(&on, r#"["zz"]"#),
        reply(RPC_INVALID_PARAMETER, "blockhash must be of length 64 (not 2, for 'zz')")
    );
}

/// The three misses: never connected, still indexing, and a ready index with no row, or with
/// only one of the filter and the header.
// Core: v24.0.2 src/rpc/blockchain.cpp:3076-3082
#[test]
fn a_missing_filter_names_why() {
    let id = hash(1).to_string();
    let params = format!(r#"["{id}"]"#);
    let (never, live, _) = server(on_index(true, None));
    indexed(&live, true);
    assert_eq!(
        filter_err(&never, &params),
        reply(
            RPC_INVALID_ADDRESS_OR_KEY,
            "Filter not found. Block was not connected to active chain."
        )
    );
    let (behind, live, _) = server(on_index(false, None));
    indexed(&live, false);
    assert_eq!(
        filter_err(&behind, &params),
        reply(
            RPC_MISC_ERROR,
            "Filter not found. Block filters are still in the process of being indexed."
        )
    );
    let (corrupt, live, fake) = server(on_index(true, None));
    indexed(&live, false);
    assert_eq!(
        filter_err(&corrupt, &params),
        reply(
            RPC_INTERNAL_ERROR,
            "Filter not found. This error is unexpected and indicates index corruption."
        )
    );
    assert_eq!(
        fake.calls.lock().unwrap().as_slice(),
        ["filter default none".to_string(), format!("filter default {id}")]
    );
    for row in [(hash(1), None, Some([1; 32])), (hash(1), Some(vec![1]), None)] {
        let (half, live, _) = server(on_index(true, Some(row.clone())));
        indexed(&live, false);
        assert_eq!(
            filter_err(&half, &params),
            reply(
                RPC_INTERNAL_ERROR,
                "Filter not found. This error is unexpected and indicates index corruption."
            ),
            "{row:?}"
        );
    }
}

fn multi(server: &RpcServer, params: &str) -> UniValue {
    call_method(server, "getrawtransactionmulti", params).unwrap()
}

fn multi_err(server: &RpcServer, params: &str) -> (i32, String) {
    method_err(server, "getrawtransactionmulti", params)
}

/// `n` distinct 64-digit txid strings, quoted and joined for a JSON array.
fn txids(n: usize) -> String {
    (0..n).map(|i| format!(r#""{i:064x}""#)).collect::<Vec<_>>().join(",")
}

/// A found transaction under its block or the null hash: the hex at verbosity 0, `false` or
/// below, else `getrawtransaction`'s verbosity-1 layout at any higher verbosity, with no
/// `in_active_chain`, `fee` or `prevout` and no undo read; no txindex readiness read.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:551-603
#[test]
fn multi_answers_a_found_transaction_in_each_verbosity() {
    let tx = spend();
    let (server, live, fake) = server(Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1))],
        ..Fake::default()
    });
    with_block(&live);
    let id = shown(&tx);
    for key in [hash(1).to_string(), "0".into()] {
        for v in ["", ",0", ",false", ",-1"] {
            let json = multi(&server, &format!(r#"[{{"{key}":["{id}"]}}{v}]"#));
            assert_eq!(keys(&json), [id.as_str()], "{key} {v}");
            assert_eq!(at(&json, &id), UniValue::from(hex_of(&tx)), "{key} {v}");
        }
        for v in [",1", ",true", ",2"] {
            live.lock().unwrap().calls.clear();
            let json = at(&multi(&server, &format!(r#"[{{"{key}":["{id}"]}}{v}]"#)), &id);
            assert_eq!(keys(&json)[0], "txid", "{key} {v}");
            assert_eq!(
                &keys(&json)[7..],
                [
                    "hex",
                    "blockhash",
                    "height",
                    "confirmations",
                    "time",
                    "blocktime",
                    "instantlock",
                    "instantlock_internal",
                    "chainlock"
                ],
                "{key} {v}"
            );
            assert!(at(&json, "fee").is_null() && at(&json, "vin.0.prevout").is_null());
            let calls = live.lock().unwrap().calls.clone();
            assert!(!calls.iter().any(|c| c.starts_with("undo")), "{key} {v}: {calls:?}");
        }
    }
    assert!(!fake.calls.lock().unwrap().iter().any(|c| c == "ready"), "no readiness read");
}

/// "None" for a miss under a known block or the null hash, and for every txid string under an
/// unknown block, which is neither parsed nor looked up.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:574-596
#[test]
fn multi_answers_none_for_a_miss_and_an_unknown_block() {
    let tx = spend();
    let (server, live, fake) = server(Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1))],
        ..Fake::default()
    });
    let id = shown(&tx);
    let json = multi(&server, &format!(r#"[{{"{HASH_7}":["{id}","zz",""]}}]"#));
    assert_eq!(keys(&json), [id.as_str(), "zz", ""]);
    assert!(values_are_none(&json));
    assert!(fake.calls.lock().unwrap().is_empty(), "no lookup under an unknown block");
    assert_eq!(live.lock().unwrap().calls, [format!("lookup {HASH_7}")]);
    let json = multi(&server, &format!(r#"[{{"0":["{HASH_7}"]}}]"#));
    assert_eq!(keys(&json), [HASH_7]);
    assert!(values_are_none(&json));
    with_block(&live);
    live.lock().unwrap().block = Some(Ok((facts(1), block_with(&[]))));
    let json = multi(&server, &format!(r#"[{{"{}":["{HASH_7}"]}}]"#, hash(2)));
    assert!(values_are_none(&json), "not in the given block");
}

fn values_are_none(json: &UniValue) -> bool {
    crate::request::values(json).iter().all(|v| **v == UniValue::from("None"))
}

/// The key is read as `uint256S`: "0", an empty or a non-hex string is the null hash, which
/// looks up no block; short hex is a small hash, in `ParseHashV`'s byte order.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:572-576
#[test]
fn multi_reads_the_key_as_uint256s() {
    let tx = spend();
    let (server, live, fake) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx)],
        ..Fake::default()
    });
    with_block(&live);
    let id = shown(&tx);
    for key in ["0", "", "x12", "0x", " 0"] {
        live.lock().unwrap().calls.clear();
        fake.calls.lock().unwrap().clear();
        let json = multi(&server, &format!(r#"[{{"{key}":["{id}"]}}]"#));
        assert_eq!(at(&json, &id), UniValue::from(hex_of(&tx)), "{key:?}");
        assert!(live.lock().unwrap().calls.is_empty(), "{key:?}: no block lookup");
        assert_eq!(*fake.calls.lock().unwrap(), ["lookup none"], "{key:?}");
    }
    for key in [hash(1).to_string(), "1".into(), "0x01".into(), " 001".into()] {
        live.lock().unwrap().calls.clear();
        fake.calls.lock().unwrap().clear();
        multi(&server, &format!(r#"[{{"{key}":["{HASH_7}"]}}]"#));
        let h = hash(1);
        assert_eq!(live.lock().unwrap().calls[0], format!("lookup {h}"), "{key:?}");
        assert_eq!(*fake.calls.lock().unwrap(), [format!("lookup {h}")], "{key:?}");
    }
}

/// More than 100 keys, then more than 100 txids under the null hash and known blocks; an
/// unknown block's txids do not count.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:567-584
#[test]
fn multi_limits_keys_and_counted_txids_to_100() {
    let (server, live, _) = server(Fake::default());
    let many: Vec<String> = (0..101).map(|i| format!(r#""{i:x}":[]"#)).collect();
    assert_eq!(
        multi_err(&server, &format!("[{{{}}}]", many.join(","))),
        reply(RPC_INVALID_PARAMETER, "Up to 100 blocks and txids only")
    );
    assert_eq!(keys(&multi(&server, &format!("[{{{}}}]", many[..100].join(",")))).len(), 0);
    let over = reply(RPC_INVALID_PARAMETER, "Up to 100 txids in total");
    assert_eq!(multi_err(&server, &format!(r#"[{{"0":[{}]}}]"#, txids(101))), over);
    let unknown = (0..100).map(|i| format!(r#""u{i}""#)).collect::<Vec<_>>().join(",");
    let json = multi(&server, &format!(r#"[{{"{HASH_7}":[{unknown}],"0":[{}]}}]"#, txids(100)));
    assert_eq!(keys(&json).len(), 200, "the unknown block's txids are not counted");
    with_block(&live);
    let split = format!(r#"[{{"0":[{}],"{}":[{}]}}]"#, txids(50), hash(1), txids(51));
    assert_eq!(multi_err(&server, &split), over, "the total over keys");
}

/// The argument errors: a non-object, a non-array value, a non-string txid (also under an
/// unknown block), a bad txid string under a known block, and a string verbosity.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:555-589, src/rpc/server.cpp:538-541
#[test]
fn multi_refuses_wrong_arguments() {
    let (server, live, _) = server(Fake::default());
    let (code, text) = multi_err(&server, r#"["x"]"#);
    assert_eq!(code, RPC_TYPE_ERROR);
    assert!(text.contains("Wrong type passed"), "{text}");
    let type_err = |t: &str, want: &str| {
        reply(RPC_TYPE_ERROR, &format!("JSON value of type {t} is not of expected type {want}"))
    };
    assert_eq!(multi_err(&server, r#"[{"0":"x"}]"#), type_err("string", "array"));
    assert_eq!(multi_err(&server, r#"[{"0":[1]}]"#), type_err("number", "string"));
    assert_eq!(
        multi_err(&server, &format!(r#"[{{"{HASH_7}":[1]}}]"#)),
        type_err("number", "string")
    );
    assert_eq!(multi_err(&server, r#"[{"0":[]},"1"]"#), type_err("string", "number"));
    assert_eq!(
        multi_err(&server, r#"[{"0":["zz"]}]"#),
        reply(RPC_INVALID_PARAMETER, "transaction id must be of length 64 (not 2, for 'zz')")
    );
    with_block(&live);
    let bad = "g".repeat(64);
    assert_eq!(
        multi_err(&server, &format!(r#"[{{"{}":["{bad}"]}}]"#, hash(1))),
        reply(
            RPC_INVALID_PARAMETER,
            &format!("transaction id must be hexadecimal string (not '{bad}')")
        )
    );
}

/// A repeated txid keeps its first place and takes its last answer, as `pushKV` replaces.
// Core: v24.0.2 src/univalue/lib/univalue.cpp:126-135 pushKV
#[test]
fn multi_keeps_a_repeated_txids_first_place_and_last_answer() {
    let tx = spend();
    let (server, _, _) = server(Fake {
        mempool: vec![Arc::clone(&tx)],
        ..Fake::default()
    });
    let id = shown(&tx);
    let json = multi(&server, &format!(r#"[{{"{HASH_7}":["{id}"],"0":["{HASH_7}","{id}"]}}]"#));
    assert_eq!(keys(&json), [id.as_str(), HASH_7]);
    assert_eq!(at(&json, &id), UniValue::from(hex_of(&tx)));
    assert_eq!(at(&json, HASH_7), UniValue::from("None"));
}

/// A key given twice is listed twice, and each copy reads the first copy's list, so that list
/// is looked up and counted twice.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:575-577, src/univalue/lib/univalue.cpp:156-197
#[test]
fn multi_reads_a_repeated_keys_first_list_for_each_copy() {
    let tx = spend();
    let (server, _, _) = server(Fake {
        mempool: vec![Arc::clone(&tx)],
        ..Fake::default()
    });
    let id = shown(&tx);
    let json = multi(&server, &format!(r#"[{{"0":["{id}"],"0":["{HASH_7}"]}}]"#));
    assert_eq!(keys(&json), [id.as_str()]);
    assert_eq!(at(&json, &id), UniValue::from(hex_of(&tx)));
    assert_eq!(
        multi_err(&server, &format!(r#"[{{"0":[{}],"0":[]}}]"#, txids(51))),
        reply(RPC_INVALID_PARAMETER, "Up to 100 txids in total")
    );
}

/// With a spent index whose read throws, verbosity 0 is the hex, read before any spent read; 1
/// and 2 are the read's error. At 2 an undo entry out of range answers first: Core reads the undo
/// data before `TxToJSON` reads the spent index.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:84-135, :466-507
#[test]
fn a_failed_spent_read_fails_verbosity_1_and_2_after_the_undo_range_check() {
    let tx = spend();
    let fake = Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1))],
        ..Fake::default()
    };
    let (server, live, _) = server_over(fake, failing_spent());
    with_block(&live);
    let id = shown(&tx);
    assert_eq!(get(&server, &format!(r#"["{id}",0]"#)), UniValue::from(hex_of(&tx)));
    let thrown = reply(RPC_MISC_ERROR, SPENT_THROWN);
    assert_eq!(err(&server, &format!(r#"["{id}",1]"#)), thrown);
    assert_eq!(err(&server, &format!(r#"["{id}",2]"#)), thrown);
    live.lock().unwrap().undo = Some(BlockUndo {
        txs: vec![],
    });
    let out_of_range = "vector::_M_range_check: __n (which is 0) >= this->size() (which is 0)";
    assert_eq!(err(&server, &format!(r#"["{id}",2]"#)), reply(RPC_MISC_ERROR, out_of_range));
}

/// With a spent index whose read throws, `getrawtransactionmulti` answers the hex at verbosity 0
/// and fails at the first transaction it finds at verbosity 1, after the misses before it.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:590-603
#[test]
fn multi_fails_a_failed_spent_read_at_the_found_transaction() {
    let tx = spend();
    let fake = Fake {
        ready: Some(true),
        indexed: vec![(Arc::clone(&tx), hash(1))],
        ..Fake::default()
    };
    let (server, live, fake) = server_over(fake, failing_spent());
    with_block(&live);
    let id = shown(&tx);
    let json = multi(&server, &format!(r#"[{{"0":["{HASH_7}","{id}"]}},0]"#));
    assert_eq!(at(&json, &id), UniValue::from(hex_of(&tx)));
    fake.calls.lock().unwrap().clear();
    assert_eq!(
        multi_err(&server, &format!(r#"[{{"0":["{HASH_7}","{id}"]}},1]"#)),
        reply(RPC_MISC_ERROR, SPENT_THROWN)
    );
    assert_eq!(*fake.calls.lock().unwrap(), ["lookup none", "lookup none"]);
}

/// A spent row of an address type other than 1 or 2, as the index reads an unknown type byte,
/// prints its input's `value` and `valueSat` and no `address`.
// Core: v24.0.2 src/core_write.cpp:217-226
#[test]
fn a_spent_row_of_unknown_type_prints_no_address() {
    let tx = spend();
    let prevout = dash_consensus::Tx::new((*tx).clone()).raw().inputs()[0].prevout();
    for (address_type, address) in
        [(AddressType::Unknown, false), (AddressType::P2pkOrP2pkh, true), (AddressType::P2sh, true)]
    {
        let row = SpentInfo {
            address_type,
            ..spent_info(1, 0, 5)
        };
        let fake = Fake {
            ready: Some(true),
            indexed: vec![(Arc::clone(&tx), hash(1))],
            ..Fake::default()
        };
        let (server, live, _) = server_over(fake, spent_rows([(prevout, row)].into()));
        with_block(&live);
        let json = get(&server, &format!(r#"["{}",1]"#, shown(&tx)));
        assert_eq!(at(&json, "vin.0.value").write(), "1.50000000", "{address_type:?}");
        assert_eq!(at(&json, "vin.0.valueSat").write(), "150000000", "{address_type:?}");
        assert_eq!(!at(&json, "vin.0.address").is_null(), address, "{address_type:?}");
    }
}

/// The block's chain facts are read after the spent index's sync wait, as `TxToJSON` reads them
/// under `cs_main` after collecting the spent map: a chainlock or new blocks during the wait show.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:84-161
#[test]
fn the_chain_facts_are_read_after_the_spent_sync_wait() {
    let tx = spend();
    for verbosity in [1, 2] {
        let fake = Fake {
            ready: Some(true),
            indexed: vec![(Arc::clone(&tx), hash(1))],
            ..Fake::default()
        };
        let pending: Arc<Mutex<Option<Arc<Mutex<Live>>>>> = Arc::default();
        let on_sync = Arc::clone(&pending);
        let seams = spent_on_sync(move || {
            let live = on_sync.lock().unwrap();
            let mut live = live.as_ref().expect("the server's chain").lock().unwrap();
            let facts = live.facts.as_mut().expect("the block's facts");
            facts.confirmations = 42;
            facts.chainlock = true;
        });
        let (server, live, _) = server_over(fake, seams);
        with_block(&live);
        *pending.lock().unwrap() = Some(Arc::clone(&live));
        let json = get(&server, &format!(r#"["{}",{verbosity}]"#, shown(&tx)));
        assert_eq!(at(&json, "confirmations").write(), "42", "verbosity {verbosity}");
        assert_eq!(at(&json, "chainlock").write(), "true", "verbosity {verbosity}");
        assert_eq!(at(&json, "instantlock").write(), "true", "verbosity {verbosity}");
    }
}

#[test]
fn getblockfilter_store_error_is_misc_error() {
    let (server, live, _) = server(Fake {
        filters: true,
        filter_ready: true,
        filter_fails: true,
        ..Fake::default()
    });
    indexed(&live, false);
    assert_eq!(filter_err(&server, &format!(r#"["{}"]"#, hash(1))), reply(RPC_MISC_ERROR, THROWN));
}

#[test]
fn getrawtransaction_store_error_is_misc_error() {
    let tx = spend();
    let id = shown(&tx);
    let (server, live, _) = server(Fake {
        ready: Some(true),
        tx_fails: true,
        ..Fake::default()
    });
    with_block(&live);
    live.lock().unwrap().calls.clear();
    assert_eq!(err(&server, &format!(r#"["{id}"]"#)), reply(RPC_MISC_ERROR, THROWN));
    assert_eq!(
        err(&server, &format!(r#"["{id}",0,"{}"]"#, hash(1))),
        reply(RPC_MISC_ERROR, THROWN)
    );
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("block")));
}

#[test]
fn getrawtransactionmulti_store_error_ends_the_call() {
    let tx = spend();
    let id = shown(&tx);
    let (server, live, _) = server(Fake {
        ready: Some(true),
        tx_fails: true,
        ..Fake::default()
    });
    with_block(&live);
    for params in [
        format!(r#"[{{"0":["{id}"]}}]"#),
        format!(r#"[{{"{}":["{id}"]}}]"#, hash(1)),
        format!(r#"[{{"{HASH_7}":["{id}"],"0":["{id}"]}}]"#),
    ] {
        assert_eq!(multi_err(&server, &params), reply(RPC_MISC_ERROR, THROWN), "{params}");
    }
}

fn islocks_call(server: &RpcServer, params: &str) -> UniValue {
    call_method(server, "getislocks", params).unwrap()
}

fn islocks_err(server: &RpcServer, params: &str) -> (i32, String) {
    method_err(server, "getislocks", params)
}

fn sample_lock(tag: u8) -> IsdLock {
    IsdLock::new(
        1,
        vec![OutPoint::new(TxHash::from([tag.wrapping_add(1); 32]), u32::from(tag))],
        TxHash::from([tag; 32]),
        BlockHash::from([tag.wrapping_add(2); 32]),
        BlsSigBytes::from([tag.wrapping_add(3); 96]),
    )
}

/// `getislocks` checks parameter type, the 100-txid cap, manager presence, and then parses each
/// txid in order without returning partial results on error.
// Core: v24.0.6 src/rpc/rawtransaction.cpp:613-693
// Core: v24.0.6 src/rpc/server_util.cpp:126-132
#[test]
fn getislocks_checks_type_cap_manager_and_hash_parsing_in_order() {
    let lock = sample_lock(0x11);
    let good = lock.txid().to_string();
    let (srv, _, fake) = server(Fake {
        islocks: vec![lock],
        ..Fake::default()
    });
    for (params, ty) in
        [(r#"["abc"]"#, "string"), ("[123]", "number"), ("[{}]", "object"), ("[null]", "null")]
    {
        let msg = format!(
            "Wrong type passed:\n{{\n    \"Position 1 (txids)\": \"JSON value of type {ty} is not of expected type array\"\n}}"
        );
        let want = (
            RPC_TYPE_ERROR,
            crate::protocol::RpcError::new(RPC_TYPE_ERROR, msg).to_object().write(),
        );
        assert_eq!(islocks_err(&srv, params), want, "{params}");
    }

    let list = |n: usize| {
        let items: Vec<String> =
            (0..n).map(|i| format!(r#""{}""#, TxHash::from([i as u8; 32]))).collect();
        format!("[ [{}] ]", items.join(","))
    };
    let UniValue::Arr(hundred) = islocks_call(&srv, &list(100)) else {
        panic!("expected array");
    };
    assert_eq!(hundred.len(), 100);
    assert_eq!(islocks_err(&srv, &list(101)), reply(RPC_INVALID_PARAMETER, "Up to 100 txids only"));

    // Bad entry at index 1 after a valid entry fails the whole call with no partial output.
    fake.calls.lock().unwrap().clear();
    let short = islocks_err(&srv, &format!(r#"[["{good}","abcd"]]"#));
    assert_eq!(
        short,
        reply(RPC_INVALID_PARAMETER, "txid must be of length 64 (not 4, for 'abcd')")
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    let non_hex = "g".repeat(64);
    assert_eq!(
        islocks_err(&srv, &format!(r#"[["{good}","{non_hex}"]]"#)),
        reply(RPC_INVALID_PARAMETER, &format!("txid must be hexadecimal string (not '{non_hex}')"))
    );
    assert_eq!(
        islocks_err(&srv, &format!(r#"[["{good}",123]]"#)),
        reply(RPC_TYPE_ERROR, "JSON value of type number is not of expected type string")
    );

    // Without a manager: >100 still fails first, otherwise no-manager precedes txid parsing.
    let (no_mgr, _, _) = server(Fake {
        no_manager: true,
        ..Fake::default()
    });
    assert_eq!(
        islocks_err(&no_mgr, &list(101)),
        reply(RPC_INVALID_PARAMETER, "Up to 100 txids only")
    );
    for params in ["[[]]", &format!(r#"[["{good}"]]"#), r#"[["not-hex"]]"#] {
        assert_eq!(
            islocks_err(&no_mgr, params),
            reply(RPC_INTERNAL_ERROR, "Node InstantSend manager not found"),
            "{params}"
        );
    }
}

/// `getislocks` preserves input order for mixed found/`"None"` entries, repeats duplicate txids,
/// and surfaces a store read failure as `RPC_MISC_ERROR`.
// Core: v24.0.6 src/rpc/rawtransaction.cpp:662-689
#[test]
fn getislocks_answers_mixed_duplicates_and_read_errors() {
    let a = sample_lock(0x21);
    let b = sample_lock(0x42);
    let missing = TxHash::from([0x99; 32]).to_string();
    let (ta, tb) = (a.txid().to_string(), b.txid().to_string());
    let (srv, _, _) = server(Fake {
        islocks: vec![a, b],
        ..Fake::default()
    });

    assert_eq!(islocks_call(&srv, &format!(r#"[["{missing}"]]"#)).write(), r#"["None"]"#);

    let UniValue::Arr(items) =
        islocks_call(&srv, &format!(r#"[["{missing}","{ta}","{missing}","{tb}","{ta}"]]"#))
    else {
        panic!("expected array");
    };
    assert_eq!(items.len(), 5);
    assert_eq!(items[0], UniValue::from("None"));
    assert_eq!(at(&items[1], "txid").get_str().unwrap(), ta);
    assert_eq!(items[2], UniValue::from("None"));
    assert_eq!(at(&items[3], "txid").get_str().unwrap(), tb);
    assert_eq!(items[4], items[1]);

    let inputs = vec![
        OutPoint::new(TxHash::from([0x51; 32]), 3),
        OutPoint::new(TxHash::from([0x52; 32]), 0),
    ];
    let two = IsdLock::new(
        1,
        inputs.clone(),
        TxHash::from([0x50; 32]),
        BlockHash::from([0x53; 32]),
        BlsSigBytes::from([0x54; 96]),
    );
    let t2 = two.txid().to_string();
    let (srv, _, _) = server(Fake {
        islocks: vec![two],
        ..Fake::default()
    });
    let entry = islocks_call(&srv, &format!(r#"[["{t2}"]]"#));
    let want_inputs = format!(
        r#"[{{"txid":"{}","vout":3}},{{"txid":"{}","vout":0}}]"#,
        inputs[0].txid(),
        inputs[1].txid()
    );
    assert_eq!(at(&entry, "0.inputs").write(), want_inputs);
    let id: String = islock_request_id(&inputs).iter().rev().map(|b| format!("{b:02x}")).collect();
    assert_eq!(at(&entry, "0.id").get_str().unwrap(), id);

    let (failing, _, _) = server(Fake {
        lock_fails: true,
        ..Fake::default()
    });
    assert_eq!(islocks_err(&failing, &format!(r#"[["{ta}"]]"#)), reply(RPC_MISC_ERROR, THROWN));
}

/// `getislocks` prints all six Core fields in Core's order against dashd's recorded fixture.
// Core: v24.0.6 src/rpc/rawtransaction.cpp:666-683
#[test]
fn getislocks_matches_recorded_core_fixture_fields() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dash-evo/tests/data/locks/zmq-interface_zmq_dash.json");
    let raw = std::fs::read(&path).expect("zmq-interface_zmq_dash.json");
    let fixture = UniValue::read(&raw).expect("fixture JSON");
    let want = at(&fixture, "islock.getislocks.0");
    let bytes = crate::request::parse_hex(at(&want, "hex").get_str().unwrap()).expect("lock hex");
    let lock = IsdLock::decode(&mut bytes.as_slice()).expect("decode IsdLock");
    let txid = lock.txid().to_string();
    let (srv, _, _) = server(Fake {
        islocks: vec![lock],
        ..Fake::default()
    });
    let got = islocks_call(&srv, &format!(r#"[["{txid}"]]"#));
    let entry = at(&got, "0");
    assert_eq!(keys(&entry), ["txid", "inputs", "id", "cycleHash", "signature", "hex"]);
    assert_eq!(entry, want);
}

fn txcl_call(server: &RpcServer, params: &str) -> UniValue {
    call_method(server, "gettxchainlocks", params).unwrap()
}

fn txcl_err(server: &RpcServer, params: &str) -> (i32, String) {
    method_err(server, "gettxchainlocks", params)
}

fn dummy_tx(tag: u32) -> Arc<Transaction> {
    Arc::new(Transaction::new(2, TxType::Spend, Vec::new(), Vec::new(), tag, Vec::new()))
}

fn fake_seams(fake: Arc<Fake>) -> IndexSeams {
    IndexSeams {
        lookup: Arc::clone(&fake) as _,
        islocks: fake,
        genesis_coinbase: TxHash::from(GENESIS_COINBASE),
        spent: crate::blockchain::no_spent(),
    }
}

/// `gettxchainlocks` reports misses, mempool hits, active-chain mined transactions (with and
/// without ChainLock), off-chain and unindexed-block txindex hits, duplicates, empty input,
/// key order, and one `txindex_ready` call before any lookup.
// Core: v24.0.7 src/rpc/rawtransaction.cpp:735-776
#[test]
fn gettxchainlocks_answers_statuses_order_duplicates_and_key_order() {
    let tx_mempool = dummy_tx(1);
    let tx_locked = dummy_tx(2);
    let tx_unlocked = dummy_tx(3);
    let tx_offchain = dummy_tx(4);
    let tx_no_facts = dummy_tx(5);

    let (srv, live, fake) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx_mempool)],
        indexed: vec![
            (Arc::clone(&tx_locked), hash(10)),
            (Arc::clone(&tx_unlocked), hash(11)),
            (Arc::clone(&tx_offchain), hash(12)),
            (Arc::clone(&tx_no_facts), hash(13)),
        ],
        ..Fake::default()
    });
    {
        let mut live = live.lock().unwrap();
        let mut f_locked = facts(10);
        f_locked.chainlock = true;
        let mut f_unlocked = facts(11);
        f_unlocked.chainlock = false;
        let mut f_offchain = facts(12);
        f_offchain.confirmations = -1;
        f_offchain.chainlock = true;
        live.facts_by_hash.insert(hash(10), f_locked);
        live.facts_by_hash.insert(hash(11), f_unlocked);
        live.facts_by_hash.insert(hash(12), f_offchain);
        // hash(13) intentionally absent from facts_by_hash (header_facts returns None).
    }

    // Empty input returns [] and still calls txindex_ready once.
    assert_eq!(txcl_call(&srv, "[[]]").write(), "[]");
    assert_eq!(*fake.calls.lock().unwrap(), ["ready"]);

    fake.calls.lock().unwrap().clear();
    let (m, l, u, o, n) = (
        shown(&tx_mempool),
        shown(&tx_locked),
        shown(&tx_unlocked),
        shown(&tx_offchain),
        shown(&tx_no_facts),
    );
    let params = format!(r#"[["{HASH_7}","{m}","{l}","{u}","{o}","{n}","{l}"]]"#);
    let got = txcl_call(&srv, &params);
    let want = concat!(
        r#"[{"height":-1,"chainlock":false,"mempool":false},"#,
        r#"{"height":-1,"chainlock":false,"mempool":true},"#,
        r#"{"height":10,"chainlock":true,"mempool":false},"#,
        r#"{"height":11,"chainlock":false,"mempool":false},"#,
        r#"{"height":-1,"chainlock":false,"mempool":true},"#,
        r#"{"height":-1,"chainlock":false,"mempool":true},"#,
        r#"{"height":10,"chainlock":true,"mempool":false}]"#,
    );
    assert_eq!(got.write(), want);
    for i in 0..7 {
        assert_eq!(keys(&at(&got, &i.to_string())), ["height", "chainlock", "mempool"]);
    }
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 8);
    assert_eq!(calls[0], "ready");
    assert!(calls[1..].iter().all(|c| c == "lookup none"), "{calls:?}");
}

/// `gettxchainlocks` checks chainman before reading the array, enforces the 100-txid cap,
/// refuses bad txids and the genesis coinbase with no partial output, and maps store errors
/// to `RPC_MISC_ERROR`.
// Core: v24.0.7 src/rpc/rawtransaction.cpp:724-752
#[test]
fn gettxchainlocks_checks_chainman_limits_parsing_genesis_and_store_errors() {
    let tx_ok = dummy_tx(20);
    let ok_id = shown(&tx_ok);
    let genesis = TxHash::from(GENESIS_COINBASE).to_string();
    let (srv, _, fake) = server(Fake {
        ready: Some(true),
        mempool: vec![Arc::clone(&tx_ok)],
        ..Fake::default()
    });

    // Non-array param 0 via RpcServer (RPCHelpMan type check).
    for (params, ty) in
        [(r#"["abc"]"#, "string"), ("[123]", "number"), ("[{}]", "object"), ("[null]", "null")]
    {
        let msg = format!(
            "Wrong type passed:\n{{\n    \"Position 1 (txids)\": \"JSON value of type {ty} is not of expected type array\"\n}}"
        );
        let want = (
            RPC_TYPE_ERROR,
            crate::protocol::RpcError::new(RPC_TYPE_ERROR, msg).to_object().write(),
        );
        assert_eq!(txcl_err(&srv, params), want, "{params}");
    }
    let direct_non_array = UniValue::Arr(vec![UniValue::from("abc")]);
    let seams = fake_seams(Arc::new(Fake::default()));

    // No chainman precedes get_array, the 100-entry limit, txindex_ready, and txid parsing.
    let unloaded = crate::blockchain::tests::unloaded_chain();
    let err = super::gettxchainlocks(&*unloaded, &seams, &direct_non_array).unwrap_err();
    assert_eq!(
        (err.code(), err.to_object().write()),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    let unloaded_srv = crate::blockchain::tests::unloaded_index_server(Arc::new(Fake::default()));
    for params in ["[[]]", &format!("[[{}]]", txids(101)), r#"[["bad"]]"#] {
        assert_eq!(
            txcl_err(&unloaded_srv, params),
            reply(RPC_INTERNAL_ERROR, "Node chainman not found"),
            "{params}"
        );
    }

    // 100 entries pass; 101 fail with -8.
    let UniValue::Arr(hundred) = txcl_call(&srv, &format!("[[{}]]", txids(100))) else {
        panic!("expected array");
    };
    assert_eq!(hundred.len(), 100);
    fake.calls.lock().unwrap().clear();
    assert_eq!(
        txcl_err(&srv, &format!("[[{}]]", txids(101))),
        reply(RPC_INVALID_PARAMETER, "Up to 100 txids only")
    );
    assert!(fake.calls.lock().unwrap().is_empty(), "the cap precedes txindex_ready and lookups");

    // Bad txid or genesis coinbase after a valid txid fails the whole call with no partial output.
    fake.calls.lock().unwrap().clear();
    assert_eq!(
        txcl_err(&srv, &format!(r#"[["{ok_id}","abcd"]]"#)),
        reply(RPC_INVALID_PARAMETER, "txid must be of length 64 (not 4, for 'abcd')")
    );
    assert_eq!(*fake.calls.lock().unwrap(), ["ready", "lookup none"]);
    let non_hex = "g".repeat(64);
    assert_eq!(
        txcl_err(&srv, &format!(r#"[["{ok_id}","{non_hex}"]]"#)),
        reply(RPC_INVALID_PARAMETER, &format!("txid must be hexadecimal string (not '{non_hex}')"))
    );
    assert_eq!(
        txcl_err(&srv, &format!(r#"[["{ok_id}",123]]"#)),
        reply(RPC_TYPE_ERROR, "JSON value of type number is not of expected type string")
    );
    assert_eq!(
        txcl_err(&srv, &format!(r#"[["{ok_id}","{genesis}"]]"#)),
        reply(
            RPC_INVALID_ADDRESS_OR_KEY,
            "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved"
        )
    );

    // A txindex store error surfaces as -1 RPC_MISC_ERROR with the text.
    let (failing, _, _) = server(Fake {
        ready: Some(true),
        tx_fails: true,
        ..Fake::default()
    });
    assert_eq!(txcl_err(&failing, &format!(r#"[["{ok_id}"]]"#)), reply(RPC_MISC_ERROR, THROWN));
}
