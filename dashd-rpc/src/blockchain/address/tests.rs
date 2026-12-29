use std::sync::{Arc, Mutex};

use super::*;
use crate::blockchain::state::{ChainState, register_chain_state_commands};
use crate::protocol::RPC_TYPE_ERROR;
use crate::request::{JsonRpcRequest, get_int_i64, get_obj, values};
use crate::server::RpcServer;
use crate::testutil::FakeControl;
use crate::warnings::NodeWarnings;

const PKH: [u8; 20] = [1; 20];
const SH: [u8; 20] = [2; 20];

fn key_io() -> KeyIoParams {
    crate::testutil::regtest()
}

fn pkh() -> String {
    encode_destination(&Destination::PkHash(PKH), &key_io())
}

fn sh() -> String {
    encode_destination(&Destination::ScriptHash(SH), &key_io())
}

fn txid(n: u8) -> TxHash {
    let mut b = [0; 32];
    b[31] = n;
    TxHash::from(b)
}

fn delta(bytes: [u8; 20], height: i32, pos: u32, tx: u8, amount: i64) -> AddressDelta {
    let address_type = if bytes == SH {
        AddressType::P2sh
    } else {
        AddressType::P2pkOrP2pkh
    };
    AddressDelta {
        address_type,
        address_bytes: bytes,
        block_height: height,
        block_tx_pos: pos,
        txid: txid(tx),
        tx_index: 0,
        amount,
    }
}

fn unspent(bytes: [u8; 20], height: i32, tx: u8) -> AddressUnspent {
    let address_type = if bytes == SH {
        AddressType::P2sh
    } else {
        AddressType::P2pkOrP2pkh
    };
    AddressUnspent {
        address_type,
        address_bytes: bytes,
        txid: txid(tx),
        tx_index: 1,
        amount: 500,
        script: vec![0x51],
        block_height: height,
    }
}

/// An address index: rows by address, its sync answer, best height, and each read's range.
#[derive(Default)]
struct FakeIndex {
    history: Vec<AddressDelta>,
    unspent: Vec<AddressUnspent>,
    syncing: bool,
    height: u32,
    fails: bool,
    reads: Mutex<Vec<(i32, i32)>>,
}

impl AddressIndexView for Arc<FakeIndex> {
    fn block_until_synced(&self) -> bool {
        !self.syncing
    }

    fn best_height(&self) -> u32 {
        self.height
    }

    fn address_index(
        &self,
        t: AddressType,
        bytes: [u8; 20],
        start: i32,
        end: i32,
    ) -> Result<Vec<AddressDelta>, String> {
        self.reads.lock().unwrap().push((start, end));
        if self.fails {
            return Err("read failed".into());
        }
        Ok(self
            .history
            .iter()
            .filter(|d| d.address_type == t && d.address_bytes == bytes)
            .filter(|d| !(start > 0 && end > 0) || d.block_height >= start)
            .filter(|d| end <= 0 || d.block_height <= end)
            .cloned()
            .collect())
    }

    fn address_unspent(
        &self,
        t: AddressType,
        bytes: [u8; 20],
    ) -> Result<Vec<AddressUnspent>, String> {
        self.reads.lock().unwrap().push((0, 0));
        if self.fails {
            return Err("read failed".into());
        }
        Ok(self
            .unspent
            .iter()
            .filter(|u| u.address_type == t && u.address_bytes == bytes)
            .cloned()
            .collect())
    }
}

struct Node(Option<Arc<FakeIndex>>);

impl NodeChainState for Node {
    fn chain_state(&self) -> Option<Box<dyn ChainState>> {
        None
    }

    fn address_index(&self) -> Option<Box<dyn AddressIndexView>> {
        Some(Box::new(Arc::clone(self.0.as_ref()?)))
    }
}

struct Warnings;

impl NodeWarnings for Warnings {
    fn get_warnings(&self, _: bool) -> String {
        String::new()
    }
}

fn server(index: Option<&Arc<FakeIndex>>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_chain_state_commands(
        &server,
        Arc::new(Node(index.cloned())),
        ChainStateParams {
            chain: "regtest".into(),
            pow_target_spacing: 150,
            softforks: false,
            key_io: key_io(),
            warnings: Arc::new(Warnings),
        },
    );
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, method: &str, params: &str) -> Result<String, (i32, String)> {
    server
        .execute(&JsonRpcRequest {
            method: method.into(),
            params: UniValue::read(params.as_bytes()).unwrap(),
            ..Default::default()
        })
        .map(|v| v.write())
        .map_err(|e| (e.code(), e.to_object().write()))
}

fn reply(code: i32, message: &str) -> (i32, String) {
    (code, format!(r#"{{"code":{code},"message":"{message}"}}"#))
}

const COMMANDS: [&str; 4] =
    ["getaddressutxos", "getaddressdeltas", "getaddressbalance", "getaddresstxids"];

fn one(address: &str) -> String {
    format!(r#"[{{"addresses":["{address}"]}}]"#)
}

fn txids(ns: &[u8]) -> String {
    let ids: Vec<_> = ns.iter().map(|n| format!(r#""{}""#, txid(*n))).collect();
    format!("[{}]", ids.join(","))
}

/// Without the index, after the addresses parse: Core's -1, whatever the address.
#[test]
fn every_command_needs_the_index() {
    let none = server(None);
    let off =
        reply(RPC_MISC_ERROR, "Address index is not enabled. Start with -addressindex to enable.");
    for method in COMMANDS {
        assert_eq!(call(&none, method, &one(&pkh())), Err(off.clone()), "{method}");
        let invalid = reply(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
        assert_eq!(call(&none, method, &one("x")), Err(invalid), "{method}");
    }
}

/// Syncing: Core's -1 with the summary's height, before any read.
#[test]
fn every_command_refuses_while_syncing() {
    let index = Arc::new(FakeIndex {
        syncing: true,
        height: 17,
        ..Default::default()
    });
    let syncing = reply(RPC_MISC_ERROR, "Address index is syncing. Current height: 17");
    for method in COMMANDS {
        assert_eq!(call(&server(Some(&index)), method, &one(&pkh())), Err(syncing.clone()));
    }
    assert!(index.reads.lock().unwrap().is_empty());
}

/// `getAddressesFromParams`: a string, or an object whose `addresses` is an array of strings.
/// v24.0.3's `getaddressdeltas` takes every shape the others take.
#[test]
fn the_parameter_shapes() {
    let index = Arc::new(FakeIndex::default());
    let server = server(Some(&index));
    let invalid = reply(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    let not_array = reply(RPC_INVALID_ADDRESS_OR_KEY, "Addresses is expected to be an array");
    let element = reply(RPC_TYPE_ERROR, "JSON value of type number is not of expected type string");
    for method in COMMANDS {
        assert!(call(&server, method, &format!(r#"["{}"]"#, pkh())).is_ok(), "{method}");
        assert!(call(&server, method, &one(&sh())).is_ok(), "{method}");
        for params in ["[]", "[1]", "[[]]", r#"["x"]"#] {
            assert_eq!(call(&server, method, params), Err(invalid.clone()), "{method} {params}");
        }
        for params in ["[{}]", r#"[{"addresses":"x"}]"#] {
            assert_eq!(call(&server, method, params), Err(not_array.clone()), "{method} {params}");
        }
        assert_eq!(call(&server, method, r#"[{"addresses":[1]}]"#), Err(element.clone()));
        assert_eq!(call(&server, method, r#"[{"addresses":["x"]}]"#), Err(invalid.clone()));
    }
}

/// `getaddressdeltas`: both bounds or neither, `end < start` refused before the addresses parse,
/// and a non-positive bound reads the whole history.
#[test]
fn getaddressdeltas_reads_the_range() {
    let index = Arc::new(FakeIndex {
        history: vec![delta(PKH, 1, 0, 1, 50), delta(PKH, 5, 1, 2, -20), delta(PKH, 9, 2, 3, 7)],
        ..Default::default()
    });
    let server = server(Some(&index));
    let a = pkh();
    let with = |extra: &str| format!(r#"[{{"addresses":["{a}"]{extra}}}]"#);
    assert_eq!(
        call(&server, "getaddressdeltas", r#"[{"addresses":["x"],"start":5,"end":4}]"#),
        Err(reply(RPC_INVALID_ADDRESS_OR_KEY, "End value is expected to be greater than start"))
    );
    let heights = |params: &str| {
        let out = call(&server, "getaddressdeltas", params).unwrap();
        let v = UniValue::read(out.as_bytes()).unwrap();
        values(&v)
            .iter()
            .map(|d| find_value(get_obj(d).unwrap(), "height").write())
            .collect::<Vec<_>>()
    };
    assert_eq!(heights(&with(r#","start":2,"end":9"#)), ["5", "9"]);
    assert_eq!(heights(&with(r#","start":2"#)), ["1", "5", "9"]);
    assert_eq!(heights(&with(r#","end":4"#)), ["1", "5", "9"]);
    assert_eq!(heights(&with(r#","start":0,"end":4"#)), ["1", "5", "9"]);
    assert_eq!(heights(&with(r#","start":-3,"end":-1"#)), ["1", "5", "9"]);
    assert_eq!(*index.reads.lock().unwrap(), [(2, 9), (0, 0), (0, 0), (0, 0), (0, 0)]);
    let out = call(&server, "getaddressdeltas", &with(r#","start":5,"end":5"#)).unwrap();
    assert_eq!(
        out,
        format!(
            r#"[{{"satoshis":-20,"txid":"{}","index":0,"blockindex":1,"height":5,"address":"{a}"}}]"#,
            txid(2)
        )
    );
    assert_eq!(
        call(&server, "getaddressdeltas", &with(r#","start":1.5,"end":4"#)),
        Err(reply(RPC_MISC_ERROR, "JSON integer out of range"))
    );
}

/// `getaddressbalance`: a coinbase output is immature until `COINBASE_MATURITY` confirmations,
/// and `received` sums the receives.
#[test]
fn getaddressbalance_splits_immature_coinbase_outputs() {
    let index = Arc::new(FakeIndex {
        history: vec![
            delta(PKH, 10, 0, 1, 1000),
            delta(PKH, 11, 0, 2, 300),
            delta(PKH, 12, 1, 3, 40),
            delta(PKH, 12, 1, 4, -100),
        ],
        height: 110,
        ..Default::default()
    });
    let out = call(&server(Some(&index)), "getaddressbalance", &one(&pkh()));
    assert_eq!(
        out.unwrap(),
        r#"{"balance":1240,"balance_immature":300,"balance_spendable":940,"received":1340}"#
    );
}

/// `getaddresstxids`: one address lists each `(height, txid)` once in index order; several list
/// them by height and then by the txid's hex.
#[test]
fn getaddresstxids_orders_as_core() {
    let index = Arc::new(FakeIndex {
        history: vec![
            delta(PKH, 3, 1, 9, 5),
            delta(PKH, 3, 1, 9, -5),
            delta(PKH, 3, 2, 4, 5),
            delta(SH, 2, 1, 7, 5),
            delta(SH, 3, 1, 9, 5),
            delta(SH, 3, 1, 1, 5),
        ],
        ..Default::default()
    });
    let server = server(Some(&index));
    assert_eq!(call(&server, "getaddresstxids", &one(&pkh())), Ok(txids(&[9, 4])));
    let both = format!(r#"[{{"addresses":["{}","{}"]}}]"#, pkh(), sh());
    assert_eq!(call(&server, "getaddresstxids", &both), Ok(txids(&[7, 1, 4, 9])));
    let ranged = format!(r#"[{{"addresses":["{}"],"start":3,"end":3}}]"#, sh());
    assert_eq!(call(&server, "getaddresstxids", &ranged), Ok(txids(&[9, 1])));
    let reversed = format!(r#"[{{"addresses":["{}"],"start":3,"end":2}}]"#, sh());
    assert_eq!(call(&server, "getaddresstxids", &reversed), Ok("[]".into()));
}

/// Several addresses' `getaddresstxids` compares txids by their hex, whose first byte is the
/// txid's last.
#[test]
fn getaddresstxids_orders_one_height_by_hex() {
    let tx = |first: u8, last: u8| {
        let mut b = [0; 32];
        (b[0], b[31]) = (first, last);
        TxHash::from(b)
    };
    let at = |bytes, txid| AddressDelta {
        txid,
        ..delta(bytes, 3, 1, 0, 5)
    };
    let index = Arc::new(FakeIndex {
        history: vec![at(PKH, tx(1, 0xab)), at(SH, tx(2, 1))],
        ..Default::default()
    });
    let both = format!(r#"[{{"addresses":["{}","{}"]}}]"#, pkh(), sh());
    assert_eq!(
        call(&server(Some(&index)), "getaddresstxids", &both),
        Ok(format!(r#"["{}","{}"]"#, tx(2, 1), tx(1, 0xab)))
    );
}

/// `getaddressutxos`: two addresses' outputs merged by height, ties in the order read.
#[test]
fn getaddressutxos_merges_by_height() {
    let index = Arc::new(FakeIndex {
        unspent: vec![unspent(PKH, 9, 1), unspent(PKH, 2, 2), unspent(SH, 5, 3), unspent(SH, 2, 4)],
        ..Default::default()
    });
    let both = format!(r#"[{{"addresses":["{}","{}"]}}]"#, pkh(), sh());
    let out = call(&server(Some(&index)), "getaddressutxos", &both).unwrap();
    let v = UniValue::read(out.as_bytes()).unwrap();
    let rows: Vec<_> = values(&v)
        .iter()
        .map(|o| {
            let o = get_obj(o).unwrap();
            (find_value(o, "txid").get_str().unwrap().to_owned(), find_value(o, "height").write())
        })
        .collect();
    let expect: Vec<_> = [(2, "2"), (4, "2"), (3, "5"), (1, "9")]
        .iter()
        .map(|(t, h)| (txid(*t).to_string(), h.to_string()))
        .collect();
    assert_eq!(rows, expect);
    let first = values(&v)[0].write();
    assert_eq!(
        first,
        format!(
            r#"{{"address":"{}","txid":"{}","outputIndex":1,"script":"51","satoshis":500,"height":2}}"#,
            pkh(),
            txid(2)
        )
    );
}

/// A failed read: Core's "No information available for address".
#[test]
fn a_failed_read_has_no_information() {
    let index = Arc::new(FakeIndex {
        fails: true,
        ..Default::default()
    });
    let none = reply(RPC_INVALID_ADDRESS_OR_KEY, "No information available for address");
    for method in COMMANDS {
        assert_eq!(call(&server(Some(&index)), method, &one(&pkh())), Err(none.clone()));
    }
}

/// Core's `getAddressFromIndex` refuses a row of an unknown type.
#[test]
fn an_unknown_row_type_is_refused() {
    let err = address_from_index(AddressType::Unknown, PKH, &key_io()).unwrap_err();
    assert_eq!(
        (err.code(), err.to_object().write()),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Unknown address type")
    );
    assert_eq!(address_from_index(AddressType::P2sh, SH, &key_io()).unwrap(), sh());
}

/// The mempool's address rows, and the addresses each read asked for.
#[derive(Default)]
struct FakePool {
    rows: Vec<MempoolAddressRow>,
    reads: Mutex<Vec<Vec<Address>>>,
}

impl MempoolView for FakePool {
    fn txids_and_sequence(&self) -> (Vec<TxHash>, u64) {
        unreachable!("not read")
    }
    fn entries(&self) -> Vec<crate::mempool::MempoolEntryView> {
        unreachable!("not read")
    }
    fn entry(&self, _: &TxHash) -> Option<crate::mempool::MempoolEntryView> {
        unreachable!("not read")
    }
    fn transaction(&self, _: &TxHash) -> Option<Arc<dash_consensus::Tx>> {
        unreachable!("not read")
    }
    fn relatives(
        &self,
        _: &TxHash,
        _: crate::mempool::Relatives,
    ) -> Option<Vec<crate::mempool::MempoolEntryView>> {
        unreachable!("not read")
    }
    fn spenders(&self, _: &[dash_primitives::OutPoint]) -> Vec<Option<TxHash>> {
        unreachable!("not read")
    }
    fn info(&self) -> crate::mempool::MempoolInfo {
        unreachable!("not read")
    }
    fn address_deltas(&self, addresses: &[Address]) -> Vec<MempoolAddressRow> {
        self.reads.lock().unwrap().push(addresses.to_vec());
        let rows = addresses.iter().flat_map(|&(t, b)| {
            self.rows.iter().filter(move |r| r.address_type == t && r.address_bytes == b)
        });
        rows.copied().collect()
    }
}

fn pool_server(index: Option<&Arc<FakeIndex>>, pool: &Arc<FakePool>) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    let pool: Arc<dyn MempoolView> = Arc::clone(pool) as _;
    register_address_mempool_command(&server, Arc::new(Node(index.cloned())), pool, key_io());
    server.start();
    server.set_warmup_finished();
    server
}

fn row(bytes: [u8; 20], tx: u8, index: u32, time: i64, amount: i64) -> MempoolAddressRow {
    let address_type = if bytes == SH {
        AddressType::P2sh
    } else {
        AddressType::P2pkOrP2pkh
    };
    let (prev_txid, prev_out) = if amount < 0 {
        (txid(9), 4)
    } else {
        (TxHash::from([0; 32]), 0)
    };
    MempoolAddressRow {
        address_type,
        address_bytes: bytes,
        txid: txid(tx),
        index,
        time,
        amount,
        prev_txid,
        prev_out,
    }
}

/// `getaddressmempool` checks `node.address_index` before it parses any parameter, and never
/// reads the pool without it.
#[test]
fn getaddressmempool_needs_the_index_first() {
    let pool = Arc::new(FakePool::default());
    let none = pool_server(None, &pool);
    let off =
        reply(RPC_MISC_ERROR, "Address index is not enabled. Start with -addressindex to enable.");
    for params in [one(&pkh()), "[]".into(), "[1]".into(), "[{}]".into(), one("x")] {
        assert_eq!(call(&none, "getaddressmempool", &params), Err(off.clone()), "{params}");
    }
    assert!(pool.reads.lock().unwrap().is_empty());
}

/// `getAddressesFromParams`' errors, each before the pool is read.
#[test]
fn getaddressmempool_parameter_errors() {
    let pool = Arc::new(FakePool::default());
    let server = pool_server(Some(&Arc::new(FakeIndex::default())), &pool);
    let invalid = reply(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    let not_array = reply(RPC_INVALID_ADDRESS_OR_KEY, "Addresses is expected to be an array");
    let element = reply(RPC_TYPE_ERROR, "JSON value of type number is not of expected type string");
    let cases = [
        ("[]", &invalid),
        ("[1]", &invalid),
        ("[[]]", &invalid),
        (r#"["x"]"#, &invalid),
        (r#"[{"addresses":["x"]}]"#, &invalid),
        ("[{}]", &not_array),
        (r#"[{"addresses":"x"}]"#, &not_array),
        (r#"[{"addresses":[1]}]"#, &element),
    ];
    for (params, want) in cases {
        assert_eq!(call(&server, "getaddressmempool", params), Err(want.clone()), "{params}");
    }
    assert!(pool.reads.lock().unwrap().is_empty());
    assert_eq!(call(&server, "getaddressmempool", &one(&pkh())), Ok("[]".into()));
}

/// The rows of the requested addresses in request order, a repeated address read twice,
/// sorted by time; `prevtxid` and `prevout` only on a spend.
#[test]
fn getaddressmempool_rows_and_spend_fields() {
    let pool = Arc::new(FakePool {
        rows: vec![row(PKH, 1, 0, 30, -700), row(SH, 2, 3, 20, 500), row(PKH, 3, 1, 10, 600)],
        ..Default::default()
    });
    let server = pool_server(Some(&Arc::new(FakeIndex::default())), &pool);
    let params = format!(r#"[{{"addresses":["{}","{}","{}"]}}]"#, sh(), pkh(), sh());
    let got = call(&server, "getaddressmempool", &params).unwrap();
    let receive = |a: String, tx: u8, index: u32, amount: i64, time: i64| {
        format!(
            r#"{{"address":"{a}","txid":"{}","index":{index},"satoshis":{amount},"timestamp":{time}}}"#,
            txid(tx)
        )
    };
    let spend = format!(
        r#"{{"address":"{}","txid":"{}","index":0,"satoshis":-700,"timestamp":30,"prevtxid":"{}","prevout":4}}"#,
        pkh(),
        txid(1),
        txid(9)
    );
    let want = [
        receive(pkh(), 3, 1, 600, 10),
        receive(sh(), 2, 3, 500, 20),
        receive(sh(), 2, 3, 500, 20),
        spend,
    ];
    assert_eq!(got, format!("[{}]", want.join(",")));
    let asked =
        vec![(AddressType::P2sh, SH), (AddressType::P2pkOrP2pkh, PKH), (AddressType::P2sh, SH)];
    assert_eq!(*pool.reads.lock().unwrap(), vec![asked]);
}

/// Core's `std::sort` by time alone: with more than 16 rows sharing a time the reply has
/// its order, which is not the read order a stable sort keeps.
#[test]
fn getaddressmempool_sorts_as_std_sort() {
    let mut rows: Vec<MempoolAddressRow> = (0..20).map(|n| row(PKH, 1, n, 50, 100)).collect();
    rows.insert(7, row(PKH, 2, 0, 40, 100));
    rows.push(row(PKH, 3, 0, 45, 100));
    let pool = Arc::new(FakePool {
        rows: rows.clone(),
        ..Default::default()
    });
    let server = pool_server(Some(&Arc::new(FakeIndex::default())), &pool);
    let got = UniValue::read(call(&server, "getaddressmempool", &one(&pkh())).unwrap().as_bytes())
        .unwrap();
    let got: Vec<(String, i64)> = values(&got)
        .iter()
        .map(|v| {
            let o = get_obj(v).unwrap();
            let index = get_int_i64(find_value(o, "index")).unwrap();
            (find_value(o, "txid").get_str().unwrap().to_owned(), index)
        })
        .collect();
    let mut want = rows.clone();
    sort_by(&mut want, |a, b| a.time < b.time);
    let want: Vec<(String, i64)> =
        want.iter().map(|r| (r.txid.to_string(), i64::from(r.index))).collect();
    assert_eq!(got, want);
    let mut stable = rows;
    stable.sort_by_key(|r| r.time);
    let stable: Vec<(String, i64)> =
        stable.iter().map(|r| (r.txid.to_string(), i64::from(r.index))).collect();
    assert_ne!(got, stable);
}
