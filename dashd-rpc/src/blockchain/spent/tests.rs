use std::collections::BTreeMap;
use std::sync::Mutex;

use dash_consensus::script::AddressType;

use super::*;
use crate::blockchain::state::ChainState;
use crate::mempool::{MempoolEntryView, MempoolInfo};
use crate::request::JsonRpcRequest;
use crate::testutil::FakeControl;

/// A spent index: its rows, its sync answer and summary, a failing read, what its sync wait does,
/// and the reads made.
#[derive(Default)]
struct FakeIndex {
    rows: BTreeMap<OutPoint, SpentInfo>,
    syncing: bool,
    height: u32,
    fails: bool,
    on_sync: Option<Box<dyn Fn() + Send + Sync>>,
    calls: Mutex<Vec<&'static str>>,
}

impl SpentIndexView for Arc<FakeIndex> {
    fn block_until_synced(&self) -> bool {
        self.calls.lock().unwrap().push("sync");
        if let Some(on_sync) = &self.on_sync {
            on_sync();
        }
        !self.syncing
    }

    fn summary(&self) -> (bool, u32) {
        (!self.syncing, self.height)
    }

    fn spent_info(&self, outpoint: &OutPoint) -> Result<Option<SpentInfo>, String> {
        self.calls.lock().unwrap().push("read");
        if self.fails {
            return Err(THROWN.into());
        }
        Ok(self.rows.get(outpoint).copied())
    }
}

/// The node: an optional spent index and the mempool's spent rows.
#[derive(Default)]
struct Node {
    index: Option<Arc<FakeIndex>>,
    pool: BTreeMap<OutPoint, SpentInfo>,
}

impl NodeChainState for Node {
    fn chain_state(&self) -> Option<Box<dyn ChainState>> {
        None
    }

    fn spent_index(&self) -> Option<Box<dyn SpentIndexView>> {
        Some(Box::new(Arc::clone(self.index.as_ref()?)))
    }
}

impl MempoolView for Node {
    fn txids_and_sequence(&self) -> (Vec<TxHash>, u64) {
        unreachable!("not read")
    }

    fn entries(&self) -> Vec<MempoolEntryView> {
        unreachable!("not read")
    }

    fn entry(&self, _: &TxHash) -> Option<MempoolEntryView> {
        unreachable!("not read")
    }

    fn transaction(&self, _: &TxHash) -> Option<Arc<Tx>> {
        unreachable!("not read")
    }

    fn relatives(&self, _: &TxHash, _: crate::mempool::Relatives) -> Option<Vec<MempoolEntryView>> {
        unreachable!("not read")
    }

    fn spenders(&self, _: &[OutPoint]) -> Vec<Option<TxHash>> {
        unreachable!("not read")
    }

    fn info(&self) -> MempoolInfo {
        unreachable!("not read")
    }

    fn spent_info(&self, outpoint: &OutPoint) -> Option<SpentInfo> {
        self.pool.get(outpoint).copied()
    }
}

pub(crate) const THROWN: &str = "Fatal LevelDB error: IO error: spentindex read";

fn seams(node: Node) -> SpentSeams {
    let node = Arc::new(node);
    SpentSeams {
        chain: Arc::clone(&node) as _,
        pool: node,
    }
}

/// Seams with no spent index, for the commands' other tests.
pub(crate) fn no_spent() -> SpentSeams {
    seams(Node::default())
}

/// Seams whose spent index read throws [`THROWN`], for the commands' caller tests.
pub(crate) fn failing_spent() -> SpentSeams {
    seams(Node {
        index: Some(Arc::new(FakeIndex {
            fails: true,
            ..Default::default()
        })),
        ..Default::default()
    })
}

/// Seams whose spent index holds `rows`, for the commands' caller tests.
pub(crate) fn spent_rows(rows: BTreeMap<OutPoint, SpentInfo>) -> SpentSeams {
    seams(Node {
        index: Some(Arc::new(FakeIndex {
            rows,
            ..Default::default()
        })),
        ..Default::default()
    })
}

/// Seams with an empty spent index whose sync wait runs `on_sync`, for the commands' caller tests.
pub(crate) fn spent_on_sync(on_sync: impl Fn() + Send + Sync + 'static) -> SpentSeams {
    seams(Node {
        index: Some(Arc::new(FakeIndex {
            on_sync: Some(Box::new(on_sync)),
            ..Default::default()
        })),
        ..Default::default()
    })
}

pub(crate) fn txid(n: u8) -> TxHash {
    TxHash::from([n; 32])
}

pub(crate) fn info(spender: u8, input_index: u32, height: i32) -> SpentInfo {
    SpentInfo {
        txid: txid(spender),
        input_index,
        height,
        amount: 150_000_000,
        address_type: AddressType::P2pkOrP2pkh,
        address_bytes: [7; 20],
    }
}

fn server(node: Node) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_spent_commands(&server, seams(node));
    server.start();
    server.set_warmup_finished();
    server
}

fn call(server: &RpcServer, params: &str) -> Result<String, (i32, String)> {
    server
        .execute(&JsonRpcRequest {
            method: "getspentinfo".into(),
            params: UniValue::read(params.as_bytes()).unwrap(),
            ..Default::default()
        })
        .map(|v| v.write())
        .map_err(|e| (e.code(), e.to_object().write()))
}

fn reply(code: i32, message: &str) -> (i32, String) {
    (code, format!(r#"{{"code":{code},"message":"{message}"}}"#))
}

fn request(n: u8, index: i64) -> String {
    format!(r#"[{{"txid":"{}","index":{index}}}]"#, txid(n))
}

/// The parameter errors in Core's order: the object, then both members' types, then the hash,
/// the integer and its sign, all before the index is looked for.
// Core: v24.0.2 src/rpc/node.cpp:828-843
#[test]
fn getspentinfo_checks_its_parameters_before_the_index() {
    let s = server(Node::default());
    let invalid = reply(-5, "Invalid txid or index");
    assert_eq!(call(&s, "[]").unwrap_err().0, crate::protocol::RPC_TYPE_ERROR);
    assert_eq!(call(&s, r#"["x"]"#).unwrap_err().0, crate::protocol::RPC_TYPE_ERROR);
    assert_eq!(call(&s, "[{}]").unwrap_err(), invalid);
    assert_eq!(call(&s, r#"[{"txid":"00"}]"#).unwrap_err(), invalid);
    assert_eq!(call(&s, r#"[{"index":0}]"#).unwrap_err(), invalid);
    assert_eq!(call(&s, r#"[{"txid":1,"index":0}]"#).unwrap_err(), invalid);
    assert_eq!(call(&s, r#"[{"txid":"00","index":"0"}]"#).unwrap_err(), invalid);
    assert_eq!(
        call(&s, r#"[{"txid":"00","index":0}]"#).unwrap_err(),
        reply(-8, "txid must be of length 64 (not 2, for '00')")
    );
    let not_hex = "z".repeat(64);
    assert_eq!(
        call(&s, &format!(r#"[{{"txid":"{not_hex}","index":0}}]"#)).unwrap_err(),
        reply(-8, &format!("txid must be hexadecimal string (not '{not_hex}')"))
    );
    assert_eq!(call(&s, &request(1, 1 << 40)).unwrap_err(), reply(-1, "JSON integer out of range"));
    assert_eq!(
        call(&s, &request(1, -1)).unwrap_err(),
        reply(-8, "Invalid index (must be non-negative)")
    );
    assert_eq!(
        call(&s, &request(1, 0)).unwrap_err(),
        reply(-1, "Spent index is not enabled. Start with -spentindex to enable.")
    );
}

/// The index's answer, the mempool's, and both, where the mempool's wins; the index is synced
/// once and read before the mempool.
// Core: v24.0.2 src/rpc/node.cpp:850-890
#[test]
fn getspentinfo_answers_from_the_index_and_then_the_mempool() {
    let key = |n, i| OutPoint::new(txid(n), i);
    let index = Arc::new(FakeIndex {
        rows: [(key(1, 0), info(2, 3, 105)), (key(1, 1), info(4, 0, 106))].into(),
        ..Default::default()
    });
    let s = server(Node {
        index: Some(Arc::clone(&index)),
        pool: [(key(1, 1), info(5, 2, -1)), (key(1, 2), info(6, 7, -1))].into(),
    });
    let want =
        |n: u8, i: u32, h: i32| format!(r#"{{"txid":"{}","index":{i},"height":{h}}}"#, txid(n));
    assert_eq!(call(&s, &request(1, 0)).unwrap(), want(2, 3, 105));
    assert_eq!(*index.calls.lock().unwrap(), ["sync", "read"]);
    assert_eq!(call(&s, &request(1, 1)).unwrap(), want(5, 2, -1));
    assert_eq!(call(&s, &request(1, 2)).unwrap(), want(6, 7, -1));
    assert_eq!(call(&s, &request(1, 3)).unwrap_err(), reply(-5, "Unable to get spent info"));
}

/// A miss while the index syncs names its height; the sync's answer doesn't stop the reads. A
/// failed read is the dispatcher's answer to the thrown `dbwrapper_error`, even with the mempool's
/// row.
// Core: v24.0.2 src/rpc/node.cpp:858-882, src/dbwrapper.h:292-297, src/rpc/server.cpp:540-541
#[test]
fn getspentinfo_misses_while_syncing_and_fails_a_failed_read() {
    let key = OutPoint::new(txid(1), 0);
    let syncing = Arc::new(FakeIndex {
        rows: [(key, info(2, 0, 9))].into(),
        syncing: true,
        height: 42,
        ..Default::default()
    });
    let s = server(Node {
        index: Some(Arc::clone(&syncing)),
        ..Default::default()
    });
    assert!(call(&s, &request(1, 0)).is_ok());
    assert_eq!(
        call(&s, &request(1, 1)).unwrap_err(),
        reply(-1, "Unable to get spent info. Spent index is syncing, current height: 42")
    );
    let failing = Arc::new(FakeIndex {
        rows: [(key, info(2, 0, 9))].into(),
        fails: true,
        ..Default::default()
    });
    let s = server(Node {
        index: Some(failing),
        pool: [(key, info(3, 0, -1))].into(),
    });
    assert_eq!(call(&s, &request(1, 0)).unwrap_err(), reply(-1, THROWN));
}

pub(crate) fn txcreate1() -> Tx {
    let text = dash_core_vectors::read_core_text("test/util/data/txcreate1.json");
    let UniValue::Obj(fields) = UniValue::read(text.as_bytes()).unwrap() else {
        panic!("an object")
    };
    let hex = find_value(&fields, "hex").get_str().unwrap().to_owned();
    crate::mining::decode_hex_tx(&hex).unwrap()
}

pub(crate) fn coinbase() -> Tx {
    let hex =
        format!("0100000001{}ffffffff0151ffffffff0100e1f50500000000015100000000", "0".repeat(64));
    crate::mining::decode_hex_tx(&hex).unwrap()
}

/// `TxToJSON`'s map: none without the index; with it one sync, the index's rows for the inputs'
/// prevouts and the outputs, then the mempool's over them. A coinbase's input is not looked up.
// Core: v24.0.2 src/rpc/rawtransaction.cpp:82-135
#[test]
fn the_tx_map_reads_the_index_then_the_mempool() {
    let tx = txcreate1();
    assert_eq!(no_spent().tx_spent_info(&tx), Ok(None));
    let prevout = tx.raw().inputs()[0].prevout();
    let out = OutPoint::new(tx.txid(), 0);
    let index = Arc::new(FakeIndex {
        rows: [(prevout, info(1, 0, 5)), (out, info(2, 0, 6))].into(),
        ..Default::default()
    });
    let s = seams(Node {
        index: Some(Arc::clone(&index)),
        pool: [(out, info(3, 1, -1))].into(),
    });
    let map = s.tx_spent_info(&tx).unwrap().unwrap();
    assert_eq!(map, [(prevout, info(1, 0, 5)), (out, info(3, 1, -1))].into());
    let reads = 3 + tx.raw().outputs().len();
    let calls = index.calls.lock().unwrap().clone();
    assert_eq!(calls, [&["sync"][..], &vec!["read"; reads]].concat());
    let cb = coinbase();
    let cb_prevout = cb.raw().inputs()[0].prevout();
    let index = Arc::new(FakeIndex {
        rows: [(cb_prevout, info(1, 0, 5))].into(),
        ..Default::default()
    });
    let s = seams(Node {
        index: Some(Arc::clone(&index)),
        pool: [(cb_prevout, info(3, 1, -1))].into(),
    });
    assert_eq!(s.tx_spent_info(&cb), Ok(Some(SpentInfoMap::new())));
    assert_eq!(*index.calls.lock().unwrap(), ["sync", "read"]);
    let failing = Arc::new(FakeIndex {
        fails: true,
        ..Default::default()
    });
    let s = seams(Node {
        index: Some(failing),
        ..Default::default()
    });
    assert_eq!(s.tx_spent_info(&tx), Err(RpcError::new(RPC_MISC_ERROR, THROWN)));
}
