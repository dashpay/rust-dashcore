//! Unit checks of `getrawmempool` and `getmempoolinfo` over a fake pool; the node's live pool is
//! in dashd-node's `sut::tests::mp1a11`.

use std::sync::Mutex;

use super::*;
use crate::protocol::{RPC_CLIENT_MEMPOOL_DISABLED, RPC_MISC_ERROR, RPC_TYPE_ERROR};
use crate::rawtransaction::IsReadFailed;
use crate::request::JsonRpcRequest;
use crate::testutil::FakeControl;

#[derive(Default)]
struct FakePool {
    entries: Vec<MempoolEntryView>,
    sequence: u64,
    ancestors: BTreeMap<TxHash, Vec<MempoolEntryView>>,
    descendants: BTreeMap<TxHash, Vec<MempoolEntryView>>,
    spenders: BTreeMap<OutPoint, TxHash>,
    calls: Mutex<Vec<&'static str>>,
}

impl MempoolView for FakePool {
    fn txids_and_sequence(&self) -> (Vec<TxHash>, u64) {
        (self.entries.iter().map(|e| e.txid).collect(), self.sequence)
    }
    fn entries(&self) -> Vec<MempoolEntryView> {
        self.entries.clone()
    }
    fn entry(&self, txid: &TxHash) -> Option<MempoolEntryView> {
        self.entries.iter().find(|e| &e.txid == txid).cloned()
    }
    fn transaction(&self, _: &TxHash) -> Option<Arc<Tx>> {
        unreachable!("not read")
    }
    fn relatives(&self, txid: &TxHash, which: Relatives) -> Option<Vec<MempoolEntryView>> {
        self.calls.lock().unwrap().push("relatives");
        if !self.entries.iter().any(|e| &e.txid == txid) {
            return None;
        }
        let map = match which {
            Relatives::Ancestors => &self.ancestors,
            Relatives::Descendants => &self.descendants,
        };
        Some(map.get(txid).cloned().unwrap_or_default())
    }
    fn spenders(&self, outpoints: &[OutPoint]) -> Vec<Option<TxHash>> {
        self.calls.lock().unwrap().push("spenders");
        outpoints.iter().map(|op| self.spenders.get(op).copied()).collect()
    }
    fn info(&self) -> MempoolInfo {
        MempoolInfo {
            loaded: self.sequence > 1,
            size: self.entries.len() as u64,
            bytes: 382,
            usage: 1_664,
            total_fee: 20_000,
            max_mempool: 300_000_000,
            min_fee_per_k: self.sequence as i64 * 100,
            min_relay_fee_per_k: 1_000,
            instant_send_min_fee_per_k: 2_000,
            unbroadcast_count: 3,
            pending_asset_unlocks: 2_100_000_000_000_000,
        }
    }
}

#[derive(Default)]
struct Locked(Mutex<Vec<TxHash>>);

impl IsLockView for Locked {
    fn is_locked(&self, txid: &TxHash) -> Result<bool, IsReadFailed> {
        Ok(self.0.lock().unwrap().contains(txid))
    }
    fn lock_count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn has_manager(&self) -> bool {
        unreachable!("mempool commands read no lock by txid")
    }
    fn lock_by_txid(&self, _: &TxHash) -> Result<Option<dash_evo::locks::IsdLock>, IsReadFailed> {
        unreachable!("mempool commands read no lock by txid")
    }
}

struct Dump(MempoolDumpResult);

impl MempoolDump for Dump {
    fn dump_mempool(&self) -> MempoolDumpResult {
        match &self.0 {
            MempoolDumpResult::NoMempool => MempoolDumpResult::NoMempool,
            MempoolDumpResult::NotLoaded => MempoolDumpResult::NotLoaded,
            MempoolDumpResult::Failed => MempoolDumpResult::Failed,
            MempoolDumpResult::Saved(path) => MempoolDumpResult::Saved(path.clone()),
        }
    }
}

/// Internal bytes `first ‥ last`: `lo` sorts first as `uint256`, `hi` first as display hex.
fn hash(first: u8, last: u8) -> TxHash {
    let mut b = [0x33; 32];
    b[0] = first;
    b[31] = last;
    TxHash::from(b)
}

fn lo() -> TxHash {
    hash(0x01, 0x02)
}

fn hi() -> TxHash {
    hash(0x02, 0x01)
}

fn entry(txid: TxHash) -> MempoolEntryView {
    MempoolEntryView {
        txid,
        vsize: 191,
        time: 1_700_000_123,
        height: 101,
        descendant_count: 2,
        descendant_size: 382,
        ancestor_count: 1,
        ancestor_size: 191,
        fee: 10_000,
        modified_fee: -5,
        ancestor_fees: 123_456_789_012,
        descendant_fees: 20_000,
        depends: Vec::new(),
        spent_by: Vec::new(),
        unbroadcast: false,
    }
}

fn server(entries: Vec<MempoolEntryView>, sequence: u64, locked: &[TxHash]) -> RpcServer {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    let pool = FakePool {
        entries,
        sequence,
        ..Default::default()
    };
    register_mempool_commands(
        &server,
        Arc::new(pool),
        Arc::new(Locked(Mutex::new(locked.into()))),
        Arc::new(Dump(MempoolDumpResult::Saved("mempool.dat".into()))),
    );
    server.start();
    server.set_warmup_finished();
    server
}

/// The read commands on `server` over a pool of two entries at sequence 7, the first locked,
/// and that pool and its locks.
pub(crate) fn register_fake_pool(
    server: &RpcServer,
) -> (Arc<dyn MempoolView>, Arc<dyn IsLockView>) {
    let pool: Arc<dyn MempoolView> = Arc::new(FakePool {
        entries: vec![entry(lo()), entry(hi())],
        sequence: 7,
        ..Default::default()
    });
    let islocks: Arc<dyn IsLockView> = Arc::new(Locked(Mutex::new(vec![lo()])));
    let dump = Arc::new(Dump(MempoolDumpResult::NoMempool));
    register_mempool_commands(server, Arc::clone(&pool), Arc::clone(&islocks), dump);
    (pool, islocks)
}

fn dump_server(result: MempoolDumpResult) -> RpcServer {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_mempool_commands(
        &server,
        Arc::new(FakePool {
            entries: Vec::new(),
            sequence: 1,
            ..Default::default()
        }),
        Arc::new(Locked::default()),
        Arc::new(Dump(result)),
    );
    server.start();
    server.set_warmup_finished();
    server
}

#[test]
fn savemempool_maps_dump_outcomes() {
    let call = |result| {
        let server = dump_server(result);
        call_method(&server, "savemempool", "[]")
    };
    assert_eq!(
        call(MempoolDumpResult::NoMempool),
        Err((RPC_CLIENT_MEMPOOL_DISABLED, "Mempool disabled or instance not found".into()))
    );
    assert_eq!(
        call(MempoolDumpResult::NotLoaded),
        Err((RPC_MISC_ERROR, "The mempool was not loaded yet".into()))
    );
    assert_eq!(
        call(MempoolDumpResult::Failed),
        Err((RPC_MISC_ERROR, "Unable to dump mempool to disk".into()))
    );
    assert_eq!(
        call(MempoolDumpResult::Saved("/tmp/mempool.dat".into())),
        Ok(r#"{"filename":"/tmp/mempool.dat"}"#.into())
    );
}

#[test]
fn savemempool_refuses_an_argument() {
    let server = dump_server(MempoolDumpResult::Saved("mempool.dat".into()));
    let help = dash_rpc_spec::command("savemempool").unwrap().help.to_owned();
    assert_eq!(call_method(&server, "savemempool", "[true]"), Err((RPC_MISC_ERROR, help)));
}

fn call(server: &RpcServer, params: &str) -> Result<String, (i32, String)> {
    call_method(server, "getrawmempool", params)
}

fn call_method(server: &RpcServer, method: &str, params: &str) -> Result<String, (i32, String)> {
    server
        .execute(&JsonRpcRequest {
            method: method.into(),
            params: UniValue::read(params.as_bytes()).expect("JSON"),
            ..Default::default()
        })
        .map(|v| v.write())
        .map_err(|e| {
            let code = e.code();
            match e {
                RpcError::Json {
                    message,
                    ..
                }
                | RpcError::Type(message)
                | RpcError::Runtime(message) => (code, message),
            }
        })
}

fn keys(json: &str) -> BTreeSet<String> {
    match UniValue::read(json.as_bytes()).unwrap() {
        UniValue::Obj(kv) => kv.into_iter().map(|(k, _)| k).collect(),
        UniValue::Arr(a) => a.iter().map(|v| v.get_str().unwrap().to_owned()).collect(),
        v => panic!("{}", v.write()),
    }
}

/// The two orders differ for [`lo`] and [`hi`], and `TxHash`'s `Ord` is `uint256 <`.
#[test]
fn the_fixture_hashes_order_differently_as_bytes_and_as_hex() {
    assert!(lo() < hi());
    assert!(hi().to_string() < lo().to_string());
    assert_eq!(lo().to_string(), format!("02{}01", "33".repeat(30)));
}

/// The server's checks: at most two arguments (-1 with the help), each a bool or null (-3);
/// named arguments by Core's names.
// Core: rpc/mempool.cpp:354-366, rpc/util.cpp:525-551, 622-632, 714-758
#[test]
fn arguments_are_two_optional_bools() {
    let s = server(vec![entry(lo())], 5, &[]);
    let help = dash_rpc_spec::command("getrawmempool").unwrap().help.to_owned();
    assert_eq!(call(&s, "[false, false, 1]"), Err((RPC_MISC_ERROR, help)));
    let wrong = |pos: &str, got: &str| {
        let mut o = UniValue::new_object();
        o.push_kv_end(pos, format!("JSON value of type {got} is not of expected type bool").into());
        Err((RPC_TYPE_ERROR, format!("Wrong type passed:\n{}", o.write_pretty(4, 0))))
    };
    assert_eq!(call(&s, "[1]"), wrong("Position 1 (verbose)", "number"));
    assert_eq!(call(&s, "[false, \"true\"]"), wrong("Position 2 (mempool_sequence)", "string"));
    let plain = format!("[\"{}\"]", lo());
    for params in ["[]", "[null]", "[false]", "[null, null]", "[false, false]", "{}"] {
        assert_eq!(call(&s, params).as_deref(), Ok(plain.as_str()), "{params}");
    }
    let with_sequence = format!("{{\"txids\":[\"{}\"],\"mempool_sequence\":5}}", lo());
    for params in ["[false, true]", "[null, true]", "{\"mempool_sequence\": true}"] {
        assert_eq!(call(&s, params).as_deref(), Ok(with_sequence.as_str()), "{params}");
    }
    assert_eq!(keys(&call(&s, "{\"verbose\": true}").unwrap()), keys(&plain));
}

/// Verbose with the sequence is refused, before any read of the pool.
// Core: rpc/mempool.cpp:317-320
#[test]
fn verbose_with_a_sequence_is_an_invalid_parameter() {
    let s = server(vec![entry(lo())], 5, &[]);
    let refused = Err((
        RPC_INVALID_PARAMETER,
        "Verbose results cannot contain mempool sequence values.".to_owned(),
    ));
    assert_eq!(call(&s, "[true, true]"), refused);
    assert_eq!(call(&s, "{\"verbose\": true, \"mempool_sequence\": true}"), refused);
}

/// A fresh, empty pool: `[]`, `{}`, and sequence 1.
// Core: txmempool.h:337
#[test]
fn an_empty_pool() {
    let s = server(Vec::new(), 1, &[]);
    assert_eq!(call(&s, "[]").as_deref(), Ok("[]"));
    assert_eq!(call(&s, "[true]").as_deref(), Ok("{}"));
    assert_eq!(call(&s, "[false, true]").as_deref(), Ok("{\"txids\":[],\"mempool_sequence\":1}"));
}

/// Both shapes list the same set, every entry keyed by its txid's display hex.
// Core: rpc/mempool.cpp:321-347
#[test]
fn both_shapes_list_the_same_txids() {
    let s = server(vec![entry(hi()), entry(lo())], 9, &[]);
    let plain = keys(&call(&s, "[]").unwrap());
    let want: BTreeSet<String> = [lo(), hi()].iter().map(ToString::to_string).collect();
    assert_eq!(plain, want);
    assert_eq!(keys(&call(&s, "[true]").unwrap()), want);
}

/// One entry, every field in `entryToJSON`'s order: amounts as `ValueFromAmount` (a negative
/// modified fee too), `depends` as a set of hex strings (deduplicated, display-hex order),
/// `spentby` in `uint256` order, `instantlock` as the string `IsLocked` prints and
/// `unbroadcast` as the pool's flag.
// Core: rpc/mempool.cpp:268-313, kernel/mempool_entry.h:39-52, core_write.cpp:35-46
#[test]
fn a_verbose_entry_follows_entry_to_json() {
    let child = hash(0x00, 0xff);
    let mut e = entry(child);
    e.depends = vec![lo(), hi(), lo()];
    e.spent_by = vec![hi(), lo()];
    e.unbroadcast = true;
    let s = server(vec![e.clone()], 1, &[child]);
    let body = |deps: [TxHash; 2], kids: [TxHash; 2], locked: &str, unbroadcast: bool| {
        format!(
            "{{\"{child}\":{{\"vsize\":191,\"time\":1700000123,\"height\":101,\
             \"descendantcount\":2,\"descendantsize\":382,\"ancestorcount\":1,\
             \"ancestorsize\":191,\"fees\":{{\"base\":0.00010000,\"modified\":-0.00000005,\
             \"ancestor\":1234.56789012,\"descendant\":0.00020000}},\
             \"depends\":[\"{}\",\"{}\"],\"spentby\":[\"{}\",\"{}\"],\
             \"instantlock\":\"{locked}\",\"unbroadcast\":{unbroadcast}}}}}",
            deps[0], deps[1], kids[0], kids[1]
        )
    };
    assert_eq!(call(&s, "[true]"), Ok(body([hi(), lo()], [lo(), hi()], "true", true)));
    e.unbroadcast = false;
    let s = server(vec![e], 1, &[]);
    assert_eq!(call(&s, "[true]"), Ok(body([hi(), lo()], [lo(), hi()], "false", false)));
}

/// `getmempoolinfo` takes no argument (-1 with the help) and lists the pool's figures in
/// `MempoolInfoToJSON`'s order: amounts as `ValueFromAmount`, `mempoolminfee` the larger of
/// `GetMinFee()` and the minimum relay feerate, `instantsendminfee` between that and
/// `instantsendlocks`.
// Core: v24.0.5 src/rpc/mempool.cpp:669-675, core_write.cpp:35-46
#[test]
fn mempool_info_follows_mempool_info_to_json() {
    let s = server(vec![entry(lo()), entry(hi())], 1, &[lo()]);
    let help = dash_rpc_spec::command("getmempoolinfo").unwrap().help.to_owned();
    assert_eq!(call_method(&s, "getmempoolinfo", "[true]"), Err((RPC_MISC_ERROR, help)));
    let body = |loaded: bool, min_fee: &str, locks: u32| {
        format!(
            "{{\"loaded\":{loaded},\"size\":2,\"bytes\":382,\"usage\":1664,\
             \"total_fee\":0.00020000,\"maxmempool\":300000000,\"mempoolminfee\":{min_fee},\
             \"minrelaytxfee\":0.00001000,\"instantsendminfee\":0.00002000,\
             \"instantsendlocks\":{locks},\"unbroadcastcount\":3,\
             \"pendingassetunlocks\":21000000.00000000}}"
        )
    };
    assert_eq!(call_method(&s, "getmempoolinfo", "[]"), Ok(body(false, "0.00001000", 1)));
    let s = server(vec![entry(lo()), entry(hi())], 11, &[]);
    assert_eq!(call_method(&s, "getmempoolinfo", "{}"), Ok(body(true, "0.00001100", 0)));
}

// Core: v24.0.2 src/rpc/mempool.cpp:540-575
#[test]
fn getmempoolentry_returns_entry_or_not_found_or_bad_txid() {
    let child = hash(0x00, 0xff);
    let mut e = entry(child);
    e.depends = vec![lo(), hi(), lo()];
    e.spent_by = vec![hi(), lo()];
    e.unbroadcast = true;
    let s = server(vec![e], 1, &[child]);

    let help = dash_rpc_spec::command("getmempoolentry").unwrap().help.to_owned();
    assert_eq!(call_method(&s, "getmempoolentry", "[]"), Err((RPC_MISC_ERROR, help.clone())));
    assert_eq!(
        call_method(&s, "getmempoolentry", &format!(r#"["{child}","extra"]"#)),
        Err((RPC_MISC_ERROR, help))
    );
    assert_eq!(call_method(&s, "getmempoolentry", "[1]").unwrap_err().0, RPC_TYPE_ERROR);

    assert_eq!(
        call_method(&s, "getmempoolentry", r#"["11"]"#),
        Err((RPC_INVALID_PARAMETER, "parameter 1 must be of length 64 (not 2, for '11')".into()))
    );
    let bad_hex = "g".repeat(64);
    assert_eq!(
        call_method(&s, "getmempoolentry", &format!(r#"["{bad_hex}"]"#)),
        Err((
            RPC_INVALID_PARAMETER,
            format!("parameter 1 must be hexadecimal string (not '{bad_hex}')")
        ))
    );

    assert_eq!(
        call_method(&s, "getmempoolentry", &format!(r#"["{}"]"#, lo())),
        Err((RPC_INVALID_ADDRESS_OR_KEY, "Transaction not in mempool".into()))
    );

    let want = format!(
        "{{\"vsize\":191,\"time\":1700000123,\"height\":101,\
         \"descendantcount\":2,\"descendantsize\":382,\"ancestorcount\":1,\
         \"ancestorsize\":191,\"fees\":{{\"base\":0.00010000,\"modified\":-0.00000005,\
         \"ancestor\":1234.56789012,\"descendant\":0.00020000}},\
         \"depends\":[\"{}\",\"{}\"],\"spentby\":[\"{}\",\"{}\"],\
         \"instantlock\":\"true\",\"unbroadcast\":true}}",
        hi(),
        lo(),
        lo(),
        hi()
    );
    assert_eq!(call_method(&s, "getmempoolentry", &format!(r#"["{child}"]"#)), Ok(want.clone()));
    assert_eq!(call_method(&s, "getmempoolentry", &format!(r#"{{"txid":"{child}"}}"#)), Ok(want));
}

/// InstantSend's store read failing: `IsLocked` throws, the count answers.
struct Failing;

const THROWN: &str = "Fatal LevelDB error: Corruption: bad block";

impl IsLockView for Failing {
    fn is_locked(&self, _: &TxHash) -> Result<bool, IsReadFailed> {
        Err(IsReadFailed(THROWN.into()))
    }
    fn lock_count(&self) -> usize {
        7
    }
    fn has_manager(&self) -> bool {
        true
    }
    fn lock_by_txid(&self, _: &TxHash) -> Result<Option<dash_evo::locks::IsdLock>, IsReadFailed> {
        Err(IsReadFailed(THROWN.into()))
    }
}

/// A failed `IsLocked` read leaves `getrawmempool` verbose and `getmempoolentry` as Core's
/// dispatcher leaves a `dbwrapper_error`; the txid list and `getmempoolinfo` read no lock.
// Core: v24.0.2 src/rpc/mempool.cpp:311, src/rpc/server.cpp:540-541
#[test]
fn a_failed_lock_read_is_a_misc_error() {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    let pool = FakePool {
        entries: vec![entry(lo())],
        sequence: 3,
        ..Default::default()
    };
    register_mempool_commands(
        &server,
        Arc::new(pool),
        Arc::new(Failing),
        Arc::new(Dump(MempoolDumpResult::Saved("mempool.dat".into()))),
    );
    server.start();
    server.set_warmup_finished();
    let thrown = Err((RPC_MISC_ERROR, THROWN.to_owned()));
    assert_eq!(call(&server, "[true]"), thrown);
    assert_eq!(call_method(&server, "getmempoolentry", &format!(r#"["{}"]"#, lo())), thrown);
    assert_eq!(call(&server, "[]"), Ok(format!(r#"["{}"]"#, lo())));
    let info = call_method(&server, "getmempoolinfo", "[]").expect("an answer");
    assert!(info.contains(r#""instantsendlocks":7"#), "{info}");
}

fn server_with_pool(pool: Arc<FakePool>, islocks: Arc<dyn IsLockView>) -> RpcServer {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_mempool_commands(
        &server,
        pool,
        islocks,
        Arc::new(Dump(MempoolDumpResult::Saved("mempool.dat".into()))),
    );
    server.start();
    server.set_warmup_finished();
    server
}

// Core: v24.0.7 src/rpc/mempool.cpp:408-538
#[test]
fn relatives_checks_verbose_before_txid_and_refuses_bad_params() {
    let pool = Arc::new(FakePool {
        entries: vec![entry(lo())],
        ..Default::default()
    });
    let s = server_with_pool(Arc::clone(&pool), Arc::new(Locked::default()));
    let bad_hex = "g".repeat(64);
    for (method, which) in [
        ("getmempoolancestors", Relatives::Ancestors),
        ("getmempooldescendants", Relatives::Descendants),
    ] {
        let help = dash_rpc_spec::command(method).unwrap().help.to_owned();
        assert_eq!(call_method(&s, method, "[]"), Err((RPC_MISC_ERROR, help.clone())));
        assert_eq!(
            call_method(&s, method, &format!(r#"["{}",false,"extra"]"#, lo())),
            Err((RPC_MISC_ERROR, help))
        );
        assert_eq!(call_method(&s, method, "[1]").unwrap_err().0, RPC_TYPE_ERROR);
        assert_eq!(call_method(&s, method, r#"["bad", 1]"#).unwrap_err().0, RPC_TYPE_ERROR);
        let raw_bad = UniValue::read(br#"["bad", 1]"#).unwrap();
        let err = get_mempool_relatives(&*pool, &Locked::default(), &raw_bad, which).unwrap_err();
        assert_eq!(err.code(), RPC_TYPE_ERROR);
        assert_eq!(
            call_method(&s, method, r#"["11"]"#),
            Err((
                RPC_INVALID_PARAMETER,
                "parameter 1 must be of length 64 (not 2, for '11')".into()
            ))
        );
        assert_eq!(
            call_method(&s, method, &format!(r#"["{bad_hex}"]"#)),
            Err((
                RPC_INVALID_PARAMETER,
                format!("parameter 1 must be hexadecimal string (not '{bad_hex}')")
            ))
        );
        assert!(pool.calls.lock().unwrap().is_empty(), "{method}: no pool call on bad params");
        assert_eq!(
            call_method(&s, method, &format!(r#"["{}"]"#, hi())),
            Err((RPC_INVALID_ADDRESS_OR_KEY, "Transaction not in mempool".into()))
        );
        assert_eq!(*pool.calls.lock().unwrap(), ["relatives"]);
        pool.calls.lock().unwrap().clear();
    }
}

// Core: v24.0.7 src/rpc/mempool.cpp:408-538
#[test]
fn relatives_shapes_in_txid_order_and_propagate_lock_errors() {
    let target = hash(0x00, 0xff);
    let isolated = hash(0x04, 0x05);
    let mut e_hi = entry(hi());
    e_hi.unbroadcast = true;
    let e_lo = entry(lo());
    let pool = Arc::new(FakePool {
        entries: vec![entry(target), entry(isolated)],
        ancestors: BTreeMap::from([(target, vec![e_lo.clone(), e_hi.clone()])]),
        descendants: BTreeMap::from([(target, vec![e_hi.clone()])]),
        ..Default::default()
    });
    let s = server_with_pool(Arc::clone(&pool), Arc::new(Locked(Mutex::new(vec![lo()]))));

    let anc_plain = format!(r#"["{}","{}"]"#, lo(), hi());
    for params in [
        format!(r#"["{target}"]"#),
        format!(r#"["{target}", null]"#),
        format!(r#"["{target}", false]"#),
        format!(r#"{{"txid":"{target}"}}"#),
        format!(r#"{{"txid":"{target}","verbose":false}}"#),
    ] {
        assert_eq!(call_method(&s, "getmempoolancestors", &params), Ok(anc_plain.clone()));
    }
    let desc_plain = format!(r#"["{}"]"#, hi());
    assert_eq!(
        call_method(&s, "getmempooldescendants", &format!(r#"["{target}"]"#)),
        Ok(desc_plain.clone())
    );
    assert_eq!(
        call_method(&s, "getmempoolancestors", &format!(r#"["{isolated}"]"#)),
        Ok("[]".into())
    );
    assert_eq!(
        call_method(&s, "getmempooldescendants", &format!(r#"["{isolated}",true]"#)),
        Ok("{}".into())
    );

    let hi_body = format!(
        "\"{}\":{{\"vsize\":191,\"time\":1700000123,\"height\":101,\
         \"descendantcount\":2,\"descendantsize\":382,\"ancestorcount\":1,\
         \"ancestorsize\":191,\"fees\":{{\"base\":0.00010000,\"modified\":-0.00000005,\
         \"ancestor\":1234.56789012,\"descendant\":0.00020000}},\
         \"depends\":[],\"spentby\":[],\"instantlock\":\"false\",\"unbroadcast\":true}}",
        hi()
    );
    let lo_body = format!(
        "\"{}\":{{\"vsize\":191,\"time\":1700000123,\"height\":101,\
         \"descendantcount\":2,\"descendantsize\":382,\"ancestorcount\":1,\
         \"ancestorsize\":191,\"fees\":{{\"base\":0.00010000,\"modified\":-0.00000005,\
         \"ancestor\":1234.56789012,\"descendant\":0.00020000}},\
         \"depends\":[],\"spentby\":[],\"instantlock\":\"true\",\"unbroadcast\":false}}",
        lo()
    );
    assert_eq!(
        call_method(&s, "getmempoolancestors", &format!(r#"["{target}",true]"#)),
        Ok(format!("{{{lo_body},{hi_body}}}"))
    );
    assert_eq!(
        call_method(
            &s,
            "getmempooldescendants",
            &format!(r#"{{"txid":"{target}","verbose":true}}"#)
        ),
        Ok(format!("{{{hi_body}}}"))
    );

    let failing = server_with_pool(Arc::clone(&pool), Arc::new(Failing));
    let thrown = Err((RPC_MISC_ERROR, THROWN.to_owned()));
    assert_eq!(
        call_method(&failing, "getmempoolancestors", &format!(r#"["{target}",true]"#)),
        thrown
    );
    assert_eq!(
        call_method(&failing, "getmempooldescendants", &format!(r#"["{target}",true]"#)),
        thrown
    );
    assert_eq!(
        call_method(&failing, "getmempoolancestors", &format!(r#"["{target}"]"#)),
        Ok(anc_plain)
    );
    assert_eq!(
        call_method(&failing, "getmempooldescendants", &format!(r#"["{target}"]"#)),
        Ok(desc_plain)
    );
}

// Core: v24.0.7 src/rpc/mempool.cpp:577-657; src/rpc/util.cpp:41-66
#[test]
fn gettxspendingprevout_refuses_bad_inputs_before_reading_pool() {
    let pool = Arc::new(FakePool::default());
    let s = server_with_pool(Arc::clone(&pool), Arc::new(Locked::default()));
    let help = dash_rpc_spec::command("gettxspendingprevout").unwrap().help.to_owned();
    assert_eq!(call_method(&s, "gettxspendingprevout", "[]"), Err((RPC_MISC_ERROR, help.clone())));
    assert_eq!(call_method(&s, "gettxspendingprevout", "[[],[]]"), Err((RPC_MISC_ERROR, help)));
    assert_eq!(call_method(&s, "gettxspendingprevout", "[1]").unwrap_err().0, RPC_TYPE_ERROR);
    assert_eq!(call_method(&s, "gettxspendingprevout", "[{}]").unwrap_err().0, RPC_TYPE_ERROR);

    let good = lo();
    let bad_hex = "g".repeat(64);
    let cases = [
        ("[[]]".into(), RPC_INVALID_PARAMETER, "Invalid parameter, outputs are missing".into()),
        (
            "[[1]]".into(),
            RPC_TYPE_ERROR,
            "JSON value of type number is not of expected type object".into(),
        ),
        ("[[{}]]".into(), RPC_TYPE_ERROR, "Missing txid".into()),
        (r#"[[{"vout":0}]]"#.into(), RPC_TYPE_ERROR, "Missing txid".into()),
        (format!(r#"[ [{{"txid":"{good}"}}] ]"#), RPC_TYPE_ERROR, "Missing vout".into()),
        (r#"[[{"txid":null,"vout":0}]]"#.into(), RPC_TYPE_ERROR, "Missing txid".into()),
        (
            format!(r#"[ [{{"txid":"{good}","vout":null}}] ]"#),
            RPC_TYPE_ERROR,
            "Missing vout".into(),
        ),
        (
            r#"[[{"txid":1,"vout":0}]]"#.into(),
            RPC_TYPE_ERROR,
            "JSON value of type number for field txid is not of expected type string".into(),
        ),
        (
            r#"[[{"txid":1}]]"#.into(),
            RPC_TYPE_ERROR,
            "JSON value of type number for field txid is not of expected type string".into(),
        ),
        (r#"[[{"extra":1}]]"#.into(), RPC_TYPE_ERROR, "Missing txid".into()),
        (
            format!(r#"[ [{{"txid":"{good}","vout":"0"}}] ]"#),
            RPC_TYPE_ERROR,
            "JSON value of type string for field vout is not of expected type number".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":0,"extra":1}}] ]"#),
            RPC_TYPE_ERROR,
            "Unexpected key extra".into(),
        ),
        (
            r#"[[{"txid":"11","vout":0}]]"#.into(),
            RPC_INVALID_PARAMETER,
            "txid must be of length 64 (not 2, for '11')".into(),
        ),
        (
            r#"[[{"txid":"11","vout":-1}]]"#.into(),
            RPC_INVALID_PARAMETER,
            "txid must be of length 64 (not 2, for '11')".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{bad_hex}","vout":0}}] ]"#),
            RPC_INVALID_PARAMETER,
            format!("txid must be hexadecimal string (not '{bad_hex}')"),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":-1}}] ]"#),
            RPC_INVALID_PARAMETER,
            "Invalid parameter, vout cannot be negative".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":1.5}}] ]"#),
            RPC_MISC_ERROR,
            "JSON integer out of range".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":2147483648}}] ]"#),
            RPC_MISC_ERROR,
            "JSON integer out of range".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":-2147483649}}] ]"#),
            RPC_MISC_ERROR,
            "JSON integer out of range".into(),
        ),
        (
            format!(r#"[ [{{"txid":"{good}","vout":0}},{{"txid":"{good}","vout":-1}}] ]"#),
            RPC_INVALID_PARAMETER,
            "Invalid parameter, vout cannot be negative".into(),
        ),
    ];
    for (params, code, msg) in cases {
        assert_eq!(call_method(&s, "gettxspendingprevout", &params), Err((code, msg)), "{params}");
    }
    assert!(pool.calls.lock().unwrap().is_empty(), "no pool read on any invalid element");
}

// Core: v24.0.7 src/rpc/mempool.cpp:636-654
#[test]
fn gettxspendingprevout_keeps_order_and_duplicates_and_omits_unspent() {
    let spender = hash(0x09, 0x08);
    let pool = Arc::new(FakePool {
        spenders: BTreeMap::from([(OutPoint::new(lo(), 0), spender)]),
        ..Default::default()
    });
    let s = server_with_pool(Arc::clone(&pool), Arc::new(Locked::default()));
    let list = format!(
        r#"[{{"txid":"{}","vout":0}},{{"txid":"{}","vout":2}},{{"txid":"{}","vout":0}},{{"txid":"{}","vout":1}}]"#,
        lo(),
        hi(),
        lo(),
        lo()
    );
    let want = format!(
        r#"[{{"txid":"{}","vout":0,"spendingtxid":"{spender}"}},{{"txid":"{}","vout":2}},{{"txid":"{}","vout":0,"spendingtxid":"{spender}"}},{{"txid":"{}","vout":1}}]"#,
        lo(),
        hi(),
        lo(),
        lo()
    );
    assert_eq!(call_method(&s, "gettxspendingprevout", &format!("[{list}]")), Ok(want.clone()));
    assert_eq!(
        call_method(&s, "gettxspendingprevout", &format!(r#"{{"outputs":{list}}}"#)),
        Ok(want)
    );
    assert_eq!(*pool.calls.lock().unwrap(), ["spenders", "spenders"]);
}
