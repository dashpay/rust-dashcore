//! The JSON-only endpoints: Core's statuses and texts, and equality with the RPCs.

use std::sync::{Arc, Mutex};

use super::*;
use crate::blockchain::tests::{
    EHF_UNREADABLE, Live, call_method, hash, register_fake_state, rest_server,
};
use crate::mempool::tests::register_fake_pool;
use crate::rest::blocks::tests::{Txs, assert_no_chainman, call, calls, err, text};
use crate::server::RpcServer;
use crate::testutil::FakeControl;

/// The REST context over a loaded chain or none, and a table of the chain state and mempool
/// commands over the pool REST reads.
fn context(loaded: bool) -> (Arc<RpcServer>, Arc<Mutex<Live>>, RestContext) {
    let (_, live, ctx) = rest_server(3, loaded, Arc::new(Txs::default()));
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_fake_state(&server, loaded);
    let (pool, islocks) = register_fake_pool(&server);
    server.start();
    server.set_warmup_finished();
    let ctx = RestContext {
        server: Arc::clone(&server),
        mempool: Some(pool),
        islocks,
        ..ctx
    };
    (server, live, ctx)
}

fn json(value: UniValue) -> RestResult {
    Ok(RestReply::json(&value))
}

fn json_only() -> RestResult {
    err(404, "output format not found (available: json)")
}

/// `rest_chaininfo`: `getblockchaininfo`'s result, whatever precedes the suffix; its error is
/// a `500` with its message.
// Core: v24.0.3 src/rest.cpp:614-636
#[test]
fn rest_chaininfo_is_getblockchaininfo() {
    let (server, _, ctx) = context(true);
    let at = |part: &str| call(&ctx, rest_chaininfo, "/rest/chaininfo", part);
    let rpc = call_method(&server, "getblockchaininfo", "[]").unwrap();
    assert!(rpc.write().contains(r#""softforks""#));
    assert_eq!(at(".json"), json(rpc.clone()));
    assert_eq!(at(".json").unwrap().content_type, "application/json");
    assert_eq!(at("/x.json?y=1"), json(rpc));
    for part in [".bin", ".hex", "", ".txt", ".json&x=1"] {
        assert_eq!(at(part), json_only(), "{part}");
    }
    let (_, _, unloaded) = context(false);
    assert_eq!(
        call(&unloaded, rest_chaininfo, "/rest/chaininfo", ".json"),
        err(500, "Node chainman not found")
    );
}

/// `rest_deploymentinfo`: json only, then without a hash `getdeploymentinfo`'s result at the
/// tip; with one the hash, the chainman and the block index, then the command's result at that
/// block, whose errors are `500`s with their message.
// Core: v24.0.3 src/rest.cpp:640-684
#[test]
fn rest_deploymentinfo_is_getdeploymentinfo() {
    let (server, live, ctx) = context(true);
    let slash = |part: &str| call(&ctx, rest_deploymentinfo, "/rest/deploymentinfo/", part);
    let bare = |part: &str| call(&ctx, rest_deploymentinfo, "/rest/deploymentinfo", part);
    let tip = call_method(&server, "getdeploymentinfo", "[]").unwrap();
    assert_eq!(bare(".json"), json(tip.clone()));
    assert_eq!(slash(".json"), json(tip));

    let h5 = hash(5);
    live.lock().unwrap().indexed = true;
    calls(&live);
    let at5 = call_method(&server, "getdeploymentinfo", &format!(r#"["{h5}"]"#)).unwrap();
    assert!(at5.write().contains(&format!(r#""hash":"{h5}""#)));
    assert_eq!(slash(&format!("{h5}.json")), json(at5));
    assert_eq!(calls(&live), [format!("lookup {h5}")]);

    let unknown = hash(150);
    assert_eq!(slash(&format!("{unknown}.json")), err(500, "Block not found"));
    let ehf = hash(EHF_UNREADABLE);
    assert_eq!(slash(&format!("{ehf}.json")), err(500, "failed-getehfforblock-read"));
    live.lock().unwrap().indexed = false;
    assert_eq!(slash(&format!("{h5}.json")), err(400, "Block not found"));
    assert_eq!(slash("xyz.json"), err(400, "Invalid hash: xyz"));
    assert_eq!(bare("xyz.json"), err(400, "Invalid hash: xyz"));
    for part in [format!("{h5}.bin"), format!("{h5}.hex"), format!("{h5}"), "zz.hex".to_owned()] {
        assert_eq!(slash(&part), json_only(), "{part}");
    }

    let (_, _, unloaded) = context(false);
    let at = |part: &str| call(&unloaded, rest_deploymentinfo, "/rest/deploymentinfo/", part);
    assert_no_chainman(at(&format!("{h5}.json")));
    assert_eq!(at("zz.json"), err(400, "Invalid hash: zz"));
    assert_eq!(at(".json"), err(500, "Node chainman not found"));
}

/// `rest_mempool`: the path, then the pool, then json only. `info` is `getmempoolinfo`'s
/// producer; `contents` `getrawmempool`'s, with `verbose` (default true) and
/// `mempool_sequence` (default false), each exactly `true` or `false` and not both true.
// Core: v24.0.3 src/rest.cpp:109-117, 686-743
#[test]
fn rest_mempool_is_the_mempool_commands() {
    let (server, _, ctx) = context(true);
    let at = |part: &str| call(&ctx, rest_mempool, "/rest/mempool/", part);
    let rpc = |params: &str| json(call_method(&server, "getrawmempool", params).unwrap());
    assert_eq!(at("info.json"), json(call_method(&server, "getmempoolinfo", "[]").unwrap()));
    assert!(text(&at("info.json").unwrap()).contains(r#""instantsendlocks":1"#));
    let verbose = at("contents.json").unwrap();
    assert_eq!(Ok(verbose.clone()), rpc("[true]"));
    assert!(text(&verbose).contains(r#""instantlock":"true""#), "{}", text(&verbose));
    assert_eq!(at("contents.json?verbose=true&mempool_sequence=false"), rpc("[true, false]"));
    assert_eq!(at("contents.json?verbose=false"), rpc("[false]"));
    let sequenced = at("contents.json?verbose=false&mempool_sequence=true");
    assert_eq!(sequenced, rpc("[false, true]"));
    assert!(text(&sequenced.unwrap()).contains(r#""mempool_sequence":7"#));
    assert_eq!(at("info.json?verbose=x&mempool_sequence=%"), at("info.json"));

    let verbose_text = r#"The "verbose" query parameter must be either "true" or "false"."#;
    let sequence_text =
        r#"The "mempool_sequence" query parameter must be either "true" or "false"."#;
    let both =
        r#"Verbose results cannot contain mempool sequence values. (hint: set "verbose=false")"#;
    for (query, want) in [
        ("verbose=TRUE", verbose_text),
        ("verbose=1", verbose_text),
        ("verbose=", verbose_text),
        ("verbose=x&mempool_sequence=x", verbose_text),
        ("mempool_sequence=yes", sequence_text),
        ("verbose=false&mempool_sequence=0", sequence_text),
        ("mempool_sequence=true", both),
        ("verbose=true&mempool_sequence=true", both),
        ("verbose=%", "URI parsing failed, it likely contained RFC 3986 invalid characters"),
    ] {
        assert_eq!(at(&format!("contents.json?{query}")), err(400, want), "{query}");
    }
    let path = "Invalid URI format. Expected /rest/mempool/<info|contents>.json";
    for part in ["", "foo.json", "info/x.json", "Info.json", "contents.json.bin", "contents.txt"] {
        assert_eq!(at(part), err(400, path), "{part}");
    }
    for part in ["info", "info.bin", "contents.hex", "contents?verbose=x"] {
        assert_eq!(at(part), json_only(), "{part}");
    }

    let none = RestContext {
        mempool: None,
        ..context(true).2
    };
    let at = |part: &str| call(&none, rest_mempool, "/rest/mempool/", part);
    for part in ["info.json", "contents.json?verbose=x", "info.bin"] {
        assert_eq!(at(part), err(404, "Mempool disabled or instance not found"), "{part}");
    }
    assert_eq!(at("x.json"), err(400, path));
}
