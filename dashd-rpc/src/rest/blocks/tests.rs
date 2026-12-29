//! The block and transaction endpoints over the blockchain tests' fake chainman: Core's statuses
//! and texts, and byte equality with the RPCs that share their producers.

use std::sync::{Arc, Mutex};

use dash_consensus::coins::BlockUndo;
use dash_primitives::{Transaction, TxHash};

use super::super::{Endpoint, RestContext, RestReply, RestRequest, RestResult, URI_PREFIXES};
use super::*;
use crate::blockchain::tests::{
    HASH_7, Live, block_with, call_method, facts, hash, rest_server, spend_hex, spend_undo, tx_json,
};
use crate::indexes::{BlockFilterRead, FilterHeaders, IndexSummary, RetrievedTx, TxLookup};
use crate::server::RpcServer;

/// dashd v24.0.0-rc.4's regtest transactions (`tests/data/txtouniv`): a ProRegTx version 1, with
/// a legacy BLS operator key.
const PROREG_LEGACY: &str = "03000100013118ec8dedecc1df85567ba6ffae8627dee61109e2ce108a5eff313f4336acd2000000006a4730\
     4402202bffee63e2616a64ab4ed80a803f12441f08b87ec132cac65b5f0b2ad4c475ed022071300abaf15f3f\
     cb3771524c6870d1b4d1c12e854cb8c31d6a52ca529864c1e101210274164758f3273c97c631642c6b628a65\
     70aefd47b79e160f79200869a3095452feffffff0122dff505000000001976a914a0a3a70e79820c4a0b2187\
     58d80f0c0e535f65df88ac00000000fd12010100000000003118ec8dedecc1df85567ba6ffae8627dee61109\
     e2ce108a5eff313f4336acd20200000000000000000000000000ffff7f000001317ed0c0d5104d7e7c727343\
     2d1ed3d7adbadb4ad230806365544526006eae3eb7be11e75788c93401a637a31e637946dde8f16fccf46840\
     bae5ff7dcf03cb458120abba731885ca010975bbda0991dea4b1280da8026ee620e2c8001976a9148d3c9fb9\
     eba9d6b81edbfef05b3e04bdf901c63f88ac557e74264f8f1a7f60897807d50e40c9e58ed078d83a1021af56\
     6d9cc812c378411fb78289376d0a301137a857c90c1311d771f4f185c1140f7f0709420498bdc2795d04178b\
     3471207e7ae93add8fc108a3b3ef4730844d902098a4fd2155f52423";

/// A ProRegTx version 2, with a basic BLS operator key.
const PROREG_BASIC: &str = "030001000115983b6c55854d33c3c26d80c580e8a72445b8af8e8479da2ca68fa699a76ac6010000006a4730\
     44022035b4d7c0d43d2e75ffffea3c4038dc8e41312d1e2e9b8155bec1c43f4962c63b02202b9d99956d8b8f\
     997081e22c64d43cf8bdbb1763c3d20fc2405ed8e582ab2f280121036ecb743947fe9de2cbb61f805df2f800\
     8e59a9e99470fd0eaa9b73f55218e684feffffff0122dff505000000001976a914e82fe1ff9e699615a86daa\
     027734e816803ca85b88ac00000000fd120102000000000015983b6c55854d33c3c26d80c580e8a72445b8af\
     8e8479da2ca68fa699a76ac60200000000000000000000000000ffff7f00000131839c528acdd2faefe61c4c\
     72fbd77268ef82a45efea57d714f42d37cf35c21462f15490645e6b17871ba7552fba0c184d72a7c7aaff12f\
     4c790b90203f4c2e6c0f01972256a6a7c2bb81f3bc1c2d946e3781edc643434319a9bc021976a9141c5d1a51\
     7cf778cafd5925486d7b7007664d994688acee71808c0f8002747ebe73d44a232d9953c3e5ef5b169905d322\
     5057618406274120cd33c5cc6279fc8042701952abc9622a94a5b349cda2edcb07803441f73371d274102950\
     48cb5a8c710b6d30a4bdc2a798fff1158a7e0d8143db6552c967b651";

/// A plain version 2 transaction.
const PLAIN_V2: &str = "02000000011455c29a638dec1c253fbac00fb75e78735e8a469b78002bfec262d2f83045e300000000484730\
     4402201bef52eda59b63a6ab77a3a29d27d52e4d2be06720c7f406bedc6bde40c6c84602203bd78f6be2b1dd\
     80f66b0d5da7873e0c888488a7e09414e9998fabdc212c753101ffffffff018d0daf2f000000001976a91437\
     35527ba3261cf27d259fdb05ffe4fb9a685b6b88ac00000000";

/// The mempool and the txindex, recording each call.
#[derive(Default)]
pub(in crate::rest) struct Txs {
    mempool: Vec<Arc<Transaction>>,
    indexed: Vec<(Arc<Transaction>, BlockHash)>,
    calls: Mutex<Vec<String>>,
}

fn txid_of(tx: &Transaction) -> TxHash {
    Tx::new(tx.clone()).txid()
}

impl TxLookup for Txs {
    fn txindex_ready(&self) -> Option<bool> {
        self.calls.lock().unwrap().push("ready".into());
        Some(true)
    }

    fn get_transaction(&self, block: Option<&BlockHash>, txid: &TxHash) -> Option<RetrievedTx> {
        assert!(block.is_none(), "no block lookup");
        self.calls.lock().unwrap().push(format!("lookup {txid}"));
        if let Some(tx) = self.mempool.iter().find(|tx| txid_of(tx) == *txid) {
            return Some((Arc::clone(tx), None));
        }
        let (tx, hash) = self.indexed.iter().find(|(tx, _)| txid_of(tx) == *txid)?;
        Some((Arc::clone(tx), Some(*hash)))
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        Vec::new()
    }

    fn block_filter(&self, _: Option<&str>, _: Option<&BlockHash>) -> BlockFilterRead {
        unreachable!("no filter endpoint here")
    }

    fn filter_headers(&self, _: &str, _: &[BlockHash]) -> Result<FilterHeaders, BlockFilterRead> {
        unreachable!("no filter endpoint here")
    }
}

pub(in crate::rest) fn server() -> (Arc<RpcServer>, Arc<Mutex<Live>>, RestContext) {
    rest_server(3, true, Arc::new(Txs::default()))
}

pub(in crate::rest) fn call(
    ctx: &RestContext,
    endpoint: Endpoint,
    prefix: &str,
    part: &str,
) -> RestResult {
    endpoint(ctx, &RestRequest::new(&format!("{prefix}{part}"), part, Vec::new()))
}

pub(in crate::rest) fn err(status: u16, message: &str) -> RestResult {
    Err(RestError::new(status, message))
}

pub(in crate::rest) fn text(reply: &RestReply) -> &str {
    std::str::from_utf8(&reply.body).unwrap()
}

fn decode(hex: &str) -> Arc<Transaction> {
    Arc::new(crate::mining::decode_hex_tx(hex).expect("a transaction").raw().clone())
}

pub(in crate::rest) fn calls(live: &Mutex<Live>) -> Vec<String> {
    std::mem::take(&mut live.lock().unwrap().calls)
}

/// `GetChainman`'s `500` for a node with no chainstate manager.
pub(in crate::rest) fn assert_no_chainman(r: RestResult) {
    let e = r.unwrap_err();
    let text = String::from_utf8(e.message).unwrap();
    assert_eq!(e.status, 500, "{text}");
    assert!(text.starts_with("dashd-rpc/src/rest/blocks.rs:"), "{text}");
    assert!(
        text.ends_with(
            " (GetChainman)\nInternal bug detected: Chainman disabled or instance not found!\n\
             You may report this issue here: https://github.com/dashpay/rust-dashcore/issues\n"
        ),
        "{text}"
    );
}

/// Core's table order: each URI goes to the first prefix it starts with, so
/// `/rest/block/notxdetails/` takes its URIs before `/rest/block/`, and `/rest/deploymentinfo/`
/// before `/rest/deploymentinfo`.
// Core: v24.0.3 src/rest.cpp:1048-1064; src/httpserver.cpp:322-338
#[test]
fn the_prefixes_are_cores_in_its_order() {
    let names: Vec<&str> = URI_PREFIXES.iter().map(|(p, _)| *p).collect();
    assert_eq!(
        names,
        [
            "/rest/tx/",
            "/rest/block/notxdetails/",
            "/rest/block/",
            "/rest/blockfilter/",
            "/rest/blockfilterheaders/",
            "/rest/chaininfo",
            "/rest/mempool/",
            "/rest/headers/",
            "/rest/getutxos",
            "/rest/deploymentinfo/",
            "/rest/deploymentinfo",
            "/rest/blockhashbyheight/"
        ]
    );
    let first = |uri: &str| names.iter().position(|p| uri.starts_with(*p));
    assert_eq!(first(&format!("/rest/block/notxdetails/{HASH_7}.json")), Some(1));
    assert_eq!(first(&format!("/rest/block/{HASH_7}.json")), Some(2));
    assert_eq!(first(&format!("/rest/blockfilter/basic/{HASH_7}.json")), Some(3));
    assert_eq!(first(&format!("/rest/blockfilterheaders/basic/{HASH_7}.json")), Some(4));
    assert_eq!(first("/rest/chaininfo.json"), Some(5));
    assert_eq!(first("/rest/mempool/info.json"), Some(6));
    assert_eq!(first("/rest/getutxos/checkmempool/00-0.json"), Some(8));
    assert_eq!(first("/rest/getutxos.bin"), Some(8));
    assert_eq!(first(&format!("/rest/deploymentinfo/{HASH_7}.json")), Some(9));
    assert_eq!(first("/rest/deploymentinfo.json"), Some(10));
    assert_eq!(first("/rest/blockhashbyheight/1.json"), Some(11));
}

/// `rest_tx`: the hash, then the txindex wait, the lookup and the format. `.bin` and `.hex` are
/// the transaction's `core_serialize`, equal to `getrawtransaction`'s hex, and the bin body's
/// double SHA-256 is the txid, for plain transactions and BLS-carrying ProRegTxs, from the
/// mempool and from the txindex. The JSON is `TxToUniv` with the block hash, without
/// `getrawtransaction`'s confirmation and lock fields.
// Core: v24.0.3 src/rest.cpp:745-802
#[test]
fn rest_tx_serves_cores_serialization_and_tx_to_univ() {
    let spend = decode(&spend_hex());
    let proreg = decode(PROREG_LEGACY);
    let plain = decode(PLAIN_V2);
    let proreg_basic = decode(PROREG_BASIC);
    let block = hash(2);
    let txs = Arc::new(Txs {
        mempool: vec![Arc::clone(&spend), Arc::clone(&proreg)],
        indexed: vec![(Arc::clone(&plain), block), (Arc::clone(&proreg_basic), block)],
        ..Txs::default()
    });
    let (server, _, ctx) = rest_server(3, true, Arc::clone(&txs) as _);
    let cases =
        [(&spend, None), (&proreg, None), (&plain, Some(block)), (&proreg_basic, Some(block))];
    for (tx, in_block) in cases {
        let txid = txid_of(tx);
        let at = |suffix: &str| call(&ctx, rest_tx, "/rest/tx/", &format!("{txid}{suffix}"));
        txs.calls.lock().unwrap().clear();
        let bin = at(".bin").unwrap();
        assert_eq!(*txs.calls.lock().unwrap(), ["ready".to_owned(), format!("lookup {txid}")]);
        assert_eq!(bin.content_type, "application/octet-stream");
        assert_eq!(bin.body, tx.core_serialize());
        assert_eq!(TxHash::from(dash_consensus::hash::sha256d(&bin.body)), txid);
        let rpc = call_method(&server, "getrawtransaction", &format!(r#"["{txid}"]"#)).unwrap();
        let hex = at(".hex").unwrap();
        assert_eq!(hex.content_type, "text/plain");
        assert_eq!(text(&hex), format!("{}\n", rpc.get_str().unwrap()));
        let json = at(".json?x=1").unwrap();
        let want = tx_to_univ(
            &Tx::new((**tx).clone()),
            in_block.as_ref(),
            true,
            None,
            TxVerbosity::Details,
            None,
            &tx_json(),
            crate::blockchain::process_bls(&*ctx.chain),
        )
        .unwrap();
        assert_eq!(json.content_type, "application/json");
        assert_eq!(text(&json), want.write() + "\n");
        let verbose = call_method(&server, "getrawtransaction", &format!(r#"["{txid}", 1]"#));
        assert!(verbose.unwrap().write().contains(r#""instantlock""#));
        for key in ["confirmations", "instantlock", "instantlock_internal", "chainlock", "height"] {
            assert!(!text(&json).contains(&format!("\"{key}\"")), "{key}: {}", text(&json));
        }
        assert_eq!(text(&json).contains(&format!(r#""blockhash":"{block}""#)), in_block.is_some());
        assert_eq!(at(""), Err(format_not_found()));
    }
    let unknown = "00".repeat(32);
    assert_eq!(
        call(&ctx, rest_tx, "/rest/tx/", &format!("{unknown}.hex")),
        err(404, &format!("{unknown} not found"))
    );
    assert_eq!(
        call(&ctx, rest_tx, "/rest/tx/", &format!("{unknown}.xyz")),
        err(400, &format!("Invalid hash: {unknown}.xyz"))
    );
    assert_eq!(call(&ctx, rest_tx, "/rest/tx/", "1234.json"), err(400, "Invalid hash: 1234"));
    let short = &unknown[1..];
    assert_eq!(
        call(&ctx, rest_tx, "/rest/tx/", &format!("{short}.bin")),
        err(400, &format!("Invalid hash: {short}"))
    );
}

/// `rest_block`: `.bin` and `.hex` are the raw seam's bytes, unchanged, and the hex equals
/// `getblock` verbosity 0 on a block with a BLS-carrying ProRegTx; the JSON is `getblock`'s at
/// verbosity 3, or 1 for `notxdetails`, and 2 when the block has no undo data. Errors are
/// Core's texts, in its order: the hash, the chainman, the read, then the format.
// Core: v24.0.3 src/rest.cpp:311-394; test/functional/interface_rest.py:483-497
#[test]
fn rest_block_serves_the_stored_bytes_and_get_blocks_json() {
    let (server, live, ctx) = server();
    let b = block_with(&[spend_hex(), PROREG_LEGACY.to_owned()]);
    let entry = spend_undo(1).txs[0].clone();
    {
        let mut l = live.lock().unwrap();
        l.block = Some(Ok((facts(1), Arc::clone(&b))));
        l.undo = Some(BlockUndo {
            txs: vec![entry.clone(), entry],
        });
    }
    let h = HASH_7;
    let ext =
        |suffix: &str| call(&ctx, rest_block_extended, "/rest/block/", &format!("{h}{suffix}"));
    let notx = |suffix: &str| {
        call(&ctx, rest_block_notxdetails, "/rest/block/notxdetails/", &format!("{h}{suffix}"))
    };
    let getblock = |v: u8| call_method(&server, "getblock", &format!(r#"["{h}", {v}]"#)).unwrap();
    calls(&live);
    let hex = ext(".hex").unwrap();
    assert_eq!(text(&hex), format!("{}\n", getblock(0).get_str().unwrap()));
    assert_eq!(calls(&live)[0], format!("raw {h}"));
    assert_eq!(notx(".hex"), Ok(hex));
    let bin = ext(".bin").unwrap();
    assert_eq!(bin.body, b.core_serialize());
    assert!(calls(&live).iter().all(|c| !c.starts_with("block")), "no `read_block` for the bytes");
    live.lock().unwrap().raw = Some(Ok(vec![1, 2, 3]));
    assert_eq!(ext(".bin"), Ok(RestReply::binary(vec![1, 2, 3])));
    assert_eq!(notx(".hex").map(|r| r.body), Ok(b"010203\n".to_vec()));
    live.lock().unwrap().raw = None;

    let json = ext(".json").unwrap();
    assert_eq!(json.content_type, "application/json");
    assert_eq!(text(&json), getblock(3).write() + "\n");
    assert!(text(&json).contains(r#""prevout""#));
    assert_eq!(text(&notx(".json").unwrap()), getblock(1).write() + "\n");
    live.lock().unwrap().undo = None;
    let undone = ext(".json").unwrap();
    assert_eq!(text(&undone), getblock(2).write() + "\n");
    assert!(!text(&undone).contains(r#""prevout""#));

    calls(&live);
    assert_eq!(ext(""), Err(format_not_found()));
    assert_eq!(calls(&live), [format!("block {h}")]);
    for (read, message) in [
        (BlockReadError::NotFound, format!("{h} not found")),
        (BlockReadError::NotOnDisk, format!("{h} not found")),
        (BlockReadError::Pruned, format!("{h} not available (pruned data)")),
    ] {
        live.lock().unwrap().block = Some(Err(read));
        live.lock().unwrap().raw = Some(Err(read));
        for suffix in [".bin", ".hex", ".json", ""] {
            assert_eq!(ext(suffix), err(404, &message), "{read:?} {suffix}");
            assert_eq!(notx(suffix), err(404, &message), "{read:?} {suffix}");
        }
    }
    assert_eq!(
        call(&ctx, rest_block_extended, "/rest/block/", "xyz.json"),
        err(400, "Invalid hash: xyz")
    );
    assert_eq!(ext(".txt"), err(400, &format!("Invalid hash: {h}.txt")));
    let (_, _, unloaded) = rest_server(3, false, Arc::new(Txs::default()));
    assert_no_chainman(call(&unloaded, rest_block_extended, "/rest/block/", &format!("{h}.bin")));
    assert_eq!(
        call(&unloaded, rest_block_notxdetails, "/rest/block/notxdetails/", "zz.bin"),
        err(400, "Invalid hash: zz")
    );
}

/// `rest_headers`: the count from the query (default 5) or the deprecated path, in 1..=2000
/// with Core's text, then the hash, then the walk. Each header is its `core_serialize`, and one
/// equals `getblockheader`'s non-verbose hex; the JSON is an array of `blockheaderToJSON`; an
/// unknown or off-chain hash is `[]`.
// Core: v24.0.3 src/rest.cpp:211-309
#[test]
fn rest_headers_walks_the_active_chain_with_cores_count() {
    let (server, live, ctx) = server();
    let walk: Vec<HeaderFacts> = (1..=3).map(facts).collect();
    {
        let mut l = live.lock().unwrap();
        l.walk = walk.clone();
        l.facts = Some(walk[0].clone());
    }
    let h1 = hash(1);
    let at = |part: &str| call(&ctx, rest_headers, "/rest/headers/", part);
    calls(&live);
    let one = at(&format!("{h1}.hex?count=1")).unwrap();
    let rpc = call_method(&server, "getblockheader", &format!(r#"["{h1}", false]"#)).unwrap();
    assert_eq!(text(&one), format!("{}\n", rpc.get_str().unwrap()));
    assert_eq!(calls(&live)[0], format!("headers {h1} 1"));

    let all: Vec<u8> = walk.iter().flat_map(|f| f.header.core_serialize()).collect();
    assert_eq!(at(&format!("{h1}.bin")).unwrap().body, all);
    assert_eq!(calls(&live), [format!("headers {h1} 5")]);
    let json = at(&format!("{h1}.json?count=2000")).unwrap();
    let mut want = UniValue::new_array();
    for f in &walk {
        want.push_back(blockheader_to_json(f));
    }
    assert_eq!(text(&json), want.write() + "\n");
    assert_eq!(calls(&live), [format!("headers {h1} 2000")]);
    assert_eq!(at(&format!("2/{h1}.bin?count=1")).unwrap().body, all[..160]);
    assert_eq!(calls(&live), [format!("headers {h1} 2")]);

    let off = hash(9);
    assert_eq!(text(&at(&format!("{off}.json")).unwrap()), "[]\n");
    assert_eq!(at(&format!("{off}.bin")).unwrap().body, b"");
    assert_eq!(text(&at(&format!("{off}.hex")).unwrap()), "\n");

    let range = "Header count is invalid or out of acceptable range (1-2000): ";
    for count in ["0", "2001", "abc", "+5", "-1", "", "1.5", "18446744073709551616"] {
        let want = err(400, &format!("{range}{count}"));
        let query = count.replace('+', "%2B");
        assert_eq!(at(&format!("{h1}.json?count={query}")), want, "query {count}");
        assert_eq!(at(&format!("{count}/{h1}.json")), want, "path {count}");
    }
    assert_eq!(at(&format!("{h1}.json?count=+5")), err(400, &format!("{range} 5")));
    let undecoded = RestError::new(400, [range.as_bytes(), &[0xff]].concat());
    assert_eq!(at(&format!("{h1}.json?count=%ff")), Err(undecoded));
    assert_eq!(at("0/xyz.json"), err(400, &format!("{range}0")));
    assert_eq!(at("xyz.json"), err(400, "Invalid hash: xyz"));
    assert_eq!(at(&format!("{h1}.xyz")), err(400, &format!("Invalid hash: {h1}.xyz")));
    assert_eq!(at(&format!("{h1}")), Err(format_not_found()));
    assert_eq!(
        at(&format!("1/2/{h1}.json")),
        err(400, "Invalid URI format. Expected /rest/headers/<hash>.<ext>?count=<count>")
    );
    assert_eq!(
        at(&format!("{h1}.json%")),
        err(400, "URI parsing failed, it likely contained RFC 3986 invalid characters")
    );
    let (_, _, unloaded) = rest_server(3, false, Arc::new(Txs::default()));
    assert_no_chainman(call(&unloaded, rest_headers, "/rest/headers/", &format!("{h1}.json")));
}

/// `rest_blockhash_by_height`: `ParseInt32` and a height of at least 0 (`SanitizeString` in the
/// error), then the active chain. `.bin` is the hash in internal order; `.hex` is `GetHex()`,
/// equal to `getblockhash`, and the JSON `{"blockhash": GetHex()}`.
// Core: v24.0.3 src/rest.cpp:998-1046
#[test]
fn rest_blockhash_by_height_reads_the_active_chain() {
    let (server, _, ctx) = server();
    let at = |part: &str| call(&ctx, rest_blockhash_by_height, "/rest/blockhashbyheight/", part);
    for height in [0, 2] {
        let rpc = call_method(&server, "getblockhash", &format!("[{height}]")).unwrap();
        let shown = rpc.get_str().unwrap().to_owned();
        let hex = at(&format!("{height}.hex")).unwrap();
        assert_eq!((hex.content_type, text(&hex)), ("text/plain", format!("{shown}\n").as_str()));
        let bin = at(&format!("{height}.bin")).unwrap();
        assert_eq!(bin.body, hash(height as u8).as_bytes());
        let reversed: String = bin.body.iter().rev().map(|b| format!("{b:02x}")).collect();
        assert_eq!(reversed, shown);
        let json = at(&format!("{height}.json")).unwrap();
        assert_eq!(text(&json), format!("{{\"blockhash\":\"{shown}\"}}\n"));
    }
    assert_eq!(at("+1.hex").map(|r| r.body), Ok(format!("{}\n", hash(1)).into_bytes()));
    assert_eq!(at("1"), Err(format_not_found()));
    assert_eq!(at("1.txt"), err(400, "Invalid height: 1.txt"));
    assert_eq!(at("3.json"), err(404, "Block height out of range"));
    for (raw, shown) in [
        ("-1", "-1"),
        ("abc", "abc"),
        ("", ""),
        ("a<b>%22", "ab22"),
        ("2147483648", "2147483648"),
        ("+-1", "-1"),
    ] {
        assert_eq!(at(&format!("{raw}.json")), err(400, &format!("Invalid height: {shown}")));
    }
    let (_, _, unloaded) = rest_server(3, false, Arc::new(Txs::default()));
    let unloaded_at =
        |part: &str| call(&unloaded, rest_blockhash_by_height, "/rest/blockhashbyheight/", part);
    assert_no_chainman(unloaded_at("1.json"));
    assert_eq!(unloaded_at("-1.json"), err(400, "Invalid height: -1"));
}

/// The table served over HTTP: `notxdetails` reaches its own endpoint, not `/rest/block/`'s.
#[test]
fn the_endpoints_serve_through_the_http_server() {
    use crate::http::HttpServer;
    use crate::rest::tests::get;

    let (_, live, ctx) = server();
    live.lock().unwrap().block = Some(Ok((facts(1), block_with(&[spend_hex()]))));
    let t = crate::testutil::test_args(&["-rpcport=0"]);
    let mut http =
        HttpServer::init(&t.args, &crate::net::resolve_numeric, Arc::new(|| false)).unwrap();
    let rest = super::super::Rest::start(ctx, &http);
    http.start();
    let a = *http.local_addrs().iter().find(|a| a.is_ipv4()).unwrap();
    let notx = get(a, &format!("/rest/block/notxdetails/{HASH_7}.json"));
    let ext = get(a, &format!("/rest/block/{HASH_7}.json"));
    assert!(notx.starts_with("HTTP/1.1 200 OK [application/json] "), "{notx}");
    assert!(notx.contains(r#""tx":[""#), "{notx}");
    assert!(ext.contains(r#""tx":[{"txid""#), "{ext}");
    assert_eq!(
        get(a, "/rest/blockhashbyheight/1.hex"),
        format!("HTTP/1.1 200 OK [text/plain] {}\n", hash(1))
    );
    assert_eq!(
        get(a, "/rest/headers/x/y/z.json"),
        "HTTP/1.1 400 Bad Request [text/plain] Invalid URI format. Expected /rest/headers/<hash>.<ext>?count=<count>\r\n"
    );
    assert_eq!(
        get(a, "/rest/blockfilter/basic.json"),
        "HTTP/1.1 400 Bad Request [text/plain] Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>\r\n"
    );
    assert_eq!(
        get(a, "/rest/mempool/info.json"),
        "HTTP/1.1 404 Not Found [text/plain] Mempool disabled or instance not found\r\n"
    );
    assert_eq!(
        get(a, "/rest/deploymentinfo.hex"),
        "HTTP/1.1 404 Not Found [text/plain] output format not found (available: json)\r\n"
    );
    rest.stop(&http);
    http.interrupt();
    http.stop();
}
