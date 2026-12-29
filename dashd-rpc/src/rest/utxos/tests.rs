//! `/rest/getutxos` over a fake chain state: Core's statuses and texts in its check order, the
//! URI and body forms, the bitmap, and the `.bin` layout byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use dash_consensus::CoreSerialize as _;
use dash_primitives::{Transaction, TxIn, TxOut, TxType};

use super::*;
use crate::blockchain::Aborted;
use crate::blockchain::tests::rest_server;
use crate::blockchain::{Chainman, NodeChain, PublishedChain};
use crate::descriptor::hex;
use crate::mempool::tests::register_fake_pool;
use crate::rest::blocks::tests::{Txs, assert_no_chainman, err, text};
use crate::rest::{RestContext, RestRequest};
use crate::server::RpcServer;
use crate::testutil::FakeControl;

const MEMPOOL_HEIGHT: u32 = 0x7FFF_FFFF;

/// The tip's bytes in internal order, asymmetric so a byte-order slip shows.
const TIP: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xab,
];

/// The node's chain state as `process_utxos` reads it: the coins tip, the pool's outputs
/// (`CCoinsViewMemPool`) and the outpoints its transactions spend (`isSpent`), and each read.
struct Utxos {
    inner: Arc<dyn NodeChain>,
    tip: (i32, BlockHash),
    coins: BTreeMap<OutPoint, Coin>,
    pool_coins: BTreeMap<OutPoint, Coin>,
    pool_spent: BTreeSet<OutPoint>,
    reads: Mutex<Vec<(Vec<OutPoint>, bool)>>,
}

impl NodeChain for Utxos {
    fn published(&self) -> Option<Box<dyn PublishedChain>> {
        self.inner.published()
    }

    fn chainman(&self) -> Option<Box<dyn Chainman>> {
        self.inner.chainman()
    }

    fn utxos(&self, outs: &[OutPoint], check_mempool: bool) -> Result<UtxoRead, Aborted> {
        self.reads.lock().unwrap().push((outs.to_vec(), check_mempool));
        let coin = |out: &OutPoint| match check_mempool {
            true if self.pool_spent.contains(out) => None,
            true => self.pool_coins.get(out).or_else(|| self.coins.get(out)).cloned(),
            false => self.coins.get(out).cloned(),
        };
        Ok(UtxoRead {
            height: self.tip.0,
            hash: self.tip.1,
            coins: outs.iter().map(coin).collect(),
        })
    }
}

fn txid(b: u8) -> TxHash {
    TxHash::from([b; 32])
}

fn out(b: u8, n: u32) -> OutPoint {
    OutPoint::new(txid(b), n)
}

fn p2pkh(b: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat()
}

/// Coins at 1:0 (height 5), 1:1 (coinbase, height 7) and 2:3 (height 9); the pool spends 1:1
/// and has a transaction 3 with one output.
fn utxos(loaded: bool, mempool: bool) -> (Arc<Utxos>, RestContext) {
    let (_, _, ctx) = rest_server(3, loaded, Arc::new(Txs::default()));
    let chain = Arc::new(Utxos {
        inner: Arc::clone(&ctx.chain),
        tip: (201, BlockHash::from(TIP)),
        coins: BTreeMap::from([
            (out(1, 0), Coin::new(10_000_000, &p2pkh(1), 5, false)),
            (out(1, 1), Coin::new(50_000_000_000, &p2pkh(2), 7, true)),
            (out(2, 3), Coin::new(1, &[0x51], 9, false)),
        ]),
        pool_coins: BTreeMap::from([(
            out(3, 0),
            Coin::new(9_000_000, &p2pkh(3), MEMPOOL_HEIGHT, false),
        )]),
        pool_spent: BTreeSet::from([out(1, 1)]),
        reads: Mutex::default(),
    });
    let pool =
        mempool.then(|| register_fake_pool(&RpcServer::new(Arc::new(FakeControl::default()))).0);
    let ctx = RestContext {
        chain: Arc::clone(&chain) as _,
        mempool: pool,
        ..ctx
    };
    (chain, ctx)
}

fn get(ctx: &RestContext, part: &str, body: &[u8]) -> RestResult {
    let uri = format!("/rest/getutxos{part}");
    rest_getutxos(ctx, &RestRequest::new(&uri, part, body.to_vec()))
}

fn uri(outs: &[OutPoint]) -> String {
    outs.iter().map(|o| format!("/{}-{}", o.txid(), o.index())).collect()
}

/// The body Core's test posts: `0x01 0x02`, then each outpoint's txid and `n`.
fn body(outs: &[OutPoint]) -> Vec<u8> {
    let mut b = vec![0x01, 0x02];
    for o in outs {
        b.extend_from_slice(o.txid().as_bytes());
        b.extend_from_slice(&o.index().to_le_bytes());
    }
    b
}

fn reads(chain: &Utxos) -> Vec<(Vec<OutPoint>, bool)> {
    std::mem::take(&mut chain.reads.lock().unwrap())
}

/// Each refusal's status and text, in Core's check order: the empty request, the URI's parse
/// error and its empty outpoint list, the URI-and-body combination, the body's parse error,
/// JSON without URI outpoints, the format, the cap, then `GetChainman` and `GetMemPool`. No
/// refusal reads the chain.
// Core: v24.0.3 src/rest.cpp:804-938
#[test]
fn refusals_are_cores_in_its_order() {
    let (chain, ctx) = utxos(true, true);
    let empty = || err(400, "Error: empty request");
    let parse = || err(400, "Parse error");
    let one = uri(&[out(1, 0)]);
    assert_eq!(get(&ctx, "", b""), empty());
    assert_eq!(get(&ctx, ".json", b""), empty());
    assert_eq!(get(&ctx, "/.bin", b""), empty());
    assert_eq!(get(&ctx, "/checkmempool.json", b""), empty());
    assert_eq!(get(&ctx, "/checkmempool.json", b"x"), empty());
    assert_eq!(get(&ctx, ".json", br#"{"checkmempool"#), empty());
    for bad in
        ["/zz-0", "/0-0", "/-0", "/00-x", "/00-", "/0a", "/00-1-2", "//00-0", "/00-0/", "/00-+-1"]
    {
        assert_eq!(get(&ctx, &format!("{bad}.json"), b""), parse(), "{bad}");
        assert_eq!(get(&ctx, &format!("/checkmempool{bad}.bin"), b"x"), parse(), "{bad}");
    }
    assert_eq!(get(&ctx, "/00-99999999999.json", b""), parse());
    let combined = err(400, "Combination of URI scheme inputs and raw post data is not allowed");
    assert_eq!(get(&ctx, &format!("{one}.bin"), b"\x00"), combined);
    assert_eq!(get(&ctx, &format!("{one}.hex"), b"00"), combined);
    assert_eq!(get(&ctx, ".bin", br#"{"checkmempool"#), parse());
    assert_eq!(get(&ctx, ".hex", b"7b22"), parse());
    assert_eq!(get(&ctx, ".bin", b"\xfd\x01\x00"), parse());
    let format = err(404, "output format not found (available: .bin, .hex, .json)");
    assert_eq!(get(&ctx, &one, b""), format);
    assert_eq!(get(&ctx, "", b"\x00"), format);
    assert!(reads(&chain).is_empty());

    let (_, unloaded) = utxos(false, true);
    assert_no_chainman(get(&unloaded, &format!("{one}.json"), b""));
    assert_no_chainman(get(&unloaded, &format!("/checkmempool{one}.json"), b""));
    let (no_pool_chain, no_pool) = utxos(true, false);
    let no_mempool = err(404, "Mempool disabled or instance not found");
    assert_eq!(get(&no_pool, &format!("/checkmempool{one}.json"), b""), no_mempool);
    assert_eq!(get(&no_pool, ".bin", &body(&[out(1, 0)])), no_mempool);
    assert!(reads(&no_pool_chain).is_empty());
    assert!(get(&no_pool, &format!("{one}.json"), b"").is_ok());
}

/// The cap is 15 outpoints, checked before the chain is read: at 15 the read happens, at 16 the
/// error names the count. A body reaches it through Core's decode, whose `bool` and count come
/// from the length prefix Core's `oss << strRequestMutable` adds: a 783-byte body is
/// `0xfd 0x0f 0x03 ‖ body`, 15 outpoints, and a 784-byte one 16.
// Core: v24.0.3 src/rest.cpp:868-875, :891-895
#[test]
fn the_cap_is_fifteen_outpoints() {
    let (chain, ctx) = utxos(true, true);
    let fifteen: Vec<OutPoint> = (0..15).map(|n| out(1, n)).collect();
    let sixteen: Vec<OutPoint> = (0..16).map(|n| out(1, n)).collect();
    let r = get(&ctx, &format!("/checkmempool{}.json", uri(&fifteen)), b"").unwrap();
    assert!(text(&r).contains(r#""bitmap":"100000000000000""#), "{}", text(&r));
    assert_eq!(reads(&chain), [(fifteen, true)]);
    let tried =
        |n: usize| err(400, &format!("Error: max outpoints exceeded (max: 15, tried: {n})"));
    assert_eq!(get(&ctx, &format!("/checkmempool{}.json", uri(&sixteen)), b""), tried(16));
    assert_eq!(get(&ctx, &format!("{}.hex", uri(&sixteen)), b""), tried(16));
    let twenty: Vec<OutPoint> = (0..20).map(|n| out(1, n)).collect();
    assert_eq!(get(&ctx, &format!("{}.json", uri(&twenty)), b""), tried(20));
    assert_eq!(get(&ctx, ".bin", &[7u8; 784]), tried(16));
    assert!(reads(&chain).is_empty());
    assert!(get(&ctx, ".bin", &[7u8; 783]).is_ok());
    let (outs, check) = reads(&chain).pop().unwrap();
    assert_eq!((outs.len(), check), (15, true));
    let first = [&[0x03][..], &[7; 31]].concat();
    assert_eq!(
        outs[0],
        OutPoint::new(TxHash::from(<[u8; 32]>::try_from(first).unwrap()), 0x0707_0707)
    );
}

/// The URI's outpoints: `checkmempool` only as the first part, a txid by `SetHex` of an even run
/// of hex digits, an output by `ParseInt32` (a sign allowed, a negative one wrapping), and a part
/// with no `-` as both. A `.json` body beside URI outpoints is ignored, as is a `.hex` body that
/// does not parse.
// Core: v24.0.3 src/rest.cpp:812-853
#[test]
fn uri_outpoints_are_parsed_as_cores() {
    let (chain, ctx) = utxos(true, true);
    let read = |part: &str, body: &[u8]| {
        get(&ctx, part, body).unwrap();
        reads(&chain).pop().unwrap()
    };
    let one = format!("{}-0", txid(1));
    assert_eq!(read(&format!("/{one}.json"), b""), (vec![out(1, 0)], false));
    assert_eq!(read(&format!("/checkmempool/{one}.json"), b""), (vec![out(1, 0)], true));
    assert_eq!(read(&format!("/{one}.json"), b"ignored"), (vec![out(1, 0)], false));
    assert_eq!(read(&format!("/{one}.hex"), b"zz"), (vec![out(1, 0)], false));
    assert_eq!(read(&format!("/{one}.json?x=1.bin"), b""), (vec![out(1, 0)], false));
    assert_eq!(get(&ctx, &format!("/{one}/checkmempool-1.json"), b""), err(400, "Parse error"));
    let mut short = [0u8; 32];
    short[0] = 0x12;
    assert_eq!(read("/12.json", b""), (vec![OutPoint::new(TxHash::from(short), 12)], false));
    assert_eq!(read("/0012-+5.json", b""), (vec![OutPoint::new(TxHash::from(short), 5)], false));
    assert_eq!(
        read("/12--1.json", b""),
        (vec![OutPoint::new(TxHash::from(short), u32::MAX)], false)
    );
    let long = format!("ff{}-7", txid(4));
    assert_eq!(read(&format!("/{long}.json"), b""), (vec![out(4, 7)], false));
    let upper = txid(0xab).to_string().to_uppercase();
    assert_eq!(read(&format!("/{upper}-2.json"), b""), (vec![out(0xab, 2)], false));
}

/// The bitmap's bit `i % 8` of byte `i / 8` and its string, in request order, over found and
/// missing coins. Without `checkmempool` the pool is not read: its spent outpoint is found and
/// its output is not; with it, the spent outpoint is a miss and the output a coin at
/// `MEMPOOL_HEIGHT`.
// Core: v24.0.3 src/rest.cpp:902-938
#[test]
fn the_bitmap_marks_each_hit_in_order() {
    let (chain, ctx) = utxos(true, true);
    let outs =
        [out(1, 0), out(9, 0), out(1, 1), out(3, 0), out(2, 3), out(9, 1), out(9, 2), out(9, 3)];
    let outs: Vec<OutPoint> = outs.into_iter().chain([out(2, 3)]).collect();
    let bits = |check: &str, want: &str, bytes: [u8; 2], heights: &[u32]| {
        let r = get(&ctx, &format!("{check}{}.bin", uri(&outs)), b"").unwrap();
        assert_eq!(r.body[36..39], [2, bytes[0], bytes[1]], "{check}");
        let r = get(&ctx, &format!("{check}{}.json", uri(&outs)), b"").unwrap();
        let json = text(&r);
        assert!(json.contains(&format!(r#","bitmap":"{want}","utxos""#)), "{json}");
        let got: Vec<&str> =
            json.split(r#""height":"#).skip(1).map(|s| s.split(',').next().unwrap()).collect();
        assert_eq!(got, heights.iter().map(u32::to_string).collect::<Vec<_>>(), "{check}");
    };
    bits("", "101010001", [0b0001_0101, 0b1], &[5, 7, 9, 9]);
    bits("/checkmempool", "100110001", [0b0001_1001, 0b1], &[5, MEMPOOL_HEIGHT, 9, 9]);
    assert_eq!(
        reads(&chain).iter().map(|(_, check)| *check).collect::<Vec<_>>(),
        [false, false, true, true]
    );
}

/// The `.bin` body is Core's `height ‖ tip ‖ bitmap ‖ vector<CCoin>`, built here by hand from
/// the fixture's coins: `int32` height, the tip's bytes, compact-size vectors, and per coin
/// `uint32 0 ‖ uint32 nHeight ‖ CTxOut`, whose bytes are the output's in `core_serialize` of a
/// transaction paying it. `.hex` is its hex and a newline.
// Core: v24.0.3 src/rest.cpp:60-72, :940-961
#[test]
fn the_bin_layout_is_cores_byte_for_byte() {
    let (_, ctx) = utxos(true, true);
    let outs = [out(1, 0), out(5, 5), out(1, 1), out(3, 0)];
    let part = format!("/checkmempool{}", uri(&outs));
    let bin = get(&ctx, &format!("{part}.bin"), b"").unwrap();
    assert_eq!(bin.content_type, "application/octet-stream");
    let tx_out = |value: i64, script: &[u8]| {
        let output = TxOut::from_duffs(value, script.to_vec().into());
        let input = TxIn::new(out(1, 0), vec![].into(), u32::MAX);
        let tx = Transaction::new(2, TxType::new(0), vec![input], vec![output], 0, vec![]);
        let raw = tx.core_serialize();
        let len = 8 + 1 + script.len();
        raw[raw.len() - 4 - len..raw.len() - 4].to_vec()
    };
    let mut want = 201i32.to_le_bytes().to_vec();
    want.extend_from_slice(&TIP);
    want.extend_from_slice(&[1, 0b1001]);
    want.push(2);
    for (height, value, script) in
        [(5u32, 10_000_000i64, p2pkh(1)), (MEMPOOL_HEIGHT, 9_000_000, p2pkh(3))]
    {
        want.extend_from_slice(&[0; 4]);
        want.extend_from_slice(&height.to_le_bytes());
        let ctxout = [&value.to_le_bytes()[..], &[25], &script].concat();
        assert_eq!(ctxout, tx_out(value, &script));
        want.extend_from_slice(&ctxout);
    }
    assert_eq!(bin.body, want);
    assert_eq!(hex(&want), "c9000000".to_owned() + &hex(&TIP) + &hex(&want[36..]));
    let hex_reply = get(&ctx, &format!("{part}.hex"), b"").unwrap();
    assert_eq!(hex_reply, RestReply::hex(&want));

    let none = get(&ctx, &format!("{}.bin", uri(&[out(9, 9)])), b"").unwrap();
    assert_eq!(none.body, [&201i32.to_le_bytes()[..], &TIP, &[1, 0, 0]].concat());
}

/// `chaintipHash` is `GetHex()`: the tip's internal bytes reversed.
fn tip_get_hex() -> String {
    let mut reversed = TIP;
    reversed.reverse();
    hex(&reversed)
}

/// The JSON is built inline in Core's field order: `chainHeight`, `chaintipHash`, `bitmap`, then
/// `utxos` with each coin's `height`, `ValueFromAmount` and `ScriptToUniv(…, true, true)`.
// Core: v24.0.3 src/rest.cpp:963-991
#[test]
fn the_json_is_cores_fields_in_its_order() {
    let (_, ctx) = utxos(true, true);
    let r = get(&ctx, &format!("{}.json", uri(&[out(1, 1), out(9, 0), out(2, 3)])), b"").unwrap();
    assert_eq!(r.content_type, "application/json");
    let script = |s: &[u8]| script_to_univ(s, true, true, &ctx.tx_json.key_io).write();
    let want = format!(
        r#"{{"chainHeight":201,"chaintipHash":"{}","bitmap":"101","utxos":[{{"height":7,"value":500.00000000,"scriptPubKey":{}}},{{"height":9,"value":0.00000001,"scriptPubKey":{}}}]}}"#,
        tip_get_hex(),
        script(&p2pkh(2)),
        script(&[0x51]),
    );
    assert_eq!(text(&r), format!("{want}\n"));
    assert!(text(&r).starts_with(r#"{"chainHeight":201,"chaintipHash":"ab1f1e"#));
    assert!(script(&p2pkh(2)).contains(r#""address":"y"#), "{}", script(&p2pkh(2)));
    let pooled = get(&ctx, &format!("/checkmempool{}.json", uri(&[out(3, 0)])), b"").unwrap();
    assert!(
        text(&pooled).contains(r#"[{"height":2147483647,"value":0.09000000,"#),
        "{}",
        text(&pooled)
    );
}

/// `interface_rest`'s binary request, `0x01 0x02` then two outpoints: Core reads the length
/// prefix as `fCheckMemPool` and `0x01` as the count, so one outpoint is read from `0x02` on,
/// with the pool. Only the height and tip are checked there.
// Core: v24.0.3 test/functional/interface_rest.py:161-173
#[test]
fn the_functional_tests_binary_request_reads_as_cores() {
    let (chain, ctx) = utxos(true, true);
    let request = body(&[out(1, 0), out(1, 1)]);
    let r = get(&ctx, ".bin", &request).unwrap();
    assert_eq!(r.body[..4], 201i32.to_le_bytes());
    assert_eq!(r.body[4..36], TIP);
    let mut txid = [1u8; 32];
    txid[0] = 0x02;
    let (outs, check) = reads(&chain).pop().unwrap();
    assert_eq!((outs, check), (vec![OutPoint::new(TxHash::from(txid), 0x0000_0001)], true));
    assert_eq!(r.body[36..], [1, 0, 0]);
}
