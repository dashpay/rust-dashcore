use std::sync::{Arc, Mutex};

use dash_primitives::{BlockHash, Transaction, TxHash, TxType};

use super::{ClLookupError, ClSubmitError, ClVerifyError, HistoricalChainLock};
use crate::blockchain::tests::{
    HASH_7, Live, call_method, help_reply, live_server, method_err, reply, unloaded_server,
    verifyislock_server,
};
use crate::indexes::{BlockFilterRead, FilterHeaders, IndexSummary, RetrievedTx, TxLookup};
use crate::protocol::{
    RPC_CLIENT_P2P_DISABLED, RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER,
    RPC_MISC_ERROR, RPC_TYPE_ERROR,
};

const METHOD: &str = "getchainlockbyheight";

fn found() -> HistoricalChainLock {
    let mut signature = [0; 96];
    signature[0] = 0x8a;
    signature[95] = 0x01;
    HistoricalChainLock {
        block_hash: HASH_7.parse().unwrap(),
        signature,
        carrier_height: 309,
    }
}

/// Core's keys in its order: the request's height, the signed block, the signature's bytes and
/// the carrier's height.
#[test]
fn the_reply_has_cores_keys_in_its_order() {
    let (server, live) = live_server(3);
    live.lock().unwrap().chainlock = Some(Ok(found()));
    let got = call_method(&server, METHOD, "[308]").unwrap().write();
    let sig = format!("8a{}01", "00".repeat(94));
    let want =
        format!(r#"{{"height":308,"blockhash":"{HASH_7}","signature":"{sig}","cbtx_height":309}}"#);
    assert_eq!(got, want);
    let named = call_method(&server, METHOD, r#"{"height":308}"#).unwrap().write();
    assert_eq!(named, want);
    // `-0` is 0.
    let _ = call_method(&server, METHOD, "[-0]").unwrap();
    assert_eq!(live.lock().unwrap().calls, ["chainlock 308", "chainlock 308", "chainlock 0"]);
}

#[test]
fn lookup_failures_are_cores_errors() {
    let (server, live) = live_server(3);
    for (answer, want) in [
        (
            ClLookupError::NotFound,
            reply(RPC_INVALID_ADDRESS_OR_KEY, "Chainlock not found for height"),
        ),
        (
            ClLookupError::ChainChanged,
            reply(RPC_MISC_ERROR, "Chain changed during ChainLock lookup; retry"),
        ),
        (
            ClLookupError::Failed("Historical ChainLock block data unavailable".into()),
            reply(RPC_MISC_ERROR, "Historical ChainLock block data unavailable"),
        ),
    ] {
        live.lock().unwrap().chainlock = Some(Err(answer.clone()));
        assert_eq!(method_err(&server, METHOD, "[5]"), want, "{answer:?}");
    }
}

/// The server's arity and type checks, then `getInt<int>`, then the sign, all before the
/// chainman: a negative height is -8 even with none.
#[test]
fn argument_errors_come_before_the_chainman() {
    let (server, live) = live_server(3);
    let help = dash_rpc_spec::command(METHOD).unwrap().help;
    for params in ["[]", "[1, 2]"] {
        assert_eq!(method_err(&server, METHOD, params), (RPC_MISC_ERROR, help_reply(help)));
    }
    for (params, got) in [("[null]", "null"), (r#"["100"]"#, "string"), ("[true]", "bool")] {
        let (code, message) = method_err(&server, METHOD, params);
        assert_eq!(code, RPC_TYPE_ERROR, "{params}");
        let want = format!("JSON value of type {got} is not of expected type number");
        assert!(message.contains(&want), "{params}: {message}");
        assert!(message.contains("Position 1 (height)"), "{params}: {message}");
    }
    let not_int = reply(RPC_MISC_ERROR, "JSON integer out of range");
    for params in ["[1.5]", "[1e2]", "[2147483648]", "[-2147483649]"] {
        assert_eq!(method_err(&server, METHOD, params), not_int, "{params}");
    }
    let negative = reply(RPC_INVALID_PARAMETER, "height must be non-negative");
    assert_eq!(method_err(&server, METHOD, "[-1]"), negative);
    assert!(live.lock().unwrap().calls.is_empty(), "no lookup");

    let unloaded = unloaded_server();
    assert_eq!(method_err(&unloaded, METHOD, "[-1]"), negative);
    assert_eq!(
        method_err(&unloaded, METHOD, "[0]"),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

const VERIFY: &str = "verifychainlock";

fn sample_sig_hex() -> String {
    format!("8a{}01", "00".repeat(94))
}

/// Core's refusal order: bad blockHash first (before chainman), then missing chainman, then
/// null-height lookup miss or negative height (both before signature parsing), then bad
/// signature (before LLMQ context).
// Core: rpc/quorums.cpp:1220-1258
#[test]
fn verifychainlock_refusal_order() {
    let unloaded = unloaded_server();
    // 1. Bad hash comes before missing chainman and before bad signature.
    assert_eq!(
        method_err(&unloaded, VERIFY, r#"["not-a-hash", "bad-sig", -1]"#),
        reply(RPC_INVALID_PARAMETER, "blockHash must be of length 64 (not 10, for 'not-a-hash')")
    );
    let non_hex_64 = "g".repeat(64);
    assert_eq!(
        method_err(&unloaded, VERIFY, &format!(r#"["{non_hex_64}", "bad-sig"]"#)),
        reply(
            RPC_INVALID_PARAMETER,
            &format!("blockHash must be hexadecimal string (not '{non_hex_64}')")
        )
    );
    // 2. Missing chainman comes before height check and signature check.
    assert_eq!(
        method_err(&unloaded, VERIFY, &format!(r#"["{HASH_7}", "bad-sig", -1]"#)),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    assert_eq!(
        method_err(&unloaded, VERIFY, &format!(r#"["{HASH_7}", "bad-sig"]"#)),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );

    // 3. Lookup miss (null height) and negative height both come before signature read.
    let (server, live) = live_server(3);
    live.lock().unwrap().indexed = false;
    assert_eq!(
        method_err(&server, VERIFY, &format!(r#"["{HASH_7}", "bad-sig"]"#)),
        reply(RPC_INTERNAL_ERROR, "blockHash not found")
    );
    assert_eq!(
        method_err(&server, VERIFY, &format!(r#"["{HASH_7}", "bad-sig", null]"#)),
        reply(RPC_INTERNAL_ERROR, "blockHash not found")
    );
    assert_eq!(
        method_err(&server, VERIFY, &format!(r#"["{HASH_7}", "bad-sig", -1]"#)),
        reply(RPC_INVALID_PARAMETER, "Block height out of range")
    );
    live.lock().unwrap().calls.clear();

    // 4. Bad signature hex/length comes before verify_chainlock (and therefore before LLMQ check).
    live.lock().unwrap().verify_cl = Some(Err(ClVerifyError::NoLlmq));
    let bad_sig = reply(RPC_INVALID_PARAMETER, "invalid signature format");
    let short_95 = "aa".repeat(95);
    let long_97 = "aa".repeat(97);
    let odd_len = "aaa";
    let non_hex_192 = "zz".repeat(96);
    for sig in ["", odd_len, &non_hex_192, &short_95, &long_97] {
        assert_eq!(
            method_err(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", 1]"#)),
            bad_sig,
            "sig len {}",
            sig.len()
        );
    }
    assert!(live.lock().unwrap().calls.is_empty(), "verify_chainlock not called on bad hex");
}

/// With an explicit height, an unknown hash is not refused and lookup_block_index is not called;
/// block_height is Some(h) only when h <= tip, and on the null path it is the lookup's height.
// Core: rpc/quorums.cpp:1227-1242
#[test]
fn verifychainlock_passes_block_height_and_allows_unknown_hash_with_height() {
    let (server, live) = live_server(3); // tip height = 2
    let sig = sample_sig_hex();
    live.lock().unwrap().indexed = false;
    live.lock().unwrap().verify_cl = Some(Ok(true));

    // Explicit height <= tip: unknown hash allowed, block_height = Some(h).
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", 0]"#)).unwrap().write(),
        "true"
    );
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", 2]"#)).unwrap().write(),
        "true"
    );
    // Explicit height > tip: block_height = None.
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", 3]"#)).unwrap().write(),
        "true"
    );
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", 2147483647]"#))
            .unwrap()
            .write(),
        "true"
    );
    // Named arguments.
    assert_eq!(
        call_method(
            &server,
            VERIFY,
            &format!(r#"{{"blockHash":"{HASH_7}","signature":"{sig}","blockHeight":1}}"#)
        )
        .unwrap()
        .write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            format!("verify_cl 0 {HASH_7} 8a00 Some(0)"),
            format!("verify_cl 2 {HASH_7} 8a00 Some(2)"),
            format!("verify_cl 3 {HASH_7} 8a00 None"),
            format!("verify_cl 2147483647 {HASH_7} 8a00 None"),
            format!("verify_cl 1 {HASH_7} 8a00 Some(1)"),
        ]
    );

    // Null height: lookup_block_index resolves height and passes Some(index.height).
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().indexed = true;
    live.lock().unwrap().height = 17;
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}"]"#)).unwrap().write(),
        "true"
    );
    assert_eq!(
        call_method(&server, VERIFY, &format!(r#"["{HASH_7}", "{sig}", null]"#)).unwrap().write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            format!("lookup {HASH_7}"),
            format!("verify_cl 17 {HASH_7} 8a00 Some(17)"),
            format!("lookup {HASH_7}"),
            format!("verify_cl 17 {HASH_7} 8a00 Some(17)"),
        ]
    );
}

/// Every `ClVerifyError` variant and both boolean verdicts map to Core's replies.
#[test]
fn verifychainlock_maps_verdicts_and_errors() {
    let (server, live) = live_server(3);
    let sig = sample_sig_hex();
    let params = format!(r#"["{HASH_7}", "{sig}", 1]"#);

    live.lock().unwrap().verify_cl = Some(Ok(true));
    assert_eq!(call_method(&server, VERIFY, &params).unwrap().write(), "true");
    live.lock().unwrap().verify_cl = Some(Ok(false));
    assert_eq!(call_method(&server, VERIFY, &params).unwrap().write(), "false");

    for (err, want) in [
        (ClVerifyError::BadSignature, reply(RPC_INVALID_PARAMETER, "invalid signature format")),
        (ClVerifyError::NoLlmq, reply(RPC_INTERNAL_ERROR, "Node LLMQ context not found")),
        (
            ClVerifyError::Failed("the active tip is not available".into()),
            reply(RPC_MISC_ERROR, "the active tip is not available"),
        ),
    ] {
        live.lock().unwrap().verify_cl = Some(Err(err.clone()));
        assert_eq!(method_err(&server, VERIFY, &params), want, "{err:?}");
    }
}

/// Arity and type checks from the command spec.
#[test]
fn verifychainlock_argument_errors() {
    let (server, _) = live_server(3);
    let sig = sample_sig_hex();
    let help = dash_rpc_spec::command(VERIFY).unwrap().help;
    for params in
        ["[]".to_owned(), format!(r#"["{HASH_7}"]"#), format!(r#"["{HASH_7}", "{sig}", 1, 2]"#)]
    {
        assert_eq!(method_err(&server, VERIFY, &params), (RPC_MISC_ERROR, help_reply(help)));
    }
    for params in [format!(r#"["{HASH_7}", 123]"#), format!(r#"["{HASH_7}", "{sig}", "1"]"#)] {
        let (code, _) = method_err(&server, VERIFY, &params);
        assert_eq!(code, RPC_TYPE_ERROR, "{params}");
    }
    let not_int = reply(RPC_MISC_ERROR, "JSON integer out of range");
    for params in
        [format!(r#"["{HASH_7}", "{sig}", 1.5]"#), format!(r#"["{HASH_7}", "{sig}", 2147483648]"#)]
    {
        assert_eq!(method_err(&server, VERIFY, &params), not_int, "{params}");
    }
}

const VERIFY_IS: &str = "verifyislock";

type FoundTx = Result<Option<(Arc<Transaction>, BlockHash)>, String>;

struct FakeIsLookup {
    live: Arc<Mutex<Live>>,
    found: Mutex<FoundTx>,
}

impl FakeIsLookup {
    fn new(live: Arc<Mutex<Live>>) -> Arc<Self> {
        Arc::new(Self {
            live,
            found: Mutex::new(Ok(None)),
        })
    }

    fn set_mined(&self, block: BlockHash) {
        let tx =
            Arc::new(Transaction::new(2, TxType::Spend, Vec::new(), Vec::new(), 0, Vec::new()));
        *self.found.lock().unwrap() = Ok(Some((tx, block)));
    }

    fn set_unmined(&self) {
        *self.found.lock().unwrap() = Ok(None);
    }

    fn set_err(&self, msg: &str) {
        *self.found.lock().unwrap() = Err(msg.to_owned());
    }
}

impl TxLookup for FakeIsLookup {
    fn txindex_ready(&self) -> Option<bool> {
        self.live.lock().unwrap().calls.push("txindex_ready".into());
        Some(true)
    }

    fn get_transaction(&self, _: Option<&BlockHash>, _: &TxHash) -> Option<RetrievedTx> {
        unreachable!("verifyislock uses try_find_tx, never mempool")
    }

    fn try_find_tx(&self, txid: &TxHash) -> Result<Option<(Arc<Transaction>, BlockHash)>, String> {
        self.live.lock().unwrap().calls.push(format!("try_find_tx {txid}"));
        self.found.lock().unwrap().clone()
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        Vec::new()
    }

    fn block_filter(&self, _: Option<&str>, _: Option<&BlockHash>) -> BlockFilterRead {
        unreachable!("no block filter here")
    }

    fn filter_headers(&self, _: &str, _: &[BlockHash]) -> Result<FilterHeaders, BlockFilterRead> {
        unreachable!("no REST here")
    }
}

/// Core's `signHeight` rule and `(sign_height, block_height)` passed to `Chainman::verify_islock`:
/// unmined with default -> `(-1, tip)`; mined at 100 with maxHeight 150 -> `(100, 100)`; mined at
/// 100 with maxHeight 50 -> `(50, 50)`; mined in an unindexed block -> `(maxHeight, maxHeight)`;
/// mined with default `-1` -> `(-1, tip)`.
// Core: rpc/quorums.cpp:1287-1321
#[test]
fn verifyislock_sign_height_table() {
    const TIP: u32 = 200;
    let id = "11".repeat(32);
    let txid = "22".repeat(32);
    let sig = sample_sig_hex();
    let mined_block: BlockHash = HASH_7.parse().unwrap();

    let live = Arc::new(Mutex::new(Live::default()));
    live.lock().unwrap().verify_is = Some(Ok(true));
    let lookup = FakeIsLookup::new(Arc::clone(&live));
    let server =
        verifyislock_server(TIP as i32 + 1, true, Arc::clone(&live), Arc::clone(&lookup) as _);

    // 1. Not mined with default maxHeight -> (-1, tip).
    lookup.set_unmined();
    assert_eq!(
        call_method(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{sig}"]"#)).unwrap().write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            "txindex_ready".to_owned(),
            format!("try_find_tx {txid}"),
            format!("verify_is -1 {id} {txid} 8a00 {TIP}"),
        ]
    );

    // 2. Mined at 100 with maxHeight 150 -> (100, 100).
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().indexed = true;
    live.lock().unwrap().height = 100;
    lookup.set_mined(mined_block);
    assert_eq!(
        call_method(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{sig}",150]"#))
            .unwrap()
            .write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            "txindex_ready".to_owned(),
            format!("try_find_tx {txid}"),
            format!("lookup {HASH_7}"),
            format!("verify_is 100 {id} {txid} 8a00 100"),
        ]
    );

    // 3. Mined at 100 with maxHeight 50 -> (50, 50).
    live.lock().unwrap().calls.clear();
    assert_eq!(
        call_method(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{sig}",50]"#))
            .unwrap()
            .write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls.last().unwrap(),
        &format!("verify_is 50 {id} {txid} 8a00 50")
    );

    // 4. Mined in a block the index lacks -> maxHeight.
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().indexed = false;
    assert_eq!(
        call_method(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{sig}",150]"#))
            .unwrap()
            .write(),
        "true"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            "txindex_ready".to_owned(),
            format!("try_find_tx {txid}"),
            format!("lookup {HASH_7}"),
            format!("verify_is 150 {id} {txid} 8a00 150"),
        ]
    );

    // 5. Mined at 100 with default -1 (omitted and explicit null) -> (-1, tip).
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().indexed = true;
    live.lock().unwrap().height = 100;
    for params in [
        format!(r#"["{id}","{txid}","{sig}"]"#),
        format!(r#"["{id}","{txid}","{sig}",null]"#),
        format!(r#"{{"id":"{id}","txid":"{txid}","signature":"{sig}","maxHeight":-1}}"#),
    ] {
        assert_eq!(call_method(&server, VERIFY_IS, &params).unwrap().write(), "true");
        assert_eq!(
            live.lock().unwrap().calls.last().unwrap(),
            &format!("verify_is -1 {id} {txid} 8a00 {TIP}")
        );
    }
}

/// `-8 "Block height out of range"` for `maxHeight > tip`, `maxHeight = -5`, and `-1` with no tip;
/// each wins over a bad signature and never calls `verify_islock`.
// Core: rpc/quorums.cpp:1313-1331
#[test]
fn verifyislock_height_out_of_range_wins_over_bad_signature() {
    let id = "11".repeat(32);
    let txid = "22".repeat(32);
    let sig = sample_sig_hex();
    let out_of_range = reply(RPC_INVALID_PARAMETER, "Block height out of range");

    let live = Arc::new(Mutex::new(Live::default()));
    let lookup = FakeIsLookup::new(Arc::clone(&live));
    let server = verifyislock_server(11, true, Arc::clone(&live), Arc::clone(&lookup) as _); // tip = 10

    for max_h in [11, 2_147_483_647, -5] {
        for s in [sig.as_str(), "bad-sig"] {
            assert_eq!(
                method_err(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{s}",{max_h}]"#)),
                out_of_range,
                "maxHeight={max_h} sig={s}"
            );
        }
    }
    assert!(
        !live.lock().unwrap().calls.iter().any(|c| c.starts_with("verify_is")),
        "verify_islock not called on out-of-range height"
    );

    // No tip (len = 0 -> tip = -1): default -1 gives Block height out of range, beating bad sig.
    let empty_live = Arc::new(Mutex::new(Live::default()));
    let empty_lookup = FakeIsLookup::new(Arc::clone(&empty_live));
    let empty = verifyislock_server(0, true, Arc::clone(&empty_live), empty_lookup);
    for s in [sig.as_str(), "bad-sig"] {
        assert_eq!(
            method_err(&empty, VERIFY_IS, &format!(r#"["{id}","{txid}","{s}"]"#)),
            out_of_range,
            "no tip sig={s}"
        );
    }
    assert!(
        !empty_live.lock().unwrap().calls.iter().any(|c| c.starts_with("verify_is")),
        "verify_islock not called without a tip"
    );
}

/// Core's refusal order, txindex error propagation, bad signature refusal, and verdict/error maps.
// Core: rpc/quorums.cpp:1281-1340
#[test]
fn verifyislock_refusal_order_and_error_map() {
    let id = "11".repeat(32);
    let txid = "22".repeat(32);
    let sig = sample_sig_hex();

    // 1. Bad id before bad txid before missing chainman.
    let unloaded_live = Arc::new(Mutex::new(Live::default()));
    let unloaded_lookup = FakeIsLookup::new(Arc::clone(&unloaded_live));
    let unloaded = verifyislock_server(5, false, Arc::clone(&unloaded_live), unloaded_lookup);
    assert_eq!(
        method_err(&unloaded, VERIFY_IS, r#"["bad-id","bad-txid","bad-sig"]"#),
        reply(RPC_INVALID_PARAMETER, "id must be of length 64 (not 6, for 'bad-id')")
    );
    assert_eq!(
        method_err(&unloaded, VERIFY_IS, &format!(r#"["{id}","bad-txid","bad-sig"]"#)),
        reply(RPC_INVALID_PARAMETER, "txid must be of length 64 (not 8, for 'bad-txid')")
    );
    assert_eq!(
        method_err(&unloaded, VERIFY_IS, &format!(r#"["{id}","{txid}","bad-sig"]"#)),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    assert!(unloaded_live.lock().unwrap().calls.is_empty());

    // 2. txindex_ready called before try_find_tx; try_find_tx Err gives -1 with its text.
    let live = Arc::new(Mutex::new(Live::default()));
    let lookup = FakeIsLookup::new(Arc::clone(&live));
    let server = verifyislock_server(11, true, Arc::clone(&live), Arc::clone(&lookup) as _);
    lookup.set_err("txindex read failed");
    assert_eq!(
        method_err(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{sig}"]"#)),
        reply(RPC_MISC_ERROR, "txindex read failed")
    );
    assert_eq!(
        live.lock().unwrap().calls,
        ["txindex_ready".to_owned(), format!("try_find_tx {txid}")]
    );

    // 3. Bad signature hex/length gives -8 before verify_islock (and therefore before LLMQ check).
    lookup.set_unmined();
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().verify_is = Some(Err(ClVerifyError::NoLlmq));
    let bad_sig = reply(RPC_INVALID_PARAMETER, "invalid signature format");
    let short_95 = "aa".repeat(95);
    let long_97 = "aa".repeat(97);
    let non_hex_192 = "zz".repeat(96);
    for s in ["", "aaa", &non_hex_192, &short_95, &long_97] {
        assert_eq!(
            method_err(&server, VERIFY_IS, &format!(r#"["{id}","{txid}","{s}"]"#)),
            bad_sig,
            "sig len {}",
            s.len()
        );
    }
    assert!(
        !live.lock().unwrap().calls.iter().any(|c| c.starts_with("verify_is")),
        "verify_islock not called on bad hex"
    );

    // 4. Every ClVerifyError variant and both booleans map to Core's replies.
    let valid_params = format!(r#"["{id}","{txid}","{sig}"]"#);
    live.lock().unwrap().verify_is = Some(Ok(true));
    assert_eq!(call_method(&server, VERIFY_IS, &valid_params).unwrap().write(), "true");
    live.lock().unwrap().verify_is = Some(Ok(false));
    assert_eq!(call_method(&server, VERIFY_IS, &valid_params).unwrap().write(), "false");
    for (err, want) in [
        (ClVerifyError::BadSignature, bad_sig),
        (ClVerifyError::NoLlmq, reply(RPC_INTERNAL_ERROR, "Node LLMQ context not found")),
        (
            ClVerifyError::Failed("the active tip is not available".into()),
            reply(RPC_MISC_ERROR, "the active tip is not available"),
        ),
    ] {
        live.lock().unwrap().verify_is = Some(Err(err.clone()));
        assert_eq!(method_err(&server, VERIFY_IS, &valid_params), want, "{err:?}");
    }

    // 5. Arity and type errors from the command spec.
    let help = dash_rpc_spec::command(VERIFY_IS).unwrap().help;
    for params in [
        "[]".to_owned(),
        format!(r#"["{id}","{txid}"]"#),
        format!(r#"["{id}","{txid}","{sig}",1,2]"#),
    ] {
        assert_eq!(method_err(&server, VERIFY_IS, &params), (RPC_MISC_ERROR, help_reply(help)));
    }
    for params in [format!(r#"["{id}","{txid}",123]"#), format!(r#"["{id}","{txid}","{sig}","1"]"#)]
    {
        let (code, _) = method_err(&server, VERIFY_IS, &params);
        assert_eq!(code, RPC_TYPE_ERROR, "{params}");
    }
    let not_int = reply(RPC_MISC_ERROR, "JSON integer out of range");
    for params in [
        format!(r#"["{id}","{txid}","{sig}",1.5]"#),
        format!(r#"["{id}","{txid}","{sig}",2147483648]"#),
    ] {
        assert_eq!(method_err(&server, VERIFY_IS, &params), not_int, "{params}");
    }
}

const SUBMIT: &str = "submitchainlock";

/// Step order: bad `blockHash` fails before `blockHeight`, height `<= 0` fails with
/// `"invalid block height"` before calling the seam, and an unloaded chain answers `NoLlmq`.
// Core: v24.0.7 src/rpc/quorums.cpp:1359-1370
#[test]
fn submitchainlock_order_and_height_check() {
    let unloaded = unloaded_server();
    assert_eq!(
        method_err(&unloaded, SUBMIT, r#"["not-a-hash", "bad-sig", 0]"#),
        reply(RPC_INVALID_PARAMETER, "blockHash must be of length 64 (not 10, for 'not-a-hash')")
    );
    let non_hex_64 = "g".repeat(64);
    assert_eq!(
        method_err(&unloaded, SUBMIT, &format!(r#"["{non_hex_64}", "bad-sig", -1]"#)),
        reply(
            RPC_INVALID_PARAMETER,
            &format!("blockHash must be hexadecimal string (not '{non_hex_64}')")
        )
    );

    let (server, live) = live_server(3);
    let invalid_height = reply(RPC_INVALID_PARAMETER, "invalid block height");
    for h in [0, -1, i32::MIN] {
        let params = format!(r#"["{HASH_7}", "bad-sig", {h}]"#);
        assert_eq!(method_err(&server, SUBMIT, &params), invalid_height, "{h}");
        assert_eq!(method_err(&unloaded, SUBMIT, &params), invalid_height, "unloaded {h}");
    }
    assert!(live.lock().unwrap().calls.is_empty(), "seam not called for height <= 0");

    assert_eq!(
        method_err(&unloaded, SUBMIT, &format!(r#"["{HASH_7}", "bad-sig", 1]"#)),
        reply(RPC_INTERNAL_ERROR, "Node LLMQ context not found")
    );
}

/// Non-96-byte-hex `params[1]` (odd hex, non-hex, 95 bytes, 97 bytes) reaches the seam as `None`;
/// 96 bytes of hex reaches it as `Some`.
// Core: v24.0.7 src/rpc/quorums.cpp:1368-1374
#[test]
fn submitchainlock_passes_signature_option_to_seam() {
    let (server, live) = live_server(3);
    live.lock().unwrap().submit_cl = Some(Ok(329));

    let short_95 = "aa".repeat(95);
    let long_97 = "aa".repeat(97);
    let non_hex_192 = "zz".repeat(96);
    for bad in ["", "aaa", &non_hex_192, &short_95, &long_97] {
        assert_eq!(
            call_method(&server, SUBMIT, &format!(r#"["{HASH_7}", "{bad}", 10]"#)).unwrap().write(),
            "329",
            "bad sig len {}",
            bad.len()
        );
    }
    let sig = sample_sig_hex();
    assert_eq!(
        call_method(&server, SUBMIT, &format!(r#"["{HASH_7}", "{sig}", 10]"#)).unwrap().write(),
        "329"
    );
    assert_eq!(
        live.lock().unwrap().calls,
        [
            format!("submit_cl 10 {HASH_7} None"),
            format!("submit_cl 10 {HASH_7} None"),
            format!("submit_cl 10 {HASH_7} None"),
            format!("submit_cl 10 {HASH_7} None"),
            format!("submit_cl 10 {HASH_7} None"),
            format!("submit_cl 10 {HASH_7} Some(8a00)"),
        ]
    );
}

/// Every `ClSubmitError` variant and `Ok(best)` map to Core's code, text and numeric reply.
// Core: v24.0.7 src/rpc/quorums.cpp:1366-1393
#[test]
fn submitchainlock_maps_errors_and_numeric_reply() {
    let (server, live) = live_server(3);
    let sig = sample_sig_hex();
    let params = format!(r#"["{HASH_7}", "{sig}", 329]"#);

    live.lock().unwrap().submit_cl = Some(Ok(329));
    assert_eq!(call_method(&server, SUBMIT, &params).unwrap().write(), "329");
    assert_eq!(
        call_method(
            &server,
            SUBMIT,
            &format!(r#"{{"blockHash":"{HASH_7}","signature":"{sig}","blockHeight":329}}"#)
        )
        .unwrap()
        .write(),
        "329"
    );
    live.lock().unwrap().submit_cl = Some(Ok(-1));
    assert_eq!(call_method(&server, SUBMIT, &params).unwrap().write(), "-1");

    let tip_hash: BlockHash = HASH_7.parse().unwrap();
    let no_quorum_msg = format!("No quorum found. Current tip height: 352 hash: {tip_hash}\n");
    for (err, code, msg) in [
        (ClSubmitError::NoLlmq, RPC_INTERNAL_ERROR, "Node LLMQ context not found".to_owned()),
        (
            ClSubmitError::BadSignatureFormat,
            RPC_INVALID_PARAMETER,
            "invalid signature format".to_owned(),
        ),
        (
            ClSubmitError::NoQuorum {
                tip_height: 352,
                tip_hash,
            },
            RPC_MISC_ERROR,
            no_quorum_msg,
        ),
        (ClSubmitError::InvalidSignature, RPC_INVALID_PARAMETER, "invalid signature".to_owned()),
        (
            ClSubmitError::P2pDisabled,
            RPC_CLIENT_P2P_DISABLED,
            "Error: Peer-to-peer functionality missing or disabled".to_owned(),
        ),
        (
            ClSubmitError::Failed("the active tip is not available".into()),
            RPC_MISC_ERROR,
            "the active tip is not available".to_owned(),
        ),
    ] {
        live.lock().unwrap().submit_cl = Some(Err(err.clone()));
        let got = call_method(&server, SUBMIT, &params).unwrap_err();
        assert_eq!(got.code(), code, "{err:?}");
        assert_eq!(got.to_object(), crate::protocol::json_rpc_error(code, &msg), "{err:?}");
    }
}

/// Arity, type and integer checks from the command spec.
#[test]
fn submitchainlock_argument_errors() {
    let (server, _) = live_server(3);
    let sig = sample_sig_hex();
    let help = dash_rpc_spec::command(SUBMIT).unwrap().help;
    for params in [
        "[]".to_owned(),
        format!(r#"["{HASH_7}"]"#),
        format!(r#"["{HASH_7}", "{sig}"]"#),
        format!(r#"["{HASH_7}", "{sig}", 1, 2]"#),
    ] {
        assert_eq!(method_err(&server, SUBMIT, &params), (RPC_MISC_ERROR, help_reply(help)));
    }
    for params in [
        format!(r#"[123, "{sig}", 1]"#),
        format!(r#"["{HASH_7}", 123, 1]"#),
        format!(r#"["{HASH_7}", "{sig}", "1"]"#),
    ] {
        let (code, _) = method_err(&server, SUBMIT, &params);
        assert_eq!(code, RPC_TYPE_ERROR, "{params}");
    }
    let not_int = reply(RPC_MISC_ERROR, "JSON integer out of range");
    for params in [
        format!(r#"["{HASH_7}", "{sig}", 1.5]"#),
        format!(r#"["{HASH_7}", "{sig}", 2147483648]"#),
        format!(r#"["{HASH_7}", "{sig}", -2147483649]"#),
    ] {
        assert_eq!(method_err(&server, SUBMIT, &params), not_int, "{params}");
    }
}
