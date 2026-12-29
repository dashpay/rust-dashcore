use std::sync::Arc;

use super::{percentiles_by_size, truncated_median};
use crate::UniValue;
use crate::blockchain::tests::{
    HASH_7, SPEND_IN, SPEND_OUT, block, block_with, call_method, facts, keys, live_server,
    method_err, reply, spend_hex, spend_undo,
};
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
};

/// A spent script of 253 bytes takes a 3-byte compact size (`GetSizeOfCompactSize`): the spend
/// removes 8 + 3 + 253 + 41 bytes from the UTXO set, where the block adds 51 (the coinbase) and
/// 34 + 41 (the spend's P2PKH output) (review r1 n-2).
// Core: rpc/blockchain.cpp:2357-2366; serialize.h:226-232 GetSizeOfCompactSize
#[test]
fn getblockstats_sizes_a_long_spent_script_with_a_wide_compact_size() {
    let (server, live) = live_server(8);
    live.lock().unwrap().block = Some(Ok((facts(7), block_with(&[spend_hex()]))));
    let coin = dash_consensus::coins::Coin::new(SPEND_IN, &[0x51; 253], 3, true);
    live.lock().unwrap().undo = Some(dash_consensus::coins::BlockUndo {
        txs: vec![dash_consensus::coins::TxUndo {
            coins: vec![coin],
        }],
    });
    live.lock().unwrap().subsidy = Some(5_000_000_000);
    let got =
        call_method(&server, "getblockstats", r#"[7, ["utxo_size_inc", "utxo_size_inc_actual"]]"#)
            .unwrap();
    let inc = 51 + (34 + 41) - (8 + 3 + 253 + 41);
    assert_eq!(got.write(), format!(r#"{{"utxo_size_inc":{inc},"utxo_size_inc_actual":{inc}}}"#));
}

/// Core's `rpc_getblockstats_calculate_percentiles_by_size`, case for case.
// Core: test/rpc_tests.cpp:411-485
#[test]
fn core_percentiles_by_size_vectors() {
    let mut scores: Vec<(i64, i64)> =
        (0..100).map(|_| (1, 1)).chain((0..100).map(|_| (2, 1))).collect();
    assert_eq!(percentiles_by_size(&mut scores, 200), [1, 1, 1, 2, 2]);
    // More pairs, two of them overlapping two percentiles each.
    let mut scores = vec![(1, 9), (2, 16), (4, 50), (5, 10), (9, 15)];
    assert_eq!(percentiles_by_size(&mut scores, 100), [2, 2, 4, 4, 9]);
    // The same, with one of the overlapping pairs split in two.
    let mut scores = vec![(1, 9), (2, 11), (2, 5), (4, 50), (5, 10), (9, 15)];
    assert_eq!(percentiles_by_size(&mut scores, 100), [2, 2, 4, 4, 9]);
    // One transaction spanning every percentile.
    let mut scores = vec![(1, 100), (2, 1), (3, 1), (3, 1), (999_999, 1)];
    assert_eq!(percentiles_by_size(&mut scores, 104), [1; 5]);
    // No scores leaves zeros; percentiles past the last score take its feerate.
    assert_eq!(percentiles_by_size(&mut [], 10), [0; 5]);
    assert_eq!(percentiles_by_size(&mut [(3, 1), (7, 1)], 10), [3, 7, 7, 7, 7]);
}

#[test]
fn truncated_median_rounds_the_middle_pair_toward_zero() {
    assert_eq!(truncated_median(&mut []), 0);
    assert_eq!(truncated_median(&mut [5, 1, 3]), 3);
    assert_eq!(truncated_median(&mut [4, 1, 3, 10]), 3);
    assert_eq!(truncated_median(&mut [-3, 0]), -1);
}

/// Core's statistic names in the order `getblockstats` prints them all.
const ALL: [&str; 27] = [
    "avgfee",
    "avgfeerate",
    "avgtxsize",
    "blockhash",
    "feerate_percentiles",
    "height",
    "ins",
    "maxfee",
    "maxfeerate",
    "maxtxsize",
    "medianfee",
    "mediantime",
    "mediantxsize",
    "minfee",
    "minfeerate",
    "mintxsize",
    "outs",
    "subsidy",
    "time",
    "total_out",
    "total_size",
    "totalfee",
    "txs",
    "utxo_increase",
    "utxo_size_inc",
    "utxo_increase_actual",
    "utxo_size_inc_actual",
];

#[test]
fn getblockstats_sums_a_block_and_its_undo_as_core_does() {
    let (server, live) = live_server(8);
    let f = facts(7);
    live.lock().unwrap().block = Some(Ok((f.clone(), block_with(&[spend_hex()]))));
    live.lock().unwrap().undo = Some(spend_undo(3));
    live.lock().unwrap().subsidy = Some(5_000_000_000);

    let json = call_method(&server, "getblockstats", "[7]").unwrap();
    assert_eq!(keys(&json), ALL);
    let size = (spend_hex().len() / 2) as i64;
    let fee = 10_000;
    let rate = fee / size;
    // The coinbase pays 0 to OP_TRUE: 10 bytes plus PER_UTXO_OVERHEAD (41). The spend pays
    // and spends a P2PKH output: 34 + 41 bytes each way.
    let want = format!(
        concat!(
            r#"{{"avgfee":{fee},"avgfeerate":{rate},"avgtxsize":{size},"blockhash":"{hash}","#,
            r#""feerate_percentiles":[{rate},{rate},{rate},{rate},{rate}],"height":7,"ins":1,"#,
            r#""maxfee":{fee},"maxfeerate":{rate},"maxtxsize":{size},"medianfee":{fee},"#,
            r#""mediantime":1296688601,"mediantxsize":{size},"minfee":{fee},"minfeerate":{rate},"#,
            r#""mintxsize":{size},"outs":2,"subsidy":5000000000,"time":1296688602,"#,
            r#""total_out":{out},"total_size":{size},"totalfee":{fee},"txs":2,"utxo_increase":1,"#,
            r#""utxo_size_inc":51,"utxo_increase_actual":1,"utxo_size_inc_actual":51}}"#
        ),
        fee = fee,
        rate = rate,
        size = size,
        hash = f.hash,
        out = SPEND_OUT,
    );
    assert_eq!(json.write(), want);
    // A height is read from the active chain; the block and its undo by the hash it names.
    assert_eq!(
        live.lock().unwrap().calls,
        [format!("block {HASH_7}"), format!("undo {HASH_7}"), format!("subsidy {HASH_7}")]
    );

    // By hash: `LookupBlockIndex` first, then the same reads.
    live.lock().unwrap().indexed = true;
    live.lock().unwrap().calls.clear();
    let by_hash = call_method(&server, "getblockstats", &format!(r#"["{HASH_7}"]"#)).unwrap();
    assert_eq!(by_hash.write(), want);
    assert_eq!(live.lock().unwrap().calls[0], format!("lookup {HASH_7}"));

    // A selection prints in `std::set` order, each name once.
    let picked = call_method(
        &server,
        "getblockstats",
        r#"[7, ["txs", "avgfee", "txs", "feerate_percentiles"]]"#,
    )
    .unwrap();
    assert_eq!(
        picked.write(),
        format!(
            r#"{{"avgfee":{fee},"feerate_percentiles":[{rate},{rate},{rate},{rate},{rate}],"txs":2}}"#
        )
    );
    for stat in ALL {
        let one = call_method(&server, "getblockstats", &format!(r#"[7, ["{stat}"]]"#)).unwrap();
        let UniValue::Obj(fields) = &json else {
            panic!()
        };
        let want = &fields.iter().find(|(k, _)| k == stat).unwrap().1;
        assert_eq!(one.write(), format!(r#"{{"{stat}":{}}}"#, want.write()), "{stat}");
    }
    // The first invalid name in set order is the error.
    for stats in [
        r#"["asdfghjkl"]"#,
        r#"["minfee", "asdfghjkl"]"#,
        r#"["asdfghjkl", "minfee"]"#,
        r#"["minfee", "asdfghjkl", "maxfee"]"#,
    ] {
        assert_eq!(
            method_err(&server, "getblockstats", &format!("[7, {stats}]")),
            reply(RPC_INVALID_PARAMETER, "Invalid selected statistic 'asdfghjkl'"),
            "{stats}"
        );
    }
    assert_eq!(
        method_err(&server, "getblockstats", r#"[7, ["minfee", "aaaasdfghjkl"]]"#),
        reply(RPC_INVALID_PARAMETER, "Invalid selected statistic 'aaaasdfghjkl'")
    );
}

#[test]
fn getblockstats_refuses_as_core_in_its_order() {
    let (server, live) = live_server(8);
    assert_eq!(
        method_err(&server, "getblockstats", "[8]"),
        reply(RPC_INVALID_PARAMETER, "Target block height 8 after current tip 7")
    );
    assert_eq!(
        method_err(&server, "getblockstats", "[-1]"),
        reply(RPC_INVALID_PARAMETER, "Target block height -1 is negative")
    );
    // An unknown hash fails before the stats are read or any block is.
    assert_eq!(
        method_err(&server, "getblockstats", &format!(r#"["{HASH_7}", [1]]"#)),
        reply(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
    );
    assert_eq!(live.lock().unwrap().calls, [format!("lookup {HASH_7}")]);
    // A stat that is not a string is get_str's type error, before the block is read.
    assert_eq!(method_err(&server, "getblockstats", "[7, [1]]").0, crate::protocol::RPC_TYPE_ERROR);

    let f = facts(7);
    live.lock().unwrap().block = Some(Ok((f, block_with(&[spend_hex()]))));
    live.lock().unwrap().subsidy = Some(1);
    live.lock().unwrap().undo_pruned = true;
    assert_eq!(
        method_err(&server, "getblockstats", "[7]"),
        reply(RPC_MISC_ERROR, "Undo data not available (pruned data)")
    );
    live.lock().unwrap().undo_pruned = false;
    assert_eq!(
        method_err(&server, "getblockstats", "[7]"),
        reply(RPC_MISC_ERROR, "Can't read undo data from disk")
    );
    // Undo data short of a transaction is `vtxundo.at(i - 1)`'s out_of_range, for the
    // statistics that read the inputs only.
    live.lock().unwrap().undo = Some(dash_consensus::coins::BlockUndo {
        txs: vec![],
    });
    assert_eq!(
        method_err(&server, "getblockstats", "[7]"),
        reply(
            RPC_MISC_ERROR,
            "vector::_M_range_check: __n (which is 0) >= this->size() (which is 0)"
        )
    );
    let sized = call_method(&server, "getblockstats", r#"[7, ["total_size", "ins"]]"#).unwrap();
    assert_eq!(sized.write(), format!(r#"{{"ins":1,"total_size":{}}}"#, spend_hex().len() / 2));

    // `GetBlockChecked`'s errors, as getblock's.
    live.lock().unwrap().block = Some(Err(crate::blockchain::BlockReadError::Pruned));
    assert_eq!(
        method_err(&server, "getblockstats", "[7]"),
        reply(RPC_MISC_ERROR, "Block not available (pruned data)")
    );
}

#[test]
fn getblockstats_of_the_genesis_block_reads_no_undo() {
    let (server, live) = live_server(1);
    live.lock().unwrap().block = Some(Ok((facts(0), block(None))));
    live.lock().unwrap().subsidy = Some(50);
    let json = call_method(&server, "getblockstats", "[0]").unwrap();
    // The genesis coinbase does not change the UTXO set's counts.
    assert_eq!(
        crate::request::find_value(
            match &json {
                UniValue::Obj(f) => f,
                _ => panic!(),
            },
            "utxo_size_inc"
        )
        .write(),
        "51"
    );
    let UniValue::Obj(fields) = &json else {
        panic!()
    };
    let get = |k: &str| crate::request::find_value(fields, k).write();
    assert_eq!(
        [get("utxo_increase"), get("utxo_increase_actual"), get("utxo_size_inc_actual")],
        ["1", "0", "0"]
    );
    assert_eq!(
        [get("minfee"), get("minfeerate"), get("mintxsize"), get("avgfee"), get("txs")],
        ["0", "0", "0", "0", "1"]
    );
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("undo")));
    let _ = Arc::clone(&live);
}

#[test]
fn pruneblockchain_is_refused_outside_prune_mode() {
    let (server, _) = live_server(1);
    assert_eq!(
        method_err(&server, "pruneblockchain", "[1]"),
        reply(RPC_MISC_ERROR, "Cannot prune blocks because node is not in prune mode.")
    );
    // The height's type is the argument check's, before the handler runs.
    assert_eq!(
        method_err(&server, "pruneblockchain", r#"["1"]"#).0,
        crate::protocol::RPC_TYPE_ERROR
    );
    let unloaded = crate::blockchain::tests::unloaded_server();
    assert_eq!(
        method_err(&unloaded, "pruneblockchain", "[1]"),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
}

/// Regtest's prune parameters, from the chain policy.
fn regtest_window(height: u32, earliest: Option<u32>) -> crate::blockchain::PruneWindow {
    let policy = dash_params::ChainPolicy::new(dash_params::Network::Regtest, false);
    crate::blockchain::PruneWindow {
        height,
        prune_after_height: policy.prune_after_height,
        min_blocks_to_keep: policy.min_blocks_to_keep,
        earliest,
    }
}

/// A server in prune mode over a chain of `window`, whose prune leaves `first_stored` first.
fn prune_server(
    window: crate::blockchain::PruneWindow,
    first_stored: u32,
) -> (Arc<crate::server::RpcServer>, Arc<std::sync::Mutex<crate::blockchain::tests::Live>>) {
    let (server, live) = live_server(1);
    let mut l = live.lock().unwrap();
    l.prune_mode = true;
    l.prune_window = Some(window);
    l.first_stored = Some(first_stored);
    drop(l);
    (server, live)
}

/// The `rpc` category's debug lines `f` logs on this thread.
fn rpc_lines<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    crate::testutil::logged(|m| m.target() == "rpc" && *m.level() == tracing::Level::DEBUG, f)
}

const CLOSE_TO_TIP: &str =
    "Attempt to prune blocks close to the tip.  Retaining the minimum number of blocks.";

/// Each check in Core's order, with its code and text: the prune mode before the argument, a
/// negative height before any chain read, the timestamp lookup before the chain's length, and
/// the length (`PruneAfterHeight()`) before the height. No refused call prunes.
// Core: v24.0.2 src/rpc/blockchain.cpp:1092-1118
#[test]
fn pruneblockchain_refuses_in_cores_order() {
    let policy = regtest_window(0, None);
    let long = u32::try_from(policy.prune_after_height).unwrap() + policy.min_blocks_to_keep;
    let (server, live) = prune_server(regtest_window(long, None), 0);
    live.lock().unwrap().prune_mode = false;
    assert_eq!(
        method_err(&server, "pruneblockchain", "[-1]"),
        reply(RPC_MISC_ERROR, "Cannot prune blocks because node is not in prune mode.")
    );
    live.lock().unwrap().prune_mode = true;
    assert_eq!(
        method_err(&server, "pruneblockchain", "[-1]"),
        reply(RPC_INVALID_PARAMETER, "Negative block height.")
    );
    assert!(live.lock().unwrap().calls.is_empty());

    let time = 1_000_000_001_i64;
    live.lock().unwrap().prune_window = Some(regtest_window(0, None));
    assert_eq!(
        method_err(&server, "pruneblockchain", &format!("[{time}]")),
        reply(RPC_INVALID_PARAMETER, "Could not find block with at least the specified timestamp.")
    );
    assert_eq!(live.lock().unwrap().calls, [format!("window {:?}", Some(time - 2 * 60 * 60))]);

    let short = u32::try_from(policy.prune_after_height).unwrap() - 1;
    live.lock().unwrap().prune_window = Some(regtest_window(short, Some(0)));
    for params in ["[0]", &format!("[{time}]")] {
        assert_eq!(
            method_err(&server, "pruneblockchain", params),
            reply(RPC_MISC_ERROR, "Blockchain is too short for pruning."),
            "{params}"
        );
    }
    live.lock().unwrap().prune_window = Some(regtest_window(long, None));
    assert_eq!(
        method_err(&server, "pruneblockchain", &format!("[{}]", long + 1)),
        reply(RPC_INVALID_PARAMETER, "Blockchain is shorter than the attempted prune height.")
    );
    assert!(!live.lock().unwrap().calls.iter().any(|c| c.starts_with("prune")));
}

/// A height within `MinBlocksToKeep()` of the tip is lowered to the last height outside it, with
/// Core's `rpc` line; one at or below it is pruned as given. The answer is the first stored
/// block's height less one: −1 when the prune left genesis first.
// Core: v24.0.2 src/rpc/blockchain.cpp:1115-1132
#[test]
fn pruneblockchain_keeps_min_blocks_to_keep_and_answers_the_first_stored_block_less_one() {
    let policy = regtest_window(0, None);
    let tip = u32::try_from(policy.prune_after_height).unwrap() + policy.min_blocks_to_keep + 10;
    let last_prunable = tip - policy.min_blocks_to_keep;
    let (server, live) = prune_server(regtest_window(tip, None), 700);
    for (asked, pruned, lines) in [
        (tip, last_prunable, vec![CLOSE_TO_TIP.to_owned()]),
        (last_prunable + 1, last_prunable, vec![CLOSE_TO_TIP.to_owned()]),
        (last_prunable, last_prunable, vec![]),
        (0, 0, vec![]),
    ] {
        live.lock().unwrap().calls.clear();
        let (answer, logged) =
            rpc_lines(|| call_method(&server, "pruneblockchain", &format!("[{asked}]")));
        assert_eq!(answer.unwrap().write(), "699", "{asked}");
        assert_eq!(logged, lines, "{asked}");
        assert_eq!(
            live.lock().unwrap().calls,
            [format!("window {:?}", None::<i64>), format!("prune {pruned}")]
        );
    }
    live.lock().unwrap().first_stored = Some(0);
    assert_eq!(call_method(&server, "pruneblockchain", "[0]").unwrap().write(), "-1");
}

/// A value above 1e9 is a time: the height pruned is the first block whose time max reaches it
/// less `TIMESTAMP_WINDOW`, then checked and clamped as a height is.
// Core: v24.0.2 src/rpc/blockchain.cpp:1100-1108; src/chain.h:32
#[test]
fn pruneblockchain_reads_a_time_as_the_earliest_block_at_least_two_hours_older() {
    let policy = regtest_window(0, None);
    let tip = u32::try_from(policy.prune_after_height).unwrap() + policy.min_blocks_to_keep + 10;
    let (server, live) = prune_server(regtest_window(tip, Some(5)), 6);
    let time = 1_700_000_000_i64;
    assert_eq!(call_method(&server, "pruneblockchain", &format!("[{time}]")).unwrap().write(), "5");
    assert_eq!(
        live.lock().unwrap().calls,
        [format!("window {:?}", Some(time - 7200)), "prune 5".to_owned()]
    );
    live.lock().unwrap().calls.clear();
    live.lock().unwrap().prune_window = Some(regtest_window(tip, Some(tip)));
    let (_, logged) = rpc_lines(|| call_method(&server, "pruneblockchain", &format!("[{time}]")));
    assert_eq!(logged, [CLOSE_TO_TIP]);
    assert_eq!(live.lock().unwrap().calls[1], format!("prune {}", tip - policy.min_blocks_to_keep));
    // 1e9 itself is a height.
    live.lock().unwrap().calls.clear();
    let _ = call_method(&server, "pruneblockchain", "[1000000000]");
    assert_eq!(live.lock().unwrap().calls, [format!("window {:?}", None::<i64>)]);
}

/// A V that stopped answers the chainstate's abort error at either read.
#[test]
fn pruneblockchain_answers_the_abort_error_for_a_stopped_chainstate() {
    let aborted = reply(crate::protocol::RPC_DATABASE_ERROR, crate::blockchain::ABORTED);
    let (server, live) = prune_server(regtest_window(0, None), 0);
    live.lock().unwrap().prune_window = None;
    assert_eq!(method_err(&server, "pruneblockchain", "[0]"), aborted);
    let tip = u32::try_from(regtest_window(0, None).prune_after_height).unwrap();
    live.lock().unwrap().prune_window = Some(regtest_window(tip, None));
    live.lock().unwrap().first_stored = None;
    assert_eq!(method_err(&server, "pruneblockchain", "[0]"), aborted);
}

/// The first asset unlock (a Platform transfer) in RP1a-2c's dashd fixtures, with its
/// `assetUnlockTx.fee` and `extraPayloadSize` as dashd printed them.
fn asset_unlock() -> (String, i64, usize) {
    use std::io::BufRead as _;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/txtouniv/decoderawtransaction-v24.0.0-rc.4.jsonl.gz"
    );
    let file = std::fs::File::open(path).expect("the fixture");
    for line in std::io::BufReader::new(flate2::read::GzDecoder::new(file)).lines() {
        let row = UniValue::read(line.unwrap().as_bytes()).expect("a JSON line");
        let UniValue::Obj(row) = row else {
            panic!("an object")
        };
        let hex = crate::request::find_value(&row, "hex").get_str().unwrap().to_owned();
        let tx = crate::mining::decode_hex_tx(&hex).expect("dashd's transaction");
        if !tx.is_platform_transfer() {
            continue;
        }
        let reply = crate::request::find_value(&row, "reply").get_str().unwrap();
        let UniValue::Obj(reply) = UniValue::read(reply.as_bytes()).unwrap() else {
            panic!()
        };
        let UniValue::Obj(result) = crate::request::find_value(&reply, "result") else {
            panic!()
        };
        let UniValue::Obj(unlock) = crate::request::find_value(result, "assetUnlockTx") else {
            panic!("an assetUnlockTx")
        };
        let fee = crate::request::get_int_i64(crate::request::find_value(unlock, "fee")).unwrap();
        let size =
            crate::request::get_int_u64(crate::request::find_value(result, "extraPayloadSize"))
                .unwrap() as usize;
        return (hex, fee, size);
    }
    panic!("the fixture has an asset unlock")
}

/// A Platform transfer pays its payload's fee, not inputs less outputs (it has no inputs); a
/// payload `GetTxPayload` cannot read whole is `CHECK_NONFATAL(payload)`.
// Core: rpc/blockchain.cpp:2380-2386
#[test]
fn getblockstats_takes_a_platform_transfers_fee_from_its_payload() {
    let (server, live) = live_server(8);
    let (hex, fee, size) = asset_unlock();
    live.lock().unwrap().block = Some(Ok((facts(7), block_with(std::slice::from_ref(&hex)))));
    live.lock().unwrap().undo = Some(dash_consensus::coins::BlockUndo {
        txs: vec![dash_consensus::coins::TxUndo {
            coins: vec![],
        }],
    });
    live.lock().unwrap().subsidy = Some(1);
    let json = call_method(&server, "getblockstats", r#"[7, ["totalfee", "minfee", "ins"]]"#);
    assert_eq!(json.unwrap().write(), format!(r#"{{"ins":0,"minfee":{fee},"totalfee":{fee}}}"#));

    // One byte past the payload: the length grows by one and a zero follows.
    assert!(size < 0xfc, "a one-byte length");
    let at = hex.len() - 2 * size - 2;
    let longer = format!("{}{:02x}{}00", &hex[..at], size + 1, &hex[at + 2..]);
    live.lock().unwrap().block = Some(Ok((facts(7), block_with(&[longer]))));
    assert_eq!(
        method_err(&server, "getblockstats", "[7]"),
        reply(RPC_MISC_ERROR, "Internal bug detected: payload")
    );
    // Without the fee statistics the payload is not read.
    let txs = call_method(&server, "getblockstats", r#"[7, ["txs"]]"#).unwrap();
    assert_eq!(txs.write(), r#"{"txs":2}"#);
}

/// An unspendable output grows `utxo_increase` and `utxo_size_inc` but not their `_actual`
/// counterparts: it never enters the UTXO set.
// Core: rpc/blockchain.cpp:2333-2341
#[test]
fn getblockstats_leaves_unspendable_outputs_out_of_the_actual_utxo_counts() {
    let (server, live) = live_server(8);
    // The spend, with a second output: 0 duffs to `OP_RETURN 21` (8 + 1 + 3 bytes, plus 41).
    let spend = spend_hex();
    let (head, tail) = spend.split_at(spend.len() - 8);
    let outputs_at = head.len() - 2 * (8 + 1 + 25) - 2;
    let spend = format!(
        "{}02{}{}036a0121{tail}",
        &head[..outputs_at],
        &head[outputs_at + 2..],
        "00".repeat(8)
    );
    live.lock().unwrap().block = Some(Ok((facts(7), block_with(&[spend]))));
    live.lock().unwrap().undo = Some(spend_undo(3));
    live.lock().unwrap().subsidy = Some(1);
    let json = call_method(
        &server,
        "getblockstats",
        r#"[7, ["utxo_increase", "utxo_increase_actual", "utxo_size_inc", "utxo_size_inc_actual"]]"#,
    );
    // The coinbase's 51 bytes, the P2PKH output's 75 in and out, the OP_RETURN's 53.
    assert_eq!(
        json.unwrap().write(),
        r#"{"utxo_increase":2,"utxo_increase_actual":1,"utxo_size_inc":104,"utxo_size_inc_actual":51}"#
    );
}
