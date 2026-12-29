//! `getspecialtxes` over a fake chainman: the filter, `skip` and `count`, each verbosity, and
//! the errors in Core's order.

use std::sync::{Arc, Mutex};

use dash_consensus::Block;

use super::super::tests::{
    HASH_7, Live, at, block, block_with, call_method, facts, keys, live_server, method_err, reply,
    rp1b_1c_server, spend_hex,
};
use crate::UniValue;
use crate::blockchain::{BlockReadError, HeaderFacts};
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_MISC_ERROR,
    RPC_TYPE_ERROR,
};

/// [`spend_hex`] as a version 3 transaction of type `ty`, with `payload` (hex) as its payload
/// field when it has one (`ty != 0`).
fn special(ty: u8, payload: &str) -> String {
    let spend = spend_hex();
    let mut hex = format!("0300{ty:02x}00{}", &spend[8..]);
    if ty != 0 {
        hex.push_str(&format!("{:02x}{payload}", payload.len() / 2));
    }
    hex
}

/// A coinbase of type 5 (`CbTx`), then a plain spend, a version 3 transaction of type 0, two of
/// type 8 and one of type 1.
fn mixed_block() -> Arc<Block> {
    let cbtx = format!("0100{}{}", "07000000", "44".repeat(32));
    let with_cb = block(Some(&cbtx));
    let txs = [spend_hex(), special(0, ""), special(8, "aa"), special(8, "bb"), special(1, "cc")];
    let rest = block_with(&txs);
    let all = std::iter::once(Arc::clone(&with_cb.txs()[0])).chain(rest.txs()[1..].iter().cloned());
    Arc::new(Block::new(*with_cb.header(), all.collect()))
}

/// The block the chain reads, with its facts as the read and as `header_facts` give them.
fn loaded(live: &Mutex<Live>, facts: HeaderFacts, b: &Arc<Block>) {
    let mut live = live.lock().unwrap();
    live.facts = Some(facts.clone());
    live.block = Some(Ok((facts, Arc::clone(b))));
}

fn ids(v: &UniValue) -> Vec<String> {
    match v {
        UniValue::Arr(items) => items.iter().map(|i| i.get_str().unwrap().to_owned()).collect(),
        _ => panic!("not an array: {}", v.write()),
    }
}

/// `HasExtraPayloadField` and the type pick the transactions; `skip` and `count` window them in
/// block order. Verbosity 0 prints txids and 1 the transactions' hex.
// Core: v24.0.3 src/rpc/blockchain.cpp:2526-2553
#[test]
fn getspecialtxes_filters_by_payload_field_and_type_then_skips_and_counts() {
    let (server, live) = rp1b_1c_server(true);
    let b = mixed_block();
    loaded(&live, facts(1), &b);
    let txid = |i: usize| b.txs()[i].txid().to_string();
    let call = |rest: &str| {
        let v = call_method(&server, "getspecialtxes", &format!(r#"["{HASH_7}"{rest}]"#)).unwrap();
        ids(&v)
    };
    // Not the plain spend (1), nor the version 3 transaction of type 0 (2).
    assert_eq!(call(""), [0, 3, 4, 5].map(txid));
    assert_eq!(call(", -1, 10, 0, 0"), [0, 3, 4, 5].map(txid));
    assert_eq!(call(", 8"), [3, 4].map(txid));
    assert_eq!(call(", 8, 10, 1"), [txid(4)]);
    assert_eq!(call(", 8, 1"), [txid(3)]);
    assert_eq!(call(", -1, 2, 1"), [3, 4].map(txid));
    assert!(call(", 8, 0").is_empty());
    assert!(call(", -1, 10, 4").is_empty());
    for ty in ["0", "2", "65544", "-2"] {
        assert!(call(&format!(", {ty}")).is_empty(), "{ty}");
    }
    // A count up to `INT_MAX` with any skip takes everything after the skip.
    // Core: v24.0.3 test/functional/rpc_masternode.py:126-129
    assert_eq!(call(", -1, 2147483647, 1"), [3, 4, 5].map(txid));
    assert_eq!(call(", -1, 2147483647, 3"), [txid(5)]);
    assert_eq!(call(", -1, 2147483644, 3"), [txid(5)]);
    assert!(call(", -1, 2147483647, 2147483647").is_empty());
    // Null arguments are their defaults.
    assert_eq!(call(", null, null, null, null"), call(""));

    let hex = call(", 8, 1, 0, 1");
    let bytes = dash_consensus::CoreSerialize::core_serialize(b.txs()[3].raw());
    assert_eq!(hex, [bytes.iter().map(|x| format!("{x:02x}")).collect::<String>()]);
    assert_eq!(live.lock().unwrap().calls.first().unwrap(), &format!("block {HASH_7}"));
}

/// Verbosity 2 is `TxToJSON`: the transaction's `TxToUniv` with its hex, then the block's hash,
/// height, depth and time and the lock fields; a block off the active chain has height −1, no
/// depth or time, and no chainlock.
// Core: rpc/rawtransaction.cpp:75-167 TxToJSON
#[test]
fn getspecialtxes_verbosity_2_is_tx_to_json() {
    let (server, live) = rp1b_1c_server(true);
    let b = mixed_block();
    let mut f = facts(1);
    f.confirmations = 3;
    f.chainlock = true;
    loaded(&live, f.clone(), &b);
    let arg = format!(r#"["{HASH_7}", 5, 10, 0, 2]"#);
    let json = call_method(&server, "getspecialtxes", &arg).unwrap();
    let tx = at(&json, "0");
    let mut want = keys(
        &crate::core_write::tx_to_univ(
            &b.txs()[0],
            None,
            true,
            None,
            crate::core_write::TxVerbosity::Details,
            None,
            &super::super::tests::tx_json(),
            dash_consensus::BlsCtx::BASIC,
        )
        .unwrap(),
    );
    want.extend(
        [
            "blockhash",
            "height",
            "confirmations",
            "time",
            "blocktime",
            "instantlock",
            "instantlock_internal",
            "chainlock",
        ]
        .map(str::to_owned),
    );
    assert_eq!(keys(&tx), want);
    assert_eq!(at(&tx, "hex"), UniValue::from(hex_of(&b, 0)));
    assert_eq!(at(&tx, "blockhash"), UniValue::from(HASH_7), "the requested hash");
    assert_eq!(at(&tx, "height").write(), "1");
    assert_eq!(at(&tx, "confirmations").write(), "3");
    assert_eq!(at(&tx, "time").write(), f.header.time().to_string());
    assert_eq!(at(&tx, "blocktime").write(), f.header.time().to_string());
    // Not `IsLocked`: `instantlock` is the chainlock.
    assert_eq!(at(&tx, "instantlock").write(), "true");
    assert_eq!(at(&tx, "instantlock_internal").write(), "false");
    assert_eq!(at(&tx, "chainlock").write(), "true");
    assert_eq!(at(&tx, "cbTx.height").write(), "7");

    f.confirmations = -1;
    loaded(&live, f, &b);
    let tx = at(&call_method(&server, "getspecialtxes", &arg).unwrap(), "0");
    let tail: Vec<String> = keys(&tx).split_off(keys(&tx).len() - 6);
    assert_eq!(
        tail,
        [
            "blockhash",
            "height",
            "confirmations",
            "instantlock",
            "instantlock_internal",
            "chainlock"
        ]
    );
    assert_eq!(at(&tx, "height").write(), "-1");
    assert_eq!(at(&tx, "confirmations").write(), "0");
    assert_eq!(at(&tx, "instantlock").write(), "false");
    assert_eq!(at(&tx, "chainlock").write(), "false");
}

/// Verbosity 2 reads each printed transaction's `IsLocked` after its other fields; a read that
/// throws answers as the dispatcher answers Core's `dbwrapper_error`. Verbosity 0 and 1 read no
/// lock.
// Core: v24.0.2 src/rpc/blockchain.cpp:2551, src/rpc/rawtransaction.cpp:163-166,
// src/rpc/server.cpp:540-541
#[test]
fn getspecialtxes_verbosity_2_reads_each_transactions_lock() {
    let (server, live) = rp1b_1c_server(true);
    let b = mixed_block();
    loaded(&live, facts(1), &b);
    live.lock().unwrap().locked = vec![b.txs()[3].txid()];
    let arg = |v: u8| format!(r#"["{HASH_7}", 8, 10, 0, {v}]"#);
    let json = call_method(&server, "getspecialtxes", &arg(2)).unwrap();
    for (i, locked) in [(0, "true"), (1, "false")] {
        let tx = at(&json, &i.to_string());
        assert_eq!(at(&tx, "instantlock").write(), locked, "{i}");
        assert_eq!(at(&tx, "instantlock_internal").write(), locked, "{i}");
        assert_eq!(at(&tx, "chainlock").write(), "false", "{i}");
    }

    const THROWN: &str = "Fatal LevelDB error: Corruption: bad block";
    live.lock().unwrap().lock_fault = Some(THROWN.into());
    assert_eq!(
        call_method(&server, "getspecialtxes", &arg(2)),
        Err(crate::protocol::RpcError::new(RPC_MISC_ERROR, THROWN))
    );
    for v in [0, 1] {
        assert!(call_method(&server, "getspecialtxes", &arg(v)).is_ok(), "{v}");
    }
}

fn hex_of(b: &Block, i: usize) -> String {
    let bytes = dash_consensus::CoreSerialize::core_serialize(b.txs()[i].raw());
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

/// The chainman first, then each argument in order, then the block's read.
// Core: rpc/blockchain.cpp:2486-2523; :786-804 GetBlockChecked
#[test]
fn getspecialtxes_errors_come_in_cores_order() {
    let (unloaded, _) = rp1b_1c_server(false);
    assert_eq!(
        method_err(&unloaded, "getspecialtxes", r#"["00", 1, -1]"#),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    let (server, live) = rp1b_1c_server(true);
    let err = |rest: &str| method_err(&server, "getspecialtxes", &format!(r#"["{HASH_7}"{rest}]"#));
    assert_eq!(
        method_err(&server, "getspecialtxes", r#"["00", -1, -1]"#),
        reply(RPC_INVALID_PARAMETER, "blockhash must be of length 64 (not 2, for '00')")
    );
    // `RPCHelpMan`'s argument check.
    assert_eq!(err(r#", "1""#).0, RPC_TYPE_ERROR);
    assert_eq!(err(", 2147483648"), reply(RPC_MISC_ERROR, "JSON integer out of range"));
    assert_eq!(err(", 1, -1, -1"), reply(RPC_INVALID_PARAMETER, "Negative count"));
    assert_eq!(err(r#", 1, 1, -1, 9"#), reply(RPC_INVALID_PARAMETER, "Negative skip"));
    let range = reply(RPC_INVALID_PARAMETER, "Verbosity must be in range 0..2");
    assert_eq!(err(", 1, 1, 1, 3"), range);
    assert_eq!(err(", 1, 1, 1, -1"), range);
    assert!(live.lock().unwrap().calls.is_empty(), "no read before the arguments pass");
    for (read, code, message) in [
        (BlockReadError::NotFound, RPC_INVALID_ADDRESS_OR_KEY, "Block not found"),
        (BlockReadError::Pruned, RPC_MISC_ERROR, "Block not available (pruned data)"),
        (BlockReadError::NotOnDisk, RPC_MISC_ERROR, "Block not found on disk"),
    ] {
        live.lock().unwrap().block = Some(Err(read));
        assert_eq!(err(""), reply(code, message));
    }
}

/// A provider registration of an unknown version has no network info, so `TxToUniv` prints no
/// `proRegTx` for it: `getblock` 2 and 3 and `getspecialtxes` 2 print the transaction with its
/// payload hex only, and `getblock` 1 and `getspecialtxes` 1 print txids or hex as before.
// Core: core_write.cpp v24.0.2:292 (dashpay/dash#8099); rpc/blockchain.cpp:184-205, :2537-2547
#[test]
fn registration_without_network_info_prints_no_payload_object() {
    let b = block_with(&[special(1, "ffff")]);
    let (server, live) = rp1b_1c_server(true);
    loaded(&live, facts(1), &b);
    let (blocks, live) = live_server(1);
    live.lock().unwrap().block = Some(Ok((facts(1), Arc::clone(&b))));
    let printed = |tx: &UniValue, what: &str| {
        assert_eq!(at(tx, "extraPayload"), UniValue::from("ffff"), "{what}");
        assert!(!keys(tx).iter().any(|k| k == "proRegTx"), "{what}: {}", tx.write());
    };
    for verbosity in [2, 3] {
        let json =
            call_method(&blocks, "getblock", &format!(r#"["{HASH_7}", {verbosity}]"#)).unwrap();
        printed(&at(&json, "tx.1"), &format!("getblock {verbosity}"));
    }
    let json =
        call_method(&server, "getspecialtxes", &format!(r#"["{HASH_7}", 1, 10, 0, 2]"#)).unwrap();
    printed(&at(&json, "0"), "getspecialtxes 2");
    let json = call_method(&blocks, "getblock", &format!(r#"["{HASH_7}", 1]"#)).unwrap();
    assert_eq!(ids(&at(&json, "tx")).len(), 2);
    let json =
        call_method(&server, "getspecialtxes", &format!(r#"["{HASH_7}", 1, 10, 0, 1]"#)).unwrap();
    assert_eq!(ids(&json), [hex_of(&b, 1)]);
}

/// A spent index read that throws reaches only verbosity 2, which collects each transaction's
/// spent map as `TxToJSON` does; 0 and 1 print txids and hex as before.
// Core: v24.0.3 src/rpc/blockchain.cpp:2537-2547; v24.0.2 src/rpc/rawtransaction.cpp:84-135
#[test]
fn getspecialtxes_fails_a_failed_spent_read_at_verbosity_2_only() {
    let (server, live) =
        super::super::tests::specialtx_server(true, crate::blockchain::failing_spent());
    let b = mixed_block();
    loaded(&live, facts(1), &b);
    let call =
        |v: u8| call_method(&server, "getspecialtxes", &format!(r#"["{HASH_7}", 8, 10, 0, {v}]"#));
    assert_eq!(ids(&call(0).unwrap()), [3, 4].map(|i| b.txs()[i].txid().to_string()));
    assert_eq!(ids(&call(1).unwrap()), [hex_of(&b, 3), hex_of(&b, 4)]);
    assert_eq!(
        method_err(&server, "getspecialtxes", &format!(r#"["{HASH_7}", 8, 10, 0, 2]"#)),
        reply(RPC_MISC_ERROR, crate::blockchain::SPENT_THROWN)
    );
}

/// Each transaction's block facts are read after its spent index's sync wait, as each
/// `TxToJSON` call reads them under `cs_main` after collecting its spent map.
// Core: v24.0.3 src/rpc/blockchain.cpp:2547; v24.0.2 src/rpc/rawtransaction.cpp:84-161
#[test]
fn getspecialtxes_reads_each_transactions_facts_after_its_spent_sync_wait() {
    let pending: Arc<Mutex<Option<Arc<Mutex<Live>>>>> = Arc::default();
    let on_sync = Arc::clone(&pending);
    let spent = crate::blockchain::spent_on_sync(move || {
        let live = on_sync.lock().unwrap();
        let mut live = live.as_ref().expect("the server's chain").lock().unwrap();
        let facts = live.facts.as_mut().expect("the block's facts");
        facts.confirmations += 1;
        facts.chainlock = true;
    });
    let (server, live) = super::super::tests::specialtx_server(true, spent);
    let b = mixed_block();
    loaded(&live, facts(1), &b);
    *pending.lock().unwrap() = Some(Arc::clone(&live));
    let json =
        call_method(&server, "getspecialtxes", &format!(r#"["{HASH_7}", 8, 10, 0, 2]"#)).unwrap();
    assert_eq!(at(&json, "0.confirmations").write(), "2");
    assert_eq!(at(&json, "1.confirmations").write(), "3");
    assert_eq!(at(&json, "0.chainlock").write(), "true");
}
